//! Router-level Babel link-cost semantics (RFC 8966 section 3.4): the
//! k-out-of-j Hello-history gate and the IHU hold timer together govern
//! a neighbour's cost. A dead link withdraws its routes from the
//! Loc-RIB well before the route hold time; a brief blip (the history
//! still holds >= 75% received) does not flap; a recovered link
//! re-points its routes without a relearn; and a cheaper IHU improves
//! the metric with no withdrawal - an install-only Loc-RIB delta.

use lr_babel::message::{Hello, Ihu, NextHop, RouterId as RouterIdTlv, Update};
use lr_babel::tlv::{Tlv, TlvType};
use lr_core::addr::IpAddr;
use lr_core::rib::Protocol;
use lr_router::{DefaultRouter, RouterInstance, SessionConfig};

const ORIGIN: [u8; 8] = [8, 8, 8, 8, 0, 0, 0, 1];

fn babel_session(r: &mut DefaultRouter, local: IpAddr) -> lr_router::SessionHandle {
    let h = r.add_session(SessionConfig::babel(local)).unwrap();
    r.start_session(h).unwrap();
    h
}

/// One daemon-shaped announcement frame with explicit Hello seqno,
/// IHU rxcost and IHU interval - the wire shape `lr-daemon` and BIRD
/// both emit (Hello + IHU + Router-Id + Next Hop + Update).
fn announce_frame(
    hello_seqno: u16,
    hello_interval_cs: u16,
    ihu_rxcost: u16,
    ihu_interval_cs: u16,
    update_seqno: u16,
    update_metric: u16,
) -> Vec<u8> {
    let mut frame = lr_babel::BabelFrame::empty();
    frame.body.push(Tlv::new(
        TlvType::Hello,
        Hello::new(hello_seqno, hello_interval_cs).encode(),
    ));
    frame.body.push(Tlv::new(
        TlvType::Ihu,
        Ihu::new(ihu_rxcost, ihu_interval_cs).encode(),
    ));
    frame.body.push(Tlv::new(
        TlvType::RouterId,
        RouterIdTlv { id: ORIGIN }.encode().to_vec(),
    ));
    frame.body.push(Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 1,
            address: IpAddr::V4([127, 10, 0, 1]),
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
            seqno: update_seqno,
            metric: update_metric,
            prefix: vec![10, 99, 1],
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        }
        .encode(),
    ));
    lr_babel::BabelCodec::new().encode_vec(&frame).unwrap()
}

/// A Hello-only frame - the shape a peer sends between its (rarer)
/// IHUs.
fn hello_frame(seqno: u16, interval_cs: u16) -> Vec<u8> {
    let mut frame = lr_babel::BabelFrame::empty();
    frame.body.push(Tlv::new(
        TlvType::Hello,
        Hello::new(seqno, interval_cs).encode(),
    ));
    lr_babel::BabelCodec::new().encode_vec(&frame).unwrap()
}

/// An IHU-only frame - the shape a peer retunes its advertised receive
/// cost with.
fn ihu_frame(rxcost: u16, interval_cs: u16) -> Vec<u8> {
    let mut frame = lr_babel::BabelFrame::empty();
    frame.body.push(Tlv::new(
        TlvType::Ihu,
        Ihu::new(rxcost, interval_cs).encode(),
    ));
    lr_babel::BabelCodec::new().encode_vec(&frame).unwrap()
}

fn babel_route_count(r: &DefaultRouter) -> usize {
    r.rib_snapshot()
        .iter()
        .filter(|rt| rt.protocol == Protocol::Babel)
        .count()
}

fn babel_metric(r: &DefaultRouter) -> u32 {
    r.rib_snapshot()
        .iter()
        .find(|rt| rt.protocol == Protocol::Babel)
        .map(|rt| rt.preference.metric)
        .unwrap_or(0)
}

/// A neighbour whose Hello history fails the k-out-of-j selection
/// (RFC 8966 section A.2.1, < 75% of the window received) has an infinite cost
/// (section 3.4.3: "if no Hello TLVs of either kind were received recently,
/// then the cost is infinite") - its routes leave the Loc-RIB on the
/// next sweep, well before their own hold time. A history that is
/// merely thinning (still >= 75%) keeps them: a brief blip does not
/// flap. A Hello that refills the history past the threshold re-points
/// the cached routes without a relearn.
///
/// The pre-fix behaviour this replaces: the cost ignored the Hello
/// history entirely, and the sweep compared the post-expiry rxcost
/// against the recomputed cost - so a link that just went dead compared
/// as "recovered" and its routes stayed selected for the whole 30 s
/// route hold, forwarding over the dead link (babeld unselects them
/// immediately; BIRD flushes the neighbour).
#[test]
fn babel_gc_withdraws_a_dead_link_and_reinstalls_on_recovery() {
    let mut r = DefaultRouter::new();
    let a = babel_session(&mut r, IpAddr::V4([127, 10, 0, 2]));
    // Sixteen 1 s-interval announcements at t = 1..16 s fill the
    // 16-slot Hello history; the Update's 3 s interval holds the route
    // until t = 46 s, well past every assertion below.
    for seqno in 1..=16u16 {
        r.feed_input_at(
            a,
            &announce_frame(seqno, 100, 96, 300, seqno, 96),
            u64::from(seqno) * 1_000,
            0,
        )
        .unwrap();
    }
    assert_eq!(babel_route_count(&r), 1);
    assert_eq!(babel_metric(&r), 192, "advert 96 + txcost 96");

    // t = 20 s: three Hello slots expired (17.5, 18.5, 19.5), 13 of 16
    // received - the k-out-of-j threshold (12/16 = 75%) still passes.
    // The route stays: a brief blip must not flap.
    r.babel_gc(20_000);
    assert_eq!(
        babel_route_count(&r),
        1,
        "a brief blip (13/16 received) keeps the route"
    );

    // t = 22 s: five slots expired, 11 of 16 received - below the
    // threshold, the cost is INFINITY (section 3.4.3) and the sweep marks the
    // neighbour's routes unreachable. They leave the Loc-RIB now, 24 s
    // before the route hold would have expired them.
    r.babel_gc(22_000);
    assert_eq!(
        babel_route_count(&r),
        0,
        "a dead link (11/16 received) withdraws its routes before the hold time"
    );

    // t = 24..35 s: the peer comes back - Hello + IHU every second, no
    // Update (the cached route must return on its own). section 3.4.1: the
    // node recomputes the cost after every Hello. The five missed
    // slots have to age out of the 16-slot window first: the 12th
    // consecutive Hello pushes the history back to 12 of 16, the cost
    // is finite again and the cached route re-enters the best set
    // without a fresh Update (babeld/BIRD's window behaves the same -
    // a link that missed 5 of 16 does not recover on one Hello).
    for i in 0..12u16 {
        let seqno = 22 + i;
        let mut frame = lr_babel::BabelFrame::empty();
        frame
            .body
            .push(Tlv::new(TlvType::Hello, Hello::new(seqno, 100).encode()));
        frame
            .body
            .push(Tlv::new(TlvType::Ihu, Ihu::new(96, 300).encode()));
        let wire = lr_babel::BabelCodec::new().encode_vec(&frame).unwrap();
        r.feed_input_at(a, &wire, 24_000 + u64::from(i) * 1_000, 0)
            .unwrap();
    }
    assert_eq!(
        babel_route_count(&r),
        1,
        "a recovered link re-points its cached routes without a relearn"
    );
    assert_eq!(babel_metric(&r), 192);
}

/// A neighbour whose IHU hold time lapses (RFC 8966 section 3.4.2: "When a
/// neighbour's IHU timer expires, the neighbour's txcost is set to
/// infinity") loses its routes on the next sweep even while its Hellos
/// keep arriving - the txcost is the other half of the section 3.4.3 cost. A
/// fresh IHU re-points the routes immediately (section 3.4.2: the txcost
/// update recomputes the cost and runs route selection).
#[test]
fn babel_gc_expires_a_stale_ihu_and_reinstalls_on_a_fresh_one() {
    let mut r = DefaultRouter::new();
    let a = babel_session(&mut r, IpAddr::V4([127, 10, 0, 2]));
    // One announcement at t = 1 s with a 3 s IHU interval (hold
    // 3.5 x 3 s = 10.5 s) and a 1 s Hello interval.
    r.feed_input_at(a, &announce_frame(1, 100, 96, 300, 7, 96), 1_000, 0)
        .unwrap();
    assert_eq!(babel_route_count(&r), 1);
    assert_eq!(babel_metric(&r), 192);

    // Hellos keep arriving at 2..12 s - the history stays full - but
    // no further IHU does.
    for seqno in 2..=12u16 {
        r.feed_input_at(a, &hello_frame(seqno, 100), u64::from(seqno) * 1_000, 0)
            .unwrap();
    }

    // t = 13 s: the IHU hold time lapsed at 11.5 s. The sweep resets the txcost
    // to INFINITY (section 3.4.2) - the cost follows (section 3.4.3) and the
    // route leaves the Loc-RIB although every Hello arrived on time.
    r.babel_gc(13_000);
    assert_eq!(
        babel_route_count(&r),
        0,
        "an expired IHU withdraws the routes of a Hello-healthy neighbour"
    );

    // A fresh IHU at t = 14 s re-points them.
    r.feed_input_at(a, &ihu_frame(96, 300), 14_000, 0).unwrap();
    assert_eq!(
        babel_route_count(&r),
        1,
        "a fresh IHU re-points the cached routes"
    );
    assert_eq!(babel_metric(&r), 192);
}

/// A cheaper IHU improves a retained route's metric without withdrawing
/// it - an install-only Loc-RIB delta. section 3.4.2: the txcost update
/// recomputes the cost and runs route selection; `diff` must carry the
/// changed metric into the Loc-RIB or the improvement would stay
/// invisible until the next full re-announcement (the pre-fix
/// production symptom: metrics re-learned only on Update TLVs).
#[test]
fn babel_ihu_cost_change_propagates_an_install_only_delta() {
    let mut r = DefaultRouter::new();
    let a = babel_session(&mut r, IpAddr::V4([127, 10, 0, 2]));
    // The peer announces 10.99.1.0/24 at metric 96 with txcost 96:
    // installed metric 96 + 96 = 192.
    r.feed_input_at(a, &announce_frame(1, 100, 96, 300, 7, 96), 1_000, 0)
        .unwrap();
    assert_eq!(babel_metric(&r), 192);

    // The peer's rxcost toward us drops to 48 - the same Update still
    // holds, only the link got cheaper. The metric improves to
    // 96 + 48 = 144 with no withdrawal in between.
    r.feed_input_at(a, &ihu_frame(48, 300), 2_000, 0).unwrap();
    assert_eq!(
        babel_route_count(&r),
        1,
        "the route stays installed through the cost change"
    );
    assert_eq!(
        babel_metric(&r),
        144,
        "the improved metric must reach the Loc-RIB (install-only delta)"
    );

    // And a costlier IHU worsens it the same way - still no withdrawal
    // while the metric stays finite.
    r.feed_input_at(a, &ihu_frame(150, 300), 3_000, 0).unwrap();
    assert_eq!(babel_route_count(&r), 1);
    assert_eq!(babel_metric(&r), 246, "advert 96 + txcost 150");
}
