//! Multi-session Babel semantics at the router level:
//! per-session split horizon through `babel_reachable`, link-down route
//! flushing through `babel_flush_session`, the BABEL-RTT round trip
//! through `feed_input_at` (RFC 8966 §A.2.4) and route expiry through
//! `babel_gc` (RFC 8966 §3.2.5).

use lr_babel::message::{Hello, Ihu, NextHop, RouterId as RouterIdTlv, Update};
use lr_babel::tlv::{Tlv, TlvType};
use lr_core::addr::{IpAddr, Prefix};
use lr_core::rib::Protocol;
use lr_router::{DefaultRouter, RouterInstance, SessionConfig};

/// Build a Babel frame announcing `prefix` on behalf of `router_id`
/// (the source claim, §4.6.7: the Router-Id TLV applies to the Updates
/// that follow it). The IHU carries the peer's rxcost toward us —
/// babeld/BIRD learn nothing from a neighbour that has not yet sent
/// an IHU (txcost stays infinite), so the daemon-shaped frame always
/// includes one.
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

fn babel_session(r: &mut DefaultRouter, local: IpAddr) -> lr_router::SessionHandle {
    let h = r.add_session(SessionConfig::babel(local)).unwrap();
    r.start_session(h).unwrap();
    h
}

#[test]
fn babel_reachable_excludes_the_learning_session() {
    let mut r = DefaultRouter::new();
    let a = babel_session(&mut r, IpAddr::V4([127, 10, 0, 2]));
    let b = babel_session(&mut r, IpAddr::V4([127, 20, 0, 2]));
    // Session A learns 10.99.1.0/24 from origin 8.8.8.8.
    r.feed_input(a, &peer_frame([8, 8, 8, 8, 0, 0, 0, 1], [10, 99, 1], 7, 96))
        .unwrap();
    // Session B learns 10.99.2.0/24 from origin 9.9.9.9.
    r.feed_input(b, &peer_frame([9, 9, 9, 9, 0, 0, 0, 2], [10, 99, 2], 3, 96))
        .unwrap();

    let from_a = r.babel_reachable(a);
    assert_eq!(from_a.len(), 1, "A re-advertises only B's route");
    assert_eq!(
        from_a[0].key.destination,
        Prefix::new_v4([10, 99, 2, 0], 24)
    );
    assert_eq!(from_a[0].key.router_id, [9, 9, 9, 9, 0, 0, 0, 2]);
    assert_eq!(from_a[0].seqno, 3, "the origin's seqno is preserved");

    let from_b = r.babel_reachable(b);
    assert_eq!(from_b.len(), 1, "B re-advertises only A's route");
    assert_eq!(
        from_b[0].key.destination,
        Prefix::new_v4([10, 99, 1, 0], 24)
    );
    assert_eq!(from_b[0].key.router_id, [8, 8, 8, 8, 0, 0, 0, 1]);

    // Both routes are in Loc-RIB (the merged view).
    assert_eq!(
        r.rib_snapshot()
            .iter()
            .filter(|rt| rt.protocol == Protocol::Babel)
            .count(),
        2
    );
}

#[test]
fn babel_reachable_dedups_by_source_claim_lowest_metric() {
    let mut r = DefaultRouter::new();
    let a = babel_session(&mut r, IpAddr::V4([127, 10, 0, 2]));
    let b = babel_session(&mut r, IpAddr::V4([127, 20, 0, 2]));
    let c = babel_session(&mut r, IpAddr::V4([127, 30, 0, 2]));
    // A and B both learn the same claim from the same origin, A cheaper.
    r.feed_input(a, &peer_frame([8, 8, 8, 8, 0, 0, 0, 1], [10, 99, 1], 7, 96))
        .unwrap();
    r.feed_input(
        b,
        &peer_frame([8, 8, 8, 8, 0, 0, 0, 1], [10, 99, 1], 7, 150),
    )
    .unwrap();
    let from_c = r.babel_reachable(c);
    assert_eq!(from_c.len(), 1);
    // The learned metric folds in the reception-side link cost (advertised
    // + txcost 96 from the IHU): 96 + 96 = 192 via A, 150 + 96 = 246 via
    // B — the cheaper claim wins.
    assert_eq!(from_c[0].metric, 192, "the cheaper claim wins");
}

#[test]
fn babel_flush_session_withdraws_its_routes() {
    let mut r = DefaultRouter::new();
    let a = babel_session(&mut r, IpAddr::V4([127, 10, 0, 2]));
    let b = babel_session(&mut r, IpAddr::V4([127, 20, 0, 2]));
    r.feed_input(a, &peer_frame([8, 8, 8, 8, 0, 0, 0, 1], [10, 99, 1], 7, 96))
        .unwrap();
    r.feed_input(b, &peer_frame([9, 9, 9, 9, 0, 0, 0, 2], [10, 99, 2], 3, 96))
        .unwrap();
    assert_eq!(
        r.rib_snapshot()
            .iter()
            .filter(|rt| rt.protocol == Protocol::Babel)
            .count(),
        2
    );

    // The link behind A goes down: A's learned route leaves the RIB...
    r.babel_flush_session(a);
    let babel_routes: Vec<_> = r
        .rib_snapshot()
        .iter()
        .filter(|rt| rt.protocol == Protocol::Babel)
        .map(|rt| rt.key.prefix)
        .collect();
    assert_eq!(babel_routes, [Prefix::new_v4([10, 99, 2, 0], 24)]);

    // ...and with it the re-advertisement of A's route toward B.
    assert!(r.babel_reachable(b).is_empty());
    // The session itself survives (the link may come back).
    let _ = r.session_summaries(); // must not panic for the flushed session
}

#[test]
fn babel_flush_session_on_unknown_handle_is_a_noop() {
    let mut r = DefaultRouter::new();
    r.babel_flush_session(lr_router::SessionHandle(999));
}

/// One full BABEL-RTT exchange over the router's feed path: our Hello
/// timestamp, the peer's timestamped Hello, and the peer's IHU echoing
/// our pair. The transport's 32-bit microsecond clock is the same one
/// the daemon draws outgoing timestamps from.
#[test]
fn feed_input_at_drives_the_rtt_measurement() {
    let mut r = DefaultRouter::new();
    let a = babel_session(&mut r, IpAddr::V4([127, 10, 0, 2]));

    // Our clock says we sent our Hello at 100_000 us.
    let our_hello_ts = 100_000u32;
    // The peer received it at peer-time 5_002_000, and sent its own
    // timestamped Hello at peer-time 5_003_000, which reaches us at
    // our-time 104_500 (d1=2ms, remote_wait=1ms, d2=1.5ms → RTT 3.5ms).
    let mut frame = lr_babel::BabelFrame::empty();
    frame.body.push(Tlv::new(
        TlvType::Hello,
        Hello::new(1, 100).with_timestamp(5_003_000).encode(),
    ));
    let wire = lr_babel::BabelCodec::new().encode_vec(&frame).unwrap();
    r.feed_input_at(a, &wire, 104, 104_500).unwrap();

    // The peer's IHU echoes (our 100_000, its 5_002_000).
    let mut ihu = lr_babel::BabelFrame::empty();
    ihu.body.push(Tlv::new(
        TlvType::Ihu,
        Ihu::new(96, 300)
            .with_timestamp_echo(our_hello_ts, 5_002_000)
            .encode(),
    ));
    let wire = lr_babel::BabelCodec::new().encode_vec(&ihu).unwrap();
    r.feed_input_at(a, &wire, 110, 110_000).unwrap();

    // First sample doubles (conservative start): 2 × 3.5 ms.
    assert_eq!(r.babel_rtt_us(a, 110), Some(7_000));
    // An unknown session reports nothing.
    assert_eq!(r.babel_rtt_us(lr_router::SessionHandle(999), 110), None);
}

/// RFC 8966 §3.2.5 at the router level: routes vanish from the Loc-RIB
/// once their re-announcement hold time lapses, and a neighbour that
/// stops its Hellos loses everything it taught us.
#[test]
fn babel_gc_expires_stale_routes() {
    let mut r = DefaultRouter::new();
    let a = babel_session(&mut r, IpAddr::V4([127, 10, 0, 2]));
    // Peer announces 10.99.1.0/24 with a 3 s update interval at t=1 s
    // (hold 30 s — the 30 s floor applies since 6 × 3s = 18s < 30s),
    // and Hellos with a 60 s interval — a live neighbour whose route
    // times out, isolating §3.2.5 from the neighbour-death retraction.
    let mut frame = lr_babel::BabelFrame::empty();
    frame
        .body
        .push(Tlv::new(TlvType::Hello, Hello::new(1, 600).encode()));
    frame
        .body
        .push(Tlv::new(TlvType::Ihu, Ihu::new(96, 300).encode()));
    frame.body.push(Tlv::new(
        TlvType::RouterId,
        RouterIdTlv {
            id: [8, 8, 8, 8, 0, 0, 0, 1],
        }
        .encode()
        .to_vec(),
    ));
    frame.body.push(Tlv::new(
        TlvType::Update,
        Update {
            ae: 1,
            flags: 0,
            prefix_len: 24,
            omitted: 0,
            interval_cs: 300,
            seqno: 7,
            metric: 96,
            prefix: vec![10, 99, 1],
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        }
        .encode(),
    ));
    let wire = lr_babel::BabelCodec::new().encode_vec(&frame).unwrap();
    r.feed_input_at(a, &wire, 1_000, 1_000_000).unwrap();
    assert_eq!(
        r.rib_snapshot()
            .iter()
            .filter(|rt| rt.protocol == Protocol::Babel)
            .count(),
        1
    );

    // Half-way through the hold: nothing expires.
    r.babel_gc(1_000 + 15_000);
    assert_eq!(
        r.rib_snapshot()
            .iter()
            .filter(|rt| rt.protocol == Protocol::Babel)
            .count(),
        1
    );

    // Past the deadline (30 s hold): the route is gone.
    r.babel_gc(1_000 + 30_001);
    assert_eq!(
        r.rib_snapshot()
            .iter()
            .filter(|rt| rt.protocol == Protocol::Babel)
            .count(),
        0
    );
    assert!(r.babel_reachable(a).is_empty());
}

/// A neighbour that stops sending Hellos does NOT lose its routes
/// immediately — the routes survive until their own re-announcement
/// hold time lapses. This matches babeld's behaviour: babeld does not
/// have a "neighbour death → drop all routes" path; it relies on each
/// route's own hold timer (6× the Update interval, 30 s minimum) and
/// the neighbour's retraction Updates.
///
/// The previous implementation dropped all routes on neighbour death
/// (4× the Hello interval = 4 s for a 1 s Hello), which caused flaky
/// route withdrawal on tunnel interfaces where a 4 s Hello gap is
/// common (latency spikes, packet reordering). The fix: let
/// `routes.expire(now_ms)` handle it — the routes expire within 30 s,
/// which is fast enough for production and avoids the flap.
#[test]
fn babel_gc_keeps_routes_past_neighbour_death_until_hold_expires() {
    let mut r = DefaultRouter::new();
    let a = babel_session(&mut r, IpAddr::V4([127, 10, 0, 2]));
    // One announcement at t=1 s with a 3 s update interval (hold 30 s
    // — the 30 s floor applies) and a 1 s Hello interval.
    r.feed_input(
        a,
        &peer_frame([8, 8, 8, 8, 0, 0, 0, 1], [10, 99, 1], 7, 300),
    )
    .unwrap();
    let mut hello = lr_babel::BabelFrame::empty();
    hello
        .body
        .push(Tlv::new(TlvType::Hello, Hello::new(1, 100).encode()));
    let wire = lr_babel::BabelCodec::new().encode_vec(&hello).unwrap();
    r.feed_input_at(a, &wire, 1_000, 1_000_000).unwrap();
    assert_eq!(
        r.rib_snapshot()
            .iter()
            .filter(|rt| rt.protocol == Protocol::Babel)
            .count(),
        1
    );

    // t = 6 s: five Hello intervals of silence — past the 4× Hello
    // liveness bound, but the route's own 30 s hold has not lapsed.
    // The route STAYS — no flap on brief neighbour blips.
    r.babel_gc(6_000);
    assert_eq!(
        r.rib_snapshot()
            .iter()
            .filter(|rt| rt.protocol == Protocol::Babel)
            .count(),
        1,
        "the route survives a brief neighbour blip (no flap)"
    );

    // t = 35 s: past the route's 30 s hold. Now the route expires.
    r.babel_gc(35_000);
    assert_eq!(
        r.rib_snapshot()
            .iter()
            .filter(|rt| rt.protocol == Protocol::Babel)
            .count(),
        0,
        "the route expires after its own hold time"
    );
}

/// `babel_gc` must propagate an install-only delta: when the expiry
/// sweep recomputes a neighbour's link cost (the RTT penalty decays
/// once the measurement aged past its 180 s validity window) and that
/// *improves* a retained route's metric, the Loc-RIB must see the new
/// metric. `diff` consumes the published set as it computes the
/// delta, so dropping an install-only delta would leave the Loc-RIB
/// permanently behind the runtime's view.
#[test]
fn babel_gc_propagates_install_only_deltas() {
    let mut r = DefaultRouter::new();
    let a = babel_session(&mut r, IpAddr::V4([127, 10, 0, 2]));
    // Enable the RTT cost ramp: min 10 ms, max 120 ms, penalty 96.
    r.set_babel_link_cost_params(a, 10_000, 120_000, 96);

    // The peer's timestamped Hello at t = 1 s: our clock sent our own
    // Hello at 100_000 us; the arrival at 400_000 us measures an RTT
    // of (400_000 - 100_000) - (5_003_000 - 5_002_000) = 299 ms —
    // beyond the 120 ms max, so the smoothed first sample (doubled)
    // sits past the ramp ceiling and the penalty pins at 96.
    let mut hello = lr_babel::BabelFrame::empty();
    hello.body.push(Tlv::new(
        TlvType::Hello,
        Hello::new(1, 1200).with_timestamp(5_003_000).encode(),
    ));
    let wire = lr_babel::BabelCodec::new().encode_vec(&hello).unwrap();
    r.feed_input_at(a, &wire, 1_000, 400_000).unwrap();

    // The peer's IHU echoes (our 100_000, its receive 5_002_000) and
    // announces 10.99.1.0/24: advertised 96, txcost 96, RTT penalty
    // 96 — the installed metric is 96 + 96 + 96 = 288. The 12 s
    // Hello interval and the 65535 cs update interval keep the route
    // hold (6 × 655 s) far past the RTT validity window.
    let mut ihu = lr_babel::BabelFrame::empty();
    ihu.body.push(Tlv::new(
        TlvType::Ihu,
        Ihu::new(96, 300)
            .with_timestamp_echo(100_000, 5_002_000)
            .encode(),
    ));
    ihu.body.push(Tlv::new(
        TlvType::RouterId,
        RouterIdTlv {
            id: [8, 8, 8, 8, 0, 0, 0, 1],
        }
        .encode()
        .to_vec(),
    ));
    ihu.body.push(Tlv::new(
        TlvType::Update,
        Update {
            ae: 1,
            flags: 0,
            prefix_len: 24,
            omitted: 0,
            interval_cs: 65535,
            seqno: 7,
            metric: 96,
            prefix: vec![10, 99, 1],
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        }
        .encode(),
    ));
    let wire = lr_babel::BabelCodec::new().encode_vec(&ihu).unwrap();
    r.feed_input_at(a, &wire, 1_000, 400_000).unwrap();
    let metric_of = |r: &DefaultRouter| {
        r.rib_snapshot()
            .iter()
            .find(|rt| rt.protocol == Protocol::Babel)
            .map(|rt| rt.preference.metric)
            .unwrap_or(0)
    };
    assert_eq!(metric_of(&r), 288, "advert 96 + txcost 96 + RTT penalty 96");

    // t = 250 s: every Hello slot has expired (rxcost INFINITY), the
    // RTT measurement aged out (180 s), the route is still inside its
    // hold — the sweep takes the recovered-neighbour branch, recomputes
    // the cost with the penalty gone, and `diff` produces an
    // install-only delta: metric 96 + 96 = 192.
    r.babel_gc(250_000);
    assert_eq!(
        metric_of(&r),
        192,
        "the improved metric must reach the Loc-RIB (install-only delta)"
    );
}
