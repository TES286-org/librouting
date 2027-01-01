use super::*;

#[cfg(feature = "keyed-auth")]
use crate::keyed_auth::{BfdKeyedAuth, KeyedAuthAlgorithm};

fn cfg_100ms() -> BfdConfig {
    BfdConfig {
        detect_mult: 3,
        desired_min_tx_interval: 100_000,
        required_min_rx_interval: 100_000,
        required_min_echo_interval: 0,
        role: SessionRole::Active,
        auth_key: None,
    }
}

fn make_session() -> BfdSession {
    let mut s = BfdSession::new(cfg_100ms(), 0x11111111);
    let _ = s.start(Instant(0));
    s
}

fn make_packet(state: State, my_disc: u32, your_disc: u32) -> BfdPacket {
    BfdPacket {
        diag: Diagnostic::None,
        state,
        flags: PacketFlags::empty(),
        detect_mult: 3,
        my_discriminator: my_disc,
        your_discriminator: your_disc,
        desired_min_tx_interval: 100_000,
        required_min_rx_interval: 100_000,
        required_min_echo_interval: 0,
        auth: None,
    }
}

fn encode_packet(p: &BfdPacket) -> Vec<u8> {
    let mut buf = [0u8; 64];
    let mut w = WriteBuf::new(&mut buf);
    let codec = BfdCodec::new();
    let n = codec.encode(p, &mut w).unwrap();
    buf[..n].to_vec()
}

fn decode_first(bytes: &[u8]) -> BfdPacket {
    let mut codec = BfdCodec::new();
    let mut r = ReadBuf::new(bytes);
    codec.decode(&mut r).unwrap().unwrap()
}

#[test]
fn session_starts_down() {
    let mut s = make_session();
    assert_eq!(s.state(), State::Down);
    // Active role: an initial packet was queued with State=Down
    // and your_disc=0 (section 6.1).
    let out = s.drain_outgoing();
    assert_eq!(out.len(), BfdPacket::MIN_LEN);
    let p = decode_first(&out);
    assert_eq!(p.state, State::Down);
    assert_eq!(p.my_discriminator, 0x11111111);
    assert_eq!(p.your_discriminator, 0);
    // Not Up yet: advertised tx interval is floored at one second.
    assert_eq!(p.desired_min_tx_interval, 1_000_000);
    assert_eq!(p.detect_mult, 3);
}

#[test]
fn down_to_init_on_peer_down() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p = make_packet(State::Down, 0x22222222, 0);
    let evs = s.feed_bytes(Instant(10), &encode_packet(&p));
    assert!(evs.iter().any(|e| matches!(
        e,
        BfdSessionEvent::StateChanged {
            to: State::Init,
            ..
        }
    )));
    assert_eq!(s.state(), State::Init);
    assert_eq!(s.remote_discriminator(), 0x22222222);
    // The state change triggers an immediate packet (section 6.8.7).
    let out = s.drain_outgoing();
    let p = decode_first(&out);
    assert_eq!(p.state, State::Init);
    assert_eq!(p.your_discriminator, 0x22222222);
}

#[test]
fn init_to_up_on_peer_up() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p1 = make_packet(State::Down, 0x22222222, 0);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p1));
    assert_eq!(s.state(), State::Init);
    let _ = s.drain_outgoing();
    let p2 = make_packet(State::Up, 0x22222222, 0x11111111);
    let evs = s.feed_bytes(Instant(20), &encode_packet(&p2));
    assert!(evs
        .iter()
        .any(|e| matches!(e, BfdSessionEvent::StateChanged { to: State::Up, .. })));
    assert!(s.is_up());
}

/// RFC 5880 section 6.8.6: Down + received Init -> **Up** (not Init). With
/// the historical bug both peers stuck in Init forever.
#[test]
fn down_plus_init_goes_straight_up() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p = make_packet(State::Init, 0x22222222, 0x11111111);
    let evs = s.feed_bytes(Instant(10), &encode_packet(&p));
    assert!(evs
        .iter()
        .any(|e| matches!(e, BfdSessionEvent::StateChanged { to: State::Up, .. })));
    assert_eq!(s.state(), State::Up);
}

/// RFC 5880 section 6.8.6: Init + received Init -> Up.
#[test]
fn init_plus_init_goes_up() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p1 = make_packet(State::Down, 0x22222222, 0);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p1));
    assert_eq!(s.state(), State::Init);
    let _ = s.drain_outgoing();
    let p2 = make_packet(State::Init, 0x22222222, 0x11111111);
    let evs = s.feed_bytes(Instant(20), &encode_packet(&p2));
    assert!(evs
        .iter()
        .any(|e| matches!(e, BfdSessionEvent::StateChanged { to: State::Up, .. })));
    assert_eq!(s.state(), State::Up);
}

/// The full two-session handshake: two Active sessions exchange
/// their generated packets and both reach Up without any manual
/// priming - the regression test for the Init deadlock.
#[test]
fn two_sessions_reach_up_together() {
    let mut a = BfdSession::new(cfg_100ms(), 0x11111111);
    let mut b = BfdSession::new(cfg_100ms(), 0x22222222);
    let _ = a.start(Instant(0));
    let _ = b.start(Instant(0));
    let mut t = 0u64;
    for _ in 0..10 {
        // Deliver each side's output to the other, plus timer ticks.
        let out_a = a.drain_outgoing();
        if !out_a.is_empty() {
            let _ = b.feed_bytes(Instant(t), &out_a);
        }
        let out_b = b.drain_outgoing();
        if !out_b.is_empty() {
            let _ = a.feed_bytes(Instant(t), &out_b);
        }
        if a.is_up() && b.is_up() {
            break;
        }
        t += 5;
        let _ = a.tick(Instant(t));
        let _ = b.tick(Instant(t));
    }
    assert!(a.is_up(), "A stuck in {}", a.state());
    assert!(b.is_up(), "B stuck in {}", b.state());
}

/// Two live sessions keep exchanging packets and STAY Up: the
/// detection timer must be replaced (not stacked) on every
/// received packet, or the entries armed during the handshake
/// fire one detection time in and tear the healthy session down.
#[test]
fn two_sessions_stay_up() {
    let mut a = BfdSession::new(cfg_100ms(), 0x11111111);
    let mut b = BfdSession::new(cfg_100ms(), 0x22222222);
    let _ = a.start(Instant(0));
    let _ = b.start(Instant(0));
    // Drive 3 seconds at 10 ms resolution (10x the detection time).
    let mut t = 0u64;
    while t < 3000 {
        t += 10;
        let _ = a.tick(Instant(t));
        let _ = b.tick(Instant(t));
        let out_a = a.drain_outgoing();
        if !out_a.is_empty() {
            let evs = b.feed_bytes(Instant(t), &out_a);
            assert!(
                !evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)),
                "B timed out at t={t}ms while A was alive"
            );
        }
        let out_b = b.drain_outgoing();
        if !out_b.is_empty() {
            let evs = a.feed_bytes(Instant(t), &out_b);
            assert!(
                !evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)),
                "A timed out at t={t}ms while B was alive"
            );
        }
    }
    assert!(
        a.is_up(),
        "A ended in {} after 3s of live exchange",
        a.state()
    );
    assert!(
        b.is_up(),
        "B ended in {} after 3s of live exchange",
        b.state()
    );
}

#[test]
fn timeout_brings_session_down() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p = make_packet(State::Down, 0x22222222, 0);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p));
    assert_eq!(s.state(), State::Init);
    // Detection time = 3 x max(100ms local rx, 100ms peer tx)
    // = 300ms; the packet arrived at t=10.
    assert_eq!(s.detection_time_us(), 300_000);
    let evs = s.tick(Instant(320));
    assert!(evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)));
    assert!(evs.iter().any(|e| matches!(
        e,
        BfdSessionEvent::StateChanged {
            from: State::Init,
            to: State::Down,
            ..
        }
    )));
    assert_eq!(s.state(), State::Down);
    assert_eq!(s.local_diag(), Diagnostic::CtrlExpired);
}

/// section 6.8.4: the detection timer is anchored to the packet's arrival
/// time - the `now` the caller passes to `feed_bytes`. A regression
/// that armed the timer off a stale `now` (the daemon's mio loop
/// computed `now` before `poll` and passed it to `drain_rx_socket`
/// after) would surface here: the deadline would be `stale_now +
/// detect_ms`, not `arrival_now + detect_ms`, so a tick at
/// `arrival_now + detect_ms` would still see the timer pending
/// instead of firing. The daemon loop's fix recomputes `now` after
/// the poll; this test pins the session-level contract the fix
/// relies on.
#[test]
fn detection_timer_anchors_to_arrival_time() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p = make_packet(State::Down, 0x22222222, 0);
    let arrival = Instant(1_000);
    let _ = s.feed_bytes(arrival, &encode_packet(&p));
    // The state change (Down -> Init) fires an immediate TX (the
    // section 6.8.7 "transmit when contents differ" SHOULD), which arms
    // the TX timer with a 0 ms delay - `next_deadline` returns the
    // TX timer's `arrival`, not the DETECT timer's. Drain that
    // immediate TX by ticking one ms past it; the next deadline is
    // then the DETECT timer alone.
    let _ = s.tick(Instant(arrival.0 + 1));
    let _ = s.drain_outgoing();
    // Detection time = 3 x max(100ms, 100ms) = 300 ms. The packet
    // arrived at t=1000; the DETECT timer fires at t=1300.
    let detect_ms = (s.detection_time_us() / 1000).max(1);
    assert_eq!(detect_ms, 300);
    let deadline = s.next_deadline().expect("DETECT timer armed");
    assert_eq!(
        deadline,
        Instant(arrival.0 + detect_ms),
        "detection timer fires at arrival + detect_ms"
    );
    // A tick one ms before the deadline must NOT fire the timer.
    let evs = s.tick(Instant(arrival.0 + detect_ms - 1));
    assert!(
        !evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)),
        "no timeout one ms before the deadline"
    );
    // A tick at `arrival + detect_ms` fires it.
    let evs = s.tick(Instant(arrival.0 + detect_ms));
    assert!(
        evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)),
        "timeout fires at arrival + detect_ms"
    );
    // Re-arm with a later arrival time and verify the deadline moved.
    // The session is now Down (the timeout transitioned it); feed a
    // fresh Down packet to re-arm the detection timer at a new
    // arrival instant.
    let _ = s.drain_outgoing();
    let p2 = make_packet(State::Down, 0x22222222, 0);
    let arrival2 = Instant(5_000);
    let _ = s.feed_bytes(arrival2, &encode_packet(&p2));
    // Drain the immediate TX again.
    let _ = s.tick(Instant(arrival2.0 + 1));
    let _ = s.drain_outgoing();
    let deadline2 = s.next_deadline().expect("DETECT re-armed");
    assert_eq!(
        deadline2,
        Instant(arrival2.0 + detect_ms),
        "re-arm moves the deadline to the new arrival + detect_ms"
    );
}

/// section 6.8.4: the detection time uses the PEER's detect multiplier,
/// not a negotiated minimum of the two.
#[test]
fn detection_time_uses_peer_detect_mult() {
    let mut s = make_session(); // local detect_mult = 3
    let _ = s.drain_outgoing();
    let mut p = make_packet(State::Down, 0x22222222, 0);
    p.detect_mult = 5; // peer advertises 5
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p));
    // 5 x max(100ms, 100ms) = 500ms.
    assert_eq!(s.detection_time_us(), 500_000);
}

/// section 6.8.7: our transmit interval is max(our desired, peer's
/// required rx) - the slower system dictates the rate. While not
/// Up the one-second idle floor (section 6.8.3) dominates.
#[test]
fn tx_interval_follows_peer_required_rx() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    // Down + Init -> Up directly.
    let mut p = make_packet(State::Init, 0x22222222, 0x11111111);
    p.required_min_rx_interval = 250_000; // peer wants <= 250ms
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p));
    assert!(s.is_up());
    assert_eq!(s.tx_interval_us(), 250_000);
    // Still Init (not Up): the idle floor wins even against a
    // peer asking for a faster rate.
    let mut s2 = make_session();
    let _ = s2.drain_outgoing();
    let mut p2 = make_packet(State::Down, 0x22222222, 0);
    p2.required_min_rx_interval = 250_000;
    let _ = s2.feed_bytes(Instant(10), &encode_packet(&p2));
    assert_eq!(s2.state(), State::Init);
    assert_eq!(s2.tx_interval_us(), 1_000_000);
}

/// section 6.8.7: transmitted intervals are jittered by 0-25% (75-90%
/// when the local detect multiplier is 1).
#[test]
fn tx_jitter_within_bounds() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    // Down + Init -> Up directly.
    let p = make_packet(State::Init, 0x22222222, 0x11111111);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p));
    assert!(s.is_up());
    // Negotiated interval 100ms; observe timer deadlines across
    // many re-arms: every interval must fall in [75ms, 100ms].
    let mut t = 10u64;
    for _ in 0..200 {
        t += 1;
        let _ = s.tick(Instant(t));
        let out = s.drain_outgoing();
        if out.is_empty() {
            continue;
        }
        // A packet was sent at t; the next fire is within
        // [75, 100] ms of t.
        for probe in 74..=101 {
            let evs = s.tick(Instant(t + probe));
            if evs
                .iter()
                .any(|e| matches!(e, BfdSessionEvent::OutboundQueued))
            {
                assert!(probe >= 75, "fired after {}ms (< 75ms)", probe);
                assert!(probe <= 100, "fired after {}ms (> 100ms)", probe);
                t += probe;
                let _ = s.drain_outgoing();
                break;
            }
        }
    }
}

#[test]
fn timeout_only_from_init_or_up() {
    // A session that is merely Down (never heard from the peer)
    // must not emit Timeout on detect-timer expiry.
    let mut s = make_session();
    let _ = s.drain_outgoing();
    // No peer packet: detect timer never armed by receipt.
    let evs = s.tick(Instant(10_000));
    assert!(!evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)));
}

#[test]
fn received_admin_down_takes_us_down() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p1 = make_packet(State::Down, 0x22222222, 0);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p1));
    let p2 = make_packet(State::Up, 0x22222222, 0x11111111);
    let _ = s.feed_bytes(Instant(20), &encode_packet(&p2));
    assert!(s.is_up());
    let p3 = make_packet(State::AdminDown, 0x22222222, 0x11111111);
    let evs = s.feed_bytes(Instant(30), &encode_packet(&p3));
    assert!(evs.iter().any(|e| matches!(
        e,
        BfdSessionEvent::StateChanged {
            to: State::Down,
            ..
        }
    )));
    assert_eq!(s.state(), State::Down);
    assert_eq!(s.local_diag(), Diagnostic::NeighborSignaled);
}

#[test]
fn up_to_down_on_peer_down_sets_diag() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p1 = make_packet(State::Down, 0x22222222, 0);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p1));
    let p2 = make_packet(State::Up, 0x22222222, 0x11111111);
    let _ = s.feed_bytes(Instant(20), &encode_packet(&p2));
    assert!(s.is_up());
    let p3 = make_packet(State::Down, 0x22222222, 0x11111111);
    let _ = s.feed_bytes(Instant(30), &encode_packet(&p3));
    assert_eq!(s.state(), State::Down);
    assert_eq!(s.local_diag(), Diagnostic::NeighborSignaled);
}

/// section 6.8.6 MUST-discard: zero My Discriminator.
#[test]
fn discards_zero_my_discriminator() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p = make_packet(State::Down, 0, 0);
    assert!(s.feed_bytes(Instant(10), &encode_packet(&p)).is_empty());
    assert_eq!(s.state(), State::Down);
    assert_eq!(s.remote_discriminator(), 0);
}

/// section 6.8.6 MUST-discard: your_disc=0 with a state above Down.
#[test]
fn discards_discovery_packet_in_non_down_state() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p = make_packet(State::Up, 0x22222222, 0);
    assert!(s.feed_bytes(Instant(10), &encode_packet(&p)).is_empty());
    assert_eq!(s.state(), State::Down);
}

/// section 6.8.6 MUST-discard: zero detect multiplier. The wire encoder
/// clamps detect_mult, so the invalid value is injected directly.
#[test]
fn discards_zero_detect_mult() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p = make_packet(State::Down, 0x22222222, 0);
    let mut bytes = encode_packet(&p);
    bytes[2] = 0; // Detect Mult = 0
    assert!(s.feed_bytes(Instant(10), &bytes).is_empty());
}

/// section 6.5: Poll and Final MUST NOT both be set; section 6.8.6: M bit set.
#[test]
fn discards_invalid_flag_combinations() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let mut p = make_packet(State::Down, 0x22222222, 0);
    p.flags = PacketFlags::POLL | PacketFlags::FINAL;
    assert!(s.feed_bytes(Instant(10), &encode_packet(&p)).is_empty());
    // The M bit: the encoder clears it on transmit (RFC 5880
    // section 4.1, MUST be zero), so the discard is exercised by
    // setting the wire bit directly - the shape a non-conformant or
    // future multipoint speaker would actually send.
    let mut p = make_packet(State::Down, 0x22222222, 0);
    let mut wire = encode_packet(&p);
    wire[1] |= PacketFlags::MULTIPOINT.bits();
    assert!(s.feed_bytes(Instant(10), &wire).is_empty());
}

/// section 6.8.7: receiving a Poll triggers an immediate Final response,
/// independent of the periodic transmit timer. The state change
/// also queues an announcement packet, so the Final may be the
/// second packet in the drain.
#[test]
fn poll_gets_immediate_final_response() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p1 = make_packet(State::Down, 0x22222222, 0);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p1));
    let _ = s.drain_outgoing();
    let mut p2 = make_packet(State::Init, 0x22222222, 0x11111111);
    p2.flags = PacketFlags::POLL;
    let evs = s.feed_bytes(Instant(20), &encode_packet(&p2));
    assert!(evs
        .iter()
        .any(|e| matches!(e, BfdSessionEvent::OutboundQueued)));
    let out = s.drain_outgoing();
    let mut codec = BfdCodec::new();
    let mut r = ReadBuf::new(&out);
    let mut saw_final = false;
    while let Ok(Some(pkt)) = codec.decode(&mut r) {
        if pkt.flags.contains(PacketFlags::FINAL) {
            saw_final = true;
            assert!(!pkt.flags.contains(PacketFlags::POLL));
        }
    }
    assert!(saw_final, "no Final response in {} bytes", out.len());
}

/// RFC 5880 section 6.5 and section 6.8.7: crossing Polls each receive a Final.
#[test]
fn simultaneous_timer_polls_complete_on_both_peers() {
    let mut a = BfdSession::new(cfg_100ms(), 1);
    let mut b = BfdSession::new(cfg_100ms(), 2);
    a.start(Instant(0));
    b.start(Instant(0));
    for t in 0..3 {
        let from_a = a.drain_outgoing();
        let from_b = b.drain_outgoing();
        a.feed_bytes(Instant(t), &from_b);
        b.feed_bytes(Instant(t), &from_a);
    }
    assert!(a.is_up() && b.is_up());

    a.update_timers(Instant(10), 200_000, 100_000, a.config().detect_mult);
    b.update_timers(Instant(10), 300_000, 100_000, b.config().detect_mult);
    a.tick(Instant(120));
    b.tick(Instant(120));
    let poll_a = a.drain_outgoing();
    let poll_b = b.drain_outgoing();
    a.feed_bytes(Instant(121), &poll_b);
    b.feed_bytes(Instant(121), &poll_a);
    assert!(a.poll_active() && b.poll_active());

    let final_a = a.drain_outgoing();
    let final_b = b.drain_outgoing();
    assert_eq!(decode_first(&final_a).flags, PacketFlags::FINAL);
    assert_eq!(decode_first(&final_b).flags, PacketFlags::FINAL);
    a.feed_bytes(Instant(122), &final_b);
    b.feed_bytes(Instant(122), &final_a);
    assert!(!a.poll_active() && !b.poll_active());
    assert_eq!(a.tx_interval_us(), 200_000);
    assert_eq!(b.tx_interval_us(), 300_000);
}

/// section 6.8.3 + section 6.5: an increased tx interval while Up is advertised
/// immediately on the periodic (Poll-flagged) packets but takes
/// effect only after the peer's Final.
#[test]
fn interval_increase_waits_for_final() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p1 = make_packet(State::Init, 0x22222222, 0x11111111);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p1));
    assert!(s.is_up());
    assert_eq!(s.tx_interval_us(), 100_000);
    let _ = s.drain_outgoing(); // the Up announcement
    let _ = s.update_timers(Instant(25), 300_000, 100_000, s.config().detect_mult);
    assert!(s.poll_active());
    // The running cadence is still the old one.
    assert_eq!(s.tx_interval_us(), 100_000);
    // The next periodic packet carries P and the NEW value.
    let mut sent = None;
    for step in 0..300u64 {
        let evs = s.tick(Instant(26 + step));
        let out = s.drain_outgoing();
        if !out.is_empty() {
            sent = Some(out);
            break;
        }
        assert!(
            !evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)),
            "session timed out before the poll packet"
        );
    }
    let sent = sent.expect("poll packet transmitted");
    let poll_pkt = decode_first(&sent);
    assert!(poll_pkt.flags.contains(PacketFlags::POLL));
    assert_eq!(poll_pkt.desired_min_tx_interval, 300_000);
    // The peer's Final applies the pending value.
    let mut fin = make_packet(State::Up, 0x22222222, 0x11111111);
    fin.flags = PacketFlags::FINAL;
    let _ = s.feed_bytes(Instant(500), &encode_packet(&fin));
    assert!(!s.poll_active());
    assert_eq!(s.tx_interval_us(), 300_000);
}

/// section 6.8.3: a decreased tx interval applies immediately (no wait
/// for Final) - but never faster than the peer's advertised
/// required rx interval allows.
#[test]
fn interval_decrease_applies_immediately() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p1 = make_packet(State::Init, 0x22222222, 0x11111111);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p1));
    assert!(s.is_up());
    let _ = s.update_timers(Instant(25), 50_000, 40_000, s.config().detect_mult);
    // The peer still advertises required rx = 100ms, so the
    // effective interval stays peer-limited.
    assert_eq!(s.tx_interval_us(), 100_000);
    // Once the peer advertises a smaller required rx, our faster
    // desired tx takes over.
    let mut p2 = make_packet(State::Up, 0x22222222, 0x11111111);
    p2.required_min_rx_interval = 30_000;
    let _ = s.feed_bytes(Instant(30), &encode_packet(&p2));
    assert_eq!(s.tx_interval_us(), 50_000);
}

/// section 6.8.3: while not Up the desired tx interval is floored at one
/// second; entering Up drops the floor.
#[test]
fn idle_floor_while_not_up() {
    let mut s = BfdSession::new(cfg_100ms(), 0x11111111);
    let _ = s.start(Instant(0));
    // Down: 1s floor.
    assert_eq!(s.tx_interval_us(), 1_000_000);
    let _ = s.drain_outgoing();
    let p1 = make_packet(State::Down, 0x22222222, 0);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p1));
    let p2 = make_packet(State::Up, 0x22222222, 0x11111111);
    let _ = s.feed_bytes(Instant(20), &encode_packet(&p2));
    assert!(s.is_up());
    // Up: the configured 100ms applies (floored only when not Up).
    assert_eq!(s.tx_interval_us(), 100_000);
}

/// Passive sessions stay quiet until the peer speaks (section 6.8.7).
#[test]
fn passive_waits_for_peer() {
    let mut cfg = cfg_100ms();
    cfg.role = SessionRole::Passive;
    let mut s = BfdSession::new(cfg, 0x11111111);
    let evs = s.start(Instant(0));
    assert!(evs.is_empty());
    assert!(s.drain_outgoing().is_empty());
    // First peer packet unlocks transmission.
    let p = make_packet(State::Down, 0x22222222, 0);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p));
    assert!(!s.drain_outgoing().is_empty());
}

/// section 6.8.6: when the peer enters Demand mode with both sides Up we
/// cease periodic transmission.
#[test]
fn remote_demand_ceases_periodic_tx() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p1 = make_packet(State::Down, 0x22222222, 0);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p1));
    let p2 = make_packet(State::Up, 0x22222222, 0x11111111);
    let _ = s.feed_bytes(Instant(20), &encode_packet(&p2));
    assert!(s.is_up());
    assert!(s.tx_allowed());
    let mut p3 = make_packet(State::Up, 0x22222222, 0x11111111);
    p3.flags = PacketFlags::DEMAND;
    let _ = s.feed_bytes(Instant(30), &encode_packet(&p3));
    assert!(!s.tx_allowed());
}

/// Simple Password authentication (section 4.2, section 6.7.2): matching key
/// and password accepted; mismatch discarded with AuthFailed.
#[test]
fn simple_password_auth() {
    let mut cfg = cfg_100ms();
    cfg.auth_key = Some(crate::auth::AuthKey::simple_password(5, b"secret"));
    let mut s = BfdSession::new(cfg, 0x11111111);
    let _ = s.start(Instant(0));
    let out = s.drain_outgoing();
    let p = decode_first(&out);
    assert!(p.flags.contains(PacketFlags::AUTH));
    assert_eq!(p.auth.as_ref().unwrap().key_id, 5);
    assert_eq!(p.length(), 24 + 3 + 6);

    // Good password: accepted.
    let mut good = make_packet(State::Down, 0x22222222, 0);
    good.flags = PacketFlags::AUTH;
    good.auth = Some(AuthSection::simple_password(b"secret".to_vec(), 5));
    let evs = s.feed_bytes(Instant(10), &encode_packet(&good));
    assert!(!evs.iter().any(|e| matches!(e, BfdSessionEvent::AuthFailed)));
    assert_eq!(s.state(), State::Init);

    // Wrong password: discarded with AuthFailed.
    let mut bad = make_packet(State::Down, 0x22222222, 0);
    bad.flags = PacketFlags::AUTH;
    bad.auth = Some(AuthSection::simple_password(b"wrong".to_vec(), 5));
    let evs = s.feed_bytes(Instant(20), &encode_packet(&bad));
    assert!(evs.iter().any(|e| matches!(e, BfdSessionEvent::AuthFailed)));
    // And an unauthenticated packet while auth is configured:
    let unauth = make_packet(State::Down, 0x22222222, 0);
    let evs = s.feed_bytes(Instant(30), &encode_packet(&unauth));
    assert!(evs.iter().any(|e| matches!(e, BfdSessionEvent::AuthFailed)));
}

#[test]
fn admin_down_discards_packets() {
    // RFC 5880 section 6.8.6 orders the receive procedure MUST-be-followed:
    // the authentication check, the remote-state update and the poll
    // bookkeeping run before the local-AdminDown discard. The packet
    // still dies there - no state transition, no timer bookkeeping -
    // but the remote variables it carried are recorded on the way.
    let mut s = make_session();
    let _ = s.admin_down(Instant(10));
    assert_eq!(s.state(), State::AdminDown);
    let p = make_packet(State::Down, 0x22222222, 0);
    let evs = s.feed_bytes(Instant(11), &encode_packet(&p));
    assert!(evs.is_empty(), "no event leaves the discard");
    assert_eq!(
        s.state(),
        State::AdminDown,
        "the session stays administratively down"
    );
    assert_eq!(s.remote_discriminator(), 0x22222222);
}

/// RFC 5880 section 6.8.16: "BFD Control packets SHOULD be transmitted for
/// at least a Detection Time after transitioning to AdminDown state
/// in order to ensure that the remote system is aware of the state
/// change." The first packet goes out immediately and carries the
/// AdminDown state, the window re-transmits at the idle cadence for
/// the budget's span, and the session goes silent once the budget
/// is spent (section 6.8.18 permits indefinite transmission; the bounded
/// window is the FRR shape).
#[test]
fn admin_down_transmits_the_shutdown_window() {
    let mut s = make_session(); // started, Down
    let _ = s.drain_outgoing(); // drop the initial packet start() queued

    let evs = s.admin_down(Instant(100));
    assert!(
        evs.iter().any(|e| matches!(
            e,
            BfdSessionEvent::StateChanged {
                to: State::AdminDown,
                ..
            }
        )),
        "the shutdown transition is reported"
    );
    // The immediate packet is on the wire carrying AdminDown.
    let first = s.drain_outgoing();
    assert!(!first.is_empty(), "the first AdminDown packet is sent");
    let mut r = lr_core::buf::ReadBuf::new(&first);
    let pkt = BfdCodec::new().decode(&mut r).unwrap().unwrap();
    assert_eq!(pkt.state, State::AdminDown);

    // The window re-transmits at the idle cadence until the budget
    // (at least ADMIN_DOWN_TX_MIN packets: one Detection Time plus
    // the loss margin) is spent, then goes silent.
    let mut sent = 0;
    let mut now = 100u64;
    loop {
        now += 1_000;
        let _ = s.tick(Instant(now));
        let out = s.drain_outgoing();
        if out.is_empty() {
            break;
        }
        sent += 1;
        assert!(sent <= 20, "the AdminDown window must be bounded");
    }
    assert!(sent >= 4, "the window spans a Detection Time (sent {sent})");
    assert!(s.next_deadline().is_none(), "no timer survives the window");
}

/// A session that was never started has no peer to notify - its
/// admin_down stays silent (section 6.8.16: the window exists so the remote
/// system learns of the state change; with no session there is no
/// remote system).
#[test]
fn admin_down_on_an_unstarted_session_transmits_nothing() {
    let mut s = BfdSession::new(cfg_100ms(), 0x11111111);
    let _ = s.admin_down(Instant(10));
    assert_eq!(s.state(), State::AdminDown);
    assert!(s.drain_outgoing().is_empty());
    assert!(s.next_deadline().is_none());
}

/// `admin_down` must reset `started` so the documented "discarded
/// until `start` again" actually works: with the flag left set, a
/// later `start` was a no-op and the session stayed wedged in
/// AdminDown until it was destroyed and rebuilt (section 6.8.16).
#[test]
fn admin_down_then_start_re_arms_the_session() {
    let mut s = make_session(); // started, Down
    let _ = s.drain_outgoing(); // drop the initial packet start() queued
    let _ = s.admin_down(Instant(10));
    assert_eq!(s.state(), State::AdminDown);
    assert!(!s.started_flag());
    // The immediate AdminDown packet went out (section 6.8.16) but no
    // further state was learned from the wire: the peer's packets
    // stay discarded.
    assert!(!s.drain_outgoing().is_empty());
    assert!(
        s.remote_discriminator() == 0,
        "the shutdown window does not learn the peer"
    );

    let evs = s.start(Instant(100));
    // AdminDown -> Down is a transition, and the session arms its
    // initial transmission again (`start` queues the packet into
    // `out_buf` without an OutboundQueued event, section 6.8.7 initial
    // transmit).
    assert!(
        evs.iter().any(|e| matches!(
            e,
            BfdSessionEvent::StateChanged {
                from: State::AdminDown,
                to: State::Down,
                ..
            }
        )),
        "start after admin_down must re-transition to Down"
    );
    assert_eq!(s.state(), State::Down);
    assert!(
        !s.drain_outgoing().is_empty(),
        "start after admin_down must queue the initial control packet"
    );
}

// ---- Keyed-hash authentication (RFC 5880 section 4.3 / section 4.4) ----
//
// The keyed-hash tests exercise the full session path: the outbound
// packet carries the auth section with the digest computed in place,
// the inbound packet is verified against the shared key, and the
// anti-replay state advances through the session's own
// `set_keyed_auth` install.

#[cfg(feature = "keyed-auth")]
fn keyed_md5_auth() -> BfdKeyedAuth {
    BfdKeyedAuth::new(5, KeyedAuthAlgorithm::KeyedMd5, b"shared-secret".to_vec()).unwrap()
}

#[cfg(feature = "keyed-auth")]
fn keyed_sha1_meticulous_auth() -> BfdKeyedAuth {
    BfdKeyedAuth::new(
        3,
        KeyedAuthAlgorithm::MeticulousKeyedSha1,
        b"another-secret".to_vec(),
    )
    .unwrap()
}

/// RFC 5880 section 6.7.3 / section 6.7.4: when keyed-hash auth is installed,
/// the outbound packet carries the A bit and the auth section with the
/// peer-derivable digest (the shared key is never on the wire). The digest on
/// the wire is NOT the key.
#[cfg(feature = "keyed-auth")]
#[test]
fn keyed_md5_signed_outbound_carries_digest_not_key() {
    let mut s = BfdSession::new(cfg_100ms(), 0x11111111);
    s.set_keyed_auth(Some(keyed_md5_auth()));
    let _ = s.start(Instant(0));
    let out = s.drain_outgoing();
    let p = decode_first(&out);
    assert!(p.flags.contains(PacketFlags::AUTH));
    let section = p.auth.as_ref().unwrap();
    assert_eq!(section.auth_type, AuthType::KeyedMd5);
    assert_eq!(section.key_id, 5);
    // 16-byte digest, not the 12-byte shared secret.
    assert_eq!(section.data.len(), 16);
    assert_ne!(&section.data[..], b"shared-secret");
    // Auth Len = 24 (RFC 5880 section 4.3).
    assert_eq!(p.length(), 24 + 24);
}

/// Two sessions with mirrored keyed-hash auth reach Up together - the
/// full BFD handshake (Down -> Init -> Up) runs under keyed MD5 with
/// per-packet sequence advancement on both sides.
#[cfg(feature = "keyed-auth")]
#[test]
fn two_sessions_reach_up_with_keyed_md5() {
    let mut a = BfdSession::new(cfg_100ms(), 0x11111111);
    let mut b = BfdSession::new(cfg_100ms(), 0x22222222);
    a.set_keyed_auth(Some(keyed_md5_auth()));
    b.set_keyed_auth(Some(keyed_md5_auth()));
    let _ = a.start(Instant(0));
    let _ = b.start(Instant(0));
    let mut t = 0u64;
    for _ in 0..10 {
        let out_a = a.drain_outgoing();
        if !out_a.is_empty() {
            let _ = b.feed_bytes(Instant(t), &out_a);
        }
        let out_b = b.drain_outgoing();
        if !out_b.is_empty() {
            let _ = a.feed_bytes(Instant(t), &out_b);
        }
        if a.is_up() && b.is_up() {
            break;
        }
        t += 5;
        let _ = a.tick(Instant(t));
        let _ = b.tick(Instant(t));
    }
    assert!(a.is_up(), "A stuck in {}", a.state());
    assert!(b.is_up(), "B stuck in {}", b.state());
}

/// Meticulous Keyed SHA1 round-trip between two sessions: the strict
/// anti-replay rule (seq > last) does not deadlock two conforming
/// peers because each side's transmit sequence advances on every
/// packet.
#[cfg(feature = "keyed-auth")]
#[test]
fn two_sessions_reach_up_with_meticulous_sha1() {
    let mut a = BfdSession::new(cfg_100ms(), 0x11111111);
    let mut b = BfdSession::new(cfg_100ms(), 0x22222222);
    a.set_keyed_auth(Some(keyed_sha1_meticulous_auth()));
    b.set_keyed_auth(Some(keyed_sha1_meticulous_auth()));
    let _ = a.start(Instant(0));
    let _ = b.start(Instant(0));
    let mut t = 0u64;
    for _ in 0..10 {
        let out_a = a.drain_outgoing();
        if !out_a.is_empty() {
            let _ = b.feed_bytes(Instant(t), &out_a);
        }
        let out_b = b.drain_outgoing();
        if !out_b.is_empty() {
            let _ = a.feed_bytes(Instant(t), &out_b);
        }
        if a.is_up() && b.is_up() {
            break;
        }
        t += 5;
        let _ = a.tick(Instant(t));
        let _ = b.tick(Instant(t));
    }
    assert!(a.is_up(), "A stuck in {}", a.state());
    assert!(b.is_up(), "B stuck in {}", b.state());
}

/// A packet whose digest has been tampered with is rejected with
/// `AuthFailed` and does not advance the FSM (RFC 5880 section 6.7.3 /
/// section 6.7.4: "the digest does not match ... MUST be discarded").
#[cfg(feature = "keyed-auth")]
#[test]
fn keyed_md5_tampered_digest_rejected() {
    let mut s = BfdSession::new(cfg_100ms(), 0x11111111);
    s.set_keyed_auth(Some(keyed_md5_auth()));
    let _ = s.start(Instant(0));
    let _ = s.drain_outgoing();
    // Build a peer packet signed with the matching key - the session
    // would accept this. Then tamper with one digest byte.
    let mut peer = BfdSession::new(cfg_100ms(), 0x22222222);
    peer.set_keyed_auth(Some(keyed_md5_auth()));
    let _ = peer.start(Instant(0));
    let mut wire = peer.drain_outgoing();
    // The last 16 bytes are the MD5 digest; flip one.
    let last = wire.len() - 1;
    wire[last] ^= 0xff;
    let evs = s.feed_bytes(Instant(10), &wire);
    assert!(evs.iter().any(|e| matches!(e, BfdSessionEvent::AuthFailed)));
    assert_eq!(s.state(), State::Down);
}

/// A packet signed with the wrong shared key is rejected even when
/// the auth type and key ID match (RFC 5880 section 6.7.3 / section 6.7.4: the
/// receiver recomputes the digest with its own configured key).
#[cfg(feature = "keyed-auth")]
#[test]
fn keyed_md5_wrong_secret_rejected() {
    let mut s = BfdSession::new(cfg_100ms(), 0x11111111);
    s.set_keyed_auth(Some(keyed_md5_auth()));
    let _ = s.start(Instant(0));
    let _ = s.drain_outgoing();
    // Peer signs with a different secret but the same key ID.
    let mut peer = BfdSession::new(cfg_100ms(), 0x22222222);
    peer.set_keyed_auth(Some(
        BfdKeyedAuth::new(
            5,
            KeyedAuthAlgorithm::KeyedMd5,
            b"different-secret".to_vec(),
        )
        .unwrap(),
    ));
    let _ = peer.start(Instant(0));
    let wire = peer.drain_outgoing();
    let evs = s.feed_bytes(Instant(10), &wire);
    assert!(evs.iter().any(|e| matches!(e, BfdSessionEvent::AuthFailed)));
    assert_eq!(s.state(), State::Down);
}

/// A packet with the wrong key ID is rejected even when the digest would
/// otherwise verify (RFC 5880 section 6.7.3 / section 6.7.4: "the Auth Key ID
/// field does not match ... MUST be discarded").
#[cfg(feature = "keyed-auth")]
#[test]
fn keyed_md5_wrong_key_id_rejected() {
    let mut s = BfdSession::new(cfg_100ms(), 0x11111111);
    s.set_keyed_auth(Some(keyed_md5_auth()));
    let _ = s.start(Instant(0));
    let _ = s.drain_outgoing();
    let mut peer = BfdSession::new(cfg_100ms(), 0x22222222);
    peer.set_keyed_auth(Some(
        BfdKeyedAuth::new(9, KeyedAuthAlgorithm::KeyedMd5, b"shared-secret".to_vec()).unwrap(),
    ));
    let _ = peer.start(Instant(0));
    let wire = peer.drain_outgoing();
    let evs = s.feed_bytes(Instant(10), &wire);
    assert!(evs.iter().any(|e| matches!(e, BfdSessionEvent::AuthFailed)));
}

/// A packet with no auth section while keyed-hash auth is installed
/// is rejected (RFC 5880 section 6.7.3 / section 6.7.4: "does not contain an
/// Authentication Section ... MUST be discarded").
#[cfg(feature = "keyed-auth")]
#[test]
fn keyed_md5_missing_section_rejected() {
    let mut s = BfdSession::new(cfg_100ms(), 0x11111111);
    s.set_keyed_auth(Some(keyed_md5_auth()));
    let _ = s.start(Instant(0));
    let _ = s.drain_outgoing();
    // A bare packet with no A bit and no auth section.
    let p = make_packet(State::Down, 0x22222222, 0);
    let evs = s.feed_bytes(Instant(10), &encode_packet(&p));
    assert!(evs.iter().any(|e| matches!(e, BfdSessionEvent::AuthFailed)));
}

/// Clearing the keyed-hash auth via `set_keyed_auth(None)` reverts
/// the session to its Simple Password (or unauthenticated) baseline:
/// subsequent packets carry no keyed-hash section and packets that
/// do carry one are rejected.
#[cfg(feature = "keyed-auth")]
#[test]
fn clearing_keyed_auth_reverts_to_no_auth() {
    let mut s = BfdSession::new(cfg_100ms(), 0x11111111);
    s.set_keyed_auth(Some(keyed_md5_auth()));
    let _ = s.start(Instant(0));
    // First packet carries the keyed-hash section.
    let out1 = s.drain_outgoing();
    let p1 = decode_first(&out1);
    assert!(p1.flags.contains(PacketFlags::AUTH));
    assert_eq!(p1.auth.as_ref().unwrap().auth_type, AuthType::KeyedMd5);
    // Clear and send another: no A bit, no auth section.
    s.set_keyed_auth(None);
    s.enqueue_packet(Instant(1), false);
    let out2 = s.drain_outgoing();
    let p2 = decode_first(&out2);
    assert!(!p2.flags.contains(PacketFlags::AUTH));
    assert!(p2.auth.is_none());
}

/// The installed keyed-hash auth is exposed through
/// `BfdSession::keyed_auth()`; the algorithm and key ID are
/// readable so the daemon can log them.
#[cfg(feature = "keyed-auth")]
#[test]
fn keyed_auth_accessor_returns_installed_state() {
    let mut s = BfdSession::new(cfg_100ms(), 0x11111111);
    assert!(s.keyed_auth().is_none());
    s.set_keyed_auth(Some(keyed_md5_auth()));
    let ka = s.keyed_auth().unwrap();
    assert_eq!(ka.key_id(), 5);
    assert_eq!(ka.algorithm(), KeyedAuthAlgorithm::KeyedMd5);
    assert_eq!(ka.xmit_seq(), 0);
}

/// `BfdSession::next_deadline` exposes the timer-queue head so an
/// event-loop embedder can compute the poll timeout. A freshly-
/// constructed session (before `start`) has no timer armed, so the
/// accessor returns `None`; `start` arms the TX timer, so the
/// accessor returns a deadline strictly greater than the start
/// instant.
#[test]
fn next_deadline_tracks_timer_queue_head() {
    let mut s = BfdSession::new(cfg_100ms(), 0x11111111);
    // Before start: no timer armed.
    assert!(s.next_deadline().is_none());

    // start arms the TX timer (section 6.8.7). The deadline is in the
    // future relative to the start instant.
    let _ = s.start(Instant(0));
    let d = s.next_deadline().expect("TX timer armed after start");
    assert!(
        d.0 > 0,
        "next_deadline must be in the future relative to Instant(0)"
    );

    // While Up with a 100 ms interval, the deadline is bounded by
    // the interval - an embedder polling at `next_deadline` wakes
    // within one TX interval of the previous fire, not at the
    // pre-start fallback.
    let p = make_packet(State::Down, 0x22222222, 0);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p));
    let _ = s.drain_outgoing();
    let p2 = make_packet(State::Up, 0x22222222, 0x11111111);
    let _ = s.feed_bytes(Instant(20), &encode_packet(&p2));
    assert!(s.is_up());
    let d_up = s.next_deadline().expect("timer armed while Up");
    // 100 ms interval with 0-25% jitter -> next fire within
    // 75-100 ms of the last TX. Allow 1 ms floor for the
    // (interval_ms).max(1) clamp.
    assert!(
        d_up.0 <= 100,
        "next_deadline while Up must be within one TX interval ({}ms)",
        d_up.0
    );
}

/// After the timer fires, `next_deadline` reflects the next armed
/// timer (the queue reschedules the next TX). An embedder can poll
/// at the returned deadline without missing a fire.
#[test]
fn next_deadline_advances_after_tick() {
    let mut s = make_session();
    let before = s.next_deadline().expect("TX timer armed after start");
    // Advance past the deadline; tick fires the TX timer.
    let _ = s.tick(Instant(before.0 + 1));
    let after = s.next_deadline().expect("TX timer rescheduled after fire");
    assert!(
        after.0 > before.0,
        "next_deadline must advance after the previous fire (before={}, after={})",
        before.0,
        after.0
    );
}

/// RFC 5880 section 6.8.4: the detect multiplier is carried per packet -
/// the peer derives its detection time from the Detect Mult field of
/// the packet it holds last. A multiplier change therefore applies
/// with the next transmission and, unlike an interval change, never
/// initiates a section 6.8.3 Poll sequence on its own. A re-point that
/// reached only the supervisor's stored triple (new sessions) left
/// every live session transmitting the old multiplier until it was
/// recreated.
#[test]
fn detect_mult_re_point_rides_the_next_packet_without_a_poll() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p1 = make_packet(State::Init, 0x22222222, 0x11111111);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p1));
    assert!(s.is_up());
    assert_eq!(s.config().detect_mult, 3);
    let _ = s.drain_outgoing(); // the Up announcement

    // Intervals unchanged, multiplier 3 -> 5.
    let _ = s.update_timers(Instant(25), 100_000, 100_000, 5);
    assert_eq!(s.config().detect_mult, 5);
    assert!(
        !s.poll_active(),
        "a multiplier change alone must not start a Poll"
    );

    // The next periodic packet carries the new multiplier.
    let mut sent = None;
    for step in 0..300u64 {
        let evs = s.tick(Instant(26 + step));
        let out = s.drain_outgoing();
        if !out.is_empty() {
            sent = Some(out);
            break;
        }
        assert!(
            !evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)),
            "session timed out before the next packet"
        );
    }
    let sent = sent.expect("periodic packet transmitted");
    let pkt = decode_first(&sent);
    assert_eq!(pkt.detect_mult, 5);
    assert!(!pkt.flags.contains(PacketFlags::POLL));

    // A multiplier of zero is refused into the minimum: section 3 says the
    // field must be 1-255 and the encode path clamps to 1.
    let _ = s.update_timers(Instant(50), 100_000, 100_000, 0);
    assert_eq!(s.config().detect_mult, 1);
}

/// Bring a session to Up with a live peer (State=Up, discriminator
/// known), draining the announcement packets. Returns the session.
fn make_up_session() -> BfdSession {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let p1 = make_packet(State::Down, 0x22222222, 0);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p1));
    let p2 = make_packet(State::Up, 0x22222222, 0x11111111);
    let _ = s.feed_bytes(Instant(20), &encode_packet(&p2));
    assert!(s.is_up());
    let _ = s.drain_outgoing();
    s
}

/// RFC 5880 section 6.6: installing local Demand mode polls, sets the D bit
/// on the poll's packets once both systems are Up, and - the reason
/// the mode exists - suspends the receive-based detection timer: the
/// peer legitimately stops its periodic transmission at our request,
/// so its silence must not read as a failure. A session kept in that
/// state with no packets arriving at all stays Up past many async
/// detection times.
#[test]
fn local_demand_suspends_detection_and_sets_the_d_bit() {
    let mut s = make_up_session();
    let _ = s.set_demand(Instant(30), true);
    assert!(s.demand());
    assert!(s.poll_active(), "the D-bit change rides a Poll Sequence");

    // The immediate packet carries both P and D.
    let out = s.drain_outgoing();
    assert!(!out.is_empty(), "the poll's first packet is sent now");
    let pkt = decode_first(&out);
    assert!(pkt.flags.contains(PacketFlags::POLL));
    assert!(pkt.flags.contains(PacketFlags::DEMAND));

    // The peer answers with a Final (carrying its own Up state).
    let mut fin = make_packet(State::Up, 0x22222222, 0x11111111);
    fin.flags = PacketFlags::FINAL;
    let _ = s.feed_bytes(Instant(40), &encode_packet(&fin));
    assert!(!s.poll_active());

    // Async detection would be 3 x 100 ms = 300 ms: sit far past it
    // with no packets at all. Under the old unconditional re-arm the
    // DETECT timer had no packet to re-arm it - but one armed before
    // the state change (or the poll window itself) would fire and
    // tear the session Down. Demand mode must keep it Up.
    for step in 0..20u64 {
        let evs = s.tick(Instant(50 + step * 100));
        assert!(
            !evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)),
            "silent peer under local Demand mode must not time out (tick {})",
            step
        );
        assert!(s.is_up());
        let _ = s.drain_outgoing(); // our periodic packets keep flowing
    }
}

/// section 6.8.4 Demand mode: the Poll Sequence is the liveness probe, and
/// its window runs on the local transmit interval (detect multiplier
/// x max(desired tx, remote required rx) = 3 x 100 ms here). A peer
/// that never answers the poll takes the session Down with the
/// Control Detection Time Expired diagnostic - Demand mode defers
/// detection, it does not remove it.
#[test]
fn local_demand_poll_window_expires_to_down() {
    let mut s = make_up_session();
    let _ = s.set_demand(Instant(30), true);
    let _ = s.drain_outgoing();
    assert!(s.poll_active());

    // No Final ever arrives. The poll re-transmits on the periodic
    // cadence; the window measures from the first P-bit packet.
    let mut timed_out = false;
    for step in 0..20u64 {
        let evs = s.tick(Instant(31 + step * 100));
        let _ = s.drain_outgoing();
        if evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)) {
            timed_out = true;
            break;
        }
    }
    assert!(timed_out, "the unanswered poll must expire the session");
    assert_eq!(s.state(), State::Down);
    assert_eq!(s.local_diag(), Diagnostic::CtrlExpired);
}

/// section 6.6: the D bit only rides the wire once both systems are Up.
/// Installing Demand mode earlier parks the request; the poll and
/// the bit appear when the session reaches Up.
#[test]
fn demand_installed_before_up_waits_for_both_up() {
    let mut s = make_session();
    let _ = s.drain_outgoing();
    let _ = s.set_demand(Instant(5), true);
    assert!(s.demand());
    assert!(!s.poll_active(), "nothing to announce before Up");

    // The pre-Up handshake packets carry no D bit.
    let p1 = make_packet(State::Down, 0x22222222, 0);
    let _ = s.feed_bytes(Instant(10), &encode_packet(&p1));
    let out = s.drain_outgoing();
    let pkt = decode_first(&out);
    assert!(!pkt.flags.contains(PacketFlags::DEMAND));

    let p2 = make_packet(State::Up, 0x22222222, 0x11111111);
    let _ = s.feed_bytes(Instant(20), &encode_packet(&p2));
    assert!(s.is_up());
    // Once both systems are Up the periodic packets carry the bit
    // (installed while not Up, so no poll accompanies it - section 6.6
    // polls on the *change* of the transmitted bit, which happens
    // implicitly with the first D-carrying packet here).
    let mut seen_demand = false;
    for step in 0..300u64 {
        let _ = s.tick(Instant(21 + step));
        let out = s.drain_outgoing();
        if !out.is_empty() {
            let pkt = decode_first(&out);
            seen_demand |= pkt.flags.contains(PacketFlags::DEMAND);
        }
    }
    assert!(seen_demand, "the D bit rides the wire once both Up");
}

/// section 6.6: clearing Demand mode polls (the peer's transmission was
/// suppressed - a Poll Sequence is exempt, so the poll carries the
/// change) and restores Asynchronous detection immediately, without
/// waiting for a peer packet to re-arm it: none will arrive, the
/// peer was silent at our request.
#[test]
fn clearing_demand_restores_detection_immediately() {
    let mut s = make_up_session();
    let _ = s.set_demand(Instant(30), true);
    let _ = s.drain_outgoing();
    let mut fin = make_packet(State::Up, 0x22222222, 0x11111111);
    fin.flags = PacketFlags::FINAL;
    let _ = s.feed_bytes(Instant(40), &encode_packet(&fin));
    assert!(!s.poll_active());

    // Detection suspended: a long silent stretch stays Up.
    let _ = s.tick(Instant(500));
    let _ = s.tick(Instant(900));
    assert!(s.is_up());
    let _ = s.drain_outgoing(); // periodic packets queued by the ticks

    // Clear - the poll goes out carrying D=0 and the async detection
    // timer is re-armed from now.
    let _ = s.set_demand(Instant(1000), false);
    assert!(!s.demand());
    assert!(s.poll_active());
    let out = s.drain_outgoing();
    assert!(!out.is_empty());
    let pkt = decode_first(&out);
    assert!(pkt.flags.contains(PacketFlags::POLL));
    assert!(!pkt.flags.contains(PacketFlags::DEMAND));

    // No packets arrive at all: the re-armed async timer (300 ms
    // from the clear) takes the session Down - the guard the
    // suppression suspended is back.
    let mut timed_out = false;
    for step in 0..10u64 {
        let evs = s.tick(Instant(1001 + step * 100));
        let _ = s.drain_outgoing();
        if evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)) {
            timed_out = true;
            break;
        }
    }
    assert!(timed_out, "async detection must be re-armed on clear");
    assert_eq!(s.state(), State::Down);
}

/// section 6.8.3 + section 6.8.4: a parameter change under local Demand mode
/// initiates the poll and arms the Demand-mode window - the peer is
/// silent, so the poll is also the liveness probe. A lost Final
/// takes the session Down instead of leaving the poll outstanding
/// forever.
#[test]
fn timer_change_under_demand_polls_and_bounds_the_window() {
    let mut s = make_up_session();
    let _ = s.set_demand(Instant(30), true);
    let _ = s.drain_outgoing();
    let mut fin = make_packet(State::Up, 0x22222222, 0x11111111);
    fin.flags = PacketFlags::FINAL;
    let _ = s.feed_bytes(Instant(40), &encode_packet(&fin));

    // Parameter change: poll re-opens with the pending interval;
    // the P bit rides the periodic cadence (section 6.8.3), so the first
    // poll packet lands within one interval.
    let _ = s.update_timers(Instant(50), 200_000, 100_000, 3);
    assert!(s.poll_active());
    let mut pkt = None;
    for step in 0..300u64 {
        let _ = s.tick(Instant(51 + step));
        let out = s.drain_outgoing();
        if !out.is_empty() {
            pkt = Some(decode_first(&out));
            break;
        }
    }
    let pkt = pkt.expect("the poll's first packet is transmitted");
    assert!(pkt.flags.contains(PacketFlags::POLL));
    assert!(pkt.flags.contains(PacketFlags::DEMAND));

    // The window: 3 x max(200 ms pending tx, 100 ms remote rx) -
    // the pending tx is what we advertise, so a peer honouring it
    // answers well within 600 ms. No answer: Down.
    let mut timed_out = false;
    for step in 0..12u64 {
        let evs = s.tick(Instant(51 + step * 100));
        let _ = s.drain_outgoing();
        if evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)) {
            timed_out = true;
            break;
        }
    }
    assert!(timed_out, "the Demand-mode poll window must expire");
    assert_eq!(s.state(), State::Down);
}

/// A Final to the Demand-mode poll stops the window: the peer
/// answered, the path is proven, and the session stays Up with
/// detection suspended until the next poll.
#[test]
fn demand_poll_final_stops_the_window() {
    let mut s = make_up_session();
    let _ = s.set_demand(Instant(30), true);
    let _ = s.drain_outgoing();
    let mut fin = make_packet(State::Up, 0x22222222, 0x11111111);
    fin.flags = PacketFlags::FINAL;
    let _ = s.feed_bytes(Instant(40), &encode_packet(&fin));
    assert!(!s.poll_active());
    // Past the window with silence: still Up (detection suspended).
    for step in 0..10u64 {
        let evs = s.tick(Instant(41 + step * 100));
        assert!(
            !evs.iter().any(|e| matches!(e, BfdSessionEvent::Timeout)),
            "no window is outstanding after the Final"
        );
        let _ = s.drain_outgoing();
    }
    assert!(s.is_up());
}

/// Both systems in Demand mode: our D bit suppresses the peer, the
/// peer's D bit suppresses us - no periodic packets flow either way
/// (section 6.6). The tx gate keeps our periodic silence while the peer
/// demands and no poll runs; a poll from our side (parameter change)
/// is exempt and carries both bits.
#[test]
fn both_demand_means_no_periodic_packets() {
    let mut s = make_up_session();
    let _ = s.set_demand(Instant(30), true);
    let _ = s.drain_outgoing();
    let mut fin = make_packet(State::Up, 0x22222222, 0x11111111);
    fin.flags = PacketFlags::FINAL;
    let _ = s.feed_bytes(Instant(40), &encode_packet(&fin));

    // The peer now demands too (D bit in its packets).
    let mut peer = make_packet(State::Up, 0x22222222, 0x11111111);
    peer.flags = PacketFlags::DEMAND;
    let _ = s.feed_bytes(Instant(50), &encode_packet(&peer));

    // Periodic cadence: our transmission is suppressed while the
    // peer demands and no poll runs.
    let mut sent_any = false;
    for step in 0..10u64 {
        let _ = s.tick(Instant(51 + step * 100));
        if !s.drain_outgoing().is_empty() {
            sent_any = true;
        }
    }
    assert!(!sent_any, "periodic TX must cease while the peer demands");
    assert!(s.is_up());
}
