//! RFC 4271 section 8 + section 4.4 hold-time-0 survival test.
//!
//! A session whose negotiated hold time is zero runs without a HoldTimer or
//! KeepaliveTimer (section 4.4: "If the negotiated Hold Time interval is zero,
//! then periodic KEEPALIVE messages MUST NOT be sent"; section 8: "the
//! HoldTimer and KeepaliveTimer are not started"). The OpenSent entry arms a
//! four-minute HoldTimer (RFC 4271 section 8.2.1.5 + section 10.2) to bound the
//! OPEN wait; the OPEN handler must cancel it before the session enters
//! OpenConfirm, or the four-minute entry survives into Established -
//! `TimerQueue::arm` is pure push, not replace - and fires
//! `(Established, TimerHoldExpired)` exactly 240 seconds after transport open,
//! tearing the session down in direct violation of section 8.
//!
//! This test drives the timer queue past the four-minute ceiling with
//! periodic KEEPALIVE traffic in both directions and asserts the
//! session stays Established. Without the unconditional
//! `CancelTimer(timer_ids::HOLD)` in `handle_open_in_opensent`, the
//! 240-second entry fires at `now = 240_000` and the session tears
//! down with a HoldTimerExpired NOTIFICATION.

use lr_bgp::fsm::timer_ids;
use lr_bgp::{BgpAction, BgpEvent, BgpPeer, PeerConfig};
use lr_core::addr::{Asn, RouterId};
use lr_core::time::Instant;
use lr_core::timer::TimerQueue;

fn apply_timers(actions: &[BgpAction], queue: &mut TimerQueue, now: u64) {
    for action in actions {
        match action {
            BgpAction::SetTimer(id, spec) => queue.arm(Instant(now), *id, *spec),
            BgpAction::CancelTimer(id) => queue.cancel(*id),
            _ => {}
        }
    }
}

#[test]
fn hold_time_zero_session_survives_past_opensent_hold_ceiling() {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.hold_time = 0;
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.hold_time = 0;
    let mut a = BgpPeer::new(cfg_a);
    let mut b = BgpPeer::new(cfg_b);

    let mut qa = TimerQueue::new();
    let mut qb = TimerQueue::new();

    a.step(BgpEvent::ManualStart);
    b.step(BgpEvent::ManualStart);
    apply_timers(&a.step(BgpEvent::TransportOpen), &mut qa, 0);
    apply_timers(&b.step(BgpEvent::TransportOpen), &mut qb, 0);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    apply_timers(&a.feed_bytes(&b_open).unwrap(), &mut qa, 0);
    apply_timers(&b.feed_bytes(&a_open).unwrap(), &mut qb, 0);
    let a_ka = a.drain_outgoing();
    let b_ka = b.drain_outgoing();
    apply_timers(&a.feed_bytes(&b_ka).unwrap(), &mut qa, 0);
    apply_timers(&b.feed_bytes(&a_ka).unwrap(), &mut qb, 0);
    assert!(a.is_established() && b.is_established());

    // Drive the clock past the four-minute (240_000 ms) ceiling in
    // 10-second steps. With the unconditional CancelTimer in place,
    // the queue has no HOLD entry to fire and the session must stay
    // Established the whole way. Without the fix, the HOLD entry
    // fires at now = 240_000, the Established handler sends a
    // HoldTimerExpired NOTIFICATION (4/0) and transitions to Idle.
    for now in (10_000..=300_000).step_by(10_000) {
        for id in qa.tick(Instant(now)) {
            let event = if id == timer_ids::KEEPALIVE {
                BgpEvent::TimerKeepalive
            } else {
                BgpEvent::TimerHoldExpired
            };
            apply_timers(&a.step(event), &mut qa, now);
        }
        for id in qb.tick(Instant(now)) {
            let event = if id == timer_ids::KEEPALIVE {
                BgpEvent::TimerKeepalive
            } else {
                BgpEvent::TimerHoldExpired
            };
            apply_timers(&b.step(event), &mut qb, now);
        }
        // Cross-feed any KEEPALIVEs the timer arms produced.
        let a_out = a.drain_outgoing();
        let b_out = b.drain_outgoing();
        apply_timers(&a.feed_bytes(&b_out).unwrap(), &mut qa, now);
        apply_timers(&b.feed_bytes(&a_out).unwrap(), &mut qb, now);
        assert!(
            a.is_established() && b.is_established(),
            "hold-time-0 session tore down at now = {now} ms - the \
             OpenSent four-minute HoldTimer was not cancelled on OPEN \
             receipt (RFC 4271 section 8: 'If the negotiated hold time value \
             is zero, then the HoldTimer and KeepaliveTimer are not \
             started')"
        );
    }
}
