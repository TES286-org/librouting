//! Malformed-packet diagnostics on the OSPF/Babel feed paths: a
//! decode failure inside a fed batch must be recorded (session error
//! stats + a `RouterEvent::Log` line) instead of silently discarding
//! the rest of the batch. The BGP feed path propagates its parse
//! failures to the embedder; the OSPF/Babel loops must do the same
//! rather than drop the remainder of the input with no trace.

use lr_babel::message::Hello;
use lr_babel::tlv::{Tlv, TlvType};
use lr_core::addr::{IpAddr, RouterId};
use lr_router::{DefaultRouter, RouterEvent, RouterInstance, SessionConfig};

#[test]
fn babel_malformed_frame_is_diagnosed_not_swallowed() {
    let mut r: Box<dyn RouterInstance> = Box::new(DefaultRouter::new());
    let h = r
        .add_session(SessionConfig::babel(IpAddr::V4([127, 10, 0, 2])))
        .unwrap();
    r.start_session(h).unwrap();

    // A datagram whose header carries a wrong magic number - the
    // RFC 8966 section 4.2 malformed header. The datagram must surface as a
    // diagnostic rather than vanishing. (A Babel session decodes one
    // packet per datagram, RFC 8966 section 4: bytes a well-formed packet
    // leaves behind it are that packet's trailer, which section 4.2 allows
    // to be ignored - so a malformed *frame* can only be diagnosed
    // when it is the datagram's own header or body.)
    let bad = [43, 2, 0, 0];
    r.feed_input(h, &bad).unwrap();
    let events = r.poll_events();
    let diagnosed = events.iter().any(|e| {
        matches!(
            e,
            RouterEvent::Log(m) if m.contains("malformed packet dropped"),
        )
    });
    assert!(
        diagnosed,
        "a malformed Babel datagram must produce a diagnostic log"
    );

    // The session survives the malformed datagram: the next
    // well-formed packet is still processed, and the codec holds no
    // bytes of the dropped one (the error cleared them; RFC 8966
    // section 4.2's "MUST be silently ignored" posture applies to the wire,
    // not the operator surface).
    let mut frame = lr_babel::BabelFrame::empty();
    frame.body.push(Tlv::new(
        TlvType::Hello,
        Hello::new(1, 100).encode().to_vec(),
    ));
    r.feed_input(h, &lr_babel::BabelCodec::new().encode_vec(&frame).unwrap())
        .unwrap();
    let events = r.poll_events();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, RouterEvent::Log(m) if m.contains("malformed"))),
        "a clean packet after the malformed one is not re-diagnosed"
    );
}

#[test]
fn ospf_malformed_packet_is_diagnosed_not_swallowed() {
    let mut r: Box<dyn RouterInstance> = Box::new(DefaultRouter::new());
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(0x0a00_0001), 0))
        .unwrap();
    r.start_session(h).unwrap();

    // A v2 header whose declared length (0) cannot hold even the
    // header itself - the codec's `ospf.header.length` parse error.
    let mut bad = [0u8; 24];
    bad[0] = 2; // version
    bad[1] = 1; // Hello
    r.feed_input(h, &bad).unwrap();

    let events = r.poll_events();
    let diagnosed = events.iter().any(|e| {
        matches!(
            e,
            RouterEvent::Log(m) if m.contains("malformed packet dropped"),
        )
    });
    assert!(
        diagnosed,
        "a malformed OSPF packet must produce a diagnostic log"
    );
}
