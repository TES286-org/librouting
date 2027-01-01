use super::*;
use crate::message::LdpPdu;
use crate::tlv::{ConfigSequenceNumber, HelloParams};

fn id(v: u8) -> LdpId {
    LdpId::new([v, 0, 0, 1], 0)
}

fn hello_pdu(
    sender: LdpId,
    targeted: bool,
    hold: u16,
    transport: Option<IpAddr>,
) -> (LdpPdu, HelloMsg) {
    let msg = HelloMsg {
        message_id: 1,
        params: HelloParams {
            hold_time: hold,
            targeted,
            request_targeted: false,
        },
        transport_addr: transport.map(TransportAddress),
        transport_addr_v6: None,
        config_seq: None,
        dual_stack: None,
        unknown_tlvs: Vec::new(),
    };
    let pdu = LdpPdu {
        defects: Vec::new(),
        version: 1,
        sender,
        messages: vec![LdpMessage::Hello(msg.clone())],
    };
    (pdu, msg)
}

fn cfg() -> LdpDiscoveryConfig {
    LdpDiscoveryConfig {
        local_id: id(1),
        transport_addr: IpAddr::V4([192, 0, 2, 1]),
        // The adjacency mechanics below ride on targeted Hellos;
        // `targeted_accept_policy` owns the gate itself.
        accept_targeted: true,
        ..LdpDiscoveryConfig::default()
    }
}

#[test]
fn adjacency_created_and_refreshed() {
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(cfg());
    let (pdu, msg) = hello_pdu(id(2), true, 45, Some(IpAddr::V4([192, 0, 2, 2])));
    let events = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 2]));
    assert_eq!(events.len(), 1);
    match &events[0] {
        DiscoveryEvent::AdjacencyUp(a) => {
            assert_eq!(a.peer_id, id(2));
            assert_eq!(a.kind, DiscoveryKind::Targeted);
            assert_eq!(a.transport_addr, IpAddr::V4([192, 0, 2, 2]));
            // min(45, 45) seconds.
            assert_eq!(a.hold_time.as_secs(), 45);
        }
        other => panic!("wrong event {other:?}"),
    }
    // A second hello refreshes instead of re-creating.
    let events = d.feed_hello(
        Instant::from_secs(5),
        &pdu,
        &msg,
        IpAddr::V4([192, 0, 2, 2]),
    );
    assert!(events.is_empty());
    assert_eq!(d.adjacencies().len(), 1);
    assert_eq!(d.adjacencies()[0].last_seen, Instant::from_secs(5));
}

#[test]
fn hold_time_negotiated_to_minimum() {
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(cfg());
    // Peer proposes 0 -> the targeted default 45; we propose 45 -> 45.
    let (pdu, msg) = hello_pdu(id(2), true, 0, None);
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 2]));
    assert_eq!(d.adjacencies()[0].hold_time.as_secs(), 45);
    // Peer proposes 10 -> min(10, 45) = 10.
    let (pdu, msg) = hello_pdu(id(3), true, 10, None);
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 3]));
    assert_eq!(d.adjacencies()[1].hold_time.as_secs(), 10);
    // Link Hello: peer 0 -> the link default 15; we propose 15 -> 15.
    let (pdu, msg) = hello_pdu(id(4), false, 0, None);
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 4]));
    assert_eq!(d.adjacencies()[2].hold_time.as_secs(), 15);
}

#[test]
fn zero_and_infinite_hold_proposals_resolve_per_hello_type() {
    // section 3.5.2: "A value of 0 means use the default, which is 15
    // seconds for Link Hellos and 45 seconds for Targeted Hellos. A
    // value of 0xffff means infinite." Both sides of the negotiation
    // resolve through the Hello type's default - the kind picks 15
    // or 45, never the other proposal's value and never a raw 0.
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(cfg());
    // Targeted, both sides propose 0 -> the 45 s targeted default.
    let (pdu, msg) = hello_pdu(id(2), true, 0, None);
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 2]));
    assert_eq!(d.adjacencies()[0].hold_time.as_secs(), 45);
    // Link, both sides propose 0 -> the 15 s link default.
    let (pdu, msg) = hello_pdu(id(3), false, 0, None);
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 3]));
    assert_eq!(d.adjacencies()[1].hold_time.as_secs(), 15);

    // A 0 proposal on the LOCAL side of a targeted adjacency selects
    // the 45 s targeted default (not the 15 s link default): the peer
    // proposing 20 then governs with min(20, 45) = 20.
    let mut local_zero = cfg();
    local_zero.targeted_hello_hold = 0;
    let mut d = LdpDiscovery::new(local_zero);
    let (pdu, msg) = hello_pdu(id(4), true, 20, None);
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 4]));
    assert_eq!(d.adjacencies()[0].hold_time.as_secs(), 20);

    // The peer's 0 selects the default even when the local proposal
    // is higher: min(45, 60) would overshoot without the mapping.
    let mut local_high = cfg();
    local_high.targeted_hello_hold = 60;
    let mut d = LdpDiscovery::new(local_high);
    let (pdu, msg) = hello_pdu(id(5), true, 0, None);
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 5]));
    assert_eq!(d.adjacencies()[0].hold_time.as_secs(), 45);

    // 0xffff = effectively infinite: the finite side governs, and a
    // 0xffff/0xffff pair keeps the infinite proposal.
    let mut d = LdpDiscovery::new(cfg());
    let (pdu, msg) = hello_pdu(id(6), true, 0xffff, None);
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 6]));
    assert_eq!(d.adjacencies()[0].hold_time.as_secs(), 45);
    let mut also_infinite = cfg();
    also_infinite.targeted_hello_hold = 0xffff;
    let mut d = LdpDiscovery::new(also_infinite);
    let (pdu, msg) = hello_pdu(id(7), true, 0xffff, None);
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 7]));
    assert_eq!(d.adjacencies()[0].hold_time.as_secs(), 65535);
}

#[test]
fn adjacency_expiry() {
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(cfg());
    let (pdu, msg) = hello_pdu(id(2), true, 9, None);
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 2]));
    // 8s: still alive (9s hold).
    let events = d.tick(Instant::from_secs(8));
    assert!(events.is_empty());
    assert_eq!(d.adjacencies().len(), 1);
    // 9s: expired.
    let events = d.tick(Instant::from_secs(9));
    match &events[0] {
        DiscoveryEvent::AdjacencyDown { peer_id, kind, .. } => {
            assert_eq!(*peer_id, id(2));
            assert_eq!(*kind, DiscoveryKind::Targeted);
        }
        other => panic!("wrong event {other:?}"),
    }
    assert!(d.adjacencies().is_empty());
}

#[test]
fn targeted_accept_policy() {
    let now = Instant::from_secs(0);
    let cfg = LdpDiscoveryConfig {
        accept_targeted: false,
        ..cfg()
    };
    let mut d = LdpDiscovery::new(cfg);
    let (pdu, msg) = hello_pdu(id(2), true, 45, None);
    let events = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 2]));
    assert!(events.is_empty());
    assert!(d.adjacencies().is_empty());
}

#[test]
fn targeted_peers_get_periodic_hellos() {
    let cfg = LdpDiscoveryConfig {
        targeted_peers: Vec::from([IpAddr::V4([192, 0, 2, 9])]),
        ..cfg()
    };
    let mut d = LdpDiscovery::new(cfg);
    let _ = d.tick(Instant::from_secs(0));
    let out = d.drain_outgoing();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].dest, IpAddr::V4([192, 0, 2, 9]));
    match &out[0].message {
        LdpMessage::Hello(h) => {
            assert!(h.params.targeted);
            assert_eq!(h.params.hold_time, DEFAULT_TARGETED_HELLO_HOLD);
            assert_eq!(
                h.transport_addr,
                Some(TransportAddress(IpAddr::V4([192, 0, 2, 1])))
            );
        }
        other => panic!("wrong message {other:?}"),
    }
    // The interval is hold/3 = 15s; a tick at 10s sends nothing.
    let _ = d.drain_outgoing();
    let _ = d.tick(Instant::from_secs(10));
    assert!(d.drain_outgoing().is_empty());
    // At 15s the next Hello is due.
    let _ = d.tick(Instant::from_secs(15));
    assert_eq!(d.drain_outgoing().len(), 1);
    let _ = d.drain_outgoing();
}

#[test]
fn r1_request_creates_response_target() {
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(cfg());
    let msg = HelloMsg {
        message_id: 1,
        params: HelloParams {
            hold_time: 45,
            targeted: true,
            request_targeted: true,
        },
        transport_addr: None,
        transport_addr_v6: None,
        config_seq: None,
        dual_stack: None,
        unknown_tlvs: Vec::new(),
    };
    let pdu = LdpPdu {
        defects: Vec::new(),
        version: 1,
        sender: id(2),
        messages: vec![LdpMessage::Hello(msg.clone())],
    };
    let events = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 7]));
    match &events[1] {
        DiscoveryEvent::TargetedHelloRequested { source, .. } => {
            assert_eq!(*source, IpAddr::V4([192, 0, 2, 7]));
        }
        other => panic!("wrong event {other:?}"),
    }
    // The responder now emits periodic targeted Hellos to the source.
    let _ = d.tick(Instant::from_secs(1));
    let out = d.drain_outgoing();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].dest, IpAddr::V4([192, 0, 2, 7]));
}

#[test]
fn config_sequence_number_tracked() {
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(cfg());
    let msg = HelloMsg {
        message_id: 1,
        params: HelloParams {
            hold_time: 45,
            targeted: true,
            request_targeted: false,
        },
        transport_addr: None,
        transport_addr_v6: None,
        config_seq: Some(ConfigSequenceNumber(7)),
        dual_stack: None,
        unknown_tlvs: Vec::new(),
    };
    let pdu = LdpPdu {
        defects: Vec::new(),
        version: 1,
        sender: id(2),
        messages: vec![LdpMessage::Hello(msg.clone())],
    };
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 7]));
    assert_eq!(d.adjacencies()[0].config_seq, Some(7));
}

#[test]
fn transport_address_falls_back_to_source() {
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(cfg());
    let (pdu, msg) = hello_pdu(id(2), true, 45, None);
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 8]));
    assert_eq!(
        d.adjacencies()[0].transport_addr,
        IpAddr::V4([192, 0, 2, 8])
    );
}

// ---- RFC 7552 section 6.1: per-family transport-address handling ----

fn hello_pdu_full(
    sender: LdpId,
    targeted: bool,
    hold: u16,
    transport_v4: Option<IpAddr>,
    transport_v6: Option<IpAddr>,
    dual_stack: Option<TransportPreference>,
) -> (LdpPdu, HelloMsg) {
    let msg = HelloMsg {
        message_id: 1,
        params: HelloParams {
            hold_time: hold,
            targeted,
            request_targeted: false,
        },
        transport_addr: transport_v4.map(TransportAddress),
        transport_addr_v6: transport_v6.map(TransportAddress),
        config_seq: None,
        dual_stack: dual_stack.map(|preference| DualStackCapability { preference }),
        unknown_tlvs: Vec::new(),
    };
    let pdu = LdpPdu {
        defects: Vec::new(),
        version: 1,
        sender,
        messages: vec![LdpMessage::Hello(msg.clone())],
    };
    (pdu, msg)
}

fn dual_cfg() -> LdpDiscoveryConfig {
    LdpDiscoveryConfig {
        local_id: id(1),
        transport_addr: IpAddr::V4([192, 0, 2, 1]),
        transport_addr_v6: Some(IpAddr::V6([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ])),
        // The RFC 7552 scenarios below ride on targeted Hellos.
        accept_targeted: true,
        ..LdpDiscoveryConfig::default()
    }
}

#[test]
fn rfc7552_same_af_transport_tlv_wins() {
    // A (noncompliant) Hello carrying both families inside an IPv6
    // datagram: only the v6 transport address may be used (section 6.1
    // rule 2).
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(dual_cfg());
    let (pdu, msg) = hello_pdu_full(
        id(2),
        true,
        45,
        Some(IpAddr::V4([192, 0, 2, 2])),
        Some(IpAddr::V6([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ])),
        Some(TransportPreference::Ipv6),
    );
    let _ = d.feed_hello(
        now,
        &pdu,
        &msg,
        IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
    );
    let adj = &d.adjacencies()[0];
    assert_eq!(
        adj.transport_addr,
        IpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
    );
    assert_eq!(adj.dual_stack, Some(TransportPreference::Ipv6));
}

#[test]
fn rfc7552_dual_stack_v6_hello_without_v6_tlv_uses_source() {
    // A v6 Hello with no v6 transport TLV: the source-address
    // fallback of section 3.5.2.1 applies (not the v4 TLV!).
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(dual_cfg());
    let (pdu, msg) = hello_pdu_full(
        id(2),
        true,
        45,
        Some(IpAddr::V4([192, 0, 2, 2])),
        None,
        None,
    );
    let _ = d.feed_hello(
        now,
        &pdu,
        &msg,
        IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]),
    );
    assert_eq!(
        d.adjacencies()[0].transport_addr,
        IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9])
    );
}

#[test]
fn rfc7552_preference_mismatch_discards_hello() {
    // section 6.1.1 rule 1: local prefers IPv6, the peer advertises
    // TR=LDPoIPv4 - the Hello MUST be discarded and an error
    // logged.
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(dual_cfg()); // prefer_ipv6 default true
    let (pdu, msg) = hello_pdu_full(
        id(2),
        true,
        45,
        Some(IpAddr::V4([192, 0, 2, 2])),
        None,
        Some(TransportPreference::Ipv4),
    );
    let events = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 2]));
    assert!(
        matches!(events[0], DiscoveryEvent::HelloDiscarded { .. }),
        "mismatched preference must surface HelloDiscarded"
    );
    assert!(d.adjacencies().is_empty());
}

#[test]
fn rfc7552_matching_preference_creates_adjacency() {
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(dual_cfg());
    let (pdu, msg) = hello_pdu_full(
        id(2),
        true,
        45,
        Some(IpAddr::V4([192, 0, 2, 2])),
        None,
        Some(TransportPreference::Ipv6),
    );
    let events = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 2]));
    assert!(matches!(events[0], DiscoveryEvent::AdjacencyUp(_)));
    assert_eq!(
        d.adjacencies()[0].dual_stack,
        Some(TransportPreference::Ipv6)
    );
}

#[test]
fn rfc7552_single_stack_speaker_ignores_capability() {
    // section 6.1.1: "A Single-stack LSR ... SHOULD ignore this
    // capability if received" - no preference enforcement.
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(cfg()); // v4-only speaker
    let (pdu, msg) = hello_pdu_full(
        id(2),
        true,
        45,
        Some(IpAddr::V4([192, 0, 2, 2])),
        None,
        Some(TransportPreference::Ipv6),
    );
    let events = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 2]));
    assert!(matches!(events[0], DiscoveryEvent::AdjacencyUp(_)));
}

#[test]
fn rfc7552_targeted_hello_per_family_transport() {
    // Targeted Hellos to a v6 destination carry the v6 transport
    // address; a v4-only speaker emits none for a v6 target.
    let now = Instant::from_secs(0);
    let mut dual = dual_cfg();
    dual.targeted_peers = vec![IpAddr::V6([
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 99,
    ])];
    let mut d = LdpDiscovery::new(dual);
    let _ = d.tick(now);
    let out = d.drain_outgoing();
    assert_eq!(out.len(), 1);
    let LdpMessage::Hello(hello) = &out[0].message else {
        panic!("expected a Hello");
    };
    match hello.transport_addr_v6 {
        Some(TransportAddress(IpAddr::V6(b))) => assert_eq!(b[1], 1),
        other => panic!("expected a v6 transport TLV, got {other:?}"),
    }
    assert!(hello.transport_addr.is_none());
    // The dual-stack capability rides along (section 6.1.1: "in all of
    // its LDP Hellos").
    assert_eq!(
        hello.dual_stack.map(|c| c.preference),
        Some(TransportPreference::Ipv6)
    );

    // A v4-only speaker must not emit a Hello it cannot sign with
    // a v6 transport address.
    let now = Instant::from_secs(0);
    let mut single = cfg();
    single.targeted_peers = vec![IpAddr::V6([
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 99,
    ])];
    let mut d = LdpDiscovery::new(single);
    let _ = d.tick(now);
    assert!(d.drain_outgoing().is_empty());
}

/// RFC 5036 section 3.5.2: "An LSR initiating Extended Discovery sets R to
/// 1" - the request bit is how an initiating speaker tells the
/// targeted peer to send periodic Targeted Hellos back without the
/// peer holding a configuration of its own. Every Hello lr originates
/// must carry the right R bit, or an asymmetric deployment (one side
/// configured, the other willing to answer requests) never receives
/// the answering Hellos.
#[test]
fn initiated_targeted_hellos_carry_the_request_bit() {
    let cfg = LdpDiscoveryConfig {
        targeted_peers: Vec::from([IpAddr::V4([192, 0, 2, 9])]),
        ..cfg()
    };
    let mut d = LdpDiscovery::new(cfg);
    let _ = d.tick(Instant::from_secs(0));
    let out = d.drain_outgoing();
    assert_eq!(out.len(), 1);
    match &out[0].message {
        LdpMessage::Hello(h) => {
            assert!(h.params.targeted);
            assert!(
                h.params.request_targeted,
                "a Hello toward a configured targeted peer must carry R=1"
            );
        }
        other => panic!("wrong message {other:?}"),
    }
}

/// The answering side of the same rule: a Hello sent toward a peer
/// that requested it (R=1 received, target learned) carries R=0 -
/// the requester already sends its own Hellos. FRR flags exactly
/// this subset (`send_hello`: `F_HELLO_REQ_TARG` only for a
/// configured tnbr or one its pseudowires/RLFA created).
#[test]
fn responsive_targeted_hellos_do_not_carry_the_request_bit() {
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(cfg());
    let msg = HelloMsg {
        message_id: 1,
        params: HelloParams {
            hold_time: 45,
            targeted: true,
            request_targeted: true,
        },
        transport_addr: None,
        transport_addr_v6: None,
        config_seq: None,
        dual_stack: None,
        unknown_tlvs: Vec::new(),
    };
    let pdu = LdpPdu {
        defects: Vec::new(),
        version: 1,
        sender: id(2),
        messages: vec![LdpMessage::Hello(msg.clone())],
    };
    let _ = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 7]));
    let _ = d.tick(Instant::from_secs(1));
    let out = d.drain_outgoing();
    assert_eq!(out.len(), 1);
    match &out[0].message {
        LdpMessage::Hello(h) => {
            assert!(h.params.targeted);
            assert!(
                !h.params.request_targeted,
                "a Hello answered toward a request carries R=0"
            );
        }
        other => panic!("wrong message {other:?}"),
    }
}

/// The asymmetric extended-discovery shape end to end at the library
/// level: A is configured to target B; B holds no configuration but
/// accepts targeted Hellos. A's R=1 is what makes B answer, and the
/// answer is what makes A's adjacency come up - without the request
/// bit the session exists only on B's side.
#[test]
fn asymmetric_extended_discovery_comes_up_on_both_sides() {
    let a_cfg = LdpDiscoveryConfig {
        local_id: id(1),
        transport_addr: IpAddr::V4([192, 0, 2, 1]),
        targeted_peers: Vec::from([IpAddr::V4([192, 0, 2, 2])]),
        ..LdpDiscoveryConfig::default()
    };
    let b_cfg = LdpDiscoveryConfig {
        local_id: id(2),
        transport_addr: IpAddr::V4([192, 0, 2, 2]),
        // B has no configured targeted peer: it takes A's R=1 Hello
        // only because the any-source gate is open here.
        accept_targeted: true,
        ..LdpDiscoveryConfig::default()
    };
    let mut a = LdpDiscovery::new(a_cfg);
    let mut b = LdpDiscovery::new(b_cfg);

    // A initiates: its first Hello toward B carries R=1.
    let _ = a.tick(Instant::from_secs(0));
    let out = a.drain_outgoing();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].dest, IpAddr::V4([192, 0, 2, 2]));
    let LdpMessage::Hello(a_hello) = out[0].message.clone() else {
        panic!("expected a Hello");
    };
    assert!(a_hello.params.request_targeted);

    // B receives it: adjacency up on B's side, and the request
    // makes B answer with periodic Targeted Hellos.
    let pdu = LdpPdu {
        defects: Vec::new(),
        version: 1,
        sender: id(1),
        messages: vec![LdpMessage::Hello(a_hello.clone())],
    };
    let events = b.feed_hello(
        Instant::from_secs(0),
        &pdu,
        &a_hello,
        IpAddr::V4([192, 0, 2, 1]),
    );
    assert!(events.iter().any(|e| matches!(
        e,
        DiscoveryEvent::AdjacencyUp(a) if a.peer_id == id(1)
    )));
    assert!(events
        .iter()
        .any(|e| matches!(e, DiscoveryEvent::TargetedHelloRequested { .. })));
    let _ = b.tick(Instant::from_secs(1));
    let out = b.drain_outgoing();
    assert_eq!(out.len(), 1, "B must answer the request");
    assert_eq!(out[0].dest, IpAddr::V4([192, 0, 2, 1]));
    let LdpMessage::Hello(b_hello) = out[0].message.clone() else {
        panic!("expected a Hello");
    };

    // A receives the answer: adjacency up on A's side too.
    let pdu = LdpPdu {
        defects: Vec::new(),
        version: 1,
        sender: id(2),
        messages: vec![LdpMessage::Hello(b_hello.clone())],
    };
    let events = a.feed_hello(
        Instant::from_secs(1),
        &pdu,
        &b_hello,
        IpAddr::V4([192, 0, 2, 2]),
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            DiscoveryEvent::AdjacencyUp(a) if a.peer_id == id(2)
        )),
        "A's adjacency must come up from B's answering Hellos"
    );
}

/// A source named in `targeted_peers` is accepted without the
/// any-source gate (FRR: a configured `mpls ldp neighbor <addr>
/// targeted` needs no `targeted-hello accept`).
#[test]
fn configured_targeted_peer_is_accepted_without_the_any_source_gate() {
    let now = Instant::from_secs(0);
    let mut cfg = cfg();
    cfg.targeted_peers = Vec::from([IpAddr::V4([192, 0, 2, 2])]);
    cfg.accept_targeted = false;
    let mut d = LdpDiscovery::new(cfg);
    let (pdu, msg) = hello_pdu(id(2), true, 45, None);
    let events = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 2]));
    assert!(events.iter().any(|e| matches!(
        e,
        DiscoveryEvent::AdjacencyUp(a) if a.kind == DiscoveryKind::Targeted
    )));
}

/// The adjacency table is bounded: a Hello from a 65th (peer, kind,
/// source) triple is dropped and surfaced, not recorded.
#[test]
fn adjacency_cap_drops_hellos_beyond_the_limit() {
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(cfg());
    for i in 0..MAX_ADJACENCIES {
        let (pdu, msg) = hello_pdu(id(2 + i as u8), true, 45, None);
        let source = IpAddr::V4([192, 0, 2, i as u8]);
        let events = d.feed_hello(now, &pdu, &msg, source);
        assert!(
            events
                .iter()
                .any(|e| matches!(e, DiscoveryEvent::AdjacencyUp(_))),
            "adjacency {i} below the cap is created"
        );
    }
    assert_eq!(d.adjacencies().len(), MAX_ADJACENCIES);
    let (pdu, msg) = hello_pdu(id(200), true, 45, None);
    let events = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 200]));
    assert!(events.iter().any(|e| matches!(
        e,
        DiscoveryEvent::HelloDiscarded {
            reason: "adjacency table full",
            ..
        }
    )));
    assert_eq!(d.adjacencies().len(), MAX_ADJACENCIES);
    // The capped adjacency holds: a refresh of an existing one is fine.
    let (pdu, msg) = hello_pdu(id(2), true, 45, None);
    let events = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 0]));
    assert!(events.is_empty());
    assert_eq!(d.adjacencies().len(), MAX_ADJACENCIES);
}

/// The R=1 targeted-Hello request table is bounded: the request that
/// would overflow it is dropped and surfaced, the adjacency itself
/// stands.
#[test]
fn r1_request_table_cap_drops_the_request() {
    let now = Instant::from_secs(0);
    let mut d = LdpDiscovery::new(cfg());
    for i in 0..MAX_TARGETED_TARGETS {
        d.targeted_targets
            .push((IpAddr::V4([198, 51, 100, i as u8]), None));
    }
    let (mut pdu, mut msg) = hello_pdu(id(2), true, 45, None);
    msg.params.request_targeted = true;
    pdu.messages = vec![LdpMessage::Hello(msg.clone())];
    let events = d.feed_hello(now, &pdu, &msg, IpAddr::V4([192, 0, 2, 2]));
    assert!(events
        .iter()
        .any(|e| matches!(e, DiscoveryEvent::AdjacencyUp(_))));
    assert!(events.iter().any(|e| matches!(
        e,
        DiscoveryEvent::HelloDiscarded {
            reason: "targeted-hello request table full",
            ..
        }
    )));
    assert_eq!(d.targeted_targets.len(), MAX_TARGETED_TARGETS);
    assert!(
        !d.targeted_targets
            .iter()
            .any(|(t, _)| *t == IpAddr::V4([192, 0, 2, 2])),
        "the overflowing request did not land"
    );
}
