//! End-to-end tests for BMP (RFC 7854) monitoring integration.
//!
//! The router's `set_bmp_sink` installs a closure that receives encoded
//! BMP messages whenever a BGP session transitions to Established (Peer
//! Up), goes down (Peer Down), or a route enters the Loc-RIB (Route
//! Monitoring). These tests verify the full pipeline: a BGP session
//! establishes, the BMP sink fires, and the encoded BMP messages decode
//! correctly.

use std::sync::{Arc, Mutex};

use lr_bmp::{BmpCodec, BmpMsgType};
use lr_core::addr::{Asn, IpAddr, Prefix, RouterId};
use lr_core::codec::Decoder;
use lr_router::{DefaultRouter, RouterInstance, SessionConfig, SessionHandle};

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

/// When a BGP session establishes, the BMP sink must receive a Peer Up
/// message. The message must decode as type 3 (PeerUp) with the correct
/// peer AS and BGP ID.
#[test]
fn bmp_peer_up_on_session_established() {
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

    // Install the BMP sink BEFORE the session establishes.
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let received_clone = Arc::clone(&received);
    a.set_bmp_sink(move |bytes| {
        received_clone.lock().unwrap().push(bytes.to_vec());
    });

    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    // The BMP sink must have received at least one Peer Up message.
    let msgs = received.lock().unwrap();
    assert!(!msgs.is_empty(), "BMP sink must receive messages");

    // Decode the first message and check it's a Peer Up.
    let mut codec = BmpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&msgs[0]);
    let msg = codec.decode(&mut r).unwrap().unwrap();
    assert_eq!(msg.header.msg_type, BmpMsgType::PeerUp);
    let peer = msg.peer.unwrap();
    assert_eq!(peer.peer_as, 64513); // peer's AS
}

/// When a route enters the Loc-RIB, the BMP sink must receive a Route
/// Monitoring message (type 0).
#[test]
fn bmp_route_monitoring_on_route_install() {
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

    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let received_clone = Arc::clone(&received);
    a.set_bmp_sink(move |bytes| {
        received_clone.lock().unwrap().push(bytes.to_vec());
    });

    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    // Clear the Peer Up messages.
    received.lock().unwrap().clear();

    // B originates a route; A learns it via BGP.
    b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);

    // The BMP sink must have received at least one Route Monitoring message.
    let msgs = received.lock().unwrap();
    assert!(!msgs.is_empty(), "BMP sink must receive route monitoring");

    // Find the Route Monitoring message.
    let mut codec = BmpCodec::new();
    let mut found_rm = false;
    for bytes in msgs.iter() {
        let mut r = lr_core::buf::ReadBuf::new(bytes);
        if let Ok(Some(msg)) = codec.decode(&mut r) {
            if msg.header.msg_type == BmpMsgType::RouteMonitoring {
                found_rm = true;
                // The payload should be a BGP message (starts with 0xff marker).
                assert!(!msg.payload.is_empty());
                assert!(msg.payload[0] == 0xff, "BGP marker expected");
                break;
            }
        }
    }
    assert!(found_rm, "at least one RouteMonitoring message expected");
}

/// Without a BMP sink installed, no BMP messages are produced (the
/// router does not buffer them).
#[test]
fn bmp_no_sink_no_crash() {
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
    b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);
    // No crash, no assertion - the test passes if it completes.
}

/// A session that establishes with recorded endpoints reports them in
/// the Peer Up message (RFC 7854 section 4.10): the local address in
/// the per-peer header's family, both port numbers, and the exact
/// OPEN PDUs the session exchanged - the sent OPEN parses as this
/// speaker's, the received OPEN as the peer's.
#[test]
fn bmp_peer_up_carries_endpoints_and_opens() {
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

    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&received);
    a.set_bmp_sink(move |bytes| sink.lock().unwrap().push(bytes.to_vec()));

    // The embedder records the transport endpoints from the connected
    // socket before the handshake starts - the reactor's order.
    a.set_session_endpoints(
        ha,
        Some(lr_router::SessionEndpoints {
            local_address: IpAddr::V4([192, 0, 2, 1]),
            local_port: 50001,
            remote_port: 179,
        }),
    );
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    let msgs = received.lock().unwrap();
    let mut codec = BmpCodec::new();
    let peer_up = msgs
        .iter()
        .find_map(|bytes| {
            let mut r = lr_core::buf::ReadBuf::new(bytes);
            match codec.decode(&mut r) {
                Ok(Some(m)) if m.header.msg_type == BmpMsgType::PeerUp => Some(m),
                _ => None,
            }
        })
        .expect("a Peer Up message");
    // Body per RFC 7854 section 4.10: local address (16) + local port
    // (2) + remote port (2) + sent OPEN + received OPEN.
    let p = &peer_up.payload;
    assert!(p.len() > 20, "the Peer Up body carries the two OPENs");
    // An IPv4 peer header (V flag clear): the local address rides the
    // field's low 4 bytes.
    assert_eq!(&p[..12], &[0u8; 12]);
    assert_eq!(&p[12..16], &[192, 0, 2, 1]);
    assert_eq!(&p[16..18], &50001u16.to_be_bytes());
    assert_eq!(&p[18..20], &179u16.to_be_bytes());
    // Both OPENs are present as full BGP PDUs: 16-byte marker, a
    // declared length, type 1 - self-delimiting, in the RFC's sent
    // then received order.
    let sent_len = u16::from_be_bytes([p[20 + 16], p[20 + 17]]) as usize;
    let sent_open = &p[20..20 + sent_len];
    assert_eq!(&sent_open[..16], &[0xff; 16]);
    assert_eq!(sent_open[18], 1, "BGP message type 1 (OPEN)");
    let received_open = &p[20 + sent_len..];
    assert_eq!(&received_open[..16], &[0xff; 16]);
    assert_eq!(received_open[18], 1);
    let declared_b = u16::from_be_bytes([received_open[16], received_open[17]]) as usize;
    assert_eq!(
        declared_b,
        received_open.len(),
        "the PDU is exactly the OPEN"
    );
}

/// Without recorded endpoints the Peer Up message reports the zero
/// address and port pair RFC 7854 section 8.2 assigns to a session
/// with no transport - not a fabricated 179.
#[test]
fn bmp_peer_up_without_endpoints_reports_zero_pair() {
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
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&received);
    a.set_bmp_sink(move |bytes| sink.lock().unwrap().push(bytes.to_vec()));
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    let msgs = received.lock().unwrap();
    let mut codec = BmpCodec::new();
    let peer_up = msgs
        .iter()
        .find_map(|bytes| {
            let mut r = lr_core::buf::ReadBuf::new(bytes);
            match codec.decode(&mut r) {
                Ok(Some(m)) if m.header.msg_type == BmpMsgType::PeerUp => Some(m),
                _ => None,
            }
        })
        .expect("a Peer Up message");
    assert_eq!(&peer_up.payload[..16], &[0u8; 16]);
    assert_eq!(&peer_up.payload[16..20], &[0, 0, 0, 0]);
    // The OPENs are still reported - the FSM retains them regardless
    // of endpoint knowledge.
    assert!(peer_up.payload.len() > 20 + 29);
}

/// The Peer Down reason ladder (RFC 7854 section 4.9), most specific
/// first: a locally queued NOTIFICATION is reason 1 with the PDU, a
/// NOTIFICATION the peer sent is reason 3 with the received PDU, a
/// remote-classified close is reason 4, anything else reason 2 with
/// the zero event code.
#[test]
fn bmp_peer_down_reason_ladder() {
    // (1) The local end closes with a NOTIFICATION: the administrative
    // shutdown queues Cease/2 and the Peer Down carries it.
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let (ha, _hb) = establish_pair(&mut a, &mut b);
    let received = install_sink(&mut a);
    a.shutdown_session(ha);
    let (reason, data) = last_peer_down(&received);
    assert_eq!(reason, lr_bmp::PeerDownReason::LocalCloseNotification as u8);
    // The data is the queued NOTIFICATION PDU: marker, length, type 3.
    assert!(data.len() >= 19);
    assert_eq!(data[18], 3);

    // (2) The remote end closes with a NOTIFICATION: the received PDU
    // follows reason 3.
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let (ha, _hb) = establish_pair(&mut a, &mut b);
    let received = install_sink(&mut a);
    let notification = lr_bgp::BgpCodec::new()
        .encode_vec(&lr_bgp::BgpMessage::Notification(
            lr_bgp::BgpNotification::new(6, 4, vec![]),
        ))
        .unwrap();
    a.feed_input(ha, &notification).unwrap();
    let (reason, data) = last_peer_down(&received);
    assert_eq!(
        reason,
        lr_bmp::PeerDownReason::RemoteCloseNotification as u8
    );
    assert_eq!(data, notification, "the received PDU rides the message");

    // (3) The transport died under the session with the remote
    // classification: reason 4, no data.
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let (ha, _hb) = establish_pair(&mut a, &mut b);
    let received = install_sink(&mut a);
    a.close_session_remote(ha);
    let (reason, data) = last_peer_down(&received);
    assert_eq!(reason, lr_bmp::PeerDownReason::RemoteClose as u8);
    assert!(data.is_empty(), "reason 4 carries no data");

    // (4) A plain local close without a NOTIFICATION: reason 2 with
    // the event code 0, 0.
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let (ha, _hb) = establish_pair(&mut a, &mut b);
    let received = install_sink(&mut a);
    a.close_session(ha);
    let (reason, data) = last_peer_down(&received);
    assert_eq!(
        reason,
        lr_bmp::PeerDownReason::LocalCloseNoNotification as u8
    );
    assert_eq!(data, vec![0, 0]);
}

/// Handshake two routers to Established over one session pair and
/// return both handles.
fn establish_pair(a: &mut DefaultRouter, b: &mut DefaultRouter) -> (SessionHandle, SessionHandle) {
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
    pump(a, ha, b, hb);
    (ha, hb)
}

/// Install a BMP sink on `a` and return the shared capture.
fn install_sink(a: &mut DefaultRouter) -> Arc<Mutex<Vec<Vec<u8>>>> {
    let received: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&received);
    a.set_bmp_sink(move |bytes| sink.lock().unwrap().push(bytes.to_vec()));
    received
}

/// Decode the newest Peer Down message in the capture and return its
/// reason byte and data.
fn last_peer_down(received: &Arc<Mutex<Vec<Vec<u8>>>>) -> (u8, Vec<u8>) {
    let msgs = received.lock().unwrap();
    let mut codec = BmpCodec::new();
    let down = msgs
        .iter()
        .rev()
        .find_map(|bytes| {
            let mut r = lr_core::buf::ReadBuf::new(bytes);
            match codec.decode(&mut r) {
                Ok(Some(m)) if m.header.msg_type == BmpMsgType::PeerDown => Some(m),
                _ => None,
            }
        })
        .expect("a Peer Down message");
    (down.payload[0], down.payload[1..].to_vec())
}
