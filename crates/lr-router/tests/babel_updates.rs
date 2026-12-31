//! Babel update reception against the reference implementations' wire
//! behaviour: RFC 8966 section 4.5.2 prefix compression (BIRD's v6
//! announcements), the RFC 9229 section 2.4 AE 4 IPv4-via-IPv6 encoding, the
//! own-router-id self-echo guard, wildcard retractions, and the
//! Route/Seqno Request handshake (section 3.2.6) - plus the Loc-RIB preference
//! order that keeps an operator's static route from being displaced by
//! a Babel-learned route for the same prefix.

use lr_babel::message::{
    Hello, Ihu, NextHop, PrefixCache, RouteRequest, RouterId as RouterIdTlv, SeqnoRequest, Update,
};
use lr_babel::tlv::{Tlv, TlvType};
use lr_core::addr::{IpAddr, Prefix};
use lr_core::rib::Protocol;
use lr_router::{DefaultRouter, RouterInstance, SessionConfig};

const PEER_ID: [u8; 8] = [0, 0, 0, 0, 0xac, 0x17, 0x0a, 0x61];
const OWN_ID: [u8; 8] = [0, 0, 0, 0, 0xac, 0x17, 0x0a, 0x66];

fn frame(tlvs: Vec<Tlv>) -> Vec<u8> {
    let mut frame = lr_babel::BabelFrame::empty();
    frame
        .body
        .push(Tlv::new(TlvType::Hello, Hello::new(1, 100).encode()));
    // The peer's IHU carries its rxcost toward us - the txcost the
    // reception-side link cost is built from. babeld/BIRD accept no
    // Update from a neighbour that has not sent an IHU yet, so the
    // daemon-shaped frame always carries one.
    frame
        .body
        .push(Tlv::new(TlvType::Ihu, Ihu::new(96, 300).encode()));
    frame.body.extend(tlvs);
    lr_babel::BabelCodec::new().encode_vec(&frame).unwrap()
}

fn router_id_tlv(id: [u8; 8]) -> Tlv {
    Tlv::new(TlvType::RouterId, RouterIdTlv { id }.encode().to_vec())
}

fn update_tlv(
    ae: u8,
    plen: u8,
    flags: u8,
    omitted: u8,
    prefix: &[u8],
    seqno: u16,
    metric: u16,
) -> Tlv {
    Tlv::new(
        TlvType::Update,
        Update {
            ae,
            flags,
            prefix_len: plen,
            omitted,
            interval_cs: 300,
            seqno,
            metric,
            prefix: prefix.to_vec(),
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        }
        .encode(),
    )
}

/// `fd00:286:11e:6::/64` as a full 16-byte array.
fn fd00_6() -> Prefix {
    Prefix::new_v6(
        [
            0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        64,
    )
}

/// `fd10:127:286:6::/64` as a full 16-byte array.
fn fd10_6() -> Prefix {
    Prefix::new_v6(
        [
            0xfd, 0x10, 0x01, 0x27, 0x02, 0x86, 0x00, 0x06, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        64,
    )
}

/// `fd00:286:11e::/48` as a full 16-byte array.
fn fd00_48() -> Prefix {
    Prefix::new_v6(
        [
            0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        48,
    )
}

fn babel_session() -> (Box<dyn RouterInstance>, lr_router::SessionHandle) {
    let mut r: Box<dyn RouterInstance> = Box::new(DefaultRouter::new());
    let h = r
        .add_session(SessionConfig::babel(IpAddr::V6([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ])))
        .unwrap();
    r.start_session(h).unwrap();
    r.set_babel_own_router_id(h, OWN_ID);
    (r, h)
}

/// A frame with an explicit Hello seqno and IHU rxcost, for meshes where
/// each neighbour advertises a different link cost.
fn mesh_frame(hello_seqno: u16, rxcost: u16, tlvs: Vec<Tlv>) -> Vec<u8> {
    let mut f = lr_babel::BabelFrame::empty();
    f.body.push(Tlv::new(
        TlvType::Hello,
        Hello::new(hello_seqno, 100).encode(),
    ));
    f.body
        .push(Tlv::new(TlvType::Ihu, Ihu::new(rxcost, 300).encode()));
    f.body.extend(tlvs);
    lr_babel::BabelCodec::new().encode_vec(&f).unwrap()
}

fn link_local(last: u8) -> IpAddr {
    IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
}

fn rib_route(r: &dyn RouterInstance, prefix: Prefix) -> lr_core::rib::Route {
    r.rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == prefix)
        .unwrap_or_else(|| panic!("no route for {prefix}"))
}

fn snapshot_has(r: &dyn RouterInstance, prefix: Prefix, protocol: Protocol) -> bool {
    r.rib_snapshot()
        .iter()
        .any(|rt| rt.key.prefix == prefix && rt.protocol == protocol)
}

/// BIRD's exact v6 shape: a DEF_PREFIX-flagged /64 followed by sibling
/// /64s that omit the shared leading octet, then a fully-compressed
/// /48 (omit=6, zero in-band octets). Pre-fix, the siblings were
/// learned with corrupted prefixes (the tail octets read as the head)
/// and the /48 was dropped outright.
#[test]
fn compressed_v6_updates_install_correct_prefixes() {
    let (mut r, h) = babel_session();
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    let bytes = frame(vec![
        v6_nh.clone(),
        router_id_tlv(PEER_ID),
        // fd00:286:11e:6::/64, full 8 octets, sets the default prefix.
        update_tlv(
            2,
            64,
            Update::FLAG_PREFIX,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            100,
        ),
        // fd10:127:286:6::/64 announced as omit=1 + 7 octets.
        update_tlv(
            2,
            64,
            0,
            1,
            &[0x10, 0x01, 0x27, 0x02, 0x86, 0x00, 0x06],
            3,
            100,
        ),
        // fd00:286:11e::/48, fully compressed: omit=6, 0 octets.
        update_tlv(2, 48, 0, 6, &[], 3, 100),
    ]);
    r.feed_input(h, &bytes).unwrap();

    assert!(
        snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel),
        "the uncompressed /64 must install"
    );
    assert!(
        snapshot_has(r.as_ref(), fd10_6(), Protocol::Babel),
        "the partially-compressed /64 must install with the FULL prefix (fd10:127:286:6::/64), not the corrupted tail"
    );
    assert!(
        snapshot_has(r.as_ref(), fd00_48(), Protocol::Babel),
        "the fully-compressed /48 must install (pre-fix it was dropped)"
    );
}

/// RFC 9229 section 2.4: an AE 4 Update is an IPv4 destination routed over the
/// IPv6 next hop - the encoding BIRD/babeld expect on a v6-only tunnel.
#[test]
fn ae4_update_installs_v4_route_over_v6_next_hop() {
    let (mut r, h) = babel_session();
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    let bytes = frame(vec![
        v6_nh,
        router_id_tlv(PEER_ID),
        // 172.23.10.97/32 via the v6 next hop.
        update_tlv(4, 32, 0, 0, &[172, 23, 10, 97], 3, 100),
    ]);
    r.feed_input(h, &bytes).unwrap();
    assert!(
        snapshot_has(
            r.as_ref(),
            Prefix::new_v4([172, 23, 10, 97], 32),
            Protocol::Babel
        ),
        "AE 4 update must install an IPv4 route"
    );
    let route = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == Prefix::new_v4([172, 23, 10, 97], 32))
        .unwrap();
    assert_eq!(
        route.next_hop,
        Some(IpAddr::V6([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
        ])),
        "the v6 NextHop TLV must carry the AE 4 route"
    );
}

/// A peer re-advertising our own claims back at us (no-split-horizon
/// echo, e.g. BIRD with `export all` on a single link) must be ignored
/// -- BIRD's `msg->router_id == p->router_id` guard.
#[test]
fn self_router_id_echo_is_ignored() {
    let (mut r, h) = babel_session();
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    let bytes = frame(vec![
        v6_nh,
        router_id_tlv(OWN_ID), // OUR router-id, echoed back by the peer.
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            100,
        ),
    ]);
    r.feed_input(h, &bytes).unwrap();
    assert!(
        r.rib_snapshot().is_empty(),
        "self-echoed updates must not install routes"
    );
}

/// An AE 0 (wildcard) Update with metric infinity is the section 4.6.9
/// "retract everything from this neighbour" signal.
#[test]
fn wildcard_retraction_flushes_the_neighbours_routes() {
    let (mut r, h) = babel_session();
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    let teach = frame(vec![
        v6_nh.clone(),
        router_id_tlv(PEER_ID),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            100,
        ),
    ]);
    r.feed_input(h, &teach).unwrap();
    assert!(snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel));

    let retract = frame(vec![
        v6_nh,
        router_id_tlv(PEER_ID),
        update_tlv(0, 0, 0, 0, &[], 0, 0xFFFF),
    ]);
    r.feed_input(h, &retract).unwrap();
    assert!(
        r.rib_snapshot().is_empty(),
        "wildcard retraction must flush the neighbour's routes"
    );
}

/// Route Requests (section 3.2.6) and own-router-id Seqno Requests (section
/// 3.2.6.2) surface to the transport through the take-API.
#[test]
fn route_and_seqno_requests_surface_to_the_transport() {
    // A concrete router: the own-origination arm needs
    // `DefaultRouter::install_static`, which the trait does not carry.
    let mut r = DefaultRouter::new();
    let h = r
        .add_session(SessionConfig::babel(IpAddr::V6([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ])))
        .unwrap();
    r.start_session(h).unwrap();
    r.set_babel_own_router_id(h, OWN_ID);
    // A wildcard route request (AE 0, plen 0).
    let req = frame(vec![Tlv::new(
        TlvType::RouteRequest,
        RouteRequest {
            ae: 0,
            prefix_len: 0,
            prefix: Vec::new(),
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        }
        .encode(),
    )]);
    r.feed_input(h, &req).unwrap();
    assert!(r.babel_take_route_request(h), "route request must surface");
    assert!(!r.babel_take_route_request(h), "and clear on take");

    // A seqno request naming OUR router-id, for a prefix we hold
    // nothing of: BIRD's `babel_handle_seqno_request` returns before
    // the seqno bump ("Ignore if we have no such entry or entry has
    // infinite metric") and babeld's `handle_request` finds no xroute
    // - no own-seqno event may fire for a destination we neither
    // originate nor route.
    let own_seqno_request = SeqnoRequest {
        ae: 2,
        prefix_len: 64,
        prefix: vec![0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
        seqno: 500,
        hop_count: 2,
        router_id: OWN_ID,
        src_prefix_len: 0,
        src_prefix: Vec::new(),
    };
    let seqno_req = frame(vec![Tlv::new(
        TlvType::SeqnoRequest,
        own_seqno_request.encode(),
    )]);
    r.feed_input(h, &seqno_req).unwrap();
    assert_eq!(
        r.babel_take_own_seqno_request(h),
        None,
        "no own-seqno event for a destination we neither originate nor route"
    );

    // The same request for a prefix we DO originate - the Loc-RIB's
    // static contribution, babeld's xroute: the own-seqno event
    // surfaces with the requested value.
    let mut originated = [0u8; 16];
    originated[..8].copy_from_slice(&own_seqno_request.prefix);
    r.install_static(
        Prefix::new_v6(originated, 64),
        lr_core::nlri::NlriFamily::IPV6_UNICAST,
        None,
        10,
        None,
    );
    r.feed_input(h, &seqno_req).unwrap();
    assert_eq!(
        r.babel_take_own_seqno_request(h),
        Some(500),
        "own seqno request must surface with the requested value"
    );
    assert_eq!(r.babel_take_own_seqno_request(h), None, "and clear on take");

    // A seqno request for a foreign router-id must NOT surface as an
    // own-seqno event.
    let foreign_req = frame(vec![Tlv::new(
        TlvType::SeqnoRequest,
        SeqnoRequest {
            ae: 2,
            prefix_len: 64,
            prefix: vec![0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            seqno: 500,
            hop_count: 2,
            router_id: PEER_ID,
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        }
        .encode(),
    )]);
    r.feed_input(h, &foreign_req).unwrap();
    assert_eq!(r.babel_take_own_seqno_request(h), None);

    // None of the request TLVs install routes.
    assert!(!snapshot_has(
        &r,
        Prefix::new_v6(originated, 64),
        Protocol::Babel
    ));
}

/// The load-bearing preference rule: a Babel-learned route for a prefix
/// the operator ALSO configured as a static must not displace the
/// static - the daemon keeps announcing its own aggregate and the
/// kernel keeps the operator's blackhole. Withdrawing the Babel copy
/// leaves the static installed.
#[test]
fn static_route_is_not_displaced_by_babel_route() {
    let mut r = DefaultRouter::new();
    let h = r
        .add_session(SessionConfig::babel(IpAddr::V4([169, 254, 6, 2])))
        .unwrap();
    r.start_session(h).unwrap();
    r.set_babel_own_router_id(h, OWN_ID);

    let prefix = Prefix::new_v4([172, 23, 10, 96], 27);
    let key = lr_core::rib::RouteKey::new(prefix, lr_core::nlri::NlriFamily::IPV4_UNICAST);
    r.install_static(
        prefix,
        lr_core::nlri::NlriFamily::IPV4_UNICAST,
        None,
        10,
        None,
    );
    assert!(snapshot_has(&r, prefix, Protocol::Static));

    // The peer announces the SAME aggregate over Babel (both tunnel ends
    // originate it). Pre-fix this blindly replaced the static.
    let v4_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 1,
            address: IpAddr::V4([169, 254, 6, 2]),
        }
        .encode(),
    );
    let teach = frame(vec![
        v4_nh.clone(),
        router_id_tlv(PEER_ID),
        update_tlv(1, 27, 0, 0, &[172, 23, 10, 96], 3, 0),
    ]);
    r.feed_input(h, &teach).unwrap();

    let best = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key == key)
        .unwrap();
    assert_eq!(
        best.protocol,
        Protocol::Static,
        "the static (admin distance 1) must win over the Babel route (100)"
    );
    assert_eq!(best.next_hop, None, "the blackhole next hop is preserved");

    // The Babel copy is still recorded: when the peer retracts it, the
    // static simply stays (no spurious withdraw event either).
    let retract = frame(vec![
        v4_nh,
        router_id_tlv(PEER_ID),
        update_tlv(1, 27, 0, 0, &[172, 23, 10, 96], 3, 0xFFFF),
    ]);
    r.feed_input(h, &retract).unwrap();
    let best = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key == key)
        .unwrap();
    assert_eq!(
        best.protocol,
        Protocol::Static,
        "retracting the Babel copy must leave the static installed"
    );
}

/// The mirror image: when the static goes away (config reload) and only
/// the Babel route remains, it takes over - the fallback path.
#[test]
fn babel_route_takes_over_when_static_is_removed() {
    let mut r = DefaultRouter::new();
    let h = r
        .add_session(SessionConfig::babel(IpAddr::V4([169, 254, 6, 2])))
        .unwrap();
    r.start_session(h).unwrap();
    r.set_babel_own_router_id(h, OWN_ID);

    let prefix = Prefix::new_v4([172, 23, 10, 96], 27);
    let family = lr_core::nlri::NlriFamily::IPV4_UNICAST;
    let key = lr_core::rib::RouteKey::new(prefix, family);
    r.install_static(prefix, family, None, 10, None);

    let v4_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 1,
            address: IpAddr::V4([169, 254, 6, 2]),
        }
        .encode(),
    );
    let teach = frame(vec![
        v4_nh,
        router_id_tlv(PEER_ID),
        update_tlv(1, 27, 0, 0, &[172, 23, 10, 96], 3, 0),
    ]);
    r.feed_input(h, &teach).unwrap();
    assert_eq!(
        r.rib_snapshot()
            .iter()
            .find(|rt| rt.key == key)
            .unwrap()
            .protocol,
        Protocol::Static
    );

    // Operator removes the static (reload): the Babel route wins.
    r.uninstall_static(&key);
    assert!(
        snapshot_has(&r, prefix, Protocol::Babel),
        "the recorded Babel route must take over after the static is removed"
    );
}

/// PrefixCache unit sanity on the BIRD wire form: partially- and
/// fully-compressed Updates expand to the full prefix.
#[test]
fn prefix_cache_expands_bird_wire_form() {
    let mut cache = PrefixCache::default();
    let first = cache
        .expand(&Update {
            ae: 2,
            flags: Update::FLAG_PREFIX,
            prefix_len: 64,
            omitted: 0,
            interval_cs: 300,
            seqno: 1,
            metric: 202,
            prefix: vec![0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        })
        .unwrap();
    assert_eq!(first.prefix.len(), 8);
    let second = cache
        .expand(&Update {
            ae: 2,
            flags: 0,
            prefix_len: 64,
            omitted: 7,
            interval_cs: 300,
            seqno: 1,
            metric: 202,
            prefix: vec![0x06],
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        })
        .unwrap();
    assert_eq!(
        second.prefix,
        vec![0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06]
    );
}

/// A peer retraction (metric=infinity) must annotate the withdrawal
/// delta with the reason "babel peer retraction (metric=infinity)".
/// This is the diagnostic the production report asked for: the operator
/// needs to see WHY a Babel route disappeared.
#[test]
fn retraction_withdrawal_carries_reason() {
    let (mut r, h) = babel_session();
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    let teach = frame(vec![
        v6_nh.clone(),
        router_id_tlv(PEER_ID),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            100,
        ),
    ]);
    r.feed_input(h, &teach).unwrap();
    assert!(snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel));
    // Drain the install events.
    let _ = r.poll_events();

    let retract = frame(vec![
        v6_nh,
        router_id_tlv(PEER_ID),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            0xFFFF,
        ),
    ]);
    r.feed_input(h, &retract).unwrap();
    let events = r.poll_events();
    // The withdrawal reason must surface as a Log event BEFORE the
    // RouteWithdrawn event.
    let log_msg = events.iter().find_map(|e| match e {
        lr_router::RouterEvent::Log(msg) => Some(msg.as_str()),
        _ => None,
    });
    assert!(
        log_msg.is_some(),
        "a retraction must emit a Log event with the withdraw reason"
    );
    let log_msg = log_msg.unwrap();
    assert!(
        log_msg.contains("peer retraction"),
        "the reason must mention 'peer retraction', got: {log_msg}"
    );
    assert!(
        log_msg.contains("metric=infinity"),
        "the reason must mention 'metric=infinity', got: {log_msg}"
    );
}

/// A wildcard retraction (RFC 8966 section 4.6.9 - AE 0, metric 0xFFFF) must
/// annotate the withdrawal delta with the reason "babel peer wildcard
/// retraction" - NOT the misleading fallback "babel best-path
/// displacement". This is the production-report symptom: a BIRD peer
/// whose BGP upstreams disconnected sent a wildcard retraction, and
/// the operator saw "best-path displacement" and (correctly) concluded
/// the message was wrong - with one upstream, no "election" can
/// produce zero paths. The actual cause is an explicit peer-side
/// retraction, not a local-decision displacement.
#[test]
fn wildcard_retraction_carries_reason() {
    let (mut r, h) = babel_session();
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    // Teach two routes from the peer - the wildcard retraction will
    // flush both, and the reason must mention the count.
    let teach = frame(vec![
        v6_nh.clone(),
        router_id_tlv(PEER_ID),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            100,
        ),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x10, 0x01, 0x27, 0x02, 0x86, 0x00, 0x06],
            3,
            100,
        ),
    ]);
    r.feed_input(h, &teach).unwrap();
    assert!(snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel));
    assert!(snapshot_has(r.as_ref(), fd10_6(), Protocol::Babel));
    // Drain the install events.
    let _ = r.poll_events();

    // The peer sends a wildcard retraction (AE 0, metric 0xFFFF).
    let retract = frame(vec![
        v6_nh,
        router_id_tlv(PEER_ID),
        update_tlv(0, 0, 0, 0, &[], 0, 0xFFFF),
    ]);
    r.feed_input(h, &retract).unwrap();
    let events = r.poll_events();
    let log_msg = events.iter().find_map(|e| match e {
        lr_router::RouterEvent::Log(msg) => Some(msg.as_str()),
        _ => None,
    });
    assert!(
        log_msg.is_some(),
        "a wildcard retraction must emit a Log event with the withdraw reason"
    );
    let log_msg = log_msg.unwrap();
    assert!(
        log_msg.contains("wildcard retraction"),
        "the reason must mention 'wildcard retraction' (not 'best-path displacement'), got: {log_msg}"
    );
    assert!(
        log_msg.contains("metric=infinity"),
        "the reason must mention 'metric=infinity', got: {log_msg}"
    );
    assert!(
        log_msg.contains("2 route(s)"),
        "the reason must mention the route count, got: {log_msg}"
    );
    assert!(
        !log_msg.contains("best-path displacement"),
        "the misleading fallback must NOT fire for wildcard retractions, got: {log_msg}"
    );
}

/// Multiple per-prefix retractions in one frame must produce a
/// count-annotated reason ("N route(s)") rather than only naming the
/// LAST prefix. Pre-fix, `last_withdraw_reason` was a single String
/// overwritten on every retraction TLV - a 29-route retraction frame
/// logged only the last prefix, hiding the scope of the retraction
/// from the operator.
#[test]
fn multi_prefix_retraction_carries_count() {
    let (mut r, h) = babel_session();
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    // Teach two routes from the peer.
    let teach = frame(vec![
        v6_nh.clone(),
        router_id_tlv(PEER_ID),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            100,
        ),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x10, 0x01, 0x27, 0x02, 0x86, 0x00, 0x06],
            3,
            100,
        ),
    ]);
    r.feed_input(h, &teach).unwrap();
    assert!(snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel));
    assert!(snapshot_has(r.as_ref(), fd10_6(), Protocol::Babel));
    let _ = r.poll_events();

    // Retract both prefixes in one frame.
    let retract = frame(vec![
        v6_nh,
        router_id_tlv(PEER_ID),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            0xFFFF,
        ),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x10, 0x01, 0x27, 0x02, 0x86, 0x00, 0x06],
            3,
            0xFFFF,
        ),
    ]);
    r.feed_input(h, &retract).unwrap();
    let events = r.poll_events();
    let log_msg = events
        .iter()
        .find_map(|e| match e {
            lr_router::RouterEvent::Log(msg) => Some(msg.as_str()),
            _ => None,
        })
        .expect("multi-prefix retraction must emit a Log event");
    assert!(
        log_msg.contains("peer retraction"),
        "the reason must mention 'peer retraction', got: {log_msg}"
    );
    assert!(
        log_msg.contains("metric=infinity"),
        "the reason must mention 'metric=infinity', got: {log_msg}"
    );
    assert!(
        log_msg.contains("2 route(s)"),
        "the reason must mention the count (not just the last prefix), got: {log_msg}"
    );
}

/// RFC 8966 section 3.5.2: an infeasible update (same seqno, worse metric)
/// MUST NOT displace the existing feasible route. The production
/// report showed a single-upstream tunnel flapping - routes
/// installed, withdrawn with the misleading "babel best-path
/// displacement" reason, re-installed - because the pre-fix
/// `insert_timed` unconditionally overwrote the feasible route with
/// the infeasible one. `best_routes()` then skipped the infeasible
/// entry, `diff()` produced a withdrawal, and the reason renderer
/// logged the "best-path displacement" fallback.
///
/// This test feeds the exact stimulus at the router level: a
/// feasible Update, then an infeasible Update with the same seqno
/// but a worse metric. The route must stay installed, and no
/// "best-path displacement" Log event must fire.
#[test]
fn infeasible_update_does_not_displace_feasible_route() {
    let (mut r, h) = babel_session();
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    // 1. Teach a feasible route: seqno 100, metric 100.
    let teach = frame(vec![
        v6_nh.clone(),
        router_id_tlv(PEER_ID),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            100,
            100,
        ),
    ]);
    r.feed_input(h, &teach).unwrap();
    assert!(
        snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel),
        "the feasible route must install"
    );
    // Drain the install events.
    let _ = r.poll_events();

    // 2. Re-advertise with the SAME seqno but a WORSE metric (1000).
    //    Per RFC 8966 section 3.5.1, this is infeasible: seqno == FD.seqno
    //    AND metric >= FD.metric. The fix ignores it; the pre-fix
    //    bug overwrote the feasible route and produced a withdrawal.
    let worse = frame(vec![
        v6_nh,
        router_id_tlv(PEER_ID),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            100,
            1000,
        ),
    ]);
    r.feed_input(h, &worse).unwrap();

    // 3. The route must STILL be in the RIB.
    assert!(
        snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel),
        "the feasible route must not be displaced by the infeasible update"
    );

    // 4. No "best-path displacement" Log event must have fired.
    let events = r.poll_events();
    let displacement_log = events.iter().find_map(|e| match e {
        lr_router::RouterEvent::Log(msg) if msg.contains("best-path displacement") => {
            Some(msg.as_str())
        }
        _ => None,
    });
    assert!(
        displacement_log.is_none(),
        "infeasible update must not produce a 'best-path displacement' withdrawal; got: {:?}",
        displacement_log
    );

    // 5. No RouteWithdrawn event for the prefix.
    let withdrawn = events.iter().any(|e| {
        matches!(
            e,
            lr_router::RouterEvent::RouteWithdrawn(k) if k.prefix == fd00_6()
        )
    });
    assert!(
        !withdrawn,
        "infeasible update must not withdraw the feasible route"
    );
}

/// A Babel interface has many neighbours, but one speaker. The receiver
/// must fold each neighbour's own IHU cost into that neighbour's routes
/// and select the lowest total metric per prefix - BIRD's
/// `babel_select_route` and FRR's `find_best_route`. A single shared link
/// cost made the last datagram heard win, which pointed every prefix at
/// one next hop with the same metric.
#[test]
fn multiple_neighbours_select_the_lowest_cost_route() {
    let (mut r, h) = babel_session();
    let peer_a = link_local(0x0a);
    let peer_b = link_local(0x0b);
    let dest_bytes = [0xfd, 0, 0, 0, 0, 0, 0, 1];
    let dest = Prefix::new_v6([0xfd, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0], 64);

    // Neighbour A: its IHU reports rxcost 200, so A's route costs 200.
    r.babel_note_peer(h, peer_a);
    let from_a = mesh_frame(
        1,
        200,
        vec![
            router_id_tlv([0, 0, 0, 0, 0, 0, 0, 1]),
            Tlv::new(
                TlvType::NextHop,
                NextHop {
                    ae: 2,
                    address: peer_a,
                }
                .encode(),
            ),
            update_tlv(2, 64, 0, 0, &dest_bytes, 1, 0),
        ],
    );
    r.feed_input(h, &from_a).unwrap();
    let selected = rib_route(r.as_ref(), dest);
    assert_eq!(selected.next_hop, Some(peer_a));
    assert_eq!(selected.preference.metric, 200);

    // Neighbour B: a better link (rxcost 96) on the SAME interface.
    r.babel_note_peer(h, peer_b);
    let from_b = mesh_frame(
        1,
        96,
        vec![
            router_id_tlv([0, 0, 0, 0, 0, 0, 0, 2]),
            Tlv::new(
                TlvType::NextHop,
                NextHop {
                    ae: 2,
                    address: peer_b,
                }
                .encode(),
            ),
            update_tlv(2, 64, 0, 0, &dest_bytes, 1, 0),
        ],
    );
    r.feed_input(h, &from_b).unwrap();
    let selected = rib_route(r.as_ref(), dest);
    assert_eq!(
        selected.next_hop,
        Some(peer_b),
        "the cheaper neighbour must win the election"
    );
    assert_eq!(selected.preference.metric, 96);

    // Re-hearing both neighbours' identical claims must not churn the
    // selected route. This is the batch withdraw/re-install flap.
    let _ = r.poll_events();
    for _ in 0..5 {
        r.babel_note_peer(h, peer_a);
        r.feed_input(h, &from_a).unwrap();
        r.babel_note_peer(h, peer_b);
        r.feed_input(h, &from_b).unwrap();
    }
    let events = r.poll_events();
    assert!(
        events.iter().all(|e| {
            !matches!(
                e,
                lr_router::RouterEvent::RouteInstalled(_)
                    | lr_router::RouterEvent::RouteWithdrawn(_)
            )
        }),
        "identical re-announcements must not churn the route: {events:?}"
    );
    assert_eq!(rib_route(r.as_ref(), dest).next_hop, Some(peer_b));

    // B retracts only its own claim; A's route must take over instead of
    // the prefix disappearing.
    let b_retract = mesh_frame(
        1,
        96,
        vec![
            router_id_tlv([0, 0, 0, 0, 0, 0, 0, 2]),
            Tlv::new(
                TlvType::NextHop,
                NextHop {
                    ae: 2,
                    address: peer_b,
                }
                .encode(),
            ),
            update_tlv(2, 64, 0, 0, &dest_bytes, 1, 0xFFFF),
        ],
    );
    r.babel_note_peer(h, peer_b);
    r.feed_input(h, &b_retract).unwrap();
    let selected = rib_route(r.as_ref(), dest);
    assert_eq!(
        selected.next_hop,
        Some(peer_a),
        "the surviving neighbour's route must be selected"
    );
    assert_eq!(selected.preference.metric, 200);

    // A's wildcard retraction flushes only A's routes.
    let a_retract = mesh_frame(
        1,
        200,
        vec![
            router_id_tlv([0, 0, 0, 0, 0, 0, 0, 1]),
            update_tlv(0, 0, 0, 0, &[], 0, 0xFFFF),
        ],
    );
    r.babel_note_peer(h, peer_a);
    r.feed_input(h, &a_retract).unwrap();
    assert!(
        !snapshot_has(r.as_ref(), dest, Protocol::Babel),
        "the last neighbour's retraction must withdraw the prefix"
    );
}

/// In a mesh, several neighbours re-advertise the same origin's claim with the
/// same (seqno, metric). RFC 8966 section 3.2.6 keys routes by neighbour, so
/// each copy stays in the cache and the cheapest link is selected.
#[test]
fn same_origin_claim_via_two_neighbours_is_an_alternate() {
    let (mut r, h) = babel_session();
    let peer_a = link_local(0x0a);
    let peer_b = link_local(0x0b);
    let dest_bytes = [0xfd, 0, 0, 0, 0, 0, 0, 2];
    let dest = Prefix::new_v6([0xfd, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0], 64);

    for (peer, rxcost) in [(peer_a, 200u16), (peer_b, 96u16)] {
        r.babel_note_peer(h, peer);
        let frame = mesh_frame(
            1,
            rxcost,
            vec![
                router_id_tlv([0, 0, 0, 0, 0, 0, 0, 9]),
                Tlv::new(
                    TlvType::NextHop,
                    NextHop {
                        ae: 2,
                        address: peer,
                    }
                    .encode(),
                ),
                update_tlv(2, 64, 0, 0, &dest_bytes, 42, 0),
            ],
        );
        r.feed_input(h, &frame).unwrap();
    }

    let selected = rib_route(r.as_ref(), dest);
    assert_eq!(selected.next_hop, Some(peer_b));
    assert_eq!(selected.preference.metric, 96);
}

/// RFC 8966 section 4.6.9: a prefix of Plen=0 carries zero in-band octets -
/// the default route (::/0 for AE 2, 0.0.0.0/0 for AE 1). The
/// production path used to read the empty octet vector as a malformed
/// Update and return, so a peer's default-route announcement AND its
/// retraction were both silently dropped (a stale default route then
/// lingered until the neighbour expired). Both directions install and
/// retract now.
#[test]
fn plen_zero_default_route_installs_and_retracts() {
    let (mut r, h) = babel_session();
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    let v4_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 1,
            address: IpAddr::V4([192, 0, 2, 2]),
        }
        .encode(),
    );
    let default_v6 = Prefix::new_v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0);
    let default_v4 = Prefix::new_v4([0, 0, 0, 0], 0);

    let announce = frame(vec![
        v6_nh.clone(),
        v4_nh,
        router_id_tlv(PEER_ID),
        // ::/0, AE 2, zero in-band octets.
        update_tlv(2, 0, 0, 0, &[], 3, 100),
        // 0.0.0.0/0, AE 1, zero in-band octets.
        update_tlv(1, 0, 0, 0, &[], 3, 100),
    ]);
    r.feed_input(h, &announce).unwrap();
    assert!(
        snapshot_has(r.as_ref(), default_v6, Protocol::Babel),
        "the v6 default route (Plen=0, zero octets) must install"
    );
    assert!(
        snapshot_has(r.as_ref(), default_v4, Protocol::Babel),
        "the v4 default route (Plen=0, zero octets) must install"
    );

    // A per-prefix retraction of ::/0 - metric infinity on the same
    // (AE, Plen, prefix) shape - must withdraw it.
    let retract = frame(vec![
        v6_nh,
        router_id_tlv(PEER_ID),
        update_tlv(2, 0, 0, 0, &[], 3, 0xFFFF),
    ]);
    r.feed_input(h, &retract).unwrap();
    assert!(
        !snapshot_has(r.as_ref(), default_v6, Protocol::Babel),
        "retracting the v6 default route must withdraw it (pre-fix the retraction was dropped and the stale default lingered)"
    );
    assert!(
        snapshot_has(r.as_ref(), default_v4, Protocol::Babel),
        "the v4 default route is a distinct prefix and must survive the v6 retraction"
    );
}

/// RFC 8966 section 4.6.9: bits beyond Plen are cleared on decode, so a padded
/// spelling of a network and its canonical spelling are one route. The
/// RIB key comes from the canonical form - a canonical retraction must
/// withdraw a route whose announcement was padded, or the route is
/// stuck forever (and every refresh re-adds a second spelling).
#[test]
fn padded_announcement_and_canonical_retraction_name_one_route() {
    let mut r = DefaultRouter::new();
    let h = r
        .add_session(SessionConfig::babel(IpAddr::V4([169, 254, 6, 2])))
        .unwrap();
    r.start_session(h).unwrap();
    r.set_babel_own_router_id(h, OWN_ID);

    let v4_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 1,
            address: IpAddr::V4([169, 254, 6, 2]),
        }
        .encode(),
    );
    // 172.23.7/23 - the third octet's low bit is padding; the network
    // is 172.23.6.0/23.
    let teach = frame(vec![
        v4_nh.clone(),
        router_id_tlv(PEER_ID),
        update_tlv(1, 23, 0, 0, &[172, 23, 7], 3, 0),
    ]);
    r.feed_input(h, &teach).unwrap();

    let canonical = Prefix::new_v4([172, 23, 6, 0], 23);
    assert!(
        snapshot_has(&r, canonical, Protocol::Babel),
        "the padded spelling must install under its canonical network"
    );
    let spellings = r
        .rib_snapshot()
        .into_iter()
        .filter(|rt| rt.protocol == Protocol::Babel)
        .filter(|rt| {
            rt.key.prefix.prefix_len == 23 && {
                let octets = match rt.key.prefix.addr {
                    IpAddr::V4(b) => b,
                    IpAddr::V6(_) => return false,
                };
                octets[..2] == [172, 23]
            }
        })
        .count();
    assert_eq!(
        spellings, 1,
        "one network, one route - not one per spelling"
    );

    // The retraction spells the network canonically; before the
    // normalization it named a different key and the route never left.
    let retract = frame(vec![
        v4_nh,
        router_id_tlv(PEER_ID),
        update_tlv(1, 23, 0, 0, &[172, 23, 6], 4, 0xFFFF),
    ]);
    r.feed_input(h, &retract).unwrap();
    assert!(
        !snapshot_has(&r, canonical, Protocol::Babel),
        "the canonical retraction must withdraw the padded announcement"
    );
}

/// RFC 8966 section 4.6.9, the R (Router-Id) flag: an Update whose prefix
/// carries the flag establishes the packet's router-id from the last
/// 8 octets of the (zero-padded) prefix - babeld's wire shape for a
/// /128 whose low half IS the router-id, sent with no Router-Id TLV at
/// all. Pre-fix the flag was never consulted: such an Update fell back
/// to the neighbour's stale router-id (or none) instead of the prefix.
#[test]
fn r_flag_update_establishes_router_id_from_prefix() {
    let (mut r, h) = babel_session();
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    // fd00:286:11e:6:10:20:30:40/128 - the router-id the flag derives
    // is the address's last 8 octets, 0x10203040's bytes.
    let full: [u8; 16] = [
        0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06, 0x00, 0x10, 0x20, 0x30, 0x40,
    ]
    .into_iter()
    .chain([0u8; 3])
    .collect::<Vec<u8>>()
    .try_into()
    .unwrap();
    let bytes = frame(vec![
        v6_nh,
        // No Router-Id TLV: the flag alone must carry the router-id.
        update_tlv(2, 128, Update::FLAG_ROUTER_ID, 0, &full, 3, 100),
    ]);
    r.feed_input(h, &bytes).unwrap();

    let prefix = Prefix::new_v6(full, 128);
    let route = rib_route(r.as_ref(), prefix);
    // The derived router-id rides the route's origin (its v4 half)
    // and the private babel.router-id attribute.
    assert_eq!(route.origin.peer, 0x4000_0000);
    let rid_attr = route
        .attributes
        .iter()
        .find(|a| {
            a.tag == lr_core::attr::AttrTag::raw(lr_bgp::path::AttrType::LrBabelRouterId.to_u8())
        })
        .unwrap();
    let mut rid = [0u8; 8];
    rid.copy_from_slice(rid_attr.value);
    assert_eq!(
        rid,
        [0x00, 0x10, 0x20, 0x30, 0x40, 0, 0, 0],
        "the router-id comes from the prefix's last 8 octets"
    );
}

/// The flag's router-id supersedes a Router-Id TLV earlier in the same
/// packet - "whichever comes last" (RFC 8966 section 4.6.9). babeld omits the
/// TLV but BIRD sends it, and a proxying neighbour may announce a
/// forwarded route with the flag set: the [TLV A][R-flag B] packet used
/// to attribute B's route to A.
#[test]
fn r_flag_overrides_the_preceding_router_id_tlv() {
    let (mut r, h) = babel_session();
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    let full: [u8; 16] = [
        0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06, 0x00, 0x11, 0x22, 0x33, 0x44,
    ]
    .into_iter()
    .chain([0u8; 3])
    .collect::<Vec<u8>>()
    .try_into()
    .unwrap();
    let bytes = frame(vec![
        v6_nh,
        // PEER_ID first, then the flag's own router-id - the flag wins.
        router_id_tlv(PEER_ID),
        update_tlv(2, 128, Update::FLAG_ROUTER_ID, 0, &full, 3, 100),
    ]);
    r.feed_input(h, &bytes).unwrap();

    let prefix = Prefix::new_v6(full, 128);
    let route = rib_route(r.as_ref(), prefix);
    assert_eq!(
        route.origin.peer, 0x4400_0000,
        "the R-flag router-id wins over the earlier Router-Id TLV"
    );
}

/// RFC 8966 section 4.6.9: a finite-metric Update with no router-id source -
/// no Router-Id TLV and no R flag, ever - is ignored ("if there is no
/// suitable TLV, then this update is ignored"); babeld and BIRD both
/// reject the same packet. Pre-fix the zero initial router-id let such
/// routes install.
#[test]
fn finite_metric_update_without_router_id_source_is_ignored() {
    let (mut r, h) = babel_session();
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    let bytes = frame(vec![
        v6_nh.clone(),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            100,
        ),
    ]);
    r.feed_input(h, &bytes).unwrap();
    assert!(
        r.rib_snapshot().is_empty(),
        "an Update with no router-id source must be ignored"
    );
    // The same Update WITH a Router-Id TLV installs - the guard is the
    // missing source, not the Update itself.
    let bytes = frame(vec![
        v6_nh.clone(),
        router_id_tlv(PEER_ID),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            4,
            100,
        ),
    ]);
    r.feed_input(h, &bytes).unwrap();
    assert!(snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel));
}

/// RFC 8966 section 4.6.6: an IHU names the destination node it prices - a
/// sender aggregates IHUs for several neighbours into one multicast
/// packet, and only the entry naming OUR address (or the wildcard)
/// applies here. An IHU addressed to a different router used to
/// overwrite this node's txcost anyway, so on a shared segment the
/// last aggregated IHU - addressed to someone else - decided our link
/// cost.
#[test]
fn ihu_addressed_to_another_router_is_ignored() {
    use lr_babel::message::Ihu;

    let (mut r, h) = babel_session();
    // What the daemon passes after binding: every address the
    // interface owns for Babel. The session local is fe80::1.
    r.set_babel_local_addresses(
        h,
        &[IpAddr::V6([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ])],
    );
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    // Baseline: one route learned through the wildcard IHU.
    let bytes = frame(vec![
        v6_nh.clone(),
        router_id_tlv(PEER_ID),
        update_tlv(
            2,
            64,
            0,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            100,
        ),
    ]);
    r.feed_input(h, &bytes).unwrap();
    assert!(snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel));

    // A multicast-style frame: a fresh Hello, then an IHU addressed
    // to ANOTHER router on the segment (fe80::2) claiming our link is
    // dead (rxcost infinity). The gate must ignore it - the route
    // keeps its cost and stays installed.
    let foreign = {
        let mut f = lr_babel::BabelFrame::empty();
        f.body
            .push(Tlv::new(TlvType::Hello, Hello::new(2, 100).encode()));
        f.body.push(Tlv::new(
            TlvType::Ihu,
            Ihu {
                ae: 3,
                rxcost: 0xFFFF,
                interval_cs: 300,
                address: Some(link_local(2)),
                timestamp_echo: None,
            }
            .encode(),
        ));
        lr_babel::BabelCodec::new().encode_vec(&f).unwrap()
    };
    r.feed_input(h, &foreign).unwrap();
    assert!(
        snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel),
        "an IHU addressed to another router must not price our link"
    );

    // Control: the same IHU addressed to OUR address applies - the
    // link cost goes infinite and the route withdraws.
    let own = {
        let mut f = lr_babel::BabelFrame::empty();
        f.body
            .push(Tlv::new(TlvType::Hello, Hello::new(3, 100).encode()));
        f.body.push(Tlv::new(
            TlvType::Ihu,
            Ihu {
                ae: 3,
                rxcost: 0xFFFF,
                interval_cs: 300,
                address: Some(link_local(1)),
                timestamp_echo: None,
            }
            .encode(),
        ));
        lr_babel::BabelCodec::new().encode_vec(&f).unwrap()
    };
    r.feed_input(h, &own).unwrap();
    assert!(
        !snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel),
        "an IHU addressed to us must price our link (the control)"
    );
}

/// RFC 8966 section 3.3: "every Babel speaker MUST be able to reply to such a
/// request" - an Acknowledgment Request surfaces as `(peer, opaque)`
/// pairs so the transport can answer each with an unicast
/// Acknowledgment TLV before the requested interval elapses (section 4.6.3).
#[test]
fn ack_requests_surface_to_the_transport() {
    let (mut r, h) = babel_session();
    let ack_req = frame(vec![
        Tlv::new(
            TlvType::AckReq,
            lr_babel::message::AckReq {
                opaque: 0xbeef,
                interval_cs: 100,
            }
            .encode()
            .to_vec(),
        ),
        Tlv::new(
            TlvType::AckReq,
            lr_babel::message::AckReq {
                opaque: 7,
                interval_cs: 50,
            }
            .encode()
            .to_vec(),
        ),
    ]);
    r.feed_input(h, &ack_req).unwrap();
    let acks = r.babel_take_ack_requests(h, usize::MAX);
    // The peer the datagram came from is the default neighbour address
    // (no note_peer), and both opaque values surface in arrival order.
    let expected_peer = link_local(1);
    assert_eq!(
        acks,
        vec![(expected_peer, 0xbeef), (expected_peer, 7)],
        "each AckReq TLV must surface its opaque value"
    );
    assert!(
        r.babel_take_ack_requests(h, usize::MAX).is_empty(),
        "and clear on take"
    );
}

/// RFC 8966 section 3.8.1.2 answer arm: a seqno request a selected route can
/// satisfy (the same router-id with a seqno no smaller modulo 2^16, or
/// any different router-id) triggers the immediate announcement on
/// the receiving session.
#[test]
fn foreign_seqno_request_answered_from_a_satisfying_route() {
    let (mut r, h) = babel_session();
    let teacher = link_local(0x0a);
    let requester = link_local(0x0b);
    let dest_bytes = [0xfd, 0, 0, 0, 0, 0, 0, 0x64];
    let origin = [0u8, 0, 0, 0, 0, 0, 0, 0x9];

    // The teacher installs a route to fd00::64/64 (origin `origin`,
    // seqno 50).
    r.babel_note_peer(h, teacher);
    let teach = mesh_frame(
        1,
        96,
        vec![
            router_id_tlv(origin),
            Tlv::new(
                TlvType::NextHop,
                NextHop {
                    ae: 2,
                    address: teacher,
                }
                .encode(),
            ),
            update_tlv(2, 64, 0, 0, &dest_bytes, 50, 0),
        ],
    );
    r.feed_input(h, &teach).unwrap();
    assert!(!r.babel_take_route_request(h));

    // A request from the other neighbour for the same claim with a
    // lower seqno: our selected route (seqno 50) satisfies it - the
    // announcement is the answer.
    r.babel_note_peer(h, requester);
    let satisfied = frame(vec![Tlv::new(
        TlvType::SeqnoRequest,
        SeqnoRequest {
            ae: 2,
            prefix_len: 64,
            prefix: dest_bytes.to_vec(),
            seqno: 10,
            hop_count: 2,
            router_id: origin,
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        }
        .encode(),
    )]);
    r.feed_input(h, &satisfied).unwrap();
    assert!(
        r.babel_take_route_request(h),
        "a satisfying route must trigger the announcement answer"
    );
    assert!(r.babel_take_ack_requests(h, usize::MAX).is_empty());

    // A different router-id satisfies too - the requester only needs
    // an update that unblocks its feasibility (section 3.8.1.2).
    let other_origin = frame(vec![Tlv::new(
        TlvType::SeqnoRequest,
        SeqnoRequest {
            ae: 2,
            prefix_len: 64,
            prefix: dest_bytes.to_vec(),
            seqno: 49,
            hop_count: 2,
            router_id: [0, 0, 0, 0, 0, 0, 0, 8],
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        }
        .encode(),
    )]);
    r.feed_input(h, &other_origin).unwrap();
    assert!(
        r.babel_take_route_request(h),
        "a different router-id also satisfies the request"
    );
}

/// RFC 8966 section 3.8.1.2 forward arm: a request nothing local can satisfy
/// is forwarded along a route we hold - unicast to that route's
/// neighbour, on the session the route was learned on, with the hop
/// count decremented, and never back to the requesting node.
#[test]
fn foreign_seqno_request_forwards_along_a_route_we_hold() {
    let (mut r, h_a) = babel_session();
    let h_b = r
        .add_session(SessionConfig::babel(IpAddr::V6([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3,
        ])))
        .unwrap();
    r.start_session(h_b).unwrap();
    r.set_babel_own_router_id(h_b, OWN_ID);

    let requester = link_local(0x0a);
    let upstream = link_local(0x0b);
    let dest_bytes = [0xfd, 0, 0, 0, 0, 0, 0, 0x99];
    let origin = [0u8, 0, 0, 0, 0, 0, 0, 0x9];

    // Session B's upstream neighbour teaches B a route to fd00::99/64
    // (origin `origin`, seqno 10).
    r.babel_note_peer(h_b, upstream);
    let teach = mesh_frame(
        1,
        96,
        vec![
            router_id_tlv(origin),
            Tlv::new(
                TlvType::NextHop,
                NextHop {
                    ae: 2,
                    address: upstream,
                }
                .encode(),
            ),
            update_tlv(2, 64, 0, 0, &dest_bytes, 10, 0),
        ],
    );
    r.feed_input(h_b, &teach).unwrap();

    // Session A's peer requests a HIGHER seqno for the same claim than
    // the route we hold: unsatisfiable here - and the only route
    // toward the destination lives on session B, from a neighbour that
    // is not the requester.
    r.babel_note_peer(h_a, requester);
    let unsatisfied = frame(vec![Tlv::new(
        TlvType::SeqnoRequest,
        SeqnoRequest {
            ae: 2,
            prefix_len: 64,
            prefix: dest_bytes.to_vec(),
            seqno: 20,
            hop_count: 3,
            router_id: origin,
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        }
        .encode(),
    )]);
    r.feed_input(h_a, &unsatisfied).unwrap();
    assert!(
        !r.babel_take_route_request(h_a),
        "no satisfying route - the announcement is not the answer"
    );
    assert!(r.babel_take_seqno_forwards(h_a, usize::MAX).is_empty());
    let forwards = r.babel_take_seqno_forwards(h_b, usize::MAX);
    assert_eq!(
        forwards.len(),
        1,
        "the request must forward along session B's route"
    );
    assert_eq!(forwards[0].0, upstream, "unicast to the route's neighbour");
    assert_eq!(forwards[0].1.hop_count, 2, "hop count decremented");
    assert_eq!(forwards[0].1.seqno, 20, "the request itself is unchanged");
    assert_eq!(forwards[0].1.router_id, origin);
    assert!(
        r.babel_take_seqno_forwards(h_b, usize::MAX).is_empty(),
        "and clear on take"
    );
}

/// The forward arm must not echo a request back to its requestor
/// (RFC 8966 section 3.8.1.2: "a next hop that is not the requesting node"):
/// with the only route toward the destination learned from the
/// requester itself, the request dies here.
#[test]
fn foreign_seqno_request_never_forwards_back_to_the_requester() {
    let (mut r, h) = babel_session();
    let requester = link_local(0x0a);
    let dest_bytes = [0xfd, 0, 0, 0, 0, 0, 0, 0x99];
    let origin = [0u8, 0, 0, 0, 0, 0, 0, 0x9];

    // The requester itself is the neighbour the route was learned
    // from.
    r.babel_note_peer(h, requester);
    let teach = mesh_frame(
        1,
        96,
        vec![
            router_id_tlv(origin),
            Tlv::new(
                TlvType::NextHop,
                NextHop {
                    ae: 2,
                    address: requester,
                }
                .encode(),
            ),
            update_tlv(2, 64, 0, 0, &dest_bytes, 10, 0),
        ],
    );
    r.feed_input(h, &teach).unwrap();

    let unsatisfied = frame(vec![Tlv::new(
        TlvType::SeqnoRequest,
        SeqnoRequest {
            ae: 2,
            prefix_len: 64,
            prefix: dest_bytes.to_vec(),
            seqno: 20,
            hop_count: 4,
            router_id: origin,
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        }
        .encode(),
    )]);
    r.feed_input(h, &unsatisfied).unwrap();
    assert!(!r.babel_take_route_request(h), "no satisfying route");
    assert!(
        r.babel_take_seqno_forwards(h, usize::MAX).is_empty(),
        "the only next hop is the requester - give up"
    );
}

/// RFC 8966 section 3.8.2.2 - dealing with unfeasible updates. An infeasible
/// update that arrives from the incumbent's own neighbour (or would
/// displace the selected route) generates a unicast Seqno Request to
/// the sender asking the origin for fd.seqno + 1 - babeld's
/// `send_unfeasible_request`, BIRD's one-off
/// `babel_generate_seqno_request` arm. Before the batch there was no
/// such arm at all: an unfeasible update was silently dropped and the
/// claim could only return once the origin bumped its seqno on its own.
#[test]
fn unfeasible_updates_generate_a_unicast_seqno_request() {
    let (mut r, h) = babel_session();
    let peer_a = link_local(2);
    let dest_bytes = [0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06];
    // The origin claims the destination at seqno 5, metric 10.
    let teach = frame(vec![
        router_id_tlv(PEER_ID),
        update_tlv(2, 64, 0, 0, &dest_bytes, 5, 10),
    ]);
    r.babel_note_peer(h, peer_a);
    r.feed_input(h, &teach).unwrap();
    assert!(snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel));

    // The same neighbour re-announces at the SAME seqno with a worse
    // metric - infeasible against the fd (5, 10), and the sender is
    // the incumbent: the update generates the request.
    let worse = frame(vec![
        router_id_tlv(PEER_ID),
        update_tlv(2, 64, 0, 0, &dest_bytes, 5, 400),
    ]);
    r.babel_note_peer(h, peer_a);
    r.feed_input(h, &worse).unwrap();
    let requests = r.babel_take_generated_seqno_requests(h, usize::MAX);
    assert_eq!(
        requests.len(),
        1,
        "the infeasible update generates one request"
    );
    assert_eq!(requests[0].0, peer_a, "the request goes to the sender");
    let req = &requests[0].1;
    assert_eq!(req.seqno, 6, "the request asks the origin for fd.seqno + 1");
    assert_eq!(req.router_id, PEER_ID, "the request names the origin");
    assert_eq!(req.ae, 2);
    assert_eq!(req.prefix_len, 64);
    assert_eq!(req.prefix, dest_bytes.to_vec());
    assert_eq!(req.hop_count, 127, "a multihop request's hop count");

    // The route survived the infeasible update untouched.
    assert!(snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel));
}

/// The section 3.8.2.2 request is gated: an infeasible update from a
/// NON-incumbent neighbour whose metric beats nothing (babeld's 512
/// hysteresis) stays silent, and a claim whose seqno sits more than
/// 100 below the record's is "probably a source that lost its seqno"
/// -- no request either (babeld route.c's guards).
#[test]
fn unfeasible_updates_are_gated_by_improvement_and_seqno_distance() {
    let (mut r, h) = babel_session();
    let peer_a = link_local(2);
    let peer_b = link_local(3);
    let dest_bytes = [0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06];
    let teach = frame(vec![
        router_id_tlv(PEER_ID),
        update_tlv(2, 64, 0, 0, &dest_bytes, 5, 10),
    ]);
    r.babel_note_peer(h, peer_a);
    r.feed_input(h, &teach).unwrap();

    // An infeasible update from a second neighbour: same origin, same
    // seqno, worse metric - the sender is not the incumbent and
    // metric + 512 does not beat the selected metric (babeld's
    // hysteresis). No request.
    let marginal = frame(vec![
        router_id_tlv(PEER_ID),
        update_tlv(2, 64, 0, 0, &dest_bytes, 5, 200),
    ]);
    r.babel_note_peer(h, peer_b);
    r.feed_input(h, &marginal).unwrap();
    assert!(
        r.babel_take_generated_seqno_requests(h, usize::MAX)
            .is_empty(),
        "a marginal infeasible update from a non-incumbent stays silent"
    );

    // A seqno far below the record's (5 - 120, wrapping) is babeld's
    // lost-seqno shape: infeasible and too far away to request.
    let lost = frame(vec![
        router_id_tlv(PEER_ID),
        update_tlv(2, 64, 0, 0, &dest_bytes, 5u16.wrapping_sub(120), 10),
    ]);
    r.babel_note_peer(h, peer_b);
    r.feed_input(h, &lost).unwrap();
    assert!(
        r.babel_take_generated_seqno_requests(h, usize::MAX)
            .is_empty(),
        "a source that lost its seqno is left to time out"
    );
}

/// babeld's `force` arm: when the selected route is past 7/8 of its
/// hold time, even a marginal infeasible update from a non-incumbent
/// neighbour asks the origin for a fresh seqno - the route is about to
/// expire and the request is the recovery path.
#[test]
fn an_old_selected_route_forces_the_seqno_request() {
    let (mut r, h) = babel_session();
    let peer_a = link_local(2);
    let peer_b = link_local(3);
    let dest_bytes = [0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06];
    let teach = frame(vec![
        router_id_tlv(PEER_ID),
        update_tlv(2, 64, 0, 0, &dest_bytes, 5, 10),
    ]);
    r.babel_note_peer(h, peer_a);
    r.feed_input_at(h, &teach, 0, 0).unwrap();

    // 27 s later (hold = 30 s for interval 300: 7/8 = 26.25 s) the
    // same marginal infeasible update that stayed silent above now
    // rings the origin - the selected route is old.
    let marginal = frame(vec![
        router_id_tlv(PEER_ID),
        update_tlv(2, 64, 0, 0, &dest_bytes, 5, 200),
    ]);
    r.babel_note_peer(h, peer_b);
    r.feed_input_at(h, &marginal, 27_000, 0).unwrap();
    let requests = r.babel_take_generated_seqno_requests(h, usize::MAX);
    assert_eq!(
        requests.len(),
        1,
        "an old selected route forces the request"
    );
    assert_eq!(requests[0].0, peer_b);
    assert_eq!(requests[0].1.seqno, 6);
}

/// RFC 8966 section 4.5.2: the omitted octets of a compressed Update come
/// from "a previous Update TLV ... with the same address encoding" -
/// an AE the receiver skips (AE 3, link-local IPv6, or an unknown AE)
/// cannot seed the v6 default prefix, whatever flags it carries.
/// babeld's default-prefix switch has no AE 3 case and its `known_ae`
/// gate ignores unknown AEs; BIRD answers PARSE_IGNORE for both. A
/// peer that sends [AE 3 or unknown AE, Prefix flag, prefix X] and
/// then [AE 2, Omitted > 0] must fail to install a route: without the
/// gate the compressed Update expands against X and the router learns
/// a prefix the peer never announced.
#[test]
fn skipped_ae_update_cannot_seed_v6_compression_on_the_wire() {
    for ae in [3u8, 5u8] {
        let (mut r, h) = babel_session();
        // The seed: an Update of a skipped AE carrying the Prefix
        // flag, naming fd10:127:286:6::/64-shaped octets.
        let seed = update_tlv(
            ae,
            64,
            Update::FLAG_PREFIX,
            0,
            &[0xfd, 0x10, 0x01, 0x27, 0x02, 0x86, 0x00, 0x06],
            3,
            100,
        );
        // The compressed follow-up: an AE 2 Update for a /64 that
        // omits the first two octets - legal only against a v6
        // default prefix the same packet saved (section 4.5.2).
        let compressed = update_tlv(2, 64, 0, 2, &[0x00, 0x02, 0x86, 0x01, 0x1e, 0x00], 3, 100);
        let bytes = frame(vec![
            router_id_tlv(PEER_ID),
            Tlv::new(
                TlvType::NextHop,
                NextHop {
                    ae: 2,
                    address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
                }
                .encode(),
            ),
            seed,
            compressed,
        ]);
        r.feed_input(h, &bytes).unwrap();
        assert!(
            !snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel),
            "an AE {ae} Prefix-flag Update must not seed the v6 compression state"
        );
        // The prefix the polluted expansion would produce: the seed's
        // first two octets (fd10) ahead of the compressed Update's
        // in-band octets - a prefix the peer never announced.
        let polluted = Prefix::new_v6(
            [
                0xfd, 0x10, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            64,
        );
        assert!(
            !snapshot_has(r.as_ref(), polluted, Protocol::Babel),
            "the compressed AE 2 Update must not expand against a skipped AE's octets"
        );
        // Control: the same compressed Update after a genuine AE 2
        // Prefix-flag Update of the same leading octets applies - the
        // pair installs fd00:286:11e:6::/64, proving the compressed
        // shape itself is well-formed and the gate is what stopped it.
        let (mut r2, h2) = babel_session();
        let v6_seed = update_tlv(
            2,
            64,
            Update::FLAG_PREFIX,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            100,
        );
        let bytes2 = frame(vec![
            router_id_tlv(PEER_ID),
            Tlv::new(
                TlvType::NextHop,
                NextHop {
                    ae: 2,
                    address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
                }
                .encode(),
            ),
            v6_seed,
            update_tlv(2, 64, 0, 2, &[0x00, 0x02, 0x86, 0x01, 0x1e, 0x00], 4, 100),
        ]);
        r2.feed_input(h2, &bytes2).unwrap();
        assert!(
            snapshot_has(r2.as_ref(), fd00_6(), Protocol::Babel),
            "the control: a genuine AE 2 seed lets the same compressed Update apply"
        );
    }
}

/// RFC 8966 section 4.1.4 with section 4.6.10/section 4.6.11: the AE names the
/// address family, so an AE 1 request cannot name a prefix wider than the
/// family - the decoder refuses the TLV, the router never resolves it, and no
/// route-request answer or seqno-request forward fires for a family-oversized
/// shape.
#[test]
fn request_plen_beyond_the_family_never_resolves() {
    let (mut r, h) = babel_session();
    // Five prefix octets, so the framing check cannot reject the TLV
    // first - the family bound is what has to fire.
    let over = [1u8, 33, 203, 0, 113, 7, 7];
    assert!(RouteRequest::decode(&over).is_none());
    let mut seqno = vec![1u8, 33, 0, 42, 3, 0];
    seqno.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    seqno.extend_from_slice(&[203, 0, 113, 7, 7]);
    assert!(SeqnoRequest::decode(&seqno).is_none());
    // The wire shape a hostile peer would send: feeding it must leave
    // no state - no route-request answer and no seqno forward.
    let bytes = frame(vec![
        Tlv::new(TlvType::RouteRequest, over.to_vec()),
        Tlv::new(TlvType::SeqnoRequest, seqno),
    ]);
    r.feed_input(h, &bytes).unwrap();
    assert!(!r.babel_take_route_request(h));
    assert!(r.babel_take_seqno_forwards(h, usize::MAX).is_empty());
}

/// RFC 8966 section 4.4.2/section 4.5: a Router-Id or Next Hop TLV whose tail
/// carries an unknown mandatory sub-TLV is ignored as a TLV - but its
/// parser state still advances, before the tail is judged. The packet
/// walk therefore establishes the router-id and the per-family next
/// hop from the fixed parts, and the following Update applies with
/// them; a decoder that refused the whole TLV lost the router-id (the
/// Update then had no source and was dropped) and the next hop (the
/// Update fell back to the neighbour's own address) the moment a peer
/// grew a mandatory sub-TLV on these TLVs.
#[test]
fn router_id_with_mandatory_tail_still_seeds_updates() {
    let (mut r, h) = babel_session();
    // The Router-Id TLV with an unknown mandatory sub-TLV tail (the
    // 0xc0 type byte carries the mandatory bit).
    let mut rid = RouterIdTlv { id: PEER_ID }.encode().to_vec();
    rid.extend_from_slice(&[0xc0, 0, 0x01]);
    let v6_nh = Tlv::new(
        TlvType::NextHop,
        NextHop {
            ae: 2,
            address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        }
        .encode(),
    );
    let bytes = frame(vec![
        Tlv::new(TlvType::RouterId, rid),
        v6_nh,
        update_tlv(
            2,
            64,
            Update::FLAG_PREFIX,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            100,
        ),
    ]);
    r.feed_input(h, &bytes).unwrap();
    assert!(
        snapshot_has(r.as_ref(), fd00_6(), Protocol::Babel),
        "the Update must install with the router-id the mandatory-sub-TLV \
         tail ignored: without it a finite-metric Update has no source \
         and is dropped"
    );
}

/// The Next Hop half of the same rule: the per-family next hop is
/// parser state, so a mandatory tail cannot cost the Update its
/// advertised next hop - without it the Update falls back to the
/// neighbour's own address.
#[test]
fn next_hop_with_mandatory_tail_still_seeds_updates() {
    let (mut r, h) = babel_session();
    let mut nh = NextHop {
        ae: 2,
        address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
    }
    .encode();
    nh.extend_from_slice(&[0x84, 2, 0, 0]);
    let bytes = frame(vec![
        router_id_tlv(PEER_ID),
        Tlv::new(TlvType::NextHop, nh),
        update_tlv(
            2,
            64,
            Update::FLAG_PREFIX,
            0,
            &[0xfd, 0x00, 0x02, 0x86, 0x01, 0x1e, 0x00, 0x06],
            3,
            100,
        ),
    ]);
    r.feed_input(h, &bytes).unwrap();
    let route = rib_route(r.as_ref(), fd00_6());
    assert_eq!(
        route.next_hop,
        Some(IpAddr::V6([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2
        ])),
        "the Update must take its next hop from the Next Hop TLV the \
         mandatory sub-TLV tail ignored, not fall back to the peer's \
         own address"
    );
}
