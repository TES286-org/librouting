use super::*;
use crate::message::update::Nlri;
use crate::path::AsPath;
use lr_core::addr::IpAddr;
use lr_core::addr::Prefix;

fn make_peer_pair() -> (BgpPeer, BgpPeer) {
    let cfg1 = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let cfg2 = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    (BgpPeer::new(cfg1), BgpPeer::new(cfg2))
}

fn make_ibgp_pair() -> (BgpPeer, BgpPeer) {
    let cfg1 = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    let cfg2 = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    (BgpPeer::new(cfg1), BgpPeer::new(cfg2))
}

/// FRR's `bgp_distance_apply` (bgpd/bgp_route.c over
/// lib/frrdistance.h): the session kind, not the protocol name, picks
/// the BGP arm of the distance split - a plain eBGP session's paths
/// carry 20, an iBGP session's 200. The confederation variants grade
/// with the internal arm exactly like FRR's `peer_sort`.
#[test]
fn installed_route_distance_follows_the_session_kind() {
    fn installed_distance(mut a: BgpPeer, mut b: BgpPeer) -> u32 {
        establish(&mut a, &mut b);
        assert!(b.advertise(&as4_route(&[64513, 64599])));
        let actions = a.feed_bytes(&b.drain_outgoing()).unwrap();
        actions
            .into_iter()
            .find_map(|action| match action {
                BgpAction::InstallRoute(route) => Some(route.preference.admin_distance),
                _ => None,
            })
            .expect("the session must install the path")
    }
    let (a, b) = make_peer_pair();
    assert_eq!(
        installed_distance(a, b),
        lr_core::rib::BGP_ADMIN_DISTANCE_EBGP,
        "an eBGP-learned path carries distance 20"
    );
    let (a, b) = make_ibgp_pair();
    assert_eq!(
        installed_distance(a, b),
        lr_core::rib::BGP_ADMIN_DISTANCE_IBGP,
        "an iBGP-learned path carries distance 200 - it must not \
         outrank OSPF (110) or Babel (100) in a cross-protocol merge"
    );
    // A confederation-external session grades with the internal arm
    // (FRR `peer_sort` answers BGP_PEER_CONFED, the else branch of
    // `bgp_distance_apply`).
    use crate::role::ConfederationConfig;
    let mut cfg1 = PeerConfig::new(Asn(64512), Asn(64520), RouterId::from_v4([10, 0, 0, 1]));
    let mut cfg2 = PeerConfig::new(Asn(64520), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    let confed = ConfederationConfig::new(vec![64512, 64513, 64520]);
    cfg1.confederation = Some(confed.clone());
    cfg2.confederation = Some(confed);
    let (a, b) = (BgpPeer::new(cfg1), BgpPeer::new(cfg2));
    assert_eq!(
        installed_distance(a, b),
        lr_core::rib::BGP_ADMIN_DISTANCE_IBGP,
        "a confederation session carries the internal distance"
    );
}

/// One valid IPv4 announcement carrying the optional RR loop-detection
/// attributes (RFC 4456 section 8) when supplied.
fn rr_update(originator: Option<[u8; 4]>, clusters: &[[u8; 4]]) -> Update {
    let mut u = Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::new().encode_4(),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![192, 0, 2, 1],
    ));
    if let Some(id) = originator {
        u.attributes.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::OriginatorId,
            id.to_vec(),
        ));
    }
    if !clusters.is_empty() {
        let value: Vec<u8> = clusters.iter().flatten().copied().collect();
        u.attributes.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::ClusterList,
            value,
        ));
    }
    u.nlri.push(Nlri::plain(lr_core::addr::Prefix::new_v4(
        [203, 0, 113, 0],
        24,
    )));
    u
}

/// Drive a peer pair through the OPEN/KEEPALIVE handshake to Established.
fn establish(a: &mut BgpPeer, b: &mut BgpPeer) {
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    let a_ka = a.drain_outgoing();
    let b_ka = b.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    b.feed_bytes(&a_ka).unwrap();
    assert!(a.is_established() && b.is_established());
}

#[test]
fn basic_establishment() {
    let (mut a, mut b) = make_peer_pair();
    // Start both peers; each enqueues OPEN.
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    // Drain OPENs from each.
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    // A's OPEN is 19-byte header + body.
    assert!(a_open.len() >= 29);
    assert_eq!(a_open[18], 1); // type = OPEN
                               // Cross-feed OPENs.
    let _ = b.feed_bytes(&a_open).unwrap();
    assert_eq!(b.state(), BgpState::OpenConfirm);
    let _ = a.feed_bytes(&b_open).unwrap();
    assert_eq!(a.state(), BgpState::OpenConfirm);
    // Drain KEEPALIVEs each enqueued in OpenConfirm.
    let b_ka = b.drain_outgoing();
    assert_eq!(b_ka[18], 4); // type = KEEPALIVE
    let a_ka = a.drain_outgoing();
    assert_eq!(a_ka[18], 4);
    // Cross-feed KEEPALIVEs -> both go Established.
    let _ = a.feed_bytes(&b_ka).unwrap();
    assert!(a.is_established());
    let _ = b.feed_bytes(&a_ka).unwrap();
    assert!(b.is_established());
}

/// draft-ietf-idr-addpath-paths-limit-00 section 3: each side's capability
/// value is the number of paths it is willing to receive. After the
/// handshake the peer's value caps our egress, our own value caps our
/// ingress, and the two directions never merge.
#[test]
fn paths_limit_negotiates_per_direction() {
    use lr_core::nlri::NlriFamily;
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.add_path = true;
    cfg_a.paths_limit = vec![(1, 1, 4)];
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.add_path = true;
    cfg_b.paths_limit = vec![(1, 1, 2)];
    let mut a = BgpPeer::new(cfg_a);
    let mut b = BgpPeer::new(cfg_b);
    establish(&mut a, &mut b);
    assert_eq!(a.paths_limit_tx_for(NlriFamily::IPV4_UNICAST), Some(2));
    assert_eq!(a.paths_limit_rx_for(NlriFamily::IPV4_UNICAST), Some(4));
    assert_eq!(b.paths_limit_tx_for(NlriFamily::IPV4_UNICAST), Some(4));
    assert_eq!(b.paths_limit_rx_for(NlriFamily::IPV4_UNICAST), Some(2));
    // Families without an advertised tuple stay uncapped.
    assert_eq!(a.paths_limit_tx_for(NlriFamily::IPV6_UNICAST), None);
    assert_eq!(a.paths_limit_rx_for(NlriFamily::IPV6_UNICAST), None);
}

/// The peer's PATHS-LIMIT is meaningful only when AddPath transmit
/// was negotiated for the family (draft section 3).
#[test]
fn paths_limit_ignored_without_add_path() {
    use lr_core::nlri::NlriFamily;
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.paths_limit = vec![(1, 1, 4)];
    let cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    let mut a = BgpPeer::new(cfg_a);
    let mut b = BgpPeer::new(cfg_b);
    establish(&mut a, &mut b);
    assert_eq!(a.paths_limit_tx_for(NlriFamily::IPV4_UNICAST), None);
    assert_eq!(a.paths_limit_rx_for(NlriFamily::IPV4_UNICAST), None);
}

#[test]
fn open_with_4byte_asn_capability() {
    let cfg = PeerConfig::new(Asn(70000), Asn(80000), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = BgpPeer::new(cfg);
    peer.step(BgpEvent::ManualStart);
    peer.step(BgpEvent::TransportOpen);
    let out = peer.drain_outgoing();
    let body = &out[19..];
    assert_eq!(body[0], 4); // version
    let as16 = u16::from_be_bytes([body[1], body[2]]);
    assert_eq!(as16, 23456); // AS_TRANS
}

/// RFC 5065 section 4: a confederation session accepts another Member-AS from
/// the local confederation, but an AS outside the confederation is still
/// a Bad Peer AS.
#[test]
fn confederation_peer_as_is_checked_against_the_member_list() {
    use crate::role::ConfederationConfig;

    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.confederation_member = true;
    cfg.confederation = Some(ConfederationConfig::new(vec![64512, 64513, 64514]));
    let mut peer = BgpPeer::new(cfg);
    peer.step(BgpEvent::ManualStart);
    peer.step(BgpEvent::TransportOpen);
    let _ = peer.drain_outgoing();
    peer.step(BgpEvent::Message(BgpMessage::Open(Open::new(
        Asn(64514),
        90,
        RouterId::from_v4([10, 0, 0, 9]),
    ))));
    assert_eq!(
        peer.state(),
        BgpState::OpenConfirm,
        "a Member-AS from the same confederation must be accepted"
    );

    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.confederation_member = true;
    cfg.confederation = Some(ConfederationConfig::new(vec![64512, 64513, 64514]));
    let mut peer = BgpPeer::new(cfg);
    peer.step(BgpEvent::ManualStart);
    peer.step(BgpEvent::TransportOpen);
    let _ = peer.drain_outgoing();
    peer.step(BgpEvent::Message(BgpMessage::Open(Open::new(
        Asn(65000),
        90,
        RouterId::from_v4([10, 0, 0, 9]),
    ))));
    assert_eq!(peer.state(), BgpState::Idle);
    assert_eq!(
        notification_code_subcode(&peer.drain_outgoing()),
        Some((2, 2)),
        "an AS outside the confederation is a Bad Peer AS"
    );
}

/// RFC 4271 section 6.2: the Unsupported Version Number NOTIFICATION carries
/// a 2-octet Data field naming a locally supported version - the
/// highest one below the peer's bid when the peer bid above every
/// supported version, the lowest supported one otherwise.
#[test]
fn unsupported_version_notification_carries_the_supported_version() {
    let mut peer = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    peer.step(BgpEvent::ManualStart);
    peer.step(BgpEvent::TransportOpen);
    let _ = peer.drain_outgoing(); // local OPEN
    let mut open = Open::new(Asn(64513), 90, RouterId::from_v4([10, 0, 0, 2]));
    open.version = 5;
    peer.step(BgpEvent::Message(BgpMessage::Open(open)));
    assert_eq!(peer.state(), BgpState::Idle);
    let wire = peer.drain_outgoing();
    let msg = crate::codec::BgpCodec::new()
        .decode_slice(&wire)
        .unwrap()
        .unwrap();
    match msg {
        BgpMessage::Notification(n) => {
            assert_eq!(n.error_code, 2);
            assert_eq!(n.error_subcode, 1);
            assert_eq!(
                n.data,
                vec![0, 4],
                "the Data field names version 4, the only locally supported version"
            );
        }
        other => panic!("expected a NOTIFICATION, got {other:?}"),
    }
}

#[test]
fn reset_clears_state() {
    let mut p = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([1, 2, 3, 4]),
    ));
    p.step(BgpEvent::ManualStart);
    p.step(BgpEvent::TransportOpen);
    assert_eq!(p.state(), BgpState::OpenSent);
    p.reset();
    assert_eq!(p.state(), BgpState::Idle);
    assert!(!p.is_established());
}

/// Drive one peer into OpenSent with the configured local role and
/// feed a hand-built OPEN carrying the peer's role capability.
fn role_handshake(
    local_role: (crate::role::OtcRole, bool),
    peer_role: Option<u8>,
) -> (BgpState, Vec<u8>) {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.bgp_role = Some(local_role);
    let mut peer = BgpPeer::new(cfg);
    peer.step(BgpEvent::ManualStart);
    peer.step(BgpEvent::TransportOpen);
    let _ = peer.drain_outgoing(); // local OPEN
    let mut open = Open::new(Asn(64513), 90, RouterId::from_v4([10, 0, 0, 2]));
    if let Some(role) = peer_role {
        open.params.push(crate::message::open::OpenParam {
            param_type: crate::message::open::OpenParam::PARAM_TYPE_CAPABILITY,
            value: Capability::encode_set(&[Capability::bgp_role(role)]),
        });
    }
    peer.step(BgpEvent::Message(BgpMessage::Open(open)));
    (peer.state(), peer.drain_outgoing())
}

fn notification_code_subcode(wire: &[u8]) -> Option<(u8, u8)> {
    let msg = crate::codec::BgpCodec::new().decode_slice(wire).ok()??;
    match msg {
        BgpMessage::Notification(n) => Some((n.error_code, n.error_subcode)),
        _ => None,
    }
}

/// Drive one peer through ManualStart/TransportOpen into OpenSent and
/// feed it a hand-built OPEN from the configured peer identity.
fn receive_open(
    cfg: PeerConfig,
    peer_as: Asn,
    peer_id: RouterId,
    params: Vec<crate::message::open::OpenParam>,
) -> (BgpState, Vec<u8>) {
    let mut peer = BgpPeer::new(cfg);
    peer.step(BgpEvent::ManualStart);
    peer.step(BgpEvent::TransportOpen);
    let _ = peer.drain_outgoing(); // local OPEN
    let mut open = Open::new(peer_as, 90, peer_id);
    open.params = params;
    peer.step(BgpEvent::Message(BgpMessage::Open(open)));
    (peer.state(), peer.drain_outgoing())
}

#[test]
fn open_with_zero_bgp_identifier_is_refused() {
    // RFC 4271 section 6.1 / RFC 6286 section 2.2: FRR and BIRD both send OPEN
    // error 2/3 (Bad BGP Identifier) for a zero identifier; lr sends
    // the received ID as the NOTIFICATION data the same way.
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let (state, out) = receive_open(cfg, Asn(64513), RouterId::from_v4([0, 0, 0, 0]), vec![]);
    assert_eq!(state, BgpState::Idle);
    assert_eq!(notification_code_subcode(&out), Some((2, 3)));
    // The NOTIFICATION carries the offending identifier as its data.
    let msg = crate::codec::BgpCodec::new()
        .decode_slice(&out)
        .unwrap()
        .unwrap();
    if let BgpMessage::Notification(n) = msg {
        assert_eq!(n.data, vec![0, 0, 0, 0]);
    } else {
        panic!("expected a NOTIFICATION");
    }
}

#[test]
fn open_with_duplicate_bgp_identifier_on_ibgp_is_refused() {
    // RFC 6286 section 2.2: AS-wide uniqueness - a duplicate with the local
    // speaker's own ID on an iBGP session is a Bad BGP Identifier.
    let cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    let (state, out) = receive_open(cfg, Asn(64512), RouterId::from_v4([10, 0, 0, 1]), vec![]);
    assert_eq!(state, BgpState::Idle);
    assert_eq!(notification_code_subcode(&out), Some((2, 3)));
}

#[test]
fn open_with_duplicate_bgp_identifier_on_ebgp_is_accepted() {
    // The duplicate check is an iBGP-scope rule: FRR gates it on
    // `peer->sort == BGP_PEER_IBGP` and BIRD on `p->is_internal`, so
    // two eBGP speakers that happen to share an identifier still
    // form the session.
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let (state, out) = receive_open(cfg, Asn(64513), RouterId::from_v4([10, 0, 0, 1]), vec![]);
    assert_eq!(state, BgpState::OpenConfirm);
    assert_eq!(out.get(18).copied(), Some(4)); // KEEPALIVE
}

#[test]
fn open_with_unknown_optional_parameter_is_refused() {
    // RFC 4271 section 6.2: an unrecognized Optional Parameter gets subcode 4
    // (Unsupported Optional Parameter) - FRR's `bgp_open_option_parse`
    // default arm and BIRD's `bgp_read_options` else arm both reject
    // the session instead of silently dropping the parameter. Type 1
    // (Authentication Information) is the parameter a legacy peer
    // would actually try to negotiate.
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let params = vec![crate::message::open::OpenParam {
        param_type: 1, // Authentication Information
        value: vec![0],
    }];
    let (state, out) = receive_open(cfg, Asn(64513), RouterId::from_v4([10, 0, 0, 2]), params);
    assert_eq!(state, BgpState::Idle);
    assert_eq!(notification_code_subcode(&out), Some((2, 4)));
}

#[test]
fn open_with_a_malformed_capability_chain_is_refused() {
    // A capability chain whose declared lengths overrun the
    // parameter's value is a malformed OPEN (RFC 4271 section 6.2). FRR's
    // `bgp_capability_parse` and BIRD's `bgp_read_capabilities` both
    // answer an Open Message Error with subcode 0 for the shape; the
    // old lenient decode instead stopped at the corrupt TLV and hid
    // that capability and every one behind it - a corrupt
    // Four-Octet-AS length downgraded the session to 2-byte AS_PATH
    // (RFC 6793 section 4.2.2) instead of refusing the peer.
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    // The Four-Octet-AS header promises 4 value octets but only 3
    // remain, with a Route Refresh capability behind it that must
    // not be silently negotiated either.
    let params = vec![crate::message::open::OpenParam {
        param_type: crate::message::open::OpenParam::PARAM_TYPE_CAPABILITY,
        value: vec![0x41, 0x04, 0x00, 0x01, 0x11, 0x02, 0x00],
    }];
    let (state, out) = receive_open(cfg, Asn(64513), RouterId::from_v4([10, 0, 0, 2]), params);
    assert_eq!(state, BgpState::Idle);
    assert_eq!(notification_code_subcode(&out), Some((2, 0)));
}

#[test]
fn open_with_a_malformed_as4_capability_is_refused() {
    // RFC 6793 section 4: the Four-Octet-AS capability value is exactly
    // 4 bytes. A decoded capability with a different value length is a
    // malformed OPEN, the same way an overrunning chain is: FRR rejects
    // it in `bgp_capability_length_check`'s per-code table and again in
    // `bgp_capability_as4` (both Open Message Error subcode 0), and
    // BIRD's `bgp_read_capabilities` case 65 does the same. Accepting
    // the shape kept the session alive with the codec switched to
    // 4-byte AS_PATH while the AS number itself could not be read
    // back from the value.
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    // A well-formed Route Refresh in front of the malformed
    // Four-Octet-AS (2 value bytes instead of 4): the refusal must
    // not depend on the capability's position in the chain.
    let params = vec![crate::message::open::OpenParam {
        param_type: crate::message::open::OpenParam::PARAM_TYPE_CAPABILITY,
        value: vec![0x02, 0x00, 0x41, 0x02, 0xfd, 0xbf],
    }];
    let (state, out) = receive_open(cfg, Asn(64513), RouterId::from_v4([10, 0, 0, 2]), params);
    assert_eq!(state, BgpState::Idle);
    assert_eq!(notification_code_subcode(&out), Some((2, 0)));
}

#[test]
fn role_mismatch_raises_open_error_11() {
    use crate::role::OtcRole;
    let (state, out) = role_handshake((OtcRole::Provider, false), Some(0)); // Provider/Provider
    assert_eq!(state, BgpState::Idle);
    assert_eq!(notification_code_subcode(&out), Some((2, 11)));
}

#[test]
fn role_complementary_pair_reaches_open_confirm() {
    use crate::role::OtcRole;
    let (state, out) = role_handshake((OtcRole::Provider, false), Some(3)); // Customer
    assert_eq!(state, BgpState::OpenConfirm);
    assert_eq!(out.get(18).copied(), Some(4)); // KEEPALIVE
}

#[test]
fn role_strict_mode_rejects_missing_peer_capability() {
    use crate::role::OtcRole;
    let (state, out) = role_handshake((OtcRole::Provider, true), None);
    assert_eq!(state, BgpState::Idle);
    assert_eq!(notification_code_subcode(&out), Some((2, 11)));
}

#[test]
fn role_lenient_mode_allows_missing_peer_capability() {
    use crate::role::OtcRole;
    let (state, _out) = role_handshake((OtcRole::Provider, false), None);
    assert_eq!(state, BgpState::OpenConfirm);
}

/// RFC 6793 section 4.2.2: when the peer's OPEN lacks the 4-octet-AS
/// capability the session must downgrade both directions to 2-byte
/// AS_PATH encoding - BIRD/FRR would reject 4-byte paths otherwise.
#[test]
fn as4_downgrades_when_peer_lacks_capability() {
    let mut peer = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    peer.step(BgpEvent::ManualStart);
    peer.step(BgpEvent::TransportOpen);
    assert!(peer.cfg.asn4); // we advertise the capability
                            // Hand-craft an OPEN *without* any capabilities.
    let open = Open::new(Asn(64513), 90, RouterId::from_v4([10, 0, 0, 2]));
    let (state, _) = {
        // handle_open_in_opensent is private; drive through step().
        let ev = BgpEvent::Message(BgpMessage::Open(open));
        let actions = peer.step(ev);
        (peer.state(), actions)
    };
    let _ = state;
    // The downgrade applies to the codec for the session's lifetime,
    // not to the configured capability - a re-establishment must
    // re-negotiate fresh (RFC 6793 negotiation is per-session).
    assert!(peer.cfg.asn4, "configured capability is unchanged");
    assert!(
        !peer.codec.asn4_active(),
        "session codec must downgrade to 2-byte AS_PATH"
    );
}

/// A route bag for the AS4 wire tests: ORIGIN + AS_PATH (canonical
/// 4-byte, as the router stores it) + NEXT_HOP.
fn as4_route(as_path: &[u32]) -> Route {
    use crate::path::{AttrType, PathAttrFlags, PathAttribute, PathAttributes};
    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence(as_path.iter().copied().map(Asn)).encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![192, 0, 2, 1],
    ));
    Route {
        key: RouteKey::new(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer: 7 },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, as_path.len() as u32),
        next_hop: Some(IpAddr::V4([192, 0, 2, 1])),
        attributes: attrs.into(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    }
}

/// RFC 6793 section 4.2.2 + section 4.2.3, both directions on the wire: a NEW
/// speaker (asn4 configured) paired with an OLD peer (no capability
/// in the OPEN) exchanges 2-byte AS_PATHs. The OLD side's UPDATE
/// decodes on the NEW side (the previous config-driven decode read
/// the 4-byte width and dropped every announcement), the non-mappable
/// AS rides AS_TRANS in the AS_PATH and AS4_PATH recovers it, and the
/// NEW side's egress carries the same pair.
#[test]
fn as4_old_peer_session_wire_bytes() {
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    let mut b_cfg = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    b_cfg.asn4 = false; // OLD speaker: no capability in the OPEN
    let mut b = BgpPeer::new(b_cfg);
    establish(&mut a, &mut b);
    assert!(!a.codec.asn4_active(), "session downgraded on the NEW side");
    assert!(!b.codec.asn4_active());

    // OLD -> NEW: a 2-byte AS_PATH with AS_TRANS where 70000 does not
    // fit, plus the AS4_PATH that carries the real value.
    assert!(b.advertise(&as4_route(&[70000])));
    let wire = b.drain_outgoing();
    // The 2-byte AS_PATH segment: Seq(64513 prepended, 23456).
    let as_trans = 23_456u16.to_be_bytes();
    assert!(
        window_contains(&wire, &as_trans),
        "the non-mappable AS is represented by AS_TRANS on the 2-byte path"
    );
    let actions = a.feed_bytes(&wire).unwrap();
    let installed: Vec<_> = actions
        .iter()
        .filter_map(|x| match x {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(installed.len(), 1, "the announcement must not be dropped");
    let path = {
        let bag: crate::path::PathAttributes = installed[0].attributes.clone().into();
        bag.as_path()
            .expect("canonical 4-byte AS_PATH in the route bag")
    };
    assert_eq!(
        path,
        AsPath::from_sequence([Asn(64513), Asn(70000)]),
        "the local AS was prepended and the AS4_PATH recovered 70000"
    );

    // NEW -> OLD: the same pair in the other direction.
    assert!(a.advertise(&as4_route(&[70000])));
    let wire_a = a.drain_outgoing();
    assert!(
        window_contains(&wire_a, &as_trans),
        "egress to the OLD peer encodes AS_TRANS in the AS_PATH"
    );
    assert!(
        wire_a.windows(3).any(|w| w == [0xc0, 17, 10].as_slice()),
        "the optional-transitive AS4_PATH attribute (flags 0xc0, type 17, \
         10-octet value) is attached"
    );
    let actions_b = b.feed_bytes(&wire_a).unwrap();
    let installed_b: Vec<_> = actions_b
        .iter()
        .filter_map(|x| match x {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(installed_b.len(), 1, "the OLD-configured side also accepts");
    let bag_b: crate::path::PathAttributes = installed_b[0].attributes.clone().into();
    assert_eq!(
        bag_b.as_path().unwrap(),
        AsPath::from_sequence([Asn(64512), Asn(70000)])
    );
}

#[test]
fn as4_legacy_session_transfers_a_full_sequence_after_prepend() {
    let mut sender = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    let mut legacy = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    legacy.asn4 = false;
    let mut receiver = BgpPeer::new(legacy);
    establish(&mut sender, &mut receiver);
    let original = vec![70000; usize::from(u8::MAX)];
    assert!(sender.advertise(&as4_route(&original)));
    let actions = receiver.feed_bytes(&sender.drain_outgoing()).unwrap();
    let path = actions
        .into_iter()
        .find_map(|action| match action {
            BgpAction::InstallRoute(route) => {
                crate::path::PathAttributes::from(route.attributes).as_path()
            }
            _ => None,
        })
        .expect("the legacy session must install the path");
    assert_eq!(path.segments.len(), 2);
    assert_eq!(path.segments[0].ases, [Asn(64512)]);
    assert_eq!(path.segments[1].ases, vec![Asn(70000); original.len()]);
}

/// RFC 6793 section 4.1: between NEW speakers the AS_PATH is 4-byte in both
/// directions and an AS4_PATH that arrives anyway is discarded - the
/// wire AS_PATH is the canonical path, not overridable by the
/// attribute the RFC forbids on this session type.
#[test]
fn as4_new_peer_session_discards_as4_path() {
    use crate::path::{AttrType, PathAttrFlags, PathAttribute};
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    assert!(a.codec.asn4_active() && b.codec.asn4_active());

    // Hand-craft b's UPDATE: a legitimate 4-byte AS_PATH plus a
    // forged AS4_PATH that would override it if reconciled.
    let mut attrs = crate::path::PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64513), Asn(100)]).encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::As4Path,
        AsPath::from_sequence([Asn(64513), Asn(66_000_000)]).encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![192, 0, 2, 1],
    ));
    let mut u = crate::message::update::Update::new();
    u.attributes = attrs;
    u.nlri
        .push(Nlri::plain(Prefix::new_v4([203, 0, 113, 0], 24)));
    let tx = crate::codec::BgpCodec::new().with_asn4(true);
    let bytes = tx
        .encode_vec(&crate::message::BgpMessage::Update(u))
        .unwrap();
    let actions = a.feed_bytes(&bytes).unwrap();
    let installed: Vec<_> = actions
        .iter()
        .filter_map(|x| match x {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(installed.len(), 1);
    let bag: crate::path::PathAttributes = installed[0].attributes.clone().into();
    assert_eq!(
        bag.as_path().unwrap(),
        AsPath::from_sequence([Asn(64513), Asn(100)]),
        "section 4.1: the AS4_PATH from a NEW speaker is discarded, not merged"
    );

    // Egress on a negotiated session never attaches AS4_PATH.
    assert!(a.advertise(&as4_route(&[70000])));
    let wire = a.drain_outgoing();
    assert!(
        !wire.windows(2).any(|w| w == [0xc0, 17].as_slice()),
        "no AS4_PATH attribute toward a NEW peer"
    );
    assert!(
        wire.windows(4).any(|w| w == 70000u32.to_be_bytes()),
        "the AS_PATH itself is 4-byte encoded"
    );
}

/// RFC 6793 section 4.1: between NEW speakers AS4_AGGREGATOR must not be
/// carried; one that arrives anyway is discarded while processing
/// continues. The canonical bag keeps the four-octet AGGREGATOR, and
/// egress re-emits exactly that - never the AS4 twin.
#[test]
fn as4_new_session_discards_as4_aggregator() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);

    let mut attrs = crate::path::PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64513)]).encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![192, 0, 2, 1],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::Aggregator,
        vec![0, 0, 0, 100, 10, 0, 0, 9],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::As4Aggregator,
        vec![0, 0, 0, 200, 10, 0, 0, 8],
    ));
    let mut u = crate::message::update::Update::new();
    u.attributes = attrs;
    u.nlri
        .push(Nlri::plain(Prefix::new_v4([203, 0, 113, 0], 24)));
    let tx = crate::codec::BgpCodec::new().with_asn4(true);
    let bytes = tx
        .encode_vec(&crate::message::BgpMessage::Update(u))
        .unwrap();
    let actions = a.feed_bytes(&bytes).unwrap();
    let installed: Vec<_> = actions
        .iter()
        .filter_map(|x| match x {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(installed.len(), 1);
    let bag: crate::path::PathAttributes = installed[0].attributes.clone().into();
    let agg = bag.aggregator().expect("the AGGREGATOR stands");
    assert_eq!(agg.asn, Asn(100));
    assert_eq!(agg.speaker, [10, 0, 0, 9]);
    assert!(
        bag.get(AttrType::As4Aggregator).is_none(),
        "section 4.1: the AS4_AGGREGATOR from a NEW speaker is discarded"
    );

    // Egress toward the NEW peer: the four-octet AGGREGATOR, never
    // the AS4 twin.
    assert!(a.advertise(&installed[0]));
    let wire = a.drain_outgoing();
    assert!(
        window_contains(&wire, &[0xc0, 7, 8, 0, 0, 0, 100, 10, 0, 0, 9]),
        "the AGGREGATOR renders as the four-octet body"
    );
    assert!(
        !window_contains(&wire, &[0xc0, 18, 8, 0, 0, 0, 200, 10, 0, 0, 8]),
        "no AS4_AGGREGATOR is carried toward a NEW peer"
    );
}

/// RFC 6793 section 4.2.3, from an OLD speaker: when the AGGREGATOR and the
/// AS4_AGGREGATOR both arrive, the AS4_AGGREGATOR is the
/// authoritative aggregating node exactly when the AGGREGATOR's AS is
/// AS_TRANS; otherwise the AGGREGATOR stands and the AS4_AGGREGATOR
/// is ignored. Either way the canonical bag carries one AGGREGATOR
/// in the four-octet form.
#[test]
fn as4_legacy_session_reconciles_as4_aggregator() {
    // (aggregator_as, as4_aggregator_as, expect_as, expect_speaker)
    for (agg_as, as4_as, expect_as, expect_speaker) in [
        (23_456u32, 70_000u32, 70_000u32, [10u8, 0, 0, 8]),
        (64513, 70_000, 64513, [10, 0, 0, 9]),
    ] {
        let mut a = BgpPeer::new(PeerConfig::new(
            Asn(64512),
            Asn(64513),
            RouterId::from_v4([10, 0, 0, 1]),
        ));
        let mut b_cfg = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
        b_cfg.asn4 = false; // OLD speaker
        let mut b = BgpPeer::new(b_cfg);
        establish(&mut a, &mut b);
        assert!(!a.codec.asn4_active());

        // Hand-craft the OLD speaker's UPDATE at the 2-byte width.
        let mut attrs = crate::path::PathAttributes::new();
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_transitive(true),
            AttrType::Origin,
            vec![0],
        ));
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_transitive(true),
            AttrType::AsPath,
            AsPath::from_sequence([Asn(64513)]).encode_2(),
        ));
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_transitive(true),
            AttrType::NextHop,
            vec![192, 0, 2, 1],
        ));
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true).set_transitive(true),
            AttrType::Aggregator,
            [(agg_as as u16).to_be_bytes().to_vec(), vec![10, 0, 0, 9]].concat(),
        ));
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true).set_transitive(true),
            AttrType::As4Aggregator,
            [as4_as.to_be_bytes().to_vec(), vec![10, 0, 0, 8]].concat(),
        ));
        let mut u = crate::message::update::Update::new();
        u.attributes = attrs;
        u.nlri
            .push(Nlri::plain(Prefix::new_v4([203, 0, 113, 0], 24)));
        let tx = crate::codec::BgpCodec::new().with_asn4(false);
        let bytes = tx
            .encode_vec(&crate::message::BgpMessage::Update(u))
            .unwrap();
        let actions = a.feed_bytes(&bytes).unwrap();
        let installed: Vec<_> = actions
            .iter()
            .filter_map(|x| match x {
                BgpAction::InstallRoute(r) => Some(r.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(installed.len(), 1, "the announcement stands either way");
        let bag: crate::path::PathAttributes = installed[0].attributes.clone().into();
        let agg = bag.aggregator().expect("one AGGREGATOR in the bag");
        assert_eq!(agg.asn, Asn(expect_as), "section 4.2.3 reconciliation");
        assert_eq!(agg.speaker, expect_speaker);
        assert!(
            bag.get(AttrType::As4Aggregator).is_none(),
            "the canonical bag never carries the AS4 twin"
        );
        assert!(
            bag.get(AttrType::Aggregator)
                .is_some_and(|at| at.value.len() == 8),
            "the stored AGGREGATOR is the canonical four-octet form"
        );
    }
}

/// RFC 6793 section 4.2.2: toward an OLD speaker the AGGREGATOR renders at
/// the 2-octet width - a mappable aggregating AS sends the 6-byte
/// body and MUST NOT send the AS4_AGGREGATOR; a non-mappable AS sends
/// AS_TRANS in the 6-byte body plus the AS4_AGGREGATOR carrying the
/// four-octet value.
#[test]
fn aggregator_renders_at_the_legacy_width() {
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    let mut b_cfg = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    b_cfg.asn4 = false; // OLD speaker
    let mut b = BgpPeer::new(b_cfg);
    establish(&mut a, &mut b);
    assert!(!a.codec.asn4_active());

    for (agg_as, expect_as4_attr) in [(70_000u32, true), (64513u32, false)] {
        let mut route = as4_route(&[agg_as]);
        let mut attrs: crate::path::PathAttributes = route.attributes.clone().into();
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true).set_transitive(true),
            AttrType::Aggregator,
            [agg_as.to_be_bytes().to_vec(), vec![10, 0, 0, 9]].concat(),
        ));
        route.attributes = attrs.into();
        assert!(a.advertise(&route), "the route is announced");
        let wire = a.drain_outgoing();
        let expect_body = if agg_as > 0xffff {
            [23_456u16.to_be_bytes().to_vec(), vec![10, 0, 0, 9]].concat()
        } else {
            [(agg_as as u16).to_be_bytes().to_vec(), vec![10, 0, 0, 9]].concat()
        };
        let mut expect_attr = vec![0xc0, 7, 6];
        expect_attr.extend_from_slice(&expect_body);
        assert!(
            window_contains(&wire, &expect_attr),
            "the 2-octet AGGREGATOR body toward an OLD speaker (AS {agg_as})"
        );
        let as4_attr = [
            vec![0xc0, 18, 8],
            agg_as.to_be_bytes().to_vec(),
            vec![10, 0, 0, 9],
        ]
        .concat();
        assert_eq!(
            window_contains(&wire, &as4_attr),
            expect_as4_attr,
            "the AS4_AGGREGATOR rides exactly when the AS is non-mappable"
        );
    }
}

/// True when `hay` contains `needle` at any 2-byte alignment.
fn window_contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// RFC 4271 section 6.8: a NOTIFICATION received in Established tears the
/// session down to Idle instead of being ignored.
#[test]
fn notification_tears_down_established_session() {
    let (mut a, mut b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    let _ = a.feed_bytes(&b_open).unwrap();
    let _ = b.feed_bytes(&a_open).unwrap();
    let a_ka = a.drain_outgoing();
    let b_ka = b.drain_outgoing();
    let _ = a.feed_bytes(&b_ka).unwrap();
    let _ = b.feed_bytes(&a_ka).unwrap();
    assert!(a.is_established());

    let n = BgpNotification::new(4, 0, vec![]); // Hold Timer Expired
    let actions = a.step(BgpEvent::Message(BgpMessage::Notification(n)));
    assert_eq!(a.state(), BgpState::Idle);
    assert!(!a.is_established());
    assert!(actions.iter().any(|x| matches!(x, BgpAction::Close)));
}

/// RFC 4271 section 6: malformed inbound data must raise the required
/// NOTIFICATION and close the session instead of surfacing a generic
/// parse error to the embedder.
#[test]
fn malformed_update_produces_notification_and_closes() {
    let (mut a, mut b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let _ = a.feed_bytes(&b.drain_outgoing()).unwrap();
    let _ = b.feed_bytes(&a.drain_outgoing()).unwrap();
    let _ = a.feed_bytes(&b.drain_outgoing()).unwrap();
    let _ = b.feed_bytes(&a.drain_outgoing()).unwrap();
    assert!(a.is_established());

    // Craft an UPDATE with a duplicate MP_REACH_NLRI attribute. RFC 7606
    // section 3g keeps that one a session reset - a repeated
    // MP_REACH_NLRI/MP_UNREACH_NLRI is a Malformed Attribute List error -
    // while any other repeated attribute now keeps its first occurrence.
    let mut frame = vec![0xffu8; 16];
    frame.extend_from_slice(&(19 + 18u16).to_be_bytes());
    frame.push(2); // UPDATE
    frame.extend_from_slice(&0u16.to_be_bytes()); // withdrawn len
    frame.extend_from_slice(&14u16.to_be_bytes()); // attrs len
                                                   // MP_REACH_NLRI(14) flags=0x80, len=4, AFI/SAFI + next-hop length.
    frame.extend_from_slice(&[0x80, 14, 4, 0, 2, 1, 0]);
    // MP_REACH_NLRI(14) again - duplicate: Malformed Attribute List.
    frame.extend_from_slice(&[0x80, 14, 4, 0, 2, 1, 0]);
    // No NLRI.
    let actions = a.feed_bytes(&frame).unwrap();
    assert_eq!(
        a.state(),
        BgpState::Idle,
        "malformed UPDATE must close the session"
    );
    assert!(!a.is_established());
    assert!(actions.iter().any(|x| matches!(x, BgpAction::Close)));
    // The peer must receive the NOTIFICATION (Malformed Attribute List:
    // code 3, subcode 1).
    let out = a.drain_outgoing();
    assert!(!out.is_empty(), "a NOTIFICATION must be sent");
    assert_eq!(out[18], 3, "message type = NOTIFICATION");
    assert_eq!(out[19], 3, "error code = UPDATE Message Error");
    assert_eq!(out[20], 1, "subcode = Malformed Attribute List");
}

/// The NOTIFICATION the FSM sends on a fatal UPDATE is latched with
/// its codes and diagnostic so the close paths can classify the
/// teardown and log the cause without reading the wire. A session
/// reset (the next incarnation) clears the latch.
#[test]
fn fatal_update_latches_the_sent_notification() {
    let (mut a, _b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    a.step(BgpEvent::Message(crate::message::BgpMessage::Open(
        crate::message::Open::new(Asn(64513), 30, RouterId::from_v4([10, 0, 0, 2])),
    )));
    a.step(BgpEvent::Message(crate::message::BgpMessage::Keepalive(
        crate::message::keepalive::Keepalive,
    )));
    assert!(a.is_established());
    assert!(a.last_sent_notification().is_none());

    // An MP_REACH_NLRI whose next-hop length runs past the attribute
    // (RFC 7606 section 5.3 framing error) resets the session with a
    // Malformed Attribute List NOTIFICATION.
    let mut u = Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::MpReachNlri,
        vec![0x00, 0x02, 0x01, 200], // nh_len 200 > attribute body
    ));
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(u)));
    assert!(actions.iter().any(|x| matches!(x, BgpAction::Close)));
    let n = a
        .last_sent_notification()
        .expect("the NOTIFICATION is latched");
    assert_eq!(n.code, 3, "UPDATE Message Error");
    assert_eq!(n.subcode, 1, "Malformed Attribute List");
    assert!(
        n.reason.contains("MP_REACH_NLRI"),
        "the diagnostic names the defect: {}",
        n.reason
    );

    // The next incarnation starts with a clean latch.
    a.reset();
    assert!(a.last_sent_notification().is_none());
}

/// `PeerMessageStats` counts every message at the wire boundary:
/// the establishment handshake books one OPEN + one KEEPALIVE per
/// direction, and a received NOTIFICATION books on the receiving
/// side even though it tears the session down.
#[test]
fn message_stats_count_wire_exchange() {
    let (mut a, mut b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    let _ = a.feed_bytes(&b_open).unwrap();
    let _ = b.feed_bytes(&a_open).unwrap();
    let a_ka = a.drain_outgoing();
    let b_ka = b.drain_outgoing();
    let _ = a.feed_bytes(&b_ka).unwrap();
    let _ = b.feed_bytes(&a_ka).unwrap();
    assert!(a.is_established());

    for p in [&a, &b] {
        let s = p.message_stats();
        assert_eq!(s.open_sent, 1, "one OPEN sent");
        assert_eq!(s.open_received, 1, "one OPEN received");
        assert_eq!(s.keepalive_sent, 1, "one KEEPALIVE sent");
        assert_eq!(s.keepalive_received, 1, "one KEEPALIVE received");
        assert_eq!(s.update_sent, 0);
        assert_eq!(s.update_received, 0);
        assert_eq!(s.notification_sent, 0);
        assert_eq!(s.notification_received, 0);
        assert_eq!(s.route_refresh_sent, 0);
        assert_eq!(s.route_refresh_received, 0);
    }

    // A wire NOTIFICATION from the peer counts on the receiver;
    // sending it as real bytes (marker + len + type 3 + code/sub)
    // exercises the decode path the daemon uses.
    let mut frame = vec![0xffu8; 16];
    frame.extend_from_slice(&21u16.to_be_bytes()); // 19 header + code + sub
    frame.push(3); // NOTIFICATION
    frame.push(4); // Hold Timer Expired
    frame.push(0); // subcode
    let _ = a.feed_bytes(&frame).unwrap();
    assert_eq!(a.message_stats().notification_received, 1);
    assert_eq!(a.message_stats().notification_sent, 0);
}

/// `reset()` (a session re-establishment) must NOT zero the
/// message counters - FRR's per-neighbor statistics survive flaps.
#[test]
fn message_stats_survive_reset() {
    let (mut a, mut b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let _ = a.feed_bytes(&b.drain_outgoing()).unwrap();
    let _ = b.feed_bytes(&a.drain_outgoing()).unwrap();
    let _ = a.feed_bytes(&b.drain_outgoing()).unwrap();
    let _ = b.feed_bytes(&a.drain_outgoing()).unwrap();
    assert!(a.is_established());
    assert_eq!(a.message_stats().open_sent, 1);

    a.reset();
    assert_eq!(a.state(), BgpState::Idle);
    assert_eq!(a.message_stats().open_sent, 1, "counters survive reset");
    assert_eq!(a.message_stats().open_received, 1);
    assert_eq!(a.message_stats().keepalive_received, 1);
}

/// A parse error produces the NOTIFICATION on the outbound side:
/// the required NOTIFICATION counts as sent. The malformed UPDATE
/// itself never decodes (codec-level error), so it does not book
/// `update_received` - counting is post-decode, and a PDU that
/// fails structural validation never becomes a message.
#[test]
fn message_stats_count_parse_error_exchange() {
    let (mut a, mut b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let _ = a.feed_bytes(&b.drain_outgoing()).unwrap();
    let _ = b.feed_bytes(&a.drain_outgoing()).unwrap();
    let _ = a.feed_bytes(&b.drain_outgoing()).unwrap();
    let _ = b.feed_bytes(&a.drain_outgoing()).unwrap();
    assert!(a.is_established());

    // Malformed UPDATE (duplicate MP_REACH_NLRI - RFC 7606 section 3g keeps a
    // repeated MP_REACH/MP_UNREACH a Malformed Attribute List error).
    let mut frame = vec![0xffu8; 16];
    frame.extend_from_slice(&(19 + 18u16).to_be_bytes());
    frame.push(2); // UPDATE
    frame.extend_from_slice(&0u16.to_be_bytes()); // withdrawn len
    frame.extend_from_slice(&14u16.to_be_bytes()); // attrs len
    frame.extend_from_slice(&[0x80, 14, 4, 0, 2, 1, 0]); // MP_REACH_NLRI
    frame.extend_from_slice(&[0x80, 14, 4, 0, 2, 1, 0]); // duplicate
    let _ = a.feed_bytes(&frame).unwrap();
    assert_eq!(a.state(), BgpState::Idle);
    let _ = a.drain_outgoing();

    let s = a.message_stats();
    assert_eq!(
        s.update_received, 0,
        "a structurally invalid PDU is not a message"
    );
    assert_eq!(s.notification_sent, 1, "the required NOTIFICATION was sent");
}

#[test]
fn route_refresh_is_negotiated_and_dispatched() {
    let (mut a, mut b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    let a_keepalive = a.drain_outgoing();
    let b_keepalive = b.drain_outgoing();
    a.feed_bytes(&b_keepalive).unwrap();
    b.feed_bytes(&a_keepalive).unwrap();

    assert!(a.route_refresh_negotiated());
    assert!(a.enhanced_route_refresh_negotiated());
    assert!(a.request_route_refresh(NlriFamily::IPV4_UNICAST));
    let request = a.drain_outgoing();
    let actions = b.feed_bytes(&request).unwrap();
    assert!(actions.iter().any(|action| {
        matches!(
            action,
            BgpAction::RouteRefreshRequested(NlriFamily { afi: 1, safi: 1 })
        )
    }));
}

#[test]
fn enhanced_route_refresh_emits_demarcation_messages() {
    let (mut a, mut b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    let a_keepalive = a.drain_outgoing();
    let b_keepalive = b.drain_outgoing();
    a.feed_bytes(&b_keepalive).unwrap();
    b.feed_bytes(&a_keepalive).unwrap();

    assert!(a.begin_enhanced_route_refresh(NlriFamily::IPV4_UNICAST));
    assert!(a.end_enhanced_route_refresh(NlriFamily::IPV4_UNICAST));
    let bytes = a.drain_outgoing();
    let mut codec = BgpCodec::new();
    let first = codec.decode_slice(&bytes).unwrap().unwrap();
    let second = codec.decode_slice(&[]).unwrap().unwrap();
    assert_eq!(
        first,
        BgpMessage::RouteRefresh(crate::message::RouteRefresh::begin_of_rib(
            NlriFamily::IPV4_UNICAST
        ))
    );
    assert_eq!(
        second,
        BgpMessage::RouteRefresh(crate::message::RouteRefresh::end_of_rib(
            NlriFamily::IPV4_UNICAST
        ))
    );
}

#[test]
fn route_refresh_requires_negotiated_capability() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.route_refresh = false;
    let peer = BgpPeer::new(cfg);
    assert!(!peer.route_refresh_negotiated());
}

// ---------------------------------------------------------------------------
// RFC 4760 section 8 ingress family gating (the ingress mirror of the egress
// `update_family_active` gate in advertise.rs).
// ---------------------------------------------------------------------------

/// An IPv6 MP_REACH_NLRI UPDATE carrying ORIGIN and AS_PATH - the shape
/// an IPv6-capable peer sends.
fn ipv6_mp_reach_update() -> BgpMessage {
    use crate::message::update::Update;
    use crate::path::MpReach;
    let prefix = Prefix::new_v6(
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        64,
    );
    let mut u = Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64513)]).encode_4(),
    ));
    let reach = MpReach::new(
        NlriFamily::IPV6_UNICAST,
        crate::path::MpNextHop::V6Global([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]),
        vec![crate::message::update::Nlri::plain(prefix)],
    );
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::MpReachNlri,
        reach.encode(),
    ));
    BgpMessage::Update(u)
}

fn ipv6_update_wire() -> Vec<u8> {
    let mut codec = BgpCodec::new();
    codec.set_asn4(true);
    codec.encode_vec(&ipv6_mp_reach_update()).unwrap()
}

/// A peer that advertises the IPv6 capability may send IPv6 UPDATEs, but
/// a receiver that never enabled IPv6 (`mp_families` without it) must not
/// have those routes installed - the egress gate has always refused to
/// advertise such a family, and RFC 4760 section 8 requires both speakers.
#[test]
fn ingress_family_gate_skips_a_family_not_enabled_locally() {
    let (mut a, mut b) = make_peer_pair();
    // b carries IPv6 (its OPEN advertises the capability); a stays on
    // the implicit IPv4 unicast only.
    b.cfg.mp_families = vec![NlriFamily::IPV6_UNICAST];
    establish(&mut a, &mut b);
    assert!(a.is_established());

    let actions = a.feed_bytes(&ipv6_update_wire()).unwrap();
    assert!(
        !actions
            .iter()
            .any(|act| matches!(act, BgpAction::InstallRoute(_))),
        "an IPv6 route must not install on a session that never enabled it"
    );
    assert!(
        !actions
            .iter()
            .any(|act| matches!(act, BgpAction::WithdrawRoute { .. })),
        "no route of an inactive family was ever installed, so none is withdrawn"
    );
    assert!(
        actions.iter().any(|act| matches!(
            act,
            BgpAction::Emit(lr_core::event::Event::Log(msg))
                if msg.contains("family 2/1") && msg.contains("RFC 4760")
        )),
        "the skip is logged with the family and the rule"
    );
    assert!(a.is_established(), "the session survives the skip");
}

/// A family the peer never advertised in OPEN is not carried either -
/// the gate requires both speakers (RFC 4760 section 8), even when the local
/// side configured the family.
#[test]
fn ingress_family_gate_skips_a_family_the_peer_never_advertised() {
    let (mut a, mut b) = make_peer_pair();
    // a enabled IPv6; b did not (b's OPEN carries no IPv6 capability).
    a.cfg.mp_families = vec![NlriFamily::IPV6_UNICAST];
    establish(&mut a, &mut b);
    assert!(a.is_established());
    assert!(
        !a.update_family_active(NlriFamily::IPV6_UNICAST),
        "the gate requires the peer's advertised capability too"
    );

    let actions = a.feed_bytes(&ipv6_update_wire()).unwrap();
    assert!(!actions
        .iter()
        .any(|act| matches!(act, BgpAction::InstallRoute(_))));
    assert!(a.is_established());
}

/// Control for the two gate tests: with the family enabled on both
/// speakers the same UPDATE installs its route.
#[test]
fn ingress_family_gate_installs_a_negotiated_family() {
    let (mut a, mut b) = make_peer_pair();
    a.cfg.mp_families = vec![NlriFamily::IPV6_UNICAST];
    b.cfg.mp_families = vec![NlriFamily::IPV6_UNICAST];
    establish(&mut a, &mut b);

    let actions = a.feed_bytes(&ipv6_update_wire()).unwrap();
    let installed = actions
        .iter()
        .find_map(|act| match act {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .expect("the negotiated family installs");
    assert_eq!(installed.key.family, NlriFamily::IPV6_UNICAST);
}

/// A ROUTE-REFRESH for a family the session does not carry is ignored
/// (RFC 2918 section 4: the <AFI, SAFI> "should be one of the <AFI, SAFI> that
/// the peer has advertised"); a refresh for a carried family still
/// surfaces its request.
#[test]
fn route_refresh_for_an_uncarried_family_is_ignored() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);

    // IPv6 is not carried on this session.
    let refresh = crate::message::RouteRefresh::new(NlriFamily::IPV6_UNICAST);
    let codec = BgpCodec::new();
    let wire = codec
        .encode_vec(&BgpMessage::RouteRefresh(refresh))
        .unwrap();
    let actions = a.feed_bytes(&wire).unwrap();
    assert!(
        !actions
            .iter()
            .any(|act| matches!(act, BgpAction::RouteRefreshRequested(_))),
        "a refresh for an uncarried family must not re-advertise anything"
    );

    // IPv4 unicast is carried (the implicit family): the same message
    // for it still surfaces the request.
    let refresh = crate::message::RouteRefresh::new(NlriFamily::IPV4_UNICAST);
    let codec = BgpCodec::new();
    let wire = codec
        .encode_vec(&BgpMessage::RouteRefresh(refresh))
        .unwrap();
    let actions = a.feed_bytes(&wire).unwrap();
    assert!(actions.iter().any(|act| matches!(
        act,
        BgpAction::RouteRefreshRequested(family) if *family == NlriFamily::IPV4_UNICAST
    )));
}

/// A peer that *does* offer the AS4 capability keeps 4-byte encoding.
#[test]
fn as4_kept_when_peer_offers_capability() {
    let mut peer = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    peer.step(BgpEvent::ManualStart);
    peer.step(BgpEvent::TransportOpen);
    let mut open = Open::new(Asn(64513), 90, RouterId::from_v4([10, 0, 0, 2]));
    open.params.push(crate::message::open::OpenParam {
        param_type: crate::message::open::OpenParam::PARAM_TYPE_CAPABILITY,
        value: Capability::encode_set(&[Capability::four_octet_as(64513)]),
    });
    peer.step(BgpEvent::Message(BgpMessage::Open(open)));
    assert!(peer.cfg.asn4, "4-byte encoding must be negotiated up");
}

/// Exchange plane: both speakers configure the plane
/// and exchange OPENs - the negotiation activates with the shared
/// key and each side's nonces in the right places.
#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_negotiates_when_both_sides_advertise() {
    use crate::extensions::exchange_plane::{ExchangeKey, ExchangePlaneConfig};

    let nonce_a = [1u8; 8];
    let nonce_b = [2u8; 8];
    let mut cfg1 = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg1.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let mut cfg2 = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg2.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let (mut a, mut b) = (BgpPeer::new(cfg1), BgpPeer::new(cfg2));

    let mut xp_a = ExchangePlaneConfig::new(nonce_a);
    xp_a.keys = vec![ExchangeKey::hmac_sha256(1, "alpha")];
    let mut xp_b = ExchangePlaneConfig::new(nonce_b);
    xp_b.keys = vec![
        ExchangeKey::hmac_sha256(1, "alpha"),
        ExchangeKey::hmac_sha256(2, "beta"),
    ];
    a.set_exchange_plane(xp_a);
    b.set_exchange_plane(xp_b);

    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    let a_ka = a.drain_outgoing();
    let b_ka = b.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    b.feed_bytes(&a_ka).unwrap();
    assert!(a.is_established() && b.is_established());

    // Each side mixes its OPEN instance counter into the advertised
    // nonce (first OPEN = counter 1 -> the last four octets differ
    // from the configured nonce by 0x00000001). The session binds to
    // the advertised values.
    let mixed = |n: [u8; 8]| {
        let mut m = n;
        m[7] ^= 1;
        m
    };
    let session_a = a.exchange_plane_session().expect("activated on a");
    assert_eq!(session_a.peer_nonce, mixed(nonce_b));
    assert_eq!(session_a.local_nonce, mixed(nonce_a));
    assert_eq!(session_a.keys.len(), 1);
    assert_eq!(session_a.keys[0].id, 1);

    let session_b = b.exchange_plane_session().expect("activated on b");
    assert_eq!(session_b.peer_nonce, mixed(nonce_a));
    assert_eq!(session_b.local_nonce, mixed(nonce_b));
}

/// Exchange plane: only one side configures the
/// plane - the capability is advertised (RFC 5492 section 3 makes it
/// inert for the peer) but the negotiation stays off, and the
/// session establishes normally.
#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_stays_off_when_peer_lacks_capability() {
    use crate::extensions::exchange_plane::{ExchangeKey, ExchangePlaneConfig};

    let mut cfg1 = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg1.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let mut cfg2 = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg2.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let (mut a, mut b) = (BgpPeer::new(cfg1), BgpPeer::new(cfg2));

    let mut xp = ExchangePlaneConfig::new([5u8; 8]);
    xp.keys = vec![ExchangeKey::hmac_sha256(1, "alpha")];
    a.set_exchange_plane(xp);

    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    // b has no exchange-plane config: b's OPEN handling must not
    // trip over a's capability (RFC 5492 section 3 ignore rule).
    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    let a_ka = a.drain_outgoing();
    let b_ka = b.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    b.feed_bytes(&a_ka).unwrap();
    assert!(a.is_established() && b.is_established());
    assert!(a.exchange_plane_session().is_none());
    assert!(b.exchange_plane_session().is_none());
}

// ----- Exchange-plane: attach/detach hooks over a live FSM pair -----

#[cfg(feature = "exchange-plane")]
fn establish_pair_with_plane(
    xp_a: Option<crate::extensions::exchange_plane::ExchangePlaneConfig>,
    xp_b: Option<crate::extensions::exchange_plane::ExchangePlaneConfig>,
) -> (BgpPeer, BgpPeer) {
    let mut cfg1 = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg1.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let mut cfg2 = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg2.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let (mut a, mut b) = (BgpPeer::new(cfg1), BgpPeer::new(cfg2));
    if let Some(x) = xp_a {
        a.set_exchange_plane(x);
    }
    if let Some(x) = xp_b {
        b.set_exchange_plane(x);
    }
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    let a_ka = a.drain_outgoing();
    let b_ka = b.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    b.feed_bytes(&a_ka).unwrap();
    assert!(a.is_established() && b.is_established());
    (a, b)
}

#[cfg(feature = "exchange-plane")]
fn xp_config(
    nonce: [u8; 8],
    key_secret: &str,
) -> crate::extensions::exchange_plane::ExchangePlaneConfig {
    use crate::extensions::exchange_plane::{ExchangeKey, ExchangePlaneConfig};
    let mut cfg = ExchangePlaneConfig::new(nonce);
    cfg.keys = vec![ExchangeKey::hmac_sha256(1, key_secret)];
    cfg.origin_base_secs = 1_700_000_000;
    cfg
}

#[cfg(feature = "exchange-plane")]
fn local_route(origin_proto: u32) -> Route {
    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    let path = AsPath::from_sequence([64512].iter().copied().map(Asn));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        path.encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![10, 0, 0, 1],
    ));
    Route {
        key: RouteKey::new(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
        ),
        origin: RouteOrigin {
            proto: origin_proto,
            peer: 7,
        },
        protocol: Protocol::Bgp,
        preference: Preference::new(20, 1),
        next_hop: Some(IpAddr::V4([10, 0, 0, 1])),
        attributes: attrs.into(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    }
}

#[cfg(feature = "exchange-plane")]
fn decode_updates(bytes: &[u8]) -> Vec<Update> {
    use lr_core::codec::Decoder;
    let mut codec = BgpCodec::new().with_asn4(true);
    let mut out = Vec::new();
    let mut r = lr_core::buf::ReadBuf::new(bytes);
    while let Ok(Some(BgpMessage::Update(u))) = codec.decode(&mut r) {
        out.push(u);
    }
    out
}

/// The attach hook: a locally originated route advertised over a
/// plane-active session carries the signed record-set attribute;
/// the receiving peer verifies it and parks the record set in the
/// private store on the installed route (no wire 251 in the bag).
#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_attaches_and_verifies_over_live_session() {
    use crate::extensions::exchange_plane as xp;

    let (mut a, mut b) = establish_pair_with_plane(
        Some(xp_config([1u8; 8], "alpha")),
        Some(xp_config([2u8; 8], "alpha")),
    );
    let route = local_route(2); // locally originated
    assert!(a.advertise(&route));
    let bytes = a.drain_outgoing();

    // The wire UPDATE carries the exchange-plane attribute.
    let updates = decode_updates(&bytes);
    assert!(!updates.is_empty());
    let wire_attr = updates[0]
        .attributes
        .get(AttrType::Other(xp::ATTRIBUTE_TYPE))
        .expect("record-set attribute attached");
    let record = xp::ExchangeRecord::decode(&wire_attr.value).unwrap();
    assert!(record.verify(&crate::extensions::exchange_plane::ExchangeKey::hmac_sha256(1, "alpha")));
    // Hint + origin attestation + our segment signature.
    assert!(matches!(record.records.first(), Some(xp::Record::Hint(_))));
    assert!(record
        .records
        .iter()
        .any(|r| matches!(r, xp::Record::Origin(_))));
    assert!(record
        .records
        .iter()
        .any(|r| matches!(r, xp::Record::Segment(_))));

    // B consumes the attribute: the installed route carries the
    // private store (verified kind) and no wire 251.
    let actions = b.feed_bytes(&bytes).unwrap();
    let installed = actions
        .iter()
        .find_map(|a| match a {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .expect("route installed");
    let bag: crate::path::PathAttributes = installed.attributes.into();
    assert!(bag.get(AttrType::Other(xp::ATTRIBUTE_TYPE)).is_none());
    let stored = bag
        .get(AttrType::LrExchangePlaneRecords)
        .expect("record store parked");
    let (kind, payload) = xp::load_store(&stored.value).expect("well-formed store");
    assert_eq!(kind, xp::STORE_VERIFIED);
    let stored_record = xp::ExchangeRecord::decode(payload).unwrap();
    assert_eq!(stored_record.records.len(), record.records.len());
}

/// The detach hook strips the wire attribute: egress rebuilds from
/// the store, so a re-advertised route never carries the received
/// scope-1 records (design section 7) - and never two type-251 attributes.
#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_scope1_records_do_not_leak() {
    use crate::extensions::exchange_plane as xp;

    let (mut a, mut b) = establish_pair_with_plane(
        Some(xp_config([1u8; 8], "alpha")),
        Some(xp_config([2u8; 8], "alpha")),
    );
    // A -> B: a transit-learned route (proto 0) still gets fresh
    // scope-1 records but no origin attestation.
    assert!(a.advertise(&local_route(0)));
    let bytes = a.drain_outgoing();
    let actions = b.feed_bytes(&bytes).unwrap();
    let installed = actions
        .iter()
        .find_map(|a| match a {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .expect("route installed");
    let bag: crate::path::PathAttributes = installed.attributes.into();
    let stored = bag.get(AttrType::LrExchangePlaneRecords).unwrap();
    let (_, payload) = xp::load_store(&stored.value).unwrap();
    let record = xp::ExchangeRecord::decode(payload).unwrap();
    assert!(record
        .records
        .iter()
        .any(|r| matches!(r, xp::Record::Hint(_))));
    assert!(!record
        .records
        .iter()
        .any(|r| matches!(r, xp::Record::Origin(_))));
}

/// Design section 6: the replay window advances only after the
/// authentication tag verifies. A forged record - right nonce echo,
/// huge sequence, no valid tag - must be dropped *without* parking
/// its sequence in the tracker, so the next legitimate record with a
/// smaller sequence still verifies and lands (an accept-then-verify
/// order would let any unauthenticated sender freeze the record
/// stream for the rest of the session).
#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_forged_sequence_does_not_advance_the_window() {
    use crate::extensions::exchange_plane as xp;

    let (mut a, mut b) = establish_pair_with_plane(
        Some(xp_config([1u8; 8], "alpha")),
        Some(xp_config([2u8; 8], "alpha")),
    );
    let local_nonce = b.exchange_plane_session().unwrap().local_nonce;

    // The forged record: our nonce echoed back (observable in the
    // OPEN), key id 1 (negotiated), sequence near the top of the
    // space, signed under a key that is not the negotiated one.
    let mut forged = xp::ExchangeRecord::new(1, 1, local_nonce, 0xFFFF_FFF0);
    forged.sign(&xp::ExchangeKey::hmac_sha256(1, "not-the-negotiated-key"));
    let attr = crate::path::PathAttribute::new(
        crate::path::PathAttrFlags(xp::ExchangeRecord::attribute_flags()),
        AttrType::Other(xp::ATTRIBUTE_TYPE),
        forged.encode(),
    );
    let mut actions = Vec::new();
    assert!(
        b.consume_exchange_plane(Some(&attr), &mut actions)
            .is_none(),
        "the forged record must be dropped"
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            BgpAction::Emit(lr_core::event::Event::Log(l))
                if l.contains("authentication tag mismatch")
        )),
        "the drop names the failed check: {actions:?}"
    );

    // The legitimate flow still works: a's first record carries
    // sequence 1, far below the forged 0xFFFFFFF0 - it only lands
    // because the forged record never touched the window.
    assert!(a.advertise(&local_route(2)));
    let bytes = a.drain_outgoing();
    let actions = b.feed_bytes(&bytes).unwrap();
    let installed = actions
        .iter()
        .find_map(|a| match a {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .expect("route installed");
    let bag: crate::path::PathAttributes = installed.attributes.into();
    let stored = bag
        .get(AttrType::LrExchangePlaneRecords)
        .expect("record store parked - the window was not poisoned");
    let (kind, _) = xp::load_store(&stored.value).unwrap();
    assert_eq!(kind, xp::STORE_VERIFIED);
}

/// The feasibility hint's `damp FoM` field (design section 5.1) reads the
/// private `LrDampFom` tag the damping import hook stamps at route
/// learn time - the egress path never touches the daemon's damping
/// table. A route without the tag advertises the documented "off"
/// value 0, and the tag itself never reaches the wire (the codec
/// strips code point 248 at encode).
#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_hint_carries_the_stamped_damp_fom() {
    use crate::extensions::exchange_plane as xp;
    use crate::path::AttrType;

    let (mut a, mut b) = establish_pair_with_plane(
        Some(xp_config([1u8; 8], "alpha")),
        Some(xp_config([2u8; 8], "alpha")),
    );
    // A transit-learned route whose prefix carries flap history:
    // the damping import hook stamped a figure of merit
    // (RFC 2439 section 4.1.2) under the private tag.
    let mut route = local_route(0);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.set_damp_fom(1500);
    route.attributes = attrs.into();
    assert!(a.advertise(&route));
    let bytes = a.drain_outgoing();
    let actions = b.feed_bytes(&bytes).unwrap();
    let installed = actions
        .iter()
        .find_map(|a| match a {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .expect("route installed");
    let bag: PathAttributes = installed.attributes.into();
    let stored = bag.get(AttrType::LrExchangePlaneRecords).unwrap();
    let (_, payload) = xp::load_store(&stored.value).unwrap();
    let record = xp::ExchangeRecord::decode(payload).unwrap();
    let hint = record
        .records
        .iter()
        .find_map(|r| match r {
            xp::Record::Hint(h) => Some(*h),
            _ => None,
        })
        .expect("hint record present");
    assert_eq!(hint.damp_fom, 1500);
    // The private tag rides the receiver's Adj-RIB-In route - the
    // receiving speaker's own hint would re-stamp its own FoM, and
    // the received tag is the sender's internal state, so the wire
    // never carries it and the receiver's route never sees it.
    assert!(bag.get(AttrType::LrDampFom).is_none());

    // An unstamped route (damping off or no flap history) answers
    // the documented "off" value 0 - the hint shape is identical.
    assert!(a.advertise(&local_route(0)));
    let bytes = a.drain_outgoing();
    let actions = b.feed_bytes(&bytes).unwrap();
    let installed = actions
        .iter()
        .find_map(|a| match a {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .expect("route installed");
    let bag: PathAttributes = installed.attributes.into();
    let stored = bag.get(AttrType::LrExchangePlaneRecords).unwrap();
    let (_, payload) = xp::load_store(&stored.value).unwrap();
    let record = xp::ExchangeRecord::decode(payload).unwrap();
    let hint = record
        .records
        .iter()
        .find_map(|r| match r {
            xp::Record::Hint(h) => Some(*h),
            _ => None,
        })
        .expect("hint record present");
    assert_eq!(hint.damp_fom, 0);
}

/// Flag off = byte-identical egress: with the peer not advertising
/// the capability, a session with the plane configured emits exactly
/// the bytes a session without the plane emits.
#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_one_sided_is_byte_identical() {
    // `a`: the plane is configured, but the dummy partner below does
    // not advertise the capability - the negotiation stays off.
    let (mut a, _b) = establish_pair_with_plane(Some(xp_config([1u8; 8], "alpha")), None);
    // `plain`: same peer config, no plane at all, established
    // against the same shape of dummy partner.
    let mut plain_cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    plain_cfg.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let mut dummy = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 9, 9, 9]),
    ));
    let mut plain = BgpPeer::new(plain_cfg);
    plain.step(BgpEvent::ManualStart);
    plain.step(BgpEvent::TransportOpen);
    dummy.step(BgpEvent::ManualStart);
    dummy.step(BgpEvent::TransportOpen);
    let p_open = plain.drain_outgoing();
    let d_open = dummy.drain_outgoing();
    let _ = plain.feed_bytes(&d_open).unwrap();
    let _ = dummy.feed_bytes(&p_open).unwrap();
    let p_ka = plain.drain_outgoing();
    let d_ka = dummy.drain_outgoing();
    let _ = plain.feed_bytes(&d_ka).unwrap();
    let _ = dummy.feed_bytes(&p_ka).unwrap();
    assert!(plain.is_established());

    let route = local_route(2);
    let a_with = {
        let _ = a.advertise(&route);
        a.drain_outgoing()
    };
    let a_without = {
        let _ = plain.advertise(&route);
        plain.drain_outgoing()
    };
    assert_eq!(
        a_with, a_without,
        "one-sided plane must not change egress bytes"
    );
}

/// A record captured from one session instance replays into a fresh
/// one (new OPEN nonces) and is dropped on the nonce check (design section 6).
#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_replay_across_sessions_is_dropped() {
    let (mut a, mut b) = establish_pair_with_plane(
        Some(xp_config([1u8; 8], "alpha")),
        Some(xp_config([2u8; 8], "alpha")),
    );
    assert!(a.advertise(&local_route(2)));
    let captured = a.drain_outgoing();
    let _ = b.feed_bytes(&captured).unwrap();

    // A fresh session instance: new OPEN nonces both sides.
    let (_a2, mut b2) = establish_pair_with_plane(
        Some(xp_config([9u8; 8], "alpha")),
        Some(xp_config([7u8; 8], "alpha")),
    );
    let actions = b2.feed_bytes(&captured).unwrap();
    assert!(actions.iter().any(|a| matches!(
        a,
        BgpAction::Emit(lr_core::event::Event::Log(msg))
            if msg.contains("foreign-session nonce")
    )));
    // The route's standard content survives (fail-open, design section 8).
    assert!(actions
        .iter()
        .any(|a| matches!(a, BgpAction::InstallRoute(_))));
}

/// A tampered record body fails the tag check and is dropped with a
/// log line, while the route itself still installs.
#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_tampered_record_is_dropped() {
    let (mut a, mut b) = establish_pair_with_plane(
        Some(xp_config([1u8; 8], "alpha")),
        Some(xp_config([2u8; 8], "alpha")),
    );
    assert!(a.advertise(&local_route(2)));
    let bytes = a.drain_outgoing();

    // Decode the UPDATE, flip a bit inside the record-set value (the
    // authentication tag covers it) and re-encode.
    let mut updates = decode_updates(&bytes);
    let u = updates.last_mut().expect("update present");
    let attr = u
        .attributes
        .get_mut(AttrType::Other(
            crate::extensions::exchange_plane::ATTRIBUTE_TYPE,
        ))
        .expect("record attribute");
    let tag_start = attr.value.len() - 32;
    attr.value[tag_start] ^= 0x01;
    let codec = BgpCodec::new().with_asn4(true);
    let wire = codec.encode_vec(&BgpMessage::Update(u.clone())).unwrap();

    let actions = b.feed_bytes(&wire).unwrap();
    assert!(actions.iter().any(|a| matches!(
        a,
        BgpAction::Emit(lr_core::event::Event::Log(msg))
            if msg.contains("tag mismatch") || msg.contains("malformed")
    )));
    assert!(actions
        .iter()
        .any(|a| matches!(a, BgpAction::InstallRoute(_))));
}

/// RFC 4271 section 5.3 relay processing: an unknown optional-transitive
/// attribute is forwarded with Partial set; an optional
/// NON-transitive one is not propagated. (Unconditional code -
/// tested without the exchange-plane feature too.)
#[test]
fn unknown_attribute_relay_sets_partial_and_drops_non_transitive() {
    let (mut a, _b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    let mut dummy = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 9, 9, 9]),
    ));
    dummy.step(BgpEvent::ManualStart);
    dummy.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let d_open = dummy.drain_outgoing();
    let _ = a.feed_bytes(&d_open).unwrap();
    let _ = dummy.feed_bytes(&a_open).unwrap();
    let a_ka = a.drain_outgoing();
    let d_ka = dummy.drain_outgoing();
    let _ = a.feed_bytes(&d_ka).unwrap();
    let _ = dummy.feed_bytes(&a_ka).unwrap();
    assert!(a.is_established());

    // Build an UPDATE carrying (1) an unknown transitive attr with
    // flags 0xC0 and (2) an unknown optional non-transitive attr
    // with flags 0x80. Code points 200/201 are arbitrary - they
    // must avoid the librouting-private tag range (250-255, see
    // `lr_bgp::path::AttrType`) so the relay path does not strip
    // them as internal state.
    let mut u = Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::Other(200),
        vec![1, 2, 3],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::Other(201),
        vec![4, 5],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    let path = AsPath::from_sequence([64513].iter().copied().map(Asn));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        path.encode_4(),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![10, 0, 0, 2],
    ));
    u.nlri
        .push(Nlri::plain(Prefix::new_v4([198, 51, 100, 0], 24)));
    let codec = BgpCodec::new().with_asn4(true);
    let wire = codec.encode_vec(&BgpMessage::Update(u)).unwrap();
    let actions = a.feed_bytes(&wire).unwrap();
    let installed = actions
        .iter()
        .find_map(|a| match a {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .expect("route installed");
    let bag: crate::path::PathAttributes = installed.attributes.into();
    let relayed = bag
        .get(AttrType::Other(200))
        .expect("transitive unknown forwarded");
    assert!(
        relayed.flags.partial(),
        "Partial bit set per RFC 4271 section 5.3"
    );
    assert!(
        bag.get(AttrType::Other(201)).is_none(),
        "optional non-transitive unknown not propagated"
    );
}

fn establish_llgr_pair() -> (BgpPeer, BgpPeer) {
    let mut cfg1 = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg1.graceful_restart = true;
    cfg1.graceful_restart_time = 90;
    cfg1.long_lived = true;
    cfg1.long_lived_stale_time = 3600;
    cfg1.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let mut cfg2 = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg2.graceful_restart = true;
    cfg2.graceful_restart_time = 120;
    cfg2.long_lived = true;
    cfg2.long_lived_stale_time = 1800;
    cfg2.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let (mut a, mut b) = (BgpPeer::new(cfg1), BgpPeer::new(cfg2));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    let a_ka = a.drain_outgoing();
    let b_ka = b.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    b.feed_bytes(&a_ka).unwrap();
    (a, b)
}

#[test]
fn llgr_negotiated_after_open_exchange() {
    let (a, b) = establish_llgr_pair();
    assert!(a.is_established() && b.is_established());
    // Both sides see LLGR negotiated and the *peer's* LLST per family.
    assert!(a.llgr_negotiated());
    assert_eq!(
        a.negotiated_llgr_stale_time(NlriFamily::IPV4_UNICAST),
        Some(1800)
    );
    assert!(b.llgr_negotiated());
    assert_eq!(
        b.negotiated_llgr_stale_time(NlriFamily::IPV4_UNICAST),
        Some(3600)
    );
    // Restart time comes from the peer's GR capability.
    assert_eq!(a.negotiated_graceful_restart_time(), Some(120));
    assert_eq!(b.negotiated_graceful_restart_time(), Some(90));
}

#[test]
fn mixed_family_open_advertises_legacy_ipv4_restart() {
    let (mut a, mut b) = make_peer_pair();
    for (peer, stale_time) in [(&mut a, 60), (&mut b, 120)] {
        peer.cfg.mp_families = vec![NlriFamily::IPV6_UNICAST];
        peer.cfg.graceful_restart = true;
        peer.cfg.long_lived = true;
        peer.cfg.long_lived_stale_time = stale_time;
    }
    establish(&mut a, &mut b);

    let remote = a.peer_capabilities();
    let mp: Vec<_> = remote
        .iter()
        .filter_map(Capability::as_multiprotocol)
        .collect();
    assert_eq!(mp, vec![(2, 1)]);
    assert_eq!(
        remote
            .iter()
            .find_map(Capability::as_graceful_restart_families),
        Some(vec![(1, 1, true), (2, 1, true)])
    );
    assert_eq!(
        remote.iter().find_map(Capability::as_long_lived_gr),
        Some(vec![(1, 1, true, 120), (2, 1, true, 120)])
    );
    assert_eq!(
        a.negotiated_llgr_families(),
        vec![
            (NlriFamily::IPV4_UNICAST, 120),
            (NlriFamily::IPV6_UNICAST, 120)
        ]
    );
}

#[test]
fn restart_state_r_bit_closes_at_end_of_rib() {
    use crate::extensions::graceful_restart::FLAG_RESTART_STATE;

    // The restart posture seeds the recovery window at construction
    // (the session builds from the already-restarted config), so the
    // pair is built with the state set rather than mutated after.
    let mut cfg1 = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg1.graceful_restart = true;
    cfg1.graceful_restart_state = true;
    let mut cfg2 = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg2.graceful_restart = true;
    let (mut a, mut b) = (BgpPeer::new(cfg1), BgpPeer::new(cfg2));

    // A's OPEN carries the R bit: the speaker restarted with its
    // forwarding state preserved (RFC 4724 section 4.1), and the family's
    // End-of-RIB re-advertisement has not run yet.
    establish(&mut a, &mut b);
    let r_bit = |b: &BgpPeer| {
        b.peer_capabilities()
            .iter()
            .find_map(Capability::as_graceful_restart)
            .map(|(flags, _)| flags & FLAG_RESTART_STATE)
            .unwrap_or(0)
    };
    assert_eq!(r_bit(&b), FLAG_RESTART_STATE);

    // A mid-recovery flap keeps announcing the restart - the initial
    // dump never finished, so the helper must keep retaining.
    a.reset();
    b.reset();
    establish(&mut a, &mut b);
    assert_eq!(r_bit(&b), FLAG_RESTART_STATE);

    // The End-of-RIB marker closes the last family's window; the next
    // OPEN announces a plain (non-restarting) speaker.
    a.send_end_of_rib();
    a.reset();
    b.reset();
    establish(&mut a, &mut b);
    assert_eq!(r_bit(&b), 0);
}

#[test]
fn restart_state_r_bit_is_per_family() {
    use crate::extensions::graceful_restart::FLAG_RESTART_STATE;

    let mut cfg1 = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg1.mp_families = vec![NlriFamily::IPV6_UNICAST];
    cfg1.graceful_restart = true;
    cfg1.graceful_restart_state = true;
    let mut cfg2 = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg2.mp_families = vec![NlriFamily::IPV6_UNICAST];
    cfg2.graceful_restart = true;
    let (mut a, mut b) = (BgpPeer::new(cfg1), BgpPeer::new(cfg2));

    establish(&mut a, &mut b);
    // IPv4 unicast's marker went out; IPv6's did not - the restart is
    // still announced.
    a.send_end_of_rib();
    a.reset();
    b.reset();
    establish(&mut a, &mut b);
    let r_bit = b
        .peer_capabilities()
        .iter()
        .find_map(Capability::as_graceful_restart)
        .map(|(flags, _)| flags & FLAG_RESTART_STATE)
        .unwrap_or(0);
    assert_eq!(r_bit, FLAG_RESTART_STATE);

    // The IPv6 marker closes the last window.
    a.send_end_of_rib_for(NlriFamily::IPV6_UNICAST);
    a.reset();
    b.reset();
    establish(&mut a, &mut b);
    let r_bit = b
        .peer_capabilities()
        .iter()
        .find_map(Capability::as_graceful_restart)
        .map(|(flags, _)| flags & FLAG_RESTART_STATE)
        .unwrap_or(0);
    assert_eq!(r_bit, 0);
}

#[test]
fn llgr_only_retains_locally_enabled_families() {
    let (mut a, mut b) = make_peer_pair();
    for peer in [&mut a, &mut b] {
        peer.cfg.mp_families = vec![NlriFamily::IPV6_UNICAST];
        peer.cfg.graceful_restart = true;
        peer.cfg.long_lived = true;
        peer.cfg.long_lived_stale_time = 60;
    }
    a.cfg.default_ipv4_unicast = false;
    establish(&mut a, &mut b);

    for peer in [&a, &b] {
        assert_eq!(
            peer.negotiated_llgr_families(),
            vec![(NlriFamily::IPV6_UNICAST, 60)]
        );
    }
}

/// RFC 9494 section 4.5: an LLGR capability received without the GR
/// capability MUST be ignored.
#[test]
fn llgr_without_gr_capability_is_ignored() {
    let mut peer = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    peer.cfg.graceful_restart = true;
    peer.cfg.long_lived = true;
    peer.step(BgpEvent::ManualStart);
    peer.step(BgpEvent::TransportOpen);
    // Peer offers LLGR (71) but no GR (64).
    let mut open = Open::new(Asn(64513), 90, RouterId::from_v4([10, 0, 0, 2]));
    open.params.push(crate::message::open::OpenParam {
        param_type: crate::message::open::OpenParam::PARAM_TYPE_CAPABILITY,
        value: Capability::encode_set(&[Capability::long_lived_gr(&[(1, 1, true, 600)])]),
    });
    peer.step(BgpEvent::Message(BgpMessage::Open(open)));
    assert!(!peer.llgr_negotiated());
    assert_eq!(
        peer.negotiated_llgr_stale_time(NlriFamily::IPV4_UNICAST),
        None
    );
}

/// Families not listed in the peer's LLGR capability are deemed zero
/// (RFC 9494 section 4.2) - LLGR is negotiated but grants no extra retention.
#[test]
fn unlisted_family_has_zero_llst() {
    let (a, _) = establish_llgr_pair();
    assert_eq!(
        a.negotiated_llgr_stale_time(NlriFamily::IPV6_UNICAST),
        Some(0)
    );
}

/// RFC 4724 section 4: an empty UPDATE is the End-of-RIB marker.
#[test]
fn empty_update_is_end_of_rib() {
    let (mut a, _b) = establish_llgr_pair();
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(Update::new())));
    assert!(actions
        .iter()
        .any(|x| matches!(x, BgpAction::EndOfRib(NlriFamily::IPV4_UNICAST))));
}

/// A non-empty UPDATE carrying a route must NOT be mistaken for EoR.
#[test]
fn route_update_is_not_end_of_rib() {
    use crate::message::update::Update;
    let (mut a, _b) = establish_llgr_pair();
    let mut u = Update::new();
    u.nlri.push(crate::message::update::Nlri::plain(
        lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(u)));
    assert!(!actions.iter().any(|x| matches!(x, BgpAction::EndOfRib(_))));
}

/// RFC 4271 section 4.3: one UPDATE carries one attribute set and a list of
/// destinations - every destination describes a route carrying that
/// same set. One message with three prefixes installs three routes,
/// each holding the full attribute bag of the message (the decoder
/// builds one shared bag per UPDATE and hands every route a reference
/// to it, so a multi-prefix message costs one bag, not one per route).
#[test]
fn one_update_installs_every_destination_with_the_shared_attribute_set() {
    use crate::message::update::Update;
    let (mut a, _b) = establish_llgr_pair();
    let mut u = Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64513), Asn(64500)]).encode_4(),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![192, 0, 2, 1],
    ));
    for last in [1u8, 2, 3] {
        u.nlri.push(crate::message::update::Nlri::plain(
            lr_core::addr::Prefix::new_v4([203, 0, 113, last], 24),
        ));
    }
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(u)));
    let installed: Vec<&lr_core::rib::Route> = actions
        .iter()
        .filter_map(|x| match x {
            BgpAction::InstallRoute(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(installed.len(), 3, "one route per destination");
    let first = &installed[0].attributes;
    assert_eq!(installed[1].attributes, *first);
    assert_eq!(installed[2].attributes, *first);
    // The bag each route carries is the message's whole set: the
    // decoded AS_PATH survived the shared hand-off.
    let bag: PathAttributes = installed[2].attributes.clone().into();
    assert_eq!(
        bag.as_path().unwrap(),
        AsPath::from_sequence([Asn(64513), Asn(64500)])
    );
    assert_eq!(
        installed[0].key.prefix,
        lr_core::addr::Prefix::new_v4([203, 0, 113, 1], 24)
    );
    assert_eq!(
        installed[2].key.prefix,
        lr_core::addr::Prefix::new_v4([203, 0, 113, 3], 24)
    );
}

// ===== FRR `no bgp default ipv4-unicast` =====

/// Build a BGP peer with `default_ipv4_unicast = false` and IPv4
/// unicast NOT in `mp_families` - the FRR `no bgp default
/// ipv4-unicast` posture without explicit per-peer activation.
fn peer_no_default_ipv4() -> BgpPeer {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.default_ipv4_unicast = false;
    cfg.mp_families = Vec::new();
    let mut peer = BgpPeer::new(cfg);
    peer.step(BgpEvent::ManualStart);
    peer.step(BgpEvent::TransportOpen);
    peer
}

/// A peer with `default_ipv4_unicast = false` must NOT emit an
/// End-of-RIB marker for IPv4 unicast on receipt of an empty UPDATE.
#[test]
fn no_default_ipv4_unicast_suppresses_v4_eor() {
    let mut a = peer_no_default_ipv4();
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(Update::new())));
    assert!(
        !actions
            .iter()
            .any(|x| matches!(x, BgpAction::EndOfRib(NlriFamily::IPV4_UNICAST))),
        "no IPv4 unicast EoR when the family is not active for this peer"
    );
}

/// A peer with `default_ipv4_unicast = false` must NOT install
/// legacy-section IPv4 NLRI received from the peer.
#[test]
fn no_default_ipv4_unicast_drops_v4_nlri() {
    use crate::message::update::Update;
    use crate::path::AsPath;
    let mut a = peer_no_default_ipv4();
    let mut u = Update::new();
    u.nlri.push(crate::message::update::Nlri::plain(
        lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64513)]).encode_4(),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![192, 0, 2, 1],
    ));
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(u)));
    assert!(
        !actions
            .iter()
            .any(|x| matches!(x, BgpAction::InstallRoute(_))),
        "legacy-section IPv4 NLRI must be dropped when default_ipv4_unicast is off"
    );
}

/// A peer with `default_ipv4_unicast = false` must NOT process
/// legacy-section withdrawals either - the family is not active,
/// so a withdrawal would be a no-op anyway, but we fail closed
/// (the peer should not be sending them).
#[test]
fn no_default_ipv4_unicast_drops_v4_withdrawals() {
    use crate::message::update::{Nlri, Update};
    let mut a = peer_no_default_ipv4();
    let mut u = Update::new();
    u.withdrawn.push(Nlri::plain(lr_core::addr::Prefix::new_v4(
        [203, 0, 113, 0],
        24,
    )));
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(u)));
    assert!(
        !actions
            .iter()
            .any(|x| matches!(x, BgpAction::WithdrawRoute { .. })),
        "legacy-section IPv4 withdrawals must be dropped when default_ipv4_unicast is off"
    );
}

// ----- RFC 7911 Add-Path -----

fn establish_add_path_pair() -> (BgpPeer, BgpPeer) {
    let mut cfg1 = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg1.add_path = true;
    cfg1.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let mut cfg2 = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg2.add_path = true;
    cfg2.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let (mut a, mut b) = (BgpPeer::new(cfg1), BgpPeer::new(cfg2));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    let a_ka = a.drain_outgoing();
    let b_ka = b.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    b.feed_bytes(&a_ka).unwrap();
    assert!(a.is_established() && b.is_established());
    (a, b)
}

/// RFC 7911 section 4.4: when both speakers advertise Add-Path for a family
/// both directions are enabled on both sides.
#[test]
fn add_path_negotiated_both_directions() {
    let (a, b) = establish_add_path_pair();
    assert!(a.add_path_negotiated() && b.add_path_negotiated());
    assert!(a.add_path_tx_for(NlriFamily::IPV4_UNICAST));
    assert!(a.add_path_rx_for(NlriFamily::IPV4_UNICAST));
    assert!(b.add_path_tx_for(NlriFamily::IPV4_UNICAST));
    assert!(b.add_path_rx_for(NlriFamily::IPV4_UNICAST));
    // A family nobody negotiated stays single-path.
    assert!(!a.add_path_tx_for(NlriFamily::IPV6_UNICAST));
    assert!(!a.add_path_rx_for(NlriFamily::IPV6_UNICAST));
}

/// RFC 7911 section 4.4: a peer that did not advertise Add-Path keeps the
/// session in single-path mode even when we offered it.
#[test]
fn add_path_not_negotiated_when_peer_silent() {
    let mut cfg1 = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg1.add_path = true;
    cfg1.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let mut cfg2 = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg2.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let (mut a, mut b) = (BgpPeer::new(cfg1), BgpPeer::new(cfg2));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    let a_ka = a.drain_outgoing();
    let b_ka = b.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    b.feed_bytes(&a_ka).unwrap();
    assert!(a.is_established());
    assert!(!a.add_path_negotiated());
    assert!(!a.add_path_tx_for(NlriFamily::IPV4_UNICAST));
    assert!(!a.add_path_rx_for(NlriFamily::IPV4_UNICAST));
}

/// RFC 7911 section 4.3: two paths to the same prefix advertised with distinct
/// path identifiers arrive as two InstallRoute actions carrying those
/// identifiers; withdrawing one identifier yields a WithdrawRoute for
/// exactly that path.
#[test]
fn add_path_two_paths_install_and_withdraw() {
    use crate::message::update::{Nlri as Entry, Update};
    let (_a, mut b) = establish_add_path_pair();

    let mut u = Update::new();
    u.nlri.push(Entry::new(
        1,
        lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
    ));
    u.nlri.push(Entry::new(
        2,
        lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        vec![],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![192, 0, 2, 1],
    ));
    let actions = b.step(BgpEvent::Message(BgpMessage::Update(u)));
    let installed: Vec<u32> = actions
        .iter()
        .filter_map(|x| match x {
            BgpAction::InstallRoute(r) => Some(r.path_id),
            _ => None,
        })
        .collect();
    assert_eq!(installed, vec![1, 2], "both paths must install");

    let mut w = Update::new();
    w.withdrawn.push(Entry::new(
        1,
        lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
    ));
    let actions = b.step(BgpEvent::Message(BgpMessage::Update(w)));
    assert!(matches!(
        actions.first(),
        Some(BgpAction::WithdrawRoute { path_id: 1, .. })
    ));
}

/// RFC 5065 section 5: an AS_PATH carrying AS_CONFED_* segments is valid only
/// between members of the same confederation. A peer that is not a
/// member (including the no-confederation case) has its routes
/// rejected - no `InstallRoute` is emitted - rather than the malformed
/// AS_PATH being installed as if it were a normal eBGP advertisement.
#[test]
fn rejects_confed_segments_from_non_confederation_peer() {
    use crate::message::BgpMessage;
    use crate::path::{AsPath, AsPathSegment, AsPathType, PathAttrFlags, PathAttribute};
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    // Build an AS_PATH whose first segment is AS_CONFED_SEQUENCE - the
    // shape a confederation member would send to a peer it believes is
    // inside the confederation. Neither a nor b has a confederation
    // configured, so b MUST treat it as malformed.
    let mut path = AsPath::new();
    path.segments.push(AsPathSegment {
        kind: AsPathType::ConfedSequence,
        ases: vec![Asn(65001)],
    });
    path.segments.push(AsPathSegment {
        kind: AsPathType::Sequence,
        ases: vec![Asn(64500)],
    });
    let mut u = Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        path.encode_4(),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![192, 0, 2, 1],
    ));
    u.nlri.push(Nlri::plain(lr_core::addr::Prefix::new_v4(
        [203, 0, 113, 0],
        24,
    )));
    let actions = b.step(BgpEvent::Message(BgpMessage::Update(u)));
    assert!(
        !actions
            .iter()
            .any(|x| matches!(x, BgpAction::InstallRoute(_))),
        "a non-confederation peer must not install routes from an AS_PATH with AS_CONFED_*"
    );
}

/// RFC 5065 section 5 (positive direction): a confederation member MAY send
/// AS_CONFED_* to a peer in the same confederation, and the receiver
/// installs the route. This guards against the validator over-reaching
/// and rejecting legitimate confederation-internal traffic.
#[test]
fn accepts_confed_segments_from_confederation_peer() {
    use crate::path::{AsPath, AsPathSegment, AsPathType, PathAttrFlags, PathAttribute};
    use crate::role::ConfederationConfig;
    let mut cfg1 = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg1.confederation = Some(ConfederationConfig::new(vec![64512, 64513, 64514]));
    let mut cfg2 = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg2.confederation = Some(ConfederationConfig::new(vec![64512, 64513, 64514]));
    let (mut a, mut b) = (BgpPeer::new(cfg1), BgpPeer::new(cfg2));
    establish(&mut a, &mut b);
    let mut path = AsPath::new();
    path.segments.push(AsPathSegment {
        kind: AsPathType::ConfedSequence,
        ases: vec![Asn(64512)],
    });
    path.segments.push(AsPathSegment {
        kind: AsPathType::Sequence,
        ases: vec![Asn(64500)],
    });
    let mut u = Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        path.encode_4(),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![192, 0, 2, 1],
    ));
    u.nlri.push(Nlri::plain(lr_core::addr::Prefix::new_v4(
        [203, 0, 113, 0],
        24,
    )));
    let actions = b.step(BgpEvent::Message(BgpMessage::Update(u)));
    assert!(
        actions
            .iter()
            .any(|x| matches!(x, BgpAction::InstallRoute(_))),
        "a confederation peer must install routes from a same-confederation AS_CONFED_* path"
    );
}

/// A private code point received from a peer must not survive into the
/// installed route's attribute bag. The codec maps the wire byte to
/// `Other(code)`; the bag conversion would otherwise turn the raw byte
/// back into the matching `Lr*` typed variant, letting a peer forge the
/// IGP-metric tiebreak or the MPLS label stack installed in the FIB.
#[test]
fn forged_private_codepoints_do_not_reach_installed_routes() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    let mut u = Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::new().encode_4(),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![192, 0, 2, 1],
    ));
    for code in [243u8, 244, 245, 246, 247, 249, 250, 252, 253, 254, 255] {
        u.attributes.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true).set_transitive(true),
            AttrType::Other(code),
            vec![0, 0, 0, 1],
        ));
    }
    u.nlri.push(Nlri::plain(lr_core::addr::Prefix::new_v4(
        [203, 0, 113, 0],
        24,
    )));
    let actions = b.step(BgpEvent::Message(BgpMessage::Update(u)));
    let route = actions
        .iter()
        .find_map(|a| match a {
            BgpAction::InstallRoute(r) => Some(r),
            _ => None,
        })
        .expect("the announcement itself is valid");
    for code in [243u8, 244, 245, 246, 247, 249, 250, 252, 253, 254, 255] {
        assert!(
            route
                .attributes
                .get(lr_core::attr::AttrTag::raw(code))
                .is_none(),
            "forged private code {code} survived into the route"
        );
    }
    let pa = crate::path::PathAttributes::from(route.attributes.clone());
    assert!(pa.igp_metric().is_none());
    assert!(!pa.has_igp_metric());
}

/// RFC 4456 section 8: a route whose ORIGINATOR_ID is the local BGP Identifier
/// has looped back and must be ignored. The announcement's prefix is
/// withdrawn instead of installed.
#[test]
fn originator_id_matching_local_id_withdraws_the_announcement() {
    let (mut a, mut b) = make_ibgp_pair();
    establish(&mut a, &mut b);
    let actions = b.step(BgpEvent::Message(BgpMessage::Update(rr_update(
        Some([10, 0, 0, 2]),
        &[],
    ))));
    assert!(
        actions
            .iter()
            .any(|x| matches!(x, BgpAction::WithdrawRoute { .. })),
        "the looped announcement must be withdrawn"
    );
    assert!(
        !actions
            .iter()
            .any(|x| matches!(x, BgpAction::InstallRoute(_))),
        "a route carrying the local ORIGINATOR_ID must not be installed"
    );
}

/// RFC 4456 section 8: a route reflector ignores an advertisement whose
/// CLUSTER_LIST already contains its own cluster id.
#[test]
fn cluster_list_containing_the_local_cluster_withdraws_the_announcement() {
    use crate::role::ClusterId;

    let mut cfg_b = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.route_reflector.enabled = true;
    cfg_b.route_reflector.cluster_id = ClusterId::from_v4([10, 0, 0, 99]);
    let cfg_a = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    let mut a = BgpPeer::new(cfg_a);
    let mut b = BgpPeer::new(cfg_b);
    establish(&mut a, &mut b);
    let actions = b.step(BgpEvent::Message(BgpMessage::Update(rr_update(
        Some([10, 0, 0, 9]),
        &[[10, 0, 0, 99], [10, 0, 0, 98]],
    ))));
    assert!(
        actions
            .iter()
            .any(|x| matches!(x, BgpAction::WithdrawRoute { .. })),
        "the looped announcement must be withdrawn"
    );
    assert!(
        !actions
            .iter()
            .any(|x| matches!(x, BgpAction::InstallRoute(_))),
        "a CLUSTER_LIST containing the local cluster id must not install"
    );
}

/// The loop checks are selective: another originator and another
/// cluster list install normally.
#[test]
fn unrelated_reflection_attributes_install_the_announcement() {
    use crate::role::ClusterId;

    let mut cfg_b = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.route_reflector.enabled = true;
    cfg_b.route_reflector.cluster_id = ClusterId::from_v4([10, 0, 0, 99]);
    let cfg_a = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    let mut a = BgpPeer::new(cfg_a);
    let mut b = BgpPeer::new(cfg_b);
    establish(&mut a, &mut b);
    let actions = b.step(BgpEvent::Message(BgpMessage::Update(rr_update(
        Some([10, 0, 0, 9]),
        &[[10, 0, 0, 98]],
    ))));
    assert!(
        actions
            .iter()
            .any(|x| matches!(x, BgpAction::InstallRoute(_))),
        "an unrelated reflection path must install"
    );
}

// ===== StateMachine trait adapter surfaces RouteRefresh / EndOfRib =====
//
// `BgpPeer::step()` (the inherent method) emits `BgpAction::RouteRefreshRequested`
// and `BgpAction::EndOfRib`; the daemon consumes these directly. The
// `StateMachine for BgpPeer` trait adapter flattens `BgpAction` into the
// generic `lr_core::fsm::Action` enum so a trait-only embedder can drive the
// FSM without depending on `lr-bgp`'s action vocabulary. Before the issue
// #92 fix the adapter mapped both variants to `Action::None`, silently
// dropping the signal - these tests pin the contract that the adapter now
// surfaces them as `Action::EmitEvent(Event::RouteRefreshRequested { .. })`
// and `Action::EmitEvent(Event::EndOfRib { .. })`.

/// Helper: drive `peer` through the `StateMachine` trait and return the
/// flattened `Vec<Action>` for the single `BgpEvent`. Mirrors how a
/// trait-only embedder would call `peer.step(event)` - the inherent
/// `BgpPeer::step` returns `Vec<BgpAction>`, the trait `step` returns
/// `Vec<Action>`.
fn trait_step(peer: &mut BgpPeer, ev: BgpEvent) -> Vec<Action> {
    use lr_core::fsm::StateMachine;
    StateMachine::step(peer, ev)
}

/// A negotiated ROUTE-REFRESH received by peer `a` surfaces through the
/// `StateMachine` trait adapter as
/// `Action::EmitEvent(Event::RouteRefreshRequested)`, not `Action::None`.
/// The session id is `cfg.peer_id` of the receiving peer (here `0`
/// because the test peer never overrides the default).
#[test]
fn trait_adapter_surfaces_route_refresh() {
    use crate::message::route_refresh::RouteRefresh;
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    // The peer must have negotiated ROUTE-REFRESH for the FSM to surface
    // the action; the default `PeerConfig::new` enables it.
    assert!(a.route_refresh_negotiated());
    let actions = trait_step(
        &mut a,
        BgpEvent::Message(BgpMessage::RouteRefresh(RouteRefresh::new(
            NlriFamily::IPV4_UNICAST,
        ))),
    );
    let found = actions.iter().any(|a| {
        matches!(
            a,
            Action::EmitEvent(lr_core::event::Event::RouteRefreshRequested {
                family: NlriFamily { afi: 1, safi: 1 },
                session: 0,
            })
        )
    });
    assert!(
        found,
        "the trait adapter must surface RouteRefreshRequested as \
         Action::EmitEvent(Event::RouteRefreshRequested); if this assertion \
         fails, the adapter has regressed to mapping BgpAction::RouteRefreshRequested \
         to Action::None"
    );
}

/// The End-of-RIB marker received by a peer surfaces through the
/// `StateMachine` trait adapter as `Action::EmitEvent(Event::EndOfRib)`,
/// not `Action::None`. An empty UPDATE is the End-of-RIB marker for
/// IPv4 unicast (RFC 4724 section 4).
#[test]
fn trait_adapter_surfaces_end_of_rib() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    let actions = trait_step(&mut a, BgpEvent::Message(BgpMessage::Update(Update::new())));
    let found = actions.iter().any(|a| {
        matches!(
            a,
            Action::EmitEvent(lr_core::event::Event::EndOfRib {
                family: NlriFamily { afi: 1, safi: 1 },
                session: 0,
            })
        )
    });
    assert!(
        found,
        "the trait adapter must surface EndOfRib as \
         Action::EmitEvent(Event::EndOfRib); if this assertion fails, \
         the adapter has regressed to mapping BgpAction::EndOfRib \
         to Action::None"
    );
}

// ===== RFC 7313 section 3.2 receive-side BoRR / EoRR demarcation =====
//
// `enhanced_route_refresh_emits_demarcation_messages` (above) covers the
// *send* side: the FSM produces a BoRR/EoRR on the wire when the local
// config calls `begin_enhanced_route_refresh` /
// `end_enhanced_route_refresh`. The receive side must dispatch
// `BeginOfRib` / `EndOfRib` through the FSM receive arm so an embedder
// that negotiated RFC 7313 can rely on the demarcation to coordinate a
// route-refresh response; the tests below pin that contract.

/// A negotiated BoRR received by peer `a` surfaces through
/// `BgpPeer::step()` as `BgpAction::BeginOfRouteRefresh(family)`. The
/// action is only emitted when both speakers advertised the Enhanced
/// Route Refresh capability (RFC 7313 section 3.1) - a peer that sends a BoRR
/// without negotiating the capability is silently ignored per section 3.2.
#[test]
fn enhanced_route_refresh_borr_emits_action_when_negotiated() {
    use crate::message::route_refresh::RouteRefresh;
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    // Default `PeerConfig::new` enables `enhanced_rr`; the OPEN
    // exchange advertises the capability on both sides, so the
    // negotiation must succeed.
    assert!(a.enhanced_route_refresh_negotiated());
    assert!(b.enhanced_route_refresh_negotiated());
    let actions = a.step(BgpEvent::Message(BgpMessage::RouteRefresh(
        RouteRefresh::begin_of_rib(NlriFamily::IPV4_UNICAST),
    )));
    let found = actions.iter().any(|a| {
        matches!(
            a,
            BgpAction::BeginOfRouteRefresh(NlriFamily { afi: 1, safi: 1 })
        )
    });
    assert!(
        found,
        "the FSM must surface a negotiated BoRR as \
         BgpAction::BeginOfRouteRefresh; if this assertion fails, the \
         receive-side dispatch has regressed to silently dropping the \
         demarcation marker"
    );
}

/// A negotiated EoRR received by peer `a` surfaces through
/// `BgpPeer::step()` as `BgpAction::EndOfRib(family)`. RFC 7313 section 3.3
/// says the EoRR is treated as the End-of-RIB marker (RFC 4724 section 4) for
/// the family, so the existing action runs the same helper in the
/// router (`on_end_of_rib`): the GR-retention purge for the family
/// ends, and stale routes the peer did not refresh are removed.
#[test]
fn enhanced_route_refresh_eorr_emits_end_of_rib_action_when_negotiated() {
    use crate::message::route_refresh::RouteRefresh;
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    assert!(a.enhanced_route_refresh_negotiated());
    let actions = a.step(BgpEvent::Message(BgpMessage::RouteRefresh(
        RouteRefresh::end_of_rib(NlriFamily::IPV4_UNICAST),
    )));
    let found = actions
        .iter()
        .any(|a| matches!(a, BgpAction::EndOfRib(NlriFamily { afi: 1, safi: 1 })));
    assert!(
        found,
        "the FSM must surface a negotiated EoRR as BgpAction::EndOfRib \
         (reused for RFC 4724 section 4 implicit EoR marker); if this \
         assertion fails, the receive-side dispatch has regressed to \
         silently dropping the demarcation marker"
    );
}

/// A peer that did not negotiate the Enhanced Route Refresh
/// capability must not produce `BeginOfRouteRefresh` /
/// `EndOfRib` actions when it receives a BoRR/EoRR - RFC 7313 section 3.2
/// says the receiver silently ignores subtypes it does not
/// recognise. Without the capability, the demarcation markers stay
/// inert on the wire (the existing behaviour).
#[test]
fn enhanced_route_refresh_demarcation_silently_ignored_when_not_negotiated() {
    use crate::message::route_refresh::RouteRefresh;
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.enhanced_rr = false;
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.enhanced_rr = false;
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);
    // The capability was not negotiated on either side.
    assert!(!a.enhanced_route_refresh_negotiated());
    assert!(!b.enhanced_route_refresh_negotiated());
    // A BoRR from the peer must not produce an action.
    let actions = a.step(BgpEvent::Message(BgpMessage::RouteRefresh(
        RouteRefresh::begin_of_rib(NlriFamily::IPV4_UNICAST),
    )));
    let borr = actions
        .iter()
        .any(|a| matches!(a, BgpAction::BeginOfRouteRefresh(_)));
    let eorr_as_borr = actions.iter().any(|a| matches!(a, BgpAction::EndOfRib(_)));
    assert!(
        !borr && !eorr_as_borr,
        "the FSM must silently ignore a BoRR from a peer that did not \
         negotiate the Enhanced Route Refresh capability (RFC 7313 section 3.2)"
    );
    // Same for an EoRR.
    let actions = a.step(BgpEvent::Message(BgpMessage::RouteRefresh(
        RouteRefresh::end_of_rib(NlriFamily::IPV4_UNICAST),
    )));
    let eorr = actions.iter().any(|a| matches!(a, BgpAction::EndOfRib(_)));
    assert!(
        !eorr,
        "the FSM must silently ignore an EoRR from a peer that did \
         not negotiate the Enhanced Route Refresh capability (RFC \
         7313 section 3.2)"
    );
}

/// A negotiated BoRR surfaces through the `StateMachine` trait
/// adapter as `Action::EmitEvent(Event::BeginOfRouteRefresh { .. })`,
/// not `Action::None`. Mirrors `trait_adapter_surfaces_route_refresh`
/// for the new RFC 7313 section 3.2 demarcation marker.
#[test]
fn trait_adapter_surfaces_begin_of_route_refresh() {
    use crate::message::route_refresh::RouteRefresh;
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    assert!(a.enhanced_route_refresh_negotiated());
    let actions = trait_step(
        &mut a,
        BgpEvent::Message(BgpMessage::RouteRefresh(RouteRefresh::begin_of_rib(
            NlriFamily::IPV4_UNICAST,
        ))),
    );
    let found = actions.iter().any(|a| {
        matches!(
            a,
            Action::EmitEvent(lr_core::event::Event::BeginOfRouteRefresh {
                family: NlriFamily { afi: 1, safi: 1 },
                session: 0,
            })
        )
    });
    assert!(
        found,
        "the trait adapter must surface BeginOfRouteRefresh as \
         Action::EmitEvent(Event::BeginOfRouteRefresh); if this \
         assertion fails, the adapter has regressed to mapping \
         BgpAction::BeginOfRouteRefresh to Action::None"
    );
}

/// A negotiated EoRR surfaces through the `StateMachine` trait
/// adapter as `Action::EmitEvent(Event::EndOfRib { .. })` - the same
/// shape the implicit EoR marker (RFC 4724 section 4) takes.
#[test]
fn trait_adapter_surfaces_eorr_as_end_of_rib() {
    use crate::message::route_refresh::RouteRefresh;
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    assert!(a.enhanced_route_refresh_negotiated());
    let actions = trait_step(
        &mut a,
        BgpEvent::Message(BgpMessage::RouteRefresh(RouteRefresh::end_of_rib(
            NlriFamily::IPV4_UNICAST,
        ))),
    );
    let found = actions.iter().any(|a| {
        matches!(
            a,
            Action::EmitEvent(lr_core::event::Event::EndOfRib {
                family: NlriFamily { afi: 1, safi: 1 },
                session: 0,
            })
        )
    });
    assert!(
        found,
        "the trait adapter must surface a negotiated EoRR as \
         Action::EmitEvent(Event::EndOfRib); if this assertion fails, \
         the adapter has regressed to mapping BgpAction::EndOfRib (for \
         the EoRR subtype) to Action::None"
    );
}

/// A Normal ROUTE-REFRESH received from a peer that did *not*
/// negotiate the Enhanced Route Refresh capability still produces
/// `BgpAction::RouteRefreshRequested` - RFC 2918 section 2 (the base
/// capability) is the precondition; the demarcation subtypes are the
/// only piece the Enhanced Route Refresh capability adds. This test
/// pins the contract so the receive-side fix does not regress the
/// `Normal` path.
#[test]
fn route_refresh_normal_subtype_still_dispatched_without_enhanced_rr() {
    use crate::message::route_refresh::RouteRefresh;
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.enhanced_rr = false;
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.enhanced_rr = false;
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);
    assert!(!a.enhanced_route_refresh_negotiated());
    assert!(a.route_refresh_negotiated());
    let actions = a.step(BgpEvent::Message(BgpMessage::RouteRefresh(
        RouteRefresh::new(NlriFamily::IPV4_UNICAST),
    )));
    let found = actions
        .iter()
        .any(|a| matches!(a, BgpAction::RouteRefreshRequested(_)));
    assert!(
        found,
        "the FSM must still surface a Normal ROUTE-REFRESH as \
         BgpAction::RouteRefreshRequested when the Enhanced Route \
         Refresh capability was not negotiated; if this assertion \
         fails, the receive-side dispatch has regressed the RFC 2918 \
         base capability path"
    );
}

// ---------------------------------------------------------------------------
// BFD Strict-Mode (draft-ietf-idr-bgp-bfd-strict-mode-19).
// ---------------------------------------------------------------------------

/// A peer pair with BFD enabled and strict-mode configured on both
/// sides. `hold_time` is the BGP hold time (0 exercises the draft's
/// BfdHoldTimer path).
fn bfd_strict_pair(hold_time: u16) -> (BgpPeer, BgpPeer) {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.bfd_enabled = true;
    cfg_a.bfd_strict_mode = true;
    cfg_a.hold_time = hold_time;
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.bfd_enabled = true;
    cfg_b.bfd_strict_mode = true;
    cfg_b.hold_time = hold_time;
    (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b))
}

/// Drive both peers through the OPEN exchange while BFD is Down.
/// Returns the two OPEN payloads already cross-fed; both FSMs must be
/// in OpenSentBfdUpPending.
fn open_with_bfd_down(a: &mut BgpPeer, b: &mut BgpPeer) {
    a.set_bfd_state(Some(BfdState::Down));
    b.set_bfd_state(Some(BfdState::Down));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    b.feed_bytes(&a_open).unwrap();
    a.feed_bytes(&b_open).unwrap();
}

/// draft section 8.1/section 8.5: the KEEPALIVE and the OpenConfirm transition
/// wait for BFD Up; BfdUp then releases the handshake.
#[test]
fn bfd_strict_mode_holds_open_confirm_until_up() {
    let (mut a, mut b) = bfd_strict_pair(90);
    open_with_bfd_down(&mut a, &mut b);
    assert_eq!(a.state(), BgpState::OpenSent);
    assert_eq!(b.state(), BgpState::OpenSent);
    assert!(a.bfd_strict_negotiated() && b.bfd_strict_negotiated());
    assert!(a.bfd_pending() && b.bfd_pending());
    assert!(
        a.drain_outgoing().is_empty() && b.drain_outgoing().is_empty(),
        "no KEEPALIVE may be sent while BFD is Down"
    );

    // One side comes Up: it sends its KEEPALIVE and moves on.
    b.step(BgpEvent::Bfd(BfdState::Up));
    assert_eq!(b.state(), BgpState::OpenConfirm);
    assert!(!b.bfd_pending());
    let b_ka = b.drain_outgoing();
    assert_eq!(b_ka[18], 4, "KEEPALIVE released by BfdUp");

    // The other side is still pending; the KEEPALIVE is ignored in
    // OpenSent and does not advance the FSM.
    a.feed_bytes(&b_ka).unwrap();
    assert_eq!(a.state(), BgpState::OpenSent);

    a.step(BgpEvent::Bfd(BfdState::Up));
    assert_eq!(a.state(), BgpState::OpenConfirm);
    let a_ka = a.drain_outgoing();
    assert_eq!(a_ka[18], 4);
    a.feed_bytes(&b_ka).unwrap();
    b.feed_bytes(&a_ka).unwrap();
    assert!(a.is_established() && b.is_established());
}

/// draft section 6: strict-mode applies only when both speakers advertised
/// the capability. A peer that did not advertise it keeps the normal
/// OPEN path even when the local BFD is Down.
#[test]
fn bfd_strict_mode_requires_peer_advertisement() {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.bfd_enabled = true;
    cfg_a.bfd_strict_mode = true;
    let cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    a.set_bfd_state(Some(BfdState::Down));
    b.set_bfd_state(Some(BfdState::Down));

    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    b.feed_bytes(&a_open).unwrap();
    a.feed_bytes(&b_open).unwrap();

    assert!(!a.bfd_strict_negotiated());
    assert!(!a.bfd_pending());
    assert_eq!(a.state(), BgpState::OpenConfirm);
    let out = a.drain_outgoing();
    assert_eq!(out[18], 4, "the normal KEEPALIVE still goes out");
}

/// draft section 8.6.2: BFD Down in OpenConfirm tears the session down with
/// Cease / BFD Down (6/10) when strict-mode was negotiated.
#[test]
fn bfd_down_in_open_confirm_strict_sends_cease() {
    let (mut a, mut b) = bfd_strict_pair(90);
    open_with_bfd_down(&mut a, &mut b);
    a.step(BgpEvent::Bfd(BfdState::Up));
    assert_eq!(a.state(), BgpState::OpenConfirm);
    let _ = a.drain_outgoing();

    a.step(BgpEvent::Bfd(BfdState::Down));
    assert_eq!(a.state(), BgpState::Idle);
    assert!(a.bfd_down_teardown());
    let out = a.drain_outgoing();
    assert_eq!(out[18], 3, "NOTIFICATION");
    assert_eq!(out[19], 6, "Cease");
    assert_eq!(out[20], 10, "BFD Down");
}

/// draft section 8.7.2: BFD Down in Established always tears the session down
/// with Cease / BFD Down; AdminDown is ignored (section 8.7.1).
#[test]
fn bfd_down_in_established_sends_cease_and_admin_down_is_ignored() {
    let (mut a, mut b) = bfd_strict_pair(90);
    a.set_bfd_state(Some(BfdState::Up));
    b.set_bfd_state(Some(BfdState::Up));
    establish(&mut a, &mut b);

    a.step(BgpEvent::Bfd(BfdState::AdminDown));
    assert_eq!(a.state(), BgpState::Established);
    assert!(a.drain_outgoing().is_empty(), "AdminDown is ignored");

    a.step(BgpEvent::Bfd(BfdState::Down));
    assert_eq!(a.state(), BgpState::Idle);
    assert!(a.bfd_down_teardown());
    let out = a.drain_outgoing();
    assert_eq!(out[18], 3);
    assert_eq!(out[19], 6);
    assert_eq!(out[20], 10);
}

/// draft section 8.5.1: BfdAdminDown releases the pending handshake just like
/// BfdUp (only BfdDown holds it).
#[test]
fn bfd_admin_down_releases_pending_open() {
    let (mut a, mut b) = bfd_strict_pair(90);
    open_with_bfd_down(&mut a, &mut b);
    a.step(BgpEvent::Bfd(BfdState::AdminDown));
    assert_eq!(a.state(), BgpState::OpenConfirm);
    let out = a.drain_outgoing();
    assert_eq!(out[18], 4);
}

/// draft section 3/section 8.5.2: with a zero negotiated hold time the
/// BfdHoldTimer bounds the wait; expiry sends Cease / BFD Down and returns to
/// Idle.
#[test]
fn bfd_hold_timer_expiry_with_zero_hold_time() {
    let (mut a, mut b) = bfd_strict_pair(0);
    open_with_bfd_down(&mut a, &mut b);
    assert!(a.bfd_pending());

    a.step(BgpEvent::TimerBfdHoldExpired);
    assert_eq!(a.state(), BgpState::Idle);
    assert!(a.bfd_down_teardown());
    let out = a.drain_outgoing();
    assert_eq!(out[18], 3);
    assert_eq!(out[19], 6);
    assert_eq!(out[20], 10);
}

/// The strict-mode capability is advertised only when BFD itself is
/// enabled (the draft's `BfdEnabled`): strict without BFD has no
/// effect and must not gate or advertise.
#[test]
fn bfd_strict_mode_not_advertised_without_bfd() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.bfd_strict_mode = true;
    let mut a = BgpPeer::new(cfg);
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    let open = a.drain_outgoing();
    // OPEN body: version, my_as, hold, bgp_id, optional-parameter
    // length; the FSM emits one capability parameter.
    let opt_len = open[28] as usize;
    let params = &open[29..29 + opt_len];
    assert_eq!(params[0], 2, "capability parameter");
    let caps =
        crate::capabilities::Capability::decode_set(&params[2..2 + params[1] as usize]).unwrap();
    assert!(
        !caps
            .iter()
            .any(|c| c.code == crate::capabilities::CapabilityCode::BfdStrictMode),
        "code 74 must be absent when BFD is not enabled"
    );
}

/// A second OPEN while the BFD strict-mode gate holds the FSM in
/// OpenSent is a duplicate of the one already processed - the same
/// Finite State Machine Error (RFC 4271 section 6.6, code 5) the OpenConfirm
/// and Established arms raise, not a fresh OPEN negotiation.
#[test]
fn duplicate_open_while_bfd_pending_is_an_fsm_error() {
    let (mut a, mut b) = bfd_strict_pair(90);
    // Drive the OPEN exchange manually (the shared helper drains and
    // discards the OPEN bytes; the test needs them again).
    a.set_bfd_state(Some(BfdState::Down));
    b.set_bfd_state(Some(BfdState::Down));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    b.feed_bytes(&a_open).unwrap();
    a.feed_bytes(&b_open).unwrap();
    assert_eq!(a.state(), BgpState::OpenSent);
    assert!(a.bfd_pending());
    assert!(a.peer_bgp_id().is_some(), "the first OPEN was accepted");

    // Re-feed the peer's OPEN bytes: a duplicate of the message the
    // FSM already processed.
    let _ = a.drain_outgoing();
    let actions = a.feed_bytes(&b_open).unwrap();
    assert_eq!(a.state(), BgpState::Idle, "the duplicate OPEN goes Idle");
    assert!(
        actions.iter().any(|a| matches!(a, BgpAction::Close)),
        "Close action emitted"
    );
    let out = a.drain_outgoing();
    assert_eq!(out[18], 3, "NOTIFICATION");
    assert_eq!(out[19], BgpErrorCode::FsmError as u8, "code 5");
    // RFC 4271 section 4.5 subcode 1: the duplicate OPEN arrived while the
    // FSM was in OpenSent.
    assert_eq!(out[20], 1, "subcode 1 - unexpected message in OpenSent");

    // The session restarts clean: reset() clears the accepted-OPEN
    // marker, so the next incarnation's first OPEN is the normal arm
    // again.
    a.reset();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    assert_eq!(a.state(), BgpState::OpenSent);
    assert!(a.peer_bgp_id().is_none());
}

/// The duplicate marker is the BFD pending hold, not the surviving
/// `peer_bgp_id`: `bfd_down_close` tears a pending session down to
/// Idle without clearing the accepted-OPEN identity, so a restart
/// that does not call `reset()` first still sees `peer_bgp_id` set
/// when its first OPEN arrives. That first OPEN must run the normal
/// arm - the fresh OPEN processing overwrites the stale session
/// state - rather than a duplicate error; discriminating on
/// `peer_bgp_id` instead turned it into a Finite State Machine Error.
#[test]
fn first_open_after_a_teardown_without_reset_takes_the_normal_arm() {
    let (mut a, mut b) = bfd_strict_pair(0);
    // Hold time 0: the draft section 3 BfdHoldTimer (default 30 s) bounds the
    // pending wait, so the teardown below is reachable directly.
    a.set_bfd_state(Some(BfdState::Down));
    b.set_bfd_state(Some(BfdState::Down));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let b_open = b.drain_outgoing();
    let a_open = a.drain_outgoing();
    b.feed_bytes(&a_open).unwrap();
    a.feed_bytes(&b_open).unwrap();
    assert_eq!(a.state(), BgpState::OpenSent);
    assert!(a.bfd_pending());

    // The BFD hold timer fires: the session tears down to Idle, but
    // the accepted-OPEN identity survives the teardown.
    let _ = a.drain_outgoing();
    a.step(BgpEvent::TimerBfdHoldExpired);
    assert_eq!(a.state(), BgpState::Idle);
    assert!(!a.bfd_pending());
    assert!(
        a.peer_bgp_id().is_some(),
        "the teardown leaves the accepted-OPEN identity in place"
    );

    // A fresh transport incarnation without an intervening reset():
    // its first OPEN must take the normal arm - accepted, and the
    // still-Down BFD gate holds the handshake again - not a duplicate
    // error.
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    assert_eq!(a.state(), BgpState::OpenSent);
    let _ = a.drain_outgoing();
    let actions = a.feed_bytes(&b_open).unwrap();
    assert_eq!(
        a.state(),
        BgpState::OpenSent,
        "the gate holds the fresh incarnation again - no FSM Error"
    );
    assert!(a.bfd_pending());
    assert!(
        !actions.iter().any(|a| matches!(a, BgpAction::Close)),
        "the first OPEN of a fresh incarnation never closes"
    );
    let out = a.drain_outgoing();
    assert!(
        out.is_empty(),
        "no NOTIFICATION for a legitimate first OPEN"
    );
}

// ---------------------------------------------------------------------------
// BFD without strict-mode: a Down recorded during the handshake must not
// be consumed silently (draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.7.2 -
// an Established session must not exist while BFD reports Down).
// ---------------------------------------------------------------------------

/// A non-strict BGP pair: BFD is configured but strict-mode is not, so the
/// section 8.5 OpenSent gate and the section 8.6.2 OpenConfirm teardown never
/// engage. Only `a` receives BFD events.
fn bfd_non_strict_pair() -> (BgpPeer, BgpPeer) {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.bfd_enabled = true;
    cfg_a.hold_time = 90;
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.hold_time = 90;
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    a.set_bfd_state(Some(BfdState::Up));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    assert_eq!(a.state(), BgpState::OpenConfirm);
    (a, b)
}

/// section 8.7.2 applied at the transition boundary: a Down edge that arrives
/// in OpenConfirm without the strict-mode negotiation is only recorded
/// (section 8.6.2). The KEEPALIVE that would complete the handshake must
/// re-evaluate it - the session tears down with Cease / BFD Down
/// instead of establishing over a dead BFD probe.
#[test]
fn bfd_down_recorded_in_open_confirm_enforced_at_established_entry() {
    let (mut a, mut b) = bfd_non_strict_pair();
    let _ = a.drain_outgoing();

    // The fast-fail fires mid-handshake: BFD drops, the FSM records it
    // without acting (no strict-mode was negotiated).
    a.step(BgpEvent::Bfd(BfdState::Down));
    assert_eq!(
        a.state(),
        BgpState::OpenConfirm,
        "the non-strict OpenConfirm arm records the edge without acting"
    );
    assert!(a.drain_outgoing().is_empty());

    // The peer's KEEPALIVE would complete the handshake. With BFD
    // still Down the session must not come up.
    let b_ka = b.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    assert_eq!(a.state(), BgpState::Idle);
    assert!(!a.is_established());
    assert!(a.bfd_down_teardown());
    let out = a.drain_outgoing();
    assert_eq!(out[18], 3, "NOTIFICATION");
    assert_eq!(out[19], 6, "Cease");
    assert_eq!(out[20], 10, "BFD Down");
}

/// A Down recorded in OpenSent - before the OPEN exchange completes -
/// survives the OPEN processing and is enforced at the same boundary:
/// the non-strict OPEN path proceeds to OpenConfirm (the section 8.5 gate is
/// strict-mode only) and the Established entry check tears the session
/// down. Without the entry check the edge would be consumed by the
/// OpenSent arm and the session would establish with a dead probe.
#[test]
fn bfd_down_recorded_in_open_sent_enforced_after_the_open_exchange() {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.bfd_enabled = true;
    cfg_a.hold_time = 90;
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.hold_time = 90;
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    a.set_bfd_state(Some(BfdState::Up));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    assert_eq!(a.state(), BgpState::OpenSent);

    // The fast-fail fires while the OPEN exchange is still in flight.
    a.step(BgpEvent::Bfd(BfdState::Down));
    assert_eq!(a.state(), BgpState::OpenSent);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    assert_eq!(a.state(), BgpState::OpenConfirm);

    // The handshake would complete here; BFD is still Down.
    let b_ka = b.drain_outgoing();
    let _ = a.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    assert_eq!(a.state(), BgpState::Idle);
    assert!(a.bfd_down_teardown());
    let out = a.drain_outgoing();
    assert_eq!(out[18], 3, "NOTIFICATION");
    assert_eq!(out[19], 6, "Cease");
    assert_eq!(out[20], 10, "BFD Down");
}

/// The entry check reads the LATEST recorded state, not the history: a
/// Down recovered to Up before the KEEPALIVE completes lets the
/// handshake finish - no teardown, no NOTIFICATION.
#[test]
fn bfd_recovery_before_established_entry_lets_the_handshake_finish() {
    let (mut a, mut b) = bfd_non_strict_pair();
    let _ = a.drain_outgoing();

    a.step(BgpEvent::Bfd(BfdState::Down));
    assert_eq!(a.state(), BgpState::OpenConfirm);
    a.step(BgpEvent::Bfd(BfdState::Up));
    assert_eq!(a.state(), BgpState::OpenConfirm);

    let b_ka = b.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    assert_eq!(a.state(), BgpState::Established);
    assert!(a.is_established());
    assert!(a.drain_outgoing().is_empty());
}

/// section 8.7.1 symmetry at the entry boundary: AdminDown is not Down. A
/// session whose BFD was administratively stopped (the probe is
/// deliberately off, not failed) establishes normally.
#[test]
fn bfd_admin_down_recorded_in_open_confirm_still_establishes() {
    let (mut a, mut b) = bfd_non_strict_pair();
    let _ = a.drain_outgoing();

    a.step(BgpEvent::Bfd(BfdState::AdminDown));
    assert_eq!(a.state(), BgpState::OpenConfirm);

    let b_ka = b.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    assert_eq!(a.state(), BgpState::Established);
    assert!(a.is_established());
    assert!(!a.bfd_down_teardown());
}

/// section 8.6.2's letter for a probe that never came up: a non-strict
/// handshake seeded with BFD Down and no Up behind it completes -
/// the draft's event-driven reading, and FRR's (only an Up->Down
/// transition on an established peer tears the session). The entry
/// check's `bfd_was_up` gate keeps this case establishing while the
/// flap case above tears down.
#[test]
fn bfd_never_up_does_not_block_a_non_strict_handshake() {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.bfd_enabled = true;
    cfg_a.hold_time = 90;
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.hold_time = 90;
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    // Seeded Down - the registration shape of a session whose BFD
    // session never came up.
    a.set_bfd_state(Some(BfdState::Down));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    assert_eq!(a.state(), BgpState::OpenConfirm);

    let b_ka = b.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    assert_eq!(a.state(), BgpState::Established);
    assert!(a.is_established());
    assert!(!a.bfd_down_teardown());
}

// ---------------------------------------------------------------------------
// RFC 5291 / RFC 5292 Outbound Route Filtering.
// ---------------------------------------------------------------------------

fn orf_pair(a_mode: u8, b_mode: u8) -> (BgpPeer, BgpPeer) {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.orf = vec![(1, 1, vec![(64, a_mode)])];
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.orf = vec![(1, 1, vec![(64, b_mode)])];
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);
    (a, b)
}

/// RFC 5291 section 4/section 6: an ORF ROUTE-REFRESH from a SEND-mode peer
/// reaches a RECEIVE-mode peer as `BgpAction::OrfReceived`, not as a plain
/// refresh request.
#[test]
fn orf_received_when_both_sides_negotiated() {
    use crate::message::{AddressPrefixOrf, OrfList, OrfWhenToRefresh};
    let (mut a, mut b) = orf_pair(1 /* receive */, 2 /* send */);
    assert!(a.orf_negotiated() && b.orf_negotiated());

    let entries = vec![AddressPrefixOrf::add(
        7,
        true,
        Prefix::new_v4([10, 0, 0, 0], 8),
        0,
        0,
    )];
    assert!(b.send_orf(
        NlriFamily::IPV4_UNICAST,
        OrfWhenToRefresh::Immediate,
        &[OrfList::address_prefix(entries.clone())],
    ));
    let actions = a.feed_bytes(&b.drain_outgoing()).unwrap();
    let found = actions.iter().find_map(|action| match action {
        BgpAction::OrfReceived {
            family,
            when,
            lists,
        } => Some((*family, *when, lists.clone())),
        _ => None,
    });
    let (family, when, lists) = found.expect("OrfReceived action");
    assert_eq!(family, NlriFamily::IPV4_UNICAST);
    assert_eq!(when, OrfWhenToRefresh::Immediate);
    assert_eq!(lists.len(), 1);
    assert_eq!(lists[0].address_prefix_entries(), Some(entries));
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, BgpAction::RouteRefreshRequested(_))),
        "an ORF message is not a plain refresh request"
    );
}

/// A peer that advertised only RECEIVE cannot send ORF entries; the FSM
/// refuses to put them on the wire (RFC 5291 section 6).
#[test]
fn orf_send_refused_when_peer_only_receives() {
    use crate::message::{AddressPrefixOrf, OrfList, OrfWhenToRefresh};
    let (mut a, _b) = orf_pair(3 /* both */, 2 /* send only */);
    let entries = vec![AddressPrefixOrf::add(
        1,
        true,
        Prefix::new_v4([10, 0, 0, 0], 8),
        0,
        0,
    )];
    assert!(!a.send_orf(
        NlriFamily::IPV4_UNICAST,
        OrfWhenToRefresh::Immediate,
        &[OrfList::address_prefix(entries)],
    ));
    assert!(a.drain_outgoing().is_empty());
}

/// An ORF type we did not advertise as RECEIVE is dropped before the
/// action is surfaced (RFC 5291 section 6).
#[test]
fn orf_received_drops_unadvertised_type() {
    use crate::message::{OrfEntry, OrfList, OrfRefresh, OrfWhenToRefresh, RouteRefresh};
    let (mut a, _b) = orf_pair(1, 2);
    // Hand-build a message carrying type 65, which neither side
    // advertised.
    let refresh = RouteRefresh {
        family: NlriFamily::IPV4_UNICAST,
        subtype: crate::message::RouteRefreshSubtype::Normal,
        orf: Some(OrfRefresh {
            when: OrfWhenToRefresh::Immediate,
            lists: vec![OrfList {
                orf_type: 65,
                entries: vec![OrfEntry::Raw(vec![0])],
            }],
        }),
    };
    let codec = crate::codec::BgpCodec::new();
    let bytes = codec
        .encode_vec(&BgpMessage::RouteRefresh(refresh))
        .unwrap();
    let actions = a.feed_bytes(&bytes).unwrap();
    assert!(!actions
        .iter()
        .any(|a| matches!(a, BgpAction::OrfReceived { .. })));
}

// ---------------------------------------------------------------------------
// draft-ietf-idr-linklocal-capability-06 runtime.
// ---------------------------------------------------------------------------

fn link_local_pair(a_enabled: bool, b_enabled: bool) -> (BgpPeer, BgpPeer) {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.link_local_next_hop = a_enabled;
    cfg_a.mp_families = vec![NlriFamily::IPV6_UNICAST];
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.link_local_next_hop = b_enabled;
    cfg_b.mp_families = vec![NlriFamily::IPV6_UNICAST];
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);
    (a, b)
}

/// Same as [`link_local_pair`] but the transport itself is IPv6
/// link-local - both speakers bind their `local_address` to an
/// fe80::/10 address. RFC 2545 section 3 permits a link-local next-hop on
/// such a directly-attached session without any capability.
fn link_local_transport_pair(a_enabled: bool, b_enabled: bool) -> (BgpPeer, BgpPeer) {
    let ll_a: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let ll_b: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let (mut a, mut b) = link_local_pair(a_enabled, b_enabled);
    a.cfg.local_address = Some(lr_core::addr::IpAddr::V6(ll_a));
    b.cfg.local_address = Some(lr_core::addr::IpAddr::V6(ll_b));
    (a, b)
}

fn link_local_update(next_hop: crate::path::MpNextHop) -> BgpMessage {
    use crate::message::update::Update;
    use crate::path::{AsPath, MpReach};
    let prefix = Prefix::new_v6(
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        64,
    );
    let mut u = Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64513)]).encode_4(),
    ));
    let reach = MpReach::new(
        NlriFamily::IPV6_UNICAST,
        next_hop,
        vec![crate::message::update::Nlri::plain(prefix)],
    );
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::MpReachNlri,
        reach.encode(),
    ));
    BgpMessage::Update(u)
}

/// section 3: a Link-Local-only next hop without the capability negotiated is
/// treated as withdraw, not installed with an unusable fe80:: next hop.
#[test]
fn link_local_only_next_hop_without_capability_is_treated_as_withdraw() {
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let (mut a, _b) = link_local_pair(false, false);
    assert!(!a.link_local_negotiated());
    let actions = a.step(BgpEvent::Message(link_local_update(
        crate::path::MpNextHop::V6LinkLocal(ll),
    )));
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, BgpAction::InstallRoute(_))),
        "an unnegotiated link-local next hop must not be installed"
    );
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, BgpAction::WithdrawRoute { .. })),
        "the UPDATE is a treat-as-withdraw"
    );
}

/// When both sides negotiated the capability, the link-local next hop is
/// installed as the route's next hop.
#[test]
fn link_local_only_next_hop_installs_when_negotiated() {
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let (mut a, _b) = link_local_pair(true, true);
    assert!(a.link_local_negotiated());
    let actions = a.step(BgpEvent::Message(link_local_update(
        crate::path::MpNextHop::V6LinkLocal(ll),
    )));
    let route = actions
        .iter()
        .find_map(|a| match a {
            BgpAction::InstallRoute(r) => Some(r),
            _ => None,
        })
        .expect("route installed");
    assert_eq!(
        route.next_hop,
        Some(lr_core::addr::IpAddr::V6(ll)),
        "the link-local next hop is preserved"
    );
}

/// section 4: egress refuses a link-local-only next hop when the capability was
/// not negotiated, and puts a 16-octet fe80:: next hop on the wire when
/// it was.
#[test]
fn link_local_egress_requires_negotiation() {
    use crate::path::AsPath;
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut attrs = crate::path::PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64512)]).encode_4(),
    ));
    let route = lr_core::rib::Route {
        key: lr_core::rib::RouteKey::new(
            Prefix::new_v6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                64,
            ),
            NlriFamily::IPV6_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 2, peer: 0 },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 1),
        next_hop: Some(lr_core::addr::IpAddr::V6(ll)),
        attributes: attrs.into(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };

    let (mut plain, _b) = link_local_pair(false, false);
    assert!(
        !plain.advertise(&route),
        "no capability, no LL advertisement"
    );

    let (mut ll_peer, _b) = link_local_pair(true, true);
    assert!(ll_peer.advertise(&route));
    let bytes = ll_peer.drain_outgoing();
    use lr_core::codec::Decoder as _;
    let mut codec = BgpCodec::new().with_asn4(true);
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    let msg = codec.decode(&mut r).unwrap().expect("an UPDATE");
    let BgpMessage::Update(u) = msg else {
        panic!("expected UPDATE");
    };
    let reach =
        crate::path::MpReach::decode(&u.attributes.get(AttrType::MpReachNlri).unwrap().value)
            .unwrap();
    assert_eq!(reach.next_hop, crate::path::MpNextHop::V6LinkLocal(ll));
}

/// RFC 2545 section 3: a directly-attached session whose transport is itself
/// IPv6 link-local (both speakers use fe80:: as the local address)
/// accepts an LL-only next-hop WITHOUT the
/// draft-ietf-idr-linklocal-capability-06 capability - the
/// capability is the opt-in for a NON-link-local transport, not for
/// the standard fe80:: session form BIRD and FRR both accept
/// out-of-the-box. This guards against the strict-rejection
/// regressing onto the standard link-local transport use case.
#[test]
fn link_local_only_next_hop_installs_on_link_local_transport_without_capability() {
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let (mut a, _b) = link_local_transport_pair(false, false);
    assert!(!a.link_local_negotiated());
    assert!(a.transport_is_link_local());
    assert!(
        a.link_local_next_hop_allowed(),
        "a link-local transport allows an LL-only next-hop without the capability"
    );
    let actions = a.step(BgpEvent::Message(link_local_update(
        crate::path::MpNextHop::V6LinkLocal(ll),
    )));
    let route = actions
        .iter()
        .find_map(|ac| match ac {
            BgpAction::InstallRoute(r) => Some(r),
            _ => None,
        })
        .expect("route installed on link-local transport");
    assert_eq!(
        route.next_hop,
        Some(lr_core::addr::IpAddr::V6(ll)),
        "the link-local next hop is preserved on a link-local transport"
    );
}

/// RFC 2545 section 3 egress mirror: a link-local transport advertises an
/// LL-only next-hop without the capability, since the peer is on the
/// same link and the fe80:: next-hop is resolvable there.
#[test]
fn link_local_egress_allowed_on_link_local_transport_without_capability() {
    use crate::path::AsPath;
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut attrs = crate::path::PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64512)]).encode_4(),
    ));
    let route = lr_core::rib::Route {
        key: lr_core::rib::RouteKey::new(
            Prefix::new_v6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                64,
            ),
            NlriFamily::IPV6_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 2, peer: 0 },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 1),
        next_hop: Some(lr_core::addr::IpAddr::V6(ll)),
        attributes: attrs.into(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };

    let (mut ll_transport, _b) = link_local_transport_pair(false, false);
    assert!(!ll_transport.link_local_negotiated());
    assert!(ll_transport.transport_is_link_local());
    assert!(
        ll_transport.advertise(&route),
        "a link-local transport advertises an LL-only next-hop without the capability"
    );
}

// ---------------------------------------------------------------------------
// RFC 8950 Extended Next-Hop: the IPv4-NLRI inbound forms.
// ---------------------------------------------------------------------------

/// A pair established with the Extended Next-Hop tuple (1, 1, 2)
/// negotiated on both sides when `enh` is true, and with plain IPv4
/// unicast only when it is false.
fn enh_pair(enh: bool) -> (BgpPeer, BgpPeer) {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    if enh {
        cfg_a.extended_next_hop = vec![(1, 1, 2)];
        cfg_b.extended_next_hop = vec![(1, 1, 2)];
    }
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);
    (a, b)
}

/// An AFI=1, SAFI=1 MP_REACH_NLRI UPDATE whose next-hop field is the
/// raw `nh` bytes - the caller spells the wire form (16 or 32 octets)
/// so the decoder path is exercised exactly as a peer's bytes arrive.
fn enh_v4_update(nh: &[u8]) -> BgpMessage {
    let mut u = Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64513)]).encode_4(),
    ));
    let mut value = vec![0x00, 0x01, 0x01];
    value.push(nh.len() as u8);
    value.extend_from_slice(nh);
    value.push(0); // reserved
    value.push(24); // NLRI prefix length
    value.extend_from_slice(&[203, 0, 113]);
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::MpReachNlri,
        value,
    ));
    BgpMessage::Update(u)
}

/// RFC 8950 section 3: with (1, 1, 2) negotiated, the 32-octet
/// :: + link-local form for IPv4 NLRI installs the route with the
/// link-local address as its next hop - the wire form a peer on a
/// link-local transport sends when it has no global address to name.
#[test]
fn enh_v4_32_byte_unspecified_global_uses_the_link_local_slot() {
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x15, 0x73];
    let (mut a, _b) = enh_pair(true);
    assert!(a.extended_next_hop_for(1, 1, 2));
    // The transport itself is link-local, so the LL-only result is
    // admissible without the draft-ietf-idr-linklocal-capability
    // opt-in (RFC 2545 section 3 directly-attached session).
    a.cfg.local_address = Some(IpAddr::V6([
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x78,
    ]));
    let mut nh = vec![0u8; 16]; // global slot: ::
    nh.extend_from_slice(&ll);
    let actions = a.step(BgpEvent::Message(enh_v4_update(&nh)));
    let route = actions
        .iter()
        .find_map(|ac| match ac {
            BgpAction::InstallRoute(r) => Some(r),
            _ => None,
        })
        .expect("route installed over the 32-octet form");
    assert_eq!(route.next_hop, Some(IpAddr::V6(ll)));
    assert_eq!(route.key.family, NlriFamily::IPV4_UNICAST);
}

/// The LL-only result of the 32-octet form is gated exactly like the
/// AFI=2 forms: on a non-link-local transport without the
/// Link-Local Next Hop capability the route is treated as withdrawn
/// rather than installed with an unresolvable fe80:: next hop.
#[test]
fn enh_v4_32_byte_link_local_only_is_withdrawn_on_a_global_transport() {
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let (mut a, _b) = enh_pair(true);
    assert!(!a.link_local_next_hop_allowed());
    let mut nh = vec![0u8; 16];
    nh.extend_from_slice(&ll);
    let actions = a.step(BgpEvent::Message(enh_v4_update(&nh)));
    assert!(!actions
        .iter()
        .any(|ac| matches!(ac, BgpAction::InstallRoute(_))));
    assert!(actions
        .iter()
        .any(|ac| matches!(ac, BgpAction::WithdrawRoute { .. })));
}

/// RFC 8950 section 4: an IPv6 next hop for IPv4 NLRI that arrives without
/// the (1, 1, 2) tuple negotiated is a mismatched address family -
/// every route the message advertises is withdrawn while the session
/// stays up, and the operator sees the RFC 7606 reason in the log.
#[test]
fn enh_v4_v6_next_hop_without_negotiation_is_treated_as_withdraw() {
    let gua = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let (mut a, _b) = enh_pair(false);
    assert!(!a.extended_next_hop_for(1, 1, 2));
    let actions = a.step(BgpEvent::Message(enh_v4_update(&gua)));
    assert!(
        !actions
            .iter()
            .any(|ac| matches!(ac, BgpAction::InstallRoute(_))),
        "an unnegotiated IPv6 next hop must not be installed for IPv4 NLRI"
    );
    assert!(actions
        .iter()
        .any(|ac| matches!(ac, BgpAction::WithdrawRoute { .. })));
    assert!(actions
        .iter()
        .any(|ac| matches!(ac, BgpAction::Emit(lr_core::event::Event::Log(_)))));
}

/// RFC 4271 section 6.3 via RFC 7606 section 5.2(e) on the MP_REACH arm: an
/// IPv4 next hop that is not a valid host address (0.0.0.0/8, 224.0.0.0/4 - see
/// `is_martian_v4`) treats every route the attribute advertises as withdrawn
/// while the session stays up, with the RFC 7606 reason in the log. A valid
/// unicast address in the same wire form installs normally.
#[test]
fn martian_mp_reach_next_hop_is_treated_as_withdraw() {
    for bad in [
        [0u8, 0, 0, 0],
        [0, 1, 2, 3],
        [224, 0, 0, 1],
        [239, 255, 0, 1],
    ] {
        let (mut a, _b) = enh_pair(true);
        let actions = a.step(BgpEvent::Message(enh_v4_update(&bad)));
        assert!(
            !actions
                .iter()
                .any(|ac| matches!(ac, BgpAction::InstallRoute(_))),
            "a martian MP_REACH next hop {:?} must not install",
            bad
        );
        assert!(
            actions
                .iter()
                .any(|ac| matches!(ac, BgpAction::WithdrawRoute { .. })),
            "the routes are treated as withdrawn (RFC 7606 section 2)"
        );
        assert!(actions
            .iter()
            .any(|ac| matches!(ac, BgpAction::Emit(lr_core::event::Event::Log(_)))));
    }
    // The complement: a unicast, a loopback and a 240.0.0.0/4 next
    // hop in the same 4-octet MP_REACH form install.
    for good in [[192u8, 0, 2, 1], [127, 0, 0, 2], [240, 0, 0, 1]] {
        let (mut a, _b) = enh_pair(true);
        let actions = a.step(BgpEvent::Message(enh_v4_update(&good)));
        assert!(
            actions
                .iter()
                .any(|ac| matches!(ac, BgpAction::InstallRoute(_))),
            "a usable MP_REACH next hop {:?} installs",
            good
        );
    }
}

/// RFC 4271 section 4.2: "An implementation MUST reject Hold Time values of
/// one or two seconds" - every conformant peer refuses such an OPEN
/// with Unacceptable Hold Time, so proposing one can only kill the
/// session on arrival. A locally configured 1-2 must be refused before
/// it reaches the wire; the session does not start, and the Cease
/// NOTIFICATION names the knob.
#[test]
fn one_or_two_second_hold_time_never_reaches_the_wire() {
    for bad in [1u16, 2] {
        let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
        cfg.hold_time = bad;
        let mut a = BgpPeer::new(cfg);
        a.step(BgpEvent::ManualStart);
        a.step(BgpEvent::TransportOpen);
        let out = a.drain_outgoing();
        assert!(
            out.len() >= 21,
            "a NOTIFICATION is enqueued instead of an OPEN"
        );
        assert_eq!(out[18], 3, "message type NOTIFICATION");
        assert_eq!(out[19], BgpErrorCode::Cease as u8);
        // The Data field names the offending value and the RFC clause.
        let text = String::from_utf8_lossy(&out[21..]).to_string();
        assert!(
            text.contains("RFC 4271"),
            "the reason cites the RFC: {text}"
        );
        assert!(
            text.contains(&bad.to_string()),
            "the reason names the value: {text}"
        );
        assert!(!a.is_established());
        // Zero and 3+ are the proposable values - the OPEN leaves.
        for good in [0u16, 3, 90] {
            let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
            cfg.hold_time = good;
            let mut b = BgpPeer::new(cfg);
            b.step(BgpEvent::ManualStart);
            b.step(BgpEvent::TransportOpen);
            let out = b.drain_outgoing();
            assert_eq!(out[18], 1, "an OPEN leaves for hold_time {good}");
        }
    }
}

/// With (1, 1, 2) negotiated the 16-octet global form installs the
/// route with the IPv6 next hop (RFC 8950 section 3).
#[test]
fn enh_v4_16_byte_global_next_hop_installs_when_negotiated() {
    let gua = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let (mut a, _b) = enh_pair(true);
    let actions = a.step(BgpEvent::Message(enh_v4_update(&gua)));
    let route = actions
        .iter()
        .find_map(|ac| match ac {
            BgpAction::InstallRoute(r) => Some(r),
            _ => None,
        })
        .expect("route installed with the extended next hop");
    assert_eq!(route.next_hop, Some(IpAddr::V6(gua)));
}

// ---------------------------------------------------------------------------
// RFC 8654 Extended Message.
// ---------------------------------------------------------------------------

/// A route whose serialized UPDATE exceeds the RFC 4271 4096-octet
/// ceiling (a large optional-transitive attribute).
fn oversized_route() -> Route {
    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64512)]).encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![10, 0, 0, 1],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::Other(99),
        vec![0xab; 5000],
    ));
    Route {
        key: RouteKey::new(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
        ),
        origin: RouteOrigin { proto: 2, peer: 0 },
        protocol: Protocol::Bgp,
        preference: Preference::new(20, 1),
        next_hop: Some(IpAddr::V4([10, 0, 0, 1])),
        attributes: attrs.into(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    }
}

/// RFC 8654 section 3: with the capability negotiated on both sides an UPDATE
/// larger than 4096 octets is emitted and accepted; without it the
/// encoder refuses rather than truncating.
#[test]
fn extended_message_carries_an_oversized_update() {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.extended_message = true;
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.extended_message = true;
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);
    assert!(a.codec_extended_message_active());

    let route = oversized_route();
    assert!(a.advertise(&route));
    let bytes = a.drain_outgoing();
    assert!(
        bytes.len() > 4096,
        "the UPDATE must use the extended ceiling (got {} bytes)",
        bytes.len()
    );
    let actions = b.feed_bytes(&bytes).unwrap();
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, BgpAction::InstallRoute(_))),
        "the peer must accept the extended UPDATE"
    );
}

/// Without the capability the 4096-octet ceiling still applies: an
/// oversized UPDATE is not emitted (no silent truncation).
#[test]
fn extended_message_not_negotiated_refuses_the_oversized_update() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    assert!(!a.codec_extended_message_active());
    assert!(!a.advertise(&oversized_route()));
    assert!(a.drain_outgoing().is_empty());
}

// ---------------------------------------------------------------------------
// FQDN / Software Version capability surfacing.
// ---------------------------------------------------------------------------

#[test]
fn peer_fqdn_and_software_version_are_surfaced() {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.fqdn = Some(("edge-a".into(), "example.net".into()));
    cfg_a.software_version = Some("lr/2.0-a".into());
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.fqdn = Some(("edge-b".into(), "example.net".into()));
    cfg_b.software_version = Some("bird/2.16".into());
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);

    assert_eq!(
        a.peer_fqdn(),
        Some(("edge-b".to_string(), "example.net".to_string()))
    );
    assert_eq!(a.peer_software_version(), Some("bird/2.16".to_string()));
    assert_eq!(
        b.peer_fqdn(),
        Some(("edge-a".to_string(), "example.net".to_string()))
    );
    assert_eq!(b.peer_software_version(), Some("lr/2.0-a".to_string()));
}

/// A speaker on the latest draft encoding and one on the draft-11
/// encoding still exchange the version string: the sender selects
/// the wire form, the receiver accepts both.
#[test]
fn software_version_mixed_draft_encodings_surface_both_sides() {
    use crate::capabilities_extra::SoftwareVersionEncoding;

    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.software_version = Some("lr/2.0-a".into());
    cfg_a.software_version_encoding = SoftwareVersionEncoding::Latest;
    let mut cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.software_version = Some("bird/2.16".into());
    cfg_b.software_version_encoding = SoftwareVersionEncoding::Draft11;
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);

    assert_eq!(a.peer_software_version(), Some("bird/2.16".to_string()));
    assert_eq!(b.peer_software_version(), Some("lr/2.0-a".to_string()));
}

/// The latest draft defines a zero-length Software Version value as
/// an encoding error, so an empty configured string must not produce
/// a capability at all.
#[test]
fn software_version_empty_string_is_not_advertised() {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.software_version = Some(String::new());
    let cfg_b = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);

    assert!(b.peer_software_version().is_none());
}

/// RFC 4271 section 4.4 + section 8 (OpenSent): "If the negotiated hold time
/// value is zero, then the HoldTimer and KeepaliveTimer are not started." A
/// hold-time-0 session must never see its HOLD timer re-armed either - `arm`
/// treats a zero interval as "fire immediately", so the old unconditional
/// re-arm tore down every hold-time-0 session (BFD- protected sessions commonly
/// negotiate 0) after the first KEEPALIVE or UPDATE.
#[test]
fn zero_hold_time_session_survives_keepalive_and_update() {
    let (mut cfg_a, mut cfg_b) = (
        crate::peer::PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1])),
        crate::peer::PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2])),
    );
    cfg_a.hold_time = 0;
    cfg_b.hold_time = 0;
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);
    assert_eq!(a.negotiated_hold_time(), 0);
    assert_eq!(b.negotiated_hold_time(), 0);

    // A KEEPALIVE in Established must not arm a zero-interval HOLD
    // timer: a zero hold time disables the timer.
    a.step(BgpEvent::Message(BgpMessage::Keepalive(
        crate::message::keepalive::Keepalive,
    )));
    assert!(a.is_established(), "session stays Established");

    // The same for an UPDATE: no HOLD timer is armed, and the route
    // installation proceeds normally.
    let mut u = crate::message::update::Update::new();
    u.nlri
        .push(Nlri::new(0, Prefix::new_v4([203, 0, 113, 7], 32)));
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(u)));
    assert!(
        actions
            .iter()
            .all(|act| !matches!(act, BgpAction::SetTimer(timer_ids::HOLD, _))),
        "no HOLD timer may be armed on a hold-time-0 session: {actions:?}"
    );
    assert!(a.is_established(), "session stays Established");

    // Sanity - the same flow with a non-zero hold time still re-arms.
    let (mut cfg_a, mut cfg_b) = (
        crate::peer::PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1])),
        crate::peer::PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2])),
    );
    cfg_a.hold_time = 30;
    cfg_b.hold_time = 30;
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);
    assert_eq!(a.negotiated_hold_time(), 30);
    let actions = a.step(BgpEvent::Message(BgpMessage::Keepalive(
        crate::message::keepalive::Keepalive,
    )));
    assert!(
        actions
            .iter()
            .any(|act| matches!(act, BgpAction::SetTimer(timer_ids::HOLD, _))),
        "a non-zero hold time still re-arms the HOLD timer"
    );
}

/// RFC 4271 section 4.4: "If the negotiated hold time interval is zero, then
/// periodic KEEPALIVE messages MUST NOT be sent." The Established
/// `(TimerKeepalive)` arm sent a KEEPALIVE and re-armed unconditionally
/// -- unlike the OpenConfirm arm, which guards on the negotiated hold
/// time. A stale timer entry from an earlier transport incarnation
/// (the timer queue is a pure-push heap and teardown cancels only
/// HOLD) would therefore self-perpetuate on a hold-time-0 session:
/// each firing sends a KEEPALIVE and re-arms at the 1 s floor the
/// hold-0 negotiation computes, forever.
#[test]
fn established_stale_keepalive_timer_is_cancelled_on_hold_time_zero() {
    let (mut cfg_a, mut cfg_b) = (
        crate::peer::PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1])),
        crate::peer::PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2])),
    );
    cfg_a.hold_time = 0;
    cfg_b.hold_time = 0;
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);
    assert_eq!(a.negotiated_hold_time(), 0);

    let actions = a.step(BgpEvent::TimerKeepalive);
    assert!(a.is_established(), "the session stays Established");
    // No KEEPALIVE may leave, no KEEPALIVE timer may be re-armed, and
    // the stale entry is cancelled so it cannot fire again.
    assert!(
        !actions
            .iter()
            .any(|act| matches!(act, BgpAction::SetTimer(timer_ids::KEEPALIVE, _))),
        "a hold-time-0 session re-armed its KEEPALIVE timer: {actions:?}"
    );
    assert!(
        actions
            .iter()
            .any(|act| matches!(act, BgpAction::CancelTimer(timer_ids::KEEPALIVE))),
        "the stale KEEPALIVE entry is cancelled: {actions:?}"
    );
    let out = a.drain_outgoing();
    assert!(out.is_empty(), "no KEEPALIVE was sent: {out:?}");

    // A second firing - the cancel took effect, so nothing happens
    // beyond the same cancel (the queue is the embedder's).
    let actions = a.step(BgpEvent::TimerKeepalive);
    assert!(a.is_established());
    assert!(a.drain_outgoing().is_empty());
    assert!(!actions
        .iter()
        .any(|act| matches!(act, BgpAction::SetTimer(timer_ids::KEEPALIVE, _))));

    // The non-zero path keeps its periodic KEEPALIVE (RFC 4271 section 4.4).
    let (mut cfg_a, mut cfg_b) = (
        crate::peer::PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1])),
        crate::peer::PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2])),
    );
    cfg_a.hold_time = 30;
    cfg_b.hold_time = 30;
    let (mut a, mut b) = (BgpPeer::new(cfg_a), BgpPeer::new(cfg_b));
    establish(&mut a, &mut b);
    assert_eq!(a.negotiated_hold_time(), 30);
    a.step(BgpEvent::TimerKeepalive);
    assert!(
        !a.drain_outgoing().is_empty(),
        "the periodic KEEPALIVE went out"
    );
}

// ---------------------------------------------------------------------------
// RFC 4271 section 8.2 FSM timer completeness.
// ---------------------------------------------------------------------------

/// RFC 4271 section 8.2.1.5 + section 10: on the Connect/Active -> OpenSent
/// transition the local system sets the HoldTimer to a large value (suggested
/// four minutes). A peer that never sends OPEN cannot strand the session in
/// OpenSent - the HoldTimer fires and drives the FSM to Idle via the (OpenSent,
/// TimerHoldExpired) arm.
#[test]
fn opensent_entry_arms_large_hold_timer() {
    let mut p = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    p.step(BgpEvent::ManualStart);
    let actions = p.step(BgpEvent::TransportOpen);
    assert_eq!(p.state(), BgpState::OpenSent);
    // The four-minute HoldTimer is armed on the OpenSent entry.
    let hold = actions.iter().find_map(|a| match a {
        BgpAction::SetTimer(id, spec) if *id == timer_ids::HOLD => Some(spec.after_ms),
        _ => None,
    });
    assert_eq!(
        hold,
        Some(4 * 60 * 1000),
        "OpenSent entry arms the RFC 4271 section 10 large-value HoldTimer"
    );
}

/// RFC 4271 section 8.2.2 (OpenSent) and section 8.2.3 (OpenConfirm): HoldTimer
/// expiry in either state sends a HoldTimerExpired NOTIFICATION
/// (Error Code 4, Subcode 0) and transitions to Idle. Without these
/// arms the catch-all `(s,_) => s` swallowed the event, leaking the
/// transport when the peer stalled.
#[test]
fn hold_timer_expiry_in_opensent_and_open_confirm_sends_notification() {
    // OpenSent + HoldTimerExpired.
    let mut p = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    p.step(BgpEvent::ManualStart);
    p.step(BgpEvent::TransportOpen);
    assert_eq!(p.state(), BgpState::OpenSent);
    let _ = p.drain_outgoing();
    let actions = p.step(BgpEvent::TimerHoldExpired);
    assert_eq!(p.state(), BgpState::Idle);
    assert!(actions.iter().any(|a| matches!(a, BgpAction::Close)));
    let out = p.drain_outgoing();
    assert_eq!(out[18], 3, "NOTIFICATION");
    assert_eq!(out[19], BgpErrorCode::HoldTimerExpired as u8);
    assert_eq!(out[20], 0);

    // OpenConfirm + HoldTimerExpired: reach OpenConfirm by feeding OPEN.
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    let mut b = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 2]),
    ));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let _a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    assert_eq!(a.state(), BgpState::OpenConfirm);
    let _ = a.drain_outgoing();
    let actions = a.step(BgpEvent::TimerHoldExpired);
    assert_eq!(a.state(), BgpState::Idle);
    assert!(actions.iter().any(|a| matches!(a, BgpAction::Close)));
    let out = a.drain_outgoing();
    assert_eq!(out[18], 3, "NOTIFICATION");
    assert_eq!(out[19], BgpErrorCode::HoldTimerExpired as u8);
    assert_eq!(out[20], 0);
}

/// RFC 4271 section 8.2.3 (OpenConfirm): on KeepaliveTimer expiry the local
/// system sends a KEEPALIVE and restarts the KeepaliveTimer. Without
/// this arm the timer stopped firing after the first OpenConfirm
/// keepalive interval - a slow peer would only see one KEEPALIVE
/// before its own hold timer expired.
#[test]
fn open_confirm_keepalive_timer_sends_keepalive_and_re_arms() {
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    let mut b = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 2]),
    ));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let _a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    assert_eq!(a.state(), BgpState::OpenConfirm);
    let _ = a.drain_outgoing();
    // The OpenConfirm KEEPALIVE is queued on OPEN receipt; drain it so
    // the next KEEPALIVE the timer emits is the only one in the buffer.
    let actions = a.step(BgpEvent::TimerKeepalive);
    assert_eq!(a.state(), BgpState::OpenConfirm);
    // The KEEPALIVE is buffered in out_buf - the assertion below reads it.
    let _ = a.drain_outgoing();
    // The timer re-arm uses the negotiated hold time's keepalive
    // interval (hold_time / 3, clamped to the configured keepalive).
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, BgpAction::SetTimer(id, _) if *id == timer_ids::KEEPALIVE)),
        "OpenConfirm TimerKeepalive re-arms the KeepaliveTimer: {actions:?}"
    );
}

/// draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.5.1: when BFD releases an
/// `OpenSentBfdUpPending` session, the KEEPALIVE the OPEN path
/// deferred must be sent unconditionally - only the HoldTimer and
/// KeepaliveTimer are gated on a non-zero negotiated hold time. The
/// main OPEN path and the BFD release path both send the KEEPALIVE
/// unconditionally; a hold-time-0 + BFD-strict session must reach
/// Established and the peer must receive the OpenConfirm KEEPALIVE.
#[test]
fn leave_bfd_pending_sends_keepalive_unconditionally_on_zero_hold_time() {
    let (mut a, mut b) = bfd_strict_pair(0);
    open_with_bfd_down(&mut a, &mut b);
    assert!(a.bfd_pending());

    // BFD comes Up: the KEEPALIVE must be queued regardless of the
    // zero negotiated hold time.
    a.step(BgpEvent::Bfd(BfdState::Up));
    assert_eq!(a.state(), BgpState::OpenConfirm);
    let out = a.drain_outgoing();
    assert_eq!(
        out[18], 4,
        "KEEPALIVE released by BfdUp even at hold_time=0"
    );
}

/// RFC 4271 section 8.2.2/section 8.2.3/section 8.2.4: an unsolicited OPEN or
/// UPDATE before Established is a Finite State Machine Error (Error Code 5,
/// subcode naming the state the message arrived in - section 4.5's 1/2/3 for
/// OpenSent/OpenConfirm/Established). Without these arms the catch-all
/// `(s,_) => s` silently tolerated the violation - a misbehaving peer could
/// send UPDATE in OpenSent or a duplicate OPEN in Established without
/// consequence.
#[test]
fn unsolicited_messages_trigger_fsm_error() {
    fn assert_fsm_error(p: &mut BgpPeer, msg: BgpMessage, subcode: u8, label: &str) {
        let _ = p.drain_outgoing();
        let actions = p.step(BgpEvent::Message(msg));
        assert_eq!(p.state(), BgpState::Idle, "{label}: FSM goes Idle");
        assert!(
            actions.iter().any(|a| matches!(a, BgpAction::Close)),
            "{label}: Close action emitted"
        );
        let out = p.drain_outgoing();
        assert_eq!(out[18], 3, "{label}: NOTIFICATION");
        assert_eq!(out[19], BgpErrorCode::FsmError as u8, "{label}: code 5");
        assert_eq!(out[20], subcode, "{label}: the state-naming subcode");
    }

    // OpenSent + UPDATE.
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    assert_eq!(a.state(), BgpState::OpenSent);
    assert_fsm_error(
        &mut a,
        BgpMessage::Update(crate::message::update::Update::new()),
        1,
        "OpenSent + UPDATE",
    );

    // OpenConfirm + UPDATE.
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    let mut b = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 2]),
    ));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let _a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    assert_eq!(a.state(), BgpState::OpenConfirm);
    let _ = a.drain_outgoing();
    assert_fsm_error(
        &mut a,
        BgpMessage::Update(crate::message::update::Update::new()),
        2,
        "OpenConfirm + UPDATE",
    );

    // OpenConfirm + OPEN (duplicate).
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    let mut b = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 2]),
    ));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let _a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    assert_eq!(a.state(), BgpState::OpenConfirm);
    let _ = a.drain_outgoing();
    // Re-send the same OPEN bytes: a duplicate OPEN in OpenConfirm.
    assert_fsm_error(
        &mut a,
        BgpMessage::Open(crate::message::open::Open::new(
            Asn(64513),
            90,
            RouterId::from_v4([10, 0, 0, 2]),
        )),
        2,
        "OpenConfirm + OPEN",
    );

    // Established + OPEN (duplicate).
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    let mut b = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 2]),
    ));
    establish(&mut a, &mut b);
    assert!(a.is_established());
    assert_fsm_error(
        &mut a,
        BgpMessage::Open(crate::message::open::Open::new(
            Asn(64513),
            90,
            RouterId::from_v4([10, 0, 0, 2]),
        )),
        3,
        "Established + OPEN",
    );
}

/// RFC 4271 section 8.2.2 (OpenSent) accepts only OPEN and NOTIFICATION;
/// section 8.2.3 (OpenConfirm) accepts only KEEPALIVE and NOTIFICATION.
/// RFC 2918 section 2 forbids ROUTE-REFRESH before Established. A KEEPALIVE
/// arriving in OpenSent (a peer that skipped the OPEN exchange) or a
/// ROUTE-REFRESH arriving in OpenSent or OpenConfirm is a Finite
/// State Machine Error (Error Code 5, subcode naming the state per
/// section 4.5). Without the new arms the catch-all `(s, _) => s` silently
/// swallowed the misbehaviour - the four-minute OpenSent HoldTimer or
/// the negotiated hold time was the only signal.
#[test]
fn misplaced_keepalive_and_route_refresh_trigger_fsm_error() {
    use crate::message::route_refresh::RouteRefresh;
    use lr_core::nlri::NlriFamily;

    fn assert_fsm_error(p: &mut BgpPeer, msg: BgpMessage, subcode: u8, label: &str) {
        let _ = p.drain_outgoing();
        let actions = p.step(BgpEvent::Message(msg));
        assert_eq!(p.state(), BgpState::Idle, "{label}: FSM goes Idle");
        assert!(
            actions.iter().any(|a| matches!(a, BgpAction::Close)),
            "{label}: Close action emitted"
        );
        let out = p.drain_outgoing();
        assert_eq!(out[18], 3, "{label}: NOTIFICATION");
        assert_eq!(out[19], BgpErrorCode::FsmError as u8, "{label}: code 5");
        assert_eq!(out[20], subcode, "{label}: the state-naming subcode");
    }

    // OpenSent + KEEPALIVE: a peer that skipped the OPEN exchange.
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    assert_eq!(a.state(), BgpState::OpenSent);
    assert_fsm_error(
        &mut a,
        BgpMessage::Keepalive(crate::message::Keepalive),
        1,
        "OpenSent + KEEPALIVE",
    );

    // OpenSent + ROUTE-REFRESH.
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    assert_eq!(a.state(), BgpState::OpenSent);
    assert_fsm_error(
        &mut a,
        BgpMessage::RouteRefresh(RouteRefresh::new(NlriFamily::IPV4_UNICAST)),
        1,
        "OpenSent + ROUTE-REFRESH",
    );

    // OpenConfirm + ROUTE-REFRESH: reach OpenConfirm by feeding OPEN.
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    let mut b = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 2]),
    ));
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let _a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    a.feed_bytes(&b_open).unwrap();
    assert_eq!(a.state(), BgpState::OpenConfirm);
    let _ = a.drain_outgoing();
    assert_fsm_error(
        &mut a,
        BgpMessage::RouteRefresh(RouteRefresh::new(NlriFamily::IPV4_UNICAST)),
        2,
        "OpenConfirm + ROUTE-REFRESH",
    );
}

/// RFC 4271 section 8 + section 4.4: when the negotiated hold time is zero, the
/// HoldTimer and KeepaliveTimer are not started. The OpenSent entry armed a
/// four-minute HoldTimer (RFC 4271 section 8.2.1.5 + section 10.2) to bound the
/// OPEN wait; the negotiated value must supersede it. Without an explicit
/// `CancelTimer(HOLD)` the four-minute entry survives into OpenConfirm and
/// Established - `TimerQueue::arm` is pure push, not replace - and fires
/// `(Established, TimerHoldExpired)` exactly 240 seconds after transport open,
/// tearing down every hold-time-0 session in direct violation of section 8.
#[test]
fn opensent_hold_timer_is_cancelled_when_negotiated_hold_time_is_zero() {
    let mut cfg_a = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg_a.hold_time = 0;
    let mut a = BgpPeer::new(cfg_a);
    let mut b = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 2]),
    ));
    a.step(BgpEvent::ManualStart);
    let transport_actions = a.step(BgpEvent::TransportOpen);
    assert_eq!(a.state(), BgpState::OpenSent);
    // The four-minute HoldTimer is armed on OpenSent entry.
    assert!(transport_actions.iter().any(|a| matches!(
        a,
        BgpAction::SetTimer(id, spec)
            if *id == timer_ids::HOLD && spec.after_ms == 4 * 60 * 1000
    )));
    // Drive B through ManualStart/TransportOpen so B emits a real OPEN
    // (hold_time = 90, the default). A's configured hold_time = 0, so
    // the negotiated value is min(90, 0) = 0.
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let _a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();
    let open_actions = a.feed_bytes(&b_open).unwrap();
    assert_eq!(a.state(), BgpState::OpenConfirm);
    // The OpenSent HoldTimer must be cancelled - the negotiated hold time of
    // zero means no HoldTimer at all (RFC 4271 section 4.4/section 8). A bare
    // SetTimer would not replace the existing entry.
    assert!(
        open_actions
            .iter()
            .any(|a| matches!(a, BgpAction::CancelTimer(id) if *id == timer_ids::HOLD)),
        "OpenSent HoldTimer must be cancelled on OPEN receipt when \
         negotiated hold time is zero: {open_actions:?}"
    );
    // And no fresh HOLD SetTimer may be armed for hold-time-0.
    assert!(
        !open_actions.iter().any(|a| matches!(
            a,
            BgpAction::SetTimer(id, _) if *id == timer_ids::HOLD
        )),
        "hold-time-0 sessions must not arm a HoldTimer in OpenConfirm: \
         {open_actions:?}"
    );
}

/// draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.5.1: when BFD releases an
/// `OpenSentBfdUpPending` session whose negotiated hold time is zero, the
/// OpenSent large-value HoldTimer (RFC 4271 section 8.2.1.5) must be cancelled.
/// The BFD pending wait happened under that timer; once BFD is Up the
/// OpenConfirm transition has no use for it, and a hold-time-0 session must
/// carry no HoldTimer into Established (RFC 4271 section 4.4/section 8). Same
/// shape as the main OPEN path's regression test above.
#[test]
fn leave_bfd_pending_cancels_opensent_hold_timer_on_zero_hold_time() {
    let (mut a, mut b) = bfd_strict_pair(0);
    open_with_bfd_down(&mut a, &mut b);
    assert!(a.bfd_pending());

    let actions = a.step(BgpEvent::Bfd(BfdState::Up));
    assert_eq!(a.state(), BgpState::OpenConfirm);
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, BgpAction::CancelTimer(id) if *id == timer_ids::HOLD)),
        "leave_bfd_pending must cancel the OpenSent HoldTimer when the \
         negotiated hold time is zero: {actions:?}"
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, BgpAction::SetTimer(id, _) if *id == timer_ids::HOLD)),
        "hold-time-0 sessions must not arm a HoldTimer on BFD release: \
         {actions:?}"
    );
}

// ===== RFC 7606 revised UPDATE error handling ===============================

/// A well-formed legacy IPv4 announcement for the stepping-based tests
/// below: ORIGIN/AS_PATH/NEXT_HOP at the 4-byte AS width both peers of
/// [`make_peer_pair`] negotiate.
fn rfc7606_announcement(prefix_octets: [u8; 4]) -> Update {
    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags(0x40),
        AttrType::Origin,
        vec![0],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags(0x40),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64513)]).encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags(0x40),
        AttrType::NextHop,
        vec![192, 0, 2, 1],
    ));
    Update {
        withdrawn: vec![],
        attributes: attrs,
        nlri: vec![Nlri::plain(Prefix::new_v4(prefix_octets, 24))],
    }
}

/// A route already advertised must come back out of the Adj-RIB-In when
/// a later UPDATE for it carries a malformed ORIGIN: RFC 7606 section 7.1
/// treats the message as withdrawn instead of leaving the stale route
/// installed, and the session survives (no NOTIFICATION, no Close).
#[test]
fn malformed_origin_treats_the_message_as_withdrawn() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);

    let actions = a.step(BgpEvent::Message(BgpMessage::Update(rfc7606_announcement(
        [203, 0, 113, 0],
    ))));
    assert!(
        actions
            .iter()
            .any(|x| matches!(x, BgpAction::InstallRoute(_))),
        "the valid announcement installs"
    );

    // The same NLRI with an undefined ORIGIN value: treat-as-withdraw.
    let mut u = rfc7606_announcement([203, 0, 113, 0]);
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags(0x40),
        AttrType::Origin,
        vec![7], // no ORIGIN value 3 is defined (RFC 4271 section 5.1.1)
    ));
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(u)));
    let withdraws: Vec<_> = actions
        .iter()
        .filter_map(|x| match x {
            BgpAction::WithdrawRoute { key, .. } => Some(key.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        withdraws.len(),
        1,
        "the malformed announcement withdraws its NLRI: {actions:?}"
    );
    assert_eq!(withdraws[0].prefix, Prefix::new_v4([203, 0, 113, 0], 24));
    assert!(
        !actions
            .iter()
            .any(|x| matches!(x, BgpAction::InstallRoute(_))),
        "no route is installed from a treat-as-withdraw message"
    );
    assert!(
        actions.iter().any(|x| matches!(x, BgpAction::Emit(_))),
        "RFC 7606 section 6: the defect is logged"
    );
    assert!(a.is_established(), "the session survives");
    assert!(
        a.drain_outgoing().is_empty(),
        "no NOTIFICATION for a treat-as-withdraw defect"
    );
}

/// An unmodeled attribute code arriving without the Optional bit is an
/// unrecognized well-known attribute (RFC 4271 section 6.3): both BIRD and FRR
/// treat the message as withdrawn rather than resetting, and so does
/// this FSM.
#[test]
fn unrecognized_well_known_attribute_treats_the_message_as_withdrawn() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);

    let mut u = rfc7606_announcement([198, 51, 100, 0]);
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags(0x40), // no Optional bit: well-known
        AttrType::Other(99), // unassigned code
        vec![1, 2, 3],
    ));
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(u)));
    assert!(
        actions.iter().any(
            |x| matches!(x, BgpAction::WithdrawRoute { key, .. } if key.prefix
                == Prefix::new_v4([198, 51, 100, 0], 24))
        ),
        "the NLRI is withdrawn: {actions:?}"
    );
    assert!(a.is_established(), "the session survives");
}

/// An UPDATE whose NLRI arrives without the mandatory attributes must
/// withdraw that NLRI rather than leave the route the peer advertised
/// earlier installed. RFC 7606 section 3d withdraws it.
#[test]
fn missing_mandatory_attributes_withdraw_the_nlri() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);

    // Advertise the prefix validly first.
    a.step(BgpEvent::Message(BgpMessage::Update(rfc7606_announcement(
        [192, 0, 2, 0],
    ))));

    // Then a re-announcement with ORIGIN and AS_PATH stripped.
    let mut u = rfc7606_announcement([192, 0, 2, 0]);
    u.attributes.remove(AttrType::Origin);
    u.attributes.remove(AttrType::AsPath);
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(u)));
    assert!(
        actions.iter().any(
            |x| matches!(x, BgpAction::WithdrawRoute { key, .. } if key.prefix
                == Prefix::new_v4([192, 0, 2, 0], 24))
        ),
        "the re-announcement withdraws the previously advertised prefix: {actions:?}"
    );
    assert!(a.is_established());
}

/// RFC 4271 section 5.1.5: LOCAL_PREF from an external peer is ignored. The
/// route installs without the attribute; the session and the route both
/// survive. From an internal peer the attribute is kept.
#[test]
fn local_pref_from_an_external_peer_is_discarded_not_installed() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b); // eBGP pair: AS 64512 <-> AS 64513

    let mut u = rfc7606_announcement([203, 0, 113, 0]);
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags(0x40),
        AttrType::LocalPref,
        vec![0, 0, 0, 200],
    ));
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(u)));
    let installed: Vec<_> = actions
        .iter()
        .filter_map(|x| match x {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(installed.len(), 1, "the route installs");
    let bag: PathAttributes = installed[0].attributes.clone().into();
    assert!(
        bag.get(AttrType::LocalPref).is_none(),
        "LOCAL_PREF from an external peer does not reach the route bag"
    );
    assert!(a.is_established());
}

/// RFC 7606 section 3g: an attribute other than MP_REACH_NLRI/MP_UNREACH_NLRI
/// appearing twice keeps its first occurrence and the message continues
/// to be processed - no session reset, no silent skip.
#[test]
fn duplicate_attribute_keeps_the_first_occurrence() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);

    // Wire form: two ORIGIN attributes (first IGP, second undefined),
    // then a valid AS_PATH and NEXT_HOP and one NLRI.
    let mut attrs: Vec<u8> = Vec::new();
    attrs.extend_from_slice(&[0x40, 1, 1, 0]); // ORIGIN = IGP
    attrs.extend_from_slice(&[0x40, 1, 1, 1]); // ORIGIN = EGP (duplicate)
    let as_path = AsPath::from_sequence([Asn(64513)]).encode_4();
    attrs.push(0x40);
    attrs.push(2);
    attrs.push(as_path.len() as u8);
    attrs.extend_from_slice(&as_path);
    attrs.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 1]); // NEXT_HOP
    let nlri = [24u8, 203, 0, 113];

    let mut frame = vec![0xffu8; 16];
    frame.extend_from_slice(&((19 + 2 + 2 + attrs.len() + nlri.len()) as u16).to_be_bytes());
    frame.push(2); // UPDATE
    frame.extend_from_slice(&0u16.to_be_bytes()); // withdrawn len
    frame.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    frame.extend_from_slice(&attrs);
    frame.extend_from_slice(&nlri);

    let actions = a.feed_bytes(&frame).unwrap();
    let installed: Vec<_> = actions
        .iter()
        .filter_map(|x| match x {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(installed.len(), 1, "the route installs from the first copy");
    let bag: PathAttributes = installed[0].attributes.clone().into();
    assert_eq!(
        bag.origin().map(|o| o.0 as u8),
        Some(0),
        "the first ORIGIN wins"
    );
    assert!(
        a.is_established(),
        "a repeated non-MP attribute does not reset the session"
    );
    assert!(
        a.drain_outgoing().is_empty(),
        "no NOTIFICATION for a repeated non-MP attribute"
    );
}

/// RFC 7606 section 5.3/section 7.11: an MP_REACH_NLRI whose next-hop length
/// runs past the attribute leaves the NLRI unlocatable - the session resets
/// with a Malformed Attribute List NOTIFICATION. The previous code skipped the
/// message silently.
#[test]
fn malformed_mp_reach_framing_resets_the_session() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);

    // MP_REACH: AFI 2 / SAFI 1, next-hop length 32 but only 4 octets of
    // attribute value after the header - the reserved octet and NLRI are
    // inside the "next hop".
    let mp = [0x80, 14, 8, 0, 2, 1, 32, 0, 0, 0, 0];
    let mut frame = vec![0xffu8; 16];
    frame.extend_from_slice(&((19 + 2 + 2 + mp.len()) as u16).to_be_bytes());
    frame.push(2); // UPDATE
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&(mp.len() as u16).to_be_bytes());
    frame.extend_from_slice(&mp);

    let actions = a.feed_bytes(&frame).unwrap();
    assert_eq!(a.state(), BgpState::Idle, "the session resets");
    assert!(actions.iter().any(|x| matches!(x, BgpAction::Close)));
    let out = a.drain_outgoing();
    assert_eq!(out[18], 3, "NOTIFICATION");
    assert_eq!(out[19], 3, "UPDATE Message Error");
    assert_eq!(out[20], 1, "Malformed Attribute List");
}

/// RFC 4271 section 6.3: a syntactically incorrect NLRI field is the Invalid
/// Network Field error (subcode 10), not a generic codec failure - the
/// prefix length overruns the address family.
#[test]
fn invalid_network_field_notification_for_bad_nlri() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);

    let mut attrs: Vec<u8> = Vec::new();
    attrs.extend_from_slice(&[0x40, 1, 1, 0]); // ORIGIN
    let as_path = AsPath::from_sequence([Asn(64513)]).encode_4();
    attrs.push(0x40);
    attrs.push(2);
    attrs.push(as_path.len() as u8);
    attrs.extend_from_slice(&as_path);
    attrs.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 1]); // NEXT_HOP
    let nlri = [33u8, 203, 0, 113, 0]; // prefix length 33 > 32

    let mut frame = vec![0xffu8; 16];
    frame.extend_from_slice(&((19 + 2 + 2 + attrs.len() + nlri.len()) as u16).to_be_bytes());
    frame.push(2); // UPDATE
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    frame.extend_from_slice(&attrs);
    frame.extend_from_slice(&nlri);

    let actions = a.feed_bytes(&frame).unwrap();
    assert_eq!(a.state(), BgpState::Idle, "the session resets");
    assert!(actions.iter().any(|x| matches!(x, BgpAction::Close)));
    let out = a.drain_outgoing();
    assert_eq!(out[18], 3, "NOTIFICATION");
    assert_eq!(out[19], 3, "UPDATE Message Error");
    assert_eq!(
        out[20], 10,
        "Invalid Network Field (RFC 4271 section 4.5 subcode 10)"
    );
}

/// RFC 5065 section 5 + RFC 7606 section 7.2: AS_CONFED_* segments from a
/// non-confederation peer are a malformed AS_PATH - every route the
/// message advertises is withdrawn (the session survives). The previous
/// code only rejected the announcements, leaving an earlier valid route
/// for the same prefix installed.
#[test]
fn confederation_segments_from_a_plain_peer_withdraw_the_message() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);

    a.step(BgpEvent::Message(BgpMessage::Update(rfc7606_announcement(
        [203, 0, 113, 0],
    ))));

    let mut u = rfc7606_announcement([203, 0, 113, 0]);
    let confed_path = {
        let mut p = AsPath::new();
        p.segments.push(crate::path::AsPathSegment {
            kind: crate::path::AsPathType::ConfedSequence,
            ases: vec![Asn(64513)],
        });
        p.encode_4()
    };
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags(0x40),
        AttrType::AsPath,
        confed_path,
    ));
    let actions = a.step(BgpEvent::Message(BgpMessage::Update(u)));
    assert!(
        actions.iter().any(
            |x| matches!(x, BgpAction::WithdrawRoute { key, .. } if key.prefix
                == Prefix::new_v4([203, 0, 113, 0], 24))
        ),
        "the previously advertised prefix is withdrawn: {actions:?}"
    );
    assert!(a.is_established(), "the session survives");
}

// ===== RFC 9234 section 5 ingress: OTC leak detection and tagging =====
//
// `otc_update` builds one valid IPv4 announcement carrying the OTC
// attribute (RFC 9234 section 3.1, optional transitive, 4-byte AS value)
// when supplied. The receiving session's `otc_role` is the local
// role relative to the peer: Provider means the peer is our customer,
// Customer means the peer is our provider.

fn otc_update(otc: Option<u32>) -> Update {
    let mut u = Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64500)]).encode_4(),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![192, 0, 2, 1],
    ));
    if let Some(v) = otc {
        u.attributes.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true).set_transitive(true),
            AttrType::Otc,
            v.to_be_bytes().to_vec(),
        ));
    }
    u.nlri.push(Nlri::plain(lr_core::addr::Prefix::new_v4(
        [203, 0, 113, 0],
        24,
    )));
    u
}

/// Rule 1: OTC received from a customer (the local role relative to
/// the peer is Provider) is a route leak - the announcement's prefix
/// is withdrawn instead of installed, the session stays up.
#[test]
fn otc_from_a_customer_is_withdrawn() {
    // B (local AS 64513) receives from A (64512); the local role
    // relative to the peer is set on B's config.
    let mut cfg_b = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.otc_role = crate::role::OtcRole::Provider;
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    let mut b = BgpPeer::new(cfg_b);
    establish(&mut a, &mut b);
    let actions = b.step(BgpEvent::Message(BgpMessage::Update(otc_update(Some(
        64513,
    )))));
    assert!(
        actions
            .iter()
            .any(|x| matches!(x, BgpAction::WithdrawRoute { .. })),
        "the leaked announcement must be withdrawn"
    );
    assert!(
        !actions
            .iter()
            .any(|x| matches!(x, BgpAction::InstallRoute(_))),
        "OTC from a customer must not install"
    );
}

/// Rule 2: OTC received from a peer whose value is not the peer's
/// own AS is a route leak; the peer's own AS on the attribute passes.
#[test]
fn otc_from_a_peer_with_a_foreign_value_is_withdrawn() {
    // B (local AS 64513) receives from A (64512); the local role
    // relative to the peer is set on B's config.
    let mut cfg_b = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.otc_role = crate::role::OtcRole::Peer;
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    let mut b = BgpPeer::new(cfg_b);
    establish(&mut a, &mut b);

    let actions = b.step(BgpEvent::Message(BgpMessage::Update(otc_update(Some(
        64599,
    )))));
    assert!(
        actions
            .iter()
            .any(|x| matches!(x, BgpAction::WithdrawRoute { .. })),
        "a foreign OTC value from a peer must be withdrawn"
    );

    let actions = b.step(BgpEvent::Message(BgpMessage::Update(otc_update(Some(
        b.cfg.peer_as.0,
    )))));
    let installed = actions
        .iter()
        .find_map(|x| match x {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .expect("the peer's own OTC value passes the leak check");
    let pa = crate::path::PathAttributes::from(installed.attributes.clone());
    assert_eq!(
        pa.otc(),
        Some(crate::role::otc::Otc(64513)),
        "the peer's own OTC value survives the ingress pass"
    );
}

/// Rule 3: a route received from a provider (the local role relative
/// to the peer is Customer) without OTC is tagged with the remote AS
/// before it enters the RIB.
#[test]
fn otc_from_a_provider_is_tagged_with_the_remote_as() {
    // B (local AS 64513) receives from A (64512); the local role
    // relative to the peer is set on B's config.
    let mut cfg_b = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.otc_role = crate::role::OtcRole::Customer;
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    let mut b = BgpPeer::new(cfg_b);
    establish(&mut a, &mut b);
    let actions = b.step(BgpEvent::Message(BgpMessage::Update(otc_update(None))));
    let installed = actions
        .iter()
        .find_map(|x| match x {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .expect("the announcement itself is valid");
    let pa = crate::path::PathAttributes::from(installed.attributes.clone());
    assert_eq!(
        pa.otc(),
        Some(crate::role::otc::Otc(64513)),
        "rule 3 tags the remote AS on the way in"
    );
}

/// A session without a configured role neither rejects nor tags: the
/// announcement installs with its original OTC untouched.
#[test]
fn otc_without_a_role_passes_through() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    let actions = b.step(BgpEvent::Message(BgpMessage::Update(otc_update(Some(
        64513,
    )))));
    let installed = actions
        .iter()
        .find_map(|x| match x {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .expect("no role means no OTC policy");
    let pa = crate::path::PathAttributes::from(installed.attributes.clone());
    assert_eq!(pa.otc(), Some(crate::role::otc::Otc(64513)));
}

/// RFC 9234 section 5's final paragraph scopes the OTC ingress procedures to
/// the unicast IPv4/IPv6 families ("MUST NOT be applied to other
/// address families by default"); BIRD gates with
/// `bgp_channel_is_role_applicable` and FRR with
/// `bgp_check_role_applicability`. A labelled-unicast UPDATE received
/// from a Customer-role peer with OTC on it is therefore no route
/// leak: the announcement installs with the attribute untouched - the
/// same UPDATE in the legacy IPv4 NLRI form is withdrawn
/// (`otc_from_a_customer_is_withdrawn` above).
#[cfg(feature = "labeled_unicast")]
#[test]
fn otc_ingress_does_not_apply_to_labelled_unicast() {
    let mut cfg_b = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 2]));
    cfg_b.otc_role = crate::role::OtcRole::Provider;
    cfg_b.mp_families = vec![NlriFamily::IPV4_LABELED_UNICAST];
    let mut a = BgpPeer::new(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    a.cfg.mp_families = vec![NlriFamily::IPV4_LABELED_UNICAST];
    let mut b = BgpPeer::new(cfg_b);
    establish(&mut a, &mut b);

    let mut u = Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([Asn(64500)]).encode_4(),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::Otc,
        64513u32.to_be_bytes().to_vec(),
    ));
    let entry = crate::path::LabeledNlri::with_path_id(
        0,
        lr_mpls::LabelStack::from_values([100]),
        lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
    );
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::MpReachNlri,
        crate::path::encode_labeled_mp_reach(
            NlriFamily::IPV4_LABELED_UNICAST,
            &crate::path::MpNextHop::V4([192, 0, 2, 1]),
            &[entry],
            false,
        ),
    ));

    let actions = b.step(BgpEvent::Message(BgpMessage::Update(u)));
    assert!(
        !actions
            .iter()
            .any(|x| matches!(x, BgpAction::WithdrawRoute { .. })),
        "labelled unicast is out of the OTC procedures' scope: no leak verdict"
    );
    let installed = actions
        .iter()
        .find_map(|x| match x {
            BgpAction::InstallRoute(r) => Some(r.clone()),
            _ => None,
        })
        .expect("the announcement installs");
    let pa = crate::path::PathAttributes::from(installed.attributes.clone());
    assert_eq!(
        pa.otc(),
        Some(crate::role::otc::Otc(64513)),
        "the attribute rides along untouched - no leak tagging either"
    );
}

/// RFC 5492 section 3 bounds every capability's value at what its one-octet
/// length field can name. The OPEN builder encodes the advertised set
/// through `try_encode_set` and refuses the session when a capability
/// cannot be carried: sending the OPEN without it would bring the
/// session up silently missing the feature the operator configured.
/// The one in-configuration shape that overflows is an ORF set with
/// more types than a single value can carry (4 header octets + 2 per
/// type - 127 types cross the 255-octet ceiling).
#[test]
fn open_refuses_a_session_whose_capability_cannot_be_carried() {
    let types: Vec<(u8, u8)> = (0..127u16).map(|i| (i as u8, 3)).collect();
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.default_ipv4_unicast = true;
    cfg.orf = vec![(1, 1, types)];
    let mut a = BgpPeer::new(cfg);
    a.step(BgpEvent::ManualStart);
    let actions = a.step(BgpEvent::TransportOpen);
    assert_eq!(
        a.state(),
        BgpState::Idle,
        "the session refuses to enter OpenSent"
    );
    assert!(
        actions.iter().any(|a2| matches!(a2, BgpAction::Close)),
        "Close action emitted"
    );
    let out = a.drain_outgoing();
    assert_eq!(out[18], 3, "NOTIFICATION");
    assert_eq!(out[19], BgpErrorCode::Cease as u8, "code 6 - Cease");
    assert_eq!(
        out[20],
        BgpCeaseSubcode::OtherConfigurationChange as u8,
        "subcode 6 - other configuration change"
    );
    // The Data field names the capability that cannot be carried.
    let data = String::from_utf8_lossy(&out[21..]).into_owned();
    assert!(
        data.starts_with("capability 3 exceeds"),
        "names the ORF capability: {data}"
    );
    assert!(a.msg_stats.open_sent == 0, "no OPEN was sent");
}

/// One RFC 7606 section 4 framing-defective UPDATE frame: a clean ORIGIN, an
/// AS_PATH attribute whose declared length overruns the Total Attribute
/// Length, and the plain NLRI the declared lengths still locate.
fn framing_defective_update_frame() -> Vec<u8> {
    let attrs: Vec<u8> = [
        0x40u8, 1, 1, 0, // ORIGIN (IGP)
        0x40, 2, 10, 0x00, 0x01, 0x02, // AS_PATH claims 10, 3 remain
    ]
    .to_vec();
    let mut frame = vec![0xffu8; 16];
    let body_len = 2 + 2 + attrs.len() + 4;
    frame.extend_from_slice(&(19 + body_len as u16).to_be_bytes());
    frame.push(crate::message::BgpMessageType::Update as u8);
    frame.extend_from_slice(&0u16.to_be_bytes()); // Withdrawn Routes Length
    frame.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    frame.extend_from_slice(&attrs);
    frame.extend_from_slice(&[24, 10, 0, 0]); // NLRI 10.0.0.0/24
    frame
}

/// RFC 7606 section 4 in the FSM: an UPDATE whose attribute list carries a
/// framing defect withdraws the routes it advertises, logs the
/// treat-as-withdraw (section 6), and keeps the session Established - the
/// message after the defective frame in the same byte stream is still
/// processed.
#[test]
fn framing_defective_update_withdraws_and_keeps_the_session() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    let mut bytes = framing_defective_update_frame();
    // A KEEPALIVE rides behind the defective UPDATE in the same feed.
    let mut keepalive = vec![0xffu8; 16];
    keepalive.extend_from_slice(&19u16.to_be_bytes());
    keepalive.push(crate::message::BgpMessageType::Keepalive as u8);
    bytes.extend_from_slice(&keepalive);

    let actions = a.feed_bytes(&bytes).unwrap();
    let withdrawn: Vec<_> = actions
        .iter()
        .filter_map(|a| match a {
            BgpAction::WithdrawRoute { key, .. } => Some(key.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        withdrawn,
        vec![lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4([10, 0, 0, 0], 24),
            NlriFamily::IPV4_UNICAST,
        )],
        "the advertised route is treated as withdrawn (RFC 7606 section 2)"
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, BgpAction::InstallRoute(_))),
        "a framing-defective message installs nothing"
    );
    assert!(
        actions.iter().any(|a| matches!(
            a,
            BgpAction::Emit(lr_core::event::Event::Log(ref text))
                if text.contains("treated as withdraw")
        )),
        "RFC 7606 section 6 asks for a log line naming the defect"
    );
    assert!(a.is_established(), "the session survives the defect");
    assert!(
        !actions.iter().any(|a| matches!(a, BgpAction::Close)),
        "no transport close for a treat-as-withdraw"
    );
}

/// The salvage processes the message's own withdrawals too: a
/// defective UPDATE that also lists withdrawn routes withdraws both
/// the announced and the already-withdrawn prefixes (the FRR shape:
/// the Withdrawn Routes section is processed, then every route the
/// message advertises is withdrawn).
#[test]
fn framing_defective_update_processes_its_own_withdrawals() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    let mut frame = framing_defective_update_frame();
    // Rewrite the Withdrawn Routes section: 198.51.100.0/24 (7 octets:
    // length + 3 address octets).
    let withdrawn: [u8; 4] = [24, 198, 51, 100];
    let body_len = 2 + withdrawn.len() + 2 + 10 + 4;
    frame.clear();
    frame.extend_from_slice(&[0xffu8; 16]);
    frame.extend_from_slice(&(19 + body_len as u16).to_be_bytes());
    frame.push(crate::message::BgpMessageType::Update as u8);
    frame.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    frame.extend_from_slice(&withdrawn);
    frame.extend_from_slice(&10u16.to_be_bytes());
    frame.extend_from_slice(&[
        0x40u8, 1, 1, 0, // ORIGIN (IGP)
        0x40, 2, 10, 0x00, 0x01, 0x02, // the section 4 tail overrun
    ]);
    frame.extend_from_slice(&[24, 10, 0, 0]);

    let actions = a.feed_bytes(&frame).unwrap();
    let mut keys: Vec<_> = actions
        .iter()
        .filter_map(|a| match a {
            BgpAction::WithdrawRoute { key, .. } => Some(key.clone()),
            _ => None,
        })
        .collect();
    keys.sort_by_key(|k| format!("{:?}", k.prefix));
    assert_eq!(
        keys,
        vec![
            lr_core::rib::RouteKey::new(
                lr_core::addr::Prefix::new_v4([10, 0, 0, 0], 24),
                NlriFamily::IPV4_UNICAST,
            ),
            lr_core::rib::RouteKey::new(
                lr_core::addr::Prefix::new_v4([198, 51, 100, 0], 24),
                NlriFamily::IPV4_UNICAST,
            ),
        ],
        "both the message's own withdrawal and the salvaged announcement \
         are withdrawn"
    );
    assert!(a.is_established());
}

/// Before Established a salvaged UPDATE is still an UPDATE: the state violation
/// applies (RFC 4271 section 8.2.2/section 8.2.3), the session tears down with
/// the Finite State Machine Error NOTIFICATION.
#[test]
fn framing_defective_update_before_established_is_an_fsm_error() {
    let (mut a, _b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    assert_eq!(a.state(), BgpState::OpenSent);
    let _ = a.drain_outgoing();
    let bytes = framing_defective_update_frame();
    let actions = a.feed_bytes(&bytes).unwrap();
    assert!(
        actions.iter().any(|a| matches!(a, BgpAction::Close)),
        "an UPDATE-shaped message in OpenSent closes the transport"
    );
    assert_eq!(a.state(), BgpState::Idle);
    let out = a.drain_outgoing();
    assert_eq!(out[18], 3, "a NOTIFICATION was queued");
    assert_eq!(out[19], BgpErrorCode::FsmError as u8, "the FSM Error code");
    assert_eq!(out[20], 1, "the subcode names OpenSent");
}

/// RFC 4271 section 8.2.4 (Connect): ConnectRetryTimer expiry restarts the
/// timer and stays in Connect. The old arm moved to Active emitting
/// no actions, so the timer was never re-armed and the retry cycle
/// ended after one shot.
#[test]
fn connect_retry_expiry_in_connect_rearms_and_stays() {
    let (mut a, _b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    assert_eq!(a.state(), BgpState::Connect);
    let actions = a.step(BgpEvent::TimerConnectRetry);
    assert_eq!(
        a.state(),
        BgpState::Connect,
        "section 8.2.4 stays in Connect"
    );
    assert!(
        actions.iter().any(|action| matches!(
            action,
            BgpAction::SetTimer(id, _) if *id == timer_ids::CONNECT_RETRY
        )),
        "the arm must re-arm CONNECT_RETRY so the next retry can fire"
    );
}

/// RFC 4271 section 8.2.2 (OpenSent): a transport failure under the OPEN
/// wait moves to Active (the listen-only state) and re-arms
/// ConnectRetryTimer.
#[test]
fn transport_failure_in_opensent_moves_to_active() {
    let (mut a, _b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    assert_eq!(a.state(), BgpState::OpenSent);
    let _ = a.drain_outgoing();
    let actions = a.step(BgpEvent::TransportClose);
    assert_eq!(a.state(), BgpState::Active, "section 8.2.2 moves to Active");
    assert!(
        actions.iter().any(|action| matches!(
            action,
            BgpAction::SetTimer(id, _) if *id == timer_ids::CONNECT_RETRY
        )),
        "the transition must restart ConnectRetryTimer (section 8.2.2)"
    );
}

/// RFC 4271 section 8.2.5 (Active): ConnectRetryTimer expiry restarts the
/// timer and changes the state to Connect. The old FSM had no Active
/// arm at all - the event fell into the silent catch-all and a
/// session driven purely through the FSM API sat in Active forever.
#[test]
fn connect_retry_expiry_in_active_rearms_and_moves_to_connect() {
    let (mut a, _b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    let _ = a.drain_outgoing();
    a.step(BgpEvent::TransportClose);
    assert_eq!(a.state(), BgpState::Active);
    let actions = a.step(BgpEvent::TimerConnectRetry);
    assert_eq!(
        a.state(),
        BgpState::Connect,
        "section 8.2.5 moves to Connect"
    );
    assert!(
        actions.iter().any(|action| matches!(
            action,
            BgpAction::SetTimer(id, _) if *id == timer_ids::CONNECT_RETRY
        )),
        "the arm must re-arm CONNECT_RETRY so the next retry can fire"
    );
}

/// RFC 4271 section 8.2.3 (Active): a transport failure "restarts the
/// ConnectRetryTimer (with the initial value)" on its way to Idle.
/// The Active arm must re-arm the timer so a retryable dial failure
/// stays distinguishable from a deliberate shutdown and the next retry
/// can fire.
#[test]
fn transport_failure_in_active_restarts_connect_retry_on_the_way_to_idle() {
    let (mut a, _b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    let _ = a.drain_outgoing();
    a.step(BgpEvent::TransportClose);
    assert_eq!(a.state(), BgpState::Active);
    let actions = a.step(BgpEvent::TransportFatal);
    assert_eq!(a.state(), BgpState::Idle, "section 8.2.3 moves to Idle");
    assert!(
        actions.iter().any(|action| matches!(
            action,
            BgpAction::SetTimer(id, _) if *id == timer_ids::CONNECT_RETRY
        )),
        "the arm must restart CONNECT_RETRY (section 8.2.3's action list)"
    );
    assert!(
        actions
            .iter()
            .any(|action| matches!(action, BgpAction::Close)),
        "the transport closes on the way to Idle"
    );
}

/// RFC 4271 section 8.2.2 (Connect) and section 8.2.5 (OpenConfirm): a
/// transport failure sets the ConnectRetryTimer to zero on the way to Idle - no
/// timer restart. This pins the catch-all's behaviour as deliberate: only
/// Active restarts the timer, so an embedder watching the actions can tell a
/// retryable death in Active from the terminal deaths in Connect and
/// OpenConfirm.
#[test]
fn transport_failure_in_connect_and_openconfirm_leave_no_timer_armed() {
    let (mut a, _b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    assert_eq!(a.state(), BgpState::Connect);
    let actions = a.step(BgpEvent::TransportFatal);
    assert_eq!(a.state(), BgpState::Idle, "section 8.2.2 moves to Idle");
    assert!(
        !actions.iter().any(|action| matches!(
            action,
            BgpAction::SetTimer(id, _) if *id == timer_ids::CONNECT_RETRY
        )),
        "section 8.2.2 sets the ConnectRetryTimer to zero - no restart"
    );

    let (mut c, mut d) = make_peer_pair();
    c.step(BgpEvent::ManualStart);
    c.step(BgpEvent::TransportOpen);
    d.step(BgpEvent::ManualStart);
    d.step(BgpEvent::TransportOpen);
    let c_open = c.drain_outgoing();
    let d_open = d.drain_outgoing();
    let _ = d.feed_bytes(&c_open).unwrap();
    let _ = c.feed_bytes(&d_open).unwrap();
    assert_eq!(c.state(), BgpState::OpenConfirm);
    let _ = c.drain_outgoing(); // the OpenConfirm KEEPALIVEs
    let actions = c.step(BgpEvent::TransportClose);
    assert_eq!(c.state(), BgpState::Idle, "section 8.2.5 moves to Idle");
    assert!(
        !actions.iter().any(|action| matches!(
            action,
            BgpAction::SetTimer(id, _) if *id == timer_ids::CONNECT_RETRY
        )),
        "section 8.2.5 sets the ConnectRetryTimer to zero - no restart"
    );
}

/// RFC 4271 section 8.2.1 (Idle): the IdleHoldTimer expiry (Event 13) is
/// one of the three damping events the Idle state defines; it
/// re-starts the session with the same action set as a start event.
/// Both references re-dial from Idle on a timer (FRR's `t_start`,
/// BIRD's startup-delay `bgp_active`), and the event is part of the
/// public API - the FFI exports `lr_bgp_peer_step_timer_idle_hold`
/// -- so a timer-driven embedder gets a working restart path. The
/// FSM itself never arms IDLE_HOLD; the embedder that wants the
/// automation arms it on its own backoff.
#[test]
fn idle_hold_expiry_in_idle_restarts_the_session() {
    let (mut a, _b) = make_peer_pair();
    let actions = a.step(BgpEvent::TimerIdleHold);
    assert_eq!(a.state(), BgpState::Connect, "the IdleHold restart dials");
    assert!(
        actions.iter().any(|action| matches!(
            action,
            BgpAction::SetTimer(id, _) if *id == timer_ids::CONNECT_RETRY
        )),
        "the restart arms CONNECT_RETRY like a start event does"
    );
}

/// RFC 4271 section 8.2.1: events 9-12 in Idle change nothing - a stale
/// ConnectRetryTimer left over from a prior session incarnation
/// firing in Idle is silently ignored, and the restarted timer the
/// Active arm leaves behind is inert until the embedder feeds it a
/// restart event.
#[test]
fn connect_retry_expiry_in_idle_is_ignored() {
    let (mut a, _b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    let _ = a.drain_outgoing();
    a.step(BgpEvent::TransportClose);
    a.step(BgpEvent::TransportFatal);
    assert_eq!(a.state(), BgpState::Idle);
    let actions = a.step(BgpEvent::TimerConnectRetry);
    assert_eq!(
        a.state(),
        BgpState::Idle,
        "section 8.2.1 ignores event 9 in Idle"
    );
    assert!(
        !actions
            .iter()
            .any(|action| matches!(action, BgpAction::SetTimer(..))),
        "the ignored event arms nothing"
    );
}

/// The full FSM-driven retry chain after a dial failure: the
/// embedder's dial fails in Connect (Event 18), the session falls to
/// Idle, the embedder arms IDLE_HOLD on its own backoff ladder, the
/// expiry re-starts the dial and the second attempt establishes.
/// This is the loop the old catch-all-only handling broke: one dial
/// failure stranded the session in Idle with nothing left armed.
#[test]
fn fsm_driven_session_redials_after_a_dial_failure() {
    let (mut a, mut b) = make_peer_pair();
    b.step(BgpEvent::ManualStart);

    // First attempt: the dial fails under the OPEN wait.
    a.step(BgpEvent::ManualStart);
    let _ = a.drain_outgoing();
    a.step(BgpEvent::TransportOpen);
    let _ = a.drain_outgoing();
    a.step(BgpEvent::TransportClose);
    assert_eq!(a.state(), BgpState::Active);
    // The re-dial the Active state scheduled also fails (the peer's
    // listener is gone): the death moves through section 8.2.3 to Idle with
    // the timer restarted - the embedder's cue to arm IDLE_HOLD.
    a.step(BgpEvent::TransportFatal);
    assert_eq!(a.state(), BgpState::Idle);

    // Second attempt: the IdleHold expiry restarts the session and
    // the dial succeeds - b accepts the connection, and the OPEN
    // exchange completes from the restart.
    a.step(BgpEvent::TimerIdleHold);
    assert_eq!(a.state(), BgpState::Connect);
    a.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    assert!(!a_open.is_empty(), "the restarted session sends its OPEN");

    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let b_open = b.drain_outgoing();
    let _ = b.feed_bytes(&a_open).unwrap();
    let _ = a.feed_bytes(&b_open).unwrap();
    let a_ka = a.drain_outgoing();
    let b_ka = b.drain_outgoing();
    let _ = b.feed_bytes(&a_ka).unwrap();
    let _ = a.feed_bytes(&b_ka).unwrap();
    assert!(a.is_established(), "the re-dialed session establishes");
}

// ---------------------------------------------------------------------------
// RFC 7854 wire retention: the exact OPEN and NOTIFICATION PDUs the
// session exchanged, for the BMP Peer Up (section 4.10) and Peer Down
// (section 4.9) messages.
// ---------------------------------------------------------------------------

/// The sent and received OPEN captures are the exact wire PDUs, not
/// rebuilds: each parses as a BGP message with type 1, and the
/// received capture is byte-identical to what the peer sent.
#[test]
fn open_wire_captures_the_exact_pdus() {
    let (mut a, mut b) = make_peer_pair();
    a.step(BgpEvent::ManualStart);
    a.step(BgpEvent::TransportOpen);
    b.step(BgpEvent::ManualStart);
    b.step(BgpEvent::TransportOpen);
    let a_open = a.drain_outgoing();
    let b_open = b.drain_outgoing();

    // Nothing received yet: only the sent side is captured.
    assert!(a.received_open_wire().is_none());
    let sent = a.sent_open_wire().expect("the sent OPEN is captured");
    assert_eq!(sent, &a_open[..], "the capture is the exact wire bytes");
    assert_eq!(sent[18], 1, "BGP message type 1 (OPEN)");
    let declared = u16::from_be_bytes([sent[16], sent[17]]) as usize;
    assert_eq!(declared, sent.len(), "a full self-delimiting PDU");

    a.feed_bytes(&b_open).unwrap();
    b.feed_bytes(&a_open).unwrap();
    let received = a
        .received_open_wire()
        .expect("the received OPEN is captured");
    assert_eq!(received, &b_open[..], "the capture is the exact wire bytes");
    assert_eq!(received[18], 1);
    // The capture survives to Established, where the BMP Peer Up
    // message reads it.
    let a_ka = a.drain_outgoing();
    let b_ka = b.drain_outgoing();
    a.feed_bytes(&b_ka).unwrap();
    b.feed_bytes(&a_ka).unwrap();
    assert!(a.is_established());
    assert_eq!(a.received_open_wire(), Some(&b_open[..]));
    assert_eq!(a.sent_open_wire(), Some(&a_open[..]));
}

/// The received NOTIFICATION capture is the exact PDU the peer sent,
/// and the sent NOTIFICATION capture the exact PDU this speaker
/// emitted - the two Peer Down data fields (RFC 7854 section 4.9
/// reasons 3 and 1).
#[test]
fn notification_wire_captures_the_exact_pdus() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);

    // The peer closes with a NOTIFICATION: the received PDU is
    // captured verbatim.
    let notification = crate::codec::BgpCodec::new()
        .encode_vec(&BgpMessage::Notification(BgpNotification::new(
            6,
            4,
            vec![1, 2],
        )))
        .unwrap();
    let _ = a.feed_bytes(&notification).unwrap();
    assert_eq!(
        a.received_notification_wire(),
        Some(&notification[..]),
        "the received NOTIFICATION is captured verbatim"
    );
    assert!(!a.is_established(), "the NOTIFICATION closed the session");

    // A parse error makes the local end answer with a NOTIFICATION:
    // the sent PDU is captured verbatim too. Reset first - the
    // previous close left the FSM in Idle.
    a.reset();
    assert!(a.sent_notification_wire().is_none());
    let garbage = {
        let mut frame = vec![0xff; 16];
        frame.extend_from_slice(&19u16.to_be_bytes());
        frame.push(9); // unassigned message type
        frame
    };
    let _ = a.feed_bytes(&garbage).unwrap();
    let sent = a
        .sent_notification_wire()
        .expect("the sent NOTIFICATION is captured");
    assert_eq!(sent[18], 3, "BGP message type 3 (NOTIFICATION)");
    let declared = u16::from_be_bytes([sent[16], sent[17]]) as usize;
    assert_eq!(declared, sent.len(), "a full self-delimiting PDU");
}

/// `reset` clears every wire capture: the next incarnation must not
/// report the previous one's PDUs.
#[test]
fn reset_clears_the_wire_captures() {
    let (mut a, mut b) = make_peer_pair();
    establish(&mut a, &mut b);
    assert!(a.sent_open_wire().is_some());
    assert!(a.received_open_wire().is_some());
    a.reset();
    assert!(a.sent_open_wire().is_none());
    assert!(a.received_open_wire().is_none());
    assert!(a.received_notification_wire().is_none());
    assert!(a.sent_notification_wire().is_none());
}
