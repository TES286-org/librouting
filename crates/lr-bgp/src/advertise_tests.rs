use super::*;
use crate::fsm::{BgpEvent, BgpPeer};
use crate::path::AsPath;
use crate::peer::PeerConfig;
use crate::role::ConfederationConfig;
use lr_core::addr::{Asn, IpAddr, RouterId};
use lr_core::codec::Decoder;
use lr_core::rib::{Preference, Protocol, RouteKey, RouteOrigin};

fn established_peer(cfg: PeerConfig) -> BgpPeer {
    let dummy = PeerConfig::new(cfg.peer_as, cfg.local_as, RouterId::from_v4([10, 9, 9, 9]));
    established_peer_with_dummy(cfg, dummy)
}

fn established_peer_with_dummy(cfg: PeerConfig, dummy_cfg: PeerConfig) -> BgpPeer {
    // Full OPEN/KEEPALIVE handshake against a dummy partner so the
    // peer under test actually reaches Established.
    let mut p = BgpPeer::new(cfg);
    let mut dummy = BgpPeer::new(dummy_cfg);
    p.step(BgpEvent::ManualStart);
    p.step(BgpEvent::TransportOpen);
    dummy.step(BgpEvent::ManualStart);
    dummy.step(BgpEvent::TransportOpen);
    let p_open = p.drain_outgoing();
    let d_open = dummy.drain_outgoing();
    let _ = p.feed_bytes(&d_open);
    let _ = dummy.feed_bytes(&p_open);
    let p_ka = p.drain_outgoing();
    let d_ka = dummy.drain_outgoing();
    let _ = p.feed_bytes(&d_ka);
    let _ = dummy.feed_bytes(&p_ka);
    assert!(p.is_established());
    p
}

#[test]
fn multiprotocol_updates_require_the_family_in_both_opens() {
    let family = NlriFamily::IPV6_UNICAST;
    let prefix = "2001:db8:1::/64".parse().unwrap();
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    route.key = RouteKey::new(prefix, family);
    route.next_hop = Some("2001:db8::1".parse().unwrap());
    for (local, remote) in [(vec![family], vec![]), (vec![], vec![family])] {
        let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_u32(1));
        cfg.mp_families = local;
        let mut dummy = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_u32(2));
        dummy.mp_families = remote;
        let mut peer = established_peer_with_dummy(cfg, dummy);

        let advertised = peer.advertise(&route);
        peer.withdraw(&[prefix], family);
        assert!(!advertised);
        assert!(peer.drain_outgoing().is_empty());
    }
}

#[test]
fn extended_next_hop_cannot_enable_multiprotocol_ipv4() {
    let mut local = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_u32(1));
    local.mp_families = vec![NlriFamily::IPV4_UNICAST];
    local.extended_next_hop = vec![(1, 1, 2)];
    let mut remote = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_u32(2));
    remote.extended_next_hop = local.extended_next_hop.clone();
    let mut peer = established_peer_with_dummy(local, remote);
    assert!(peer.extended_next_hop_for(1, 1, 2));

    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    assert!(!peer.drain_outgoing().is_empty());
    route.next_hop = Some("2001:db8::1".parse().unwrap());
    assert!(!peer.advertise(&route));
    assert!(peer.drain_outgoing().is_empty());
}

fn bgp_route(as_path: &[u32], next_hop: [u8; 4], prefix: [u8; 4], pl: u8, origin: u32) -> Route {
    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    let path = AsPath::from_sequence(as_path.iter().copied().map(Asn));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        path.encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        next_hop.to_vec(),
    ));
    Route {
        key: RouteKey::new(Prefix::new_v4(prefix, pl), NlriFamily::IPV4_UNICAST),
        origin: RouteOrigin {
            proto: origin,
            peer: 7,
        },
        protocol: Protocol::Bgp,
        preference: Preference::new(20, as_path.len() as u32),
        next_hop: Some(IpAddr::V4(next_hop)),
        attributes: attrs.into(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    }
}

/// UPDATE egress books one `update_sent` per PDU: advertisement,
/// withdrawal and the End-of-RIB marker each count once, and the
/// receiver's `update_received` follows when the bytes are fed.
#[test]
fn message_stats_count_update_egress() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg.clone());
    assert_eq!(peer.message_stats().update_sent, 0);

    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    assert_eq!(peer.message_stats().update_sent, 1);

    peer.withdraw(
        &[Prefix::new_v4([203, 0, 113, 0], 24)],
        NlriFamily::IPV4_UNICAST,
    );
    assert_eq!(peer.message_stats().update_sent, 2, "withdrawal counts");

    peer.send_end_of_rib();
    assert_eq!(peer.message_stats().update_sent, 3, "EoR marker counts");

    // Feed the drained bytes into a live partner: the receiving
    // side counts the same PDUs.
    let mut partner = {
        let mut p = BgpPeer::new(PeerConfig::new(
            cfg.peer_as,
            cfg.local_as,
            RouterId::from_v4([10, 9, 9, 9]),
        ));
        let mut dummy = BgpPeer::new(cfg.clone());
        p.step(BgpEvent::ManualStart);
        p.step(BgpEvent::TransportOpen);
        dummy.step(BgpEvent::ManualStart);
        dummy.step(BgpEvent::TransportOpen);
        let _ = p.feed_bytes(&dummy.drain_outgoing()).unwrap();
        let _ = dummy.feed_bytes(&p.drain_outgoing()).unwrap();
        let _ = p.feed_bytes(&dummy.drain_outgoing()).unwrap();
        let _ = dummy.feed_bytes(&p.drain_outgoing()).unwrap();
        assert!(p.is_established());
        p
    };
    let wire = peer.drain_outgoing();
    let _ = partner.feed_bytes(&wire).unwrap();
    assert_eq!(
        partner.message_stats().update_received,
        3,
        "receiver counts all three UPDATEs"
    );
}

/// eBGP egress: AS prepended, LOCAL_PREF stripped.
#[test]
fn ebgp_advertise_prepends_and_strips_local_pref() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    assert_eq!(bytes[18], 2); // UPDATE

    // Feed the UPDATE into a matching peer and verify the AS path grew.
    let remote = established_peer(PeerConfig::new(
        Asn(64513),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 2]),
    ));
    // bring remote into Established via KEEPALIVE exchange is complex;
    // decode the UPDATE directly instead.
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    if let Ok(Some(BgpMessage::Update(u))) = dec.decode(&mut r) {
        let path = u.attributes.as_path_wire(true).unwrap();
        let ases = path.as_sequence();
        assert_eq!(ases, vec![Asn(64512), Asn(64500)]);
        assert!(u.attributes.local_pref().is_none());
        assert_eq!(u.nlri.len(), 1);
    } else {
        panic!("UPDATE did not decode");
    }
    let _ = remote;
}

/// iBGP egress: no prepend, LOCAL_PREF injected with default 100.
#[test]
fn ibgp_advertise_injects_local_pref() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    if let Ok(Some(BgpMessage::Update(u))) = dec.decode(&mut r) {
        let path = u.attributes.as_path_wire(true).unwrap();
        assert!(path.as_sequence().is_empty());
        assert_eq!(u.attributes.local_pref(), Some(LocalPref(100)));
    } else {
        panic!("UPDATE did not decode");
    }
}

/// iBGP split-horizon: an iBGP-learned route is not re-advertised to
/// another non-client iBGP peer.
#[test]
fn ibgp_split_horizon() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 1);
    assert!(!peer.advertise(&route)); // origin.proto == 1 -> iBGP-learned
    assert!(peer.drain_outgoing().is_empty());
}

/// iBGP egress of a locally originated route with no next-hop must synthesize
/// NEXT_HOP from the local address: an UPDATE without the attribute is
/// discarded by the peer (RFC 4271 section 6.3, section 5.1.3).
#[test]
fn ibgp_locally_originated_route_gets_next_hop() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.local_address = Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1]));
    let mut peer = established_peer(cfg);
    // proto 2 = locally originated; no NEXT_HOP attribute either.
    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([]).encode_4(),
    ));
    let route = Route {
        key: RouteKey::new(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
        ),
        origin: RouteOrigin { proto: 2, peer: 0 },
        protocol: Protocol::Bgp,
        preference: Preference::new(20, 0),
        next_hop: None,
        attributes: attrs.into(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => {
            assert_eq!(
                u.attributes.next_hop().map(|n| n.to_ip()),
                Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
                "NEXT_HOP must be synthesized from the local address"
            );
        }
        _ => panic!("UPDATE did not decode"),
    }
}

/// RR reflection: advertising an iBGP-learned route to an RR client
/// succeeds and carries ORIGINATOR_ID + CLUSTER_LIST. Per RFC 4456 section 3,
/// the reflection attributes are stamped only when *both* flags are
/// set - the per-peer `route_reflector_client` flag and the
/// per-speaker `route_reflector.enabled` flag - so the cluster-id
/// is defined before ORIGINATOR_ID is inserted.
#[test]
fn rr_reflection_to_client() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.route_reflector_client = true;
    cfg.route_reflector.enabled = true;
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 1);
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    if let Ok(Some(BgpMessage::Update(u))) = dec.decode(&mut r) {
        assert!(u.attributes.get(AttrType::OriginatorId).is_some());
        assert!(u.attributes.get(AttrType::ClusterList).is_some());
    } else {
        panic!("UPDATE did not decode");
    }
}

/// `advertise_with_originator` stamps the supplied originator's BGP
/// Identifier into ORIGINATOR_ID, not the local speaker's BGP
/// Identifier. Per RFC 4456 section 8 the ORIGINATOR_ID carries "the BGP
/// Identifier of the originator of the route in the local AS" - i.e.
/// the source router that originated the route into iBGP, NOT the
/// route reflector's own identifier.
#[test]
fn rr_reflection_stamps_supplied_originator_bgp_id() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 254]));
    cfg.route_reflector_client = true;
    cfg.route_reflector.enabled = true;
    let mut peer = established_peer(cfg);
    // iBGP-learned route (origin.proto == 1) - the source peer's BGP
    // Identifier is 10.0.0.1, distinct from the local speaker's
    // 10.0.0.254 so a regression that stamps the local BGP ID is
    // observable in the wire bytes.
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 1);
    let originator = RouterId::from_v4([10, 0, 0, 1]);
    assert!(peer.advertise_with_originator(&route, Some(originator), false));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    let msg = dec.decode(&mut r).unwrap().unwrap();
    let BgpMessage::Update(u) = msg else {
        panic!("expected UPDATE");
    };
    let oi = u
        .attributes
        .get(AttrType::OriginatorId)
        .expect("ORIGINATOR_ID stamped on reflected UPDATE");
    assert_eq!(
        oi.value.as_slice(),
        [10, 0, 0, 1],
        "ORIGINATOR_ID carries the source peer's BGP Identifier, not the RR's own"
    );
}

/// `advertise` (the legacy entry point) still stamps the local
/// speaker's BGP Identifier when no originator is supplied. This pins
/// the backwards-compatibility shim - the historical callers that
/// have not been wired with the source-peer lookup keep their
/// previous behaviour, so the change to `advertise_with_originator`
/// is purely additive at the Rust pub-API level.
#[test]
fn rr_reflection_legacy_advertise_stamps_local_bgp_id() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 254]));
    cfg.route_reflector_client = true;
    cfg.route_reflector.enabled = true;
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 1);
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    let msg = dec.decode(&mut r).unwrap().unwrap();
    let BgpMessage::Update(u) = msg else {
        panic!("expected UPDATE");
    };
    let oi = u
        .attributes
        .get(AttrType::OriginatorId)
        .expect("ORIGINATOR_ID stamped on reflected UPDATE");
    assert_eq!(
        oi.value.as_slice(),
        [10, 0, 0, 254],
        "legacy advertise() falls back to the local speaker's BGP Identifier"
    );
}

/// `advertise_with_originator` preserves an existing ORIGINATOR_ID
/// verbatim. RFC 4456 section 8: "A BGP speaker SHOULD NOT create an
/// ORIGINATOR_ID attribute if one already exists." The previous
/// implementation already obeyed this for the legacy `advertise`
/// path; this test pins the same invariant for the new entry point
/// so a subsequent reflection hop carries the original originator's
/// BGP Identifier through, not the local reflector's.
#[test]
fn rr_reflection_preserves_existing_originator_id() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 254]));
    cfg.route_reflector_client = true;
    cfg.route_reflector.enabled = true;
    let mut peer = established_peer(cfg);
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 1);
    // Pre-stamp an ORIGINATOR_ID from an earlier reflection hop. The
    // `Route::attributes` field is `lr_core::attr::Attributes`, the
    // generic tagged-attribute container; BGP's `PathAttributes` is
    // the protocol-specific view built from it via `From`.
    let prior_originator = RouterId::from_v4([10, 0, 0, 42]);
    route.attributes.insert(lr_core::attr::Attribute {
        tag: lr_core::attr::AttrTag(AttrType::OriginatorId.to_u8()),
        flags: PathAttrFlags::new().set_optional(true).0,
        value: prior_originator.to_v4_bytes().to_vec(),
    });
    // Supply a different BGP Identifier as the candidate - the
    // existing ORIGINATOR_ID must win.
    let candidate = RouterId::from_v4([10, 0, 0, 1]);
    assert!(peer.advertise_with_originator(&route, Some(candidate), false));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    let msg = dec.decode(&mut r).unwrap().unwrap();
    let BgpMessage::Update(u) = msg else {
        panic!("expected UPDATE");
    };
    let oi = u
        .attributes
        .get(AttrType::OriginatorId)
        .expect("ORIGINATOR_ID still present");
    assert_eq!(
        oi.value.as_slice(),
        [10, 0, 0, 42],
        "existing ORIGINATOR_ID preserved verbatim (RFC 4456 section 8)"
    );
}

/// Withdraw encoding: withdraw-only UPDATE roundtrips.
#[test]
fn withdraw_encodes() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    peer.withdraw(
        &[Prefix::new_v4([203, 0, 113, 0], 24)],
        NlriFamily::IPV4_UNICAST,
    );
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    if let Ok(Some(BgpMessage::Update(u))) = dec.decode(&mut r) {
        assert_eq!(u.withdrawn.len(), 1);
        assert!(u.nlri.is_empty());
    } else {
        panic!("UPDATE did not decode");
    }
}

/// RR reflection is gated on `route_reflector.enabled` as well as the
/// per-peer `route_reflector_client` flag. RFC 4456 section 3 makes reflection
/// a per-speaker behavior - a speaker that is itself not a reflector
/// never reflects, even toward a peer merely marked
/// `route_reflector_client = true`: the old gate keyed only on the
/// target's flag, so a non-RR speaker forwarded iBGP routes to the
/// mislabelled peer AND (because the stamp gate required `enabled`)
/// without the ORIGINATOR_ID / CLUSTER_LIST loop-detection attributes.
/// With `enabled = false` the iBGP split-horizon rule (RFC 4271 section 10)
/// applies in full and nothing is sent at all.
#[test]
fn rr_reflection_suppressed_when_route_reflector_disabled() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.route_reflector_client = true;
    // `cfg.route_reflector.enabled` stays at its `Default::default()`
    // value of `false` - the speaker is not configured as a reflector.
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 1);
    assert!(
        !peer.advertise(&route),
        "a non-reflector must honour iBGP split-horizon even toward a peer flagged rr_client"
    );
}

/// RFC 4456 section 6 rule 2: "A route from a Client peer: Reflect to all the
/// Non-Client peers and also to the Client peers." A route learned
/// from an RR client must reach the non-client iBGP peers too - the
/// old split-horizon gate keyed only on the TARGET's client flag, so
/// client routes never left the cluster and a typical RR deployment's
/// non-client mesh went dark for them.
#[test]
fn rr_reflects_client_route_to_non_client_peers() {
    // The egress peer is a NON-client iBGP peer (route_reflector_client
    // stays false); the speaker is a reflector.
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.route_reflector.enabled = true;
    let mut peer = established_peer(cfg);
    // origin.proto = 1 (iBGP-learned) from a client.
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 1);
    assert!(peer.advertise_with_originator(&route, Some(RouterId::from_v4([10, 0, 0, 42])), true,));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => {
            // section 8: the reflected UPDATE carries the loop-detection
            // attributes even to a non-client (CLUSTER_LIST is the
            // downstream clusters' loop-detection input).
            let oi = u
                .attributes
                .get(AttrType::OriginatorId)
                .expect("ORIGINATOR_ID on a client route reflected to a non-client");
            assert_eq!(
                oi.value.as_slice(),
                [10, 0, 0, 42],
                "the supplied originator rides ORIGINATOR_ID"
            );
            let cl = u
                .attributes
                .get(AttrType::ClusterList)
                .expect("CLUSTER_LIST on a client route reflected to a non-client");
            assert_eq!(cl.value.len(), 4, "one prepended cluster id");
        }
        _ => panic!("UPDATE did not decode"),
    }
}

/// RFC 4456 section 6 rule 1: a route from a NON-client iBGP peer reflects to
/// the clients only. The same iBGP-learned route toward a non-client
/// peer is still blocked by the split-horizon rule.
#[test]
fn rr_does_not_reflect_non_client_route_to_non_client_peers() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.route_reflector.enabled = true;
    let mut peer = established_peer(cfg);
    // origin.proto = 1 (iBGP-learned) from a NON-client (flag false).
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 1);
    assert!(
        !peer.advertise_with_originator(&route, None, false),
        "a non-client origin must not reach a non-client peer (RFC 4456 section 6 rule 1)"
    );
}

/// An eBGP-learned or locally-originated route to a NON-client iBGP
/// peer is a plain advertisement, not a reflection: no
/// ORIGINATOR_ID / CLUSTER_LIST stamps (RFC 4456 section 8 stamps ride only
/// reflected UPDATEs).
#[test]
fn rr_plain_advertisement_to_non_client_is_unstamped() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.route_reflector.enabled = true;
    let mut peer = established_peer(cfg);
    // origin.proto = 2 (locally originated) toward the non-client peer.
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 2);
    assert!(peer.advertise_with_originator(&route, None, false));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => {
            assert!(
                u.attributes.get(AttrType::OriginatorId).is_none(),
                "a plain advertisement to a non-client carries no ORIGINATOR_ID"
            );
            assert!(
                u.attributes.get(AttrType::ClusterList).is_none(),
                "a plain advertisement to a non-client carries no CLUSTER_LIST"
            );
        }
        _ => panic!("UPDATE did not decode"),
    }
}

/// Attribute flag conformance: strict implementations (BIRD, FRR)
/// validate the optional/transitive bits of well-known attributes.
/// LOCAL_PREF is well-known discretionary -> 0x40; ORIGINATOR_ID and
/// CLUSTER_LIST are optional non-transitive -> 0x80.
#[test]
fn attribute_flags_match_rfc() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.route_reflector_client = true;
    cfg.route_reflector.enabled = true;
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    let msg = dec.decode(&mut r).unwrap().unwrap();
    let BgpMessage::Update(u) = msg else {
        panic!("expected UPDATE");
    };
    let lp = u.attributes.get(AttrType::LocalPref).expect("LOCAL_PREF");
    assert_eq!(lp.flags.0 & 0xc0, 0x40, "LOCAL_PREF must be well-known");
    let oi = u
        .attributes
        .get(AttrType::OriginatorId)
        .expect("ORIGINATOR_ID");
    assert_eq!(
        oi.flags.0 & 0xc0,
        0x80,
        "ORIGINATOR_ID optional non-transitive"
    );
    let cl = u
        .attributes
        .get(AttrType::ClusterList)
        .expect("CLUSTER_LIST");
    assert_eq!(
        cl.flags.0 & 0xc0,
        0x80,
        "CLUSTER_LIST optional non-transitive"
    );
}

/// End-of-RIB marker: an empty UPDATE (no withdrawn, no attributes, no
/// NLRI) per RFC 4724 section 4.
#[test]
fn end_of_rib_is_empty_update() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    peer.send_end_of_rib();
    let bytes = peer.drain_outgoing();
    assert_eq!(bytes.len(), 23); // 19-byte header + 4 zero length fields
    assert_eq!(bytes[18], 2); // UPDATE type
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r).unwrap().unwrap() {
        BgpMessage::Update(u) => {
            assert!(u.withdrawn.is_empty());
            assert!(u.nlri.is_empty());
            assert_eq!(u.attributes.len(), 0);
        }
        _ => panic!("expected UPDATE"),
    }
}

#[test]
fn end_of_rib_marks_only_negotiated_families() {
    let mut local = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    local.default_ipv4_unicast = false;
    local.mp_families = vec![NlriFamily::IPV6_UNICAST, NlriFamily::IPV4_LABELED_UNICAST];
    let mut remote = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]));
    remote.mp_families = vec![NlriFamily::IPV6_UNICAST];
    let mut peer = established_peer_with_dummy(local, remote);

    peer.send_end_of_rib_for(NlriFamily::IPV4_LABELED_UNICAST);
    peer.send_end_of_rib();
    assert!(peer.drain_outgoing().is_empty());

    peer.send_end_of_rib_for(NlriFamily::IPV6_UNICAST);
    let bytes = peer.drain_outgoing();
    let mut reader = lr_core::buf::ReadBuf::new(&bytes);
    let Some(BgpMessage::Update(update)) =
        crate::codec::BgpCodec::new().decode(&mut reader).unwrap()
    else {
        panic!("expected an IPv6 End-of-RIB UPDATE");
    };
    assert!(update.nlri.is_empty() && update.withdrawn.is_empty());
    let attr = update.attributes.get(AttrType::MpUnreachNlri).unwrap();
    assert!(attr.flags.optional() && !attr.flags.transitive());
    assert_eq!(attr.value, [0, 2, 1]);
    assert_eq!(update.attributes.len(), 1);
    assert_eq!(reader.remaining(), 0);
}

fn llgr_peer(long_lived: bool) -> BgpPeer {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.graceful_restart = true;
    cfg.long_lived = long_lived;
    cfg.long_lived_stale_time = 3600;
    cfg.mp_families = vec![NlriFamily::IPV4_UNICAST];
    // The dummy partner must mirror the LLGR setting so negotiation
    // succeeds/fails on both sides.
    let mut p = BgpPeer::new(cfg.clone());
    let mut dummy_cfg = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 9, 9, 9]));
    dummy_cfg.graceful_restart = true;
    dummy_cfg.long_lived = long_lived;
    dummy_cfg.long_lived_stale_time = 3600;
    dummy_cfg.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let mut dummy = BgpPeer::new(dummy_cfg);
    p.step(BgpEvent::ManualStart);
    p.step(BgpEvent::TransportOpen);
    dummy.step(BgpEvent::ManualStart);
    dummy.step(BgpEvent::TransportOpen);
    let p_open = p.drain_outgoing();
    let d_open = dummy.drain_outgoing();
    let _ = p.feed_bytes(&d_open);
    let _ = dummy.feed_bytes(&p_open);
    let p_ka = p.drain_outgoing();
    let d_ka = dummy.drain_outgoing();
    let _ = p.feed_bytes(&d_ka);
    let _ = dummy.feed_bytes(&p_ka);
    assert!(p.is_established());
    p
}

fn llgr_stale_route() -> Route {
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.insert_community(Community::LLGR_STALE);
    route.attributes = attrs.into();
    route
}

/// RFC 9494 section 4.3: an LLGR_STALE route is not advertised to a neighbor
/// that did not advertise the LLGR capability.
#[test]
fn llgr_stale_route_not_advertised_without_llgr_peer() {
    let mut peer = llgr_peer(false);
    assert!(!peer.llgr_negotiated());
    assert!(!peer.advertise(&llgr_stale_route()));
    assert!(peer.drain_outgoing().is_empty());
}

/// RFC 9494 section 4.3: to an LLGR-capable neighbor the stale route is
/// advertised and the LLGR_STALE community is preserved.
#[test]
fn llgr_stale_route_advertised_with_community_intact() {
    let mut peer = llgr_peer(true);
    assert!(peer.llgr_negotiated());
    assert!(peer.advertise(&llgr_stale_route()));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r).unwrap().unwrap() {
        BgpMessage::Update(u) => {
            assert!(
                u.attributes.has_community(Community::LLGR_STALE),
                "LLGR_STALE must survive egress"
            );
        }
        _ => panic!("expected UPDATE"),
    }
}

/// Decode the first UPDATE in `bytes` and return its AS_PATH segments.
fn decode_update_as_path(bytes: &[u8]) -> Vec<crate::path::as_path::AsPathSegment> {
    let mut dec = crate::codec::BgpCodec::new().with_asn4(true);
    let mut r = lr_core::buf::ReadBuf::new(bytes);
    loop {
        match dec.decode(&mut r) {
            Ok(Some(BgpMessage::Update(u))) => {
                return u.attributes.as_path_wire(true).unwrap_or_default().segments;
            }
            Ok(Some(_)) => continue,
            Ok(None) => panic!("no UPDATE in drained bytes"),
            Err(e) => panic!("decode error: {e:?}"),
        }
    }
}

/// RFC 5065 section 4.1(b): advertising to a peer in another Member-AS of the
/// same confederation prepends the local AS into an
/// AS_CONFED_SEQUENCE. The segment is invisible to the default path
/// length so best-path comparison is unaffected.
#[test]
fn confederation_external_prepends_confed_sequence() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.confederation = Some(ConfederationConfig::new(vec![64512, 64513, 64514]));
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    let segs = decode_update_as_path(&peer.drain_outgoing());
    assert_eq!(
        segs[0].kind,
        crate::path::as_path::AsPathType::ConfedSequence
    );
    assert_eq!(segs[0].ases, vec![Asn(64512)]);
    assert_eq!(segs[1].kind, crate::path::as_path::AsPathType::Sequence);
    assert_eq!(segs[1].ases, vec![Asn(64500)]);
}

/// RFC 5065 section 5.2: the restriction against sending LOCAL_PREF to a
/// peer in a neighboring member AS of the same confederation is
/// lifted, so the attribute crosses the member-AS boundary - the
/// route arrives with the default 100 injected (it carried none), the
/// same metric propagation iBGP keeps. The RFC 4271 section 5 non-transitive
/// reflection attributes still cross no AS boundary: neither
/// ORIGINATOR_ID nor CLUSTER_LIST survives egress toward the
/// confederation-external peer, exactly as toward plain eBGP.
#[test]
fn confederation_external_carries_local_pref() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.confederation = Some(ConfederationConfig::new(vec![64512, 64513, 64514]));
    let mut peer = established_peer(cfg);
    // A route carrying the iBGP-only reflection attributes: they must
    // not survive the member-AS boundary.
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::OriginatorId,
        RouterId::from_v4([10, 1, 1, 1]).to_v4_bytes().to_vec(),
    ));
    let cluster: Vec<u8> = RouterId::from_v4([10, 0, 0, 1]).to_v4_bytes().to_vec();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::ClusterList,
        cluster,
    ));
    route.attributes = attrs.into();
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => {
            assert_eq!(
                u.attributes.local_pref(),
                Some(LocalPref(100)),
                "LOCAL_PREF must cross the confederation member-AS boundary (RFC 5065 section 5.2)"
            );
            assert!(
                u.attributes.get(AttrType::OriginatorId).is_none(),
                "ORIGINATOR_ID is optional non-transitive (RFC 4271 section 5)"
            );
            assert!(
                u.attributes.get(AttrType::ClusterList).is_none(),
                "CLUSTER_LIST is optional non-transitive (RFC 4271 section 5)"
            );
        }
        _ => panic!("UPDATE did not decode"),
    }
}

/// RFC 5065 section 4.1(c)(1) + section 4: advertising to a true eBGP peer
/// (outside the confederation) strips every AS_CONFED_* segment and prepends
/// the confederation identifier - not the private Member-AS - as a plain
/// AS_SEQUENCE.
#[test]
fn confederation_external_egress_strips_confed_and_uses_confed_id() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(200), RouterId::from_v4([10, 0, 0, 1]));
    cfg.confederation = Some(ConfederationConfig::with_id(vec![64512, 64513, 64514], 100));
    let mut peer = established_peer(cfg);
    // The route carries an AS_CONFED_SEQUENCE from a confederation-internal hop.
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    let mut confed_path = AsPath::new();
    confed_path.prepend_confed(Asn(64513));
    let mut path = AsPath::from_sequence([Asn(64500)]);
    path.segments.splice(0..0, confed_path.segments);
    attrs.remove(AttrType::AsPath);
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        path.encode_4(),
    ));
    route.attributes = attrs.into();
    assert!(peer.advertise(&route));
    let segs = decode_update_as_path(&peer.drain_outgoing());
    // No confederation-private segment survives egress.
    assert!(
        !segs.iter().any(|s| matches!(
            s.kind,
            crate::path::as_path::AsPathType::ConfedSequence
                | crate::path::as_path::AsPathType::ConfedSet
        )),
        "AS_CONFED_* must be stripped before the confederation boundary"
    );
    // A single AS_SEQUENCE remains: the confederation identifier (100)
    // prepended in front of the original [64500] - not the private
    // Member-AS 64512.
    assert_eq!(segs.len(), 1);
    assert_eq!(segs[0].kind, crate::path::as_path::AsPathType::Sequence);
    assert_eq!(segs[0].ases, vec![Asn(100), Asn(64500)]);
}

/// A speaker not in a confederation keeps the plain eBGP prepend: no
/// confederation identifier is invented and no segment is stripped.
#[test]
fn non_confederation_speaker_prepends_local_as() {
    let cfg = PeerConfig::new(Asn(64512), Asn(200), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    let segs = decode_update_as_path(&peer.drain_outgoing());
    assert_eq!(segs.len(), 1);
    assert_eq!(segs[0].kind, crate::path::as_path::AsPathType::Sequence);
    assert_eq!(segs[0].ases, vec![Asn(64512), Asn(64500)]);
}

// ---------------------------------------------------------------------------
// BGP-LS egress - RFC 7752 section 3.
// ---------------------------------------------------------------------------

#[cfg(feature = "bgp_ls")]
fn bgpls_established_peer() -> BgpPeer {
    use lr_core::nlri::NlriFamily;
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.mp_families = vec![NlriFamily::BGP_LS];
    let mut p = BgpPeer::new(cfg.clone());
    // The dummy partner must mirror the BGP-LS family so negotiation
    // of the MP-BGP capability succeeds on both sides.
    let mut dummy_cfg = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 9, 9, 9]));
    dummy_cfg.mp_families = vec![NlriFamily::BGP_LS];
    let mut dummy = BgpPeer::new(dummy_cfg);
    p.step(BgpEvent::ManualStart);
    p.step(BgpEvent::TransportOpen);
    dummy.step(BgpEvent::ManualStart);
    dummy.step(BgpEvent::TransportOpen);
    let p_open = p.drain_outgoing();
    let d_open = dummy.drain_outgoing();
    let _ = p.feed_bytes(&d_open);
    let _ = dummy.feed_bytes(&p_open);
    let p_ka = p.drain_outgoing();
    let d_ka = dummy.drain_outgoing();
    let _ = p.feed_bytes(&d_ka);
    let _ = dummy.feed_bytes(&p_ka);
    assert!(p.is_established());
    p
}

#[cfg(feature = "bgp_ls")]
fn sample_bgpls_node_nlri() -> crate::path::bgp_ls::BgpLsNlri {
    use crate::path::bgp_ls::{
        BgpLsNlri, BgpLsNlriVariant, NodeDescriptor, NodeDescriptorSubTlv, NodeNlri, ProtocolId,
    };
    let local = NodeDescriptor::new(vec![
        NodeDescriptorSubTlv::As(64512),
        NodeDescriptorSubTlv::BgpLsId(1),
        NodeDescriptorSubTlv::OspfAreaId(0),
        NodeDescriptorSubTlv::IgpRouterId(vec![10, 0, 0, 1]),
    ]);
    BgpLsNlri {
        route_distinguisher: None,
        variant: BgpLsNlriVariant::Node(NodeNlri {
            protocol_id: ProtocolId::Ospfv2,
            identifier: 0,
            local_node: local,
        }),
    }
}

/// `advertise_bgpls` emits an UPDATE with MP_REACH_NLRI carrying the
/// NLRI bytes verbatim. The peer's outbound buffer holds the message
/// ready for delivery.
#[cfg(feature = "bgp_ls")]
#[test]
fn advertise_bgpls_emits_mp_reach_update() {
    let mut peer = bgpls_established_peer();
    let nlri = sample_bgpls_node_nlri();
    assert!(peer.advertise_bgpls(std::slice::from_ref(&nlri)));
    let bytes = peer.drain_outgoing();
    // 19-byte BGP header + 4-byte UPDATE length fields + at least
    // one path-attribute (MP_REACH_NLRI).
    assert!(bytes.len() > 19 + 4, "got bytes: {}", bytes.len());
    // Decode the UPDATE and verify the MP_REACH_NLRI attribute is present.
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    let msg = dec.decode(&mut r).unwrap().unwrap();
    match msg {
        BgpMessage::Update(u) => {
            let mp = u
                .attributes
                .get(AttrType::MpReachNlri)
                .expect("MP_REACH_NLRI present");
            // MP_REACH_NLRI body shape: AFI(2) | SAFI(1) | NH-LEN(1) |
            // reserved(1) | NLRI-stream.
            assert_eq!(mp.value[0..2], [0x40, 0x04], "AFI=16388"); // 16388 = 0x4004
            assert_eq!(mp.value[2], 71, "SAFI=71"); // BGP-LS SAFI
            assert_eq!(mp.value[3], 0, "NH-LEN = 0 for BGP-LS");
            assert_eq!(mp.value[4], 0, "reserved = 0");
            // The NLRI stream starts at offset 5; verify it decodes
            // back into a Node NLRI matching the input.
            let decoded = crate::path::bgp_ls::BgpLsNlri::decode(false, &mp.value[5..]);
            let (got, consumed) = decoded.expect("NLRI decodes");
            assert_eq!(consumed, mp.value[5..].len(), "no trailing bytes");
            assert!(matches!(
                got.variant,
                crate::path::bgp_ls::BgpLsNlriVariant::Node(_)
            ));
        }
        _ => panic!("expected UPDATE"),
    }
}

/// `withdraw_bgpls` emits an UPDATE with MP_UNREACH_NLRI.
#[cfg(feature = "bgp_ls")]
#[test]
fn withdraw_bgpls_emits_mp_unreach_update() {
    let mut peer = bgpls_established_peer();
    let nlri = sample_bgpls_node_nlri();
    assert!(peer.withdraw_bgpls(std::slice::from_ref(&nlri)));
    let bytes = peer.drain_outgoing();
    assert!(bytes.len() > 19 + 4, "got bytes: {}", bytes.len());
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    let msg = dec.decode(&mut r).unwrap().unwrap();
    match msg {
        BgpMessage::Update(u) => {
            let mp = u
                .attributes
                .get(AttrType::MpUnreachNlri)
                .expect("MP_UNREACH_NLRI present");
            // MP_UNREACH_NLRI body shape: AFI(2) | SAFI(1) | NLRI-stream.
            assert_eq!(mp.value[0..2], [0x40, 0x04], "AFI=16388");
            assert_eq!(mp.value[2], 71, "SAFI=71");
            let decoded = crate::path::bgp_ls::BgpLsNlri::decode(false, &mp.value[3..]);
            let (got, consumed) = decoded.expect("NLRI decodes");
            assert_eq!(consumed, mp.value[3..].len());
            assert!(matches!(
                got.variant,
                crate::path::bgp_ls::BgpLsNlriVariant::Node(_)
            ));
        }
        _ => panic!("expected UPDATE"),
    }
}

/// `advertise_bgpls` is a no-op for a peer without BGP-LS in its
/// `mp_families` (defensive: a misconfigured session sends nothing
/// rather than a malformed MP_REACH that the peer would reject).
#[cfg(feature = "bgp_ls")]
#[test]
fn advertise_bgpls_skips_peer_without_ls_family() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let mut peer = established_peer(cfg);
    let nlri = sample_bgpls_node_nlri();
    assert!(!peer.advertise_bgpls(&[nlri]));
    assert!(peer.drain_outgoing().is_empty());
}

#[cfg(feature = "bgp_ls")]
#[test]
fn bgp_ls_updates_require_remote_family_capability() {
    use crate::path::bgp_ls_attr::{BgpLsAttr, BgpLsAttrTlv};

    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_u32(1));
    cfg.mp_families = vec![NlriFamily::BGP_LS];
    let mut peer = established_peer(cfg);
    let nlr = [sample_bgpls_node_nlri()];
    let attr = BgpLsAttr::new(vec![BgpLsAttrTlv::NodeFlagBits(0x01)]);
    assert!(!peer.advertise_bgpls(&nlr));
    assert!(!peer.advertise_bgpls_with_attr(&nlr, &attr));
    assert!(!peer.withdraw_bgpls(&nlr));
    assert!(peer.drain_outgoing().is_empty());
}

/// `advertise_bgpls` with an empty slice is a no-op (the daemon calls
/// it after every diff that turns out to be all-unchanged).
#[cfg(feature = "bgp_ls")]
#[test]
fn advertise_bgpls_empty_is_noop() {
    let mut peer = bgpls_established_peer();
    assert!(!peer.advertise_bgpls(&[]));
    assert!(peer.drain_outgoing().is_empty());
}

/// Decode every message the peer queued, in order.
#[cfg(feature = "bgp_ls")]
fn drain_updates(peer: &mut BgpPeer) -> Vec<Update> {
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    let mut out = Vec::new();
    while let Ok(Some(msg)) = dec.decode(&mut r) {
        match msg {
            BgpMessage::Update(u) => out.push(u),
            other => panic!("expected UPDATE, got {other:?}"),
        }
    }
    out
}

/// `advertise_bgpls` carries the attributes RFC 4760 section 3 makes
/// mandatory on any message with MP_REACH_NLRI: ORIGIN, AS_PATH and
/// -- on an iBGP exchange - LOCAL_PREF. An UPDATE missing them is
/// discarded by the own validator (RFC 7606 section 3d), FRR's
/// `bgp_attr_check` and BIRD's `bgp_decode_attrs`, so the assembled
/// message must pass the same gate it will be received by.
#[cfg(feature = "bgp_ls")]
#[test]
fn advertise_bgpls_carries_mandatory_attributes() {
    let mut peer = bgpls_established_peer(); // eBGP: 64512 -> 64513
    let nlri = sample_bgpls_node_nlri();
    assert!(peer.advertise_bgpls(std::slice::from_ref(&nlri)));
    let updates = drain_updates(&mut peer);
    assert_eq!(updates.len(), 1);
    let u = &updates[0];
    let origin = u.attributes.get(AttrType::Origin).expect("ORIGIN");
    assert_eq!(origin.value, vec![0], "ORIGIN = IGP");
    let as_path = u.attributes.get(AttrType::AsPath).expect("AS_PATH");
    let decoded = if peer.codec.asn4_active() {
        AsPath::decode_4(&as_path.value)
    } else {
        AsPath::decode(&as_path.value)
    }
    .expect("AS_PATH decodes");
    let mut expected = AsPath::default();
    expected.prepend(Asn(64512));
    assert_eq!(decoded, expected, "the local AS rides the eBGP AS_PATH");
    assert!(
        u.attributes.get(AttrType::LocalPref).is_none(),
        "no LOCAL_PREF across an AS boundary"
    );
    // The exact receiver this crate ships: the UPDATE must not be
    // treated as withdrawn (RFC 7606 section 3d).
    let session = crate::update_error::UpdateSession {
        internal: false,
        confederation: false,
        asn4: peer.codec.asn4_active(),
    };
    assert_eq!(
        crate::update_error::validate_update(u, &session),
        crate::update_error::UpdateVerdict::Discard(vec![])
    );
}

/// Toward an iBGP peer the AS_PATH stays empty (RFC 4271 section 4.3, a
/// zero-length AS_PATH is valid per RFC 7606 section 4) and LOCAL_PREF rides
/// along (RFC 4760 section 3 mandates it on iBGP exchanges).
#[cfg(feature = "bgp_ls")]
#[test]
fn advertise_bgpls_ibgp_carries_local_pref() {
    use lr_core::nlri::NlriFamily;
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.mp_families = vec![NlriFamily::BGP_LS];
    // The dummy must mirror the family list so the MP-BGP
    // negotiation includes BGP-LS on both sides (iBGP: same AS).
    let mut dummy_cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 9, 9, 9]));
    dummy_cfg.mp_families = vec![NlriFamily::BGP_LS];
    let mut peer = established_peer_with_dummy(cfg, dummy_cfg);
    let nlri = sample_bgpls_node_nlri();
    assert!(peer.advertise_bgpls(std::slice::from_ref(&nlri)));
    let updates = drain_updates(&mut peer);
    assert_eq!(updates.len(), 1);
    let u = &updates[0];
    let as_path = u.attributes.get(AttrType::AsPath).expect("AS_PATH");
    assert_eq!(as_path.value, Vec::<u8>::new(), "empty iBGP AS_PATH");
    let lp = u.attributes.get(AttrType::LocalPref).expect("LOCAL_PREF");
    assert_eq!(lp.value, 100u32.to_be_bytes().to_vec());
    let session = crate::update_error::UpdateSession {
        internal: true,
        confederation: false,
        asn4: peer.codec.asn4_active(),
    };
    assert_eq!(
        crate::update_error::validate_update(u, &session),
        crate::update_error::UpdateVerdict::Discard(vec![])
    );
}

/// A withdrawal carries MP_UNREACH_NLRI and needs no mandatory
/// attributes (RFC 4760 section 4) - but it still must not be dropped as
/// malformed, in one or many messages.
#[cfg(feature = "bgp_ls")]
#[test]
fn withdraw_bgpls_passes_the_validator_without_mandatory_attributes() {
    let mut peer = bgpls_established_peer();
    let nlri = sample_bgpls_node_nlri();
    assert!(peer.withdraw_bgpls(std::slice::from_ref(&nlri)));
    let updates = drain_updates(&mut peer);
    assert_eq!(updates.len(), 1);
    assert!(updates[0].attributes.get(AttrType::MpUnreachNlri).is_some());
    let session = crate::update_error::UpdateSession {
        internal: false,
        confederation: false,
        asn4: peer.codec.asn4_active(),
    };
    assert_eq!(
        crate::update_error::validate_update(&updates[0], &session),
        crate::update_error::UpdateVerdict::Discard(vec![])
    );
}

/// Count the NLRIs in one BGP-LS MP_REACH/MP_UNREACH body by walking
/// the stream with the decoder until it is exhausted.
#[cfg(feature = "bgp_ls")]
fn bgpls_body_nlri_count(body: &[u8], prefix_len: usize) -> usize {
    let mut rest = &body[prefix_len..];
    let mut count = 0;
    while !rest.is_empty() {
        let (_, consumed) =
            crate::path::bgp_ls::BgpLsNlri::decode(false, rest).expect("NLRI decodes");
        rest = &rest[consumed..];
        count += 1;
    }
    count
}

/// An NLRI set larger than one message fragments into as many UPDATEs
/// as the RFC 4271 section 4.1 4096-octet ceiling needs - no truncation, no
/// silent loss: every NLRI arrives, every message fits, every message
/// still passes the mandatory-attribute gate.
#[cfg(feature = "bgp_ls")]
#[test]
fn advertise_bgpls_fragments_large_sets() {
    let mut peer = bgpls_established_peer();
    let nlris: Vec<_> = std::iter::repeat_with(sample_bgpls_node_nlri)
        .take(400)
        .collect();
    assert!(peer.advertise_bgpls(&nlris));
    let bytes = peer.drain_outgoing();
    // At least two frames: 400 NLRIs of ~30 octets cannot fit one
    // 4096-octet message.
    let updates = {
        let mut peer_updates = Vec::new();
        let mut dec = crate::codec::BgpCodec::new();
        let mut r = lr_core::buf::ReadBuf::new(&bytes);
        while let Ok(Some(msg)) = dec.decode(&mut r) {
            match msg {
                BgpMessage::Update(u) => peer_updates.push(u),
                other => panic!("expected UPDATE, got {other:?}"),
            }
        }
        peer_updates
    };
    assert!(
        updates.len() > 1,
        "the set must fragment, got {}",
        updates.len()
    );
    let session = crate::update_error::UpdateSession {
        internal: false,
        confederation: false,
        asn4: peer.codec.asn4_active(),
    };
    let mut seen = 0;
    for u in &updates {
        // Each message's own wire frame stays within the ceiling.
        let mp = u.attributes.get(AttrType::MpReachNlri).expect("MP_REACH");
        assert!(mp.value.len() + 4 <= 4096, "attribute within the ceiling");
        assert_eq!(
            crate::update_error::validate_update(u, &session),
            crate::update_error::UpdateVerdict::Discard(vec![])
        );
        seen += bgpls_body_nlri_count(&mp.value, 5);
    }
    assert_eq!(seen, 400, "every NLRI arrived");
}

/// The withdrawal path fragments the same way, with MP_UNREACH_NLRI
/// only (RFC 4760 section 4 withdrawals carry no mandatory attributes).
#[cfg(feature = "bgp_ls")]
#[test]
fn withdraw_bgpls_fragments_large_sets() {
    let mut peer = bgpls_established_peer();
    let nlris: Vec<_> = std::iter::repeat_with(sample_bgpls_node_nlri)
        .take(400)
        .collect();
    assert!(peer.withdraw_bgpls(&nlris));
    let updates = drain_updates(&mut peer);
    assert!(
        updates.len() > 1,
        "the set must fragment, got {}",
        updates.len()
    );
    let session = crate::update_error::UpdateSession {
        internal: false,
        confederation: false,
        asn4: peer.codec.asn4_active(),
    };
    let mut seen = 0;
    for u in &updates {
        assert!(u.attributes.get(AttrType::MpUnreachNlri).is_some());
        assert_eq!(
            crate::update_error::validate_update(u, &session),
            crate::update_error::UpdateVerdict::Discard(vec![])
        );
        let mp = u
            .attributes
            .get(AttrType::MpUnreachNlri)
            .expect("MP_UNREACH");
        seen += bgpls_body_nlri_count(&mp.value, 3);
    }
    assert_eq!(seen, 400, "every withdrawal arrived");
}

/// The BGP-LS Attribute rides the same fragmented UPDATEs as the
/// mandatory set, and the combined message still passes the
/// validator.
#[cfg(feature = "bgp_ls")]
#[test]
fn advertise_bgpls_with_attr_keeps_mandatory_attributes() {
    use crate::path::bgp_ls_attr::{BgpLsAttr, BgpLsAttrTlv};

    let mut peer = bgpls_established_peer();
    let nlri = sample_bgpls_node_nlri();
    let attr = BgpLsAttr::new(vec![BgpLsAttrTlv::NodeFlagBits(0x07)]);
    assert!(peer.advertise_bgpls_with_attr(std::slice::from_ref(&nlri), &attr));
    let updates = drain_updates(&mut peer);
    assert_eq!(updates.len(), 1);
    let u = &updates[0];
    assert!(u.attributes.get(AttrType::Origin).is_some(), "ORIGIN");
    assert!(u.attributes.get(AttrType::AsPath).is_some(), "AS_PATH");
    assert!(
        u.attributes.get(AttrType::BgpLsAttribute).is_some(),
        "LS attr"
    );
    let session = crate::update_error::UpdateSession {
        internal: false,
        confederation: false,
        asn4: peer.codec.asn4_active(),
    };
    assert_eq!(
        crate::update_error::validate_update(u, &session),
        crate::update_error::UpdateVerdict::Discard(vec![])
    );
}

// ---------------------------------------------------------------------------
// BGP-LS Attribute egress (RFC 7752 section 3.3 + RFC 9514 sections 7-8).
// ---------------------------------------------------------------------------

/// `advertise_bgpls_with_attr` emits an UPDATE that carries the BGP-LS
/// Attribute (path attribute type 29) alongside MP_REACH_NLRI. The
/// attribute's TLV stream round-trips through the codec - the bytes
/// the peer sees match what the projection built.
#[cfg(feature = "bgp_ls")]
#[test]
fn advertise_bgpls_with_attr_emits_attribute() {
    use crate::path::bgp_ls_attr::{
        BgpLsAttr, BgpLsAttrTlv, Srv6EndpointBehavior, Srv6SidStructure,
    };

    let mut peer = bgpls_established_peer();
    let nlri = sample_bgpls_node_nlri();

    // RFC 9514 section 7.1 mandates the SRv6 Endpoint Behavior TLV inside
    // the BGP-LS Attribute for an SRv6 SID NLRI. The test attaches
    // one to a Node NLRI (the simplest path through the egress
    // code) and verifies the attribute bytes round-trip.
    let attr = BgpLsAttr::new(vec![
        BgpLsAttrTlv::NodeFlagBits(0x07),
        BgpLsAttrTlv::Srv6EndpointBehavior {
            behavior: Srv6EndpointBehavior::End,
            flags: 0,
            algorithm: 0,
        },
        BgpLsAttrTlv::Srv6SidStructure(Srv6SidStructure {
            locator_block_len: 32,
            locator_node_len: 16,
            function_len: 16,
            argument_len: 0,
        }),
    ]);

    assert!(peer.advertise_bgpls_with_attr(std::slice::from_ref(&nlri), &attr));
    let bytes = peer.drain_outgoing();
    assert!(bytes.len() > 19 + 4, "got bytes: {}", bytes.len());

    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    let msg = dec.decode(&mut r).unwrap().unwrap();
    match msg {
        BgpMessage::Update(u) => {
            // MP_REACH_NLRI present.
            assert!(
                u.attributes.get(AttrType::MpReachNlri).is_some(),
                "MP_REACH_NLRI present"
            );
            // BGP-LS Attribute (type 29) present.
            let attr_pa = u
                .attributes
                .get(AttrType::BgpLsAttribute)
                .expect("BGP-LS Attribute (type 29) present");
            assert_eq!(attr_pa.attr_type, AttrType::BgpLsAttribute);
            assert!(attr_pa.flags.optional(), "BGP-LS Attribute is optional");
            assert!(
                !attr_pa.flags.transitive(),
                "BGP-LS Attribute is non-transitive (RFC 7752 section 3.3)"
            );
            // The attribute value is a TLV stream that round-trips
            // back into the same `BgpLsAttr`.
            let decoded = crate::path::bgp_ls_attr::BgpLsAttr::decode(&attr_pa.value)
                .expect("BGP-LS Attribute value decodes");
            assert_eq!(decoded, attr);
        }
        _ => panic!("expected UPDATE"),
    }
}

/// `advertise_bgpls_with_attr` is a no-op when the BGP-LS family is
/// not negotiated - defensive: a misconfigured session sends nothing.
#[cfg(feature = "bgp_ls")]
#[test]
fn advertise_bgpls_with_attr_skips_peer_without_ls_family() {
    use crate::path::bgp_ls_attr::{BgpLsAttr, BgpLsAttrTlv};

    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let mut peer = established_peer(cfg);
    let nlri = sample_bgpls_node_nlri();
    let attr = BgpLsAttr::new(vec![BgpLsAttrTlv::NodeFlagBits(0x01)]);
    assert!(!peer.advertise_bgpls_with_attr(&[nlri], &attr));
    assert!(peer.drain_outgoing().is_empty());
}

/// `advertise_bgpls_with_attr` with an empty NLRI set is a no-op.
#[cfg(feature = "bgp_ls")]
#[test]
fn advertise_bgpls_with_attr_empty_nlris_is_noop() {
    use crate::path::bgp_ls_attr::{BgpLsAttr, BgpLsAttrTlv};

    let mut peer = bgpls_established_peer();
    let attr = BgpLsAttr::new(vec![BgpLsAttrTlv::NodeFlagBits(0x01)]);
    assert!(!peer.advertise_bgpls_with_attr(&[], &attr));
    assert!(peer.drain_outgoing().is_empty());
}

/// `advertise_bgpls_with_attr` with an empty attribute is a no-op
/// (the caller signals "no metadata for this NLRI set" by passing an
/// empty `BgpLsAttr`; the egress path then falls back to
/// `advertise_bgpls`).
#[cfg(feature = "bgp_ls")]
#[test]
fn advertise_bgpls_with_attr_empty_attr_is_noop() {
    use crate::path::bgp_ls_attr::BgpLsAttr;

    let mut peer = bgpls_established_peer();
    let nlri = sample_bgpls_node_nlri();
    let attr = BgpLsAttr::default();
    assert!(!peer.advertise_bgpls_with_attr(&[nlri], &attr));
    assert!(peer.drain_outgoing().is_empty());
}

fn ipv4_route_with_next_hop(next_hop: Option<IpAddr>) -> Route {
    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([64500].iter().copied().map(Asn)).encode_4(),
    ));
    Route {
        key: RouteKey::new(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
        ),
        origin: RouteOrigin { proto: 0, peer: 7 },
        protocol: Protocol::Bgp,
        preference: Preference::new(20, 1),
        next_hop,
        attributes: attrs.into(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    }
}

/// RFC 5549 section 4 / RFC 8950 section 4: an IPv6 next-hop for IPv4 NLRI is
/// legal only when (1,1,2) was negotiated. Without it the egress must not emit
/// a 16-octet well-known NEXT_HOP (RFC 4271 section 5.1.3 fixes it at four
/// octets) - withhold the route instead.
#[test]
fn ipv4_unicast_ipv6_next_hop_without_enh_is_withheld() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let v6 = IpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert!(!peer.advertise(&ipv4_route_with_next_hop(Some(v6))));
    assert!(peer.drain_outgoing().is_empty());
}

/// The same route becomes advertisable once both speakers advertised
/// (1,1,2): the next-hop then travels in MP_REACH_NLRI.
#[test]
fn ipv4_unicast_ipv6_next_hop_with_enh_uses_mp_reach() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer_cfg = cfg.clone();
    peer_cfg.mp_families = vec![NlriFamily::IPV4_UNICAST];
    peer_cfg.extended_next_hop = vec![(1, 1, 2)];
    let mut dummy_cfg =
        PeerConfig::new(cfg.peer_as, cfg.local_as, RouterId::from_v4([10, 9, 9, 9]));
    dummy_cfg.mp_families = peer_cfg.mp_families.clone();
    dummy_cfg.extended_next_hop = vec![(1, 1, 2)];
    let mut peer = established_peer_with_dummy(peer_cfg, dummy_cfg);
    assert!(peer.extended_next_hop_for(1, 1, 2));

    let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let route = ipv4_route_with_next_hop(Some(IpAddr::V6(v6)));
    assert!(peer.advertise(&route));

    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => {
            assert!(u.attributes.next_hop().is_none(), "no 16-octet NEXT_HOP");
            let reach = crate::path::MpReach::decode(
                &u.attributes.get(AttrType::MpReachNlri).unwrap().value,
            )
            .unwrap();
            assert_eq!(reach.family, NlriFamily::IPV4_UNICAST);
            assert_eq!(reach.next_hop, crate::path::MpNextHop::V4OverV6(v6));
            assert_eq!(reach.nlri.len(), 1);
        }
        _ => panic!("UPDATE did not decode"),
    }
}

/// RFC 4271 section 6.3 requires NEXT_HOP on an UPDATE carrying IPv4 NLRI.
/// A route with no next-hop at all cannot be sent safely either.
#[test]
fn ipv4_unicast_without_next_hop_is_withheld() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    assert!(!peer.advertise(&ipv4_route_with_next_hop(None)));
    assert!(peer.drain_outgoing().is_empty());
}

/// A plain IPv4 unicast advertisement strips stale MP_REACH/MP_UNREACH
/// attributes carried on the route: RFC 4760 section 3/section 4 families do
/// not leak into a legacy IPv4 UPDATE.
#[test]
fn ipv4_unicast_egress_strips_stale_mp_attributes() {
    use crate::path::{MpNextHop, MpReach, MpUnreach};

    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    let v6_prefix = Prefix::new_v6(
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
        64,
    );
    let stale_reach = MpReach::new(
        NlriFamily::IPV6_UNICAST,
        MpNextHop::V6Global([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        vec![Nlri::plain(v6_prefix)],
    )
    .encode();
    let stale_unreach =
        MpUnreach::new(NlriFamily::IPV6_UNICAST, vec![Nlri::plain(v6_prefix)]).encode();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::MpReachNlri,
        stale_reach,
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::MpUnreachNlri,
        stale_unreach,
    ));
    route.attributes = attrs.into();

    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => {
            assert_eq!(u.nlri.len(), 1, "legacy IPv4 NLRI is carried");
            assert!(
                u.attributes.get(AttrType::MpReachNlri).is_none(),
                "MP_REACH must not leak into a plain IPv4 UPDATE"
            );
            assert!(
                u.attributes.get(AttrType::MpUnreachNlri).is_none(),
                "MP_UNREACH must not leak into a plain IPv4 UPDATE"
            );
        }
        _ => panic!("UPDATE did not decode"),
    }
}

/// Decode the first UPDATE out of a peer's outgoing byte stream (the
/// egress tests need the encoded form, and the codec is the same one
/// the transport uses).
fn decode_first_update(wire: &[u8]) -> crate::message::update::Update {
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(wire);
    match dec.decode(&mut r) {
        Ok(Some(crate::message::BgpMessage::Update(u))) => u,
        other => panic!("expected one UPDATE, decoded {other:?}"),
    }
}

/// RFC 9234 section 5 egress rule 1: a route advertised to a Customer, a
/// Peer, or an RS-Client (speaker acting as RS) that does not carry
/// OTC yet leaves the speaker tagged with the local AS. The marking
/// makes every downstream speaker keep the route inside the customer
/// cone. A role of Unset (no OTC policy for this peer) leaves the
/// route unmarked.
#[test]
fn otc_is_stamped_on_egress_toward_customer_peer_and_rs_client() {
    for (role, expect_otc) in [
        (crate::role::OtcRole::Provider, true), // peer is our customer
        (crate::role::OtcRole::Peer, true),
        (crate::role::OtcRole::RouteServer, true), // peer is our RS client
        (crate::role::OtcRole::Customer, false),   // peer is our provider
        (crate::role::OtcRole::RsClient, false),
        (crate::role::OtcRole::Unset, false),
    ] {
        let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_u32(1));
        cfg.otc_role = role;
        let mut peer = established_peer(cfg);
        let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);

        assert!(peer.advertise(&route), "{role:?}: the route is advertised");
        let wire = peer.drain_outgoing();
        let update = decode_first_update(&wire);
        let otc = update.attributes.otc();
        if expect_otc {
            assert_eq!(
                otc,
                Some(crate::role::otc::Otc(64512)),
                "{role:?}: egress stamps the local AS"
            );
        } else {
            assert!(otc.is_none(), "{role:?}: no OTC policy means no marking");
        }
    }
}

/// RFC 9234 section 5 egress rule 1 marks only routes that do not carry OTC
/// yet; an existing marking is forwarded unchanged (the value names
/// the AS that first restricted the route to its customer cone).
#[test]
fn otc_marking_preserves_an_existing_value() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_u32(1));
    cfg.otc_role = crate::role::OtcRole::Provider;
    let mut peer = established_peer(cfg);
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::Otc,
        crate::role::otc::Otc::new(64599).encode().to_vec(),
    ));
    route.attributes = attrs.into();

    assert!(peer.advertise(&route));
    let wire = peer.drain_outgoing();
    let update = decode_first_update(&wire);
    assert_eq!(
        update.attributes.otc(),
        Some(crate::role::otc::Otc(64599)),
        "the existing OTC value survives the egress pass"
    );
}

/// RFC 9234 section 5 states the egress withhold relative to a configured
/// role (section 4: the role is what the local AS configures per session);
/// FRR's `bgp_otc_egress` returns before any OTC filtering when
/// `PEER_FLAG_ROLE` is not set. A session with no configured role
/// passes an OTC-carrying route through with the attribute intact -
/// the old gate lumped `Unset` in with the upstream roles and
/// silently withheld every OTC-tagged route from every role-less
/// session.
#[test]
fn otc_route_passes_egress_on_a_session_without_a_configured_role() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_u32(1));
    cfg.otc_role = crate::role::OtcRole::Unset;
    let mut peer = established_peer(cfg);
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::Otc,
        crate::role::otc::Otc::new(64599).encode().to_vec(),
    ));
    route.attributes = attrs.into();

    assert!(
        peer.advertise(&route),
        "no configured role: the OTC route is advertised"
    );
    assert_eq!(
        peer.otc_withheld(),
        0,
        "the counter only moves on a configured-role withhold"
    );
    let wire = peer.drain_outgoing();
    let update = decode_first_update(&wire);
    assert_eq!(
        update.attributes.otc(),
        Some(crate::role::otc::Otc(64599)),
        "the optional-transitive attribute passes through unchanged"
    );
}

/// The same OTC-carrying route toward a Peer-role session is
/// withheld, the counter accounts it, and no UPDATE leaves the
/// speaker for it.
#[test]
fn otc_route_withheld_on_a_configured_peer_role_counts_on_the_peer() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_u32(1));
    cfg.otc_role = crate::role::OtcRole::Peer;
    let mut peer = established_peer(cfg);
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::Otc,
        crate::role::otc::Otc::new(64599).encode().to_vec(),
    ));
    route.attributes = attrs.into();

    assert!(!peer.advertise(&route), "Peer role: the route is withheld");
    assert_eq!(peer.otc_withheld(), 1, "the withhold is counted");
    assert!(
        peer.drain_outgoing().is_empty(),
        "no UPDATE was queued for the withheld route"
    );
}

/// RFC 9234 section 5's final paragraph scopes the OTC procedures to the
/// unicast IPv4/IPv6 families ("MUST NOT be applied to other address
/// families by default"); BIRD gates with `bgp_channel_is_role_applicable`
/// and FRR with `bgp_check_role_applicability`. A labelled-unicast
/// route is out of their scope twice over: it neither trips the
/// egress withhold when it carries OTC toward a Peer-role session,
/// nor picks up the marking toward a Provider-role one. The unicast
/// arms three tests above stay the behavioural contrast.
#[cfg(feature = "labeled_unicast")]
#[test]
fn otc_procedures_do_not_apply_to_labelled_unicast_egress() {
    let family = NlriFamily::IPV4_LABELED_UNICAST;

    // A Peer-role session: an OTC-carrying labelled-unicast route is
    // advertised (unicast would withhold it - see
    // `otc_route_withheld_on_a_configured_peer_role_counts_on_the_peer`).
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_u32(1));
    cfg.mp_families = vec![NlriFamily::IPV4_UNICAST, family];
    cfg.otc_role = crate::role::OtcRole::Peer;
    let mut dummy = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 9, 9, 9]));
    dummy.mp_families = cfg.mp_families.clone();
    let mut peer = established_peer_with_dummy(cfg, dummy);
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    route.key = RouteKey::new(Prefix::new_v4([203, 0, 113, 0], 24), family);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.set_label_stack(&lr_mpls::LabelStack::from_values([100]));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::Otc,
        crate::role::otc::Otc::new(64599).encode().to_vec(),
    ));
    route.attributes = attrs.into();

    assert!(
        peer.advertise(&route),
        "labelled unicast is out of the OTC procedures' scope: no withhold"
    );
    assert_eq!(
        peer.otc_withheld(),
        0,
        "the counter never moves for the family"
    );
    let wire = peer.drain_outgoing();
    let update = decode_first_update(&wire);
    assert_eq!(
        update.attributes.otc(),
        Some(crate::role::otc::Otc(64599)),
        "the attribute passes through untouched"
    );

    // A Provider-role session: a bare labelled-unicast route is not
    // marked (unicast would stamp the local AS - see
    // `otc_is_stamped_on_egress_toward_customer_peer_and_rs_client`).
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_u32(1));
    cfg.mp_families = vec![NlriFamily::IPV4_UNICAST, family];
    cfg.otc_role = crate::role::OtcRole::Provider;
    let mut dummy = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 9, 9, 9]));
    dummy.mp_families = cfg.mp_families.clone();
    let mut peer = established_peer_with_dummy(cfg, dummy);
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    route.key = RouteKey::new(Prefix::new_v4([203, 0, 113, 0], 24), family);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.set_label_stack(&lr_mpls::LabelStack::from_values([100]));
    route.attributes = attrs.into();

    assert!(peer.advertise(&route), "the route itself is advertised");
    let wire = peer.drain_outgoing();
    let update = decode_first_update(&wire);
    assert!(
        update.attributes.otc().is_none(),
        "no OTC marking outside the unicast families"
    );
}

/// RFC 9234 section 5's confederation clause: an OTC added on egress from
/// the AS Confederation carries the Confederation Identifier - never
/// a Member-AS number. The marking point at that boundary is a plain
/// eBGP session, so a confederation member advertising beyond the
/// confederation stamps the identifier; the member-to-member
/// sessions keep the local Member-AS when a marking runs there (the
/// procedures are not recommended between confederation members, but
/// a configured role still marks, and the value stays the local AS -
/// BIRD computes the same split as `public_as`).
#[test]
fn otc_marks_with_the_confederation_identifier_on_egress_from_the_confederation() {
    let confed = ConfederationConfig::with_id(vec![64512, 64513], 200);

    // Beyond the confederation: a plain eBGP session with 65500. The
    // marking carries the identifier (200), not the Member-AS (64512).
    let mut cfg = PeerConfig::new(Asn(64512), Asn(65500), RouterId::from_u32(1));
    cfg.confederation = Some(confed.clone());
    cfg.otc_role = crate::role::OtcRole::Provider;
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    let wire = peer.drain_outgoing();
    let update = decode_first_update(&wire);
    assert_eq!(
        update.attributes.otc(),
        Some(crate::role::otc::Otc(200)),
        "egress from the confederation marks the Confederation Identifier"
    );

    // Inside the confederation: a ConfederationExternal session with
    // 64513. The marking stays the local Member-AS.
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_u32(1));
    cfg.confederation = Some(confed);
    cfg.otc_role = crate::role::OtcRole::Provider;
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    let wire = peer.drain_outgoing();
    let update = decode_first_update(&wire);
    assert_eq!(
        update.attributes.otc(),
        Some(crate::role::otc::Otc(64512)),
        "the member-to-member marking keeps the local Member-AS"
    );
}

// ---------------------------------------------------------------------------
// Egress non-transitive attributes (RFC 4271 section 5, RFC 4456 section 5) and
// well-known communities (RFC 1997 section 2).

/// A route carrying the full non-transitive set - a peer-learned MED,
/// ORIGINATOR_ID and CLUSTER_LIST - for the egress strip tests.
fn non_transitive_route(origin: u32) -> Route {
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, origin);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::MultiExitDisc,
        crate::path::Med(50).encode().to_vec(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::OriginatorId,
        crate::path::OriginatorId::from_v4([10, 0, 0, 9])
            .encode()
            .to_vec(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::ClusterList,
        crate::path::ClusterList(vec![RouterId::from_v4([10, 0, 0, 8])]).encode(),
    ));
    route.attributes = attrs.into();
    route
}

/// RFC 4271 section 5: optional non-transitive attributes cross no AS boundary.
/// `strip_non_transitive_egress` - which the egress pipeline runs before
/// the export policy - drops a peer-learned MED and the reflection
/// attributes, and the UPDATE toward the eBGP peer carries none of them.
#[test]
fn ebgp_egress_strips_med_and_reflection_attributes() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let mut route = non_transitive_route(0);
    peer.strip_non_transitive_egress(&mut route);
    let stripped: PathAttributes = route.attributes.clone().into();
    assert_eq!(stripped.med(), None, "the strip removes the MED");
    assert_eq!(stripped.originator_id(), None);
    assert!(!stripped.has_cluster_list());

    assert!(peer.advertise(&route));
    let update = decode_first_update(&peer.drain_outgoing());
    assert_eq!(update.attributes.med(), None, "MED must not cross to eBGP");
    assert_eq!(
        update.attributes.originator_id(),
        None,
        "ORIGINATOR_ID must not cross to eBGP"
    );
    assert!(
        !update.attributes.has_cluster_list(),
        "CLUSTER_LIST must not cross to eBGP"
    );
}

/// The same attributes ride the iBGP egress untouched: MED and the
/// reflection attributes stay inside the member-AS (RFC 4456 section 5 - the
/// attributes are meaningful within the local AS only, but never cross
/// it).
#[test]
fn ibgp_egress_keeps_med_and_reflection_attributes() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let mut route = non_transitive_route(0);
    peer.strip_non_transitive_egress(&mut route);
    let kept: PathAttributes = route.attributes.clone().into();
    assert_eq!(kept.med(), Some(crate::path::Med(50)));
    assert!(kept.originator_id().is_some());
    assert!(kept.has_cluster_list());

    assert!(peer.advertise(&route));
    let update = decode_first_update(&peer.drain_outgoing());
    assert_eq!(update.attributes.med(), Some(crate::path::Med(50)));
    assert!(update.attributes.originator_id().is_some());
    assert!(update.attributes.has_cluster_list());
}

/// RFC 5065 section 5.2: the MED restriction is lifted inside the
/// confederation, while the reflection attributes stay within the
/// member-AS - a confederation-external peer keeps the MED but loses
/// ORIGINATOR_ID and CLUSTER_LIST.
#[test]
fn confederation_external_keeps_med_strips_reflection_attributes() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.confederation = Some(ConfederationConfig::new(vec![64512, 64513, 64514]));
    let mut peer = established_peer(cfg);
    let mut route = non_transitive_route(0);
    peer.strip_non_transitive_egress(&mut route);
    let attrs: PathAttributes = route.attributes.clone().into();
    assert_eq!(attrs.med(), Some(crate::path::Med(50)));
    assert_eq!(attrs.originator_id(), None);
    assert!(!attrs.has_cluster_list());

    assert!(peer.advertise(&route));
    let update = decode_first_update(&peer.drain_outgoing());
    assert_eq!(update.attributes.med(), Some(crate::path::Med(50)));
    assert_eq!(update.attributes.originator_id(), None);
    assert!(!update.attributes.has_cluster_list());
}

/// A route-server client is transparent for the MED (RFC 7947 section 2.5 - the
/// RS forwards the client's own value, as BIRD's `bgp_update_attrs`
/// does for `rs client`), while the reflection attributes still stay
/// within the member-AS.
#[test]
fn route_server_client_keeps_med_but_not_reflection_attributes() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.route_server = crate::role::RouteServerConfig::new_client();
    let peer = established_peer(cfg);
    let mut route = non_transitive_route(0);
    peer.strip_non_transitive_egress(&mut route);
    let attrs: PathAttributes = route.attributes.clone().into();
    assert_eq!(attrs.med(), Some(crate::path::Med(50)));
    assert_eq!(attrs.originator_id(), None);
    assert!(!attrs.has_cluster_list());
}

/// A locally originated MED is this speaker's own value (RFC 4271 section 5.1.4
/// -- the MED the local policy or redistribute metric produced), not a
/// neighbour's; the strip keeps it toward the eBGP peer, matching FRR's
/// `from != peer_self` arm.
#[test]
fn locally_originated_med_survives_the_egress_strip() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let peer = established_peer(cfg);
    let mut route = non_transitive_route(2);
    peer.strip_non_transitive_egress(&mut route);
    let attrs: PathAttributes = route.attributes.clone().into();
    assert_eq!(attrs.med(), Some(crate::path::Med(50)));
    // The reflection attributes of a locally originated route still
    // leave the member-AS: they carry a neighbouring speaker's
    // reflection state, which the local speaker never takes part in.
    assert_eq!(attrs.originator_id(), None);
    assert!(!attrs.has_cluster_list());
}

/// A route carrying an AIGP attribute (RFC 7311 section 3 - optional
/// non-transitive, the accumulated IGP metric) alongside the MED set.
fn aigp_route(origin: u32) -> Route {
    let mut route = non_transitive_route(origin);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true),
        AttrType::Aigp,
        crate::path::Aigp::from_metric(1_000).encode().to_vec(),
    ));
    route.attributes = attrs.into();
    route
}

/// RFC 7311 section 3.3: the AIGP attribute MUST NOT be sent on an eBGP
/// session - AIGP_SESSION defaults to disabled on every plain eBGP
/// session and there is no per-session knob to re-enable it (FRR's
/// `AIGP_TRANSMIT_ALLOWED` without `neighbor X aigp` strips the same
/// way). The egress strip drops it toward the eBGP peer whether the
/// route is peer-learned or locally originated, and the UPDATE that
/// reaches the wire carries none of it.
#[test]
fn ebgp_egress_strips_aigp() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    for origin in [0, 2] {
        let mut route = aigp_route(origin);
        peer.strip_non_transitive_egress(&mut route);
        let attrs: PathAttributes = route.attributes.clone().into();
        assert!(
            !attrs.has_aigp(),
            "the strip removes the AIGP (origin {origin})"
        );
        assert!(peer.advertise(&route));
        let update = decode_first_update(&peer.drain_outgoing());
        assert!(
            !update.attributes.has_aigp(),
            "AIGP must not cross to eBGP (origin {origin})"
        );
    }
}

/// The same attribute rides the iBGP and confederation egress
/// untouched: RFC 7311 section 3.3 defaults AIGP_SESSION to enabled on iBGP
/// sessions and on eBGP sessions between members of the same
/// confederation, so the metric keeps accumulating inside the
/// administrative domain.
#[test]
fn internal_and_confederation_egress_keep_aigp() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    let peer = established_peer(cfg);
    let mut route = aigp_route(0);
    peer.strip_non_transitive_egress(&mut route);
    let attrs: PathAttributes = route.attributes.clone().into();
    assert!(attrs.has_aigp());

    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.confederation = Some(ConfederationConfig::new(vec![64512, 64513, 64514]));
    let peer = established_peer(cfg);
    let mut route = aigp_route(0);
    peer.strip_non_transitive_egress(&mut route);
    let attrs: PathAttributes = route.attributes.clone().into();
    assert!(attrs.has_aigp());
}

/// A route carrying a mixed EXTENDED_COMMUNITIES set: one transitive
/// two-octet-AS route target, one non-transitive route target and one
/// transitive route origin (RFC 4360 section 2 bit 7 carries the
/// transitivity).
fn ext_community_route() -> Route {
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    let set = vec![
        crate::path::communities::ExtendedCommunity::two_octet_as(0x00, 0x02, 65000, 100),
        crate::path::communities::ExtendedCommunity::two_octet_as(0x40, 0x02, 65000, 101),
        crate::path::communities::ExtendedCommunity::two_octet_as(0x00, 0x03, 65000, 102),
    ];
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::ExtendedCommunities,
        crate::path::communities::ExtendedCommunity::encode_set(&set),
    ));
    route.attributes = attrs.into();
    route
}

/// A route's EXTENDED_COMMUNITIES entries, read through the typed
/// view.
fn ext_communities_of(route: &Route) -> Vec<crate::path::communities::ExtendedCommunity> {
    let attrs: PathAttributes = route.attributes.clone().into();
    attrs.extended_communities()
}

/// RFC 4360 section 6: a non-transitive extended community is removed before
/// the route crosses the AS boundary - the egress strip filters the
/// attribute's entries, keeping the transitive ones, exactly as
/// BIRD's `ec_set_del_nontrans` does for non-interior sessions and
/// FRR's `ecommunity_strip_non_transitive` does for every eBGP peer.
#[test]
fn ebgp_egress_strips_non_transitive_ext_communities() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let mut route = ext_community_route();
    peer.strip_non_transitive_egress(&mut route);
    let kept = ext_communities_of(&route);
    assert_eq!(
        kept,
        vec![
            crate::path::communities::ExtendedCommunity::two_octet_as(0x00, 0x02, 65000, 100),
            crate::path::communities::ExtendedCommunity::two_octet_as(0x00, 0x03, 65000, 102),
        ],
        "only the transitive entries survive the eBGP egress"
    );

    assert!(peer.advertise(&route));
    let update = decode_first_update(&peer.drain_outgoing());
    assert_eq!(
        update.attributes.extended_communities(),
        kept,
        "the UPDATE carries only the transitive entries"
    );
}

/// A set whose every entry is non-transitive drops the whole
/// attribute at the AS boundary rather than sending an empty one.
#[test]
fn ebgp_egress_drops_an_all_non_transitive_ext_community_set() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    let set = vec![
        crate::path::communities::ExtendedCommunity::two_octet_as(0x40, 0x02, 65000, 100),
        crate::path::communities::ExtendedCommunity::ipv4(0x41, 0x02, [10, 0, 0, 1], 7),
    ];
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::ExtendedCommunities,
        crate::path::communities::ExtendedCommunity::encode_set(&set),
    ));
    route.attributes = attrs.into();

    peer.strip_non_transitive_egress(&mut route);
    assert!(
        route
            .attributes
            .get(lr_core::attr::AttrTag(
                AttrType::ExtendedCommunities.to_u8()
            ))
            .is_none(),
        "an all-non-transitive set drops the attribute entirely"
    );

    assert!(peer.advertise(&route));
    let update = decode_first_update(&peer.drain_outgoing());
    assert!(update.attributes.extended_communities().is_empty());
}

/// RFC 4360 section 6: the strip spares the confederation boundary - an
/// iBGP or confederation-internal peer keeps the non-transitive
/// entries (they are meaningful inside the member-AS).
#[test]
fn ibgp_egress_keeps_non_transitive_ext_communities() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let mut route = ext_community_route();
    peer.strip_non_transitive_egress(&mut route);
    let kept = ext_communities_of(&route);
    assert_eq!(kept.len(), 3, "nothing is stripped toward iBGP");

    assert!(peer.advertise(&route));
    let update = decode_first_update(&peer.drain_outgoing());
    assert_eq!(update.attributes.extended_communities(), kept);
}

/// A route carrying the given community.
fn community_route(c: Community) -> Route {
    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    let mut attrs: PathAttributes = route.attributes.clone().into();
    attrs.insert_community(c);
    route.attributes = attrs.into();
    route
}

fn confed_peer_config(local: u32, peer_as: u32) -> PeerConfig {
    let mut cfg = PeerConfig::new(Asn(local), Asn(peer_as), RouterId::from_v4([10, 0, 0, 1]));
    cfg.confederation = Some(ConfederationConfig::new(vec![64512, 64513, 64514]));
    cfg
}

/// RFC 1997 section 2: NO_ADVERTISE withholds the route from every peer - the
/// community never leaves the local speaker.
#[test]
fn no_advertise_withholds_the_route_from_every_peer() {
    let route = community_route(Community::NO_ADVERTISE);
    for cfg in [
        PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1])),
        PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1])),
        confed_peer_config(64512, 64513),
    ] {
        let mut peer = established_peer(cfg);
        assert!(
            !peer.advertise(&route),
            "NO_ADVERTISE must withhold the route"
        );
        assert!(peer.drain_outgoing().is_empty());
    }
}

/// RFC 1997 section 2: NO_EXPORT confines the route to the local
/// confederation - an eBGP peer (or route-server client) never sees it,
/// while confederation and iBGP peers do.
#[test]
fn no_export_withholds_the_route_outside_the_confederation() {
    let route = community_route(Community::NO_EXPORT);
    // Plain eBGP peer: withheld.
    let mut ebgp = established_peer(PeerConfig::new(
        Asn(64512),
        Asn(200),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    assert!(!ebgp.advertise(&route));
    assert!(ebgp.drain_outgoing().is_empty());

    // Route-server client: withheld - the client is outside the local
    // confederation.
    let mut rs_cfg = PeerConfig::new(Asn(64512), Asn(200), RouterId::from_v4([10, 0, 0, 1]));
    rs_cfg.route_server = crate::role::RouteServerConfig::new_client();
    let mut rs = established_peer(rs_cfg);
    assert!(!rs.advertise(&route));

    // Confederation peer (internal and external): advertised.
    for cfg in [
        confed_peer_config(64512, 64513),
        PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1])),
    ] {
        let mut peer = established_peer(cfg);
        assert!(peer.advertise(&route));
        assert!(!peer.drain_outgoing().is_empty());
    }
}

/// RFC 1997 section 2: NO_EXPORT_SUBCONFED confines the route to the local
/// member-AS - an eBGP peer and a confederation-external peer never see
/// it, while member-AS (iBGP / confed-internal) peers do.
#[test]
fn no_export_subconfed_withholds_the_route_outside_the_member_as() {
    let route = community_route(Community::NO_EXPORT_SUBCONFED);
    for cfg in [
        PeerConfig::new(Asn(64512), Asn(200), RouterId::from_v4([10, 0, 0, 1])),
        confed_peer_config(64512, 64513),
    ] {
        let mut peer = established_peer(cfg);
        assert!(
            !peer.advertise(&route),
            "NO_EXPORT_SUBCONFED must withhold the route outside the member-AS"
        );
        assert!(peer.drain_outgoing().is_empty());
    }
    // Confederation-internal (same member-AS): advertised.
    let mut internal_cfg =
        PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    internal_cfg.confederation = Some(ConfederationConfig::new(vec![64512, 64513, 64514]));
    let mut internal = established_peer(internal_cfg);
    assert!(internal.advertise(&route));
    assert!(!internal.drain_outgoing().is_empty());
}

/// The community gates and the strip agree with the choke point:
/// `community_egress_permits` answers exactly what `advertise` enforces.
#[test]
fn community_egress_permits_matches_the_advertise_gate() {
    let no_export = community_route(Community::NO_EXPORT);
    let no_export_subconfed = community_route(Community::NO_EXPORT_SUBCONFED);
    let no_advertise = community_route(Community::NO_ADVERTISE);

    // Plain eBGP: all three communities gate.
    let ebgp = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(200),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    assert!(!ebgp.community_egress_permits(&no_export));
    assert!(!ebgp.community_egress_permits(&no_export_subconfed));
    assert!(!ebgp.community_egress_permits(&no_advertise));

    // Confederation-external: NO_EXPORT passes, NO_EXPORT_SUBCONFED gates.
    let confed = BgpPeer::new(confed_peer_config(64512, 64513));
    assert!(confed.community_egress_permits(&no_export));
    assert!(!confed.community_egress_permits(&no_export_subconfed));

    // iBGP: both communities pass (the route never leaves the AS).
    let ibgp = BgpPeer::new(PeerConfig::new(
        Asn(64512),
        Asn(64512),
        RouterId::from_v4([10, 0, 0, 1]),
    ));
    assert!(ibgp.community_egress_permits(&no_export));
    assert!(ibgp.community_egress_permits(&no_export_subconfed));
}

// ===== FRR `neighbor X next-hop-self [force]` / BIRD `next hop self` =====

/// The default policy: an iBGP neighbor keeps the received NEXT_HOP
/// (RFC 4271 section 10) - the control the next_hop_self tests below flip.
#[test]
fn ibgp_default_policy_preserves_the_received_next_hop() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.local_address = Some(IpAddr::V4([192, 0, 2, 1]));
    let mut peer = established_peer(cfg);
    // proto 0: eBGP-learned route; iBGP egress preserves NEXT_HOP.
    let route = bgp_route(&[64500], [192, 0, 2, 9], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => {
            assert_eq!(
                u.attributes.next_hop().map(|n| n.to_ip()),
                Some(IpAddr::V4([192, 0, 2, 9])),
                "Role policy preserves the eBGP gateway toward iBGP"
            );
        }
        _ => panic!("UPDATE did not decode"),
    }
}

/// FRR `neighbor X next-hop-self` / BIRD `next hop self`: an iBGP
/// neighbor receiving an eBGP-learned route gets our own address as
/// NEXT_HOP, so the IGP does not have to carry the eBGP gateway.
#[test]
fn next_hop_self_rewrites_ebgp_learned_route_to_ibgp_peer() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.local_address = Some(IpAddr::V4([192, 0, 2, 1]));
    cfg.next_hop_policy = crate::peer::NextHopPolicy::SelfAddress;
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 9], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => {
            assert_eq!(
                u.attributes.next_hop().map(|n| n.to_ip()),
                Some(IpAddr::V4([192, 0, 2, 1])),
                "next_hop_self rewrites the eBGP-learned route to our address"
            );
        }
        _ => panic!("UPDATE did not decode"),
    }
}

/// FRR's plain `next-hop-self` keeps the originator's NEXT_HOP for a
/// reflected route (`ibgp_to_ibgp`): an RR client receiving an
/// iBGP-learned route keeps that route's NEXT_HOP.
#[test]
fn next_hop_self_preserves_a_reflected_route() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.local_address = Some(IpAddr::V4([192, 0, 2, 1]));
    cfg.route_reflector_client = true;
    cfg.route_reflector.enabled = true;
    cfg.next_hop_policy = crate::peer::NextHopPolicy::SelfAddress;
    let mut peer = established_peer(cfg);
    // proto 1: iBGP-learned; the RR-client reflection rule admits it.
    let route = bgp_route(&[64500], [192, 0, 2, 9], [203, 0, 113, 0], 24, 1);
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => {
            assert_eq!(
                u.attributes.next_hop().map(|n| n.to_ip()),
                Some(IpAddr::V4([192, 0, 2, 9])),
                "plain next_hop_self keeps the reflected route's next hop (FRR ibgp_to_ibgp)"
            );
        }
        _ => panic!("UPDATE did not decode"),
    }
}

/// FRR `neighbor X next-hop-self force`: the reflection exception is
/// lifted - even an iBGP-learned route is re-pointed at our address.
#[test]
fn next_hop_self_force_rewrites_a_reflected_route() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.local_address = Some(IpAddr::V4([192, 0, 2, 1]));
    cfg.route_reflector_client = true;
    cfg.route_reflector.enabled = true;
    cfg.next_hop_policy = crate::peer::NextHopPolicy::Force;
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 9], [203, 0, 113, 0], 24, 1);
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => {
            assert_eq!(
                u.attributes.next_hop().map(|n| n.to_ip()),
                Some(IpAddr::V4([192, 0, 2, 1])),
                "force rewrites even the reflected route's next hop"
            );
        }
        _ => panic!("UPDATE did not decode"),
    }
}

/// BIRD `next hop keep` / FRR `neighbor X attribute-unchanged
/// next-hop`: even an eBGP neighbor keeps the received NEXT_HOP (the
/// route-server / third-party next-hop posture).
#[test]
fn next_hop_preserve_keeps_the_received_next_hop_toward_ebgp() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.local_address = Some(IpAddr::V4([192, 0, 2, 1]));
    cfg.next_hop_policy = crate::peer::NextHopPolicy::Preserve;
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 9], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => {
            assert_eq!(
                u.attributes.next_hop().map(|n| n.to_ip()),
                Some(IpAddr::V4([192, 0, 2, 9])),
                "preserve keeps the received next hop even toward eBGP"
            );
        }
        _ => panic!("UPDATE did not decode"),
    }
}

/// A locally originated route with no NEXT_HOP still gets ours
/// synthesized under every policy (RFC 4271 section 6.3: the UPDATE without
/// the attribute is discarded by the peer) - preserve narrows the
/// rewrite, not the mandatory attribute.
#[test]
fn locally_originated_route_keeps_its_synthesized_next_hop_under_preserve() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.local_address = Some(IpAddr::V4([192, 0, 2, 1]));
    cfg.next_hop_policy = crate::peer::NextHopPolicy::Preserve;
    let mut peer = established_peer(cfg);
    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath::from_sequence([]).encode_4(),
    ));
    let route = Route {
        key: RouteKey::new(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
        ),
        origin: RouteOrigin { proto: 2, peer: 0 },
        protocol: Protocol::Bgp,
        preference: Preference::new(20, 0),
        next_hop: None,
        attributes: attrs.into(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };
    assert!(peer.advertise(&route));
    let bytes = peer.drain_outgoing();
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => {
            assert_eq!(
                u.attributes.next_hop().map(|n| n.to_ip()),
                Some(IpAddr::V4([192, 0, 2, 1])),
                "the mandatory NEXT_HOP attribute is still synthesized"
            );
        }
        _ => panic!("UPDATE did not decode"),
    }
}

// ---------------------------------------------------------------------------
// RFC 4271 section 4.3 NLRI coalescing - `advertise_batch_with_originator`
// ---------------------------------------------------------------------------

/// Decode every complete frame in `bytes` (UPDATEs and any other
/// message) for the batch tests below, with the given inbound Add-Path
/// families so RFC 7911 framing parses.
fn decode_all(bytes: &[u8]) -> Vec<BgpMessage> {
    decode_all_add_path(bytes, &[])
}

fn decode_all_add_path(bytes: &[u8], rx_add_path: &[NlriFamily]) -> Vec<BgpMessage> {
    let mut dec = crate::codec::BgpCodec::new();
    if !rx_add_path.is_empty() {
        dec.set_add_path(vec![], rx_add_path.to_vec());
    }
    let mut r = lr_core::buf::ReadBuf::new(bytes);
    let mut out = Vec::new();
    while let Ok(Some(msg)) = dec.decode(&mut r) {
        out.push(msg);
    }
    out
}

/// The updates among a decoded frame stream.
fn updates_only(msgs: &[BgpMessage]) -> Vec<&Update> {
    msgs.iter()
        .filter_map(|m| match m {
            BgpMessage::Update(u) => Some(u),
            _ => None,
        })
        .collect()
}

/// Routes whose egress attributes are identical share one UPDATE:
/// the wire shape RFC 4271 section 4.3 defines for the NLRI field ("a list
/// of prefixes ... with the same path attributes") and both FRR and
/// BIRD emit for a table dump.
#[test]
fn batch_packs_attribute_sharing_routes_into_one_update() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let routes: Vec<Route> = (0..3)
        .map(|i| bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113 + i as u8, 0], 24, 0))
        .collect();

    let announced = peer.advertise_batch_with_originator(&routes, |_| (None, false));
    assert_eq!(announced, vec![0, 1, 2]);
    let msgs = decode_all(&peer.drain_outgoing());
    let updates = updates_only(&msgs);
    assert_eq!(updates.len(), 1, "three routes, one shared UPDATE");
    assert_eq!(updates[0].nlri.len(), 3);
    // One message on the wire: the count the receiver's `update_sent`
    // statistic reports.
    assert_eq!(peer.message_stats().update_sent, 1);
    // Every prefix of the batch reached the wire, in batch order.
    let prefixes: Vec<Prefix> = updates[0].nlri.iter().map(|n| n.prefix).collect();
    assert_eq!(
        prefixes,
        (0..3)
            .map(|i| Prefix::new_v4([203, 0, 113 + i as u8, 0], 24))
            .collect::<Vec<_>>()
    );
}

/// Attribute differences must not leak into one shared UPDATE: each
/// distinct attribute section keeps its own message.
#[test]
fn batch_splits_updates_on_attribute_differences() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let routes = vec![
        bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0),
        bgp_route(&[64500, 64501], [192, 0, 2, 1], [203, 0, 113, 1], 24, 0),
    ];

    let announced = peer.advertise_batch_with_originator(&routes, |_| (None, false));
    assert_eq!(announced, vec![0, 1]);
    let msgs = decode_all(&peer.drain_outgoing());
    let updates = updates_only(&msgs);
    assert_eq!(updates.len(), 2);
    assert_eq!(updates[0].nlri.len(), 1);
    assert_eq!(updates[1].nlri.len(), 1);
    // Each UPDATE still carries its own AS_PATH: the group split
    // preserved the wire content.
    let len = |u: &Update| u.attributes.as_path_wire(true).unwrap().encode_4().len();
    assert_ne!(len(updates[0]), len(updates[1]));
}

/// The packer fills each shared UPDATE up to the negotiated message
/// ceiling (RFC 4271 section 4.1 4096 octets) before opening the next one,
/// and no prefix is lost across the split.
#[test]
fn batch_respects_the_message_ceiling() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    // 3000 /24 routes: each NLRI is 4 octets on the wire, so a single
    // 4096-octet message cannot hold them all behind the shared
    // attribute section.
    let routes: Vec<Route> = (0..3000)
        .map(|_| bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0))
        .enumerate()
        .map(|(i, mut r)| {
            r.key = RouteKey::new(
                Prefix::new_v4([203, 0, 113, 0], 24),
                NlriFamily::IPV4_UNICAST,
            );
            // distinct prefixes via the path-agnostic host octet
            r.key.prefix = Prefix::new_v4([(i >> 16) as u8, (i >> 8) as u8, i as u8, 0], 24);
            r
        })
        .collect();

    let announced = peer.advertise_batch_with_originator(&routes, |_| (None, false));
    assert_eq!(announced.len(), routes.len());
    let bytes = peer.drain_outgoing();
    // The decoder enforces the ceiling per frame - a packed message
    // above 4096 would fail to decode.
    let msgs = decode_all(&bytes);
    let updates = updates_only(&msgs);
    assert!(updates.len() > 1, "the batch must split across messages");
    let total: usize = updates.iter().map(|u| u.nlri.len()).sum();
    assert_eq!(total, routes.len());
}

/// RFC 7911: with Add-Path negotiated every NLRI entry carries its own
/// path identifier - packing routes with distinct identifiers into one
/// UPDATE must keep them distinct on the wire.
#[test]
fn batch_keeps_addpath_identifiers_per_nlri() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.add_path = true;
    let mut dummy = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 9, 9, 9]));
    dummy.add_path = true;
    let mut peer = established_peer_with_dummy(cfg, dummy);
    let routes: Vec<Route> = (1..=3)
        .map(|id: u32| {
            let mut r = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
            r.key.prefix = Prefix::new_v4([203, 0, 113 + id as u8, 0], 24);
            r.path_id = id;
            r
        })
        .collect();

    let announced = peer.advertise_batch_with_originator(&routes, |_| (None, false));
    assert_eq!(announced, vec![0, 1, 2]);
    let msgs = decode_all_add_path(&peer.drain_outgoing(), &[NlriFamily::IPV4_UNICAST]);
    let updates = updates_only(&msgs);
    assert_eq!(updates.len(), 1);
    let ids: Vec<u32> = updates[0].nlri.iter().map(|n| n.path_id).collect();
    assert_eq!(ids, vec![1, 2, 3]);
}

/// MP_REACH families pack the same way: one attribute, many NLRI
/// entries (RFC 4760 section 3).
#[test]
fn batch_packs_mp_families_into_one_mp_reach() {
    let family = NlriFamily::IPV6_UNICAST;
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.mp_families = vec![family];
    let mut dummy = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 9, 9, 9]));
    dummy.mp_families = vec![family];
    let mut peer = established_peer_with_dummy(cfg, dummy);

    let routes: Vec<Route> = (1..=3)
        .map(|i| {
            let mut r = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
            r.key = RouteKey::new(format!("2001:db8:{i:x}::/48").parse().unwrap(), family);
            r.next_hop = Some(IpAddr::V6([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]));
            r
        })
        .collect();

    let announced = peer.advertise_batch_with_originator(&routes, |_| (None, false));
    assert_eq!(announced, vec![0, 1, 2]);
    let msgs = decode_all(&peer.drain_outgoing());
    let updates = updates_only(&msgs);
    assert_eq!(updates.len(), 1, "three MP routes, one shared UPDATE");
    let reach = MpReach::decode(
        &updates[0]
            .attributes
            .get(AttrType::MpReachNlri)
            .unwrap()
            .value,
    )
    .expect("MP_REACH decodes");
    assert_eq!(reach.family, family);
    assert_eq!(reach.nlri.len(), 3);
}

/// A gated route is absent from the announced indices and from the
/// wire: the batch must not announce what the per-route path would
/// withhold (here: NO_ADVERTISE, RFC 1997 section 2).
#[test]
fn batch_skips_gated_routes_in_the_announced_indices() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let mut gated = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 1], 24, 0);
    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::Communities,
        Community::NO_ADVERTISE.0.to_be_bytes().to_vec(),
    ));
    gated.attributes = attrs.into();
    gated.next_hop = None;
    gated.attributes = {
        // keep ORIGIN/AS_PATH/NEXT_HOP of the base route, add the
        // well-known community
        let mut base = PathAttributes::from(gated.attributes.clone());
        base.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true).set_transitive(true),
            AttrType::Communities,
            Community::NO_ADVERTISE.0.to_be_bytes().to_vec(),
        ));
        base.into()
    };
    let routes = vec![
        bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0),
        gated,
        bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 115, 0], 24, 0),
    ];

    let announced = peer.advertise_batch_with_originator(&routes, |_| (None, false));
    assert_eq!(announced, vec![0, 2], "the NO_ADVERTISE route is withheld");
    let msgs = decode_all(&peer.drain_outgoing());
    let updates = updates_only(&msgs);
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].nlri.len(), 2);
    assert_eq!(
        updates[0].nlri[0].prefix,
        Prefix::new_v4([203, 0, 113, 0], 24)
    );
    assert_eq!(
        updates[0].nlri[1].prefix,
        Prefix::new_v4([203, 0, 115, 0], 24)
    );
}

/// The packed stream carries exactly the wire content the per-route
/// calls produce - the same attribute sections and the same prefix
/// multiset, message framing aside.
#[test]
fn batch_matches_per_route_wire_content() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut batch_peer = established_peer(cfg.clone());
    let mut per_route_peer = established_peer(cfg);

    let routes: Vec<Route> = (0..12)
        .map(|i| bgp_route(&[64500 + i % 3], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0))
        .enumerate()
        .map(|(i, mut r)| {
            r.key.prefix = Prefix::new_v4([(i >> 16) as u8, (i >> 8) as u8, i as u8, 0], 24);
            r
        })
        .collect();

    let announced = batch_peer.advertise_batch_with_originator(&routes, |_| (None, false));
    assert_eq!(announced.len(), routes.len());
    for route in &routes {
        assert!(per_route_peer.advertise(route));
    }

    let packed_msgs = decode_all(&batch_peer.drain_outgoing());
    let loose_msgs = decode_all(&per_route_peer.drain_outgoing());
    let packed = updates_only(&packed_msgs);
    let loose = updates_only(&loose_msgs);
    let flatten = |ups: Vec<&Update>| -> Vec<(Vec<u8>, Prefix)> {
        ups.iter()
            .flat_map(|u| {
                let section = crate::codec::encode_attr_section(&u.attributes);
                u.nlri.iter().map(move |n| (section.clone(), n.prefix))
            })
            .collect()
    };
    let mut packed_pairs = flatten(packed);
    let mut loose_pairs = flatten(loose);
    packed_pairs.sort();
    loose_pairs.sort();
    assert_eq!(packed_pairs, loose_pairs);
}

/// The MP form's ceiling math must include the MP_REACH attribute's own
/// header and fixed value prefix: an underestimate packs a message the
/// codec refuses (RFC 4271 section 4.1), and the group's routes would be
/// silently withheld. Enough /64 IPv6 routes to cross the 4096-octet
/// boundary prove the split happens while every NLRI still arrives.
#[test]
fn batch_respects_the_message_ceiling_for_mp_families() {
    let family = NlriFamily::IPV6_UNICAST;
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.mp_families = vec![family];
    let mut dummy = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 9, 9, 9]));
    dummy.mp_families = vec![family];
    let mut peer = established_peer_with_dummy(cfg, dummy);

    // A /48 NLRI is 7 octets on the wire; 700 of them cannot fit one
    // 4096-octet message behind the shared attributes, and the
    // MP_REACH overhead the ceiling math must account for is what
    // keeps each packed message decodable.
    let routes: Vec<Route> = (1..=700u16)
        .map(|i| {
            let mut r = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
            r.key = RouteKey::new(format!("2001:db8:{i:x}::/48").parse().unwrap(), family);
            r.next_hop = Some(IpAddr::V6([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]));
            r
        })
        .collect();

    let announced = peer.advertise_batch_with_originator(&routes, |_| (None, false));
    assert_eq!(announced.len(), routes.len());
    // Every frame must decode under the 4096-octet ceiling - a
    // refusal above it would show up as missing announcements.
    let msgs = decode_all(&peer.drain_outgoing());
    let updates = updates_only(&msgs);
    assert!(updates.len() > 1, "the MP batch must split across messages");
    let total: usize = updates
        .iter()
        .map(|u| {
            MpReach::decode(&u.attributes.get(AttrType::MpReachNlri).unwrap().value)
                .expect("MP_REACH decodes")
                .nlri
                .len()
        })
        .sum();
    assert_eq!(total, routes.len());
}
// quick probe appended as a temporary test

/// RFC 8277 labelled unicast packs the same way: routes whose egress
/// attributes and label stack are identical share one UPDATE's
/// MP_REACH, and a different stack keeps its own message (the stack is
/// part of every NLRI entry, so mixed stacks cannot share).
#[cfg(feature = "labeled_unicast")]
#[test]
fn batch_packs_labelled_unicast_by_label_stack() {
    let family = NlriFamily::IPV4_LABELED_UNICAST;
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.mp_families = vec![NlriFamily::IPV4_UNICAST, family];
    let mut dummy = PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 9, 9, 9]));
    dummy.mp_families = cfg.mp_families.clone();
    let mut peer = established_peer_with_dummy(cfg, dummy);

    let route = |i: u8, label: u32| {
        let mut r = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113 + i, 0], 24, 0);
        r.key = RouteKey::new(Prefix::new_v4([203, 0, 113 + i, 0], 24), family);
        let mut attrs = PathAttributes::from(r.attributes.clone());
        attrs.set_label_stack(&lr_mpls::LabelStack::from_values([label]));
        r.attributes = attrs.into();
        r
    };
    // Three routes on one label share a message; the fourth rides its
    // own label and therefore its own UPDATE.
    let routes = vec![route(0, 100), route(1, 100), route(2, 100), route(3, 200)];

    let announced = peer.advertise_batch_with_originator(&routes, |_| (None, false));
    assert_eq!(announced, vec![0, 1, 2, 3]);
    let msgs = decode_all(&peer.drain_outgoing());
    let updates = updates_only(&msgs);
    assert_eq!(updates.len(), 2);
    let entries = |u: &Update| {
        let value = &u.attributes.get(AttrType::MpReachNlri).unwrap().value;
        crate::path::decode_labeled_mp_reach(value, false)
            .expect("labelled MP_REACH decodes")
            .2
    };
    assert_eq!(entries(updates[0]).len(), 3);
    assert_eq!(entries(updates[1]).len(), 1);
}
