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
    assert!(!peer.advertise(&route)); // origin.proto == 1 → iBGP-learned
    assert!(peer.drain_outgoing().is_empty());
}

/// iBGP egress of a locally originated route with no next-hop must
/// synthesize NEXT_HOP from the local address: an UPDATE without
/// the attribute is discarded by the peer (RFC 4271 §6.3, §5.1.3).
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
/// succeeds and carries ORIGINATOR_ID + CLUSTER_LIST. Per RFC 4456 §3,
/// the reflection attributes are stamped only when *both* flags are
/// set — the per-peer `route_reflector_client` flag and the
/// per-speaker `route_reflector.enabled` flag — so the cluster-id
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
/// Identifier. Per RFC 4456 §8 the ORIGINATOR_ID carries "the BGP
/// Identifier of the originator of the route in the local AS" — i.e.
/// the source router that originated the route into iBGP, NOT the
/// route reflector's own identifier.
#[test]
fn rr_reflection_stamps_supplied_originator_bgp_id() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 254]));
    cfg.route_reflector_client = true;
    cfg.route_reflector.enabled = true;
    let mut peer = established_peer(cfg);
    // iBGP-learned route (origin.proto == 1) — the source peer's BGP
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
/// the backwards-compatibility shim — the historical callers that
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
/// verbatim. RFC 4456 §8: "A BGP speaker SHOULD NOT create an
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
    // Supply a different BGP Identifier as the candidate — the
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
        "existing ORIGINATOR_ID preserved verbatim (RFC 4456 §8)"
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
/// per-peer `route_reflector_client` flag. RFC 4456 §3 makes reflection
/// a per-speaker behavior — a speaker that is itself not a reflector
/// never reflects, even toward a peer merely marked
/// `route_reflector_client = true`: the old gate keyed only on the
/// target's flag, so a non-RR speaker forwarded iBGP routes to the
/// mislabelled peer AND (because the stamp gate required `enabled`)
/// without the ORIGINATOR_ID / CLUSTER_LIST loop-detection attributes.
/// With `enabled = false` the iBGP split-horizon rule (RFC 4271 §10)
/// applies in full and nothing is sent at all.
#[test]
fn rr_reflection_suppressed_when_route_reflector_disabled() {
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]));
    cfg.route_reflector_client = true;
    // `cfg.route_reflector.enabled` stays at its `Default::default()`
    // value of `false` — the speaker is not configured as a reflector.
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 1);
    assert!(
        !peer.advertise(&route),
        "a non-reflector must honour iBGP split-horizon even toward a peer flagged rr_client"
    );
}

/// RFC 4456 §6 rule 2: "A route from a Client peer: Reflect to all the
/// Non-Client peers and also to the Client peers." A route learned
/// from an RR client must reach the non-client iBGP peers too — the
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
            // §8: the reflected UPDATE carries the loop-detection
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

/// RFC 4456 §6 rule 1: a route from a NON-client iBGP peer reflects to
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
        "a non-client origin must not reach a non-client peer (RFC 4456 §6 rule 1)"
    );
}

/// An eBGP-learned or locally-originated route to a NON-client iBGP
/// peer is a plain advertisement, not a reflection: no
/// ORIGINATOR_ID / CLUSTER_LIST stamps (RFC 4456 §8 stamps ride only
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
/// LOCAL_PREF is well-known discretionary → 0x40; ORIGINATOR_ID and
/// CLUSTER_LIST are optional non-transitive → 0x80.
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
/// NLRI) per RFC 4724 §4.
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

/// RFC 9494 §4.3: an LLGR_STALE route is not advertised to a neighbor
/// that did not advertise the LLGR capability.
#[test]
fn llgr_stale_route_not_advertised_without_llgr_peer() {
    let mut peer = llgr_peer(false);
    assert!(!peer.llgr_negotiated());
    assert!(!peer.advertise(&llgr_stale_route()));
    assert!(peer.drain_outgoing().is_empty());
}

/// RFC 9494 §4.3: to an LLGR-capable neighbor the stale route is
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

/// RFC 5065 §4.1(b): advertising to a peer in another Member-AS of the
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

/// RFC 5065 §4.1(c)(1) + §4: advertising to a true eBGP peer (outside
/// the confederation) strips every AS_CONFED_* segment and prepends the
/// confederation identifier — not the private Member-AS — as a plain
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
    // prepended in front of the original [64500] — not the private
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
// BGP-LS egress — RFC 7752 §3.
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

// ---------------------------------------------------------------------------
// BGP-LS Attribute egress (RFC 7752 §3.3 + RFC 9514 §7-§8).
// ---------------------------------------------------------------------------

/// `advertise_bgpls_with_attr` emits an UPDATE that carries the BGP-LS
/// Attribute (path attribute type 29) alongside MP_REACH_NLRI. The
/// attribute's TLV stream round-trips through the codec — the bytes
/// the peer sees match what the projection built.
#[cfg(feature = "bgp_ls")]
#[test]
fn advertise_bgpls_with_attr_emits_attribute() {
    use crate::path::bgp_ls_attr::{
        BgpLsAttr, BgpLsAttrTlv, Srv6EndpointBehavior, Srv6SidStructure,
    };

    let mut peer = bgpls_established_peer();
    let nlri = sample_bgpls_node_nlri();

    // RFC 9514 §7.1 mandates the SRv6 Endpoint Behavior TLV inside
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
                "BGP-LS Attribute is non-transitive (RFC 7752 §3.3)"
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
/// not negotiated — defensive: a misconfigured session sends nothing.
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

/// RFC 5549 §4 / RFC 8950 §4: an IPv6 next-hop for IPv4 NLRI is legal
/// only when (1,1,2) was negotiated. Without it the egress must not
/// emit a 16-octet well-known NEXT_HOP (RFC 4271 §5.1.3 fixes it at
/// four octets) — withhold the route instead.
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

/// RFC 4271 §6.3 requires NEXT_HOP on an UPDATE carrying IPv4 NLRI.
/// A route with no next-hop at all cannot be sent safely either.
#[test]
fn ipv4_unicast_without_next_hop_is_withheld() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    assert!(!peer.advertise(&ipv4_route_with_next_hop(None)));
    assert!(peer.drain_outgoing().is_empty());
}

// ===== RFC 9234 §5 OTC egress procedure =====

/// Decode the single UPDATE the peer drained after an `advertise`.
fn drained_update(peer: &mut BgpPeer) -> crate::message::update::Update {
    let bytes = peer.drain_outgoing();
    assert_eq!(bytes[18], 2, "UPDATE");
    let mut dec = crate::codec::BgpCodec::new();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match dec.decode(&mut r) {
        Ok(Some(BgpMessage::Update(u))) => u,
        _ => panic!("UPDATE did not decode"),
    }
}

/// RFC 9234 §5 egress rule 1: a route advertised to a Customer
/// (local role Provider) without OTC gets the attribute added with
/// the local AS number. To a Provider-role peer (local role
/// Customer) nothing is added.
#[test]
fn otc_inserted_with_local_as_to_customer_and_peer() {
    use crate::role::OtcRole;

    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);

    // To a customer (local role Provider): OTC = local AS.
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.otc_role = OtcRole::Provider;
    let mut peer = established_peer(cfg);
    assert!(peer.advertise(&route));
    let u = drained_update(&mut peer);
    assert_eq!(
        u.attributes.otc(),
        Some(crate::role::otc::Otc::new(64512)),
        "egress rule 1 adds OTC with the local AS to a customer"
    );

    // To a peer (local role Peer): OTC = local AS as well.
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.otc_role = OtcRole::Peer;
    let mut peer = established_peer(cfg);
    assert!(peer.advertise(&route));
    let u = drained_update(&mut peer);
    assert_eq!(
        u.attributes.otc(),
        Some(crate::role::otc::Otc::new(64512)),
        "egress rule 1 adds OTC with the local AS to a peer"
    );

    // To a provider (local role Customer): no insertion.
    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.otc_role = OtcRole::Customer;
    let mut peer = established_peer(cfg);
    assert!(peer.advertise(&route));
    let u = drained_update(&mut peer);
    assert_eq!(
        u.attributes.otc(),
        None,
        "a route to a provider carries no locally generated OTC"
    );
}

/// RFC 9234 §5 egress rule 2: a route that already carries OTC is
/// withheld from a Peer-role (and Provider-role) target, while the
/// same route still goes to a Customer-role target unchanged.
#[test]
fn otc_carrying_route_withheld_from_upstream_targets() {
    use crate::role::OtcRole;

    let mut route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    {
        let mut attrs: PathAttributes = route.attributes.clone().into();
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true).set_transitive(true),
            AttrType::Otc,
            crate::role::otc::Otc::new(64500).encode().to_vec(),
        ));
        route.attributes = attrs.into();
    }

    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.otc_role = OtcRole::Peer;
    let mut peer = established_peer(cfg);
    assert!(
        !peer.advertise(&route),
        "an OTC-carrying route must not be propagated to a Peer-role target"
    );
    assert!(peer.drain_outgoing().is_empty());

    let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    cfg.otc_role = OtcRole::Provider; // the target is a customer
    let mut peer = established_peer(cfg);
    assert!(peer.advertise(&route));
    let u = drained_update(&mut peer);
    assert_eq!(
        u.attributes.otc(),
        Some(crate::role::otc::Otc::new(64500)),
        "the existing OTC travels to the customer unchanged"
    );
}

/// A peer with no configured role receives no locally generated OTC.
#[test]
fn otc_not_generated_without_a_role() {
    let cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
    let mut peer = established_peer(cfg);
    let route = bgp_route(&[64500], [192, 0, 2, 1], [203, 0, 113, 0], 24, 0);
    assert!(peer.advertise(&route));
    let u = drained_update(&mut peer);
    assert_eq!(u.attributes.otc(), None);
}
