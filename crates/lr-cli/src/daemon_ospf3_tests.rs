use super::*;
use crate::daemon_config::{DaemonConfig, OspfSrv6LocatorSpec};

/// A detached router for [`super::Ospf3ReloadCoord::new`] in the
/// reload plan tests: the plans this suite exercises never apply to
/// the router, but the coord carries one so the live SPF-throttle
/// re-arm has its apply target.
fn fresh_reload_router() -> std::sync::Arc<std::sync::RwLock<lr_router::DefaultRouter>> {
    std::sync::Arc::new(std::sync::RwLock::new(lr_router::DefaultRouter::new()))
}

fn locator_spec(prefix: &str) -> OspfSrv6LocatorSpec {
    OspfSrv6LocatorSpec {
        prefix: Some(prefix.to_string()),
        ..Default::default()
    }
}

fn v6_octets(text: &str) -> [u8; 16] {
    match text.parse::<IpAddr>().expect("valid v6") {
        IpAddr::V6(o) => o,
        _ => panic!("not v6"),
    }
}

#[test]
fn srv6_off_without_locators() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_srv6_receive = true;
    // Reception alone does not turn origination on: the daemon
    // carries SRv6 state only when locators are configured.
    assert!(Srv6Origination::maybe_from_config(&cfg).is_none());
    cfg.ospf_srv6_locators = vec![locator_spec("2001:db8:a:1::/48")];
    assert!(Srv6Origination::maybe_from_config(&cfg).is_some());
}

#[test]
fn srv6_origination_defaults() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_srv6_locators = vec![locator_spec("2001:db8:a:1::/48")];
    let s = Srv6Origination::from_config(&cfg);
    // No O-flag by default; algorithm 0 derived from the locator.
    assert_eq!(s.capabilities, 0);
    assert_eq!(s.algorithms, vec![0]);
    assert!(s.msds.is_empty());
    assert_eq!(s.locators.len(), 1);
    let loc = &s.locators[0];
    assert_eq!(loc.route_type, locator_route_type::INTRA_AREA);
    assert_eq!(loc.algorithm, 0);
    assert_eq!(loc.locator_len, 48);
    assert_eq!(loc.options, 0);
    assert_eq!(loc.metric, 0);
    assert_eq!(loc.prefix, v6_octets("2001:db8:a:1::"));
    // The End SID defaults to the locator prefix, behavior End,
    // no SID Structure sub-TLV.
    assert_eq!(loc.end_sids.len(), 1);
    let sid = &loc.end_sids[0];
    assert_eq!(sid.behavior, 1);
    assert_eq!(sid.sid, v6_octets("2001:db8:a:1::"));
    assert!(sid.structure.is_none());
    // The encoded TLV round-trips through the slice-2 decoder.
    let mut wire = Vec::new();
    loc.encode(&mut wire);
    let (decoded, _) = Srv6LocatorTlv::decode(&wire, 0).expect("decodable");
    assert_eq!(&decoded, loc);
}

#[test]
fn srv6_origination_full_attributes() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_srv6_o_flag = true;
    cfg.ospf_srv6_max_sl = Some(8);
    cfg.ospf_srv6_max_end_d = Some(6);
    cfg.ospf_srv6_locators = vec![
        OspfSrv6LocatorSpec {
            prefix: Some("2001:db8:a:1::/64".to_string()),
            algorithm: Some(128), // flexible-algorithm space
            metric: Some(30),
            anycast: Some(true),
            sid: Some("2001:db8:a:1:f00d::".to_string()),
            behavior: Some(1),
            block_len: Some(32),
            node_len: Some(16),
            function_len: Some(16),
            argument_len: Some(0),
        },
        locator_spec("2001:db8:a:2::/64"),
    ];
    let s = Srv6Origination::from_config(&cfg);
    assert_eq!(s.capabilities, SRV6_CAP_O_FLAG);
    // Distinct algorithms, ascending (BTreeSet order).
    assert_eq!(s.algorithms, vec![0, 128]);
    // MSD pairs in the 41/42/44/45 wire order, only the configured ones.
    assert_eq!(
        s.msds,
        vec![(msd_type::SRH_MAX_SL, 8), (msd_type::SRH_MAX_END_D, 6)]
    );
    assert_eq!(s.locators.len(), 2);
    let first = &s.locators[0];
    assert_eq!(first.options, PREFIX_OPT_AC);
    assert_eq!(first.metric, 30);
    assert_eq!(first.end_sids[0].sid, v6_octets("2001:db8:a:1:f00d::"));
    assert_eq!(
        first.end_sids[0].structure,
        Some(Srv6SidStructure {
            lb_len: 32,
            ln_len: 16,
            func_len: 16,
            arg_len: 0,
        })
    );
    // The full TLV round-trips through the slice-2 decoder.
    let mut wire = Vec::new();
    first.encode(&mut wire);
    let (decoded, _) = Srv6LocatorTlv::decode(&wire, 0).expect("decodable");
    assert_eq!(&decoded, first);
}

#[test]
fn lan_end_x_base_masks_host_bits() {
    // /96: the low 32 bits clear - the Router-ID argument slot.
    assert_eq!(
        mask_lan_base("2001:db8:a:1:ffff:ffff:ffff:ffff/96", &[])
            .unwrap()
            .0,
        v6_octets("2001:db8:a:1:ffff:ffff::")
    );
    // /64: everything below the prefix clears.
    assert_eq!(
        mask_lan_base("2001:db8:a:1:dead:beef::1/64", &[])
            .unwrap()
            .0,
        v6_octets("2001:db8:a:1::")
    );
    // A non-byte-aligned length keeps the partial octet's high
    // bits (100 = 12 bytes + 4 bits: 0xff & 0xf0 = 0xf0).
    assert_eq!(
        mask_lan_base("2001:db8:a:1:0:0:ffff:ffff/100", &[])
            .unwrap()
            .0,
        v6_octets("2001:db8:a:1::f000:0")
    );
    // The covering locator's algorithm rides along (algorithm 128
    // on the covering locator, 0 default on the other).
    let locators = vec![
        locator_spec("2001:db8:a:1::/48"),
        OspfSrv6LocatorSpec {
            prefix: Some("2001:db8:b::/48".to_string()),
            algorithm: Some(128),
            ..Default::default()
        },
    ];
    assert_eq!(
        mask_lan_base("2001:db8:b:ffff::/96", &locators).unwrap().1,
        128
    );
    assert_eq!(
        mask_lan_base("2001:db8:a:1:ffff::/96", &locators)
            .unwrap()
            .1,
        0
    );
}

#[test]
fn e_router_links_broadcast_carries_9_1_and_9_2() {
    // A BDR's transit link (section A.4.3 type 2): Full with the DR
    // 3.3.3.3 and the DR-Others 4.4.4.4 + 5.5.5.5. RFC 9513 section 9:
    // the plain End.X (section 9.1) covers the DR adjacency, one LAN
    // End.X (section 9.2) per DR-Other, all riding the same link.
    let links = vec![lr_ospf::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_TRANSIT,
        metric: 10,
        interface_id: 5,
        neighbor_interface_id: 77,
        neighbor_router_id: 0x0303_0303, // the DR
    }];
    let end_x_by_if = BTreeMap::new();
    let mut lan_end_x_by_if = BTreeMap::new();
    lan_end_x_by_if.insert(
        5u32,
        LanEndXSpec {
            dr_sid: Some((v6_octets("2001:db8:a:1::100"), 0)),
            base: Some((v6_octets("2001:db8:a:1:ffff::"), 0)),
            neighbors: vec![0x0404_0404, 0x0505_0505],
        },
    );
    let out = e_router_links(&links, &end_x_by_if, &lan_end_x_by_if);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].link_type, LINK_TYPE_TRANSIT);
    // section 9.1: one plain End.X, the configured SID verbatim.
    let plain = lr_ospf::lsa::srv6::walk_end_x_sub_tlvs(&out[0].sub_tlvs);
    assert_eq!(plain.len(), 1);
    assert_eq!(plain[0].sid, v6_octets("2001:db8:a:1::100"));
    assert_eq!(plain[0].behavior, 5); // End.X (RFC 8986)
    assert_eq!(plain[0].algorithm, 0);
    assert_eq!(plain[0].flags, 0);
    // section 9.2: one LAN End.X per neighbor, the SID derived as
    // base | Router-ID (the RID fills the low 32 bits).
    let lan = lr_ospf::lsa::srv6::walk_lan_end_x_sub_tlvs(&out[0].sub_tlvs);
    assert_eq!(lan.len(), 2);
    assert_eq!(lan[0].neighbor_router_id, 0x0404_0404);
    assert_eq!(lan[0].sid, v6_octets("2001:db8:a:1:ffff::404:404"));
    assert_eq!(lan[0].behavior, 5);
    assert_eq!(lan[1].neighbor_router_id, 0x0505_0505);
    assert_eq!(lan[1].sid, v6_octets("2001:db8:a:1:ffff::505:505"));
    // The section 9.1 sub-TLV precedes the section 9.2 instances on the wire
    // (type 31 before 32 in emission order; the section 9.1 instance is
    // 4 + 24 = 28 octets, 4-aligned, so the LAN form starts at
    // 28).
    let t = u16::from_be_bytes([out[0].sub_tlvs[0], out[0].sub_tlvs[1]]);
    assert_eq!(t, lr_ospf::lsa::srv6::EXT_SUBTLV_END_X_SID);
    let t2 = u16::from_be_bytes([out[0].sub_tlvs[28], out[0].sub_tlvs[29]]);
    assert_eq!(t2, lr_ospf::lsa::srv6::EXT_SUBTLV_LAN_END_X_SID);
}

#[test]
fn e_router_links_dr_has_no_9_1_dr_adjacency() {
    // The DR describes itself (section A.4.3 self-referential shape): it
    // has no adjacency to a DR, so no section 9.1 sub-TLV - only the
    // section 9.2 LAN End.X per Full neighbor (BDR + DR-Others).
    let links = vec![lr_ospf::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_TRANSIT,
        metric: 10,
        interface_id: 5,
        neighbor_interface_id: 5,
        neighbor_router_id: 0x0303_0303, // ourselves
    }];
    let end_x_by_if = BTreeMap::new();
    let mut lan_end_x_by_if = BTreeMap::new();
    lan_end_x_by_if.insert(
        5u32,
        LanEndXSpec {
            dr_sid: None,
            base: Some((v6_octets("2001:db8:a:1:ffff::"), 0)),
            neighbors: vec![0x0202_0202, 0x0404_0404],
        },
    );
    let out = e_router_links(&links, &end_x_by_if, &lan_end_x_by_if);
    assert!(lr_ospf::lsa::srv6::walk_end_x_sub_tlvs(&out[0].sub_tlvs).is_empty());
    let lan = lr_ospf::lsa::srv6::walk_lan_end_x_sub_tlvs(&out[0].sub_tlvs);
    assert_eq!(lan.len(), 2);
    assert_eq!(lan[0].neighbor_router_id, 0x0202_0202);
    assert_eq!(lan[0].sid, v6_octets("2001:db8:a:1:ffff::202:202"));
}

#[test]
fn e_router_links_p2p_keeps_the_plain_form() {
    // A p2p link (section A.4.3 type 1) with the section 9.1 SID configured:
    // exactly one plain End.X, no LAN forms.
    let links = vec![lr_ospf::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: 5,
        neighbor_interface_id: 77,
        neighbor_router_id: 0x0202_0202,
    }];
    let mut end_x_by_if = BTreeMap::new();
    end_x_by_if.insert(5u32, (v6_octets("2001:db8:a:1::100"), 0));
    let out = e_router_links(&links, &end_x_by_if, &BTreeMap::new());
    let plain = lr_ospf::lsa::srv6::walk_end_x_sub_tlvs(&out[0].sub_tlvs);
    assert_eq!(plain.len(), 1);
    assert_eq!(plain[0].sid, v6_octets("2001:db8:a:1::100"));
    assert!(lr_ospf::lsa::srv6::walk_lan_end_x_sub_tlvs(&out[0].sub_tlvs).is_empty());
}

// ---------------------------------------------------------------------------
// RFC 7166 OSPFv3 authentication trailer - daemon wiring
// ---------------------------------------------------------------------------

/// Build a minimal OSPFv3 packet (16-byte header + 4-byte Hello body
/// tail to round it up to the v3 header length). The body shape itself
/// does not matter for the auth tests - the MAC is computed over the
/// packet bytes verbatim (with the checksum field zeroed), so any
/// 16+ byte v3-shaped buffer round-trips.
fn minimal_v3_packet() -> Vec<u8> {
    let mut h = vec![0u8; lr_ospf::packet::OspfHeader::LEN_V3];
    h[0] = 3; // version 3
    h[1] = 1; // type = Hello
    let len = lr_ospf::packet::OspfHeader::LEN_V3 as u16;
    h[2..4].copy_from_slice(&len.to_be_bytes());
    h[4..8].copy_from_slice(&1u32.to_be_bytes()); // router id
    h[8..12].copy_from_slice(&0u32.to_be_bytes()); // area id
    h[12..14].copy_from_slice(&0u16.to_be_bytes()); // checksum (zeroed)
    h[14..16].copy_from_slice(&0u16.to_be_bytes()); // instance id
    h
}

/// `OspfV3AuthState::None` is the default - `is_active()` returns
/// false, and both `apply_ospf_v3_auth` and `authenticated_ospf_v3_packet` are
/// no-ops (apply returns false so the caller falls through to the
/// finalize path; verify returns true so the caller accepts the
/// packet).
#[test]
fn ospf_v3_auth_state_default_is_null() {
    let mut state = OspfV3AuthState::default();
    assert!(!state.is_active(), "default is NullAuth - not active");
    let mut bytes = minimal_v3_packet();
    let applied = apply_ospf_v3_auth(&mut state, &mut bytes, [0u8; 16]);
    assert!(!applied, "NullAuth apply is a no-op (returns false)");
    assert_eq!(
        bytes.len(),
        lr_ospf::packet::OspfHeader::LEN_V3,
        "NullAuth does not append a trailer"
    );
    let verified = authenticated_ospf_v3_packet(&mut state, &bytes, [0u8; 16]);
    assert!(verified.is_some(), "NullAuth verify accepts everything");
}

/// `build_ospf_v3_auth` constructs `None` for the default config (no
/// `[ospf.auth]` block) and for `type = "null"` (the explicit default)
/// and constructs `Crypto` for `type = "crypto"` with the configured
/// SA ID, key and algorithm.
#[test]
fn build_ospf_v3_auth_maps_config_to_state() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_version = "v3".to_string();
    // Default: no `[ospf.auth]` block -> None.
    let state = build_ospf_v3_auth(&cfg);
    assert!(matches!(state, OspfV3AuthState::None));

    // Explicit null.
    cfg.ospf_auth.auth_type = Some("null".to_string());
    let state = build_ospf_v3_auth(&cfg);
    assert!(matches!(state, OspfV3AuthState::None));

    // Crypto with HMAC-SHA-256 (the default).
    cfg.ospf_auth.auth_type = Some("crypto".to_string());
    cfg.ospf_auth.key = Some("shared-secret".to_string());
    cfg.ospf_auth.key_id = Some(7);
    let state = build_ospf_v3_auth(&cfg);
    match state {
        OspfV3AuthState::Crypto(arc) => {
            let ca = arc.lock().unwrap();
            assert_eq!(ca.sa_id, 7, "SA ID = key_id (widened to u16)");
            assert_eq!(ca.algorithm, lr_ospf::auth::CryptoAlgorithm::HmacSha256);
            assert_eq!(ca.key, b"shared-secret", "key from config");
        }
        _ => panic!("crypto config produces Crypto state"),
    }

    // HMAC-SHA-1 override.
    cfg.ospf_auth.algorithm = Some("hmac-sha1".to_string());
    let state = build_ospf_v3_auth(&cfg);
    match state {
        OspfV3AuthState::Crypto(arc) => {
            let ca = arc.lock().unwrap();
            assert_eq!(ca.algorithm, lr_ospf::auth::CryptoAlgorithm::HmacSha1);
        }
        _ => panic!("crypto config produces Crypto state"),
    }
}

/// `apply_ospf_v3_auth` under Crypto appends the RFC 7166 trailer
/// (16-octet fixed header + 32-byte SHA-256 digest = 48 octets) and
/// zeroes the OSPFv3 header checksum (offset 12..14). The OSPF
/// length at offset 2..4 stays at the body length (the trailer is
/// NOT counted - RFC 7166 section 4.2).
#[test]
fn apply_ospf_v3_auth_appends_trailer_and_zeros_checksum() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_version = "v3".to_string();
    cfg.ospf_auth.auth_type = Some("crypto".to_string());
    cfg.ospf_auth.key = Some("shared-secret".to_string());
    cfg.ospf_auth.key_id = Some(7);
    let mut state = build_ospf_v3_auth(&cfg);

    let mut bytes = minimal_v3_packet();
    let body_len = bytes.len();
    let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let applied = apply_ospf_v3_auth(&mut state, &mut bytes, src);
    assert!(applied, "Crypto apply returns true");
    // Trailer = 16 (fixed header) + 32 (SHA-256 digest) = 48 bytes.
    assert_eq!(
        bytes.len(),
        body_len + 48,
        "trailer appended (RFC 7166 section 4.1)"
    );
    // Checksum field zeroed (offset 12..14).
    assert_eq!(&bytes[12..14], &[0u8, 0u8], "checksum zeroed (section 4.2)");
    // OSPF length stays at the body length.
    let ospf_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    assert_eq!(
        ospf_len, body_len,
        "OSPF length excludes the trailer (section 4.2)"
    );
    // The trailer's Auth Type = 1 (HMAC), Auth Data Len = 48 (entire
    // trailer), SA ID = 7 (from key_id).
    let trailer = &bytes[body_len..];
    assert_eq!(
        u16::from_be_bytes([trailer[0], trailer[1]]),
        1,
        "Auth Type = HMAC"
    );
    assert_eq!(
        u16::from_be_bytes([trailer[2], trailer[3]]),
        48,
        "Auth Data Len = 48 (entire trailer)"
    );
    assert_eq!(u16::from_be_bytes([trailer[6], trailer[7]]), 7, "SA ID = 7");
}

/// `apply_ospf_v3_auth` advances the crypto_seq on every call so
/// successive packets carry strictly larger sequence numbers
/// (RFC 7166 section 4.6 anti-replay).
#[test]
fn apply_ospf_v3_auth_advances_seq_monotonically() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_version = "v3".to_string();
    cfg.ospf_auth.auth_type = Some("crypto".to_string());
    cfg.ospf_auth.key = Some("key".to_string());
    cfg.ospf_auth.key_id = Some(1);
    let mut state = build_ospf_v3_auth(&cfg);
    let src = [0u8; 16];

    let mut bytes_a = minimal_v3_packet();
    apply_ospf_v3_auth(&mut state, &mut bytes_a, src);
    let seq_a = u64::from_be_bytes([
        bytes_a[bytes_a.len() - 48 + 8],
        bytes_a[bytes_a.len() - 48 + 9],
        bytes_a[bytes_a.len() - 48 + 10],
        bytes_a[bytes_a.len() - 48 + 11],
        bytes_a[bytes_a.len() - 48 + 12],
        bytes_a[bytes_a.len() - 48 + 13],
        bytes_a[bytes_a.len() - 48 + 14],
        bytes_a[bytes_a.len() - 48 + 15],
    ]);

    let mut bytes_b = minimal_v3_packet();
    apply_ospf_v3_auth(&mut state, &mut bytes_b, src);
    let seq_b = u64::from_be_bytes([
        bytes_b[bytes_b.len() - 48 + 8],
        bytes_b[bytes_b.len() - 48 + 9],
        bytes_b[bytes_b.len() - 48 + 10],
        bytes_b[bytes_b.len() - 48 + 11],
        bytes_b[bytes_b.len() - 48 + 12],
        bytes_b[bytes_b.len() - 48 + 13],
        bytes_b[bytes_b.len() - 48 + 14],
        bytes_b[bytes_b.len() - 48 + 15],
    ]);
    assert!(seq_b > seq_a, "crypto_seq advances between calls");
}

/// A signed packet verifies at the receiver when the same key, SA ID
/// and source IPv6 address are configured. The round-trip mirrors
/// what two daemons on a link would see: the sender signs with its
/// link-local, the receiver verifies with the peer's link-local
/// (the same address - the packet's source).
#[test]
fn apply_ospf_v3_auth_then_verify_roundtrip() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_version = "v3".to_string();
    cfg.ospf_auth.auth_type = Some("crypto".to_string());
    cfg.ospf_auth.key = Some("shared-secret".to_string());
    cfg.ospf_auth.key_id = Some(1);
    let mut signer = build_ospf_v3_auth(&cfg);
    let mut verifier = build_ospf_v3_auth(&cfg);

    let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut bytes = minimal_v3_packet();
    apply_ospf_v3_auth(&mut signer, &mut bytes, src);
    assert!(
        authenticated_ospf_v3_packet(&mut verifier, &bytes, src).is_some(),
        "matching key + SA ID + source verifies"
    );
}

/// A packet signed with one key fails verification when the verifier
/// is configured with a different key - the MAC mismatch is the
/// security boundary (RFC 7166 section 4.5).
#[test]
fn apply_ospf_v3_auth_wrong_key_rejected() {
    let mut cfg_sign = DaemonConfig::with_defaults();
    cfg_sign.protocol = "ospf".to_string();
    cfg_sign.ospf_version = "v3".to_string();
    cfg_sign.ospf_auth.auth_type = Some("crypto".to_string());
    cfg_sign.ospf_auth.key = Some("correct".to_string());
    cfg_sign.ospf_auth.key_id = Some(1);
    let mut signer = build_ospf_v3_auth(&cfg_sign);

    let mut cfg_verify = DaemonConfig::with_defaults();
    cfg_verify.protocol = "ospf".to_string();
    cfg_verify.ospf_version = "v3".to_string();
    cfg_verify.ospf_auth.auth_type = Some("crypto".to_string());
    cfg_verify.ospf_auth.key = Some("wrong".to_string());
    cfg_verify.ospf_auth.key_id = Some(1);
    let mut verifier = build_ospf_v3_auth(&cfg_verify);

    let src = [0u8; 16];
    let mut bytes = minimal_v3_packet();
    apply_ospf_v3_auth(&mut signer, &mut bytes, src);
    assert!(
        authenticated_ospf_v3_packet(&mut verifier, &bytes, src).is_none(),
        "wrong key must fail the MAC check"
    );
}

/// A packet signed with one source fails verification when the
/// verifier passes a different source - Apad (RFC 7166 section 2.3/section 4.5)
/// embeds the source in the MAC input.
#[test]
fn apply_ospf_v3_auth_wrong_source_rejected() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_version = "v3".to_string();
    cfg.ospf_auth.auth_type = Some("crypto".to_string());
    cfg.ospf_auth.key = Some("key".to_string());
    cfg.ospf_auth.key_id = Some(1);
    let mut signer = build_ospf_v3_auth(&cfg);
    let mut verifier = build_ospf_v3_auth(&cfg);

    let mut src_a = [0u8; 16];
    src_a[15] = 1;
    let mut src_b = [0u8; 16];
    src_b[15] = 2;
    let mut bytes = minimal_v3_packet();
    apply_ospf_v3_auth(&mut signer, &mut bytes, src_a);
    assert!(
        authenticated_ospf_v3_packet(&mut verifier, &bytes, src_a).is_some(),
        "matching source verifies"
    );
    // Re-create the verifier - verify mutates last_peer_seq, so a
    // second verify call against the same packet would fail the
    // anti-replay check (the correct behaviour, but not what this
    // test asserts).
    let mut verifier = build_ospf_v3_auth(&cfg);
    assert!(
        authenticated_ospf_v3_packet(&mut verifier, &bytes, src_b).is_none(),
        "different source must fail the MAC check (Apad mismatch)"
    );
}

/// A replayed packet (the same bytes verified twice) is rejected on
/// the second call - the anti-replay check (RFC 7166 section 4.6) keeps the
/// last seen `crypto_seq` and rejects any sequence <= it.
#[test]
fn apply_ospf_v3_auth_replay_rejected() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_version = "v3".to_string();
    cfg.ospf_auth.auth_type = Some("crypto".to_string());
    cfg.ospf_auth.key = Some("key".to_string());
    cfg.ospf_auth.key_id = Some(1);
    let mut signer = build_ospf_v3_auth(&cfg);
    let mut verifier = build_ospf_v3_auth(&cfg);

    let src = [0u8; 16];
    let mut bytes = minimal_v3_packet();
    apply_ospf_v3_auth(&mut signer, &mut bytes, src);
    assert!(
        authenticated_ospf_v3_packet(&mut verifier, &bytes, src).is_some(),
        "first packet accepted"
    );
    assert!(
        authenticated_ospf_v3_packet(&mut verifier, &bytes, src).is_none(),
        "replay must be rejected (anti-replay, RFC 7166 section 4.6)"
    );
}

/// `authenticated_ospf_v3_packet` under `None` (NullAuth) accepts a packet
/// that has no trailer - a sender without auth configured sends a
/// bare OSPFv3 packet, and the receiver without auth accepts it.
/// The OSPF length at offset 2..4 matches the datagram length (no
/// trailer is appended).
#[test]
fn authenticated_ospf_v3_packet_null_accepts_no_trailer() {
    let mut state = OspfV3AuthState::default();
    let bytes = minimal_v3_packet();
    assert!(
        authenticated_ospf_v3_packet(&mut state, &bytes, [0u8; 16]).is_some(),
        "NullAuth accepts a packet with no trailer"
    );
}

/// `authenticated_ospf_v3_packet` under `Crypto` rejects a packet that has
/// no trailer (the OSPF length matches the datagram length, so the
/// split leaves an empty trailer slice - V3Auth::verify rejects
/// that as a malformed trailer).
#[test]
fn authenticated_ospf_v3_packet_crypto_rejects_no_trailer() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_version = "v3".to_string();
    cfg.ospf_auth.auth_type = Some("crypto".to_string());
    cfg.ospf_auth.key = Some("key".to_string());
    cfg.ospf_auth.key_id = Some(1);
    let mut verifier = build_ospf_v3_auth(&cfg);

    let bytes = minimal_v3_packet();
    assert!(
        authenticated_ospf_v3_packet(&mut verifier, &bytes, [0u8; 16]).is_none(),
        "Crypto must reject a packet with no trailer (fail-closed)"
    );
}

/// HMAC-SHA-1 produces a 20-byte digest (vs SHA-256's 32), so the
/// trailer is 16 + 20 = 36 bytes - pin the algorithm dispatch so a
/// regression that flips the SHA-256/SHA-1 wire length is caught.
#[test]
fn apply_ospf_v3_auth_hmac_sha1_trailer_length() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_version = "v3".to_string();
    cfg.ospf_auth.auth_type = Some("crypto".to_string());
    cfg.ospf_auth.key = Some("key".to_string());
    cfg.ospf_auth.key_id = Some(1);
    cfg.ospf_auth.algorithm = Some("hmac-sha1".to_string());
    let mut state = build_ospf_v3_auth(&cfg);

    let mut bytes = minimal_v3_packet();
    let body_len = bytes.len();
    apply_ospf_v3_auth(&mut state, &mut bytes, [0u8; 16]);
    assert_eq!(
        bytes.len(),
        body_len + 36,
        "SHA-1 trailer = 16 fixed header + 20 digest"
    );
}

/// `[ospf.auth] type = "simple"` is rejected at finalize time when
/// `[ospf] version = "v3"` - RFC 5340 section A.3.1 removed the auth_data
/// field from the header, so SimplePassword is not a v3 strategy.
/// The error message names RFC 7166 as the v3 alternative. The
/// finalize_ospf path only fires when OSPF is configured (at least
/// one OSPF interface), so the test carries a stub interface.
#[test]
fn finalize_ospf_rejects_simple_under_v3() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_version = "v3".to_string();
    cfg.ospf_interfaces.push(crate::daemon_config::OspfIfSpec {
        name: Some("lo".to_string()),
        ..Default::default()
    });
    cfg.ospf_auth.auth_type = Some("simple".to_string());
    cfg.ospf_auth.password = Some("secret".to_string());
    let err = cfg.finalize().expect_err("simple under v3 fails closed");
    let msg = err.to_string();
    assert!(
        msg.contains("not valid for OSPFv3"),
        "error explains the v3 incompatibility"
    );
    assert!(
        msg.contains("RFC 7166"),
        "error names RFC 7166 as the v3 alternative"
    );
}

/// `[ospf.auth] type = "simple"` under v2 still finalizes cleanly
/// (the v3-only rejection does not affect the v2 path).
#[test]
fn finalize_ospf_accepts_simple_under_v2() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.ospf_version = "v2".to_string();
    cfg.ospf_interfaces.push(crate::daemon_config::OspfIfSpec {
        name: Some("lo".to_string()),
        ..Default::default()
    });
    cfg.ospf_auth.auth_type = Some("simple".to_string());
    cfg.ospf_auth.password = Some("secret".to_string());
    cfg.finalize().expect("v2 simple is valid");
}

/// A minimal `Ospf3Daemon` for the graceful-restart status tests -
/// only the fields `refresh_gr_status` reads are populated, every
/// other field is the empty/default shape. The v3 daemon has more
/// LSA-sequence floors than the v2 daemon; the empty maps mirror a
/// daemon that has not yet originated any LSA.
fn gr_status_test_daemon_v3(
    gr_recovery: BTreeMap<u32, lr_ospf::gr::RestartTracker>,
    neighbors: BTreeMap<(u32, u32), Neighbor>,
) -> Ospf3Daemon {
    Ospf3Daemon {
        router: Arc::new(RwLock::new(DefaultRouter::new())),
        views: Arc::new(crate::proto_views::ProtoViews::new()),
        event_bus: lr_router::event_bus::EventBus::new(),
        interfaces: Vec::new(),
        neighbors,
        pending_reorig: BTreeMap::new(),
        asbr_latched: None,
        anchors: BTreeMap::new(),
        router_lsa_seq: BTreeMap::new(),
        e_router_lsa_seq: BTreeMap::new(),
        link_lsa_seq: BTreeMap::new(),
        iap_lsa_seq: BTreeMap::new(),
        ri_lsa_seq: BTreeMap::new(),
        srv6_lsa_seq: BTreeMap::new(),
        last_orig_ms: BTreeMap::new(),
        srv6: None,
        extended_lsas: false,
        router_id: RouterId::from_u32(0),
        status: Arc::new(std::sync::Mutex::new(Vec::new())),
        gr_helper_enabled: true,
        gr_helper_cap: 120,
        gr_grace_period: 60,
        gr_seq_floor: 0,
        gr_state_file: None,
        gr_recovery,
        gr_topology: BTreeMap::new(),
        auth: OspfV3AuthState::None,
        reload_coord: Arc::new(super::Ospf3ReloadCoord::new(
            &crate::daemon_config::DaemonConfig::with_defaults(),
            fresh_reload_router(),
        )),
        poll_registry: None,
        drop_warn_gate: crate::daemon_ospf::DropWarnGate::new(),
    }
}

/// Build a v3 `Neighbor` whose helper is active with `grace_deadline_ms`.
/// Mirrors the v2 helper: the `on_grace_lsa` check passes the section 3.1
/// validation, the helper enters active mode, the deadline is the
/// caller's `deadline_ms`. The v3 neighbour's `handle` and `ifindex`
/// are irrelevant to `refresh_gr_status`.
fn gr_status_test_neighbor_v3(deadline_ms: u64) -> Neighbor {
    let mut helper = lr_ospf::gr::HelperEntry::default();
    let lsa = lr_ospf::lsa::grace::GraceLsaBody {
        grace_period: 60,
        reason: lr_ospf::lsa::grace::GraceReason::SoftwareRestart,
        ipv4_address: None,
        ipv6_address: None,
    };
    let check = lr_ospf::gr::HelperCheck {
        neighbor_full: true,
        helper_enabled: true,
        supported_grace_cap_secs: 120,
        self_restarting: false,
        lsa: &lsa,
        lsa_age_secs: 0,
        now_ms: deadline_ms.saturating_sub(u64::from(lsa.grace_period) * 1_000),
    };
    let transition = helper.on_grace_lsa(check);
    assert!(
        matches!(transition, lr_ospf::gr::HelperTransition::Entered { .. }),
        "the helper entered active mode"
    );
    Neighbor {
        handle: SessionHandle(0),
        ifindex: 1,
        established: true,
        helper,
    }
}

/// `refresh_gr_status` reports the *remaining* grace for each
/// helper, not the configured period. The pre-fix shape printed
/// `n.helper.last_period_secs()` - the advertised period - so a
/// helper that started at daemon t=0 with a 60 s grace period read
/// "60s grace left" forever, even when only 1 s remained.
#[test]
fn refresh_gr_status_reports_remaining_grace_for_helpers() {
    // Tracker: started at t=0 with a 60 s grace period -> deadline
    // 60_000 ms on the daemon clock.
    let tracker = lr_ospf::gr::RestartTracker::new(60, 0);
    assert_eq!(tracker.grace_deadline_ms(), 60_000);
    let gr_recovery = BTreeMap::from([(0u32, tracker)]);
    let neighbors = BTreeMap::from([((0u32, 0x0a00_0001u32), gr_status_test_neighbor_v3(60_000))]);
    let daemon = gr_status_test_daemon_v3(gr_recovery, neighbors);

    // Halfway through the grace window: 10 s left (60_000 - 50_000).
    daemon.refresh_gr_status(50_000);
    let lines = daemon.status.lock().unwrap().clone();
    let helper_line = lines
        .iter()
        .find(|l| l.contains("grace left"))
        .expect("the helper status line is present");
    assert!(
        helper_line.contains("10s grace left"),
        "10 s remaining (50 s into a 60 s window), got: {helper_line}"
    );
    // The recovery line carries the absolute deadline in
    // milliseconds - the operator's `+Xms` correlation view.
    let recovery_line = lines
        .iter()
        .find(|l| l.contains("recovering"))
        .expect("the recovery status line is present");
    assert!(
        recovery_line.contains("grace deadline +60000ms"),
        "the absolute deadline in milliseconds, got: {recovery_line}"
    );

    // At the deadline: 0 s left.
    daemon.refresh_gr_status(60_000);
    let lines = daemon.status.lock().unwrap().clone();
    let helper_line = lines
        .iter()
        .find(|l| l.contains("grace left"))
        .expect("the helper status line is present");
    assert!(
        helper_line.contains("0s grace left"),
        "0 s remaining at the deadline, got: {helper_line}"
    );

    // Past the deadline: still 0 s left (saturating_sub clamps).
    daemon.refresh_gr_status(70_000);
    let lines = daemon.status.lock().unwrap().clone();
    let helper_line = lines
        .iter()
        .find(|l| l.contains("grace left"))
        .expect("the helper status line is present");
    assert!(
        helper_line.contains("0s grace left"),
        "0 s remaining past the deadline (clamped), got: {helper_line}"
    );
}

/// A helper that became inactive does not appear in the status lines
/// at all - `refresh_gr_status` filters via `is_active()` before
/// formatting, so an inactive entry contributes nothing.
#[test]
fn refresh_gr_status_omits_inactive_helpers_v3() {
    let gr_recovery = BTreeMap::new();
    let mut helper = lr_ospf::gr::HelperEntry::default();
    let lsa = lr_ospf::lsa::grace::GraceLsaBody {
        grace_period: 60,
        reason: lr_ospf::lsa::grace::GraceReason::SoftwareRestart,
        ipv4_address: None,
        ipv6_address: None,
    };
    let check = lr_ospf::gr::HelperCheck {
        neighbor_full: true,
        helper_enabled: true,
        supported_grace_cap_secs: 120,
        self_restarting: false,
        lsa: &lsa,
        lsa_age_secs: 0,
        now_ms: 0,
    };
    helper.on_grace_lsa(check);
    let _ = helper.on_flush();
    assert!(!helper.is_active());
    let neighbors = BTreeMap::from([(
        (0u32, 0x0a00_0001u32),
        Neighbor {
            handle: SessionHandle(0),
            ifindex: 1,
            established: true,
            helper,
        },
    )]);
    let daemon = gr_status_test_daemon_v3(gr_recovery, neighbors);
    daemon.refresh_gr_status(5_000);
    let lines = daemon.status.lock().unwrap().clone();
    assert!(
        !lines.iter().any(|l| l.contains("grace left")),
        "no helper status line, got: {lines:?}"
    );
}

// ---------------------------------------------------------------------
// Configuration reload - the interface set as units (issue #101, the
// v3 mirror). Planner-level tests: the pure diff surface (retunes,
// removals, rejection, the RFC 7166 auth swap, the restart-required
// report, the chaining contract). The kernel-touching paths (the Add
// op binds an OSPFv3 raw socket) are covered by the netns integration
// scripts.
// ---------------------------------------------------------------------

/// A startup-shaped v3 config: two p2p interfaces in area 0 (the
/// names never reach the kernel on the planner-only paths).
fn reload_cfg_v3_two_interfaces() -> DaemonConfig {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_version = "v3".to_string();
    cfg.ospf_interfaces.push(crate::daemon_config::OspfIfSpec {
        name: Some("eth0".to_string()),
        cost: Some(10),
        ..Default::default()
    });
    cfg.ospf_interfaces.push(crate::daemon_config::OspfIfSpec {
        name: Some("eth1".to_string()),
        cost: Some(20),
        ..Default::default()
    });
    cfg.router_id = "1.1.1.1".to_string();
    cfg
}

/// A cost retune is one unit: the kept interface's parameters diff
/// into a Retune op and the report names the field.
#[test]
fn reload_plan_v3_retunes_a_kept_interface() {
    let cfg = reload_cfg_v3_two_interfaces();
    let coord = super::Ospf3ReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_interfaces[0].cost = Some(50);
    let lines = super::plan_ospf3_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("eth0 re-tuned (cost -> 50)")),
        "the retune line names the interface and the field: {lines:?}"
    );
    let plans = coord.take_plans();
    assert_eq!(plans.len(), 1, "one plan queued");
    assert!(
        matches!(&plans[0].ops[0], super::Ospf3IfOp::Retune(name, retune)
            if name == "eth0" && retune.cost == Some(50) && retune.lsa_relevant()),
        "the op is a cost retune on eth0 and it is LSA-relevant"
    );
    assert!(plans[0].auth.is_none() && plans[0].gr_helper.is_none());
}

/// The v3 reload plan re-arms the SPF throttle in place - the v2
/// twin's contract: one report line naming both triples, applied to
/// the router, no interface op queued, quiet on a steady-state pass.
#[test]
fn reload_plan_v3_rearms_the_spf_throttle_in_place() {
    let cfg = reload_cfg_v3_two_interfaces();
    let router = fresh_reload_router();
    let coord = super::Ospf3ReloadCoord::new(&cfg, std::sync::Arc::clone(&router));
    let mut fresh = cfg.clone();
    fresh.ospf_spf_max_hold_ms = 10_000;
    let lines = super::plan_ospf3_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("spf throttle 0/50/5000 -> 0/50/10000 ms")),
        "the re-arm line names both triples: {lines:?}"
    );
    assert_eq!(
        router.read().unwrap().ospf_spf_throttle_ms(),
        (0, 50, 10_000)
    );
    assert!(
        coord.take_plans().is_empty(),
        "a router-global re-arm queues no interface plan"
    );
}

/// A SIGHUP that flips the SRv6 O-flag or re-tunes a Node MSD value
/// cannot re-originate the Router-LSA in place - the origination
/// state is folded once at startup - so the plan answers with the
/// restart-required receipt instead of a silent no-op, and an
/// unchanged knob set stays quiet.
#[test]
fn reload_plan_v3_reports_srv6_origination_knob_changes() {
    let cfg = reload_cfg_v3_two_interfaces();
    let coord = super::Ospf3ReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_srv6_o_flag = true;
    fresh.ospf_srv6_max_sl = Some(10);
    let lines = super::plan_ospf3_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines.iter().any(
            |l| l.contains("SRv6 origination knob changes require a restart")
                && l.contains("O-flag")
        ),
        "the receipt names the knob group: {lines:?}"
    );
    // The unchanged twin: a fresh config equal to the startup one
    // reports nothing for the knobs.
    let lines = super::plan_ospf3_reload(&cfg, &coord).expect("valid fresh config");
    assert!(
        !lines.iter().any(|l| l.contains("SRv6 origination knob")),
        "an unchanged knob set stays quiet: {lines:?}"
    );
}

/// An interface dropped from the fresh configuration tears its unit
/// down; the untouched sibling keeps running.
#[test]
fn reload_plan_v3_removes_a_dropped_interface() {
    let cfg = reload_cfg_v3_two_interfaces();
    let coord = super::Ospf3ReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_interfaces.remove(1);
    let lines = super::plan_ospf3_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("eth1 removed (adjacencies closed, LSAs re-originated)")),
        "the removal line names the interface: {lines:?}"
    );
    let plans = coord.take_plans();
    assert_eq!(plans.len(), 1);
    assert!(
        matches!(&plans[0].ops[0], super::Ospf3IfOp::Remove(name) if name == "eth1"),
        "the op is a teardown of eth1"
    );
}

/// An unknown network type is named per interface and aborts the
/// reload before anything is queued.
#[test]
fn reload_plan_v3_rejects_unknown_network_type() {
    let cfg = reload_cfg_v3_two_interfaces();
    let coord = super::Ospf3ReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_interfaces[0].network_type = Some("nbma".to_string());
    let err = super::plan_ospf3_reload(&fresh, &coord).expect_err("unknown type rejected");
    assert!(
        err.contains("eth0") && err.contains("unknown network_type 'nbma'"),
        "the error names the interface and the value: {err}"
    );
    assert!(coord.take_plans().is_empty(), "nothing queued on abort");
}

/// A duplicate interface name makes the unit diff ambiguous: the whole
/// reload aborts and nothing is queued (the atomicity contract).
#[test]
fn reload_plan_v3_rejects_duplicate_interface_names() {
    let cfg = reload_cfg_v3_two_interfaces();
    let coord = super::Ospf3ReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh
        .ospf_interfaces
        .push(crate::daemon_config::OspfIfSpec {
            name: Some("eth0".to_string()),
            cost: Some(99),
            ..Default::default()
        });
    let err = super::plan_ospf3_reload(&fresh, &coord).expect_err("duplicate name rejected");
    assert!(err.contains("duplicate interface 'eth0'"), "got: {err}");
    assert!(coord.take_plans().is_empty(), "nothing queued on abort");
}

/// An `[ospf.auth]` change swaps the RFC 7166 trailer strategy in
/// place - the plan carries the fresh state (the v3 finalize pass
/// rejects `simple`, so the wire shape here is `crypto`).
#[test]
fn reload_plan_v3_swaps_the_auth_strategy_in_place() {
    let cfg = reload_cfg_v3_two_interfaces();
    let coord = super::Ospf3ReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_auth.auth_type = Some("crypto".to_string());
    fresh.ospf_auth.key = Some("hunter2".to_string());
    fresh.ospf_auth.key_id = Some(1);
    fresh.finalize().expect("crypto is valid under v3");
    let lines = super::plan_ospf3_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines.iter().any(|l| l.contains("auth strategy -> crypto")),
        "the swap line names the fresh strategy: {lines:?}"
    );
    let plans = coord.take_plans();
    assert_eq!(plans.len(), 1, "the policy swap queues a plan");
    assert!(
        matches!(&plans[0].auth, Some(super::OspfV3AuthState::Crypto(_))),
        "the fresh trailer strategy rides the plan"
    );
    assert!(plans[0].ops.is_empty(), "no interface units involved");
}

/// Daemon-wide identity surfaces (router-id, SRv6 locators, extended
/// mode, area types, GR role) are reported as requiring a restart.
/// A crypto-to-crypto trailer swap carries the runtime sequence state
/// across (RFC 7166 section 4.6: the replay records are keyed by neighbour
/// and packet type, not by the Security Association). The pre-fix
/// swap replaced the whole instance, restarting the counter at zero -
/// every peer kept its records and discarded the session's next
/// packets.
#[test]
fn reload_auth_swap_v3_carries_the_sequence_state() {
    let mut daemon = gr_status_test_daemon_v3(BTreeMap::new(), BTreeMap::new());
    let mut running = lr_ospf::auth::V3Auth::new(1, b"old-key".to_vec());
    running.advance_seq();
    running.advance_seq();
    daemon.auth = OspfV3AuthState::Crypto(Arc::new(std::sync::Mutex::new(running)));
    let plan = Ospf3ReloadPlan {
        ops: Vec::new(),
        auth: Some(OspfV3AuthState::Crypto(Arc::new(std::sync::Mutex::new(
            lr_ospf::auth::V3Auth::new(2, b"new-key".to_vec()),
        )))),
        gr_helper: None,
        area_kinds: BTreeMap::new(),
    };
    daemon.apply_reload(plan, 0);
    let OspfV3AuthState::Crypto(active) = &daemon.auth else {
        panic!("the fresh trailer strategy is installed");
    };
    let active = active.lock().unwrap();
    assert_eq!(
        active.sa_id, 2,
        "the SA identity comes from the fresh config"
    );
    assert_eq!(
        active.crypto_seq, 2,
        "the sending sequence survives the swap (RFC 7166 section 4.6)"
    );
}

#[test]
fn reload_plan_v3_reports_restart_required_surfaces() {
    let mut cfg = reload_cfg_v3_two_interfaces();
    cfg.ospf_srv6_locators
        .push(crate::daemon_config::OspfSrv6LocatorSpec {
            prefix: Some("2001:db8:f0::/48".to_string()),
            ..Default::default()
        });
    cfg.finalize().expect("locator config valid");
    let coord = super::Ospf3ReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.router_id = "2.2.2.2".to_string();
    fresh.ospf_extended_lsas = true;
    let lines = super::plan_ospf3_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("router-id change requires a restart")),
        "the router-id line is reported: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("extended-LSA mode changes require a restart")),
        "the extended-LSA line is reported: {lines:?}"
    );
    // No interface ops (the set is unchanged), nothing queued: a
    // restart-required report alone is not a reload.
    assert!(coord.take_plans().is_empty());
}

/// The RFC 9513 section 5 reception switch and the graceful-restart state
/// file are startup-armed surfaces: a SIGHUP that flips either
/// reports the restart rather than half-applying (the locator walk
/// would miss every Locator LSA already in the LSDB; the state file
/// is read at boot).
#[test]
fn reload_plan_v3_reports_srv6_receive_and_gr_state_file() {
    let mut cfg = reload_cfg_v3_two_interfaces();
    cfg.finalize().expect("config valid");
    let coord = super::Ospf3ReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_srv6_receive = !fresh.ospf_srv6_receive;
    fresh.ospf_gr_state_file = Some("/var/lib/lr/other-v3.gr".into());
    let lines = super::plan_ospf3_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("srv6_receive changes require a restart")),
        "the reception switch names its restart: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("gr_state_file changes require a restart")),
        "the state file names its restart: {lines:?}"
    );
    // An unchanged config carries neither line.
    let quiet = super::plan_ospf3_reload(&cfg, &coord).expect("valid fresh config");
    assert!(
        !quiet
            .iter()
            .any(|l| l.contains("srv6_receive") || l.contains("gr_state_file")),
        "an unchanged switch and file stay quiet: {quiet:?}"
    );
}

/// Consecutive reloads chain: the target tables advance at queue
/// time, so a second SIGHUP with the same configuration is a no-op.
#[test]
fn reload_plan_v3_chains_targets_so_a_repeat_is_a_noop() {
    let cfg = reload_cfg_v3_two_interfaces();
    let coord = super::Ospf3ReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_interfaces[0].cost = Some(50);
    super::plan_ospf3_reload(&fresh, &coord).expect("first reload queues");
    assert_eq!(coord.take_plans().len(), 1);
    let lines = super::plan_ospf3_reload(&fresh, &coord).expect("second reload");
    assert!(
        !lines.iter().any(|l| l.contains("queued")),
        "nothing queued on the repeat: {lines:?}"
    );
    assert!(coord.take_plans().is_empty());
}

// ---------------------------------------------------------------------------
// RFC 5340 Appendix C.3 - HelloInterval / RouterDeadInterval agreement
// ---------------------------------------------------------------------------

/// `v3_hello_intervals_match` accepts a Hello whose intervals equal the
/// receiving interface's and reports a mismatch otherwise; a configured
/// dead interval above the u16 wire field compares clamped, because the
/// transmitter clamps it the same way (a larger value can never arrive).
#[test]
fn v3_hello_intervals_match_accepts_and_rejects() {
    let body = HelloBody {
        network_mask: 1, // v3: the Interface ID slot
        hello_interval: 1,
        options: 0,
        priority: 1,
        dead_interval: 4,
        dr: 0,
        bdr: 0,
        neighbors: vec![],
    };
    assert!(
        v3_hello_intervals_match(&body, 1, 4),
        "matching intervals pass"
    );
    assert!(
        !v3_hello_intervals_match(&body, 2, 4),
        "a 1 s Hello against a 2 s interface is dropped"
    );
    assert!(
        !v3_hello_intervals_match(&body, 1, 8),
        "a 4 s Dead against an 8 s interface is dropped"
    );
    let clamped = HelloBody {
        dead_interval: u32::from(u16::MAX),
        ..body.clone()
    };
    assert!(
        v3_hello_intervals_match(&clamped, 1, 90_000),
        "a configured dead interval above the u16 field compares clamped"
    );
    assert!(
        !v3_hello_intervals_match(&body, 1, 90_000),
        "an unclamped comparison would drop every Hello from that interface"
    );
}

// ----- RFC 5340 section A.4.3.3: the receive-side packet checksum gate -----

const GATE_SRC: &str = "fe80::1:2:3:4"; // the peer's link-local
const GATE_DST: &str = "ff02::5"; // AllSPFRouters

/// One finalized v3 Hello - the exact wire bytes the daemon's egress
/// produces (codec output + `finalize_v3_packet` patch over the
/// pseudo-header).
fn checksummed_v3_packet() -> Vec<u8> {
    let mut bytes = minimal_v3_packet();
    let src = v6_octets(GATE_SRC);
    let dst = v6_octets(GATE_DST);
    assert!(lr_ospf::origination::finalize_v3_packet(
        &mut bytes, &src, &dst
    ));
    bytes
}

#[test]
fn v3_checksum_gate_passes_a_finalized_packet() {
    let bytes = checksummed_v3_packet();
    assert!(v3_packet_checksum_gate_ok(
        &OspfV3AuthState::default(),
        &bytes,
        GATE_SRC.parse().expect("src"),
        Some(GATE_DST.parse().expect("dst")),
    ));
}

#[test]
fn v3_checksum_gate_drops_a_corrupted_packet() {
    // A single flipped body byte - the wire form a bit error or an
    // injection produces. The checksum must not verify.
    let mut bytes = checksummed_v3_packet();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    assert!(!v3_packet_checksum_gate_ok(
        &OspfV3AuthState::default(),
        &bytes,
        GATE_SRC.parse().expect("src"),
        Some(GATE_DST.parse().expect("dst")),
    ));
}

#[test]
fn v3_checksum_gate_drops_a_wrong_pseudo_header() {
    // The packet verifies against (fe80::1:2:3:4 -> ff02::5); reading
    // it as sent to a different destination (the neighbor's unicast
    // link-local) must fail - the destination is part of the
    // pseudo-header, and treating any destination as valid would
    // void the check.
    let bytes = checksummed_v3_packet();
    assert!(!v3_packet_checksum_gate_ok(
        &OspfV3AuthState::default(),
        &bytes,
        GATE_SRC.parse().expect("src"),
        Some("fe80::9:9:9:9".parse().expect("dst")),
    ));
}

#[test]
fn v3_checksum_gate_skips_crypto_auth() {
    // RFC 7166 section 4.2: an authenticated packet carries checksum 0 - the
    // digest carries its integrity - so the gate does not apply (FRR
    // ospf6d gates on `oi->at_data.flags == 0` the same way).
    let bytes = minimal_v3_packet(); // checksum field zero, never finalized
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_version = "v3".to_string();
    cfg.ospf_auth.auth_type = Some("crypto".to_string());
    cfg.ospf_auth.key = Some("secret".to_string());
    let auth = build_ospf_v3_auth(&cfg);
    assert!(matches!(auth, OspfV3AuthState::Crypto(_)));
    assert!(v3_packet_checksum_gate_ok(
        &auth,
        &bytes,
        GATE_SRC.parse().expect("src"),
        Some(GATE_DST.parse().expect("dst")),
    ));
}

#[test]
fn v3_checksum_gate_without_a_reported_dst_degrades_open() {
    // A transport that reports no IPV6_PKTINFO destination cannot
    // reconstruct the pseudo-header; the packet keeps the remaining
    // receive gates (auth, hello agreement, source identity) - the
    // same degradation the LDP hop-limit check takes.
    let mut bytes = minimal_v3_packet(); // checksum zero: unverifiable bytes
    let last = bytes.len() - 1;
    bytes[last] = 0x7f;
    assert!(v3_packet_checksum_gate_ok(
        &OspfV3AuthState::default(),
        &bytes,
        GATE_SRC.parse().expect("src"),
        None,
    ));
}

#[test]
fn v3_checksum_gate_rejects_malformed_framing() {
    // A declared OSPF length that does not fit the datagram is not a
    // checksum case: the gate refuses before reading past the buffer
    // (the codec's framing rule rejects the same packet later).
    let mut bytes = minimal_v3_packet();
    bytes[2..4].copy_from_slice(&0xffffu16.to_be_bytes()); // length > buffer
    assert!(bytes.len() < 0xffff_usize);
    assert!(!v3_packet_checksum_gate_ok(
        &OspfV3AuthState::default(),
        &bytes,
        GATE_SRC.parse().expect("src"),
        Some(GATE_DST.parse().expect("dst")),
    ));
}

/// `v3_area_hello_options` derives the Hello Options word from the
/// area's `[[ospf.area]]` table: a normal (or undeclared) area carries
/// V6|E|R, a stub area clears the E-bit, an NSSA swaps it for the
/// N-bit (RFC 2328 section 10.5 carried over by RFC 5340 section A.2; RFC 3101
/// section 2.1).
#[test]
fn v3_area_hello_options_follow_area_type() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.ospf_areas = vec![
        crate::daemon_config::OspfAreaSpec {
            id: Some(1),
            kind: Some("stub".into()),
            ..Default::default()
        },
        crate::daemon_config::OspfAreaSpec {
            id: Some(2),
            kind: Some("nssa".into()),
            ..Default::default()
        },
    ];
    let v6r = OSPF_V3_OPT_V6 | OSPF_V3_OPT_R;
    // Undclared area: a normal area - E-bit set.
    assert_eq!(v3_area_hello_options(&cfg, 0), v6r | OSPF_V3_OPT_E);
    assert_eq!(v3_area_hello_options(&cfg, 9), v6r | OSPF_V3_OPT_E);
    // Stub: E clear, N clear.
    assert_eq!(v3_area_hello_options(&cfg, 1), v6r);
    // NSSA: E clear, N set.
    assert_eq!(v3_area_hello_options(&cfg, 2), v6r | OSPF_V3_OPT_N);
}

/// The receive-side Hello gate drops a Hello whose E/N bits disagree
/// with the receiving interface's area type (RFC 2328 section 10.5 on the v3
/// Options word): a stub-area interface rejects a normal-area peer's
/// Hello and an NSSA interface rejects a stub-area peer's, while the
/// agreeing pairs pass. Intervals still gate first.
#[test]
fn v3_hello_gate_drops_area_type_mismatch() {
    let hello = |options: u32| HelloBody {
        network_mask: 7,
        hello_interval: 10,
        options,
        priority: 1,
        dead_interval: 40,
        dr: 0,
        bdr: 0,
        neighbors: vec![],
    };
    let v6r = OSPF_V3_OPT_V6 | OSPF_V3_OPT_R;
    let normal_opts = v6r | OSPF_V3_OPT_E;
    let stub_opts = v6r;
    let nssa_opts = v6r | OSPF_V3_OPT_N;
    // Normal interface, agreeing peer: accepted.
    assert!(v3_hello_matches_interface(
        &hello(normal_opts),
        10,
        40,
        normal_opts
    ));
    // Normal interface, stub-area peer: dropped.
    assert!(!v3_hello_matches_interface(
        &hello(stub_opts),
        10,
        40,
        normal_opts
    ));
    // Stub interface, normal-area peer: dropped.
    assert!(!v3_hello_matches_interface(
        &hello(normal_opts),
        10,
        40,
        stub_opts
    ));
    // Stub interface, NSSA peer: dropped (the N-bit disagrees).
    assert!(!v3_hello_matches_interface(
        &hello(nssa_opts),
        10,
        40,
        stub_opts
    ));
    // NSSA interface, agreeing NSSA peer: accepted.
    assert!(v3_hello_matches_interface(
        &hello(nssa_opts),
        10,
        40,
        nssa_opts
    ));
    // Bits outside E/N (V6/R here, AT/L on the wire) never gate.
    assert!(v3_hello_matches_interface(
        &hello(normal_opts | 0x0400),
        10,
        40,
        normal_opts
    ));
    // Interval mismatch still drops regardless of options.
    assert!(!v3_hello_matches_interface(
        &hello(normal_opts),
        9,
        40,
        normal_opts
    ));
}

/// A fresh configuration that declares a stub area carries its kind
/// into the plan: the apply pass anchors a new area with its
/// configured kind (`with_ospf_area_type`), not Normal, so a stub
/// area added at reload never comes up advertising the E-bit. The
/// identity diff reports the `[[ospf.area]]` change as restart
/// required - the report is honest, the anchor still applies the
/// fresh kind for the area it creates.
#[test]
fn reload_plan_v3_carries_fresh_area_kinds() {
    let cfg = reload_cfg_v3_two_interfaces();
    let coord = super::Ospf3ReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    // A cost retune queues the plan; the fresh `[[ospf.area]]` table
    // rides along regardless of the ops (an Add that introduces the
    // area is the consumer, but the map is what the apply pass reads).
    fresh.ospf_interfaces[0].cost = Some(50);
    fresh.ospf_areas = vec![crate::daemon_config::OspfAreaSpec {
        id: Some(1),
        kind: Some("stub".into()),
        ..Default::default()
    }];
    let lines = super::plan_ospf3_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("area type changes require a restart")),
        "the area-table change is reported as restart required: {lines:?}"
    );
    let plans = coord.take_plans();
    assert_eq!(plans.len(), 1, "one plan queued");
    assert_eq!(
        plans[0].area_kinds.get(&1),
        Some(&lr_router::OspfAreaType::stub(
            crate::daemon_config::DEFAULT_STUB_METRIC
        )),
        "the plan carries area 1's stub kind"
    );
}

#[test]
fn v3_demux_header_reads_the_instance_id() {
    // RFC 5340 section A.3.1: byte 14 of the v3 header is the Instance ID -
    // the receive boundary's section 4.2.2 match key. The demux now surfaces
    // it so the pump can discard foreign-community packets.
    let mut pkt = minimal_v3_packet();
    pkt[14] = 9;
    let (rid, area, instance, len) = demux_header(&pkt).unwrap();
    assert_eq!(rid, 1);
    assert_eq!(area, 0);
    assert_eq!(instance, 9);
    assert_eq!(len as usize, pkt.len());
    // A short buffer still refuses the parse.
    let short = &pkt[..15];
    assert!(demux_header(short).is_none());
}

#[test]
fn v3_interface_resolves_the_instance_id() {
    // The resolve path carries the configured Instance ID onto the
    // live interface - 0 (RFC 5340 section 4.2.2 default) when unset.
    let spec = crate::daemon_config::OspfIfSpec {
        name: Some("lo".into()),
        instance_id: Some(4),
        ..Default::default()
    };
    let mut cfg = DaemonConfig::with_defaults();
    cfg.ospf_version = "v3".to_string();
    // resolve_interface touches the kernel for the transport; the
    // effective half is the pure resolution the reload path uses, so
    // the test drives Ospf3IfEffective::resolve - the same
    // spec.instance_id -> instance_id mapping resolve_interface runs.
    let eff = Ospf3IfEffective::resolve(&cfg, &spec).expect("resolves");
    assert_eq!(eff.instance_id, 4);
    let spec_default = crate::daemon_config::OspfIfSpec {
        name: Some("lo".into()),
        ..Default::default()
    };
    let eff_default = Ospf3IfEffective::resolve(&cfg, &spec_default).expect("resolves");
    assert_eq!(eff_default.instance_id, 0);
}

/// An Instance ID change is an identity change (RFC 5340 section A.3.1): the
/// adjacency must re-form on the new community, so the plan restarts
/// the unit instead of retuning parameters in place. The restart's
/// Add op re-resolves the interface, which binds the v6 raw transport
/// -- without CAP_NET_RAW the plan cannot complete, so the test skips
/// the same way the kernel-gated suites do (run as root or in a
/// rootless netns to exercise it).
#[test]
fn reload_plan_v3_restarts_an_instance_id_change() {
    let cfg = reload_cfg_v3_two_interfaces();
    let coord = super::Ospf3ReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_interfaces[0].instance_id = Some(6);
    let lines = match super::plan_ospf3_reload(&fresh, &coord) {
        Ok(lines) => lines,
        Err(e)
            if e.contains("raw OSPF sockets need root")
                || e.contains("unknown interface")
                || e.contains("no IPv6 link-local address") =>
        {
            eprintln!("SKIP: the restart's Add op cannot resolve a raw v6 transport here ({e})");
            return;
        }
        Err(e) => panic!("valid fresh config: {e}"),
    };
    assert!(
        lines
            .iter()
            .any(|l| l.contains("eth0 restarted (identity change")),
        "the restart line names the identity change: {lines:?}"
    );
    let plans = coord.take_plans();
    assert_eq!(plans.len(), 1, "one plan queued");
    assert!(
        matches!(&plans[0].ops[0], super::Ospf3IfOp::Remove(name) if name == "eth0"),
        "the first op tears eth0 down"
    );
    assert!(
        matches!(&plans[0].ops[1], super::Ospf3IfOp::Add(_)),
        "the second op installs the re-resolved interface"
    );
}

// ---------------------------------------------------------------------
// ASBR transition latching - pump_reoriginate's E-bit arm. The v2
// daemon re-originates every area's Router-LSA when the router's AS
// boundary status flips (RFC 2328 A.4.2); the v3 daemon missed the
// mirror, so the first redistribution waited out the 1800 s refresh
// before the Router-LSA carried the E bit (RFC 5340 A.4.3 / RFC 8362)
// - while the type-5 LSAs flooded immediately, receivers gate
// external-route calculation on that bit (RFC 2328 section 16.4).

/// The first redistribution schedules a Router-LSA re-origination for
/// every anchored area, and the re-origination carries the E bit.
#[test]
fn pump_reoriginate_reschedules_on_the_asbr_transition() {
    let mut daemon = gr_status_test_daemon_v3(BTreeMap::new(), BTreeMap::new());
    // A real anchor session so the area is registered and the
    // re-originated LSU has somewhere to land.
    let h = {
        let mut router = daemon.router.write().unwrap();
        router
            .add_session(lr_router::session::SessionConfig::ospfv3(
                RouterId::from_u32(0x0a00_0001),
                0,
            ))
            .unwrap()
    };
    daemon.anchors = BTreeMap::from([(0u32, h)]);

    daemon.pump_reoriginate(1_000);
    assert!(
        daemon.pending_reorig.is_empty(),
        "a steady non-ASBR does not re-originate"
    );

    let dest = lr_ospf::lsa::v3::V3ExternalDestination {
        prefix: "2001:db8:f::/48".parse().unwrap(),
        metric: 20,
        type2: false,
        forwarding_addr: None,
        route_tag: None,
    };
    assert!(
        daemon.router.write().unwrap().ospf_redistribute_v3(dest),
        "the redistribution is accepted"
    );

    daemon.pump_reoriginate(2_000);
    assert!(
        daemon.pending_reorig.contains_key(&0),
        "the ASBR transition schedules the Router-LSA re-origination"
    );

    // The latched status matches now: re-scheduling stays off. The
    // scheduled entry is due at 3_500 and fires the re-origination,
    // whose Router-LSA must carry the E bit.
    daemon.pump_reoriginate(3_000);
    assert_eq!(
        daemon.pending_reorig.len(),
        1,
        "no oscillation while the ASBR status is stable"
    );
    daemon.pump_reoriginate(3_500);
    assert!(
        daemon.pending_reorig.is_empty(),
        "the scheduled re-origination fired"
    );
    let router = daemon.router.read().unwrap();
    let lsa = router
        .ospf_area_lsa(0, LS_TYPE_ROUTER, 0, 0)
        .expect("the re-originated Router-LSA reached the LSDB");
    assert_ne!(
        lsa.body.first().copied().unwrap_or(0) & ROUTER_BIT_E,
        0,
        "the ASBR Router-LSA carries the E bit (RFC 5340 A.4.3)"
    );
}
