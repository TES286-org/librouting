use super::*;
use crate::daemon_config::DEFAULT_STUB_METRIC;
use lr_ospf::origination::v2_packet_checksum_ok;

/// A detached router for [`super::OspfReloadCoord::new`] in the reload
/// plan tests: the plans this suite exercises never apply to the
/// router (no interface ops queue under test), but the coord carries
/// one so the live SPF-throttle re-arm has its apply target.
fn fresh_reload_router() -> std::sync::Arc<std::sync::RwLock<lr_router::DefaultRouter>> {
    std::sync::Arc::new(std::sync::RwLock::new(lr_router::DefaultRouter::new()))
}

#[test]
fn strip_ipv4_header_extracts_ospf() {
    let pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        7,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    // Simulate a raw-socket datagram: 20-byte IP header (protocol 89)
    // in front of the OSPF packet.
    let mut dg = vec![0u8; 20];
    dg[0] = 0x45; // IPv4, IHL 5
    dg[9] = 89; // OSPF
    dg.extend_from_slice(&pkt);
    let stripped = strip_ipv4_header(&dg).unwrap();
    assert_eq!(stripped, &pkt[..]);
    // Non-OSPF protocol, wrong version, truncated -> None.
    let mut other = dg.clone();
    other[9] = 6; // TCP
    assert!(strip_ipv4_header(&other).is_none());
    let mut v6 = dg.clone();
    v6[0] = 0x65;
    assert!(strip_ipv4_header(&v6).is_none());
    assert!(strip_ipv4_header(&dg[..12]).is_none());
}

/// The auth-drop warning reads the sender's router id out of the
/// packet it is about to report. `authenticated_ospf_packet` rejects payloads
/// shorter than the OSPF header, and the IP header only guarantees a
/// 20-byte datagram - so a 4..7-byte OSPF payload reaches the warn
/// block and the id read must not index past the buffer. The v3
/// daemon length-gates its inbound path; this pins the v2 guard.
#[test]
fn ospf_router_id_read_never_panics_on_short_payloads() {
    // A SimplePassword config is what makes authenticated_ospf_packet return
    // None for a short payload in the first place.
    let mut auth = OspfAuthState::Simple(lr_ospf::auth::SimplePassword::new(b"secret12"));
    for len in 0..8 {
        let short = vec![0u8; len];
        assert!(
            authenticated_ospf_packet(&mut auth, &short, Ipv4Addr::from([10, 0, 0, 1])).is_none(),
            "short payload is rejected before the warn block"
        );
        assert_eq!(ospf_router_id(&short), 0, "no id to read at len {len}");
    }
    // A full header carries the id at 4..8.
    let mut pkt = vec![0u8; 24];
    pkt[4..8].copy_from_slice(&0x0a00_0001u32.to_be_bytes());
    assert_eq!(ospf_router_id(&pkt), 0x0a00_0001);
}

#[test]
fn demux_header_parses_and_rejects() {
    let pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        7,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![0x0a00_0002],
    )
    .unwrap();
    let (rid, area, len) = demux_header(&pkt).unwrap();
    assert_eq!(rid, 0x0a00_0001);
    assert_eq!(area, 7);
    assert_eq!(len as usize, pkt.len());
    // Short / wrong version / bad length -> None.
    assert!(demux_header(&pkt[..20]).is_none());
    let mut v3 = pkt.clone();
    v3[0] = 3;
    assert!(demux_header(&v3).is_none());
    let mut bad_len = pkt.clone();
    bad_len[3] = 0xff; // length > buffer
    assert!(demux_header(&bad_len).is_none());
}

#[test]
fn area_kind_mapping() {
    use lr_router::OspfAreaType;
    let mut spec = OspfAreaSpec {
        id: Some(1),
        kind: Some("stub".into()),
        no_summary: Some(false),
        stub_metric: Some(42),
    };
    assert_eq!(area_kind(&spec), Some(OspfAreaType::stub(42)));
    spec.no_summary = Some(true);
    assert_eq!(area_kind(&spec), Some(OspfAreaType::stub_no_summary(42)));
    spec.kind = Some("nssa".into());
    assert_eq!(area_kind(&spec), Some(OspfAreaType::nssa_no_summary(42)));
    spec.no_summary = Some(false);
    spec.stub_metric = None;
    assert_eq!(
        area_kind(&spec),
        Some(OspfAreaType::nssa(DEFAULT_STUB_METRIC))
    );
    // normal / unset -> no router call needed.
    spec.kind = None;
    assert_eq!(area_kind(&spec), None);
    spec.kind = Some("normal".into());
    assert_eq!(area_kind(&spec), None);
}

// ---------------------------------------------------------------------------
// OSPFv2 SimplePassword auth - RFC 2328 section D wiring.
// The daemon signs every outgoing packet with the configured password
// (au_type = 1 + 8-byte auth_data) and drops received packets whose
// au_type or auth_data do not match (section D.1 "If the authentication
// proves unsuccessful, the packet is dropped"). Crypto auth (AuType 2,
// RFC 5709) is a follow-up - the wire codec and `CryptoAuth` helper
// already exist in `lr_ospf::auth::crypto`; the daemon wiring
// (per-packet trailer append + anti-replay state) is the next slice.
// ---------------------------------------------------------------------------

/// A freshly encoded OSPFv2 Hello with no auth applied has au_type = 0
/// (NullAuth) and an all-zero auth_data field - the codec default.
#[test]
fn build_hello_emits_null_auth_by_default() {
    let pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    // au_type is at offset 14..16, auth_data at 16..24.
    assert_eq!(
        u16::from_be_bytes([pkt[14], pkt[15]]),
        0,
        "NullAuth au_type"
    );
    assert_eq!(&pkt[16..24], &[0u8; 8], "all-zero auth_data");
}

/// `apply_ospf_auth(None, ...)` is a no-op: the packet is unchanged.
/// Returns `false` so the caller knows the existing checksum stands.
#[test]
fn apply_ospf_auth_null_is_noop() {
    let mut pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    finalize_v2_packet(&mut pkt);
    let before = pkt.clone();
    let mut auth = OspfAuthState::None;
    let applied = apply_ospf_auth(&mut auth, &mut pkt);
    assert!(!applied, "NullAuth apply returns false");
    assert_eq!(pkt, before, "NullAuth apply is a no-op");
}

/// `apply_ospf_auth(Some(...), ...)` writes au_type = 1, the password
/// into auth_data, and zeroes the checksum (so the caller can
/// `finalize_v2_packet` to recompute). Returns `true`.
#[test]
fn apply_ospf_auth_simple_password_writes_au_type_and_auth_data() {
    let mut pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    finalize_v2_packet(&mut pkt); // router-like checksum
    let mut auth = OspfAuthState::Simple(lr_ospf::auth::SimplePassword::new(b"secret12"));
    let applied = apply_ospf_auth(&mut auth, &mut pkt);
    assert!(applied, "SimplePassword apply returns true");
    assert_eq!(
        u16::from_be_bytes([pkt[14], pkt[15]]),
        1,
        "au_type = 1 (SimplePassword)"
    );
    assert_eq!(&pkt[16..24], b"secret12", "auth_data = password");
    assert_eq!(
        u16::from_be_bytes([pkt[12], pkt[13]]),
        0,
        "checksum zeroed (caller must finalize_v2_packet)"
    );
}

/// After apply + finalize, the packet carries a valid section A.1 checksum
/// (the v2_packet_checksum_ok verifier confirms). This is the contract
/// every send path in the daemon relies on.
#[test]
fn apply_ospf_auth_then_finalize_produces_valid_checksum() {
    let mut pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    let mut auth = OspfAuthState::Simple(lr_ospf::auth::SimplePassword::new(b"secure!!!"));
    apply_ospf_auth(&mut auth, &mut pkt);
    finalize_v2_packet(&mut pkt);
    assert!(
        v2_packet_checksum_ok(&pkt),
        "post-auth finalize produces a section A.1-valid checksum"
    );
}

/// `authenticated_ospf_packet(None, ...)` accepts an AuType-0 packet
/// (NullAuth) and rejects one declaring any other authentication type:
/// RFC 2328 section D.5 requires the packet's Autype to match the receiving
/// interface's setting - BIRD's `ospf_pkt_checkauth2` holds the same
/// gate ("authentication method mismatch"). The AuType-2 case is the
/// security-relevant one: without the check, a packet declaring
/// crypto-auth slips through NullAuth AND the checksum gate's crypto
/// exemption with zero integrity verification.
#[test]
fn authenticated_ospf_packet_null_requires_matching_au_type() {
    let pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    let mut auth = OspfAuthState::None;
    assert!(
        authenticated_ospf_packet(&mut auth, &pkt, Ipv4Addr::from([10, 0, 0, 1])).is_some(),
        "NullAuth accepts an AuType-0 packet"
    );
    // AuType 1 under NullAuth: a section D.5 method mismatch, discarded.
    let mut au1 = pkt.clone();
    au1[14..16].copy_from_slice(&1u16.to_be_bytes());
    assert!(
        authenticated_ospf_packet(&mut auth, &au1, Ipv4Addr::from([10, 0, 0, 1])).is_none(),
        "an AuType-1 packet on a NullAuth interface is a method mismatch (RFC 2328 section D.5)"
    );
    // AuType 2 under NullAuth: the path that used to reach the LSDB
    // with no checksum and no digest - the crypto exemption in
    // `v2_packet_checksum_gate_ok` must not open under a strategy
    // that never verifies a digest.
    let mut au2 = pkt.clone();
    au2[14..16].copy_from_slice(&2u16.to_be_bytes());
    assert!(
        authenticated_ospf_packet(&mut auth, &au2, Ipv4Addr::from([10, 0, 0, 1])).is_none(),
        "an AuType-2 packet on a NullAuth interface is a method mismatch (RFC 2328 section D.5)"
    );
}

/// `authenticated_ospf_packet(Some(...), ...)` accepts a packet signed with
/// the same password and rejects one with a different password, a
/// different au_type, or a truncated header.
#[test]
fn authenticated_ospf_packet_simple_password_round_trip() {
    let mut pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    let mut auth = OspfAuthState::Simple(lr_ospf::auth::SimplePassword::new(b"secret12"));
    apply_ospf_auth(&mut auth, &mut pkt);
    assert!(
        authenticated_ospf_packet(&mut auth, &pkt, Ipv4Addr::from([10, 0, 0, 1])).is_some(),
        "signed packet verifies against the same password"
    );
    // Wrong password -> reject.
    let mut wrong = OspfAuthState::Simple(lr_ospf::auth::SimplePassword::new(b"WRONG!!!1"));
    assert!(
        authenticated_ospf_packet(&mut wrong, &pkt, Ipv4Addr::from([10, 0, 0, 1])).is_none(),
        "packet signed with 'secret12' does not verify against 'WRONG!!!1'"
    );
    // Tampered auth_data -> reject.
    let mut tampered = pkt.clone();
    tampered[16] ^= 0xff;
    assert!(
        authenticated_ospf_packet(&mut auth, &tampered, Ipv4Addr::from([10, 0, 0, 1])).is_none(),
        "tampered auth_data is rejected"
    );
    // Wrong au_type -> reject.
    let mut wrong_au = pkt.clone();
    wrong_au[14..16].copy_from_slice(&0u16.to_be_bytes()); // NullAuth
    assert!(
        authenticated_ospf_packet(&mut auth, &wrong_au, Ipv4Addr::from([10, 0, 0, 1])).is_none(),
        "au_type = 0 under SimplePassword config is rejected"
    );
    // Truncated header -> reject.
    assert!(
        authenticated_ospf_packet(&mut auth, &pkt[..20], Ipv4Addr::from([10, 0, 0, 1])).is_none(),
        "truncated header is rejected"
    );
}

/// `build_ospf_auth` returns `OspfAuthState::None` for `null` (the
/// default), `OspfAuthState::Simple` for `simple`, and
/// `OspfAuthState::Crypto` for `crypto`.
#[test]
fn build_ospf_auth_maps_config_to_strategy() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".into();
    assert!(
        matches!(build_ospf_auth(&cfg), OspfAuthState::None),
        "default is NullAuth"
    );

    cfg.ospf_auth = crate::daemon_config::OspfAuthSpec {
        auth_type: Some("null".into()),
        password: None,
        key: None,
        key_id: None,
        algorithm: None,
    };
    assert!(
        matches!(build_ospf_auth(&cfg), OspfAuthState::None),
        "explicit null -> NullAuth"
    );

    cfg.ospf_auth = crate::daemon_config::OspfAuthSpec {
        auth_type: Some("simple".into()),
        password: Some("secret12".into()),
        key: None,
        key_id: None,
        algorithm: None,
    };
    let auth = build_ospf_auth(&cfg);
    match auth {
        OspfAuthState::Simple(s) => assert_eq!(&s.password, b"secret12"),
        other => panic!("expected Simple, got {other:?}"),
    }

    // Empty password -> all-zero credential (wire-valid, weak).
    cfg.ospf_auth = crate::daemon_config::OspfAuthSpec {
        auth_type: Some("simple".into()),
        password: Some("".into()),
        key: None,
        key_id: None,
        algorithm: None,
    };
    let auth = build_ospf_auth(&cfg);
    match auth {
        OspfAuthState::Simple(s) => assert_eq!(
            &s.password, &[0u8; 8],
            "empty password -> all-zero credential"
        ),
        other => panic!("expected Simple, got {other:?}"),
    }

    // Crypto -> CryptoAuth with the default HMAC-SHA-256.
    cfg.ospf_auth = crate::daemon_config::OspfAuthSpec {
        auth_type: Some("crypto".into()),
        password: None,
        key: Some("shared-secret".into()),
        key_id: Some(7),
        algorithm: None,
    };
    let auth = build_ospf_auth(&cfg);
    match auth {
        OspfAuthState::Crypto(arc) => {
            let ca = arc.lock().unwrap();
            assert_eq!(ca.key_id, 7);
            assert_eq!(ca.algorithm, lr_ospf::auth::CryptoAlgorithm::HmacSha256);
            assert_eq!(ca.key, b"shared-secret".to_vec());
        }
        other => panic!("expected Crypto, got {other:?}"),
    }

    // Crypto -> HMAC-SHA-1 when algorithm = "hmac-sha1".
    cfg.ospf_auth = crate::daemon_config::OspfAuthSpec {
        auth_type: Some("crypto".into()),
        password: None,
        key: Some("shared-secret".into()),
        key_id: Some(7),
        algorithm: Some("hmac-sha1".into()),
    };
    let auth = build_ospf_auth(&cfg);
    match auth {
        OspfAuthState::Crypto(arc) => {
            let ca = arc.lock().unwrap();
            assert_eq!(ca.algorithm, lr_ospf::auth::CryptoAlgorithm::HmacSha1);
        }
        other => panic!("expected Crypto, got {other:?}"),
    }
}

/// Config-parse coverage for `[ospf.auth]`: `type` and `password` keys,
/// the `simple` strategy, the `crypto` alias `md5` (now accepted
/// rather than rejected), and the alias `auth_type` for `type`.
#[test]
fn parse_ospf_auth_simple_password() {
    use crate::daemon_config::parse_toml_subset;
    let toml = r#"
[ospf.auth]
type = "simple"
password = "secret12"
"#;
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(toml, &mut cfg).unwrap();
    assert_eq!(cfg.ospf_auth.effective_type(), "simple");
    assert_eq!(cfg.ospf_auth.password.as_deref(), Some("secret12"));
}

#[test]
fn parse_ospf_auth_crypto_aliases_md5_and_message_digest() {
    use crate::daemon_config::parse_toml_subset;
    for alias in ["md5", "crypto", "message-digest"] {
        let toml = format!(
            r#"
[ospf.auth]
type = "{alias}"
key = "shared-secret"
key_id = 1
"#
        );
        let mut cfg = DaemonConfig::with_defaults();
        parse_toml_subset(&toml, &mut cfg)
            .unwrap_or_else(|e| panic!("alias '{alias}' rejected: {e}"));
        assert_eq!(
            cfg.ospf_auth.effective_type(),
            "crypto",
            "alias '{alias}' -> crypto"
        );
        assert_eq!(cfg.ospf_auth.key.as_deref(), Some("shared-secret"));
        assert_eq!(cfg.ospf_auth.key_id, Some(1));
    }
}

#[test]
fn parse_ospf_auth_crypto_keys_and_algorithm() {
    use crate::daemon_config::parse_toml_subset;
    let toml = r#"
[ospf.auth]
type = "crypto"
key = "shared-secret"
key_id = 7
algorithm = "hmac-sha1"
"#;
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(toml, &mut cfg).unwrap();
    assert_eq!(cfg.ospf_auth.effective_type(), "crypto");
    assert_eq!(cfg.ospf_auth.key.as_deref(), Some("shared-secret"));
    assert_eq!(cfg.ospf_auth.key_id, Some(7));
    assert_eq!(cfg.ospf_auth.effective_algorithm(), "hmac-sha1");
}

#[test]
fn parse_ospf_auth_crypto_algorithm_aliases() {
    use crate::daemon_config::parse_toml_subset;
    // All accepted spellings of HMAC-SHA-256.
    for spelling in ["hmac-sha256", "hmac-sha-256", "sha256"] {
        let toml = format!(
            r#"
[ospf.auth]
type = "crypto"
key = "shared-secret"
key_id = 1
algorithm = "{spelling}"
"#
        );
        let mut cfg = DaemonConfig::with_defaults();
        parse_toml_subset(&toml, &mut cfg).unwrap_or_else(|e| panic!("spelling '{spelling}': {e}"));
        assert_eq!(cfg.ospf_auth.algorithm.as_deref(), Some("hmac-sha256"));
    }
    // All accepted spellings of HMAC-SHA-1.
    for spelling in ["hmac-sha1", "hmac-sha-1", "sha1"] {
        let toml = format!(
            r#"
[ospf.auth]
type = "crypto"
key = "shared-secret"
key_id = 1
algorithm = "{spelling}"
"#
        );
        let mut cfg = DaemonConfig::with_defaults();
        parse_toml_subset(&toml, &mut cfg).unwrap_or_else(|e| panic!("spelling '{spelling}': {e}"));
        assert_eq!(cfg.ospf_auth.algorithm.as_deref(), Some("hmac-sha1"));
    }
}

#[test]
fn parse_ospf_auth_unknown_algorithm_rejected() {
    use crate::daemon_config::parse_toml_subset;
    let toml = r#"
[ospf.auth]
type = "crypto"
key = "shared-secret"
key_id = 1
algorithm = "md5"
"#;
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(toml, &mut cfg).unwrap_err();
    assert!(
        err.contains("unknown ospf.auth algorithm"),
        "unknown algorithm rejected, got: {err}"
    );
}

#[test]
fn parse_ospf_auth_unknown_type_rejected() {
    use crate::daemon_config::parse_toml_subset;
    let toml = r#"
[ospf.auth]
type = "kerberos"
"#;
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(toml, &mut cfg).unwrap_err();
    assert!(
        err.contains("unknown ospf.auth type"),
        "unknown type rejected, got: {err}"
    );
}

#[test]
fn parse_ospf_auth_unknown_key_rejected() {
    use crate::daemon_config::parse_toml_subset;
    let toml = r#"
[ospf.auth]
type = "null"
bogus_key = 1
"#;
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(toml, &mut cfg).unwrap_err();
    assert!(
        err.contains("unknown ospf_auth key 'bogus_key'"),
        "unknown key rejected (typo protection), got: {err}"
    );
}

/// `simple` auth without a `password` key fails closed at finalize
/// time - the operator almost certainly forgot the line.
#[test]
fn finalize_ospf_auth_simple_without_password_fails_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".into();
    cfg.ospf_interfaces.push(crate::daemon_config::OspfIfSpec {
        name: Some("lo".into()),
        ..Default::default()
    });
    cfg.ospf_auth = crate::daemon_config::OspfAuthSpec {
        auth_type: Some("simple".into()),
        password: None,
        key: None,
        key_id: None,
        algorithm: None,
    };
    let err = cfg.finalize().unwrap_err();
    assert!(
        err.contains("type = \"simple\" requires a 'password'"),
        "missing password rejected at finalize, got: {err}"
    );
}

/// `simple` auth with a >8-byte password is accepted (the daemon
/// truncates to 8 bytes per RFC 2328 section D.2) but emits a warning so the
/// operator notices the truncation.
#[test]
fn finalize_ospf_auth_long_password_warns() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".into();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.ospf_interfaces.push(crate::daemon_config::OspfIfSpec {
        name: Some("lo".into()),
        ..Default::default()
    });
    cfg.ospf_auth = crate::daemon_config::OspfAuthSpec {
        auth_type: Some("simple".into()),
        password: Some("abcdefghij".into()), // 10 bytes
        key: None,
        key_id: None,
        algorithm: None,
    };
    cfg.finalize().unwrap();
    assert!(
        cfg.warnings.iter().any(|w| w.contains("truncates to 8")),
        "long password warns, got warnings: {:?}",
        cfg.warnings
    );
    // The warning must not echo the password itself - it reaches the
    // startup log, the SIGHUP/API reload receipt and the
    // `config check` output, none of which are secret material.
    assert!(
        cfg.warnings.iter().all(|w| !w.contains("abcdefghij")),
        "the password never appears in a warning: {:?}",
        cfg.warnings
    );
}

// ---------------------------------------------------------------------------
// OSPFv2 Crypto auth - RFC 2328 section D.3 + RFC 5709 daemon wiring.
// The daemon signs every outgoing packet with au_type = 2 + the
// section D.3 Figure 18 auth_data field (0(2) | Key ID | Auth Data Len |
// Crypto Seq) and the RFC 5709 section 3.3 (4) trailer (the bare HMAC-SHA
// digest), and verifies the trailer on every received packet, including
// the section D.5.3 anti-replay crypto_seq check.
// ---------------------------------------------------------------------------

/// `apply_ospf_auth(Crypto, ...)` writes au_type = 2, the RFC 2328
/// section D.3 Figure 18 auth_data field (`0(2) | key_id | auth_data_len |
/// crypto_seq(4)`), and appends the RFC 5709 section 3.3 (4) trailer - the
/// bare HMAC-SHA-256 digest. The trailer length is 32 for SHA-256
/// (RFC 5709 section 2.2 - the Key ID, Auth Data Len and Crypto Seq live in
/// the header, not the trailer), so the packet grows by 32 bytes.
///
/// RFC 2328 section D.4.3(2): the checksum field stays 0 on the wire - the FRR
/// (`ospf_fill_header`) and BIRD (`ospf_pkt_finalize2`) form; the digest,
/// not the checksum, carries the packet's integrity.
#[test]
fn apply_ospf_auth_crypto_appends_trailer_and_sets_header_fields() {
    let mut pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    let body_len = pkt.len();
    finalize_v2_packet(&mut pkt);
    let mut auth = OspfAuthState::Crypto(Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(
        7,
        b"shared-secret".to_vec(),
    ))));
    let applied = apply_ospf_auth(&mut auth, &mut pkt);
    assert!(applied, "Crypto apply returns true");
    assert_eq!(
        u16::from_be_bytes([pkt[14], pkt[15]]),
        2,
        "au_type = 2 (Crypto)"
    );
    // RFC 2328 section D.4.3(2): the checksum field is not calculated under
    // crypto auth - the wire form carries 0, matching FRR and BIRD.
    assert_eq!(
        u16::from_be_bytes([pkt[12], pkt[13]]),
        0,
        "checksum stays 0 on the wire (section D.4.3(2))"
    );
    // Header auth_data (RFC 2328 section D.3, Figure 18): 0(2) | key_id |
    // auth_data_len (1, = 32 for SHA-256) | crypto_seq (4, big-endian).
    assert_eq!(&pkt[16..18], &[0u8, 0u8], "auth_data reserved zeros lead");
    assert_eq!(pkt[18], 7, "auth_data.key_id = 7 at field byte 2");
    assert_eq!(pkt[19], 32, "auth_data.auth_data_len = 32 (SHA-256 digest)");
    let seq = u32::from_be_bytes([pkt[20], pkt[21], pkt[22], pkt[23]]);
    assert_eq!(seq, 1, "first packet's crypto_seq = 1 (advance_seq ran)");
    // The trailer is appended after the body: the bare digest, 32 bytes
    // for SHA-256 (RFC 5709 section 3.3 (4) - no Key ID / length / sequence
    // bytes lead it; those live in the header field asserted above).
    let trailer_len = 32;
    assert_eq!(pkt.len(), body_len + trailer_len, "trailer appended");
    let digest = &pkt[body_len..];
    // The HMAC-SHA-256 digest is non-zero on any real input (an
    // all-zero digest would be a hash collision coincidence we
    // cannot engineer).
    assert_ne!(digest, &[0u8; 32], "digest is not all zeros");
    // The OSPF length field at offset 2..4 stays at the body length
    // (RFC 5709 section 3 - the trailer is NOT counted in the OSPF length).
    let ospf_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    assert_eq!(
        ospf_len, body_len,
        "OSPF length stays at body length (trailer excluded)"
    );
}

/// `apply_ospf_auth` advances the crypto_seq on every call so the
/// anti-replay window sees a strictly larger value on every packet
/// (RFC 2328 section D.3.2).
#[test]
fn apply_ospf_auth_crypto_advances_seq_monotonically() {
    let mut auth = OspfAuthState::Crypto(Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(
        1,
        b"shared-secret".to_vec(),
    ))));
    let build = || {
        build_hello(
            RouterId::from_u32(0x0a00_0001),
            0,
            &HelloWire {
                network_mask: 0xffff_ff00,
                hello_interval: 10,
                options: 0x02,
                dead_interval: 40,
                priority: 1,
                dr: 0,
                bdr: 0,
            },
            vec![],
        )
        .unwrap()
    };
    let mut seqs = Vec::new();
    for _ in 0..3 {
        let mut pkt = build();
        apply_ospf_auth(&mut auth, &mut pkt);
        let seq = u32::from_be_bytes([pkt[20], pkt[21], pkt[22], pkt[23]]);
        seqs.push(seq);
    }
    assert_eq!(
        seqs,
        vec![1, 2, 3],
        "crypto_seq is 1, 2, 3 across three packets"
    );
}

/// `apply_ospf_auth(Crypto, ...)` with HMAC-SHA-1 produces a 20-byte trailer
/// (the bare SHA-1 digest, per RFC 5709 section 3.3 (4) and section 2.1).
#[test]
fn apply_ospf_auth_crypto_hmac_sha1_trailer_length() {
    let mut pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    let body_len = pkt.len();
    let mut auth = OspfAuthState::Crypto(Arc::new(Mutex::new(
        lr_ospf::auth::CryptoAuth::new(1, b"shared-secret".to_vec()).with_sha1(),
    )));
    apply_ospf_auth(&mut auth, &mut pkt);
    assert_eq!(
        pkt.len(),
        body_len + 20,
        "trailer = the bare 20-byte SHA-1 digest"
    );
    assert_eq!(pkt[19], 20, "auth_data_len = 20 (SHA-1 digest length)");
}

/// `authenticated_ospf_packet(Crypto, ...)` round-trips: a packet signed by
/// `apply_ospf_auth` verifies against the same key. The anti-replay
/// record updates per source so later packets verify too, and a
/// second neighbor's low sequence is not a replay of the first
/// neighbor's (RFC 2328 section D.5.3(2) keeps the record per sending
/// neighbor).
#[test]
fn authenticated_ospf_packet_crypto_round_trip() {
    let key = b"shared-secret".to_vec();
    let sender = Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(1, key.clone())));
    let mut receiver =
        OspfAuthState::Crypto(Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(1, key))));
    let peer_a = Ipv4Addr::from([10, 0, 0, 1]);
    for i in 1..=3 {
        let mut pkt = build_hello(
            RouterId::from_u32(0x0a00_0001),
            0,
            &HelloWire {
                network_mask: 0xffff_ff00,
                hello_interval: 10,
                options: 0x02,
                dead_interval: 40,
                priority: 1,
                dr: 0,
                bdr: 0,
            },
            vec![],
        )
        .unwrap();
        let mut send_auth = OspfAuthState::Crypto(Arc::clone(&sender));
        apply_ospf_auth(&mut send_auth, &mut pkt);
        finalize_v2_packet(&mut pkt);
        assert!(
            authenticated_ospf_packet(&mut receiver, &pkt, peer_a).is_some(),
            "packet #{i} verifies against the same key"
        );
    }

    // A second neighbor on the same segment: its sequence 1 must not
    // be measured against neighbor A's recorded 3 - with the previous
    // shared record the packet was rejected and the adjacency could
    // never form.
    let mut fresh = lr_ospf::auth::CryptoAuth::new(1, b"shared-secret".to_vec());
    fresh.crypto_seq = 1;
    let mut pkt = build_hello(
        RouterId::from_u32(0x0a00_0002),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    let mut send_auth = OspfAuthState::Crypto(Arc::new(Mutex::new(fresh)));
    apply_ospf_auth(&mut send_auth, &mut pkt);
    finalize_v2_packet(&mut pkt);
    assert!(
        authenticated_ospf_packet(&mut receiver, &pkt, Ipv4Addr::from([10, 0, 0, 2])).is_some(),
        "neighbor B's sequence 1 is not a replay of neighbor A's sequence 3"
    );
}

/// `authenticated_ospf_packet(Crypto, ...)` rejects a packet whose trailer
/// was tampered with (a single bit flip in the digest). The MAC
/// comparison fails and the packet is dropped (RFC 2328 section D.1).
#[test]
fn authenticated_ospf_packet_crypto_rejects_tampered_digest() {
    let key = b"shared-secret".to_vec();
    let mut auth = OspfAuthState::Crypto(Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(
        1,
        key.clone(),
    ))));
    let mut pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    let mut send_auth =
        OspfAuthState::Crypto(Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(1, key))));
    apply_ospf_auth(&mut send_auth, &mut pkt);
    finalize_v2_packet(&mut pkt);
    // Tamper with the digest (the very last byte of the trailer).
    let last = pkt.len() - 1;
    pkt[last] ^= 0xff;
    assert!(
        authenticated_ospf_packet(&mut auth, &pkt, Ipv4Addr::from([10, 0, 0, 1])).is_none(),
        "tampered digest is rejected"
    );
}

/// `authenticated_ospf_packet(Crypto, ...)` rejects a packet whose Key ID
/// does not match the configured key (RFC 2328 section D.3.3 - "If there
/// is no authentication data for this Key ID in the LSA, the packet
/// is dropped").
#[test]
fn authenticated_ospf_packet_crypto_rejects_wrong_key_id() {
    let key = b"shared-secret".to_vec();
    let mut auth = OspfAuthState::Crypto(Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(
        7,
        key.clone(),
    ))));
    let mut pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    let mut send_auth = OspfAuthState::Crypto(Arc::new(Mutex::new(
        // Different key_id (1 vs the receiver's 7).
        lr_ospf::auth::CryptoAuth::new(1, key),
    )));
    apply_ospf_auth(&mut send_auth, &mut pkt);
    finalize_v2_packet(&mut pkt);
    assert!(
        authenticated_ospf_packet(&mut auth, &pkt, Ipv4Addr::from([10, 0, 0, 1])).is_none(),
        "packet with key_id 1 under a key_id 7 config is rejected"
    );
}

/// `authenticated_ospf_packet(Crypto, ...)` rejects a packet signed with a
/// different key - the MAC comparison fails even with a matching
/// Key ID (a wrong key produces a different digest).
#[test]
fn authenticated_ospf_packet_crypto_rejects_wrong_key() {
    let mut auth = OspfAuthState::Crypto(Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(
        1,
        b"shared-secret".to_vec(),
    ))));
    let mut pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    let mut send_auth = OspfAuthState::Crypto(Arc::new(Mutex::new(
        // Same key_id, different secret.
        lr_ospf::auth::CryptoAuth::new(1, b"different-secret".to_vec()),
    )));
    apply_ospf_auth(&mut send_auth, &mut pkt);
    finalize_v2_packet(&mut pkt);
    assert!(
        authenticated_ospf_packet(&mut auth, &pkt, Ipv4Addr::from([10, 0, 0, 1])).is_none(),
        "packet signed with a different secret is rejected"
    );
}

/// `authenticated_ospf_packet(Crypto, ...)` enforces the section D.3.3
/// anti-replay check: a packet whose crypto_seq is less than or equal to the
/// last-seen value is rejected even if the MAC is otherwise correct. The very
/// first packet (no last-seen yet) is always accepted to bootstrap the session.
#[test]
fn authenticated_ospf_packet_crypto_anti_replay_rejects_stale_seq() {
    let key = b"shared-secret".to_vec();
    let sender = Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(1, key.clone())));
    let mut receiver =
        OspfAuthState::Crypto(Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(1, key))));
    let build = || {
        build_hello(
            RouterId::from_u32(0x0a00_0001),
            0,
            &HelloWire {
                network_mask: 0xffff_ff00,
                hello_interval: 10,
                options: 0x02,
                dead_interval: 40,
                priority: 1,
                dr: 0,
                bdr: 0,
            },
            vec![],
        )
        .unwrap()
    };
    // First packet (seq = 1) - accepted; the peer's record becomes 1.
    let mut p1 = build();
    let mut s = OspfAuthState::Crypto(Arc::clone(&sender));
    apply_ospf_auth(&mut s, &mut p1);
    finalize_v2_packet(&mut p1);
    assert!(
        authenticated_ospf_packet(&mut receiver, &p1, Ipv4Addr::from([10, 0, 0, 1])).is_some(),
        "first packet (seq 1) is accepted to bootstrap"
    );
    // Second packet (seq = 2) - accepted; the peer's record becomes 2.
    let mut p2 = build();
    let mut s = OspfAuthState::Crypto(Arc::clone(&sender));
    apply_ospf_auth(&mut s, &mut p2);
    finalize_v2_packet(&mut p2);
    assert!(
        authenticated_ospf_packet(&mut receiver, &p2, Ipv4Addr::from([10, 0, 0, 1])).is_some(),
        "second packet (seq 2 > 1) is accepted"
    );
    // Replay p1 (seq = 1, < the peer's record 2) - rejected: RFC 2328
    // section D.5.3(2) discards strictly lower sequences.
    assert!(
        authenticated_ospf_packet(&mut receiver, &p1, Ipv4Addr::from([10, 0, 0, 1])).is_none(),
        "replayed packet (seq 1 < 2) is rejected by anti-replay"
    );
}

/// `authenticated_ospf_packet(Crypto, ...)` rejects a packet with au_type != 2
/// (a SimplePassword or NullAuth packet under a Crypto config).
#[test]
fn authenticated_ospf_packet_crypto_rejects_wrong_au_type() {
    let mut auth = OspfAuthState::Crypto(Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(
        1,
        b"shared-secret".to_vec(),
    ))));
    let pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    assert!(
        authenticated_ospf_packet(&mut auth, &pkt, Ipv4Addr::from([10, 0, 0, 1])).is_none(),
        "NullAuth packet (au_type 0) under Crypto config is rejected"
    );
}

/// `authenticated_ospf_packet(Crypto, ...)` rejects a truncated packet that
/// does not even fit the trailer.
#[test]
fn authenticated_ospf_packet_crypto_rejects_truncated_trailer() {
    let mut auth = OspfAuthState::Crypto(Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(
        1,
        b"shared-secret".to_vec(),
    ))));
    // Build a packet whose auth_data_len claims a 32-byte digest
    // but the buffer is too short to carry the trailer.
    let mut pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    pkt[14..16].copy_from_slice(&2u16.to_be_bytes()); // au_type = 2
    pkt[17] = 32; // auth_data_len = 32 (SHA-256), but no trailer present
    assert!(
        authenticated_ospf_packet(&mut auth, &pkt, Ipv4Addr::from([10, 0, 0, 1])).is_none(),
        "packet claiming a 32-byte trailer but missing it is rejected"
    );
}

/// `[ospf.auth] type = "crypto"` without a `key` fails closed at
/// finalize time.
#[test]
fn finalize_ospf_auth_crypto_without_key_fails_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".into();
    cfg.ospf_interfaces.push(crate::daemon_config::OspfIfSpec {
        name: Some("lo".into()),
        ..Default::default()
    });
    cfg.ospf_auth = crate::daemon_config::OspfAuthSpec {
        auth_type: Some("crypto".into()),
        password: None,
        key: None,
        key_id: Some(1),
        algorithm: None,
    };
    let err = cfg.finalize().unwrap_err();
    assert!(
        err.contains("type = \"crypto\" requires a non-empty 'key'"),
        "missing key rejected at finalize, got: {err}"
    );
}

/// `[ospf.auth] type = "crypto"` without a `key_id` fails closed at
/// finalize time.
#[test]
fn finalize_ospf_auth_crypto_without_key_id_fails_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".into();
    cfg.ospf_interfaces.push(crate::daemon_config::OspfIfSpec {
        name: Some("lo".into()),
        ..Default::default()
    });
    cfg.ospf_auth = crate::daemon_config::OspfAuthSpec {
        auth_type: Some("crypto".into()),
        password: None,
        key: Some("shared-secret".into()),
        key_id: None,
        algorithm: None,
    };
    let err = cfg.finalize().unwrap_err();
    assert!(
        err.contains("type = \"crypto\" requires a 'key_id'"),
        "missing key_id rejected at finalize, got: {err}"
    );
}

/// `[ospf.auth] type = "crypto" algorithm = "hmac-sha1"` is accepted
/// but emits a warning recommending HMAC-SHA-256 (RFC 5709 section 2.2).
#[test]
fn finalize_ospf_auth_crypto_sha1_warns() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".into();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.ospf_interfaces.push(crate::daemon_config::OspfIfSpec {
        name: Some("lo".into()),
        ..Default::default()
    });
    cfg.ospf_auth = crate::daemon_config::OspfAuthSpec {
        auth_type: Some("crypto".into()),
        password: None,
        key: Some("shared-secret".into()),
        key_id: Some(1),
        algorithm: Some("hmac-sha1".into()),
    };
    cfg.finalize().unwrap();
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("recommends HMAC-SHA-256")),
        "SHA-1 algorithm warns, got warnings: {:?}",
        cfg.warnings
    );
}

/// `[ospf.auth] type = "crypto" password = "..."` warns that the
/// `password` key is ignored under crypto (the operator should use
/// `key` instead).
#[test]
fn finalize_ospf_auth_crypto_with_stale_password_warns() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".into();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.ospf_interfaces.push(crate::daemon_config::OspfIfSpec {
        name: Some("lo".into()),
        ..Default::default()
    });
    cfg.ospf_auth = crate::daemon_config::OspfAuthSpec {
        auth_type: Some("crypto".into()),
        password: Some("ignored".into()),
        key: Some("shared-secret".into()),
        key_id: Some(1),
        algorithm: None,
    };
    cfg.finalize().unwrap();
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("ignored when type = \"crypto\"")),
        "stale password warns, got warnings: {:?}",
        cfg.warnings
    );
}

/// A minimal `OspfDaemon` for the graceful-restart status tests -
/// only the fields `refresh_gr_status` reads are populated, every
/// other field is the empty/default shape. Keeping this builder in
/// the test module (next to the only callers) avoids a production
/// `Default` impl that would imply a daemon can boot without a
/// router, interfaces or transports.
fn gr_status_test_daemon(
    gr_recovery: BTreeMap<u32, lr_ospf::gr::RestartTracker>,
    neighbors: BTreeMap<(u32, u32), Neighbor>,
) -> OspfDaemon {
    OspfDaemon {
        router: Arc::new(RwLock::new(DefaultRouter::new())),
        views: Arc::new(crate::proto_views::ProtoViews::new()),
        interfaces: Vec::new(),
        neighbors,
        pending_reorig: BTreeMap::new(),
        asbr_latched: None,
        anchors: BTreeMap::new(),
        lsa_seq: BTreeMap::new(),
        gr_helper_enabled: true,
        gr_helper_cap: 120,
        gr_grace_period: 60,
        gr_seq_floor: 0,
        gr_state_file: None,
        gr_recovery,
        gr_topology: BTreeMap::new(),
        sr_srgb: None,
        sr_sids: Vec::new(),
        sr_ranges: Vec::new(),
        sr_link_active: BTreeMap::new(),
        sr_link_pops: BTreeMap::new(),
        install_kernel_mpls: false,
        sr_seq: BTreeMap::new(),
        gr_status: Arc::new(std::sync::Mutex::new(Vec::new())),
        router_id: RouterId::from_u32(0),
        event_bus: lr_router::event_bus::EventBus::new(),
        auth: OspfAuthState::None,
        reload_coord: Arc::new(super::OspfReloadCoord::new(
            &crate::daemon_config::DaemonConfig::with_defaults(),
            fresh_reload_router(),
        )),
        poll_registry: None,
        drop_warn_gate: DropWarnGate::new(),
    }
}

/// Build a `Neighbor` whose helper is active with `grace_deadline_ms`.
/// `refresh_gr_status` reads `n.helper.is_active()` and
/// `n.helper.grace_deadline_ms()` - the rest of the neighbour is the
/// shape the daemon would have built (a SessionHandle is opaque, the
/// ifindex and established flag are irrelevant to the status line).
fn gr_status_test_neighbor(deadline_ms: u64) -> Neighbor {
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
/// helper, not the absolute deadline or the configured period. The
/// pre-fix shape computed `grace_deadline_ms().saturating_sub(0) /
/// 1_000` - a no-op subtraction that printed the absolute deadline in
/// seconds, so a helper that started at daemon t=0 with a 60 s grace
/// period read "60s grace left" forever, even when only 1 s remained.
#[test]
fn refresh_gr_status_reports_remaining_grace_for_helpers() {
    // Tracker: started at t=0 with a 60 s grace period -> deadline
    // 60_000 ms on the daemon clock.
    let tracker = lr_ospf::gr::RestartTracker::new(60, 0);
    assert_eq!(tracker.grace_deadline_ms(), 60_000);
    let gr_recovery = BTreeMap::from([(0u32, tracker)]);
    // Helper: same deadline (entered at t=0 with a 60 s period).
    let neighbors = BTreeMap::from([((0u32, 0x0a00_0001u32), gr_status_test_neighbor(60_000))]);
    let daemon = gr_status_test_daemon(gr_recovery, neighbors);

    // Halfway through the grace window: 10 s left (60_000 - 50_000).
    daemon.refresh_gr_status(50_000);
    let lines = daemon.gr_status.lock().unwrap().clone();
    let helper_line = lines
        .iter()
        .find(|l| l.contains("grace left"))
        .expect("the helper status line is present");
    assert!(
        helper_line.contains("10s grace left"),
        "10 s remaining (50 s into a 60 s window), got: {helper_line}"
    );
    // The recovery line carries the absolute deadline in seconds -
    // the operator's `+Xs` correlation view against other daemon
    // log lines. A regression that subtracts now_ms here would read
    // "grace until +10s" instead of the absolute "+60s".
    let recovery_line = lines
        .iter()
        .find(|l| l.contains("recovering"))
        .expect("the recovery status line is present");
    assert!(
        recovery_line.contains("grace until +60s"),
        "the absolute deadline in seconds, got: {recovery_line}"
    );

    // At the deadline: 0 s left.
    daemon.refresh_gr_status(60_000);
    let lines = daemon.gr_status.lock().unwrap().clone();
    let helper_line = lines
        .iter()
        .find(|l| l.contains("grace left"))
        .expect("the helper status line is present");
    assert!(
        helper_line.contains("0s grace left"),
        "0 s remaining at the deadline, got: {helper_line}"
    );

    // Past the deadline: still 0 s left (saturating_sub clamps; the
    // helper stays active until `poll` sees the deadline and fires
    // the GraceTimeout exit, which is a separate pump_gr pass).
    daemon.refresh_gr_status(70_000);
    let lines = daemon.gr_status.lock().unwrap().clone();
    let helper_line = lines
        .iter()
        .find(|l| l.contains("grace left"))
        .expect("the helper status line is present");
    assert!(
        helper_line.contains("0s grace left"),
        "0 s remaining past the deadline (clamped), got: {helper_line}"
    );
}

/// A helper that became inactive (`on_flush` or `poll` fired the
/// GraceTimeout exit) does not appear in the status lines at all.
#[test]
fn refresh_gr_status_omits_inactive_helpers() {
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
    // Flush: helper mode exits.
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
    let daemon = gr_status_test_daemon(gr_recovery, neighbors);
    daemon.refresh_gr_status(5_000);
    let lines = daemon.gr_status.lock().unwrap().clone();
    assert!(
        !lines.iter().any(|l| l.contains("grace left")),
        "no helper status line, got: {lines:?}"
    );
}

// ---------------------------------------------------------------------
// Configuration reload - the interface set as units (issue #101).
// Planner-level tests: everything the reload closure does before the
// engine's apply pass. The kernel-touching paths (the Add op resolves
// the fresh interface against the kernel) need raw OSPF sockets and
// are covered by the netns integration scripts; these cover the pure
// diff surface - retunes, removals, rejection, policy swaps, the
// restart-required report and the chaining contract.
// ---------------------------------------------------------------------

/// A startup-shaped config: two p2p interfaces in area 0 (the names
/// never reach the kernel on the planner-only paths).
fn reload_cfg_two_interfaces() -> DaemonConfig {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.ospf_version = "v2".to_string();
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
fn reload_plan_retunes_a_kept_interface() {
    let cfg = reload_cfg_two_interfaces();
    let coord = super::OspfReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_interfaces[0].cost = Some(50);
    let lines = super::plan_ospf_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("eth0 re-tuned (cost -> 50)")),
        "the retune line names the interface and the field: {lines:?}"
    );
    let plans = coord.take_plans();
    assert_eq!(plans.len(), 1, "one plan queued");
    assert_eq!(plans[0].ops.len(), 1, "one unit");
    assert!(
        matches!(&plans[0].ops[0], super::OspfIfOp::Retune(name, retune)
            if name == "eth0" && retune.cost == Some(50)),
        "the op is a cost retune on eth0"
    );
    assert!(plans[0].auth.is_none() && plans[0].gr_helper.is_none());
}

/// A SIGHUP that edits the SPF-throttle triple re-arms the router in
/// place - one report line naming both triples, no interface plan
/// queued - and a second SIGHUP over the same values stays quiet.
#[test]
fn reload_plan_rearms_the_spf_throttle_in_place() {
    let cfg = reload_cfg_two_interfaces();
    let router = fresh_reload_router();
    let coord = super::OspfReloadCoord::new(&cfg, std::sync::Arc::clone(&router));
    let mut fresh = cfg.clone();
    fresh.ospf_spf_hold_ms = 200;
    let lines = super::plan_ospf_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("spf throttle 0/50/5000 -> 0/200/5000 ms")),
        "the re-arm line names both triples: {lines:?}"
    );
    // Applied to the router, not queued as an interface op.
    assert_eq!(
        router.read().unwrap().ospf_spf_throttle_ms(),
        (0, 200, 5000)
    );
    assert!(
        coord.take_plans().is_empty(),
        "a router-global re-arm queues no interface plan"
    );
    // A steady-state reload over the same values reports nothing.
    let lines = super::plan_ospf_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        !lines.iter().any(|l| l.contains("spf throttle")),
        "an unchanged triple stays quiet: {lines:?}"
    );
}

/// An interface dropped from the fresh configuration tears its unit
/// down; the untouched sibling keeps running.
#[test]
fn reload_plan_removes_a_dropped_interface() {
    let cfg = reload_cfg_two_interfaces();
    let coord = super::OspfReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_interfaces.remove(1);
    let lines = super::plan_ospf_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("eth1 removed (adjacencies closed, LSAs re-originated)")),
        "the removal line names the interface: {lines:?}"
    );
    let plans = coord.take_plans();
    assert_eq!(plans.len(), 1);
    assert!(
        matches!(&plans[0].ops[0], super::OspfIfOp::Remove(name) if name == "eth1"),
        "the op is a teardown of eth1"
    );
}

/// A pure timer retune queues the unit but does not force the area's
/// LSA re-origination (the apply pass picks the forced flag).
#[test]
fn reload_plan_timer_retune_is_not_lsa_relevant() {
    let cfg = reload_cfg_two_interfaces();
    let coord = super::OspfReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_interfaces[0].hello_interval = Some(3);
    super::plan_ospf_reload(&fresh, &coord).expect("valid fresh config");
    let plans = coord.take_plans();
    assert_eq!(plans.len(), 1);
    assert!(
        matches!(&plans[0].ops[0], super::OspfIfOp::Retune(_, retune)
            if retune.cost.is_none() && retune.hello_interval == Some(3)),
        "the retune carries the hello delta only"
    );
}

/// A duplicate interface name makes the unit diff ambiguous: the whole
/// reload aborts and nothing is queued (the atomicity contract).
#[test]
fn reload_plan_rejects_duplicate_interface_names() {
    let cfg = reload_cfg_two_interfaces();
    let coord = super::OspfReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh
        .ospf_interfaces
        .push(crate::daemon_config::OspfIfSpec {
            name: Some("eth0".to_string()),
            cost: Some(99),
            ..Default::default()
        });
    let err = super::plan_ospf_reload(&fresh, &coord).expect_err("duplicate name rejected");
    assert!(err.contains("duplicate interface 'eth0'"), "got: {err}");
    assert!(coord.take_plans().is_empty(), "nothing queued on abort");
}

/// An unknown network type is named per interface and aborts the
/// reload before anything is queued.
#[test]
fn reload_plan_rejects_unknown_network_type() {
    let cfg = reload_cfg_two_interfaces();
    let coord = super::OspfReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_interfaces[0].network_type = Some("nbma".to_string());
    let err = super::plan_ospf_reload(&fresh, &coord).expect_err("unknown type rejected");
    assert!(
        err.contains("eth0") && err.contains("unknown network_type 'nbma'"),
        "the error names the interface and the value: {err}"
    );
    assert!(coord.take_plans().is_empty(), "nothing queued on abort");
}

/// An `[ospf.auth]` change swaps the daemon-wide strategy in place -
/// the plan carries the fresh state and the report says new packets
/// carry it (peers must be reconfigured in lockstep).
#[test]
fn reload_plan_swaps_the_auth_strategy_in_place() {
    let cfg = reload_cfg_two_interfaces();
    let coord = super::OspfReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_auth.auth_type = Some("simple".to_string());
    fresh.ospf_auth.password = Some("hunter2".to_string());
    let lines = super::plan_ospf_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("auth strategy -> simple") && l.contains("fresh strategy")),
        "the swap line names the fresh strategy: {lines:?}"
    );
    let plans = coord.take_plans();
    assert_eq!(plans.len(), 1, "the policy swap queues a plan");
    assert!(plans[0].auth.is_some(), "the fresh strategy rides the plan");
    assert!(plans[0].ops.is_empty(), "no interface units involved");
}

/// A crypto-to-crypto auth swap carries the runtime sequence state
/// across (RFC 2328 section D.3.2: the sequence number is non-decreasing;
/// section D.5.3(2): each neighbour's replay record outlives our key
/// change). The pre-fix swap replaced the whole instance, restarting
/// the counter at zero - every peer kept its replay records and
/// discarded the session's next packets, so the adjacency never
/// re-formed.
#[test]
fn reload_auth_swap_carries_the_sequence_state() {
    let mut daemon = gr_status_test_daemon(BTreeMap::new(), BTreeMap::new());
    // The running strategy: a crypto instance that has advanced.
    let mut running = lr_ospf::auth::CryptoAuth::new(1, b"old-key".to_vec());
    running.advance_seq();
    running.advance_seq();
    running.advance_seq();
    daemon.auth = OspfAuthState::Crypto(Arc::new(std::sync::Mutex::new(running)));
    // The fresh strategy: a new key (a real rekey).
    let plan = OspfReloadPlan {
        ops: Vec::new(),
        auth: Some(OspfAuthState::Crypto(Arc::new(std::sync::Mutex::new(
            lr_ospf::auth::CryptoAuth::new(2, b"new-key".to_vec()),
        )))),
        gr_helper: None,
        area_kinds: BTreeMap::new(),
    };
    daemon.apply_reload(plan, 0);
    let OspfAuthState::Crypto(active) = &daemon.auth else {
        panic!("the fresh strategy is installed");
    };
    let active = active.lock().unwrap();
    assert_eq!(
        active.key_id, 2,
        "the key material comes from the fresh config"
    );
    assert_eq!(
        active.crypto_seq, 3,
        "the sending sequence survives the swap (RFC 2328 section D.3.2)"
    );
}

/// Daemon-wide identity surfaces (router-id, SR origination, area
/// types, GR role) are reported as requiring a restart - honestly,
/// instead of silently ignoring the change.
#[test]
fn reload_plan_reports_restart_required_surfaces() {
    let mut cfg = reload_cfg_two_interfaces();
    cfg.ospf_srgb_base = Some(16000);
    cfg.ospf_srgb_range = Some(1000);
    let coord = super::OspfReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.router_id = "2.2.2.2".to_string();
    let lines = super::plan_ospf_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("router-id change requires a restart")),
        "the router-id line is reported: {lines:?}"
    );
    // No interface ops (the set is unchanged), nothing queued: a
    // restart-required report alone is not a reload.
    assert!(coord.take_plans().is_empty());
}

/// The RFC 8665 reception switch and the graceful-restart state
/// file are startup-armed surfaces: a SIGHUP that flips either
/// reports the restart rather than half-applying (the resolver
/// would miss every Prefix-SID LSA already in the LSDB; the state
/// file is read at boot).
#[test]
fn reload_plan_reports_sr_receive_and_gr_state_file() {
    let cfg = reload_cfg_two_interfaces();
    let coord = super::OspfReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_sr_receive = !fresh.ospf_sr_receive;
    fresh.ospf_gr_state_file = Some("/var/lib/lr/other.gr".into());
    let lines = super::plan_ospf_reload(&fresh, &coord).expect("valid fresh config");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("sr_receive changes require a restart")),
        "the reception switch names its restart: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("gr_state_file changes require a restart")),
        "the state file names its restart: {lines:?}"
    );
    // An unchanged config carries neither line.
    let quiet = super::plan_ospf_reload(&cfg, &coord).expect("valid fresh config");
    assert!(
        !quiet
            .iter()
            .any(|l| l.contains("sr_receive") || l.contains("gr_state_file")),
        "an unchanged switch and file stay quiet: {quiet:?}"
    );
}

/// Consecutive reloads chain: the target tables advance at queue
/// time, so a second SIGHUP with the same configuration is a no-op
/// (idempotent) - the LDP daemon's `current_binds` contract.
#[test]
fn reload_plan_chains_targets_so_a_repeat_is_a_noop() {
    let cfg = reload_cfg_two_interfaces();
    let coord = super::OspfReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    fresh.ospf_interfaces[0].cost = Some(50);
    super::plan_ospf_reload(&fresh, &coord).expect("first reload queues");
    assert_eq!(coord.take_plans().len(), 1);
    // Same fresh configuration again: the diff against the advanced
    // target is empty - no ops, no plan.
    let lines = super::plan_ospf_reload(&fresh, &coord).expect("second reload");
    assert!(
        !lines.iter().any(|l| l.contains("queued")),
        "nothing queued on the repeat: {lines:?}"
    );
    assert!(coord.take_plans().is_empty());
}

// ---------------------------------------------------------------------------
// RFC 5709 section 3 trailer strip at the receive boundary
// ---------------------------------------------------------------------------

/// Build one crypto-authenticated Hello with `seq` as the sender's
/// crypto sequence number - the full wire form `pump_inbound` receives
/// (header + body + trailer, checksum finalized).
fn signed_crypto_hello(seq: u32, key: &[u8]) -> Vec<u8> {
    let sender = Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(1, key.to_vec())));
    sender.lock().unwrap().crypto_seq = seq;
    let mut pkt = build_hello(
        RouterId::from_u32(0x0a00_0001),
        0,
        &HelloWire {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            dead_interval: 40,
            priority: 1,
            dr: 0,
            bdr: 0,
        },
        vec![],
    )
    .unwrap();
    let mut send_auth = OspfAuthState::Crypto(sender);
    apply_ospf_auth(&mut send_auth, &mut pkt);
    finalize_v2_packet(&mut pkt);
    pkt
}

/// `authenticated_ospf_packet(Crypto, ...)` returns the packet without
/// the RFC 5709 section 3.3 (4) trailer: the returned slice ends exactly at
/// the OSPF length field's count, and the codec decodes the NEXT packet
/// after it. Feeding the un-stripped bytes instead wedges the codec's
/// streaming carryover - the trailer's leading bytes are read as the
/// next frame's length, and whatever value the digest's leading bytes
/// spell, the peeked length exceeds the buffered bytes forever, so
/// every later packet returns `Ok(None)` and the adjacency stops
/// processing input (RFC 5709 section 3: the trailer is not counted in the
/// OSPF length). Both halves are pinned here.
#[test]
fn authenticated_packet_strips_the_crypto_trailer_before_the_codec_sees_it() {
    let key = b"shared-secret".as_slice();
    // Two consecutive crypto sequence numbers - the trailer bytes are
    // the digest, whose leading half is what the codec would read as
    // the next frame's length if the strip were missing.
    let first = signed_crypto_hello(0x4000_0000, key);
    let second = signed_crypto_hello(0x4000_0001, key);

    // The verified slice ends before the trailer: header + body only.
    let mut receiver = OspfAuthState::Crypto(Arc::new(Mutex::new(lr_ospf::auth::CryptoAuth::new(
        1,
        key.to_vec(),
    ))));
    let authed = authenticated_ospf_packet(&mut receiver, &first, Ipv4Addr::from([10, 0, 0, 1]))
        .expect("the signed packet verifies");
    let ospf_len = u16::from_be_bytes([authed[2], authed[3]]) as usize;
    assert_eq!(
        authed.len(),
        ospf_len,
        "the slice ends at the OSPF length field's count (trailer excluded)"
    );
    assert_eq!(
        first.len() - authed.len(),
        32,
        "the SHA-256 trailer is the bare 32-byte digest (RFC 5709 section 3.3 (4))"
    );

    // A codec fed the verified slices decodes every packet: the slice
    // is exactly one frame, so no carryover survives the call.
    let mut codec = OspfCodec::v2();
    assert!(
        matches!(codec.decode_slice(authed), Ok(Some(_))),
        "the first authenticated packet decodes"
    );
    let authed2 = authenticated_ospf_packet(&mut receiver, &second, Ipv4Addr::from([10, 0, 0, 1]))
        .expect("the second signed packet verifies (higher crypto_seq)");
    assert!(
        matches!(codec.decode_slice(authed2), Ok(Some(_))),
        "the second authenticated packet decodes - no trailer carryover"
    );

    // The counterfactual that motivated the strip: a codec fed the
    // un-stripped datagrams (the pre-fix receive path) decodes the
    // first packet and then never decodes again - the carryover holds
    // the trailer, the next length peek reads the digest's leading
    // bytes and waits for a frame that never arrives.
    let mut wedged = OspfCodec::v2();
    assert!(
        matches!(wedged.decode_slice(&first), Ok(Some(_))),
        "the first raw datagram still decodes (the packet comes first)"
    );
    assert!(
        matches!(wedged.decode_slice(&second), Ok(None)),
        "the second raw datagram never decodes - the trailer wedges the \
         carryover, which is why the daemon strips it"
    );
    assert!(
        matches!(wedged.decode_slice(&second), Ok(None)),
        "and it stays wedged"
    );
}

// ---------------------------------------------------------------------------
// RFC 2328 section 10.5 receive-time Hello checks
// ---------------------------------------------------------------------------

fn hello_body(hello_interval: u16, dead_interval: u32, mask: u32, options: u8) -> HelloBody {
    HelloBody {
        network_mask: mask,
        hello_interval,
        options: u32::from(options),
        priority: 1,
        dead_interval,
        dr: 0,
        bdr: 0,
        neighbors: vec![],
    }
}

/// A Hello whose HelloInterval, RouterDeadInterval, mask (broadcast)
/// and E/N option bits all match the segment passes the section 10.5 checks.
#[test]
fn hello_segment_mismatch_accepts_a_matching_hello() {
    let body = hello_body(10, 40, 0xffff_ff00, 0x02);
    assert_eq!(
        hello_segment_mismatch(10, 40, OspfNetworkType::Broadcast, 0xffff_ff00, 0x02, &body),
        None,
        "every field matches - no mismatch to report"
    );
    // Option bits beyond E/N are ignored (section 10.5: "the setting of the
    // rest of the bits ... should be ignored").
    let body = hello_body(10, 40, 0xffff_ff00, 0x02 | 0x40);
    assert_eq!(
        hello_segment_mismatch(10, 40, OspfNetworkType::Broadcast, 0xffff_ff00, 0x02, &body),
        None,
        "unknown option bits do not fail the check"
    );
}

/// A HelloInterval or RouterDeadInterval that differs from the
/// receiving interface is reported and dropped (section 10.5).
#[test]
fn hello_segment_mismatch_reports_interval_differences() {
    let body = hello_body(5, 40, 0xffff_ff00, 0x02);
    assert_eq!(
        hello_segment_mismatch(
            10,
            40,
            OspfNetworkType::PointToPoint,
            0xffff_ff00,
            0x02,
            &body
        ),
        Some("hello interval mismatch"),
        "5 s Hello from a 10 s interface is dropped"
    );
    let body = hello_body(10, 90, 0xffff_ff00, 0x02);
    assert_eq!(
        hello_segment_mismatch(
            10,
            40,
            OspfNetworkType::PointToPoint,
            0xffff_ff00,
            0x02,
            &body
        ),
        Some("dead interval mismatch"),
        "90 s Dead from a 40 s interface is dropped"
    );
}

/// The NetworkMask is compared on broadcast segments and ignored on
/// point-to-point segments (section 10.5: "on point-to-point networks ... the
/// Network Mask ... should be ignored").
#[test]
fn hello_segment_mismatch_checks_the_mask_on_broadcast_only() {
    let body = hello_body(10, 40, 0xffff_0000, 0x02);
    assert_eq!(
        hello_segment_mismatch(10, 40, OspfNetworkType::Broadcast, 0xffff_ff00, 0x02, &body),
        Some("network mask mismatch"),
        "a /16 mask on a /24 broadcast segment is dropped"
    );
    assert_eq!(
        hello_segment_mismatch(
            10,
            40,
            OspfNetworkType::PointToPoint,
            0xffff_ff00,
            0x02,
            &body
        ),
        None,
        "the same Hello passes on a p2p segment - the mask is ignored"
    );
}

/// The E-bit must match the area's ExternalRoutingCapability and the N-bit its
/// NSSA-ness (section 10.5, RFC 3101 section 2.1): a normal area requires E
/// set, a stub area requires both clear, an NSSA requires N set and E clear.
#[test]
fn hello_segment_mismatch_checks_the_area_option_bits() {
    // Normal area (E), received without the E-bit -> dropped.
    let body = hello_body(10, 40, 0xffff_ff00, 0x00);
    assert_eq!(
        hello_segment_mismatch(
            10,
            40,
            OspfNetworkType::PointToPoint,
            0xffff_ff00,
            0x02,
            &body
        ),
        Some("area options (E/N bit) mismatch"),
        "a stub-area Hello on a normal area is dropped"
    );
    // Stub area (neither), received with the E-bit -> dropped.
    let body = hello_body(10, 40, 0xffff_ff00, 0x02);
    assert_eq!(
        hello_segment_mismatch(
            10,
            40,
            OspfNetworkType::PointToPoint,
            0xffff_ff00,
            0x00,
            &body
        ),
        Some("area options (E/N bit) mismatch"),
        "a normal-area Hello on a stub area is dropped"
    );
    // NSSA (N), received with E -> dropped (RFC 3101 section 2.1: N set
    // requires E clear).
    let body = hello_body(10, 40, 0xffff_ff00, 0x02);
    assert_eq!(
        hello_segment_mismatch(
            10,
            40,
            OspfNetworkType::PointToPoint,
            0xffff_ff00,
            0x08,
            &body
        ),
        Some("area options (E/N bit) mismatch"),
        "an E-bit Hello on an NSSA is dropped"
    );
    // NSSA (N), received with N -> accepted.
    let body = hello_body(10, 40, 0xffff_ff00, 0x08);
    assert_eq!(
        hello_segment_mismatch(
            10,
            40,
            OspfNetworkType::PointToPoint,
            0xffff_ff00,
            0x08,
            &body
        ),
        None,
        "an N-bit Hello on an NSSA passes"
    );
}

/// `area_hello_options` derives the transmitted E/N bits from the
/// configured area type: E for normal areas (the default when no
/// `[[ospf.area]]` entry names the area), neither for stub, N only
/// for NSSA (RFC 2328 section 10.5, RFC 3101 section 2.1).
#[test]
fn area_hello_options_follow_the_configured_area_type() {
    let mut cfg = DaemonConfig::with_defaults();
    assert_eq!(
        area_hello_options(&cfg, 0),
        0x02,
        "no [[ospf.area]] entry - a normal area, E-bit set"
    );
    cfg.ospf_areas = vec![OspfAreaSpec {
        id: Some(1),
        kind: Some("normal".to_string()),
        no_summary: None,
        stub_metric: None,
    }];
    assert_eq!(area_hello_options(&cfg, 1), 0x02, "kind = normal -> E-bit");
    cfg.ospf_areas[0].kind = Some("stub".to_string());
    assert_eq!(
        area_hello_options(&cfg, 1),
        0x00,
        "kind = stub -> neither bit"
    );
    cfg.ospf_areas[0].kind = Some("nssa".to_string());
    assert_eq!(
        area_hello_options(&cfg, 1),
        0x08,
        "kind = nssa -> N-bit only"
    );
    // An interface in an area the table does not name stays normal.
    assert_eq!(area_hello_options(&cfg, 7), 0x02, "unnamed area -> E-bit");
}

/// The Hello the daemon transmits carries the area-derived Options
/// byte (not a hardcoded E-bit): encode -> decode round-trips the
/// field, so a stub or NSSA area advertises itself on the wire the
/// way the section 10.5 receive check of a compliant peer expects.
#[test]
fn build_hello_transmits_the_area_options_byte() {
    for (options, label) in [(0x00u8, "stub"), (0x02, "normal"), (0x08, "nssa")] {
        let mut pkt = build_hello(
            RouterId::from_u32(0x0a00_0001),
            0,
            &HelloWire {
                network_mask: 0xffff_ff00,
                hello_interval: 10,
                options,
                dead_interval: 40,
                priority: 1,
                dr: 0,
                bdr: 0,
            },
            vec![],
        )
        .unwrap();
        finalize_v2_packet(&mut pkt);
        let decoded = OspfCodec::v2()
            .decode_slice(&pkt)
            .expect("the Hello decodes")
            .expect("a whole frame");
        match decoded.body {
            OspfBody::Hello(body) => assert_eq!(
                body.options,
                u32::from(options),
                "the {label} area's Options byte survives the round trip"
            ),
            other => panic!("expected a Hello, got {other:?}"),
        }
    }
}

/// The drop-diagnostics gate fires the first drop of a window, stays
/// quiet for the rest of it, re-arms once the window elapsed, and
/// keeps reasons and peers independent.
#[test]
fn drop_warn_gate_fires_once_per_peer_per_window() {
    let mut gate = DropWarnGate::new();
    let key = (2, 0x0a00_0001, DROP_WARN_AUTH);
    assert!(gate.should_warn(key, 0), "the first drop warns");
    for t in 1..60_000 {
        assert!(!gate.should_warn(key, t), "within the window, quiet at {t}");
    }
    assert!(gate.should_warn(key, 60_000), "the next window re-arms");
    // A different reason on the same peer has its own window.
    assert!(
        gate.should_warn((2, 0x0a00_0001, DROP_WARN_HELLO), 60_000),
        "the Hello-mismatch reason is independent of the auth one"
    );
    // A different peer has its own window.
    assert!(
        gate.should_warn((2, 0x0a00_0002, DROP_WARN_AUTH), 60_001),
        "another peer's first drop still warns"
    );
}

/// A full gate stops accepting new keys instead of growing without
/// bound - a spoofer controls the Router-Id it sends - while keys it
/// already knows keep their per-window warn.
#[test]
fn drop_warn_gate_caps_its_memory_under_spoofed_ids() {
    let mut gate = DropWarnGate::new();
    for i in 0..DROP_WARN_GATE_CAP as u32 {
        assert!(
            gate.should_warn((1, i, DROP_WARN_AUTH), 0),
            "the first {i} keys all fit"
        );
    }
    assert!(
        !gate.should_warn((1, u32::MAX, DROP_WARN_AUTH), 1),
        "a new key past the cap is suppressed, not remembered"
    );
    // A known key still re-arms after its window.
    assert!(
        !gate.should_warn((1, 0, DROP_WARN_AUTH), 1),
        "still inside the window"
    );
    assert!(gate.should_warn((1, 0, DROP_WARN_AUTH), 60_000), "re-arms");
}

// ---------------------------------------------------------------------
// Adjacency latching - pump_adjacency's down-edge. The v2 driver
// latched the up-edge only: once a neighbour reached Full, the
// daemon's `established` flag was never cleared, so every consumer
// downstream (the Router-LSA's p2p links, the Network-LSA's attached
// routers, the SR Extended-Link TLV and the graceful-restart helper
// decision) kept reading a stale Full after the session demoted. The
// v3 driver (`daemon_ospf3.rs::pump_adjacency`) has always demoted;
// this pins the v2 mirror.

/// A neighbour whose session no longer reports established loses the
/// daemon-side `established` latch, and the area is scheduled for a
/// Router-LSA re-origination (the p2p link must leave the LSA).
#[test]
fn pump_adjacency_demotes_a_session_that_left_full() {
    let mut daemon = gr_status_test_daemon(BTreeMap::new(), BTreeMap::new());
    // A real session handle so the summary lookup matches: the
    // session sits in Down (never driven), which is exactly the
    // "no longer established" half of the demotion.
    let h = {
        let mut router = daemon.router.write().unwrap();
        router
            .add_session(lr_router::session::SessionConfig::ospfv2(
                RouterId::from_u32(0),
                0,
            ))
            .unwrap()
    };
    daemon.neighbors = BTreeMap::from([(
        (0u32, 0x0a00_0001u32),
        Neighbor {
            handle: h,
            ifindex: 1,
            established: true,
            helper: lr_ospf::gr::HelperEntry::default(),
        },
    )]);
    assert!(
        daemon.neighbors.get(&(0, 0x0a00_0001)).unwrap().established,
        "precondition: the neighbour is latched Full"
    );
    assert!(daemon.pending_reorig.is_empty());

    daemon.pump_adjacency(1_000);

    assert!(
        !daemon.neighbors.get(&(0, 0x0a00_0001)).unwrap().established,
        "a session that left Full clears the latch"
    );
    assert!(
        daemon.pending_reorig.contains_key(&0),
        "the Router-LSA re-origination is scheduled so the p2p link \
         leaves the area's LSA"
    );

    // The second pump is stable: no oscillation, no re-scheduling.
    daemon.pump_adjacency(2_000);
    assert_eq!(
        daemon.pending_reorig.len(),
        1,
        "the demoted neighbour does not re-schedule endlessly"
    );
}

/// The up-edge itself (the 2-Way handshake, the DBD exchange, the
/// route table) is exercised end-to-end against BIRD and FRR in
/// `tests/interop/`. What this test pins is the guard rail around
/// the new demotion arm: a session that never reached Full neither
/// latches `established` nor schedules a re-origination - a naive
/// demotion implementation that scheduled unconditionally would
/// churn the Router-LSA for every not-yet-adjacent neighbour.
#[test]
fn pump_adjacency_leaves_a_down_session_unlatched() {
    let mut daemon = gr_status_test_daemon(BTreeMap::new(), BTreeMap::new());
    let h = {
        let mut router = daemon.router.write().unwrap();
        router
            .add_session(lr_router::session::SessionConfig::ospfv2(
                RouterId::from_u32(0x0a00_0001),
                0,
            ))
            .unwrap()
    };
    daemon.neighbors = BTreeMap::from([(
        (0u32, 0x0a00_0002u32),
        Neighbor {
            handle: h,
            ifindex: 1,
            established: false,
            helper: lr_ospf::gr::HelperEntry::default(),
        },
    )]);
    assert!(daemon.pending_reorig.is_empty());

    daemon.pump_adjacency(1_000);

    // The session is Down (never driven), so the latch must stay
    // off - the pump schedules nothing for a neighbour that never
    // reached Full.
    assert!(
        !daemon.neighbors.get(&(0, 0x0a00_0002)).unwrap().established,
        "a Down session does not latch Full"
    );
    assert!(
        daemon.pending_reorig.is_empty(),
        "a neighbour that never reached Full schedules no re-origination"
    );
}

// ---------------------------------------------------------------------
// RFC 2328 section 8.2 (1) - the packet-source-on-network gate.

/// The section 8.2 (1) source check: a same-area packet is only accepted
/// when its IP source falls inside one of the receiving interface's
/// prefixes; a /32 address (unnumbered ptp) exempts the check. A
/// multi-prefix peer (BIRD runs one OSPF instance per address) sends
/// Hellos from *every* prefix - those from the prefixes this
/// interface does not carry carry an empty neighbour list and must
/// not reach the neighbour FSM as `1-WayReceived`.
#[test]
fn source_is_on_link_follows_the_configured_prefixes() {
    use std::net::Ipv4Addr;

    let v4 = |a: u32| Ipv4Addr::from(a);
    let iface_addr = |addr: u32, prefix_len: u8| InterfaceV4Addr {
        addr: Ipv4Addr::from(addr),
        prefix_len,
    };
    // veth0 in the BIRD lab shape: 10.99.1.1/24 (primary) + 10.99.2.1/24.
    let addrs = vec![iface_addr(0x0a63_0101, 24), iface_addr(0x0a63_0201, 24)];
    // BIRD's primary instance - inside the first prefix.
    assert!(source_is_on_link(&addrs, v4(0x0a63_0102)));
    // Our own secondary prefix - inside the second prefix.
    assert!(source_is_on_link(&addrs, v4(0x0a63_0202)));
    // BIRD's *other* prefix instance (10.99.3.0/24): outside every
    // configured prefix - its Hellos must never reach the FSM.
    assert!(!source_is_on_link(&addrs, v4(0x0a63_0301)));
    // A same-/24 neighbour of the third prefix - still outside.
    assert!(!source_is_on_link(&addrs, v4(0x0a63_03ff)));

    // An unnumbered point-to-point link (a /32 address): section 8.2 exempts
    // the comparison, any source is accepted.
    let unnumbered = vec![iface_addr(0x0a00_0001, 32)];
    assert!(source_is_on_link(&unnumbered, v4(0x0a63_0102)));
    assert!(source_is_on_link(&unnumbered, v4(0x7f00_0001)));

    // A prefix shorter than /32 still gates - only the /32
    // (host-address / IA_HOST) exemption applies.
    let wide = vec![iface_addr(0x0a00_0000, 8)];
    assert!(source_is_on_link(&wide, v4(0x0aff_ffff)));
    assert!(!source_is_on_link(&wide, v4(0x0b00_0001)));
}

/// The self-origination sequence floor compares **signed**
/// (RFC 2328 section 12.1.2), the same comparison the install path uses.
/// The regression: an unsigned `max` picked `0x80000005` over
/// `0x7fffffff` (the larger bit pattern but the signed-older value),
/// so a re-origination whose LSDB copy sat at the top of the space
/// carried a sequence no receiver accepted as newer and the LSA
/// could never refresh again.
#[test]
fn lsa_sequence_floor_compares_signed() {
    use crate::daemon_ospf::lsa_sequence_floor;
    // Both halves agree with the unsigned order inside one region.
    assert_eq!(
        lsa_sequence_floor(Some(0x8000_0005), Some(0x8000_0009)),
        Some(0x8000_0009)
    );
    // MAX_SEQUENCE_NUMBER is the signed-newest value; an unsigned max
    // would pick the 0x8....... half instead.
    assert_eq!(
        lsa_sequence_floor(Some(0x8000_0005), Some(0x7fff_ffff)),
        Some(0x7fff_ffff)
    );
    assert_eq!(
        lsa_sequence_floor(Some(0x7fff_ffff), Some(0xffff_ffff)),
        Some(0x7fff_ffff)
    );
    // One-sided and empty floors pass through unchanged.
    assert_eq!(
        lsa_sequence_floor(None, Some(0x8000_0001)),
        Some(0x8000_0001)
    );
    assert_eq!(
        lsa_sequence_floor(Some(0xffff_ffff), None),
        Some(0xffff_ffff)
    );
    assert_eq!(lsa_sequence_floor(None, None), None);
}

/// A fresh configuration that declares a stub area carries its kind
/// into the plan: the apply pass anchors a new area with its
/// configured kind (`with_ospf_area_type`), not Normal - the same
/// `[[ospf.area]]` mapping startup applies, so a stub area added at
/// reload never comes up advertising the E-bit.
#[test]
fn reload_plan_carries_fresh_area_kinds() {
    let cfg = reload_cfg_two_interfaces();
    let coord = super::OspfReloadCoord::new(&cfg, fresh_reload_router());
    let mut fresh = cfg.clone();
    // A cost retune queues the plan; the fresh `[[ospf.area]]` table
    // rides along regardless of the ops (an Add that introduces the
    // area is the consumer, but the map is what the apply pass reads).
    fresh.ospf_interfaces[0].cost = Some(50);
    fresh.ospf_areas = vec![OspfAreaSpec {
        id: Some(1),
        kind: Some("stub".into()),
        ..Default::default()
    }];
    let lines = super::plan_ospf_reload(&fresh, &coord).expect("valid fresh config");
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
        Some(&lr_router::OspfAreaType::stub(DEFAULT_STUB_METRIC)),
        "the plan carries area 1's stub kind"
    );
}

/// RFC 2328 section 8.2's receive gate: only the Hello Protocol introduces
/// neighbors. A DD/LSR/LSU/LSAck from a router no session covers -
/// and a Hello the receiving interface never successfully parsed -
/// must not open one.
#[test]
fn datagram_may_open_session_only_for_heard_hellos() {
    use lr_ospf::packet::OspfPacketType;
    let hello = OspfPacketType::Hello as u8;
    let dd = OspfPacketType::DatabaseDescription as u8;
    let lsu = OspfPacketType::LinkStateUpdate as u8;
    let lsack = OspfPacketType::LinkStateAck as u8;
    // A Hello from a router the interface has heard opens the session.
    assert!(datagram_may_open_session(hello, true));
    // No other packet type does - section 8.2: packets not matching an active
    // neighbor are discarded.
    for kind in [dd, lsu, lsack] {
        assert!(
            !datagram_may_open_session(kind, true),
            "a {kind} never introduces a neighbor"
        );
    }
    // A Hello whose body never parsed left no `heard` entry - the
    // neighbor table does not know the router, so no session either.
    assert!(!datagram_may_open_session(hello, false));
    // Forged garbage is not a packet type at all.
    assert!(!datagram_may_open_session(0xff, true));
    assert!(!datagram_may_open_session(0xff, false));
}

/// The ASBR transition latching arm of `pump_reoriginate` (RFC 2328
/// A.4.2): the first redistribution schedules a Router-LSA
/// re-origination for every anchored area, and the re-originated LSA
/// carries the E bit so peers re-evaluate section 16.4 eligibility
/// for the type-5 LSAs without waiting out the 1800 s refresh. The
/// v3 mirror lives in `daemon_ospf3_tests.rs`.
#[test]
fn pump_reoriginate_reschedules_on_the_asbr_transition() {
    let mut daemon = gr_status_test_daemon(BTreeMap::new(), BTreeMap::new());
    let h = {
        let mut router = daemon.router.write().unwrap();
        router
            .add_session(lr_router::session::SessionConfig::ospfv2(
                RouterId::from_u32(0),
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

    let dest = lr_ospf::external::ExternalDestination::new(
        "192.0.2.0/24".parse().unwrap(),
        20,
        lr_ospf::external::ExternalMetricType::Type1,
    );
    assert!(
        daemon.router.write().unwrap().ospf_redistribute(dest),
        "the redistribution is accepted"
    );

    daemon.pump_reoriginate(2_000);
    assert!(
        daemon.pending_reorig.contains_key(&0),
        "the ASBR transition schedules the Router-LSA re-origination"
    );

    daemon.pump_reoriginate(3_500);
    assert!(
        daemon.pending_reorig.is_empty(),
        "the scheduled re-origination fired"
    );
    let router = daemon.router.read().unwrap();
    let lsa = router
        .ospf_area_lsa(0, LsaTypeV2::RouterLsa as u16, 0, 0)
        .expect("the re-originated Router-LSA reached the LSDB");
    let flags = u16::from_be_bytes([lsa.body[0], lsa.body[1]]);
    assert_ne!(
        flags & (lr_ospf::origination::RouterLsaFlags::E_BIT as u16) << 8,
        0,
        "the ASBR Router-LSA carries the E bit (RFC 2328 A.4.2)"
    );
}
