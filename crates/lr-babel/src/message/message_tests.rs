use super::*;

#[test]
fn hello_roundtrip() {
    let h = Hello {
        flags: 0,
        seqno: 42,
        interval_cs: 1000,
        timestamp: None,
    };
    let enc = h.encode();
    assert_eq!(enc, [0, 0, 0, 42, 0x03, 0xe8]);
    assert_eq!(Hello::decode(&enc).unwrap(), h);
}

#[test]
fn ihu_roundtrip_v4() {
    let ihu = Ihu {
        ae: 1,
        rxcost: 256,
        interval_cs: 400,
        address: Some(IpAddr::V4([192, 0, 2, 1])),
        timestamp_echo: None,
    };
    let enc = ihu.encode();
    assert_eq!(enc[0], 1); // AE
    assert_eq!(enc[1], 0); // Reserved
    assert_eq!(Ihu::decode(&enc).unwrap(), ihu);
}

#[test]
fn ihu_wildcard_no_address() {
    let ihu = Ihu {
        ae: 0,
        rxcost: 100,
        interval_cs: 200,
        address: None,
        timestamp_echo: None,
    };
    let enc = ihu.encode();
    assert_eq!(enc.len(), 6);
    assert_eq!(Ihu::decode(&enc).unwrap(), ihu);
}

#[test]
fn router_id_roundtrip() {
    let rid = RouterId {
        id: [1, 2, 3, 4, 5, 6, 7, 8],
    };
    let enc = rid.encode();
    assert_eq!(enc.len(), 10);
    assert_eq!(&enc[..2], &[0, 0]); // Reserved
    assert_eq!(RouterId::decode(&enc).unwrap(), rid);
}

#[test]
fn next_hop_roundtrip() {
    let nh = NextHop {
        ae: 2,
        address: IpAddr::V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
    };
    let enc = nh.encode();
    assert_eq!(enc[0], 2);
    assert_eq!(enc[1], 0); // Reserved
    assert_eq!(NextHop::decode(&enc).unwrap(), nh);
}

#[test]
fn update_roundtrip() {
    let u = Update {
        ae: 1,
        flags: 0,
        prefix_len: 24,
        omitted: 0,
        interval_cs: 500,
        seqno: 5,
        metric: 100,
        prefix: vec![203, 0, 113],
        src_prefix_len: 0,
        src_prefix: Vec::new(),
    };
    let enc = u.encode();
    assert_eq!(u8::from_be_bytes([enc[0]]), 1);
    assert_eq!(u16::from_be_bytes([enc[4], enc[5]]), 500); // Interval
    assert_eq!(u16::from_be_bytes([enc[6], enc[7]]), 5); // Seqno
    assert_eq!(u16::from_be_bytes([enc[8], enc[9]]), 100); // Metric
    let dec = Update::decode(&enc).unwrap();
    assert_eq!(dec, u);
    assert_eq!(u.prefix_value(), Some(Prefix::new_v4([203, 0, 113, 0], 24)));
}

#[test]
fn update_with_source_prefix_subtlv() {
    // RFC 9079 source-specific update: Source Prefix sub-TLV 128.
    let u = Update {
        ae: 1,
        flags: 0,
        prefix_len: 24,
        omitted: 0,
        interval_cs: 0,
        seqno: 9,
        metric: 0xFFFF,
        prefix: vec![192, 0, 2],
        src_prefix_len: 8,
        src_prefix: vec![10],
    };
    let enc = u.encode();
    // The Source Prefix sub-TLV follows the 10-byte header + prefix.
    assert_eq!(enc[13], SOURCE_PREFIX_SUBTLV);
    assert_eq!(enc[14], 2); // 1 plen byte + 1 octet
    let dec = Update::decode(&enc).unwrap();
    assert_eq!(dec, u);
}

fn update_without_source_prefix() -> Update {
    Update {
        ae: 1,
        flags: 0,
        prefix_len: 8,
        omitted: 0,
        interval_cs: 0,
        seqno: 1,
        metric: 1,
        prefix: vec![10],
        src_prefix_len: 0,
        src_prefix: Vec::new(),
    }
}

#[test]
fn update_with_corrupt_source_prefix_is_ignored() {
    // RFC 9079 section 7.1: the Source Prefix sub-TLV is mandatory, so a
    // Length below the Source Plen invalidates the whole Update
    // rather than silently turning it into an ordinary route.
    let mut enc = update_without_source_prefix().encode();
    enc.extend_from_slice(&[SOURCE_PREFIX_SUBTLV, 1, 8]); // needs 2 body octets
    assert!(Update::decode(&enc).is_none());
}

#[test]
fn update_with_duplicate_source_prefix_is_ignored() {
    let mut enc = update_without_source_prefix().encode();
    enc.extend_from_slice(&[SOURCE_PREFIX_SUBTLV, 2, 8, 10]);
    enc.extend_from_slice(&[SOURCE_PREFIX_SUBTLV, 2, 8, 10]);
    assert!(Update::decode(&enc).is_none());
}

#[test]
fn wildcard_update_with_source_prefix_is_ignored() {
    // RFC 9079 section 7.1: AE 0 (wildcard) must carry no Source Prefix.
    let mut enc = Update {
        ae: 0,
        prefix_len: 0,
        omitted: 0,
        seqno: 3,
        metric: 1,
        prefix: Vec::new(),
        ..update_without_source_prefix()
    }
    .encode();
    enc.extend_from_slice(&[SOURCE_PREFIX_SUBTLV, 2, 8, 10]);
    assert!(Update::decode(&enc).is_none());
}

#[test]
fn zero_length_source_prefix_is_ignored() {
    // RFC 9079 section 7.1: Source Plen MUST NOT be 0; a zero-length source
    // prefix is encoded as no sub-TLV at all.
    let mut enc = update_without_source_prefix().encode();
    enc.extend_from_slice(&[SOURCE_PREFIX_SUBTLV, 1, 0]);
    assert!(Update::decode(&enc).is_none());
}

#[test]
fn source_prefix_wider_than_the_address_family_is_ignored() {
    let mut enc = update_without_source_prefix().encode();
    // AE 1 cannot carry a /33 source prefix.
    enc.extend_from_slice(&[SOURCE_PREFIX_SUBTLV, 6, 33, 0, 0, 0, 0]);
    assert!(Update::decode(&enc).is_none());
}

#[test]
fn source_prefix_extra_octets_are_ignored() {
    // RFC 9079 section 7.1: octets beyond ceil(Source Plen / 8) are ignored.
    let mut enc = update_without_source_prefix().encode();
    enc.extend_from_slice(&[SOURCE_PREFIX_SUBTLV, 3, 8, 10, 0xaa]);
    let dec = Update::decode(&enc).unwrap();
    assert_eq!(dec.src_prefix_len, 8);
    assert_eq!(dec.src_prefix, vec![10]);
}

#[test]
fn v4_via_v6_source_prefix_is_ipv4_width() {
    // RFC 9229 section 4.1: an AE 4 prefix is encoded exactly like AE 1, so
    // its source prefix is an IPv4 prefix and a /32 is in range.
    let mut enc = Update {
        ae: 4,
        prefix_len: 24,
        prefix: vec![203, 0, 113],
        ..update_without_source_prefix()
    }
    .encode();
    enc.extend_from_slice(&[SOURCE_PREFIX_SUBTLV, 5, 32, 203, 0, 113, 7]);
    let dec = Update::decode(&enc).unwrap();
    assert_eq!(dec.src_prefix_len, 32);
    assert_eq!(dec.src_prefix, vec![203, 0, 113, 7]);

    // A /33 is still wider than the address family.
    let mut enc = Update {
        ae: 4,
        prefix_len: 24,
        prefix: vec![203, 0, 113],
        ..update_without_source_prefix()
    }
    .encode();
    // Length 6 = Source Plen plus the five octets a /33 needs, so the
    // sub-TLV is well formed but the prefix does not fit AE 4.
    enc.extend_from_slice(&[SOURCE_PREFIX_SUBTLV, 6, 33, 0, 0, 0, 0, 0]);
    assert!(Update::decode(&enc).is_none());
}

#[test]
fn route_request_roundtrip() {
    let r = RouteRequest {
        ae: 1,
        prefix_len: 24,
        prefix: vec![203, 0, 113],
        src_prefix_len: 0,
        src_prefix: Vec::new(),
    };
    let enc = r.encode();
    assert_eq!(RouteRequest::decode(&enc).unwrap(), r);
}

#[test]
fn route_request_rejects_wildcard_with_plen() {
    let v = [0u8, 8];
    assert!(RouteRequest::decode(&v).is_none());
}

#[test]
fn update_wildcard_retraction_with_nonzero_plen_is_rejected() {
    // RFC 8966 section 4.6.9: "If AE is 0, the Update TLV carries a wildcard
    // retraction. In that case, Plen MUST be 0 and Omitted MUST be 0,
    // and the prefix is empty." A malformed AE=0 Update with Plen > 0
    // must be rejected, not decoded into a route with no address
    // family but a non-empty prefix. The body carries the prefix
    // octets Plen implies so the bounds check does not reject the TLV
    // first - the AE=0 shape check has to fire.
    let mut v = vec![0u8; 10 + 3]; // 10-byte header + 3 prefix octets
    v[0] = 0; // AE = wildcard
    v[2] = 24; // Plen non-zero - illegal under AE=0
    v[10] = 203;
    v[11] = 0;
    v[12] = 113;
    assert!(
        Update::decode(&v).is_none(),
        "AE=0 with Plen > 0 must be rejected"
    );
}

#[test]
fn update_wildcard_retraction_with_nonzero_omitted_is_rejected() {
    // AE=0, Plen=24, Omitted > 0 - illegal under RFC 8966 section 4.6.9.
    // Plen and Omitted together imply a non-empty in-band prefix
    // (ceil(24/8) - 1 = 2 octets), which we provide so the bounds
    // check does not fire first.
    let mut v = vec![0u8; 10 + 2];
    v[0] = 0; // AE = wildcard
    v[2] = 24; // Plen non-zero
    v[3] = 1; // Omitted > 0 - illegal
    v[10] = 203;
    v[11] = 0;
    assert!(
        Update::decode(&v).is_none(),
        "AE=0 with Omitted > 0 must be rejected"
    );
}

#[test]
fn update_wildcard_retraction_with_zero_plen_and_omitted_decodes() {
    // The matching positive case: AE=0, Plen=0, Omitted=0 - the only
    // legal shape for a wildcard retraction.
    let mut v = vec![0u8; 10];
    v[0] = 0; // AE = wildcard
    v[8] = 0xff;
    v[9] = 0xff; // metric = infinity (retraction)
    let dec = Update::decode(&v).expect("a well-formed AE=0 wildcard retraction decodes");
    assert_eq!(dec.ae, 0);
    assert_eq!(dec.prefix_len, 0);
    assert_eq!(dec.omitted, 0);
    assert!(dec.prefix.is_empty());
    assert_eq!(dec.metric, 0xffff);
}

#[test]
fn update_wildcard_with_finite_metric_is_rejected() {
    // RFC 8966 section 4.6.9: "If the metric is finite, AE MUST NOT be 0;
    // Update TLVs with finite metric and AE equal to 0 MUST be
    // ignored." A wildcard advertises nothing - it only retracts -
    // so a finite metric on AE 0 has no legal meaning. Left
    // undecoded it would surface as a route with no address family
    // but a finite metric.
    let mut v = vec![0u8; 10];
    v[0] = 0; // AE = wildcard
    v[8] = 0x00;
    v[9] = 0x64; // metric = 100, finite
    assert!(
        Update::decode(&v).is_none(),
        "AE=0 with a finite metric must be rejected"
    );
}

#[test]
fn seqno_request_roundtrip() {
    let r = SeqnoRequest {
        ae: 1,
        prefix_len: 24,
        prefix: vec![198, 51, 100],
        seqno: 42,
        hop_count: 3,
        router_id: [1, 2, 3, 4, 5, 6, 7, 8],
        src_prefix_len: 0,
        src_prefix: Vec::new(),
    };
    let enc = r.encode();
    assert_eq!(SeqnoRequest::decode(&enc).unwrap(), r);
}

#[test]
fn ack_req_roundtrip() {
    let a = AckReq {
        opaque: 0xbeef,
        interval_cs: 100,
    };
    let enc = a.encode();
    assert_eq!(&enc[..2], &[0, 0]); // Reserved
    assert_eq!(AckReq::decode(&enc).unwrap(), a);
}

#[test]
fn ack_roundtrip() {
    let a = Ack { opaque: 0x1234 };
    assert_eq!(Ack::decode(&a.encode()).unwrap(), a);
}

#[test]
fn hello_timestamp_roundtrip() {
    let h = Hello::new(7, 100).with_timestamp(0x1122_3344);
    let enc = h.encode();
    // Fixed body, then sub-TLV: type 3, length 4, big-endian value.
    assert_eq!(enc, [0, 0, 0, 7, 0, 100, 3, 4, 0x11, 0x22, 0x33, 0x44]);
    assert_eq!(Hello::decode(&enc).unwrap(), h);
}

#[test]
fn hello_timestamp_wrong_length_ignored() {
    // A 5-octet Timestamp sub-TLV value is corrupt - the sub-TLV is
    // ignored but the Hello itself stays valid (RFC 8966 section 4.4).
    let mut enc = Hello::new(7, 100).encode();
    enc.extend_from_slice(&[3, 5, 1, 2, 3, 4, 5]);
    let h = Hello::decode(&enc).unwrap();
    assert_eq!(h.timestamp, None);
    assert_eq!(h.seqno, 7);
}

#[test]
fn hello_duplicate_timestamp_last_one_wins() {
    // A second Timestamp sub-TLV overwrites the first (babeld keeps
    // the last one; no RFC gives the Timestamp the RFC 9079 section 7.1
    // duplicate-invalidates rule).
    let mut enc = Hello::new(7, 100).with_timestamp(1).encode();
    enc.extend_from_slice(&[3, 4, 0, 0, 0, 2]);
    let h = Hello::decode(&enc).unwrap();
    assert_eq!(h.timestamp, Some(2));
    assert_eq!(h.seqno, 7);
}

#[test]
fn hello_truncated_subtlv_invalidates_the_tlv() {
    // The sub-TLV header claims 4 octets but carries none - the tail
    // is truncated, so the whole Hello must be ignored (RFC 8966
    // section 4.4.2; babeld's parse_hello_subtlv returns -1 on the same
    // shape and parse_packet drops the TLV).
    let mut enc = Hello::new(7, 100).with_timestamp(1).encode();
    enc.extend_from_slice(&[3, 4]);
    assert!(Hello::decode(&enc).is_none());
}

#[test]
fn hello_unknown_subtlv_ignored() {
    let mut enc = Hello::new(7, 100).encode();
    enc.extend_from_slice(&[99, 2, 0xaa, 0xbb]); // unknown sub-TLV
    enc.extend_from_slice(&[3, 4, 0, 0, 0, 42]); // timestamp
    let h = Hello::decode(&enc).unwrap();
    assert_eq!(h.timestamp, Some(42));
}

#[test]
fn hello_pad1_subtlv_tolerated() {
    let mut enc = Hello::new(7, 100).encode();
    enc.push(0); // Pad1
    enc.extend_from_slice(&[3, 4, 0, 0, 0, 9]);
    assert_eq!(Hello::decode(&enc).unwrap().timestamp, Some(9));
}

#[test]
fn ihu_timestamp_echo_roundtrip() {
    let ihu = Ihu::new(96, 300).with_timestamp_echo(0x0102_0304, 0x0506_0708);
    let enc = ihu.encode();
    assert_eq!(enc, [0, 0, 0, 96, 1, 44, 3, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(Ihu::decode(&enc).unwrap(), ihu);
}

#[test]
fn ihu_v4_with_timestamp_echo_roundtrip() {
    let ihu = Ihu {
        ae: 1,
        rxcost: 96,
        interval_cs: 300,
        address: Some(IpAddr::V4([192, 0, 2, 1])),
        timestamp_echo: Some((7, 9)),
    };
    let enc = ihu.encode();
    // The sub-TLV follows the 4 address octets.
    assert_eq!(&enc[6..10], &[192, 0, 2, 1]);
    assert_eq!(&enc[10..], &[3, 8, 0, 0, 0, 7, 0, 0, 0, 9]);
    assert_eq!(Ihu::decode(&enc).unwrap(), ihu);
}

#[test]
fn ihu_timestamp_wrong_length_ignored() {
    let mut enc = Ihu::new(96, 300).encode();
    enc.extend_from_slice(&[3, 7, 1, 2, 3, 4, 5, 6, 7]);
    let ihu = Ihu::decode(&enc).unwrap();
    assert_eq!(ihu.timestamp_echo, None);
    assert_eq!(ihu.rxcost, 96);
}

#[test]
fn ihu_truncated_subtlv_invalidates_the_tlv() {
    // The sub-TLV claims 8 octets but carries 3 - the tail is
    // truncated, so the whole IHU must be ignored (RFC 8966 section 4.4.2;
    // babeld's parse_ihu_subtlv returns -1 on the same shape and
    // parse_packet drops the TLV).
    let mut enc = Ihu::new(96, 300).encode();
    enc.extend_from_slice(&[3, 8, 1, 2, 3]);
    assert!(Ihu::decode(&enc).is_none());
}

/// RFC 8966 section 4.1.4: "AE 3: Link-local IPv6 address. Compression is not
/// allowed. The value is 8 octets long, a prefix of fe80::/64 is
/// implied." The 8 wire octets are the interface identifier - bytes
/// 8..16 of the reconstructed address. The codec must write and expect
/// those 8 bytes; writing the first 8 instead round-trips the address
/// as `XXXX::` (the fe80 prefix dropped, the interface id lost) and
/// never matches a compliant peer's IHU or next-hop.
#[test]
fn ae3_ihu_roundtrips_with_implied_fe80_prefix() {
    let ihu = Ihu {
        ae: 3,
        rxcost: 96,
        interval_cs: 300,
        // fe80::1 - the wire form is the interface id `...0001`.
        address: Some(IpAddr::V6([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ])),
        timestamp_echo: None,
    };
    let enc = ihu.encode();
    // Exactly 8 address octets on the wire, all zero except the last.
    assert_eq!(enc.len(), 6 + 8);
    assert_eq!(&enc[6..14], &[0, 0, 0, 0, 0, 0, 0, 1]);
    // A compliant peer's form decodes back to fe80::1.
    assert_eq!(Ihu::decode(&enc).unwrap(), ihu);
    assert_eq!(
        Ihu::decode(&enc).unwrap().address,
        Some(IpAddr::V6([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        ]))
    );
}

/// RFC 8966 section 4.6.8 + section 4.1.4: the Next Hop TLV's AE-3 form carries
/// the same 8 interface-id octets.
#[test]
fn ae3_next_hop_roundtrips_with_implied_fe80_prefix() {
    let nh = NextHop {
        ae: 3,
        address: IpAddr::V6([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x20, 0x0, 0xc, 0x9f, 0xfe, 0, 0, 0x1,
        ]),
    };
    let enc = nh.encode();
    assert_eq!(enc.len(), 2 + 8);
    assert_eq!(
        &enc[2..10],
        &[0x20, 0x00, 0x0c, 0x9f, 0xfe, 0x00, 0x00, 0x01]
    );
    assert_eq!(NextHop::decode(&enc).unwrap(), nh);
    // babeld's wire form (from network_prefix) decodes identically.
    let babeld_form = [3, 0, 0x20, 0x00, 0x0c, 0x9f, 0xfe, 0x00, 0x00, 0x01];
    assert_eq!(NextHop::decode(&babeld_form).unwrap(), nh);
}

/// RFC 8966 section 4.6.9: "if Plen is not a multiple of 8, then any bits
/// beyond Plen (i.e., the low-order (8 - Plen MOD 8) bits of the last
/// octet) are cleared". A speaker padding the last octet differently
/// still names one route - the decoded prefix is the canonical
/// network, so the route table keys on one spelling.
#[test]
fn update_clears_bits_beyond_plen() {
    // /23 over 3 in-band octets: 10.1.2.[3]'s low bit is padding.
    let u = Update {
        ae: 1,
        flags: 0,
        prefix_len: 23,
        omitted: 0,
        interval_cs: 500,
        seqno: 5,
        metric: 100,
        prefix: vec![10, 1, 3],
        src_prefix_len: 0,
        src_prefix: Vec::new(),
    };
    assert_eq!(
        u.prefix_value(),
        Some(Prefix::new_v4([10, 1, 2, 0], 23)),
        "the padded low bit must be cleared"
    );
    assert_eq!(
        u.expanded_prefix_value(),
        Some(Prefix::new_v4([10, 1, 2, 0], 23))
    );

    // The IPv6 arm: a /65 whose ninth in-band octet (0xff) carries
    // 1 network bit and 7 padding bits.
    let v6 = Update {
        ae: 2,
        flags: 0,
        prefix_len: 65,
        omitted: 0,
        interval_cs: 500,
        seqno: 5,
        metric: 100,
        prefix: vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0xff],
        src_prefix_len: 0,
        src_prefix: Vec::new(),
    };
    assert_eq!(
        v6.prefix_value(),
        Some(Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0],
            65,
        ))
    );
    // Two differently padded spellings decode to one equal prefix.
    let padded_high = Update {
        prefix: vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0x81],
        ..v6.clone()
    };
    assert_eq!(padded_high.prefix_value(), v6.prefix_value());
}

// ---- RFC 8966 section 4.4.2: the mandatory bit of an unknown sub-TLV ----
//
// A sub-TLV whose type carries the mandatory bit (128 through 255) the
// receiver does not understand makes the whole enclosing TLV invalid;
// an unknown sub-TLV without the bit is silently ignored. Every
// self-terminating TLV that allows sub-TLVs is covered here.

#[test]
fn hello_unknown_mandatory_subtlv_invalidates_the_tlv() {
    let mut enc = Hello::new(7, 100).encode();
    enc.extend_from_slice(&[3, 4, 0, 0, 0, 42]); // a valid timestamp
    enc.extend_from_slice(&[0x81, 2, 0xaa, 0xbb]); // unknown mandatory
    assert!(
        Hello::decode(&enc).is_none(),
        "an unknown mandatory sub-TLV must invalidate the whole Hello"
    );
}

#[test]
fn ihu_unknown_mandatory_subtlv_invalidates_the_tlv() {
    let mut enc = Ihu::new(96, 300).encode();
    enc.extend_from_slice(&[0x80, 1, 0x05]); // type 128 is not a Hello/IHU sub-TLV
    assert!(
        Ihu::decode(&enc).is_none(),
        "the Source Prefix sub-TLV is unknown inside an IHU, and its \
         mandatory bit is set - the whole IHU must be ignored"
    );
}

#[test]
fn ackreq_unknown_mandatory_subtlv_invalidates_the_tlv() {
    let enc = AckReq {
        opaque: 7,
        interval_cs: 100,
    }
    .encode();
    let mut with_subtlv = enc.to_vec();
    with_subtlv.extend_from_slice(&[0xff, 0, 0xa5]); // unknown mandatory
    assert!(AckReq::decode(&with_subtlv).is_none());
    // The same sub-TLV without the mandatory bit keeps the TLV valid.
    let mut with_optional = enc.to_vec();
    with_optional.extend_from_slice(&[0x7f, 1, 0xa5]);
    assert!(AckReq::decode(&with_optional).is_some());
}

#[test]
fn ack_accepts_legal_optional_subtlvs() {
    // RFC 8966 section 4.6.4 allows sub-TLVs in the Acknowledgment TLV;
    // the decoder must accept a legal optional sub-TLV rather than
    // demanding exactly 2 octets, mandatory or not.
    let enc = Ack { opaque: 9 }.encode();
    let mut with_subtlv = enc.to_vec();
    with_subtlv.extend_from_slice(&[42, 3, 1, 2, 3]); // unknown optional
    assert_eq!(Ack::decode(&with_subtlv).unwrap().opaque, 9);
    let mut with_mandatory = enc.to_vec();
    with_mandatory.extend_from_slice(&[0x93, 1, 1]); // unknown mandatory
    assert!(Ack::decode(&with_mandatory).is_none());
}

#[test]
fn router_id_advances_the_parser_state_despite_its_tail() {
    // RFC 8966 section 4.4.2: "the whole enclosing TLV MUST be silently
    // ignored (except for updating the parser state by a Router-Id,
    // Next Hop, or Update TLV)" and section 4.5: "parsing a TLV MUST update
    // the parser state even if the TLV is otherwise ignored due to
    // an unknown mandatory sub-TLV". The Router-Id TLV's only effect
    // is the parser state, so a tail - mandatory sub-TLV, truncated
    // framing or plain padding - never stops the decode. BIRD's
    // `babel_read_router_id` sets the state and returns PARSE_IGNORE
    // before any sub-TLV pass; babeld copies the id before
    // `parse_other_subtlv` runs.
    let enc = RouterId {
        id: [1, 2, 3, 4, 5, 6, 7, 8],
    }
    .encode();
    let mut with_mandatory = enc.to_vec();
    with_mandatory.extend_from_slice(&[0xc0, 0, 0x01]);
    assert_eq!(
        RouterId::decode(&with_mandatory).unwrap().id,
        [1, 2, 3, 4, 5, 6, 7, 8]
    );
    // An unknown optional sub-TLV stays ignorable.
    let mut with_optional = enc.to_vec();
    with_optional.extend_from_slice(&[9, 1, 0x01]);
    assert!(RouterId::decode(&with_optional).is_some());
    // A truncated sub-TLV tail is framing damage in the tail only -
    // the fixed part still establishes the router-id.
    let mut with_truncated = enc.to_vec();
    with_truncated.extend_from_slice(&[0xc0]);
    assert!(RouterId::decode(&with_truncated).is_some());
    // A body shorter than the fixed part is a framing fault.
    assert!(RouterId::decode(&enc[..9]).is_none());
}

#[test]
fn next_hop_advances_the_parser_state_despite_its_tail() {
    // Same section 4.4.2/section 4.5 ordering for the per-family next hop: the
    // address resolves first; the tail is uninterpreted bytes for a
    // TLV that defines no sub-TLV of its own (section 4.6.8).
    let enc = NextHop {
        ae: 2,
        address: IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
    }
    .encode();
    let mut with_mandatory = enc.to_vec();
    with_mandatory.extend_from_slice(&[0x84, 2, 0, 0]);
    let decoded = NextHop::decode(&with_mandatory).unwrap();
    assert_eq!(decoded.ae, 2);
    assert_eq!(
        decoded.address,
        IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
    );
    // The fixed part still must parse: a truncated address is a
    // framing fault regardless of the tail.
    let truncated = vec![2u8, 0, 0xfe, 0x80, 0];
    assert!(NextHop::decode(&truncated).is_none());
    // AE 0 is forbidden.
    assert!(NextHop::decode(&[0, 0]).is_none());
}

#[test]
fn update_unknown_mandatory_subtlv_invalidates_the_tlv() {
    let u = Update::new(24, vec![192, 0, 2], 5, 100);
    let mut enc = u.encode();
    enc.extend_from_slice(&[0xe0, 1, 0]); // unknown mandatory sub-TLV
    assert!(
        Update::decode(&enc).is_none(),
        "an unknown mandatory sub-TLV must invalidate the whole Update"
    );
}

#[test]
fn route_request_unknown_mandatory_subtlv_invalidates_the_tlv() {
    let r = RouteRequest {
        ae: 1,
        prefix_len: 24,
        prefix: vec![203, 0, 113],
        src_prefix_len: 0,
        src_prefix: Vec::new(),
    };
    let mut enc = r.encode();
    enc.extend_from_slice(&[0xff, 1, 0]);
    assert!(RouteRequest::decode(&enc).is_none());
}

#[test]
fn seqno_request_unknown_mandatory_subtlv_invalidates_the_tlv() {
    let r = SeqnoRequest {
        ae: 2,
        prefix_len: 64,
        prefix: vec![0xfd, 0x00, 0, 0, 0, 0, 0, 1],
        seqno: 42,
        hop_count: 3,
        router_id: [1, 2, 3, 4, 5, 6, 7, 8],
        src_prefix_len: 0,
        src_prefix: Vec::new(),
    };
    let mut enc = r.encode();
    enc.extend_from_slice(&[0x88, 1, 0]);
    assert!(SeqnoRequest::decode(&enc).is_none());
}

// ---- Source-specific Route/Seqno Requests (RFC 9079 section 4/section 5) ----

#[test]
fn route_request_carries_the_source_prefix_subtlv() {
    // RFC 9079 section 4: a Route Request with a Source Prefix sub-TLV asks
    // for the routes of that source only. The sub-TLV must survive a
    // round-trip instead of being silently dropped with the tail.
    let r = RouteRequest {
        ae: 1,
        prefix_len: 24,
        prefix: vec![203, 0, 113],
        src_prefix_len: 24,
        src_prefix: vec![10, 42, 0],
    };
    let enc = r.encode();
    assert_eq!(
        &enc[2 + 3..],
        &[SOURCE_PREFIX_SUBTLV, 4, 24, 10, 42, 0],
        "the Source Prefix sub-TLV must be encoded after the prefix"
    );
    assert_eq!(RouteRequest::decode(&enc).unwrap(), r);
}

#[test]
fn route_request_rejects_source_specific_wildcard() {
    // babeld rejects the composition "every route" + "from this source".
    let mut enc = vec![0u8, 0]; // AE 0, Plen 0
    enc.extend_from_slice(&[SOURCE_PREFIX_SUBTLV, 2, 16, 0xfa]);
    assert!(RouteRequest::decode(&enc).is_none());
}

#[test]
fn route_request_rejects_unknown_ae() {
    let v = [5u8, 24, 203, 0, 113];
    assert!(RouteRequest::decode(&v).is_none());
}

#[test]
fn seqno_request_carries_the_source_prefix_subtlv() {
    let r = SeqnoRequest {
        ae: 2,
        prefix_len: 64,
        prefix: vec![0xfd, 0x00, 0, 0, 0, 0, 0, 1],
        seqno: 42,
        hop_count: 3,
        router_id: [1, 2, 3, 4, 5, 6, 7, 8],
        src_prefix_len: 32,
        src_prefix: vec![0xfd, 0x01, 0, 0],
    };
    let enc = r.encode();
    assert_eq!(SeqnoRequest::decode(&enc).unwrap(), r);
}

#[test]
fn seqno_request_rejects_wildcard_ae() {
    // RFC 8966 section 4.6.11: the AE "MUST NOT be 0".
    let mut v = vec![0u8; 14];
    v[0] = 0; // AE = wildcard
    v[2..4].copy_from_slice(&42u16.to_be_bytes());
    v[4] = 3; // hop count
    v[6..14].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(SeqnoRequest::decode(&v).is_none());
}

#[test]
fn seqno_request_rejects_degenerate_router_ids() {
    // RFC 8966 section 4.6.11: the Router-Id "MUST NOT consist of all zeroes
    // or all ones".
    let mut v = vec![0u8; 14 + 1];
    v[0] = 2; // AE
    v[1] = 8; // Plen
    v[2..4].copy_from_slice(&42u16.to_be_bytes());
    v[4] = 3; // hop count
    v[14] = 0xfd;
    for rid in [[0u8; 8], [0xffu8; 8]] {
        v[6..14].copy_from_slice(&rid);
        assert!(SeqnoRequest::decode(&v).is_none(), "router-id {rid:?}");
    }
    // A legal router-id still decodes.
    v[6..14].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(SeqnoRequest::decode(&v).is_some());
}

// ---- RFC 8966 section 4.5: parser state advances before the mandatory rule
// ----

#[test]
fn decode_update_advances_the_compression_state_of_an_ignored_tlv() {
    // A PREFIX-flagged Update carrying an unknown mandatory sub-TLV
    // must NOT be applied - but its compression prefix still saves
    // (section 4.5: "parsing a TLV MUST update the parser state even if the
    // TLV is otherwise ignored"), so the compressed Update behind it
    // decodes against the state the ignored TLV left behind. babeld
    // applies the same ordering (the compression save happens before
    // parse_update_subtlv runs).
    let full = Update {
        ae: 2,
        flags: Update::FLAG_PREFIX,
        prefix_len: 64,
        omitted: 0,
        interval_cs: 300,
        seqno: 5,
        metric: 100,
        prefix: vec![0xfd, 0x00, 0, 0, 0, 0, 0, 1],
        src_prefix_len: 0,
        src_prefix: Vec::new(),
    };
    let mut ignored = full.encode();
    ignored.extend_from_slice(&[0xe0, 1, 0]); // unknown mandatory sub-TLV
    let mut cache = PrefixCache::default();
    match cache.decode_update(&ignored) {
        DecodedUpdate::Ignore { router_id: None } => {}
        other => panic!("expected Ignore without a router-id, got {other:?}"),
    }
    // The compressed sibling: the same /64's first 6 octets omitted.
    let sibling = Update {
        flags: 0,
        omitted: 6,
        prefix: vec![0, 2],
        ..full.clone()
    };
    match cache.decode_update(&sibling.encode()) {
        DecodedUpdate::Apply(u) => {
            assert_eq!(u.prefix, vec![0xfd, 0x00, 0, 0, 0, 0, 0, 2]);
            assert_eq!(u.omitted, 0);
        }
        other => panic!("expected Apply, got {other:?}"),
    }
}

#[test]
fn decode_update_ignores_mandatory_subtlv_but_keeps_the_rid_state() {
    // The R-flag router-id is parser state too (section 4.5) - an Update
    // ignored for an unknown mandatory sub-TLV still establishes it.
    let mut u = Update {
        ae: 2,
        flags: Update::FLAG_PREFIX | Update::FLAG_ROUTER_ID,
        prefix_len: 64,
        omitted: 0,
        interval_cs: 300,
        seqno: 5,
        metric: 100,
        prefix: vec![0xfd, 0x00, 0, 0, 0, 0, 0, 1],
        src_prefix_len: 0,
        src_prefix: Vec::new(),
    };
    // A v6 prefix whose last 8 octets are the established router-id.
    u.prefix = vec![0xfd, 0x00, 0, 0, 0, 0, 0, 1, 0x11, 0x22, 0, 0, 0, 0, 0, 0];
    u.prefix_len = 128;
    let mut enc = u.encode();
    enc.extend_from_slice(&[0xe0, 1, 0]); // unknown mandatory sub-TLV
    let mut cache = PrefixCache::default();
    match cache.decode_update(&enc) {
        DecodedUpdate::Ignore {
            router_id: Some(rid),
        } => {
            assert_eq!(rid, [0x11, 0x22, 0, 0, 0, 0, 0, 0]);
        }
        other => panic!("expected Ignore with a router-id, got {other:?}"),
    }
}

#[test]
fn decode_update_applies_a_valid_tlv_with_compression() {
    let u = Update {
        ae: 2,
        flags: Update::FLAG_PREFIX,
        prefix_len: 64,
        omitted: 0,
        interval_cs: 300,
        seqno: 5,
        metric: 100,
        prefix: vec![0xfd, 0x00, 0, 0, 0, 0, 0, 1],
        src_prefix_len: 0,
        src_prefix: Vec::new(),
    };
    let mut cache = PrefixCache::default();
    match cache.decode_update(&u.encode()) {
        DecodedUpdate::Apply(d) => {
            assert_eq!(d.prefix, u.prefix);
            assert_eq!(d.omitted, 0);
        }
        other => panic!("expected Apply, got {other:?}"),
    }
}

#[test]
fn decode_update_reports_a_truncated_head_as_corrupt() {
    let mut cache = PrefixCache::default();
    assert!(matches!(
        cache.decode_update(&[2u8, 0]),
        DecodedUpdate::Corrupt
    ));
}

#[test]
fn update_v4_plen_beyond_the_family_is_rejected() {
    // RFC 8966 section 4.1.4: AE 1 names the IPv4 family, so Plen cannot
    // exceed 32 - babeld's network_prefix refuses `pb > 4`, BIRD
    // answers PARSE_ERROR. The body carries the 5 octets Plen=33
    // implies, so the framing check cannot reject the TLV first: the
    // family bound has to fire.
    let mut v = vec![0u8; 10 + 5];
    v[0] = 1; // AE = IPv4
    v[2] = 33; // Plen beyond the family
    v[10] = 203;
    v[11] = 0;
    v[12] = 113;
    v[13] = 7;
    v[14] = 7;
    assert!(
        Update::decode(&v).is_none(),
        "AE 1 with Plen > 32 must not decode"
    );
    let mut cache = PrefixCache::default();
    assert!(
        matches!(cache.decode_update(&v), DecodedUpdate::Corrupt),
        "AE 1 with Plen > 32 is corrupt, not a route"
    );
}

#[test]
fn update_v4_via_v6_plen_beyond_the_family_is_rejected() {
    // RFC 9229 section 2.4: AE 4 carries an IPv4 prefix, the same 32-bit
    // ceiling as AE 1.
    let mut v = vec![0u8; 10 + 5];
    v[0] = 4; // AE = IPv4-via-IPv6
    v[2] = 33;
    v[10..].copy_from_slice(&[203, 0, 113, 7, 7]);
    assert!(
        Update::decode(&v).is_none(),
        "AE 4 with Plen > 32 must not decode"
    );
}

#[test]
fn update_ae3_with_omitted_is_rejected() {
    // RFC 8966 section 4.6.9: "If AE is 3 (link-local IPv6), the Omitted
    // field MUST be 0" - section 4.1.4 allows no compression for AE 3. The
    // body carries the octets the in-band size implies (8 - 1 = 7).
    let mut v = vec![0u8; 10 + 7];
    v[0] = 3; // AE = link-local IPv6
    v[2] = 64; // Plen
    v[3] = 1; // Omitted - illegal under AE 3
    v[10..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7]);
    assert!(
        Update::decode(&v).is_none(),
        "AE 3 with Omitted > 0 must be rejected (RFC 8966 section 4.6.9)"
    );
}

#[test]
fn update_ae3_with_omitted_zero_decodes() {
    // The matching positive case: an AE 3 Update with Omitted 0 is a
    // well-formed TLV the codec decodes (the router side skips it -
    // `DecodedUpdate::Skip` - because a link-local destination names
    // no route this receiver applies).
    let mut v = vec![0u8; 10 + 8];
    v[0] = 3;
    v[2] = 64;
    v[10..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let dec = Update::decode(&v).expect("AE 3 with Omitted 0 decodes");
    assert_eq!(dec.ae, 3);
    assert_eq!(dec.omitted, 0);
}

#[test]
fn decode_update_skips_ae3_and_unknown_ae_destinations() {
    // BIRD answers PARSE_IGNORE for an AE 3 Update (its `/* ??? */`
    // case) and for every unknown AE; babeld's known_ae gate ignores
    // unknown AEs. Neither destination reaches the route table.
    let mut v3 = vec![0u8; 10 + 8];
    v3[0] = 3;
    v3[2] = 64;
    v3[10..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut v5 = vec![0u8; 10 + 4];
    v5[0] = 5; // an unknown AE
    v5[2] = 32;
    v5[10..].copy_from_slice(&[203, 0, 113, 7]);
    let mut cache = PrefixCache::default();
    assert!(
        matches!(cache.decode_update(&v3), DecodedUpdate::Skip),
        "AE 3 destinations are skipped, not applied"
    );
    assert!(
        matches!(cache.decode_update(&v5), DecodedUpdate::Skip),
        "unknown AE destinations are skipped, not applied"
    );
}

#[test]
fn skipped_ae_pflag_update_does_not_seed_the_v6_compression() {
    // RFC 8966 section 4.5.2: the omitted octets come from "a previous
    // Update TLV ... with the same address encoding" - an AE 3 or
    // unknown-AE Update with the Prefix flag cannot seed the v6
    // slot. babeld's default-prefix switch skips both AEs; BIRD
    // ignores the TLVs whole. Without the gate, the AE 2 Update that
    // follows would expand against the skipped AE's octets and
    // install a route for a prefix the peer never announced.
    for ae in [3u8, 5u8] {
        let mut seed = vec![0u8; 10 + 8];
        seed[0] = ae;
        seed[1] = Update::FLAG_PREFIX; // the Prefix flag
        seed[2] = 64;
        seed[10..].copy_from_slice(&[0xfd, 0x10, 1, 2, 3, 4, 5, 6]);
        // An AE 2 Update for fd00::/64 omitting the first two octets:
        // legal only against a v6 default prefix the packet saved.
        let mut compressed = vec![0u8; 10 + 6];
        compressed[0] = 2;
        compressed[2] = 64;
        compressed[3] = 2; // Omitted
        compressed[10..].copy_from_slice(&[0x00, 0x02, 0x86, 0x01, 0x1e, 0x00]);
        let mut cache = PrefixCache::default();
        let _ = cache.decode_update(&seed);
        assert!(
            matches!(cache.decode_update(&compressed), DecodedUpdate::Corrupt),
            "an AE {ae} Prefix-flag Update must not seed the v6 slot"
        );
    }
}

#[test]
fn route_request_v4_plen_beyond_the_family_is_rejected() {
    // RFC 8966 section 4.6.10 with section 4.1.4: the AE names the family, so
    // an AE 1 request cannot ask for a 33-bit prefix. BIRD answers PARSE_ERROR;
    // babeld's network_prefix refuses `pb > 4`. The five prefix octets Plen=33
    // implies are all carried, so the framing check cannot reject first - the
    // family bound has to.
    let v = [1u8, 33, 203, 0, 113, 7, 7];
    assert!(RouteRequest::decode(&v).is_none());
}

#[test]
fn seqno_request_v4_plen_beyond_the_family_is_rejected() {
    let mut v = vec![1u8, 33, 0, 42, 3, 0];
    v.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    v.extend_from_slice(&[203, 0, 113, 7, 7]);
    assert!(SeqnoRequest::decode(&v).is_none());
}

#[test]
fn route_request_ae3_is_rejected() {
    // AE 3 names no routable destination, and its prefix wire form is
    // ambiguous (the section 4.6.10 "Plen/8 rounded upwards" formula vs
    // babeld's implied-fe80::/64 reading). BIRD answers PARSE_ERROR.
    let v = [3u8, 64, 1, 2, 3, 4, 5, 6, 7, 8];
    assert!(RouteRequest::decode(&v).is_none());
}

#[test]
fn seqno_request_ae3_is_rejected() {
    let mut v = vec![3u8, 64, 0, 42, 3, 0];
    v.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    v.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(SeqnoRequest::decode(&v).is_none());
}

#[test]
fn request_source_prefix_beyond_the_family_is_rejected() {
    // RFC 9079's Source Plen follows the destination's family: an AE 1
    // request cannot name a 40-bit source prefix (babeld parses the
    // sub-TLV prefix through network_prefix with the enclosing AE), and
    // an AE 2 request cannot name one beyond 128 bits.
    let mut v4 = vec![1u8, 24, 203, 0, 113];
    v4.extend_from_slice(&[SOURCE_PREFIX_SUBTLV, 6, 40, 10, 1, 2, 3, 4]);
    assert!(
        RouteRequest::decode(&v4).is_none(),
        "an AE 1 request with a 40-bit source prefix must be rejected"
    );
    let mut v6 = vec![2u8, 64];
    v6.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 1]);
    v6.extend_from_slice(&[
        SOURCE_PREFIX_SUBTLV,
        18,
        129,
        0xfd,
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
        9,
        10,
        11,
        12,
        13,
        14,
        15,
        16,
    ]);
    assert!(
        RouteRequest::decode(&v6).is_none(),
        "an AE 2 request with a 129-bit source prefix must be rejected"
    );
}

#[test]
fn seqno_request_source_prefix_beyond_the_family_is_rejected() {
    let mut v = vec![1u8, 24, 0, 42, 3, 0];
    v.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    v.extend_from_slice(&[203, 0, 113]);
    v.extend_from_slice(&[SOURCE_PREFIX_SUBTLV, 6, 40, 10, 1, 2, 3, 4]);
    assert!(
        SeqnoRequest::decode(&v).is_none(),
        "an AE 1 seqno request with a 40-bit source prefix must be rejected"
    );
}
