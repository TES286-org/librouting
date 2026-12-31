use super::*;

#[test]
fn ipv4_single_label_roundtrip() {
    // 3-octet NLRI form does not carry TTL - decode produces TTL=0.
    let entry = LabeledNlri::new(
        LabelStack::from_labels([Label::new_value(100)]),
        Prefix::new_v4([203, 0, 113, 0], 24),
    );
    let enc = entry.encode(false).unwrap();
    // 1 length octet + 3 label octets + 3 prefix octets = 7
    assert_eq!(enc.len(), 7);
    // Length = 24 (label) + 24 (prefix) = 48
    assert_eq!(enc[0], 48);
    // Last label octet has the S bit set.
    assert_eq!(enc[3] & 0x01, 1);
    let (dec, consumed) =
        LabeledNlri::decode(NlriFamily::IPV4_LABELED_UNICAST, &enc, false).unwrap();
    assert_eq!(dec, entry);
    assert_eq!(consumed, enc.len());
}

/// RFC 8277 section 2.2: the 3-bit Rsrv field SHOULD be zero on transmission
/// and MUST be ignored on reception. A peer that sets it must not have
/// those bits interpreted as an RFC 3032 Traffic Class.
#[test]
fn decode_ignores_the_rsrv_bits() {
    // Length 48, label value 100 with Rsrv=0b111 and S=1:
    // 100 = 0x00064 -> 0x00, 0x06, 0x40 | (7 << 1) | 1 = 0x4f.
    let bytes = vec![48u8, 0x00, 0x06, 0x4f, 203, 0, 113];
    let (dec, consumed) =
        LabeledNlri::decode(NlriFamily::IPV4_LABELED_UNICAST, &bytes, false).unwrap();
    assert_eq!(consumed, bytes.len());
    assert_eq!(dec.label_stack.labels().len(), 1);
    let label = &dec.label_stack.labels()[0];
    assert_eq!(label.value, 100);
    assert_eq!(label.tc, 0, "Rsrv bits are not a traffic class");
    assert_eq!(dec.prefix, Prefix::new_v4([203, 0, 113, 0], 24));
}

#[test]
fn ipv4_two_label_roundtrip() {
    // 3-octet NLRI form does not carry TTL - decode produces TTL=0.
    let entry = LabeledNlri::new(
        LabelStack::from_labels([Label::new_value(100), Label::new_value(200)]),
        Prefix::new_v4([203, 0, 113, 0], 24),
    );
    let enc = entry.encode(false).unwrap();
    // 1 + 6 + 3 = 10
    assert_eq!(enc.len(), 10);
    // Length = 48 (labels) + 24 (prefix) = 72
    assert_eq!(enc[0], 72);
    // First label: no S bit. Last label: S bit set.
    assert_eq!(enc[3] & 0x01, 0);
    assert_eq!(enc[6] & 0x01, 1);
    let (dec, _) = LabeledNlri::decode(NlriFamily::IPV4_LABELED_UNICAST, &enc, false).unwrap();
    assert_eq!(dec, entry);
}

#[test]
fn ipv6_single_label_roundtrip() {
    // 3-octet NLRI form does not carry TTL - decode produces TTL=0.
    let entry = LabeledNlri::new(
        LabelStack::from_labels([Label::new_value(240)]),
        Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            64,
        ),
    );
    let enc = entry.encode(false).unwrap();
    // 1 + 3 + 8 = 12
    assert_eq!(enc.len(), 12);
    // Length = 24 + 64 = 88
    assert_eq!(enc[0], 88);
    let (dec, _) = LabeledNlri::decode(NlriFamily::IPV6_LABELED_UNICAST, &enc, false).unwrap();
    assert_eq!(dec, entry);
}

#[test]
fn add_path_roundtrip() {
    // 3-octet NLRI form does not carry TTL - decode produces TTL=0.
    let entry = LabeledNlri::with_path_id(
        0xdeadbeef,
        LabelStack::from_labels([Label::new_value(16)]),
        Prefix::new_v4([10, 0, 0, 0], 8),
    );
    let enc = entry.encode(true).unwrap();
    // 4 (path-id) + 1 (length) + 3 (label) + 1 (prefix) = 9
    assert_eq!(enc.len(), 9);
    // path-id is the first 4 bytes
    assert_eq!(&enc[..4], &0xdeadbeefu32.to_be_bytes());
    // Length = 24 + 8 = 32
    assert_eq!(enc[4], 32);
    let (dec, _) = LabeledNlri::decode(NlriFamily::IPV4_LABELED_UNICAST, &enc, true).unwrap();
    assert_eq!(dec, entry);
}

#[test]
fn list_roundtrip() {
    // 3-octet NLRI form does not carry TTL - decode produces TTL=0.
    let entries = vec![
        LabeledNlri::new(
            LabelStack::from_labels([Label::new_value(16)]),
            Prefix::new_v4([10, 0, 0, 0], 8),
        ),
        LabeledNlri::new(
            LabelStack::from_labels([Label::new_value(17), Label::new_value(18)]),
            Prefix::new_v4([192, 0, 2, 0], 24),
        ),
    ];
    let enc = encode_list(&entries, false);
    let dec = decode_list(NlriFamily::IPV4_LABELED_UNICAST, &enc, false).unwrap();
    assert_eq!(dec, entries);
}

#[test]
fn empty_label_stack_is_rejected() {
    let entry = LabeledNlri::new(LabelStack::new(), Prefix::new_v4([10, 0, 0, 0], 8));
    assert!(entry.encode(false).is_none());
}

#[test]
fn decode_rejects_missing_s_bit() {
    // total_bits = 24, so the body holds exactly one label (3 octets).
    // With the S bit cleared and no room for a second label, the input
    // is malformed and must be rejected.
    let bytes = vec![24u8, 0, 1, 0];
    assert!(LabeledNlri::decode(NlriFamily::IPV4_LABELED_UNICAST, &bytes, false).is_none());
}

#[test]
fn decode_rejects_short_input() {
    // 0 length octet but no body - fine if length is 0; but length > 0
    // with insufficient body bytes must be rejected.
    let bytes = vec![48u8, 0, 1]; // claims 6 bytes of body, only 2 present
    assert!(LabeledNlri::decode(NlriFamily::IPV4_LABELED_UNICAST, &bytes, false).is_none());
}

#[test]
fn default_route_ipv4() {
    // RFC 8277 section 3.2: the default route (0.0.0.0/0) with one label has
    // Length = 24 (24 label bits + 0 prefix bits = 24).
    // 3-octet NLRI form does not carry TTL - decode produces TTL=0.
    let entry = LabeledNlri::new(
        LabelStack::from_labels([Label::new_value(100)]),
        Prefix::new_v4([0, 0, 0, 0], 0),
    );
    let enc = entry.encode(false).unwrap();
    // 1 + 3 + 0 = 4 octets total
    assert_eq!(enc.len(), 4);
    assert_eq!(enc[0], 24);
    let (dec, _) = LabeledNlri::decode(NlriFamily::IPV4_LABELED_UNICAST, &enc, false).unwrap();
    assert_eq!(dec, entry);
}

#[test]
fn implicit_null_round_trips() {
    // 3-octet NLRI form does not carry TTL - decode produces TTL=0,
    // and ipv4_implicit_null uses new_value semantics already.
    let entry = ipv4_implicit_null(Prefix::new_v4([10, 0, 0, 0], 8));
    let enc = entry.encode(false).unwrap();
    let (dec, _) = LabeledNlri::decode(NlriFamily::IPV4_LABELED_UNICAST, &enc, false).unwrap();
    assert_eq!(
        dec.label_stack.labels()[0].value,
        Label::IMPLICIT_NULL.value
    );
    assert_eq!(dec.prefix, entry.prefix);
    assert_eq!(dec, entry);
}

#[test]
fn mp_reach_ipv4_labelled_roundtrip() {
    let family = NlriFamily::IPV4_LABELED_UNICAST;
    let nh = MpNextHop::V4([192, 0, 2, 1]);
    let entries = vec![LabeledNlri::new(
        LabelStack::from_labels([Label::new_value(100)]),
        Prefix::new_v4([203, 0, 113, 0], 24),
    )];
    let enc = encode_mp_reach(family, &nh, &entries, false);
    let (dec_fam, dec_nh, dec_entries) = decode_mp_reach(&enc, false).unwrap();
    assert_eq!(dec_fam, family);
    assert_eq!(dec_nh, nh);
    assert_eq!(dec_entries, entries);
}

#[test]
fn mp_unreach_ipv4_labelled_roundtrip() {
    // RFC 8277 section 2.4: Length | Compatibility (3 octets) | Prefix. The
    // withdrawal identifies the binding by prefix; no label stack is
    // present, and the Compatibility field is ignored on reception.
    let family = NlriFamily::IPV4_LABELED_UNICAST;
    let entries = vec![
        LabeledNlri::with_path_id(0, LabelStack::new(), Prefix::new_v4([203, 0, 113, 0], 24)),
        LabeledNlri::with_path_id(0, LabelStack::new(), Prefix::new_v4([198, 51, 100, 0], 24)),
    ];
    let enc = encode_mp_unreach(family, &entries, false);
    assert_eq!(
        enc,
        vec![
            0, 1, 4, // AFI 1, SAFI 4
            48, 0x80, 0, 0, 203, 0, 113, // Length = 24 + 24
            48, 0x80, 0, 0, 198, 51, 100,
        ]
    );
    let (dec_fam, dec_entries) = decode_mp_unreach(&enc, false).unwrap();
    assert_eq!(dec_fam, family);
    assert_eq!(dec_entries, entries);
    assert!(dec_entries.iter().all(|e| e.label_stack.is_empty()));
}

#[test]
fn mp_unreach_ignores_compatibility_field() {
    // RFC 8277 section 2.4: the receiver MUST ignore the Compatibility value.
    // Both the RFC 3107 `0x000000` form and an arbitrary legacy label
    // are accepted.
    let family = NlriFamily::IPV4_LABELED_UNICAST;
    for compatibility in [[0x00, 0x00, 0x00], [0x00, 0x00, 0x64], [0xff, 0xff, 0xff]] {
        let bytes = vec![
            0,
            1,
            4, // AFI 1, SAFI 4
            48,
            compatibility[0],
            compatibility[1],
            compatibility[2],
            203,
            0,
            113,
        ];
        let (dec_fam, entries) = decode_mp_unreach(&bytes, false).unwrap();
        assert_eq!(dec_fam, family);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].prefix, Prefix::new_v4([203, 0, 113, 0], 24));
        assert!(entries[0].label_stack.is_empty());
    }
}

#[test]
fn mp_unreach_add_path_roundtrip() {
    let family = NlriFamily::IPV4_LABELED_UNICAST;
    let entries = vec![LabeledNlri::with_path_id(
        0xdead_beef,
        LabelStack::new(),
        Prefix::new_v4([10, 0, 0, 0], 8),
    )];
    let enc = encode_mp_unreach(family, &entries, true);
    // path-id precedes the Length octet.
    assert_eq!(&enc[3..7], &0xdead_beefu32.to_be_bytes());
    assert_eq!(enc[7], 32); // 24 compatibility bits + /8
    let (dec_fam, dec_entries) = decode_mp_unreach(&enc, true).unwrap();
    assert_eq!(dec_fam, family);
    assert_eq!(dec_entries, entries);
}

#[test]
fn mp_unreach_rejects_length_below_compatibility() {
    // Length 23 cannot cover the mandatory 3-octet Compatibility field.
    let bytes = vec![0, 1, 4, 23, 0, 0, 0, 203, 0, 113];
    assert!(decode_mp_unreach(&bytes, false).is_none());
}

#[test]
fn mp_unreach_rejects_truncated_prefix() {
    // Length claims 48 bits (24 compatibility + 24 prefix), but the
    // prefix bytes are missing.
    let bytes = vec![0, 1, 4, 48, 0x80, 0, 0, 203];
    assert!(decode_mp_unreach(&bytes, false).is_none());
}

#[test]
fn mp_reach_rejects_non_labelled_family() {
    // A plain IPv4-unicast MP_REACH value should be rejected by the
    // labelled decoder.
    let family = NlriFamily::IPV4_UNICAST;
    let nh = MpNextHop::V4([192, 0, 2, 1]);
    let enc = encode_mp_reach(family, &nh, &[], false);
    assert!(decode_mp_reach(&enc, false).is_none());
}

/// RFC 8277 section 3 builds the prefix on the RFC 4271 NLRI framing, whose
/// trailing bits are irrelevant (RFC 4271 section 4.3). A peer padding the
/// last prefix octet differently must still name the same FEC - the
/// binding's prefix decodes to the canonical network, so a padded
/// announcement and a canonical withdrawal match one LIB entry.
#[test]
fn labelled_decode_clears_irrelevant_trailing_bits() {
    // /23 prefix: Length = 24 label + 23 prefix bits = 47, 6 octets
    // total after the length byte (3 label + 3 prefix). The third
    // prefix octet carries 7 network bits and 1 padding bit, set here.
    let bytes = vec![47u8, 0x00, 0x06, 0x41, 10, 0, 1];
    let (dec, consumed) =
        LabeledNlri::decode(NlriFamily::IPV4_LABELED_UNICAST, &bytes, false).unwrap();
    assert_eq!(consumed, bytes.len());
    assert_eq!(dec.prefix, Prefix::new_v4([10, 0, 0, 0], 23));

    // The withdrawal decoder holds the same contract: 24 compatibility
    // bits + 23 prefix bits = 47; the prefix octets carry the padding
    // bit, and the Compatibility field is ignored (section 2.4).
    let w = vec![0, 1, 4, 47, 0x80, 0, 0, 10, 0, 1];
    let (fam, entries) = decode_mp_unreach(&w, false).unwrap();
    assert_eq!(fam, NlriFamily::IPV4_LABELED_UNICAST);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].prefix, Prefix::new_v4([10, 0, 0, 0], 23));
}

/// RFC 4760 section 3: the Reserved octet after the next hop is mandatory, so
/// a labelled-family MP_REACH value that ends with the next hop is a
/// truncated frame - the labelled decoder refuses it instead of
/// accepting zero bindings (see `MpReach::decode_ex` for the plain
/// families; FRR refuses the same input).
#[test]
fn labelled_mp_reach_without_the_reserved_octet_is_a_truncated_frame() {
    let family = NlriFamily::IPV4_LABELED_UNICAST;
    let nh = MpNextHop::V4([192, 0, 2, 1]);
    let full = encode_mp_reach(family, &nh, &[], false);
    assert!(decode_mp_reach(&full, false).is_some());
    // Drop the Reserved octet: the value ends with the next hop.
    let truncated = &full[..full.len() - 1];
    assert!(decode_mp_reach(truncated, false).is_none());
}
