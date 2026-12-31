use super::*;

#[test]
fn mp_reach_ipv6_roundtrip() {
    let mp = MpReach::new(
        NlriFamily::IPV6_UNICAST,
        MpNextHop::V6Global([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        vec![Nlri::plain(Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            64,
        ))],
    );
    let enc = mp.encode();
    let dec = MpReach::decode(&enc).unwrap();
    assert_eq!(dec, mp);
}

#[test]
fn mp_unreach_roundtrip() {
    let mp = MpUnreach::new(
        NlriFamily::IPV6_UNICAST,
        vec![
            Nlri::plain(Prefix::new_v6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                64,
            )),
            Nlri::plain(Prefix::new_v6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
                65,
            )),
        ],
    );
    let enc = mp.encode();
    let dec = MpUnreach::decode(&enc).unwrap();
    assert_eq!(dec, mp);
}

/// RFC 7911 section 4.3: with Add-Path negotiated every NLRI entry carries a
/// 4-octet path identifier ahead of the prefix, and the encoding
/// roundtrips. Without Add-Path the identifier is absent.
#[test]
fn mp_reach_add_path_roundtrip() {
    let mp = MpReach::new(
        NlriFamily::IPV6_UNICAST,
        MpNextHop::V6Global([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        vec![
            Nlri::new(
                7,
                Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    64,
                ),
            ),
            Nlri::new(
                9,
                Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
                    64,
                ),
            ),
        ],
    );
    let enc = mp.encode_ex(true);
    let dec = MpReach::decode_ex(&enc, true).unwrap();
    assert_eq!(dec, mp);
    // Each entry grew by exactly the 4 identifier octets.
    assert_eq!(enc.len(), mp.encode_ex(false).len() + 8);
    // Decoding without the flag misparses - negotiated state must match.
    assert!(MpReach::decode_ex(&enc, false).is_none());
}

#[test]
fn mp_unreach_add_path_roundtrip() {
    let mp = MpUnreach::new(
        NlriFamily::IPV4_UNICAST,
        vec![
            Nlri::new(1, Prefix::new_v4([203, 0, 113, 0], 24)),
            Nlri::new(2, Prefix::new_v4([198, 51, 100, 0], 24)),
        ],
    );
    let enc = mp.encode_ex(true);
    let dec = MpUnreach::decode_ex(&enc, true).unwrap();
    assert_eq!(dec, mp);
}

/// RFC 7911 section 4.3: an Add-Path NLRI entry whose 4-octet path-id ends
/// the attribute is truncated (no prefix-length byte follows) and the
/// decoder must reject it - never index one byte past the buffer.
#[test]
fn mp_add_path_rejects_trailing_path_id() {
    // MP_REACH: AFI/SAFI(3) | nh-len(1) | nh(16) | reserved(1) |
    // path-id(4) with no length byte after it.
    let mut b = vec![0, 2, 1, 16];
    b.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    b.push(0);
    b.extend_from_slice(&[0, 0, 0, 5]);
    assert!(MpReach::decode_ex(&b, true).is_none());
    // MP_UNREACH: AFI/SAFI(3) | path-id(4) and nothing else.
    let u = vec![0, 1, 1, 0, 0, 0, 7];
    assert!(MpUnreach::decode_ex(&u, true).is_none());
    // The well-formed shape still decodes: path-id(4) + /32 with its
    // 4 address octets.
    let mut b2 = b.clone();
    b2.extend_from_slice(&[32, 0x20, 0x01, 0x0d, 0xb8]);
    let dec = MpReach::decode_ex(&b2, true).unwrap();
    assert_eq!(dec.nlri.len(), 1);
    assert_eq!(dec.nlri[0].path_id, 5);
    assert_eq!(dec.nlri[0].prefix.prefix_len, 32);
}

/// RFC 5549: MP_REACH_NLRI for IPv4 unicast (AFI=1, SAFI=1) with a
/// 16-byte IPv6 next-hop. The peer must have advertised the Extended
/// Next-Hop capability for `(1, 1, 2)` - that is enforced by the FSM,
/// not the codec, but the codec must round-trip the wire form.
#[test]
fn mp_reach_ipv4_over_ipv6_roundtrip() {
    let mp = MpReach::new(
        NlriFamily::IPV4_UNICAST,
        MpNextHop::V4OverV6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        vec![Nlri::plain(Prefix::new_v4([203, 0, 113, 0], 24))],
    );
    let enc = mp.encode();
    let dec = MpReach::decode(&enc).unwrap();
    assert_eq!(dec, mp);
    // The next-hop field is exactly 16 bytes on the wire.
    assert_eq!(enc[3], 16, "next-hop length byte");
}

/// RFC 8950 section 3: a 32-byte next-hop on AFI=1 is the RFC 2545 section 3
/// global + link-local pair, built "as per Section 3 of [RFC2545]".
/// The GUA + LL form resolves over the global address; the :: + LL
/// and LL + LL forms forward via the link-local second slot.
#[test]
fn mp_reach_ipv4_with_32_byte_next_hop_decodes_both_slots() {
    let gua = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let ll1 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let ll2 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let unspecified = [0u8; 16];

    let decoded = |g: [u8; 16], l: [u8; 16]| {
        let mut enc = vec![0x00, 0x01, 0x01, 32];
        enc.extend_from_slice(&g);
        enc.extend_from_slice(&l);
        enc.push(0); // reserved
        enc.push(24); // prefix length
        enc.extend_from_slice(&[203, 0, 113]);
        MpReach::decode(&enc).unwrap().next_hop
    };

    assert_eq!(decoded(gua, ll1), MpNextHop::V4OverV6(gua));
    assert_eq!(decoded(unspecified, ll1), MpNextHop::V6LinkLocal(ll1));
    assert_eq!(decoded(ll1, ll2), MpNextHop::V6LinkLocal(ll2));
}

/// The wire form a directly-attached extended-next-hop peer sends
/// for IPv4 NLRI over a link-local transport: the OPEN negotiated
/// (1, 1, 2), the global slot is the unspecified address (::) and
/// the link-local slot names the peer (fe80::1573). The decoder
/// must resolve the route over the link-local address - the session
/// previously reset with a Malformed Attribute List NOTIFICATION
/// because no (1, 32) branch existed.
#[test]
fn mp_reach_ipv4_with_32_byte_next_hop_unspecified_global_uses_link_local() {
    let link_local = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x15, 0x73];
    let mut enc = vec![0x00, 0x01, 0x01, 32];
    enc.extend_from_slice(&[0u8; 16]); // global slot: ::
    enc.extend_from_slice(&link_local);
    enc.push(0); // reserved
    enc.push(27); // NLRI: 172.22.130.32/27
    enc.extend_from_slice(&[0xac, 0x16, 0x82, 0x20]);
    let mp = MpReach::decode(&enc).unwrap();
    assert_eq!(mp.family, NlriFamily::IPV4_UNICAST);
    assert_eq!(mp.next_hop, MpNextHop::V6LinkLocal(link_local));
    assert_eq!(mp.nlri.len(), 1);
    assert_eq!(mp.nlri[0].prefix.prefix_len, 27);
}

/// section 6 posture shared with the AFI=2 branch: a 32-octet field whose
/// second slot is not link-local is malformed and the decoder
/// rejects it so the caller can treat the UPDATE as withdraw.
#[test]
fn mp_reach_ipv4_with_32_byte_next_hop_rejects_non_link_local_second() {
    let gua = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut enc = vec![0x00, 0x01, 0x01, 32];
    enc.extend_from_slice(&gua);
    enc.extend_from_slice(&gua);
    enc.push(0);
    enc.push(24);
    enc.extend_from_slice(&[203, 0, 113]);
    assert!(MpReach::decode(&enc).is_none());
}

/// RFC 8950 section 3 with the draft-ietf-idr-linklocal-capability-06 section 3
/// classification: a 16-octet next hop for IPv4 NLRI is classified
/// by the address, not the NLRI family - fe80::/10 is
/// Link-Local-only (the FSM gates it on the transport), a global
/// IPv6 address is the extended-next-hop form.
#[test]
fn mp_reach_ipv4_16_byte_link_local_classifies_ll() {
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mp = MpReach::new(
        NlriFamily::IPV4_UNICAST,
        MpNextHop::V6LinkLocal(ll),
        vec![Nlri::plain(Prefix::new_v4([203, 0, 113, 0], 24))],
    );
    let dec = MpReach::decode(&mp.encode()).unwrap();
    assert_eq!(dec.next_hop, MpNextHop::V6LinkLocal(ll));
}

/// RFC 8277 section 3: labelled NLRI carries a label stack before the prefix.
/// The plain decoders must refuse the family rather than read label
/// octets as prefix bits, while the header-only decoder keeps working
/// so inspection helpers can still report the family and next-hop.
#[test]
fn plain_mp_decoders_reject_labelled_families() {
    for family in [
        NlriFamily::IPV4_LABELED_UNICAST,
        NlriFamily::IPV6_LABELED_UNICAST,
    ] {
        let (nh, prefix) = if family.afi == 1 {
            (
                MpNextHop::V4([192, 0, 2, 1]),
                Prefix::new_v4([203, 0, 113, 0], 24),
            )
        } else {
            (
                MpNextHop::V6Global([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    64,
                ),
            )
        };
        let reach_bytes = MpReach::new(family, nh.clone(), vec![Nlri::plain(prefix)]).encode();
        assert!(
            MpReach::decode(&reach_bytes).is_none(),
            "plain decoder must reject {family:?}"
        );
        let header = MpReach::decode_header(&reach_bytes).unwrap();
        assert_eq!(header.family, family);
        assert_eq!(header.next_hop, nh);
        assert!(header.nlri.is_empty());

        let unreach_bytes = MpUnreach::new(family, vec![Nlri::plain(prefix)]).encode();
        assert!(
            MpUnreach::decode(&unreach_bytes).is_none(),
            "plain decoder must reject {family:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// draft-ietf-idr-linklocal-capability-06 next-hop classification.
// ---------------------------------------------------------------------------

fn v6_nlri() -> Vec<Nlri> {
    vec![Nlri::plain(Prefix::new_v6(
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        64,
    ))]
}

/// section 3: a 16-octet fe80::/10 next hop is Link-Local-only; a 16-octet
/// other address stays the RFC 2545 global form.
#[test]
fn link_local_sixteen_byte_next_hop_is_classified_by_prefix() {
    let ll = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mp = MpReach::new(
        NlriFamily::IPV6_UNICAST,
        MpNextHop::V6LinkLocal(ll),
        v6_nlri(),
    );
    let dec = MpReach::decode(&mp.encode()).unwrap();
    assert_eq!(dec.next_hop, MpNextHop::V6LinkLocal(ll));

    let gua = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mp = MpReach::new(
        NlriFamily::IPV6_UNICAST,
        MpNextHop::V6Global(gua),
        v6_nlri(),
    );
    let dec = MpReach::decode(&mp.encode()).unwrap();
    assert_eq!(dec.next_hop, MpNextHop::V6Global(gua));
}

/// section 6: ::/LL and LL/LL use the second (link-local) slot for
/// forwarding; GUA/LL stays a global + link-local pair.
#[test]
fn link_local_thirty_two_byte_next_hop_uses_the_second_slot() {
    let gua = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let ll1 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let ll2 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let unspecified = [0u8; 16];

    let decoded = |g: [u8; 16], l: [u8; 16]| {
        let mp = MpReach::new(
            NlriFamily::IPV6_UNICAST,
            MpNextHop::V6GlobalLinkLocal(g, l),
            v6_nlri(),
        );
        MpReach::decode(&mp.encode()).unwrap().next_hop
    };
    assert_eq!(decoded(gua, ll1), MpNextHop::V6GlobalLinkLocal(gua, ll1));
    assert_eq!(decoded(unspecified, ll1), MpNextHop::V6LinkLocal(ll1));
    assert_eq!(decoded(ll1, ll2), MpNextHop::V6LinkLocal(ll2));
}

/// section 6: a 32-octet field whose second slot is not link-local is
/// malformed and must be treated as withdraw (the decoder rejects it).
#[test]
fn link_local_thirty_two_byte_next_hop_rejects_non_link_local_second() {
    let gua = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let mut enc = vec![0x00, 0x02, 0x01, 32];
    enc.extend_from_slice(&gua);
    enc.extend_from_slice(&gua);
    enc.push(0);
    enc.push(64);
    enc.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0]);
    assert!(MpReach::decode(&enc).is_none());
}

/// RFC 4271 section 4.3 (via RFC 4760 section 4, the same NLRI framing): the
/// trailing bits past the prefix length are irrelevant. A peer that pads the
/// last octet differently must land on the same RIB key - otherwise a padded
/// announcement and a canonical withdrawal describe two different routes and
/// the padded one never leaves the table. The attribute bytes are hand-built:
/// the repo encoder already masks host bits, so a padded wire form cannot come
/// out of it.
#[test]
fn mp_decoders_clear_irrelevant_trailing_bits() {
    // IPv6 /65: the ninth carried octet holds 1 network bit and 7
    // padding bits.
    let nh = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let reach = |nlri_last: u8| {
        let mut enc = vec![0x00, 0x02, 0x01, 16];
        enc.extend_from_slice(&nh);
        enc.push(0); // reserved
        enc.extend_from_slice(&[65, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, nlri_last]);
        MpReach::decode(&enc).unwrap()
    };
    assert_eq!(
        reach(0xff).nlri,
        reach(0x81).nlri,
        "differently padded spellings of one network must decode equal"
    );
    assert_eq!(
        reach(0xff).nlri,
        vec![Nlri::plain(Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0],
            65,
        ))]
    );

    // The withdrawal decoder holds the same contract: 3-byte family
    // header, then the NLRI.
    let unreach = |nlri_last: u8| {
        let mut enc = vec![0x00, 0x02, 0x01];
        enc.extend_from_slice(&[65, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, nlri_last]);
        MpUnreach::decode(&enc).unwrap()
    };
    assert_eq!(unreach(0xff).nlri, unreach(0x81).nlri);

    // And the plain IPv4 MP family: a /23 whose third octet carries a
    // host bit.
    let mut enc = vec![0x00, 0x01, 0x01, 4];
    enc.extend_from_slice(&[192, 0, 2, 1]); // next hop
    enc.push(0); // reserved
    enc.extend_from_slice(&[23, 10, 0, 1]); // padded 10.0.1.1/23
    let dec = MpReach::decode(&enc).unwrap();
    assert_eq!(
        dec.nlri,
        vec![Nlri::plain(Prefix::new_v4([10, 0, 0, 0], 23))]
    );
}

/// RFC 4760 section 3: the Reserved octet after the next hop is part of the
/// fixed layout - an attribute value that ends with the next hop is a
/// truncated frame. The decoder refuses it (FRR's
/// `bgp_mp_reach_parse` fails the same input on its 5-octet minimum
/// length) instead of accepting an empty NLRI, and the header-only
/// reader refuses it too. A well-formed value with the Reserved
/// octet and nothing else still decodes, with zero NLRI entries.
#[test]
fn mp_reach_without_the_reserved_octet_is_a_truncated_frame() {
    let truncated = |nh: &[u8]| {
        let mut enc = vec![0x00, 0x02, 0x01, nh.len() as u8];
        enc.extend_from_slice(nh);
        enc
    };
    let gua = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let enc = truncated(&gua);
    assert!(MpReach::decode(&enc).is_none(), "the plain decoder refuses");
    assert!(
        MpReach::decode_ex(&enc, true).is_none(),
        "the Add-Path decoder refuses"
    );
    assert!(
        MpReach::decode_header(&enc).is_none(),
        "the header reader refuses"
    );

    // The same value with the Reserved octet appended is well-formed
    // and carries zero NLRI entries.
    let mut full = enc.clone();
    full.push(0);
    assert!(MpReach::decode(&full).is_some());
    let dec = MpReach::decode(&full).unwrap();
    assert!(dec.nlri.is_empty());
}
