use super::*;

#[test]
fn prepend_keeps_the_local_as_in_the_first_wire_segment() {
    for (set, sequence, prepend) in [
        (
            AsPathType::Set,
            AsPathType::Sequence,
            AsPath::prepend as fn(&mut AsPath, Asn),
        ),
        (
            AsPathType::ConfedSet,
            AsPathType::ConfedSequence,
            AsPath::prepend_confed,
        ),
    ] {
        for (kind, len) in [(set, 2), (sequence, usize::from(u8::MAX))] {
            let mut path = AsPath {
                segments: vec![
                    AsPathSegment {
                        kind,
                        ases: vec![Asn(64500); len],
                    },
                    AsPathSegment {
                        kind: sequence,
                        ases: vec![Asn(64501)],
                    },
                ],
            };
            let original = path.segments.clone();
            prepend(&mut path, Asn(64512));
            assert_eq!(
                path.segments[0],
                AsPathSegment {
                    kind: sequence,
                    ases: vec![Asn(64512)]
                }
            );
            assert_eq!(path.segments[1..], original);
            assert_eq!(AsPath::decode(&path.encode_2()), Some(path.clone()));
            assert_eq!(AsPath::decode_4(&path.encode_4()), Some(path));
        }
    }
}

#[test]
fn as4_reconstruction_keeps_confed_segments_at_the_splice() {
    let confed = AsPathSegment {
        kind: AsPathType::ConfedSequence,
        ases: vec![Asn(65001), Asn(65002)],
    };
    let set = AsPathSegment {
        kind: AsPathType::Set,
        ases: vec![Asn(64501), Asn(64502)],
    };
    let adjacent = AsPathSegment {
        kind: AsPathType::ConfedSet,
        ases: vec![Asn(65003), Asn(65004)],
    };
    let legacy_suffix = AsPath::from_sequence([Asn(AS_TRANS)]).segments.remove(0);
    let as4 = AsPath::from_sequence([Asn(70000)]);
    let wire = AsPath {
        segments: vec![
            confed.clone(),
            set.clone(),
            adjacent.clone(),
            legacy_suffix.clone(),
        ],
    };
    let merged = reconcile_as4(&wire, Some(&as4));
    assert_eq!(
        merged.segments,
        [confed.clone(), set, adjacent, as4.segments[0].clone()]
    );
    assert_eq!(merged.length(), wire.length());

    let equal_length = AsPath {
        segments: vec![confed.clone(), legacy_suffix],
    };
    let merged = reconcile_as4(&equal_length, Some(&as4));
    assert_eq!(merged.segments, [confed, as4.segments[0].clone()]);
    assert_eq!(merged.length(), equal_length.length());
}

#[test]
fn roundtrip_2byte() {
    let mut p = AsPath::from_sequence([Asn(100), Asn(200)]);
    p.prepend(Asn(50));
    let enc = p.encode_2();
    let dec = AsPath::decode(&enc).unwrap();
    assert_eq!(dec, p);
    assert_eq!(dec.length(), 3);
    assert!(dec.loop_check(Asn(200)));
    assert!(!dec.loop_check(Asn(999)));
}

#[test]
fn roundtrip_4byte() {
    let p = AsPath::from_sequence([Asn(70000), Asn(80000)]);
    let enc = p.encode_4();
    let dec = AsPath::decode_4(&enc).unwrap();
    assert_eq!(dec, p);
}

#[test]
fn encode_splits_over_long_sequences_at_the_one_octet_bound() {
    // RFC 4271 section 4.3: the Path Segment Length field is one octet. A
    // 256-AS path written with a bare `as u8` count produced a
    // zero-length segment - RFC 7606 section 7.2 malformed, so the receiver
    // treat-as-withdrew the entire UPDATE. The encoder splits at 255.
    let ases: Vec<Asn> = (1..=256).map(Asn).collect();
    let p = AsPath::from_sequence(ases.iter().copied());
    let cases = [
        (
            p.encode_2(),
            2usize,
            AsPath::decode as fn(&[u8]) -> Option<AsPath>,
        ),
        (
            p.encode_4(),
            4usize,
            AsPath::decode_4 as fn(&[u8]) -> Option<AsPath>,
        ),
    ];
    for (enc, as_width, decode) in cases {
        // Wire shape: 255 then 1, every length byte non-zero.
        let mut lengths = Vec::new();
        let mut i = 0;
        while i < enc.len() {
            assert_eq!(enc[i], AsPathType::Sequence as u8);
            lengths.push(enc[i + 1]);
            i += 2 + usize::from(enc[i + 1]) * as_width;
        }
        assert_eq!(lengths, vec![255, 1]);
        let dec = decode(&enc).expect("split path stays decodable");
        // Consecutive same-kind segments concatenate back to the
        // original sequence.
        assert_eq!(dec.as_sequence(), ases);
        assert_eq!(dec.length(), 256);
        assert!(dec.loop_check(Asn(256)));
    }

    // 255 exactly still encodes as one segment.
    let exact: Vec<Asn> = (1..=255).map(Asn).collect();
    let enc = AsPath::from_sequence(exact.iter().copied()).encode_4();
    assert_eq!(enc[1], 255);
    assert_eq!(enc.len(), 2 + 255 * 4);
}

#[test]
fn encode_splits_over_long_sets() {
    // An AS_SET over the bound becomes consecutive AS_SETs - the
    // union is the same set (RFC 4271 section 4.3 unordered semantics), and
    // the loop check still sees every member.
    let members: Vec<Asn> = (1..=300).map(Asn).collect();
    let p = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Set,
            ases: members.clone(),
        }],
    };
    let cases = [
        (
            p.encode_2(),
            2usize,
            AsPath::decode as fn(&[u8]) -> Option<AsPath>,
        ),
        (
            p.encode_4(),
            4usize,
            AsPath::decode_4 as fn(&[u8]) -> Option<AsPath>,
        ),
    ];
    for (enc, as_width, decode) in cases {
        // Wire shape: 255 then 45, both AS_SET, no zero length byte.
        let mut segs = Vec::new();
        let mut i = 0;
        while i < enc.len() {
            segs.push((enc[i], enc[i + 1]));
            i += 2 + usize::from(enc[i + 1]) * as_width;
        }
        assert_eq!(
            segs,
            vec![(AsPathType::Set as u8, 255), (AsPathType::Set as u8, 45)]
        );
        let dec = decode(&enc).expect("split set stays decodable");
        // Consecutive same-kind segments union back to the same
        // members.
        assert!(dec.loop_check(Asn(1)));
        assert!(dec.loop_check(Asn(300)));
        assert!(!dec.loop_check(Asn(301)));
        assert_eq!(
            dec.segments.iter().map(|s| s.ases.len()).sum::<usize>(),
            300
        );
        assert!(dec.segments.iter().all(|s| s.kind == AsPathType::Set));
    }
}

#[test]
fn set_and_sequence() {
    let p = AsPath {
        segments: vec![
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(1), Asn(2)],
            },
            AsPathSegment {
                kind: AsPathType::Set,
                ases: vec![Asn(3), Asn(4)],
            },
        ],
    };
    let enc = p.encode_4();
    let dec = AsPath::decode_4(&enc).unwrap();
    assert_eq!(dec, p);
    // RFC 4271 section 9.1.2.2(a): an AS_SET counts as 1 regardless of size.
    assert_eq!(p.length(), 3);
}

#[test]
fn confed_segments_not_counted_by_default() {
    // RFC 5065 section 5.3(3): AS_CONFED_SEQUENCE / AS_CONFED_SET SHOULD NOT
    // be counted when comparing AS_PATH length.
    let p = AsPath {
        segments: vec![
            AsPathSegment {
                kind: AsPathType::ConfedSequence,
                ases: vec![Asn(65001), Asn(65002)],
            },
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(100), Asn(200)],
            },
        ],
    };
    assert_eq!(p.length(), 2);
    assert_eq!(p.length_with_confed(), 4);
}

/// RFC 6793 section 4.2.3: when AS4_PATH is present and its AS count is
/// smaller than the wire AS_PATH's, the leading wire-path segments are
/// prepended so the reconstructed path has the wire-path count.
#[test]
fn reconcile_as4_prepends_leading_segments() {
    let wire = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases: vec![Asn(23456), Asn(200)],
        }],
    };
    let as4 = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases: vec![Asn(70000)],
        }],
    };
    let merged = reconcile_as4(&wire, Some(&as4));
    assert_eq!(merged.length(), 2);
    assert_eq!(merged.segments[0].ases, vec![Asn(23456)]);
    assert_eq!(merged.segments[1].ases, vec![Asn(70000)]);
}

/// RFC 6793 section 4.2.3: an AS4_PATH with more ASes than the wire AS_PATH
/// is ignored - the wire path wins.
#[test]
fn reconcile_as4_ignores_larger_as4() {
    let wire = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases: vec![Asn(100)],
        }],
    };
    let as4 = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases: vec![Asn(1), Asn(2), Asn(3)],
        }],
    };
    assert_eq!(reconcile_as4(&wire, Some(&as4)), wire);
}

/// RFC 6793 section 4.2.3: equal counts -> AS4_PATH alone is the answer.
#[test]
fn reconcile_as4_equal_counts_uses_as4() {
    let wire = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases: vec![Asn(23456)],
        }],
    };
    let as4 = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases: vec![Asn(70000)],
        }],
    };
    assert_eq!(reconcile_as4(&wire, Some(&as4)), as4);
}

/// No AS4_PATH -> the wire path passes through unchanged.
#[test]
fn reconcile_as4_without_as4_returns_wire() {
    let wire = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases: vec![Asn(100), Asn(200)],
        }],
    };
    assert_eq!(reconcile_as4(&wire, None), wire);
}

/// RFC 6793 section 4.2.3: the `need` boundary can fall inside a wire
/// segment. The split takes the head of the *next* segment - the
/// previous implementation restarted the walk at the first segment
/// and duplicated its ASes ([Seq(1), Seq(1)] instead of
/// [Seq(1), Seq(2)]).
#[test]
fn reconcile_as4_mid_segment_split_takes_continuation() {
    let wire = AsPath {
        segments: vec![
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(1)],
            },
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(2), Asn(3), Asn(4)],
            },
        ],
    };
    let as4 = AsPath::from_sequence([Asn(4), Asn(5)]);
    // wire_count 4, as4_count 2 -> need 2: Seq(1) whole + the head of
    // Seq(2,3,4). The segments stay split; the AS sequence is
    // 1, 2, 4, 5.
    let merged = reconcile_as4(&wire, Some(&as4));
    assert_eq!(merged.length(), 4);
    assert_eq!(
        merged.segments,
        vec![
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(1)]
            },
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(2)]
            },
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(4), Asn(5)]
            },
        ],
        "the continuation takes AS 2 (not a duplicate of AS 1)"
    );
}

/// RFC 6793 section 4.2.2: in a 2-byte AS_PATH a non-mappable AS number is
/// represented by AS_TRANS (23456), never by truncating the value to
/// its low 16 bits - the path length and the reconstruction anchor
/// both depend on the marker.
#[test]
fn encode_2_maps_non_mappable_to_as_trans() {
    let p = AsPath::from_sequence([Asn(64512), Asn(70000), Asn(100)]);
    let enc = p.encode_2();
    let dec = AsPath::decode(&enc).unwrap();
    assert_eq!(
        dec,
        AsPath::from_sequence([Asn(64512), Asn(AS_TRANS), Asn(100)]),
        "70000 is encoded as AS_TRANS, not as its low 16 bits (4464)"
    );
    // Fully mappable paths encode verbatim and report mappable.
    let plain = AsPath::from_sequence([Asn(64512), Asn(100)]);
    assert!(plain.all_mappable());
    assert_eq!(AsPath::decode(&plain.encode_2()).unwrap(), plain);
    assert!(!p.all_mappable());
}

/// RFC 6793 section 4.2.2: the AS4_PATH a NEW speaker constructs for an OLD
/// peer excludes every AS_CONFED_* segment; the other segments stay
/// verbatim.
#[test]
fn without_confed_segments_keeps_external_path_verbatim() {
    let p = AsPath {
        segments: vec![
            AsPathSegment {
                kind: AsPathType::ConfedSequence,
                ases: vec![Asn(65001)],
            },
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(64512), Asn(70000)],
            },
            AsPathSegment {
                kind: AsPathType::ConfedSet,
                ases: vec![Asn(65002), Asn(65003)],
            },
        ],
    };
    assert_eq!(
        p.without_confed_segments(),
        AsPath::from_sequence([Asn(64512), Asn(70000)])
    );
}

/// RFC 5065 section 4.1(b): advertising to a confederation-external peer
/// (another Member-AS) prepends the local AS into an
/// AS_CONFED_SEQUENCE, extending the leftmost one when it exists.
#[test]
fn prepend_confed_extends_or_creates_segment() {
    // Fresh path: a new confed segment is inserted at the head.
    let mut p = AsPath::from_sequence([Asn(100), Asn(200)]);
    p.prepend_confed(Asn(65001));
    assert_eq!(p.segments[0].kind, AsPathType::ConfedSequence);
    assert_eq!(p.segments[0].ases, vec![Asn(65001)]);
    assert_eq!(p.segments[1].kind, AsPathType::Sequence);

    // An existing leftmost AS_CONFED_SEQUENCE is extended in place.
    let mut p = AsPath {
        segments: vec![
            AsPathSegment {
                kind: AsPathType::ConfedSequence,
                ases: vec![Asn(65010)],
            },
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(100)],
            },
        ],
    };
    p.prepend_confed(Asn(65001));
    assert_eq!(p.segments[0].kind, AsPathType::ConfedSequence);
    assert_eq!(p.segments[0].ases, vec![Asn(65001), Asn(65010)]);
    assert_eq!(p.segments.len(), 2, "no new segment is inserted");
    // The confed segment stays invisible to path-length comparison.
    assert_eq!(p.length(), 1);
}

/// RFC 5065 section 4.1(c)(1): AS_CONFED_SEQUENCE / AS_CONFED_SET segments
/// are removed before a route leaves the confederation. The plain
/// AS_SEQUENCE / AS_SET segments survive untouched.
#[test]
fn strip_confed_removes_only_private_segments() {
    let mut p = AsPath {
        segments: vec![
            AsPathSegment {
                kind: AsPathType::ConfedSequence,
                ases: vec![Asn(65001), Asn(65002)],
            },
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(100), Asn(200)],
            },
            AsPathSegment {
                kind: AsPathType::ConfedSet,
                ases: vec![Asn(65003)],
            },
        ],
    };
    assert!(p.strip_confed());
    assert_eq!(
        p.segments,
        vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases: vec![Asn(100), Asn(200)],
        }]
    );
    // Stripping an already-clean path is a no-op reported as false.
    assert!(!p.strip_confed());
    assert!(!p.has_confed());
}

/// `has_confed` detects both confederation segment kinds so the
/// ingress validator can flag a peer that is not a confederation
/// member sending AS_CONFED_* (RFC 5065 section 5).
#[test]
fn has_confed_detects_private_segments() {
    let plain = AsPath::from_sequence([Asn(100)]);
    assert!(!plain.has_confed());
    let with_confed = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::ConfedSet,
            ases: vec![Asn(65001)],
        }],
    };
    assert!(with_confed.has_confed());
}

/// RFC 4271 section 9.1.2: loop detection scans the full AS path - an
/// aggregate that folded the local AS into an AS_SET (section 9.2.4.2) is a
/// loop too. The predecessor only scanned sequence segments, so the
/// FFI-exported check returned a false negative for exactly the
/// aggregate case the set form exists for.
#[test]
fn loop_check_scans_set_members() {
    let path = AsPath {
        segments: vec![
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(64512)],
            },
            AsPathSegment {
                kind: AsPathType::Set,
                ases: vec![Asn(64500), Asn(64520)],
            },
        ],
    };
    assert!(path.loop_check(Asn(64520)), "an AS_SET member is a loop");
    assert!(
        path.loop_check(Asn(64512)),
        "a sequence member is still a loop"
    );
    assert!(!path.loop_check(Asn(64999)), "an absent AS is not a loop");

    let confed_set = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::ConfedSet,
            ases: vec![Asn(64530)],
        }],
    };
    assert!(
        confed_set.loop_check(Asn(64530)),
        "an AS_CONFED_SET member is a loop"
    );
}

#[test]
fn as_all_ases_flattens_every_segment_kind_in_wire_order() {
    let path = AsPath {
        segments: vec![
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(65001), Asn(65002)],
            },
            AsPathSegment {
                kind: AsPathType::Set,
                ases: vec![Asn(65003), Asn(65004)],
            },
            AsPathSegment {
                kind: AsPathType::ConfedSequence,
                ases: vec![Asn(65005)],
            },
            AsPathSegment {
                kind: AsPathType::ConfedSet,
                ases: vec![Asn(65006)],
            },
        ],
    };
    // FRR's as-path access-list regex runs over the rendered path,
    // where `_` expands to `(^|[,{}() ]|$)` (bgpd/bgp_regex.c): every
    // member of every segment kind is matchable. The flat wire-order
    // view preserves that.
    assert_eq!(
        path.as_all_ases(),
        vec![
            Asn(65001),
            Asn(65002),
            Asn(65003),
            Asn(65004),
            Asn(65005),
            Asn(65006)
        ]
    );
    // The frozen FFI view (`lr_bgp_as_path_as_sequence`) stays
    // sequence-only: AS_SET and AS_CONFED_SET members stay out.
    assert_eq!(path.as_sequence(), vec![Asn(65001), Asn(65002), Asn(65005)]);
}

#[test]
fn origin_as_is_the_rightmost_as_of_the_final_sequence() {
    let plain = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases: vec![Asn(65001), Asn(65002)],
        }],
    };
    assert_eq!(plain.origin_as(), Some(Asn(65002)));

    let set_then_seq = AsPath {
        segments: vec![
            AsPathSegment {
                kind: AsPathType::Set,
                ases: vec![Asn(65001), Asn(65002)],
            },
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(65003)],
            },
        ],
    };
    assert_eq!(set_then_seq.origin_as(), Some(Asn(65003)));
}

#[test]
fn origin_as_is_none_for_an_aggregate_ending_in_a_set() {
    // RFC 6811 section 2 validates (prefix, origin AS); an aggregate whose
    // path ends in an AS_SET has no single origin. FRR's
    // `bgp_rpki.c` `rpki_validate_prefix` takes the same branch
    // ("Take distinguished value NONE as asn") and reports NOTFOUND.
    let aggregate = AsPath {
        segments: vec![
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(65001)],
            },
            AsPathSegment {
                kind: AsPathType::Set,
                ases: vec![Asn(65002), Asn(65003)],
            },
        ],
    };
    assert_eq!(aggregate.origin_as(), None);

    let empty = AsPath { segments: vec![] };
    assert_eq!(empty.origin_as(), None);
}

#[test]
fn origin_as_is_none_for_a_confed_terminated_path() {
    let confed = AsPath {
        segments: vec![
            AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(65001)],
            },
            AsPathSegment {
                kind: AsPathType::ConfedSet,
                ases: vec![Asn(65002), Asn(65003)],
            },
        ],
    };
    assert_eq!(confed.origin_as(), None);
}
