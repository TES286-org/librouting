//! RFC 7606 revised error handling for BGP UPDATE messages.
//!
//! RFC 4271 section 6.3 answered every attribute defect with a session reset.
//! RFC 7606 grades the response by what the speaker still trusts:
//!
//! - *session reset* - the framing is broken and the NLRI cannot be
//!   located; the codec raises these while parsing (the Malformed
//!   Attribute List / Invalid Network Field NOTIFICATIONs, and the
//!   MP_REACH_NLRI / MP_UNREACH_NLRI framing failures the FSM checks
//!   before it consults this module). An attribute-list framing
//!   error whose Total Attribute Length still locates the NLRI is
//!   *not* in this class: RFC 7606 section 4 makes it treat-as-withdraw and
//!   the codec salvages the message.
//! - *treat-as-withdraw* - the attribute is one a route's validity
//!   depends on, so every route the message advertises is withdrawn
//!   from the Adj-RIB-In while the session stays up.
//! - *attribute discard* - the attribute never affects route
//!   selection, so it is dropped and the message continues.
//!
//! [`validate_update`] implements the attribute-level half: flag
//! conflicts, malformed values, unrecognized well-known attributes and
//! missing mandatory attributes. When several defects are found the
//! strongest action wins (RFC 7606 section 3h: treat-as-withdraw outranks
//! attribute discard).
//!
//! Two deliberate divergences from the 2006 base text, both shared by
//! BIRD and FRRouting:
//!
//! - An unrecognized well-known attribute (RFC 4271 section 6.3 subcode 2)
//!   is treated as withdraw, not a session reset. A distant speaker
//!   can forge one; the session should survive it (the reasoning
//!   draft-scudder-idr-optional-transitive codified).
//! - The RFC 7606 section 5.2 escalation - session reset when a defective
//!   message carries no reachable NLRI - is applied by the codec at
//!   the salvage point (section 4 defects with no locatable NLRI reset the
//!   session) but not by this module: a value defect found here is
//!   graded on an NLRI the codec already located, and withdrawing the
//!   routes of a message that carries none is a no-op - the shape
//!   BIRD takes (FRRouting resets instead; both readings satisfy
//!   the section 5.2 MUST because the no-op cannot strand a stale route).
//!
//! A malformed AS4_PATH or AS4_AGGREGATOR is an attribute discard
//! (RFC 6793 section 6); the FSM's AS_PATH normalization already drops the
//! attribute when its decoder rejects it.

use crate::message::update::Update;
use crate::path::{well_known, AttrType};

/// Session facts the per-attribute checks depend on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateSession {
    /// True on an iBGP session. ORIGINATOR_ID and CLUSTER_LIST are
    /// iBGP-only attributes: from an external peer they are discarded
    /// (RFC 4456 section 8) - and a confederation-external peer is external
    /// for them, the attributes being scoped to the member-AS.
    pub internal: bool,
    /// True when the peer sits in a neighboring member AS of the same
    /// confederation. RFC 5065 section 5.2 lifts the restriction against
    /// sending LOCAL_PREF to exactly this direction, so the attribute
    /// is accepted from a confederation-external peer the way an
    /// iBGP one accepts it.
    pub confederation: bool,
    /// True when the 4-octet AS number capability was negotiated both
    /// ways (RFC 6793): AGGREGATOR carries a 4-octet AS instead of 2.
    pub asn4: bool,
}

/// What the speaker does with an UPDATE whose attributes are defective.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateVerdict {
    /// Process the message after dropping these attributes
    /// (RFC 7606 section 2 "attribute discard").
    Discard(Vec<AttrType>),
    /// Treat every route the message advertises as withdrawn
    /// (RFC 7606 section 2 "treat-as-withdraw"). The string is the log line
    /// RFC 7606 section 6 asks for.
    Withdraw(&'static str),
}

/// The Optional/Transitive flag pair the attribute's specification
/// assigns (RFC 4271 section 5.1 for the base set). `None` for private code
/// points - which never appear on the wire, the codec's ingress
/// filter maps them to [`AttrType::Other`] - and for codes this
/// library does not model; an unmodeled code is only checked for the
/// Optional bit (RFC 4271 section 6.3 "Unrecognized Well-known Attribute").
const fn expected_flags(ty: AttrType) -> Option<(bool, bool)> {
    match ty {
        // Well-known: not optional, transitive (RFC 4271 section 5.1).
        AttrType::Origin
        | AttrType::AsPath
        | AttrType::NextHop
        | AttrType::LocalPref
        | AttrType::AtomicAggregate => Some((false, true)),
        // Optional, non-transitive.
        AttrType::MultiExitDisc
        | AttrType::OriginatorId
        | AttrType::ClusterList
        | AttrType::MpReachNlri
        | AttrType::MpUnreachNlri
        | AttrType::Aigp
        | AttrType::BgpLsAttribute => Some((true, false)),
        // Optional, transitive.
        AttrType::Aggregator
        | AttrType::Communities
        | AttrType::ExtendedCommunities
        | AttrType::As4Path
        | AttrType::As4Aggregator
        | AttrType::PmsiTunnel
        | AttrType::TunnelEncap
        | AttrType::TrafficEngineering
        | AttrType::LargeCommunities
        | AttrType::Otc => Some((true, true)),
        _ => None,
    }
}

/// RFC 7607: AS 0 is reserved; an AS_PATH (or AS4_PATH) that carries
/// it is malformed. Checked on every session kind - the RFC states
/// the rule without an internal/external qualifier.
fn as_path_carries_as_zero(path: &crate::path::AsPath) -> bool {
    path.segments
        .iter()
        .any(|seg| seg.ases.iter().any(|num| num.as_u32() == 0))
}

/// RFC 7607 for the AGGREGATOR: the leading AS field must not be zero.
/// The length was already checked by the caller, so the slice is in
/// range; `asn4` selects the 4-byte form (RFC 6793 section 2) against the
/// legacy 2-byte form.
fn aggregator_as_is_zero(value: &[u8], asn4: bool) -> bool {
    if asn4 {
        value.len() == 8 && u32::from_be_bytes([value[0], value[1], value[2], value[3]]) == 0
    } else {
        value.len() == 6 && u16::from_be_bytes([value[0], value[1]]) == 0
    }
}

/// Grade the attribute defects of one UPDATE (RFC 4271 section 6.3 as revised
/// by RFC 7606 section 3 and section 7).
///
/// The mandatory-attribute rules only apply to a message that carries
/// reachable NLRI (RFC 4271 section 6.3 checks ORIGIN, AS_PATH and NEXT_HOP
/// "in an UPDATE message that carries NLRI"); a withdrawal, an
/// End-of-RIB marker or an attribute-only message passes without
/// them. The well-known NEXT_HOP is only mandatory for the legacy
/// IPv4 NLRI section - an MP_REACH_NLRI-only message carries its next
/// hop inside the attribute (RFC 4760 section 3, reclassifying NEXT_HOP as
/// effectively discretionary).
pub fn validate_update(u: &Update, session: &UpdateSession) -> UpdateVerdict {
    let attrs = &u.attributes;
    let legacy_nlri = !u.nlri.is_empty();
    let mp_reach = attrs.get(AttrType::MpReachNlri).is_some();
    let reachable_nlri = legacy_nlri || mp_reach;

    let mut discard: Vec<AttrType> = Vec::new();
    let mut withdraw: Option<&'static str> = None;

    // RFC 7606 section 3h: a treat-as-withdraw finding outranks every
    // attribute discard found before or after it.
    let mut flag_withdraw = |reason| {
        if withdraw.is_none() {
            withdraw = Some(reason);
        }
    };

    for attr in attrs.iter() {
        let ty = attr.attr_type;
        // Flag conflicts (RFC 7606 section 3c) and unrecognized well-known
        // attributes (RFC 4271 section 6.3).
        match expected_flags(ty) {
            Some((optional, transitive)) => {
                if ty == AttrType::Aigp && attr.flags.transitive() {
                    // RFC 7311 section 3.2: an AIGP attribute carrying the
                    // Transitive bit is malformed and discarded, not
                    // treated as withdraw like a generic section 3c flag
                    // conflict.
                    discard.push(ty);
                } else if attr.flags.optional() != optional || attr.flags.transitive() != transitive
                {
                    flag_withdraw(
                        "attribute flags conflict with the attribute's specification \
                         (RFC 7606 section 3c)",
                    );
                }
            }
            None => {
                if !attr.flags.optional() {
                    // A code this library does not model, arriving
                    // without the Optional bit, is by definition an
                    // unrecognized well-known attribute.
                    flag_withdraw(
                        "unrecognized well-known attribute (RFC 4271 section 6.3); \
                         treating the message as withdrawn",
                    );
                }
            }
        }

        // Value checks (RFC 7606 section 7, matching the FRRouting and BIRD
        // handlers attribute by attribute).
        let len = attr.value.len();
        let malformed = match ty {
            AttrType::Origin => well_known::Origin::decode(&attr.value).is_none(),
            AttrType::AsPath => {
                // Syntactic validity at the negotiated width: unknown
                // segment type, overrun, underrun or a zero-length
                // segment (RFC 7606 section 7.2). An empty attribute is a
                // valid AS_PATH (RFC 7606 section 4).
                if attr.value.is_empty() {
                    false
                } else {
                    let decoded = if session.asn4 {
                        crate::path::AsPath::decode_4(&attr.value)
                    } else {
                        crate::path::AsPath::decode(&attr.value)
                    };
                    match decoded {
                        None => true,
                        Some(path) => {
                            // RFC 7607: "An UPDATE message that contains
                            // the AS number of zero in the AS_PATH ...
                            // MUST be considered as malformed and be
                            // handled by the procedures specified in
                            // [RFC7606]" - the AS_PATH arm of those
                            // procedures is treat-as-withdraw.
                            if as_path_carries_as_zero(&path) {
                                flag_withdraw("AS_PATH carries AS 0 (RFC 7607)");
                            }
                            false
                        }
                    }
                }
            }
            // RFC 4271 section 5.1.3: the well-known NEXT_HOP is exactly four
            // octets. The 16/32-octet IPv6 forms belong to MP_REACH_NLRI (RFC
            // 4760 section 3, RFC 8950 section 3), never to this attribute. A
            // four-octet value still has to name a valid IPv4 host address
            // (section 6.3): 0.0.0.0/8 and 224.0.0.0/4 never can (see
            // [`crate::path::is_martian_v4`] for the set - 127.0.0.0/8 stays
            // admissible as the loopback-lab transport, 240.0.0.0/4 per the
            // reclamation drafts). section 6.3's Invalid NEXT_HOP NOTIFICATION
            // is one of the session-reset cases RFC 7606 section 5.2(e)
            // reclassifies to treat-as-withdraw, so a martian here withdraws
            // the message's routes and keeps the session.
            AttrType::NextHop => {
                if len != 4 {
                    true
                } else {
                    let mut a = [0u8; 4];
                    a.copy_from_slice(&attr.value);
                    crate::path::is_martian_v4(&a)
                }
            }
            AttrType::MultiExitDisc => len != 4,
            AttrType::LocalPref => {
                // RFC 4271 section 5.1.5: ignored from an external peer -
                // unless the peer is in a neighboring member AS of the
                // same confederation, where RFC 5065 section 5.2 lifts the
                // restriction and the attribute carries the
                // confederation-wide metric.
                if session.internal || session.confederation {
                    len != 4
                } else {
                    discard.push(ty);
                    false
                }
            }
            AttrType::AtomicAggregate => {
                // RFC 7606 section 7.6: the attribute never affects selection,
                // so a body is discarded, not fatal.
                if len != 0 {
                    discard.push(ty);
                }
                false
            }
            AttrType::Aggregator => {
                // RFC 7606 section 7.7 + RFC 6793 section 2: informational only
                // - attribute discard, at the negotiated AS width. RFC 7607
                // grades an AS 0 in the field the same way: RFC 7606 section 3f
                // sends AGGREGATOR defects to attribute discard, so the UPDATE
                // itself stands.
                if len != if session.asn4 { 8 } else { 6 }
                    || aggregator_as_is_zero(&attr.value, session.asn4)
                {
                    discard.push(ty);
                }
                false
            }
            AttrType::Communities => len == 0 || len % 4 != 0,
            AttrType::OriginatorId => {
                if session.internal {
                    len != 4
                } else {
                    // RFC 4456 section 8: discarded from an external peer.
                    discard.push(ty);
                    false
                }
            }
            AttrType::ClusterList => {
                if session.internal {
                    len == 0 || len % 4 != 0
                } else {
                    // RFC 4456 section 8: discarded from an external peer.
                    discard.push(ty);
                    false
                }
            }
            AttrType::ExtendedCommunities => len == 0 || len % 8 != 0,
            AttrType::LargeCommunities => len == 0 || len % 12 != 0,
            AttrType::Otc => len != 4,
            AttrType::As4Path => {
                // RFC 6793 section 6: a malformed AS4_PATH is discarded, and
                // the FSM's normalization drops it either way. RFC
                // 7607 routes AS 0 in the AS4_PATH through the same
                // attribute discard.
                if attr.value.is_empty() {
                    false
                } else {
                    match crate::path::AsPath::decode_4(&attr.value) {
                        None => {
                            discard.push(ty);
                            false
                        }
                        Some(path) => {
                            if as_path_carries_as_zero(&path) {
                                discard.push(ty);
                            }
                            false
                        }
                    }
                }
            }
            AttrType::As4Aggregator => {
                // RFC 7607 + RFC 6793 section 6: an AS4_AGGREGATOR carrying
                // AS 0 is malformed and lands in the same attribute
                // discard as the length defect.
                if len != 8
                    || u32::from_be_bytes([
                        attr.value[0],
                        attr.value[1],
                        attr.value[2],
                        attr.value[3],
                    ]) == 0
                {
                    discard.push(ty);
                }
                false
            }
            AttrType::Aigp => {
                // RFC 7311 section 3.2: a malformed AIGP attribute is
                // "quietly ignored and not passed along" - the
                // attribute discard action, not treat-as-withdraw.
                // The typed decoder rejects a truncated TLV header, a
                // length that runs past the attribute, and a type-1
                // TLV whose value is not 8 octets. The maximum metric
                // 0xffff... is not useful for selection, so RFC 7311
                // section 3.2 says it SHOULD be discarded the same way.
                match well_known::Aigp::decode(&attr.value) {
                    None => discard.push(ty),
                    Some(a) if a.metric() == u64::MAX => discard.push(ty),
                    Some(_) => {}
                }
                false
            }
            _ => false,
        };
        if malformed {
            flag_withdraw("malformed attribute value (RFC 7606 section 7)");
        }
    }

    // Missing well-known mandatory attributes (RFC 7606 section 3d).
    if reachable_nlri {
        if attrs.get(AttrType::Origin).is_none() {
            flag_withdraw("missing mandatory ORIGIN attribute (RFC 7606 section 3d)");
        }
        if attrs.get(AttrType::AsPath).is_none() {
            flag_withdraw("missing mandatory AS_PATH attribute (RFC 7606 section 3d)");
        }
        if legacy_nlri && attrs.get(AttrType::NextHop).is_none() {
            flag_withdraw("missing mandatory NEXT_HOP attribute (RFC 7606 section 3d)");
        }
    }

    if let Some(reason) = withdraw {
        UpdateVerdict::Withdraw(reason)
    } else {
        UpdateVerdict::Discard(discard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::{
        AsPath, AsPathSegment, AsPathType, PathAttrFlags, PathAttribute, PathAttributes,
    };
    use lr_core::addr::Prefix;

    fn attr(ty: AttrType, flags: PathAttrFlags, value: &[u8]) -> PathAttribute {
        PathAttribute::new(flags, ty, value.to_vec())
    }

    /// The well-known flag set (transitive, not optional).
    const WK: PathAttrFlags = PathAttrFlags(0x40);
    /// The optional non-transitive flag set.
    const ONT: PathAttrFlags = PathAttrFlags(0x80);
    /// The optional transitive flag set.
    const OT: PathAttrFlags = PathAttrFlags(0xc0);

    /// A minimal valid attribute set for a legacy IPv4 announcement,
    /// with the AS_PATH encoded at the session's AS width.
    fn valid_announcement(asn4: bool) -> PathAttributes {
        let mut attrs = PathAttributes::new();
        attrs.insert(attr(AttrType::Origin, WK, &[0]));
        attrs.insert(attr(AttrType::AsPath, WK, &{
            let mut p = AsPath::new();
            p.segments.push(AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![lr_core::addr::Asn(64512)],
            });
            if asn4 {
                p.encode_4()
            } else {
                p.encode_2()
            }
        }));
        attrs.insert(attr(AttrType::NextHop, WK, &[192, 0, 2, 1]));
        attrs
    }

    fn update(attrs: PathAttributes, nlri: &[u8]) -> Update {
        Update {
            withdrawn: vec![],
            attributes: attrs,
            nlri: nlri
                .iter()
                .map(|p| crate::message::update::Nlri::plain(Prefix::new_v4([*p, 0, 0, 0], 24)))
                .collect(),
        }
    }

    #[test]
    fn a_valid_announcement_passes() {
        let u = update(valid_announcement(true), &[203]);
        let v = validate_update(
            &u,
            &UpdateSession {
                internal: false,
                confederation: false,
                asn4: true,
            },
        );
        assert_eq!(v, UpdateVerdict::Discard(vec![]));
    }

    /// RFC 4271 section 6.3 via RFC 7606 section 5.2(e): a NEXT_HOP that is not
    /// a valid IPv4 host address - 0.0.0.0/8 or 224.0.0.0/4 - treats every
    /// route in the message as withdrawn while the session stays up (see
    /// `is_martian_v4` for the set; BIRD has no decode-time check at all). The
    /// length defect (not four octets) shares the arm, so both shapes land
    /// here.
    #[test]
    fn martian_next_hop_is_treated_as_withdraw() {
        for bad in [
            [0, 0, 0, 0],   // 0.0.0.0 - "this network"
            [0, 0, 0, 1],   // 0.0.0.0/8
            [224, 0, 0, 1], // multicast
            [239, 255, 255, 254],
        ] {
            let mut attrs = valid_announcement(true);
            attrs.insert(attr(AttrType::NextHop, WK, &bad));
            let u = update(attrs, &[203]);
            let v = validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true,
                },
            );
            assert_eq!(
                v,
                UpdateVerdict::Withdraw("malformed attribute value (RFC 7606 section 7)"),
                "NEXT_HOP {:?} must treat the message as withdrawn",
                bad
            );
        }
    }

    /// The complement of the martian set: 240.0.0.0/4 stays a usable
    /// next hop (the reserved-block reclamation direction FRRouting
    /// follows - its `ipv4_unicast_valid` accepts class E), the
    /// loopback block stays admissible as the loopback-lab transport,
    /// and the ordinary unicast addresses of course pass.
    #[test]
    fn class_e_loopback_and_unicast_next_hops_pass() {
        for good in [
            [1, 1, 1, 1],
            [127, 0, 0, 1], // loopback - the lab transport
            [127, 0, 0, 2],
            [192, 0, 2, 1],
            [240, 0, 0, 1], // 240.0.0.0/4 - usable per FRR
            [255, 255, 255, 254],
        ] {
            let mut attrs = valid_announcement(true);
            attrs.insert(attr(AttrType::NextHop, WK, &good));
            let u = update(attrs, &[203]);
            let v = validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true,
                },
            );
            assert_eq!(
                v,
                UpdateVerdict::Discard(vec![]),
                "NEXT_HOP {:?} must pass",
                good
            );
        }
    }

    /// RFC 7607: AS 0 in the AS_PATH is malformed, and the AS_PATH arm
    /// of the RFC 7606 procedures is treat-as-withdraw (FRR returns
    /// BGP_ATTR_PARSE_WITHDRAW for `aspath_check_as_zero`).
    #[test]
    fn as_path_with_as_zero_is_treated_as_withdraw() {
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::AsPath, WK, &{
            let mut p = AsPath::new();
            p.segments.push(AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![lr_core::addr::Asn(64512), lr_core::addr::Asn(0)],
            });
            p.encode_4()
        }));
        let u = update(attrs, &[203]);
        let v = validate_update(
            &u,
            &UpdateSession {
                internal: false,
                confederation: false,
                asn4: true,
            },
        );
        assert_eq!(
            v,
            UpdateVerdict::Withdraw("AS_PATH carries AS 0 (RFC 7607)")
        );
    }

    /// The 2-byte AS_PATH form catches the zero the same way.
    #[test]
    fn as_path_with_as_zero_at_two_byte_width_is_treated_as_withdraw() {
        let mut attrs = valid_announcement(false);
        attrs.insert(attr(AttrType::AsPath, WK, &{
            let mut p = AsPath::new();
            p.segments.push(AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![lr_core::addr::Asn(0)],
            });
            p.encode_2()
        }));
        let u = update(attrs, &[203]);
        let v = validate_update(
            &u,
            &UpdateSession {
                internal: false,
                confederation: false,
                asn4: false,
            },
        );
        assert_eq!(
            v,
            UpdateVerdict::Withdraw("AS_PATH carries AS 0 (RFC 7607)")
        );
    }

    /// RFC 7607 + RFC 7606 section 3f/section 7.7: an AGGREGATOR carrying AS 0
    /// is an attribute discard - the UPDATE stands without the attribute (FRR's
    /// `bgp_attr_aggregator` logs and does not store it).
    #[test]
    fn aggregator_with_as_zero_is_attribute_discard() {
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::Aggregator, OT, &[0, 0, 0, 0, 10, 0, 0, 1]));
        let u = update(attrs, &[203]);
        let v = validate_update(
            &u,
            &UpdateSession {
                internal: false,
                confederation: false,
                asn4: true,
            },
        );
        assert_eq!(v, UpdateVerdict::Discard(vec![AttrType::Aggregator]));
    }

    /// The legacy 2-byte AGGREGATOR form catches the zero as well.
    #[test]
    fn legacy_aggregator_with_as_zero_is_attribute_discard() {
        let mut attrs = valid_announcement(false);
        attrs.insert(attr(AttrType::Aggregator, OT, &[0, 0, 10, 0, 0, 1]));
        let u = update(attrs, &[203]);
        let v = validate_update(
            &u,
            &UpdateSession {
                internal: false,
                confederation: false,
                asn4: false,
            },
        );
        assert_eq!(v, UpdateVerdict::Discard(vec![AttrType::Aggregator]));
    }

    /// RFC 7607 + RFC 6793 section 6: AS 0 in the AS4_PATH is an attribute
    /// discard, the UPDATE processed further.
    #[test]
    fn as4_path_with_as_zero_is_attribute_discard() {
        let mut attrs = valid_announcement(true);
        let mut p = AsPath::new();
        p.segments.push(AsPathSegment {
            kind: AsPathType::Sequence,
            ases: vec![lr_core::addr::Asn(0), lr_core::addr::Asn(64512)],
        });
        attrs.insert(attr(AttrType::As4Path, OT, &p.encode_4()));
        let u = update(attrs, &[203]);
        let v = validate_update(
            &u,
            &UpdateSession {
                internal: false,
                confederation: false,
                asn4: true,
            },
        );
        assert_eq!(v, UpdateVerdict::Discard(vec![AttrType::As4Path]));
    }

    /// RFC 7607 + RFC 6793 section 6: AS 0 in the AS4_AGGREGATOR is an
    /// attribute discard.
    #[test]
    fn as4_aggregator_with_as_zero_is_attribute_discard() {
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(
            AttrType::As4Aggregator,
            OT,
            &[0, 0, 0, 0, 10, 0, 0, 1],
        ));
        let u = update(attrs, &[203]);
        let v = validate_update(
            &u,
            &UpdateSession {
                internal: false,
                confederation: false,
                asn4: true,
            },
        );
        assert_eq!(v, UpdateVerdict::Discard(vec![AttrType::As4Aggregator]));
    }

    #[test]
    fn a_withdrawal_or_end_of_rib_needs_no_mandatory_attributes() {
        let u = Update {
            withdrawn: vec![crate::message::update::Nlri::plain(Prefix::new_v4(
                [203, 0, 113, 0],
                24,
            ))],
            attributes: PathAttributes::new(),
            nlri: vec![],
        };
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: false
                }
            ),
            UpdateVerdict::Discard(vec![])
        );
    }

    #[test]
    fn missing_origin_is_treated_as_withdraw() {
        let mut attrs = valid_announcement(true);
        attrs.remove(AttrType::Origin);
        let u = update(attrs, &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
    }

    #[test]
    fn missing_next_hop_matters_only_for_legacy_nlri() {
        let mut attrs = valid_announcement(true);
        attrs.remove(AttrType::NextHop);
        // Legacy NLRI without NEXT_HOP: malformed.
        let u = update(attrs.clone(), &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
        // MP_REACH-only: the next hop rides the attribute, so the
        // well-known NEXT_HOP is not required (RFC 4760 section 3).
        let mut mp = attrs;
        mp.insert(attr(
            AttrType::MpReachNlri,
            ONT,
            &[
                0, 2, 1, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x40, 0x20, 0x01,
            ],
        ));
        let u = Update {
            withdrawn: vec![],
            attributes: mp,
            nlri: vec![],
        };
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Discard(vec![])
        );
    }

    #[test]
    fn unrecognized_well_known_attribute_is_treated_as_withdraw() {
        let mut attrs = valid_announcement(true);
        // Code 99 is unassigned; arriving without the Optional bit it
        // is an unrecognized well-known attribute (RFC 4271 section 6.3).
        attrs.insert(attr(AttrType::Other(99), WK, &[1, 2, 3]));
        let u = update(attrs, &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
    }

    #[test]
    fn unknown_optional_attribute_passes() {
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::Other(99), OT, &[1, 2, 3]));
        let u = update(attrs, &[203]);
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Discard(vec![])
        );
    }

    #[test]
    fn flag_conflicts_are_treated_as_withdraw() {
        // ORIGIN with the Optional bit set conflicts with its
        // well-known flag assignment (RFC 4271 section 5.1).
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::Origin, OT, &[0]));
        let u = update(attrs, &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
        // COMMUNITIES without the Optional bit: same rule.
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::Communities, WK, &[0, 0, 0, 1]));
        let u = update(attrs, &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
    }

    /// RFC 7311 section 3.2: a malformed AIGP attribute is discarded and the
    /// UPDATE continues. This overrides the generic section 3c flag conflict
    /// (treat-as-withdraw) for an AIGP attribute carrying the
    /// Transitive bit.
    #[test]
    fn malformed_aigp_is_discarded_not_withdrawn() {
        let session = UpdateSession {
            internal: false,
            confederation: false,
            asn4: true,
        };

        // Optional transitive form: the Transitive bit conflicts with
        // the optional non-transitive definition.
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(
            AttrType::Aigp,
            OT,
            &well_known::Aigp::from_metric(1).encode(),
        ));
        assert_eq!(
            validate_update(&update(attrs, &[203]), &session),
            UpdateVerdict::Discard(vec![AttrType::Aigp])
        );

        // A TLV length that runs past the end of the attribute.
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::Aigp, ONT, &[1, 0, 20, 0]));
        assert_eq!(
            validate_update(&update(attrs, &[203]), &session),
            UpdateVerdict::Discard(vec![AttrType::Aigp])
        );

        // The maximum metric cannot be increased or compared, so
        // RFC 7311 section 3.2 says it SHOULD be discarded.
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(
            AttrType::Aigp,
            ONT,
            &well_known::Aigp::from_metric(u64::MAX).encode(),
        ));
        assert_eq!(
            validate_update(&update(attrs, &[203]), &session),
            UpdateVerdict::Discard(vec![AttrType::Aigp])
        );
    }

    #[test]
    fn well_formed_aigp_passes() {
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(
            AttrType::Aigp,
            ONT,
            &well_known::Aigp::from_metric(42).encode(),
        ));
        assert_eq!(
            validate_update(
                &update(attrs, &[203]),
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Discard(vec![])
        );
    }

    /// RFC 7752 section 3.3 defines the BGP-LS Attribute (type 29) as optional
    /// non-transitive. A compliant UPDATE must pass the flag check, and
    /// the optional-transitive form must be rejected as a flag conflict.
    #[test]
    fn bgp_ls_attribute_is_optional_non_transitive() {
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::BgpLsAttribute, ONT, &[0]));
        let u = update(attrs, &[203]);
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Discard(vec![]),
            "a compliant BGP-LS Attribute must not be treated as withdrawn"
        );

        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::BgpLsAttribute, OT, &[0]));
        let u = update(attrs, &[203]);
        assert!(
            matches!(
                validate_update(
                    &u,
                    &UpdateSession {
                        internal: false,
                        confederation: false,
                        asn4: true
                    }
                ),
                UpdateVerdict::Withdraw(_)
            ),
            "the optional-transitive form conflicts with RFC 7752 section 3.3"
        );
    }

    #[test]
    fn malformed_origin_is_treated_as_withdraw() {
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::Origin, WK, &[7])); // undefined value
        let u = update(attrs.clone(), &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
        let attrs2 = {
            let mut a = attrs;
            a.insert(attr(AttrType::Origin, WK, &[0, 1])); // wrong length
            a
        };
        let u = update(attrs2, &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
    }

    #[test]
    fn next_hop_longer_than_four_octets_is_malformed() {
        let mut attrs = valid_announcement(true);
        // A 16-octet well-known NEXT_HOP is not a valid wire form:
        // RFC 8950 carries the IPv6 next hop in MP_REACH_NLRI.
        let mut nh = [0u8; 16];
        nh[0] = 0x20;
        attrs.insert(attr(AttrType::NextHop, WK, &nh));
        let u = update(attrs, &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
    }

    #[test]
    fn local_pref_from_an_external_peer_is_discarded() {
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::LocalPref, WK, &[0, 0, 0, 200]));
        let u = update(attrs, &[203]);
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Discard(vec![AttrType::LocalPref])
        );
        // The same attribute from an internal peer is kept.
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::LocalPref, WK, &[0, 0, 0, 200]));
        let u = update(attrs, &[203]);
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: true,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Discard(vec![])
        );
        // From an internal peer with the wrong length: malformed.
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::LocalPref, WK, &[0, 0, 0]));
        let u = update(attrs, &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: true,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
    }

    /// RFC 5065 section 5.2: a peer in a neighboring member AS of the same
    /// confederation may send LOCAL_PREF - the attribute is accepted
    /// (with its length still enforced), while the RFC 4456 section 8
    /// reflection attributes stay member-AS-scoped and are discarded
    /// from the same session.
    #[test]
    fn local_pref_from_a_confederation_peer_is_accepted() {
        // LOCAL_PREF from a confederation-external session: kept.
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::LocalPref, WK, &[0, 0, 0, 200]));
        let u = update(attrs, &[203]);
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: true,
                    asn4: true
                }
            ),
            UpdateVerdict::Discard(vec![])
        );
        // Wrong length from the same session: malformed, as on iBGP.
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::LocalPref, WK, &[0, 0, 0]));
        let u = update(attrs, &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: true,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
        // ORIGINATOR_ID / CLUSTER_LIST from the same session: still
        // discarded (RFC 4456 section 8 - scoped to the member-AS).
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::OriginatorId, ONT, &[10, 0, 0, 1]));
        attrs.insert(attr(AttrType::ClusterList, ONT, &[10, 0, 0, 1]));
        let u = update(attrs, &[203]);
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: true,
                    asn4: true
                }
            ),
            UpdateVerdict::Discard(vec![AttrType::OriginatorId, AttrType::ClusterList])
        );
    }

    #[test]
    fn originator_id_and_cluster_list_follow_the_internal_rule() {
        // From an external peer: discarded whatever their length.
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::OriginatorId, ONT, &[10, 0, 0, 1]));
        attrs.insert(attr(AttrType::ClusterList, ONT, &[10, 0, 0, 1]));
        let u = update(attrs, &[203]);
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Discard(vec![AttrType::OriginatorId, AttrType::ClusterList])
        );
        // From an internal peer with a bad length: treated as withdraw.
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::OriginatorId, ONT, &[1, 2, 3]));
        let u = update(attrs, &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: true,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::ClusterList, ONT, &[])); // zero length
        let u = update(attrs, &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: true,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
    }

    #[test]
    fn community_lengths_are_validated() {
        for (ty, width) in [
            (AttrType::Communities, 4),
            (AttrType::ExtendedCommunities, 8),
            (AttrType::LargeCommunities, 12),
        ] {
            // Non-zero multiple of the entry width: fine.
            let mut attrs = valid_announcement(true);
            attrs.insert(attr(ty, OT, &vec![0u8; width]));
            let u = update(attrs, &[203]);
            assert_eq!(
                validate_update(
                    &u,
                    &UpdateSession {
                        internal: false,
                        confederation: false,
                        asn4: true
                    }
                ),
                UpdateVerdict::Discard(vec![]),
                "{ty:?}: well-formed"
            );
            // Zero length: malformed.
            let mut attrs = valid_announcement(true);
            attrs.insert(attr(ty, OT, &[]));
            let u = update(attrs, &[203]);
            assert!(
                matches!(
                    validate_update(
                        &u,
                        &UpdateSession {
                            internal: false,
                            confederation: false,
                            asn4: true
                        }
                    ),
                    UpdateVerdict::Withdraw(_)
                ),
                "{ty:?}: zero length"
            );
            // Off-width: malformed.
            let mut attrs = valid_announcement(true);
            attrs.insert(attr(ty, OT, &vec![0u8; width + 1]));
            let u = update(attrs, &[203]);
            assert!(
                matches!(
                    validate_update(
                        &u,
                        &UpdateSession {
                            internal: false,
                            confederation: false,
                            asn4: true
                        }
                    ),
                    UpdateVerdict::Withdraw(_)
                ),
                "{ty:?}: off-width"
            );
        }
    }

    #[test]
    fn aggregator_width_follows_the_negotiated_as_width() {
        // 2-octet AS session: 6-octet AGGREGATOR is well-formed, 8 is not.
        let mut attrs = valid_announcement(false);
        attrs.insert(attr(AttrType::Aggregator, OT, &[0xfd, 0xf0, 1, 2, 3, 4]));
        let u = update(attrs, &[203]);
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: false
                }
            ),
            UpdateVerdict::Discard(vec![])
        );
        let mut attrs = valid_announcement(false);
        attrs.insert(attr(
            AttrType::Aggregator,
            OT,
            &[0, 0, 0xfd, 0xf0, 1, 2, 3, 4],
        ));
        let u = update(attrs, &[203]);
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: false
                }
            ),
            UpdateVerdict::Discard(vec![AttrType::Aggregator])
        );
        // The verdict flips with the negotiated width.
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(
            AttrType::Aggregator,
            OT,
            &[0, 0, 0xfd, 0xf0, 1, 2, 3, 4],
        ));
        let u = update(attrs, &[203]);
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Discard(vec![])
        );
    }

    #[test]
    fn atomic_aggregate_with_a_body_is_discarded() {
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::AtomicAggregate, WK, &[1]));
        let u = update(attrs, &[203]);
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Discard(vec![AttrType::AtomicAggregate])
        );
    }

    #[test]
    fn malformed_as4_path_is_discarded_not_fatal() {
        let mut attrs = valid_announcement(false);
        // Segment header promising more octets than the attribute has.
        attrs.insert(attr(AttrType::As4Path, OT, &[2, 3, 0, 0, 0, 1]));
        let u = update(attrs, &[203]);
        assert_eq!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: false
                }
            ),
            UpdateVerdict::Discard(vec![AttrType::As4Path])
        );
    }

    #[test]
    fn a_treat_as_withdraw_defect_outranks_a_discard() {
        let mut attrs = valid_announcement(true);
        attrs.insert(attr(AttrType::LocalPref, WK, &[0, 0, 0, 200])); // eBGP: discard
        attrs.insert(attr(AttrType::MultiExitDisc, ONT, &[0, 0])); // wrong length: withdraw
        let u = update(attrs, &[203]);
        assert!(matches!(
            validate_update(
                &u,
                &UpdateSession {
                    internal: false,
                    confederation: false,
                    asn4: true
                }
            ),
            UpdateVerdict::Withdraw(_)
        ));
    }
}
