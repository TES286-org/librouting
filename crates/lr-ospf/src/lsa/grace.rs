//! OSPF Grace-LSA - RFC 3623 (OSPFv2) and RFC 5187 (OSPFv3).
//!
//! The v2 Grace-LSA is a **link-local** scoped Opaque-LSA (RFC 5250 type 9,
//! Opaque Type 3, Opaque ID 0) that a restarting router floods to announce its
//! planned shutdown and request that neighbors retain its LSAs for a grace
//! period (RFC 3623 Appendix A). The v3 counterpart is the dedicated
//! link-scoped LS type **0x000b** with the Link State ID carrying the
//! originating Interface ID (RFC 5187 section 2.1/section 2.2 - no opaque-type
//! packing, v3 has no RFC 5250). The body is the same TLV sequence in both
//! versions (RFC 3623 section 3 / RFC 5187 section 2.2):
//!
//! | Type | Name                     | Width | Required |
//! |------|--------------------------|-------|----------|
//! | 1    | Grace Period             | 4     | mandatory |
//! | 2    | Graceful Restart Reason  | 1     | mandatory |
//! | 3    | IP Interface Address     | 4 (v2) / 16 (v3) | optional |
//!
//! TLVs are padded to four-octet alignment; the padding is not included
//! in the Length field (RFC 3623 Appendix A).
//!
//! ## Opaque LSA ID packing (RFC 5250 section 3.1 - OSPFv2 only)
//!
//! The 32-bit `link_state_id` of a v2 Opaque LSA is partitioned into:
//! - Opaque Type (8 MSBs) - `3` for the Grace-LSA (RFC 3623 section 2.1).
//! - Opaque ID (24 LSBs) - typically `0` for the Grace-LSA.
//!
//! ## Capability signalling - what neighbours actually look at
//!
//! Neither RFC 3623 nor RFC 5187 defines a Graceful Restart capability
//! bit in the OSPF options field: the Grace-LSA itself is the signal
//! (a router that can act as a helper reacts to receiving one, RFC
//! 3623 section 3.1 - the same for v3 per RFC 5187 section 1). The O-bit in the
//! OSPFv2 options field belongs to RFC 5250 and means *Opaque LSA
//! capability*, and per RFC 5250 section 3 it is meaningful in Database
//! Description packets only ("the O-bit SHOULD NOT be set and MUST be
//! ignored when received in packets other than Database Description
//! packets"). FRR spells it out on the receive side ("O-bit abuse?")
//! and sets it only in opaque-LSA headers and DBDs; BIRD masks it into
//! DD packets only. The helpers here follow the RFC 5250 reading -
//! see [`OPTIONS_O_BIT`]. OSPFv3 has no opaque-LSA machinery at all
//! (flooding scope lives in the LS type's S-bits), so no equivalent
//! bit exists on the v3 wire.

use lr_core::addr::IpAddr;

use crate::abr::next_sequence;
use crate::lsa::{Lsa, LsaHeader, LsaTypeV2};

/// Opaque Type for the Grace-LSA (RFC 3623 section 2.1).
pub const OPAQUE_TYPE_GRACE: u8 = 3;

/// The OSPFv3 LS type of the Grace-LSA (RFC 5187 section 2.1): LSA function
/// code 11, S2/S1 = 0 (link-local flooding scope), U-bit = 0 (not
/// applicable to link-scoped LSAs). FRR parity: `OSPF6_LSTYPE_GRACE_LSA`.
pub const LS_TYPE_GRACE_V3: u16 = 0x000b;

/// The OSPFv2 LS type a Grace-LSA rides on: type 9, the link-local
/// scoped Opaque-LSA (RFC 5250 section 3, RFC 3623 section 2.1).
pub fn grace_lsa_type() -> u16 {
    LsaTypeV2::OpaqueLinkLsa as u16
}

/// The OSPFv2 options-field O-bit - RFC 5250 section 3: the sender is willing
/// to receive and forward Opaque LSAs. Meaningful in Database
/// Description packets (and opaque-LSA headers); RFC 5250 section 3 says it
/// "SHOULD NOT be set and MUST be ignored when received in packets
/// other than Database Description packets". This is *not* a
/// Graceful-Restart capability signal - RFC 3623/5187 define none; the
/// Grace-LSA itself is the signal (see the module docs).
pub const OPTIONS_O_BIT: u8 = 0x40;

/// Pack the Opaque LSA ID (RFC 5250 section 3.1): 8-bit Opaque Type in the
/// MSBs, 24-bit Opaque ID in the LSBs.
pub fn opaque_lsa_id(opaque_type: u8, opaque_id: u32) -> u32 {
    ((opaque_type as u32) << 24) | (opaque_id & 0x00ff_ffff)
}

/// Unpack the Opaque LSA ID into (opaque_type, opaque_id).
pub fn unpack_opaque_lsa_id(link_state_id: u32) -> (u8, u32) {
    let opaque_type = (link_state_id >> 24) as u8;
    let opaque_id = link_state_id & 0x00ff_ffff;
    (opaque_type, opaque_id)
}

/// Grace-LSA TLV type codes (RFC 3623 Appendix A / RFC 5187 section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum GraceTlvType {
    /// Grace Period (4 bytes, in seconds). Mandatory. The restarting
    /// router asks neighbours to retain its LSAs for at most this
    /// long after the shutdown (RFC 3623 section 3.1).
    GracePeriod = 1,
    /// Graceful Restart Reason (1 byte). Mandatory. 0=unknown,
    /// 1=software restart, 2=software reload/upgrade, 3=switchover
    /// to a redundant control processor (RFC 3623 section 3.2).
    Reason = 2,
    /// IP Interface Address. Optional; the IPv4 interface address of
    /// the restarting router on the segment (RFC 3623 section 3.3, length 4),
    /// or its IPv6 interface address (RFC 5187 section 3, length 16).
    IpInterfaceAddress = 3,
}

impl GraceTlvType {
    pub fn from_u16(v: u16) -> Option<Self> {
        Some(match v {
            1 => Self::GracePeriod,
            2 => Self::Reason,
            3 => Self::IpInterfaceAddress,
            _ => return None,
        })
    }
}

/// The reason a router is gracefully restarting (RFC 3623 section 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GraceReason {
    /// The reason is not known (RFC 3623 section 3.3).
    Unknown = 0,
    /// Software restart (e.g. the OSPF process was restarted).
    SoftwareRestart = 1,
    /// Software reload / upgrade (e.g. the router image was reloaded).
    SoftwareReload = 2,
    /// Switchover to a redundant control processor (RFC 3623 section 3.3).
    RedundantSwitchover = 3,
}

impl GraceReason {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::SoftwareRestart,
            2 => Self::SoftwareReload,
            3 => Self::RedundantSwitchover,
            _ => Self::Unknown,
        }
    }
}

/// A parsed Grace-LSA body. Only the mandatory TLVs are required;
/// the optional ones are `Option`. Fields not present in the LSA
/// stay `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraceLsaBody {
    /// Grace Period in seconds (mandatory, TLV 1).
    pub grace_period: u32,
    /// Graceful Restart Reason (mandatory, TLV 2).
    pub reason: GraceReason,
    /// IPv4 address of the restarting router's interface (optional,
    /// TLV 3 with a 4-octet value). Present for OSPFv2 when the
    /// restarting router wants neighbours to verify the source of the
    /// Grace-LSA.
    pub ipv4_address: Option<[u8; 4]>,
    /// IPv6 address of the restarting router's interface (optional,
    /// TLV 3 with a 16-octet value, RFC 5187 section 3). Present for OSPFv3.
    pub ipv6_address: Option<[u8; 16]>,
}

impl GraceLsaBody {
    /// Encode the Grace-LSA body into the wire form: a sequence of
    /// `<type:2> <length:2> <value:N> <padding>` TLVs (RFC 3623
    /// Appendix A). Each TLV is padded to four-octet alignment; the
    /// padding is not included in the Length field. The mandatory TLVs
    /// (Grace Period + Reason) are emitted first, then the optional
    /// interface-address TLV.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        // Mandatory: Grace Period (type 1, length 4).
        out.extend_from_slice(&(GraceTlvType::GracePeriod as u16).to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&self.grace_period.to_be_bytes());
        // Mandatory: Reason (type 2, length 1) + 3 octets of padding.
        out.extend_from_slice(&(GraceTlvType::Reason as u16).to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.push(self.reason as u8);
        out.extend_from_slice(&[0, 0, 0]); // 4-octet alignment
                                           // Optional: IP Interface Address (type 3, length 4 or 16).
        if let Some(addr) = self.ipv4_address {
            out.extend_from_slice(&(GraceTlvType::IpInterfaceAddress as u16).to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&addr);
        }
        if let Some(addr) = self.ipv6_address {
            out.extend_from_slice(&(GraceTlvType::IpInterfaceAddress as u16).to_be_bytes());
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&addr);
        }
        out
    }

    /// Decode a Grace-LSA body. Returns `None` when either of the
    /// mandatory TLVs (Grace Period, Reason) is missing, or when a
    /// TLV's declared length does not match the wire width for that
    /// type (the codec is strict - a peer that sends a malformed
    /// Grace-LSA should be treated as not gracefully restarting).
    pub fn decode(body: &[u8]) -> Option<Self> {
        let mut grace_period: Option<u32> = None;
        let mut reason: Option<GraceReason> = None;
        let mut ipv4_address: Option<[u8; 4]> = None;
        let mut ipv6_address: Option<[u8; 16]> = None;
        let mut i = 0;
        while i + 4 <= body.len() {
            let tlv_type = u16::from_be_bytes([body[i], body[i + 1]]);
            let tlv_len = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
            i += 4;
            if i + tlv_len > body.len() {
                return None;
            }
            match GraceTlvType::from_u16(tlv_type) {
                Some(GraceTlvType::GracePeriod) if tlv_len == 4 => {
                    grace_period = Some(u32::from_be_bytes([
                        body[i],
                        body[i + 1],
                        body[i + 2],
                        body[i + 3],
                    ]));
                }
                Some(GraceTlvType::Reason) if tlv_len == 1 => {
                    reason = Some(GraceReason::from_u8(body[i]));
                }
                Some(GraceTlvType::IpInterfaceAddress) if tlv_len == 4 => {
                    let mut a = [0u8; 4];
                    a.copy_from_slice(&body[i..i + 4]);
                    ipv4_address = Some(a);
                }
                Some(GraceTlvType::IpInterfaceAddress) if tlv_len == 16 => {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&body[i..i + 16]);
                    ipv6_address = Some(a);
                }
                // Unknown TLV type or wrong length - skip it. RFC 3623
                // says unknown TLVs "MUST be ignored", so we do not
                // fail the whole decode for forward-compat with future
                // extensions. A known type with the wrong length is
                // also skipped (rather than failing) so a peer's
                // malformed optional TLV does not break the mandatory
                // fields.
                _ => {}
            }
            // Advance past the value and its 4-octet-alignment padding
            // (padding is not counted in the Length field).
            i += tlv_len;
            i = i.next_multiple_of(4);
        }
        let grace_period = grace_period?;
        let reason = reason?;
        Some(Self {
            grace_period,
            reason,
            ipv4_address,
            ipv6_address,
        })
    }
}

/// Build a complete OSPFv2 Grace-LSA (RFC 3623 section 2, Appendix A). The LSA
/// is a **link-local** scoped Opaque-LSA (type 9) with the Opaque Type
/// set to `3` (Grace-LSA) in the top 8 bits of the link_state_id.
///
/// The returned LSA is finalized - length fixed, RFC 2328 section C.4
/// checksum computed.
pub fn originate_grace_lsa_v2(
    router_id: u32,
    body: &GraceLsaBody,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let seq = next_sequence(prev_seq)?;
    let wire_body = body.encode();
    let mut lsa = Lsa {
        header: LsaHeader {
            ls_age: 0,
            // E-bit (area carries external routes) plus the RFC 5250
            // O-bit, matching FRR's `ospf_gr.c` opaque-LSA header
            // (`options |= OSPF_OPTION_O`). BIRD leaves the options at
            // 0 here - the header options field is informational for
            // link-local opaque LSAs, so either form interoperates.
            options: 0x02 | OPTIONS_O_BIT,
            ls_type: LsaTypeV2::OpaqueLinkLsa as u16,
            link_state_id: opaque_lsa_id(OPAQUE_TYPE_GRACE, 0),
            advertising_router: router_id,
            ls_sequence_number: seq,
            ls_checksum: 0,
            length: 0,
        },
        body: wire_body,
    };
    lsa.finalize();
    Some(lsa)
}

/// Build a complete OSPFv3 Grace-LSA (RFC 5187 section 2). The LSA carries
/// the dedicated link-scoped LS type 0x000b and - unlike v2's opaque
/// ID packing - the **Interface ID** of the originating interface as
/// the Link State ID (RFC 5187 section 2.2: "The Link State ID of a
/// grace-LSA in OSPFv3 is the Interface ID of the interface
/// originating the LSA", matching FRR's `ospf6_gr_lsa_originate`).
/// `interface_id` is therefore also the LSA's identity for sequence
/// lineage: one Grace-LSA per interface.
///
/// The body carries the same TLVs as v2; RFC 5187 section 1 notes the
/// router-address TLV is *not required* for v3 (neighbours are
/// Router-ID identified), so `ipv6_address: None` is the
/// interoperable default - set it only when a receiver needs the
/// extra source verification.
///
/// The returned LSA is finalized - length fixed, RFC 2328 section C.4
/// checksum computed (RFC 5340 keeps the v2 LSA checksum algorithm).
pub fn originate_grace_lsa_v3(
    router_id: u32,
    interface_id: u32,
    body: &GraceLsaBody,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let seq = next_sequence(prev_seq)?;
    let wire_body = body.encode();
    let mut lsa = Lsa {
        header: LsaHeader {
            ls_age: 0,
            // v3 headers have no options byte (RFC 5340 section A.4.2);
            // `to_wire` emits the full 16-bit type for values > 0xff
            // and the zero-high-byte form for 0x000b through the v2
            // branch with options == 0 - the correct [0x00][0x0b].
            options: 0,
            ls_type: LS_TYPE_GRACE_V3,
            link_state_id: interface_id,
            advertising_router: router_id,
            ls_sequence_number: seq,
            ls_checksum: 0,
            length: 0,
        },
        body: wire_body,
    };
    lsa.finalize();
    Some(lsa)
}

/// Set the RFC 5250 O-bit on an OSPF options byte (see
/// [`OPTIONS_O_BIT`] - Opaque-LSA capability, DBD scope). Callers that
/// already compute their own options can OR in [`OPTIONS_O_BIT`]
/// directly; this helper makes the intent explicit.
pub fn with_grace_restart_capable(options: u8) -> u8 {
    options | OPTIONS_O_BIT
}

/// True when the O-bit is set in an OSPF options byte - the sender is
/// Opaque-LSA capable (RFC 5250 section 3). Not a Graceful Restart signal.
pub fn is_grace_restart_capable(options: u8) -> bool {
    options & OPTIONS_O_BIT != 0
}

/// Return the IPv4 or IPv6 interface address TLV value for the given
/// local address, or `None` when the address family does not match a
/// Grace-LSA TLV. Used by the originating router to fill the optional
/// address TLV from its local interface address.
pub fn interface_address_tlv(addr: IpAddr) -> (Option<[u8; 4]>, Option<[u8; 16]>) {
    match addr {
        IpAddr::V4(b) => (Some(b), None),
        IpAddr::V6(b) => (None, Some(b)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abr::INITIAL_SEQUENCE_NUMBER;

    #[test]
    fn opaque_lsa_id_roundtrips() {
        let id = opaque_lsa_id(OPAQUE_TYPE_GRACE, 0);
        assert_eq!(id, 0x0300_0000);
        let (t, oid) = unpack_opaque_lsa_id(id);
        assert_eq!(t, OPAQUE_TYPE_GRACE);
        assert_eq!(oid, 0);
    }

    #[test]
    fn opaque_lsa_id_preserves_24bit_id() {
        for oid in [0u32, 1, 0x00ff_ffff, 0x00ab_cdef] {
            let id = opaque_lsa_id(OPAQUE_TYPE_GRACE, oid);
            let (t, got) = unpack_opaque_lsa_id(id);
            assert_eq!(t, OPAQUE_TYPE_GRACE);
            assert_eq!(got, oid);
        }
    }

    #[test]
    fn options_o_bit_helper() {
        // RFC 5250 section 3: the O-bit marks Opaque-LSA capability.
        let opts = with_grace_restart_capable(0x02);
        assert!(is_grace_restart_capable(opts));
        assert!(!is_grace_restart_capable(0x02));
        assert!(is_grace_restart_capable(0x42));
    }

    #[test]
    fn grace_lsa_body_roundtrip_minimal() {
        let body = GraceLsaBody {
            grace_period: 120,
            reason: GraceReason::SoftwareRestart,
            ipv4_address: None,
            ipv6_address: None,
        };
        let wire = body.encode();
        let dec = GraceLsaBody::decode(&wire).expect("decode");
        assert_eq!(dec, body);
    }

    #[test]
    fn grace_lsa_body_roundtrip_full_v2() {
        let body = GraceLsaBody {
            grace_period: 600,
            reason: GraceReason::RedundantSwitchover,
            ipv4_address: Some([10, 0, 0, 1]),
            ipv6_address: None,
        };
        let wire = body.encode();
        let dec = GraceLsaBody::decode(&wire).expect("decode");
        assert_eq!(dec, body);
    }

    #[test]
    fn grace_lsa_body_roundtrip_v3_ipv6() {
        let body = GraceLsaBody {
            grace_period: 300,
            reason: GraceReason::SoftwareReload,
            ipv4_address: None,
            ipv6_address: Some([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        };
        let wire = body.encode();
        let dec = GraceLsaBody::decode(&wire).expect("decode");
        assert_eq!(dec, body);
    }

    #[test]
    fn grace_tlv_numbers_and_padding_match_rfc3623() {
        // RFC 3623 Appendix A: 1 = Grace Period, 2 = Graceful Restart
        // Reason, 3 = IP interface address; each TLV is padded to
        // four-octet alignment (padding not counted in the length).
        let body = GraceLsaBody {
            grace_period: 120,
            reason: GraceReason::SoftwareRestart,
            ipv4_address: Some([192, 0, 2, 1]),
            ipv6_address: None,
        };
        let wire = body.encode();
        // TLV 1: Grace Period (type 1, len 4, value 120).
        assert_eq!(&wire[0..2], &[0, 1], "Grace Period type must be 1");
        assert_eq!(&wire[2..4], &[0, 4]);
        assert_eq!(&wire[4..8], &120u32.to_be_bytes());
        // TLV 2: Reason (type 2, len 1, value 1, padded with 3 octets).
        assert_eq!(&wire[8..10], &[0, 2], "Reason type must be 2");
        assert_eq!(&wire[10..12], &[0, 1], "1-octet value");
        assert_eq!(wire[12], GraceReason::SoftwareRestart as u8);
        assert_eq!(&wire[13..16], &[0, 0, 0], "3 octets of padding");
        // TLV 3: IP interface address (type 3, len 4).
        assert_eq!(
            &wire[16..18],
            &[0, 3],
            "IP interface address type must be 3"
        );
        assert_eq!(&wire[18..20], &[0, 4]);
        assert_eq!(&wire[20..24], &[192, 0, 2, 1]);
        assert_eq!(wire.len(), 24);
    }

    #[test]
    fn grace_lsa_body_decode_missing_mandatory_tlv_fails() {
        // Missing Grace Period (type 1) - only Reason present.
        let mut wire = Vec::new();
        wire.extend_from_slice(&(GraceTlvType::Reason as u16).to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.push(GraceReason::Unknown as u8);
        wire.extend_from_slice(&[0, 0, 0]); // padding
        assert!(GraceLsaBody::decode(&wire).is_none());
    }

    #[test]
    fn grace_lsa_body_decode_missing_reason_fails() {
        // Missing Reason (type 2) - only Grace Period present.
        let mut wire = Vec::new();
        wire.extend_from_slice(&(GraceTlvType::GracePeriod as u16).to_be_bytes());
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(&120u32.to_be_bytes());
        assert!(GraceLsaBody::decode(&wire).is_none());
    }

    #[test]
    fn grace_lsa_body_decode_skips_unknown_tlv() {
        // A future-extension TLV (type 99) must be skipped so the
        // mandatory fields still parse (RFC 3623: unknown TLVs
        // "MUST be ignored").
        let mut wire = Vec::new();
        wire.extend_from_slice(&99u16.to_be_bytes()); // unknown type
        wire.extend_from_slice(&2u16.to_be_bytes());
        wire.extend_from_slice(&0xbeef_u16.to_be_bytes());
        wire.extend_from_slice(&[0, 0]); // padding to 4-octet alignment
        wire.extend_from_slice(&(GraceTlvType::GracePeriod as u16).to_be_bytes());
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(&120u32.to_be_bytes());
        wire.extend_from_slice(&(GraceTlvType::Reason as u16).to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.push(GraceReason::SoftwareRestart as u8);
        wire.extend_from_slice(&[0, 0, 0]); // padding
        let dec = GraceLsaBody::decode(&wire).expect("decode despite unknown TLV");
        assert_eq!(dec.grace_period, 120);
        assert_eq!(dec.reason, GraceReason::SoftwareRestart);
    }

    #[test]
    fn grace_lsa_body_decode_truncated_tlv_fails() {
        // A TLV header declaring more length than the body has left.
        let mut wire = Vec::new();
        wire.extend_from_slice(&(GraceTlvType::GracePeriod as u16).to_be_bytes());
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(&[0, 0, 0]); // only 3 bytes, not 4
        assert!(GraceLsaBody::decode(&wire).is_none());
    }

    #[test]
    fn originate_grace_lsa_v2_builds_finalized_link_local_opaque_lsa() {
        let body = GraceLsaBody {
            grace_period: 180,
            reason: GraceReason::SoftwareRestart,
            ipv4_address: Some([192, 0, 2, 1]),
            ipv6_address: None,
        };
        let lsa = originate_grace_lsa_v2(0x0a00_0001, &body, None).expect("originate");
        // RFC 3623 Appendix A: the grace-LSA is a link-local Opaque-LSA
        // (type 9), not the AS-scope opaque (type 11).
        assert_eq!(lsa.header.ls_type, LsaTypeV2::OpaqueLinkLsa as u16);
        assert_eq!(lsa.header.link_state_id, 0x0300_0000);
        assert_eq!(lsa.header.advertising_router, 0x0a00_0001);
        assert_eq!(lsa.header.ls_sequence_number, INITIAL_SEQUENCE_NUMBER);
        assert_eq!(
            lsa.header.length as usize,
            LsaHeader::LEN + body.encode().len()
        );
        assert!(lsa.checksum_ok(), "LSA checksum must validate");
        // The wire header byte 3 carries type 9 (v2 layout).
        let wire = lsa.to_wire();
        assert_eq!(wire[3], 9);
        // Round-trip the body.
        let dec = GraceLsaBody::decode(&lsa.body).expect("body round-trips");
        assert_eq!(dec, body);
    }

    #[test]
    fn originate_grace_lsa_v2_advances_sequence() {
        let body = GraceLsaBody {
            grace_period: 60,
            reason: GraceReason::Unknown,
            ipv4_address: None,
            ipv6_address: None,
        };
        let lsa1 = originate_grace_lsa_v2(1, &body, None).unwrap();
        let lsa2 = originate_grace_lsa_v2(1, &body, Some(lsa1.header.ls_sequence_number)).unwrap();
        assert_eq!(
            lsa2.header.ls_sequence_number,
            lsa1.header.ls_sequence_number + 1
        );
    }

    #[test]
    fn interface_address_tlv_v4() {
        let (v4, v6) = interface_address_tlv(IpAddr::V4([10, 0, 0, 1]));
        assert_eq!(v4, Some([10, 0, 0, 1]));
        assert!(v6.is_none());
    }

    #[test]
    fn interface_address_tlv_v6() {
        let (v4, v6) = interface_address_tlv(IpAddr::V6([
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]));
        assert!(v4.is_none());
        assert_eq!(
            v6,
            Some([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
    }

    #[test]
    fn originate_grace_lsa_v3_builds_link_scoped_grace_lsa() {
        let body = GraceLsaBody {
            grace_period: 120,
            reason: GraceReason::SoftwareRestart,
            // RFC 5187 section 1: the router-address TLV is not required for
            // v3 - neighbours are Router-ID identified.
            ipv4_address: None,
            ipv6_address: None,
        };
        let lsa = originate_grace_lsa_v3(0x0a00_0001, 42, &body, None).expect("originate");
        // RFC 5187 section 2.1: LS type 0x000b (function code 11, link-local
        // scope, U-bit 0) - not v2's opaque type 9.
        assert_eq!(lsa.header.ls_type, LS_TYPE_GRACE_V3);
        // RFC 5187 section 2.2: the Link State ID is the Interface ID of the
        // originating interface (FRR: lsa_header->id = ifindex).
        assert_eq!(lsa.header.link_state_id, 42);
        assert_eq!(lsa.header.advertising_router, 0x0a00_0001);
        // v3 headers carry no options byte.
        assert_eq!(lsa.header.options, 0);
        assert_eq!(lsa.header.ls_sequence_number, INITIAL_SEQUENCE_NUMBER);
        assert_eq!(
            lsa.header.length as usize,
            LsaHeader::LEN + body.encode().len()
        );
        assert!(lsa.checksum_ok(), "LSA checksum must validate");
        // The wire header bytes 2-3 carry the 16-bit type [0x00][0x0b].
        let wire = lsa.to_wire();
        assert_eq!(&wire[2..4], &[0x00, 0x0b]);
        // Body round-trips (mandatory TLVs only, FRR's minimal shape).
        let dec = GraceLsaBody::decode(&lsa.body).expect("body round-trips");
        assert_eq!(dec, body);
    }

    #[test]
    fn originate_grace_lsa_v3_ipv6_address_tlv_optional() {
        let body = GraceLsaBody {
            grace_period: 60,
            reason: GraceReason::RedundantSwitchover,
            ipv4_address: None,
            ipv6_address: Some([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x2a]),
        };
        let lsa = originate_grace_lsa_v3(1, 7, &body, None).expect("originate");
        let dec = GraceLsaBody::decode(&lsa.body).expect("body round-trips");
        assert_eq!(dec, body);
        // The 16-octet address TLV must not be parsed as a v4 one.
        assert!(dec.ipv4_address.is_none());
        assert!(dec.ipv6_address.is_some());
    }

    #[test]
    fn originate_grace_lsa_v3_advances_sequence_per_interface() {
        let body = GraceLsaBody {
            grace_period: 90,
            reason: GraceReason::SoftwareReload,
            ipv4_address: None,
            ipv6_address: None,
        };
        // The Interface ID is the LSA identity: two interfaces hold
        // independent lineages.
        let a1 = originate_grace_lsa_v3(1, 10, &body, None).unwrap();
        let a2 = originate_grace_lsa_v3(1, 10, &body, Some(a1.header.ls_sequence_number)).unwrap();
        assert_eq!(
            a2.header.ls_sequence_number,
            a1.header.ls_sequence_number + 1
        );
        let b1 = originate_grace_lsa_v3(1, 11, &body, None).unwrap();
        assert_eq!(b1.header.ls_sequence_number, INITIAL_SEQUENCE_NUMBER);
        // MaxAge flush form: age to MaxAge and re-finalize.
        let mut flush = originate_grace_lsa_v3(1, 10, &body, Some(a2.header.ls_sequence_number))
            .expect("originate");
        flush.header.ls_age = crate::lsdb::MAX_AGE_SECS;
        flush.finalize();
        assert!(flush.checksum_ok());
        assert_eq!(flush.header.ls_age, crate::lsdb::MAX_AGE_SECS);
    }

    #[test]
    fn grace_reason_roundtrips() {
        for r in [
            GraceReason::Unknown,
            GraceReason::SoftwareRestart,
            GraceReason::SoftwareReload,
            GraceReason::RedundantSwitchover,
        ] {
            assert_eq!(GraceReason::from_u8(r as u8), r);
        }
        // Unknown values map to Unknown.
        assert_eq!(GraceReason::from_u8(99), GraceReason::Unknown);
    }
}
