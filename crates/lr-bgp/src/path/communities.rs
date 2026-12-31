//! Standard (RFC 1997), Extended (RFC 4360/7153) and Large (RFC 8092)
//! communities.
//!
//! Standard community: 4 bytes, hi 2 = AS, lo 2 = value.
//! Extended: 8 bytes, kind:subtype plus a six-byte value whose layout
//! depends on the kind byte (RFC 4360 sections 3.1-3.3, RFC 5668 section 2).
//! Large: 12 bytes, global_admin:local_part1:local_part2.
//!
//! Well-known community aliases (RFC 8326 section 4): the
//! `GRACEFUL_SHUTDOWN` community standardised in RFC 8326 has wire
//! value `0xFFFF:0000`. The same wire value was called
//! `PLANNED_SHUTDOWN` in earlier drafts (draft-ietf-idr-shutdown);
//! both names are kept as aliases so config files that use either
//! name work without surprises.

use core::fmt;

/// BGP standard community.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Community(pub u32);

impl Community {
    pub const NO_EXPORT: Self = Self(0xffff_ff01);
    pub const NO_ADVERTISE: Self = Self(0xffff_ff02);
    pub const NO_EXPORT_SUBCONFED: Self = Self(0xffff_ff03);
    pub const NOPEER: Self = Self(0xffff_ff04);
    /// RFC 8326 section 4 `GRACEFUL_SHUTDOWN` (`0xFFFF:0000`).
    ///
    /// Carried on a route to signal that the advertising speaker is
    /// in the process of shutting down the session. Receivers SHOULD
    /// treat the route as least-preferred (e.g. set LOCAL_PREF to
    /// zero locally) so transit traffic shifts to alternative paths
    /// before the session actually goes down. Senders SHOULD also set
    /// LOCAL_PREF to zero on the export copy so the signal is visible
    /// to downstream peers. The export hook that does this lives in
    /// `lr_policy::hooks::GracefulShutdownExportHook`.
    pub const GRACEFUL_SHUTDOWN: Self = Self(0xffff_0000);
    /// Legacy alias for [`Self::GRACEFUL_SHUTDOWN`]. Pre-RFC-8326
    /// drafts named this community `PLANNED_SHUTDOWN`; the wire value
    /// is unchanged.
    pub const PLANNED_SHUTDOWN: Self = Self(0xffff_0000);
    /// RFC 9494 section 3.2: marks a long-lived stale route (least preferred).
    pub const LLGR_STALE: Self = Self(0xffff_0006);
    /// RFC 9494 section 3.3: opts a route out of long-lived graceful restart.
    pub const NO_LLGR: Self = Self(0xffff_0007);

    pub fn new(asn: u16, value: u16) -> Self {
        Self(((asn as u32) << 16) | value as u32)
    }

    pub fn from_u32(v: u32) -> Self {
        Self(v)
    }

    pub fn as_u32(self) -> u32 {
        self.0
    }

    pub fn kind(self) -> CommunityKind {
        if self.0 == Self::NO_EXPORT.0 {
            CommunityKind::NoExport
        } else if self.0 == Self::NO_ADVERTISE.0 {
            CommunityKind::NoAdvertise
        } else if self.0 == Self::NO_EXPORT_SUBCONFED.0 {
            CommunityKind::NoExportSubconfed
        } else if self.0 == Self::NOPEER.0 {
            CommunityKind::NoPeer
        } else if self.0 == Self::GRACEFUL_SHUTDOWN.0 {
            CommunityKind::GracefulShutdown
        } else if self.0 == Self::LLGR_STALE.0 {
            CommunityKind::LlgrStale
        } else if self.0 == Self::NO_LLGR.0 {
            CommunityKind::NoLlgr
        } else {
            CommunityKind::Custom
        }
    }

    pub fn decode_set(b: &[u8]) -> Vec<Self> {
        let mut out = Vec::with_capacity(b.len() / 4);
        for chunk in b.as_chunks::<4>().0 {
            let v = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            out.push(Self(v));
        }
        out
    }

    pub fn encode_set(set: &[Self]) -> Vec<u8> {
        let mut out = Vec::with_capacity(set.len() * 4);
        for c in set {
            out.extend_from_slice(&c.0.to_be_bytes());
        }
        out
    }
}

impl fmt::Display for Community {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind() {
            CommunityKind::NoExport => f.write_str("no-export"),
            CommunityKind::NoAdvertise => f.write_str("no-advertise"),
            CommunityKind::NoExportSubconfed => f.write_str("no-export-subconfed"),
            CommunityKind::NoPeer => f.write_str("no-peer"),
            CommunityKind::GracefulShutdown => f.write_str("graceful-shutdown"),
            CommunityKind::LlgrStale => f.write_str("llgr-stale"),
            CommunityKind::NoLlgr => f.write_str("no-llgr"),
            CommunityKind::Custom => {
                let asn = (self.0 >> 16) as u16;
                let val = (self.0 & 0xffff) as u16;
                write!(f, "{}:{}", asn, val)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommunityKind {
    NoExport,
    NoAdvertise,
    NoExportSubconfed,
    NoPeer,
    /// RFC 8326 section 4 `GRACEFUL_SHUTDOWN` (`0xFFFF:0000`).
    ///
    /// Honoured by `lr_policy::hooks::GracefulShutdownExportHook` on
    /// the send side (set LOCAL_PREF to zero so receivers prefer
    /// alternatives) and by the import path on the receive side
    /// (treat as least-preferred during best-path selection).
    GracefulShutdown,
    /// RFC 9494 section 3.2 `LLGR_STALE` (0xFFFF0006).
    LlgrStale,
    /// RFC 9494 section 3.3 `NO_LLGR` (0xFFFF0007).
    NoLlgr,
    Custom,
}

/// BGP extended community (RFC 4360, RFC 7153). 8 bytes on the
/// wire: a kind byte, a subtype byte and a six-byte value whose
/// layout depends on the kind byte's specific form:
///
/// - two-octet AS specific (`0x00`/`0x40`): 2-byte AS + 4-byte local
///   (RFC 4360 section 3.1)
/// - IPv4-address specific (`0x01`/`0x41`): 4-byte IPv4 + 2-byte
///   local (RFC 4360 section 3.2)
/// - four-octet AS specific (`0x02`/`0x42`): 4-byte AS + 2-byte
///   local (RFC 5668 section 2)
/// - opaque (`0x03`/`0x43` and every other kind byte): 6 opaque
///   bytes (RFC 4360 section 3.3, RFC 7153 section 2)
///
/// Bit 6 of the kind byte (`0x40`) carries the transitivity (RFC
/// 4360 sections 3.1-3.3 pair each form's transitive and non-transitive
/// spelling; FRR's `ECOMMUNITY_FLAG_NON_TRANSITIVE`, BIRD's
/// `EC_TBIT`): 0 transitive, 1 non-transitive.
///
/// The value octets are stored raw, in wire order, so equality,
/// hashing and ordering are wire-exact - the property BIRD's u64
/// `ec` representation guarantees with `ec_get`/`ec_set_contains`.
/// Use [`ExtendedCommunity::form`] to read the interpreted fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExtendedCommunity {
    /// Kind (high) byte of the type field. Bit 6 (`0x40`) is the
    /// non-transitive flag; the low bits select the value form.
    pub kind: u8,
    /// Sub-type (low) byte of the type field.
    pub subtype: u8,
    /// The six value octets, wire order. Interpret with
    /// [`ExtendedCommunity::form`].
    pub value: [u8; 6],
}

/// The interpreted layout of an [`ExtendedCommunity`]'s six value
/// octets, selected by the kind byte (RFC 4360 section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExtendedCommunityForm {
    /// Two-octet AS specific (`0x00`/`0x40`, RFC 4360 section 3.1):
    /// `asn` occupies the first two octets, `local` the last four.
    TwoOctetAs { asn: u16, local: u32 },
    /// IPv4-address specific (`0x01`/`0x41`, RFC 4360 section 3.2):
    /// `addr` occupies the first four octets, `local` the last two.
    Ipv4 { addr: [u8; 4], local: u16 },
    /// Four-octet AS specific (`0x02`/`0x42`, RFC 5668 section 2):
    /// `asn` occupies the first four octets, `local` the last two.
    FourOctetAs { asn: u32, local: u16 },
    /// Opaque (`0x03`/`0x43` and any other kind byte, RFC 4360
    /// section 3.3): all six octets are the value.
    Opaque([u8; 6]),
}

/// BGP Large Community (RFC 8092 section 2). 12 bytes wire format:
/// `global_admin:local_data1:local_data2`, each a 4-octet field, so
/// 4-byte ASNs fit without AS_TRANS shenanigans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LargeCommunity {
    /// Global administrator - typically the 4-octet AS that defined
    /// the community.
    pub global_admin: u32,
    pub local_data1: u32,
    pub local_data2: u32,
}

impl LargeCommunity {
    pub const fn new(global_admin: u32, local_data1: u32, local_data2: u32) -> Self {
        Self {
            global_admin,
            local_data1,
            local_data2,
        }
    }

    /// Decode a whole LARGE_COMMUNITIES attribute value. Trailing
    /// partial records (len % 12 != 0) are ignored, mirroring the
    /// tolerant decode of the other community attributes.
    pub fn decode_set(b: &[u8]) -> Vec<Self> {
        let mut out = Vec::with_capacity(b.len() / 12);
        for chunk in b.as_chunks::<12>().0 {
            out.push(Self {
                global_admin: u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                local_data1: u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
                local_data2: u32::from_be_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]),
            });
        }
        out
    }

    pub fn encode_set(set: &[Self]) -> Vec<u8> {
        let mut out = Vec::with_capacity(set.len() * 12);
        for c in set {
            out.extend_from_slice(&c.global_admin.to_be_bytes());
            out.extend_from_slice(&c.local_data1.to_be_bytes());
            out.extend_from_slice(&c.local_data2.to_be_bytes());
        }
        out
    }
}

impl fmt::Display for LargeCommunity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.global_admin, self.local_data1, self.local_data2
        )
    }
}

impl ExtendedCommunity {
    /// Two-octet-AS-specific form (RFC 4360 section 3.1): a 2-byte AS in
    /// the global-administrator sub-field and a 4-byte local
    /// administrator. Pass the transitive `0x00` or the
    /// non-transitive `0x40` as `kind`.
    pub const fn two_octet_as(kind: u8, subtype: u8, asn: u16, local: u32) -> Self {
        let a = asn.to_be_bytes();
        let l = local.to_be_bytes();
        Self {
            kind,
            subtype,
            value: [a[0], a[1], l[0], l[1], l[2], l[3]],
        }
    }

    /// IPv4-address-specific form (RFC 4360 section 3.2): a 4-byte IPv4
    /// address in the global-administrator sub-field and a 2-byte
    /// local administrator. Pass the transitive `0x01` or the
    /// non-transitive `0x41` as `kind`.
    pub const fn ipv4(kind: u8, subtype: u8, addr: [u8; 4], local: u16) -> Self {
        let l = local.to_be_bytes();
        Self {
            kind,
            subtype,
            value: [addr[0], addr[1], addr[2], addr[3], l[0], l[1]],
        }
    }

    /// Four-octet-AS-specific form (RFC 5668 section 2): a 4-byte AS in the
    /// global-administrator sub-field and a 2-byte local
    /// administrator. Pass the transitive `0x02` or the
    /// non-transitive `0x42` as `kind`.
    pub const fn four_octet_as(kind: u8, subtype: u8, asn: u32, local: u16) -> Self {
        let a = asn.to_be_bytes();
        let l = local.to_be_bytes();
        Self {
            kind,
            subtype,
            value: [a[0], a[1], a[2], a[3], l[0], l[1]],
        }
    }

    /// Opaque form (RFC 4360 section 3.3): all six value octets are opaque.
    /// Every kind byte that is not `0x00`-`0x03`/`0x40`-`0x43` is
    /// treated as opaque too (RFC 7153 section 4.2), so this constructor
    /// accepts any kind.
    pub const fn opaque(kind: u8, subtype: u8, value: [u8; 6]) -> Self {
        Self {
            kind,
            subtype,
            value,
        }
    }

    /// The interpreted layout of the six value octets, selected by
    /// the kind byte (RFC 4360 section 2). Bit 6 (the transitivity flag)
    /// selects between the transitive and non-transitive spelling
    /// of the same form; every kind byte outside the four
    /// structured forms reads back as opaque.
    pub const fn form(&self) -> ExtendedCommunityForm {
        match self.kind & !0x40 {
            0x00 => ExtendedCommunityForm::TwoOctetAs {
                asn: u16::from_be_bytes([self.value[0], self.value[1]]),
                local: u32::from_be_bytes([
                    self.value[2],
                    self.value[3],
                    self.value[4],
                    self.value[5],
                ]),
            },
            0x01 => ExtendedCommunityForm::Ipv4 {
                addr: [self.value[0], self.value[1], self.value[2], self.value[3]],
                local: u16::from_be_bytes([self.value[4], self.value[5]]),
            },
            0x02 => ExtendedCommunityForm::FourOctetAs {
                asn: u32::from_be_bytes([
                    self.value[0],
                    self.value[1],
                    self.value[2],
                    self.value[3],
                ]),
                local: u16::from_be_bytes([self.value[4], self.value[5]]),
            },
            _ => ExtendedCommunityForm::Opaque(self.value),
        }
    }

    /// True when the community is transitive (RFC 4360 sections 3.1-3.3:
    /// bit 6 of the kind byte is 0). Non-transitive communities are
    /// stripped at the AS boundary by
    /// [`crate::advertise::BgpPeer::strip_non_transitive_egress`].
    pub const fn is_transitive(&self) -> bool {
        self.kind & 0x40 == 0
    }

    pub fn decode_set(b: &[u8]) -> Vec<Self> {
        let mut out = Vec::with_capacity(b.len() / 8);
        for chunk in b.as_chunks::<8>().0 {
            let kind = chunk[0];
            let subtype = chunk[1];
            let mut value = [0u8; 6];
            value.copy_from_slice(&chunk[2..8]);
            out.push(Self {
                kind,
                subtype,
                value,
            });
        }
        out
    }

    pub fn encode_set(set: &[Self]) -> Vec<u8> {
        let mut out = Vec::with_capacity(set.len() * 8);
        for c in set {
            out.push(c.kind);
            out.push(c.subtype);
            out.extend_from_slice(&c.value);
        }
        out
    }
}

impl fmt::Display for ExtendedCommunity {
    /// Render in the BIRD filter spelling (its `ec_format`): the
    /// subtype name for the well-known Route Target / Route Origin
    /// subtypes, then the interpreted global and local
    /// administrator fields. Only transitive kind bytes print
    /// readably, so the output of a community the DSL can spell
    /// always parses back; everything else prints the generic form
    /// with the full type field.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.kind & 0x40 != 0 {
            return Self::fmt_generic(self, f);
        }
        let kind = match self.subtype {
            0x02 => "rt",
            0x03 => "ro",
            _ => return Self::fmt_generic(self, f),
        };
        match (self.kind, self.form()) {
            (0x00, ExtendedCommunityForm::TwoOctetAs { asn, local }) => {
                write!(f, "({kind}, {asn}, {local})")
            }
            (0x01, ExtendedCommunityForm::Ipv4 { addr, local }) => write!(
                f,
                "({kind}, {}.{}.{}.{}, {local})",
                addr[0], addr[1], addr[2], addr[3]
            ),
            (0x02, ExtendedCommunityForm::FourOctetAs { asn, local }) => {
                write!(f, "({kind}, {asn}, {local})")
            }
            _ => Self::fmt_generic(self, f),
        }
    }
}

impl ExtendedCommunity {
    /// The fallback rendering: the full type field plus the value
    /// octets as two 32-bit words, mirroring BIRD's generic arm -
    /// lossless for every kind byte.
    fn fmt_generic(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let type_field = ((self.kind as u16) << 8) | self.subtype as u16;
        let hi = u32::from_be_bytes([self.value[0], self.value[1], self.value[2], self.value[3]]);
        let lo = u32::from_be_bytes([self.value[4], self.value[5], 0, 0]) >> 16;
        write!(f, "(generic, 0x{type_field:04x}, 0x{hi:08x}, 0x{lo:04x})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_community_roundtrip() {
        let set = vec![Community::NO_EXPORT, Community::new(64512, 100)];
        let enc = Community::encode_set(&set);
        let dec = Community::decode_set(&enc);
        assert_eq!(dec, set);
    }

    #[test]
    fn large_community_roundtrip_and_wire_form() {
        // RFC 8092 section 2: 12-byte records, big-endian per component.
        let set = vec![
            LargeCommunity::new(64512, 100, 200),
            LargeCommunity::new(4200000000, 1, 2),
        ];
        let enc = LargeCommunity::encode_set(&set);
        assert_eq!(enc.len(), 24);
        // First record's wire bytes: 64512:100:200 big-endian.
        assert_eq!(
            &enc[..12],
            &[0x00, 0x00, 0xFC, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0xC8][..]
        );
        let dec = LargeCommunity::decode_set(&enc);
        assert_eq!(dec, set);
        // Trailing partial record is ignored (tolerant decode).
        assert_eq!(LargeCommunity::decode_set(&enc[..14]).len(), 1);
        assert_eq!(
            LargeCommunity::new(64512, 100, 200).to_string(),
            "64512:100:200"
        );
    }

    #[test]
    fn extended_community_wire_forms() {
        // RFC 4360 section 3.1: two-octet AS specific - the kind byte, the
        // subtype, the 2-byte AS and the 4-byte local administrator.
        // AS 65000 (0xFDE8), local 100.
        let rt2 = ExtendedCommunity::two_octet_as(0x00, 0x02, 65000, 100);
        assert_eq!(
            ExtendedCommunity::encode_set(&[rt2]),
            [0x00, 0x02, 0xFD, 0xE8, 0x00, 0x00, 0x00, 0x64]
        );
        assert_eq!(
            rt2.form(),
            ExtendedCommunityForm::TwoOctetAs {
                asn: 65000,
                local: 100
            }
        );

        // RFC 4360 section 3.2: IPv4-address specific - 10.0.0.1, local 100.
        let rtip = ExtendedCommunity::ipv4(0x01, 0x02, [10, 0, 0, 1], 100);
        assert_eq!(
            ExtendedCommunity::encode_set(&[rtip]),
            [0x01, 0x02, 0x0A, 0x00, 0x00, 0x01, 0x00, 0x64]
        );
        assert_eq!(
            rtip.form(),
            ExtendedCommunityForm::Ipv4 {
                addr: [10, 0, 0, 1],
                local: 100
            }
        );

        // RFC 5668 section 2: four-octet AS specific - AS 4200000000
        // (0xFA56EA00), local 100.
        let rt4 = ExtendedCommunity::four_octet_as(0x02, 0x02, 4200000000, 100);
        assert_eq!(
            ExtendedCommunity::encode_set(&[rt4]),
            [0x02, 0x02, 0xFA, 0x56, 0xEA, 0x00, 0x00, 0x64]
        );
        assert_eq!(
            rt4.form(),
            ExtendedCommunityForm::FourOctetAs {
                asn: 4200000000,
                local: 100
            }
        );

        // RFC 4360 section 3.3: opaque - six opaque octets.
        let op = ExtendedCommunity::opaque(0x03, 0x0b, [0, 0, 0, 1, 0, 2]);
        assert_eq!(
            ExtendedCommunity::encode_set(&[op]),
            [0x03, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02]
        );
        assert_eq!(op.form(), ExtendedCommunityForm::Opaque([0, 0, 0, 1, 0, 2]));

        // The non-transitive variants of each form keep their value
        // layout and set only bit 6 of the kind byte (RFC 4360 section 3.1:
        // 0x00 or 0x40).
        let nt = ExtendedCommunity::two_octet_as(0x40, 0x02, 65000, 100);
        assert_eq!(
            ExtendedCommunity::encode_set(&[nt]),
            [0x40, 0x02, 0xFD, 0xE8, 0x00, 0x00, 0x00, 0x64]
        );
        assert_eq!(nt.form(), rt2.form());
        assert!(!nt.is_transitive());
        assert!(rt2.is_transitive());
        // Bit 6 of the kind byte is the transitivity - the 0x80 bit
        // is a separate registry range (RFC 7153 section 5.1.1 lists 0x80
        // as the transitive Generic Experimental type), so a 0x80
        // kind byte is still transitive.
        let transitive_experimental = ExtendedCommunity::opaque(0x80, 0x00, [1, 2, 3, 4, 5, 6]);
        assert!(transitive_experimental.is_transitive());
        let non_transitive_fcfs = ExtendedCommunity::opaque(0xC0, 0x00, [1, 2, 3, 4, 5, 6]);
        assert!(!non_transitive_fcfs.is_transitive());
    }

    #[test]
    fn extended_community_decode_is_form_aware() {
        // A two-octet-AS route target a real peer sends (the wire
        // bytes FRR/BIRD emit for `rt 65000:100`) decodes into the
        // RFC 4360 section 3.1 fields; before the form-aware type it read
        // back as global 0xFDE80000 / local 0x64.
        let wire = [0x00u8, 0x02, 0xFD, 0xE8, 0x00, 0x00, 0x00, 0x64];
        let set = ExtendedCommunity::decode_set(&wire);
        assert_eq!(set.len(), 1);
        assert_eq!(
            set[0].form(),
            ExtendedCommunityForm::TwoOctetAs {
                asn: 65000,
                local: 100
            }
        );
        // Wire-exact round trip for every form plus two opaque kind
        // bytes an IANA registry might assign tomorrow.
        let set = vec![
            ExtendedCommunity::two_octet_as(0x00, 0x02, 65000, 100),
            ExtendedCommunity::ipv4(0x01, 0x03, [192, 0, 2, 1], 7),
            ExtendedCommunity::four_octet_as(0x02, 0x02, 64512, 100),
            ExtendedCommunity::opaque(0x03, 0x0b, [0, 0, 0, 1, 0, 2]),
            ExtendedCommunity::opaque(0x43, 0x0b, [0, 0, 0, 1, 0, 2]),
            ExtendedCommunity::opaque(0x05, 0x00, [1, 2, 3, 4, 5, 6]),
            ExtendedCommunity::opaque(0x80, 0x00, [1, 2, 3, 4, 5, 6]),
        ];
        let enc = ExtendedCommunity::encode_set(&set);
        assert_eq!(enc.len(), set.len() * 8);
        let dec = ExtendedCommunity::decode_set(&enc);
        assert_eq!(dec, set);
        // Trailing partial record is ignored (tolerant decode).
        assert_eq!(ExtendedCommunity::decode_set(&enc[..15]).len(), 1);
    }

    #[test]
    fn extended_community_display() {
        // The BIRD filter spelling for the forms the DSL spells.
        let rt2 = ExtendedCommunity::two_octet_as(0x00, 0x02, 65000, 100);
        assert_eq!(rt2.to_string(), "(rt, 65000, 100)");
        let rtip = ExtendedCommunity::ipv4(0x01, 0x02, [10, 0, 0, 1], 100);
        assert_eq!(rtip.to_string(), "(rt, 10.0.0.1, 100)");
        let rt4 = ExtendedCommunity::four_octet_as(0x02, 0x02, 4200000000, 100);
        assert_eq!(rt4.to_string(), "(rt, 4200000000, 100)");
        let ro = ExtendedCommunity::two_octet_as(0x00, 0x03, 65000, 100);
        assert_eq!(ro.to_string(), "(ro, 65000, 100)");
        // Non-transitive and unknown-kind communities print the
        // lossless generic form (their transitivity or kind byte
        // has no DSL spelling).
        let nt = ExtendedCommunity::two_octet_as(0x40, 0x02, 65000, 100);
        assert_eq!(nt.to_string(), "(generic, 0x4002, 0xfde80000, 0x0064)");
        let unk = ExtendedCommunity::opaque(0x05, 0x00, [1, 2, 3, 4, 5, 6]);
        assert_eq!(unk.to_string(), "(generic, 0x0500, 0x01020304, 0x0506)");
    }

    #[test]
    fn llgr_communities_display_and_classify() {
        // RFC 9494 section 3.2/section 3.3 wire values.
        assert_eq!(Community::LLGR_STALE.0, 0xffff0006);
        assert_eq!(Community::NO_LLGR.0, 0xffff0007);
        assert_eq!(Community::LLGR_STALE.to_string(), "llgr-stale");
        assert_eq!(Community::NO_LLGR.to_string(), "no-llgr");
        assert_eq!(Community::LLGR_STALE.kind(), CommunityKind::LlgrStale);
        assert_eq!(Community::NO_LLGR.kind(), CommunityKind::NoLlgr);
    }

    #[test]
    fn graceful_shutdown_alias_and_classification() {
        // RFC 8326 section 4: GRACEFUL_SHUTDOWN == 0xFFFF:0000. The
        // pre-RFC draft name `PLANNED_SHUTDOWN` is kept as an alias
        // for the same wire value so config files using either
        // name round-trip identically.
        assert_eq!(Community::GRACEFUL_SHUTDOWN.0, 0xffff_0000);
        assert_eq!(Community::PLANNED_SHUTDOWN.0, 0xffff_0000);
        assert_eq!(Community::GRACEFUL_SHUTDOWN, Community::PLANNED_SHUTDOWN);
        assert_eq!(
            Community::GRACEFUL_SHUTDOWN.kind(),
            CommunityKind::GracefulShutdown
        );
        // Display renders the RFC 8326 name, not the legacy alias.
        assert_eq!(
            Community::GRACEFUL_SHUTDOWN.to_string(),
            "graceful-shutdown"
        );
    }
}
