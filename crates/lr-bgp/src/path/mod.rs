//! BGP path attributes (RFC 4271 section 5 + RFC 4360/7153 communities +
//! RFC 4760 MP-BGP + RFC 7911 AddPath + RFC 4893 AS4_PATH/AS4_AGGREGATOR).
//!
//! Every path attribute has a fixed header:
//! - Flags (1 byte): bit 7 optional, bit 6 transitive, bit 5 partial, bit 4
//!   extended-length, bits 3-0 unused (RFC 4271 section 5.1 + RFC 9072 section
//!   2).
//! - Type (1 byte).
//! - Length (1 byte, or 2 bytes if extended-length flag is set).
//! - Value (length bytes).

pub mod as_path;
#[cfg(feature = "bgp_ls")]
pub mod bgp_ls;
#[cfg(feature = "bgp_ls")]
pub mod bgp_ls_attr;
pub mod communities;
#[cfg(feature = "labeled_unicast")]
pub mod labeled_nlri;
pub mod mp_nlri;
pub mod well_known;

pub use as_path::{AsPath, AsPathSegment, AsPathType};
pub use communities::{
    Community, CommunityKind, ExtendedCommunity, ExtendedCommunityForm, LargeCommunity,
};
#[cfg(feature = "labeled_unicast")]
pub use labeled_nlri::{
    decode_list as decode_labeled_list, decode_mp_reach as decode_labeled_mp_reach,
    decode_mp_unreach as decode_labeled_mp_unreach, encode_list as encode_labeled_list,
    encode_mp_reach as encode_labeled_mp_reach, encode_mp_unreach as encode_labeled_mp_unreach,
    ipv4_implicit_null, LabeledNlri,
};
pub use mp_nlri::{MpNextHop, MpReach, MpUnreach};
pub use well_known::{
    is_martian_v4, Aggregator, Aigp, AtomicAggregate, ClusterList, LocalPref, Med, NextHop,
    NextHopKind, Origin, OriginKind, OriginatorId, PmsiTunnel,
};

use lr_core::addr::IpAddr;
use lr_core::attr::{AttrTag, Attribute, Attributes};
use lr_core::nlri::NlriFamily;

/// Path attribute flags (RFC 4271 section 5.1). Bit positions are documented in
/// RFC 9072 section 2 (extended length) and earlier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PathAttrFlags(pub u8);

impl PathAttrFlags {
    pub const OPTIONAL: u8 = 0x80;
    pub const TRANSITIVE: u8 = 0x40;
    pub const PARTIAL: u8 = 0x20;
    pub const EXTENDED_LENGTH: u8 = 0x10;

    pub const fn new() -> Self {
        Self(0)
    }
    pub const fn optional(self) -> bool {
        (self.0 & Self::OPTIONAL) != 0
    }
    pub const fn transitive(self) -> bool {
        (self.0 & Self::TRANSITIVE) != 0
    }
    pub const fn partial(self) -> bool {
        (self.0 & Self::PARTIAL) != 0
    }
    pub const fn extended_length(self) -> bool {
        (self.0 & Self::EXTENDED_LENGTH) != 0
    }
    pub fn set_optional(mut self, v: bool) -> Self {
        self.0 |= Self::OPTIONAL * v as u8;
        self
    }
    pub fn set_transitive(mut self, v: bool) -> Self {
        self.0 |= Self::TRANSITIVE * v as u8;
        self
    }
    pub fn set_partial(mut self, v: bool) -> Self {
        self.0 |= Self::PARTIAL * v as u8;
        self
    }
    pub fn set_extended(mut self, v: bool) -> Self {
        self.0 |= Self::EXTENDED_LENGTH * v as u8;
        self
    }
}

/// BGP path attribute type code (RFC 4271 section 5 + IANA registry).
///
/// `#[non_exhaustive]` allows new attribute codes (e.g. the
/// librouting-private `LrOspfMetric2`, `LrOspfRouterId`,
/// `LrBabelSeqno`, `LrBabelRouterId`, `LrIgpMetric`,
/// `LrPeerSourceAddress` tags) to land on `main` between releases
/// without forcing every `match AttrType { ... }` site to grow a new
/// arm at every minor. The `Other(u8)` catch-all carries unknown
/// IANA codes; the librouting-private tags use a private range
/// above the IANA allocation and never escape the encode surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum AttrType {
    Origin = 1,
    AsPath = 2,
    NextHop = 3,
    MultiExitDisc = 4,
    LocalPref = 5,
    AtomicAggregate = 6,
    Aggregator = 7,
    Communities = 8,
    OriginatorId = 9,
    ClusterList = 10,
    MpReachNlri = 14,
    MpUnreachNlri = 15,
    ExtendedCommunities = 16,
    As4Path = 17,
    As4Aggregator = 18,
    PmsiTunnel = 22,
    TunnelEncap = 23,
    TrafficEngineering = 24,
    LargeCommunities = 32,
    /// RFC 9234: OTC (Only To Customer) - 4-byte unsigned integer.
    Otc = 35,
    /// RFC 7311: AIGP (Accumulated IGP Metric) - an optional
    /// non-transitive attribute whose value is a TLV stream. The
    /// type-1 TLV carries an 8-byte unsigned accumulated metric;
    /// the typed accessor on [`PathAttributes`] surfaces that
    /// metric. The codec stores the raw value bytes verbatim, so
    /// unknown TLVs round-trip byte-for-byte (RFC 7311 section 3 p5:
    /// "an AIGP TLV that is not understood MUST be preserved").
    Aigp = 26,
    /// RFC 7752 section 3.3 - BGP-LS Attribute. The attribute value is a
    /// TLV stream carrying link-state metadata for an accompanying
    /// BGP-LS NLRI (Node / Link / Prefix / SRv6 SID). Mandatory on
    /// the SRv6 SID NLRI per RFC 9514 section 7.1 (the SRv6 Endpoint
    /// Behavior TLV must be present inside it). The TLV codec lives
    /// in [`crate::path::bgp_ls_attr`] (feature `bgp_ls`).
    BgpLsAttribute = 29,
    /// librouting-private MPLS label stack (RFC 8277). This tag is *never*
    /// transmitted on the wire - RFC 8277 carries the label stack inside the
    /// NLRI, not as a path attribute. The value holds the 4-octet-per- entry
    /// wire form (RFC 3032 section 2.1, with TTL). The codec filters it out at
    /// encode time so peers never see it. Lives only in the Loc-RIB to let the
    /// router carry the label stack from a received BGP-LU UPDATE through to a
    /// re-advertised one.
    ///
    /// 255 is an internal-only code point: it never appears on the wire
    /// (the codec strips it at encode) and it deliberately avoids the
    /// 244-254 unassigned range that the Exchange plane
    /// rides on for its wire attribute (type 251).
    LrMplsLabelStack = 255,
    /// librouting-private exchange-plane record store (W6.3 prototype,
    /// feature `exchange-plane`). Carries the last received exchange-plane
    /// record set for a route through the Loc-RIB so egress can forward
    /// the provenance chain (re-signed) and the router can expose the
    /// scope-1 records to embedders. *Never* transmitted on the wire -
    /// the wire form is the optional-transitive attribute type 251 the
    /// egress path builds fresh from this store; the codec filters this
    /// tag out at encode time. Value layout: kind(1) + payload, kind 0 =
    /// verified record set (`ExchangeRecord::encode()` body), kind 1 =
    /// raw wire body of an attribute that arrived with the Partial bit
    /// set (forwarding material, design section 7).
    LrExchangePlaneRecords = 254,
    /// librouting-private OSPF type-2 external metric (RFC 2328 section 16.4 /
    /// RFC 5340 section 4.8.5). Carries the type-2 external metric - the
    /// 24-bit external-metric value from a type-5 / type-7 LSA's E-bit+
    /// metric field - into the Loc-RIB so the policy DSL's
    /// `ospf.metric2` field can surface it. *Never* transmitted on
    /// the wire: it carries OSPF ingress state inside the Loc-RIB only
    /// (the OSPF LSDB - not BGP - is the source), and the codec strips
    /// it at encode so peers never see it. Only attached to OSPFv2 /
    /// OSPFv3 routes whose `OspfKind::External` entry has `metric_type ==
    /// ExternalMetricType::Type2`; absent for everything else.
    ///
    /// 253 is an internal-only code point: it never appears on the wire
    /// (the codec strips it at encode) and it deliberately avoids the
    /// 244-254 unassigned range that the Exchange plane
    /// rides on for its wire attribute (type 251).
    ///
    /// Value layout: a single 4-byte big-endian u32 holding the 24-bit
    /// external metric (zero-extended - RFC 2328 section 2.3 caps the metric
    /// at 24 bits, so the high byte is always zero on a well-formed
    /// value).
    LrOspfMetric2 = 253,
    /// librouting-private OSPF advertising-router ID (RFC 2328 section A.4
    /// `Advertising Router` field / RFC 5340 section A.4 the same field on
    /// every v3 LSA). Carries the 32-bit OSPF Router-ID of the router
    /// that originated the LSA the route was computed from - the
    /// Router-LSA's advertising router for intra-area stub routes, the
    /// Network-LSA's advertising router (the DR) for intra-area transit
    /// routes, the summary-LSA's advertising router (the ABR) for
    /// inter-area routes, and the AS-external-LSA's advertising router
    /// (the ASBR) for external routes - into the Loc-RIB so the policy
    /// DSL's `ospf.router_id` field can surface it. *Never*
    /// transmitted on the wire: it carries OSPF ingress state inside
    /// the Loc-RIB only (the OSPF LSDB - not BGP - is the source),
    /// and the codec strips it at encode so peers never see it.
    /// Attached to every OSPFv2 / OSPFv3 route that has a known
    /// originating LSA; absent for non-OSPF routes.
    ///
    /// 252 is an internal-only code point: it never appears on the
    /// wire (the codec strips it at encode) and it deliberately
    /// avoids the 244-254 unassigned range that the W6.3
    /// exchange-plane prototype rides on for its wire attribute
    /// (type 251).
    ///
    /// Value layout: a single 4-byte big-endian u32 holding the OSPF
    /// Router-ID (the LSA `Advertising Router` field is a 32-bit
    /// dotted-quad, RFC 2328 section A.4 - no masking needed; the high byte
    /// is meaningful).
    LrOspfRouterId = 252,
    /// librouting-private Babel sequence number (RFC 8966 section 3.2 +
    /// section 4.6.9 - the 16-bit unsigned sequence number carried in every
    /// Update TLV). Carries the seqno the Babel route computation
    /// surfaced from `BabelRoute::seqno` into the Loc-RIB so the
    /// policy DSL's `babel.seqno` field can surface it. *Never*
    /// transmitted on the wire: it carries Babel ingress state
    /// inside the Loc-RIB only (the Babel LSDB - not BGP - is the
    /// source), and the codec strips it at encode so peers never
    /// see it. Attached to every Babel route the router's Babel
    /// runtime publishes; absent for non-Babel routes.
    ///
    /// 249 is an internal-only code point: it never appears on
    /// the wire (the codec strips it at encode) and it
    /// deliberately avoids the 251 wire code point that the
    /// Exchange plane rides on (the exchange-
    /// plane wire attribute is `Other(251)`, not a private
    /// `AttrType` variant - the relay path preserves it), and
    /// the 250 code point that `LrBabelRouterId` rides on.
    ///
    /// Value layout: a single 4-byte big-endian u32 holding the
    /// 16-bit Babel seqno (zero-extended - RFC 8966 section 4.6.9 caps
    /// the seqno at 16 bits, so the high two bytes are always
    /// zero on a well-formed value).
    LrBabelSeqno = 249,
    /// librouting-private Babel Router-ID (RFC 8966 section 3.2 +
    /// section 4.6.8 - the 64-bit EUI-64-style Router-ID carried in every
    /// Update TLV's Router-Id TLV). Carries the 64-bit Babel
    /// Router-ID of the router that originated the route's
    /// source (the upstream that injected the destination into
    /// the Babel network) into the Loc-RIB so the policy DSL's
    /// `babel.router_id` field can surface it. *Never*
    /// transmitted on the wire: it carries Babel ingress state
    /// inside the Loc-RIB only (the Babel route table - not
    /// BGP - is the source), and the codec strips it at encode
    /// so peers never see it. Attached to every Babel route the
    /// router's Babel runtime publishes; absent for non-Babel
    /// routes.
    ///
    /// 250 is an internal-only code point: it never appears on
    /// the wire (the codec strips it at encode) and it
    /// deliberately avoids the 251 wire code point that the
    /// Exchange plane rides on (the exchange-
    /// plane wire attribute is `Other(251)`, not a private
    /// `AttrType` variant - the relay path preserves it).
    ///
    /// Value layout: 8 bytes, big-endian, holding the 64-bit
    /// Babel Router-ID. RFC 8966 section 3.2 + section 4.6.8 specify the
    /// 64-bit EUI-64-style value - no masking needed. The DSL
    /// exposes it as an `Int` (i64); a value with the high bit
    /// set (>= 0x8000_0000_0000_0000) reads as a negative i64
    /// but round-trips through `as i64` / `as u64` losslessly
    /// for the comparison operator.
    LrBabelRouterId = 250,
    /// Unknown attribute code. The explicit discriminant keeps the
    /// data-carrying variant out of the unit-like variants' implicit
    /// numbering (the six private tags above sit at
    /// 249/250/252/253/254/255 - code point 251 is the W6.3
    /// exchange-plane wire attribute, not a private `AttrType`
    /// variant).
    /// librouting-private IGP metric to NEXT_HOP (RFC 4271 section 9.1.2.2
    /// step (e): "the interior cost to the NEXT_HOP") injected by
    /// the embedder at route learn time. The comparator reads it via
    /// [`PathAttributes::igp_metric`] for step 7 of the decision
    /// process - lower metric wins; an absent tag is treated as
    /// [`u32::MAX`] (worst) so a route with no IGP metric never beats
    /// one with a real metric. *Never* transmitted on the wire: it
    /// carries router-internal IGP state that BGP itself never
    /// re-advertises (the IGP RIB is the source), and the codec
    /// strips it at encode so peers never see it. Attached to BGP
    /// routes whose embedder has access to an IGP RIB; absent when no
    /// IGP metric is available (the comparator then falls back to
    /// the remaining tiebreakers).
    ///
    /// 246 is an internal-only code point: it never appears on the
    /// wire (the codec strips it at encode) and it deliberately
    /// avoids the 244-254 unassigned range that the W6.3
    /// exchange-plane prototype rides on for its wire attribute
    /// (type 251).
    ///
    /// Value layout: a single 4-byte big-endian u32 holding the IGP
    /// metric (the kernel/IGP RIB distance to the route's
    /// NEXT_HOP). Distances up to 2^32-1 fit; larger values are
    /// truncated and the comparator clamps to `u32::MAX`.
    LrIgpMetric = 246,
    /// librouting-private peer transport source address. The address
    /// feeds lr's step-8 tiebreak - a tiebreak past the RFC 4271
    /// section 9.1.2.2 (a)-(g) list: a route whose
    /// NEXT_HOP is the peer's own transport source is the route
    /// the peer originated, not one it re-advertises, so the IGP
    /// cost-to-NEXT_HOP is zero by construction). The comparator
    /// reads it via [`PathAttributes::peer_source_address`] for
    /// step 8 - a route whose `next_hop` matches its
    /// `peer_source_address` wins over one whose does not.
    /// *Never* transmitted on the wire: the peer's transport
    /// address is router-internal session state (the embedder's
    /// transport layer is the source), and the codec strips it at
    /// encode so peers never see it. Attached to every BGP route
    /// the embedder learns from a peer whose transport address is
    /// known; absent when the embedder does not know the peer's
    /// transport address (e.g. FFI sessions without a configured
    /// peer address).
    ///
    /// 245 is an internal-only code point: it never appears on the
    /// wire (the codec strips it at encode) and it deliberately
    /// avoids the 244-254 unassigned range that the W6.3
    /// exchange-plane prototype rides on for its wire attribute
    /// (type 251).
    ///
    /// Value layout: 4 bytes for an IPv4 address or 16 bytes for an
    /// IPv6 address, big-endian (the raw `IpAddr` octets - no
    /// discriminator byte; the address family is implied by the
    /// length).
    LrPeerSourceAddress = 245,
    /// librouting-private advertising peer's BGP Identifier (RFC 4271
    /// section 4.2 / RFC 4456 section 9). The best-path comparator's step 10
    /// (RFC 5004 deterministic mode) uses the ORIGINATOR_ID when a
    /// route carries one; FRR and BIRD substitute the advertising
    /// peer's BGP Identifier when it does not - without this tag
    /// every route lacking ORIGINATOR_ID compared as identifier 0
    /// and won the tiebreak against every real router id. *Never*
    /// transmitted on the wire; the codec strips it at encode.
    /// Attached to every BGP route the embedder learns from a peer
    /// whose BGP Identifier is known; absent when it is not (the
    /// comparator then falls back to 0).
    ///
    /// Value layout: 4 bytes, big-endian (the RouterId octets).
    LrPeerBgpId = 247,
    /// librouting-private peer-health tier. Carries the
    /// per-`(peer, AFI/SAFI)` flap-suppression tier the peer-health
    /// import hook computed - `0..=3` (L0 = normal, L3 = severe).
    /// `BestPath::rank_tiered` restricts the candidate set to the
    /// highest non-empty tier before the standard decision process.
    /// *Never* transmitted on the wire; the codec strips it at encode.
    /// Value layout: 1 byte, tier 0..=3. Absent = L0.
    LrPeerHealthTier = 244,
    /// librouting-private peer-health stale flag. A route
    /// learned from a degraded peer is marked stale: it stays
    /// reachable but is excluded from ECMP until re-admitted.
    /// *Never* transmitted on the wire. Value: 1 byte, 0/1.
    LrPeerHealthStale = 243,
    /// librouting-private route-flap figure of merit (RFC 2439
    /// section 4.1.2 - the accumulated, decaying flap penalty the
    /// daemon's damping table holds for the route's prefix).
    /// Stamped by the damping import hook on every imported
    /// route whose prefix carries flap history, and read by the
    /// exchange-plane egress path to fill the feasibility hint's
    /// `damp FoM` field (design section 5.1, advisory only - the
    /// decision process is untouched). *Never* transmitted as
    /// this tag; the codec strips it at encode, and the hint
    /// re-encodes the value inside the signed record set.
    ///
    /// Value layout: 2 bytes, big-endian u16. The table's `f64`
    /// FoM saturates at `u16::MAX`; an absent tag is the
    /// documented "damping off / no history" value 0, and the
    /// hook skips stamping a zero FoM so stable routes keep
    /// their attribute identity unchanged.
    LrDampFom = 248,
    /// Unknown attribute code. The explicit discriminant keeps the
    /// data-carrying variant out of the unit-like variants' implicit
    /// numbering (the private tags above sit at
    /// 243/244/245/246/248/249/250/252/253/254/255 - code point 251 is
    /// the Exchange plane wire attribute, not a private
    /// `AttrType` variant).
    Other(u8) = 0,
}

impl AttrType {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Origin,
            2 => Self::AsPath,
            3 => Self::NextHop,
            4 => Self::MultiExitDisc,
            5 => Self::LocalPref,
            6 => Self::AtomicAggregate,
            7 => Self::Aggregator,
            8 => Self::Communities,
            9 => Self::OriginatorId,
            10 => Self::ClusterList,
            14 => Self::MpReachNlri,
            15 => Self::MpUnreachNlri,
            16 => Self::ExtendedCommunities,
            17 => Self::As4Path,
            18 => Self::As4Aggregator,
            22 => Self::PmsiTunnel,
            23 => Self::TunnelEncap,
            24 => Self::TrafficEngineering,
            29 => Self::BgpLsAttribute,
            32 => Self::LargeCommunities,
            35 => Self::Otc,
            26 => Self::Aigp,
            254 => Self::LrExchangePlaneRecords,
            253 => Self::LrOspfMetric2,
            252 => Self::LrOspfRouterId,
            250 => Self::LrBabelRouterId,
            249 => Self::LrBabelSeqno,
            246 => Self::LrIgpMetric,
            245 => Self::LrPeerSourceAddress,
            247 => Self::LrPeerBgpId,
            244 => Self::LrPeerHealthTier,
            243 => Self::LrPeerHealthStale,
            248 => Self::LrDampFom,
            255 => Self::LrMplsLabelStack,
            _ => Self::Other(v),
        }
    }

    pub fn to_u8(self) -> u8 {
        match self {
            Self::Origin => 1,
            Self::AsPath => 2,
            Self::NextHop => 3,
            Self::MultiExitDisc => 4,
            Self::LocalPref => 5,
            Self::AtomicAggregate => 6,
            Self::Aggregator => 7,
            Self::Communities => 8,
            Self::OriginatorId => 9,
            Self::ClusterList => 10,
            Self::MpReachNlri => 14,
            Self::MpUnreachNlri => 15,
            Self::ExtendedCommunities => 16,
            Self::As4Path => 17,
            Self::As4Aggregator => 18,
            Self::PmsiTunnel => 22,
            Self::TunnelEncap => 23,
            Self::TrafficEngineering => 24,
            Self::BgpLsAttribute => 29,
            Self::LargeCommunities => 32,
            Self::Otc => 35,
            Self::Aigp => 26,
            Self::LrExchangePlaneRecords => 254,
            Self::LrOspfMetric2 => 253,
            Self::LrOspfRouterId => 252,
            Self::LrBabelRouterId => 250,
            Self::LrBabelSeqno => 249,
            Self::LrIgpMetric => 246,
            Self::LrPeerSourceAddress => 245,
            Self::LrPeerBgpId => 247,
            Self::LrPeerHealthTier => 244,
            Self::LrPeerHealthStale => 243,
            Self::LrDampFom => 248,
            Self::LrMplsLabelStack => 255,
            Self::Other(v) => v,
        }
    }

    /// Whether the attribute is well-known (RFC 4271 section 5.2). Well-known
    /// attributes are mandatory unless explicitly flagged optional.
    pub fn is_well_known(self) -> bool {
        matches!(
            self,
            Self::Origin
                | Self::AsPath
                | Self::NextHop
                | Self::MultiExitDisc
                | Self::LocalPref
                | Self::AtomicAggregate
                | Self::Aggregator
        )
    }

    /// Whether the attribute is mandatory (must be present in every UPDATE
    /// carrying NLRI).
    pub fn is_mandatory(self) -> bool {
        matches!(self, Self::Origin | Self::AsPath | Self::NextHop)
    }
}

/// Whether `code` is one of the librouting-private internal code points
/// that must never be decoded into the matching [`AttrType::Lr*`]
/// variant (see [`AttrType`]). The list is the mirror of the
/// encode-side skip list in `encode_update`: 243-250 and 252-255 -
/// every private slot - minus 251 (the exchange-plane wire attribute,
/// which is legitimately carried as `Other(251)` and preserved
/// end-to-end).
pub(crate) const fn is_private_codepoint(code: u8) -> bool {
    matches!(code, 243..=250 | 252..=255)
}

/// A parsed path attribute with type and flags plus raw value bytes.
/// Decoders for individual attributes live in the `well_known`, `as_path`,
/// `communities`, `mp_nlri` modules and accept the raw value bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathAttribute {
    pub flags: PathAttrFlags,
    pub attr_type: AttrType,
    pub value: Vec<u8>,
}

impl PathAttribute {
    pub fn new(flags: PathAttrFlags, attr_type: AttrType, value: Vec<u8>) -> Self {
        Self {
            flags,
            attr_type,
            value,
        }
    }
}

/// Ordered path-attribute set keyed by attribute type code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathAttributes {
    attrs: Vec<PathAttribute>,
}

impl PathAttributes {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, attr: PathAttribute) {
        // Replace if same type code already present.
        for a in &mut self.attrs {
            if a.attr_type == attr.attr_type {
                *a = attr;
                return;
            }
        }
        self.attrs.push(attr);
    }

    pub fn get(&self, t: AttrType) -> Option<&PathAttribute> {
        self.attrs.iter().find(|a| a.attr_type == t)
    }

    pub fn remove(&mut self, t: AttrType) -> Option<PathAttribute> {
        let idx = self.attrs.iter().position(|a| a.attr_type == t)?;
        Some(self.attrs.remove(idx))
    }

    pub fn get_mut(&mut self, t: AttrType) -> Option<&mut PathAttribute> {
        self.attrs.iter_mut().find(|a| a.attr_type == t)
    }

    pub fn iter(&self) -> impl Iterator<Item = &PathAttribute> {
        self.attrs.iter()
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut PathAttribute> {
        self.attrs.iter_mut()
    }

    pub fn is_empty(&self) -> bool {
        self.attrs.is_empty()
    }
    pub fn len(&self) -> usize {
        self.attrs.len()
    }

    // ===== typed accessors for well-known attributes =====

    pub fn origin(&self) -> Option<Origin> {
        let a = self.get(AttrType::Origin)?;
        Origin::decode(&a.value)
    }
    pub fn as_path(&self) -> Option<AsPath> {
        let a = self.get(AttrType::AsPath)?;
        AsPath::decode_4(&a.value)
    }
    /// Decode the AS_PATH attribute at its wire width. Use this on
    /// freshly-decoded wire attributes; [`Self::as_path`] reads the
    /// canonical (4-byte) form stored in route bags.
    pub fn as_path_wire(&self, asn4: bool) -> Option<AsPath> {
        let a = self.get(AttrType::AsPath)?;
        if asn4 {
            AsPath::decode_4(&a.value)
        } else {
            AsPath::decode(&a.value)
        }
    }
    pub fn as4_path(&self) -> Option<AsPath> {
        let a = self.get(AttrType::As4Path)?;
        AsPath::decode_4(&a.value)
    }
    pub fn next_hop(&self) -> Option<NextHop> {
        let a = self.get(AttrType::NextHop)?;
        NextHop::decode(&a.value)
    }
    pub fn med(&self) -> Option<Med> {
        let a = self.get(AttrType::MultiExitDisc)?;
        Med::decode(&a.value)
    }
    pub fn local_pref(&self) -> Option<LocalPref> {
        let a = self.get(AttrType::LocalPref)?;
        LocalPref::decode(&a.value)
    }
    /// Insert or replace the LOCAL_PREF attribute (RFC 4271 section 5.1.4).
    ///
    /// LOCAL_PREF is well-known discretionary (flags `0x40` -
    /// transitive, not optional). Used by the RFC 8326 graceful
    /// shutdown export hook to zero out LOCAL_PREF on routes that
    /// carry `GRACEFUL_SHUTDOWN`, so receivers prefer alternatives.
    pub fn set_local_pref(&mut self, value: u32) {
        let lp = LocalPref(value);
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_transitive(true),
            AttrType::LocalPref,
            lp.encode().to_vec(),
        ));
    }
    pub fn atomic_aggregate(&self) -> Option<AtomicAggregate> {
        self.get(AttrType::AtomicAggregate).map(|_| AtomicAggregate)
    }
    pub fn aggregator(&self) -> Option<Aggregator> {
        let a = self.get(AttrType::Aggregator)?;
        Aggregator::decode(&a.value)
    }
    /// AS4_AGGREGATOR (RFC 6793 section 2) - the four-octet-AS twin of
    /// [`Self::aggregator`], carried beside it on a 2-byte session
    /// whose aggregating AS does not map to two octets. `None` when
    /// absent or malformed (any length other than 8 bytes). The
    /// ingress normalization reconciles the pair per RFC 6793 section 4.2.3
    /// and drops the attribute from the canonical bag, so a present
    /// value here means the route has not been through it.
    pub fn as4_aggregator(&self) -> Option<Aggregator> {
        let a = self.get(AttrType::As4Aggregator)?;
        // Strictly the 8-byte four-octet form (RFC 6793 section 2); the
        // 6-byte AGGREGATOR spelling never rides this attribute.
        if a.value.len() != 8 {
            return None;
        }
        Aggregator::decode(&a.value)
    }
    /// ORIGINATOR_ID (RFC 4456 section 8) - the BGP Identifier of the
    /// originator of a route-reflected route. `None` when the
    /// attribute is absent (e.g. a non-reflected route) or when the
    /// wire form is malformed (any length other than 4 bytes).
    pub fn originator_id(&self) -> Option<OriginatorId> {
        let a = self.get(AttrType::OriginatorId)?;
        OriginatorId::decode(&a.value)
    }
    /// CLUSTER_LIST (RFC 4456 section 8) - the sequence of CLUSTER_IDs the
    /// route has passed through. Returns an empty `ClusterList` when
    /// the attribute is absent (a non-reflected route); returns
    /// `None` only when the wire form is malformed (length not a
    /// multiple of 4). Callers that distinguish "absent" from "empty"
    /// should consult [`Self::get`] with `AttrType::ClusterList`
    /// first; this accessor collapses the two for convenience.
    pub fn cluster_list(&self) -> Option<ClusterList> {
        match self.get(AttrType::ClusterList) {
            None => Some(ClusterList::default()),
            Some(a) => ClusterList::decode(&a.value),
        }
    }
    /// True when a CLUSTER_LIST attribute is physically present on
    /// the route (RFC 4456 section 8). Use this to distinguish "no
    /// attribute" from "present but empty" - `cluster_list()`
    /// collapses both to an empty list.
    pub fn has_cluster_list(&self) -> bool {
        self.get(AttrType::ClusterList).is_some()
    }
    /// OTC (RFC 9234 section 3.1) - the 4-byte "Only To Customer" attribute
    /// carrying the AS number that last tagged the route for
    /// customer-only propagation. `None` when the attribute is absent
    /// or the wire form is malformed (any length other than 4 bytes).
    /// A present value of `Otc(0)` is treated as "set but zero" by the
    /// caller - the codec does not collapse it to `None`, so
    /// `defined(bgp.otc)` in the filter DSL distinguishes "absent"
    /// from "set to zero" exactly as BIRD does.
    pub fn otc(&self) -> Option<crate::role::otc::Otc> {
        let a = self.get(AttrType::Otc)?;
        crate::role::otc::Otc::decode(&a.value)
    }
    /// True when an OTC attribute is physically present on the route
    /// (RFC 9234 section 3.1). Use this to distinguish "no attribute" from
    /// "present but zero" - `otc()` returns `Some(Otc(0))` for the
    /// latter.
    pub fn has_otc(&self) -> bool {
        self.get(AttrType::Otc).is_some()
    }
    /// AIGP (RFC 7311) - the Accumulated IGP Metric attribute. The
    /// value field is a TLV stream; the typed view surfaces the
    /// accumulated metric (the 8-byte value of the first type-1
    /// TLV). `None` when the attribute is absent or the TLV stream
    /// is malformed (a TLV length runs past the end, or a type-1
    /// TLV is not the fixed 11-octet form). An empty value field
    /// decodes to `Aigp(0)` - use [`Self::has_aigp`] to distinguish
    /// "absent" from "present but zero".
    ///
    /// The codec stores the raw attribute bytes verbatim, so unknown
    /// TLV types round-trip byte-for-byte (RFC 7311 section 3 p5).
    pub fn aigp(&self) -> Option<well_known::Aigp> {
        let a = self.get(AttrType::Aigp)?;
        well_known::Aigp::decode(&a.value)
    }
    /// True when an AIGP attribute is physically present on the route
    /// (RFC 7311). Use this to distinguish "no attribute" from
    /// "present but zero" - `aigp()` returns `Some(Aigp(0))` for the
    /// latter (e.g. an empty value field).
    pub fn has_aigp(&self) -> bool {
        self.get(AttrType::Aigp).is_some()
    }
    /// PMSI Tunnel attribute (RFC 6514 section 5) - the
    /// P-Multicast Service Interface Tunnel binding a BGP UPDATE
    /// advertises for an MVPN auto-discovery route. The attribute
    /// is optional transitive (flags `0xC0`); the value field is
    /// a fixed 5-byte header (Flags + Tunnel Type + MPLS Label)
    /// followed by a variable-length Tunnel Identifier. `None`
    /// when the attribute is absent or the value field is
    /// malformed (shorter than 5 bytes; Tunnel Type 0 with a
    /// non-empty Tunnel Identifier; Tunnel Type 6 with an
    /// endpoint width other than 4 or 16 bytes). The codec
    /// stores the raw attribute bytes verbatim so an attribute
    /// with an unknown Tunnel Type or non-zero reserved bits
    /// round-trips byte-for-byte.
    ///
    /// The filter DSL surfaces this attribute as `bgp.pmsi_tunnel`
    /// (read-only `bool` - `true` when the attribute is present,
    /// `false` when absent, mirroring BIRD's `EAF_TYPE_OPAQUE` +
    /// `T_ENUM_EMPTY` exposure so the canonical idiom
    /// `if defined(bgp.pmsi_tunnel) then reject;` translates
    /// faithfully).
    pub fn pmsi_tunnel(&self) -> Option<well_known::PmsiTunnel> {
        let a = self.get(AttrType::PmsiTunnel)?;
        well_known::PmsiTunnel::decode(&a.value)
    }
    /// True when a PMSI Tunnel attribute is physically present on
    /// the route (RFC 6514 section 5). Use this to distinguish "no
    /// attribute" from "present but malformed" - `pmsi_tunnel()`
    /// returns `None` for both, but `has_pmsi_tunnel()` reports
    /// the attribute's physical presence so the `defined(bgp.pmsi_tunnel)`
    /// filter DSL predicate can distinguish them exactly as BIRD's
    /// `defined(bgp_pmsi_tunnel)` does.
    pub fn has_pmsi_tunnel(&self) -> bool {
        self.get(AttrType::PmsiTunnel).is_some()
    }
    pub fn communities(&self) -> Vec<Community> {
        self.get(AttrType::Communities)
            .map(|a| Community::decode_set(&a.value))
            .unwrap_or_default()
    }
    /// True when the COMMUNITIES attribute contains `c`.
    pub fn has_community(&self, c: Community) -> bool {
        self.communities().contains(&c)
    }
    /// Attach a community to the COMMUNITIES attribute (idempotent).
    /// COMMUNITIES is optional transitive (RFC 1997 section 4).
    pub fn insert_community(&mut self, c: Community) {
        let mut set = self.communities();
        if set.contains(&c) {
            return;
        }
        set.push(c);
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true).set_transitive(true),
            AttrType::Communities,
            Community::encode_set(&set),
        ));
    }
    pub fn extended_communities(&self) -> Vec<ExtendedCommunity> {
        self.get(AttrType::ExtendedCommunities)
            .map(|a| ExtendedCommunity::decode_set(&a.value))
            .unwrap_or_default()
    }
    /// The route's LARGE_COMMUNITIES (RFC 8092 section 2); empty when absent.
    pub fn large_communities(&self) -> Vec<LargeCommunity> {
        self.get(AttrType::LargeCommunities)
            .map(|a| LargeCommunity::decode_set(&a.value))
            .unwrap_or_default()
    }
    /// Attach a large community (RFC 8092 section 2), idempotent.
    /// LARGE_COMMUNITIES is optional transitive.
    pub fn insert_large_community(&mut self, c: LargeCommunity) {
        let mut set = self.large_communities();
        if set.contains(&c) {
            return;
        }
        set.push(c);
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true).set_transitive(true),
            AttrType::LargeCommunities,
            LargeCommunity::encode_set(&set),
        ));
    }
    pub fn mp_reach(&self) -> Option<MpReach> {
        let a = self.get(AttrType::MpReachNlri)?;
        MpReach::decode(&a.value)
    }

    /// The (AFI, SAFI) carried by MP_REACH_NLRI, without decoding the
    /// NLRI. Unlike [`Self::mp_reach`], this works for families whose
    /// NLRI the plain decoder does not understand (RFC 8277 labelled
    /// unicast, RFC 7752 BGP-LS).
    pub fn mp_reach_family(&self) -> Option<NlriFamily> {
        let a = self.get(AttrType::MpReachNlri)?;
        read_family_prefix(&a.value)
    }

    /// Decode only the MP_REACH_NLRI header (family + next-hop), leaving
    /// the NLRI list empty. Use this for inspection that must also work
    /// for labelled families; decode their NLRI with the labelled-unicast
    /// helpers when the `labeled_unicast` feature is enabled.
    pub fn mp_reach_header(&self) -> Option<MpReach> {
        let a = self.get(AttrType::MpReachNlri)?;
        MpReach::decode_header(&a.value)
    }

    pub fn mp_unreach(&self) -> Option<MpUnreach> {
        let a = self.get(AttrType::MpUnreachNlri)?;
        MpUnreach::decode(&a.value)
    }

    /// The (AFI, SAFI) carried by MP_UNREACH_NLRI, without decoding the
    /// NLRI. See [`Self::mp_reach_family`].
    pub fn mp_unreach_family(&self) -> Option<NlriFamily> {
        let a = self.get(AttrType::MpUnreachNlri)?;
        read_family_prefix(&a.value)
    }

    /// Attach an MPLS label stack to this attribute set under the private
    /// [`AttrType::LrMplsLabelStack`] tag. The tag is never transmitted on
    /// the wire; it carries the label stack from a received BGP-LU UPDATE
    /// through the Loc-RIB so egress can put it back into the NLRI.
    #[cfg(feature = "labeled_unicast")]
    pub fn set_label_stack(&mut self, stack: &lr_mpls::LabelStack) {
        let value = stack.encode_4octet();
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::LrMplsLabelStack,
            value,
        ));
    }

    /// Read back the MPLS label stack previously attached with
    /// [`Self::set_label_stack`]. Returns `None` when the route carries no
    /// label stack (i.e. it is not a BGP-LU route).
    #[cfg(feature = "labeled_unicast")]
    pub fn label_stack(&self) -> Option<lr_mpls::LabelStack> {
        let a = self.get(AttrType::LrMplsLabelStack)?;
        lr_mpls::LabelStack::decode_4octet(&a.value).ok()
    }

    /// Attach the OSPF type-2 external metric (RFC 2328 section 16.4) to this
    /// attribute set under the private [`AttrType::LrOspfMetric2`] tag.
    /// The tag is never transmitted on the wire; it carries the type-2
    /// external metric the OSPF route computation extracted from a
    /// type-5 / type-7 LSA's E-bit+metric field through the Loc-RIB so
    /// the filter DSL's `ospf.metric2` field can surface it. Only
    /// attached to OSPFv2 / OSPFv3 routes whose `OspfKind::External`
    /// entry has `metric_type == ExternalMetricType::Type2`.
    ///
    /// `metric` is masked to the 24-bit OSPF external-metric width
    /// (RFC 2328 section 2.3 caps the metric at 24 bits; values above
    /// `0x00ff_ffff` are clipped, never overflow).
    pub fn set_ospf_metric2(&mut self, metric: u32) {
        let masked = metric & 0x00ff_ffff;
        let value = masked.to_be_bytes();
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::LrOspfMetric2,
            value.to_vec(),
        ));
    }

    /// Read back the OSPF type-2 external metric previously attached
    /// with [`Self::set_ospf_metric2`]. Returns `None` when the route
    /// carries no OSPF metric-2 attribute - i.e. it is not an OSPF
    /// type-2 external route (the OSPF route computation only attaches
    /// the tag for type-2 externals; intra-area, inter-area and
    /// type-1 external OSPF routes carry no `LrOspfMetric2` tag, as do
    /// all non-OSPF routes).
    ///
    /// A malformed value (not exactly 4 bytes) returns `None` - the
    /// codec rejects partial-width stores at decode. Callers that
    /// need to distinguish "absent" from "present but malformed"
    /// should consult [`Self::has_ospf_metric2`].
    pub fn ospf_metric2(&self) -> Option<u32> {
        let a = self.get(AttrType::LrOspfMetric2)?;
        if a.value.len() != 4 {
            return None;
        }
        Some(u32::from_be_bytes([
            a.value[0], a.value[1], a.value[2], a.value[3],
        ]))
    }

    /// True when an `LrOspfMetric2` attribute is physically present on
    /// the route (RFC 2328 section 16.4). Use this to distinguish "no
    /// attribute" from "present but malformed" - [`Self::ospf_metric2`]
    /// returns `None` for both, but `has_ospf_metric2()` reports the
    /// attribute's physical presence so the `defined(ospf.metric2)`
    /// filter DSL predicate can distinguish them exactly as BIRD's
    /// `defined(ospf_metric2)` does.
    pub fn has_ospf_metric2(&self) -> bool {
        self.get(AttrType::LrOspfMetric2).is_some()
    }

    /// Attach the OSPF advertising-router ID (RFC 2328 section A.4 `Advertising
    /// Router` field / RFC 5340 section A.4 the same field on every v3 LSA) to
    /// this attribute set under the private [`AttrType::LrOspfRouterId`]
    /// tag. The tag is never transmitted on the wire; it carries the
    /// 32-bit OSPF Router-ID of the router that originated the LSA the
    /// route was computed from (the Router-LSA's advertising router for
    /// intra-area stub routes; the Network-LSA's advertising router -
    /// the DR - for intra-area transit routes; the summary-LSA's
    /// advertising router - the ABR - for inter-area routes; the
    /// AS-external-LSA's advertising router - the ASBR - for external
    /// routes) through the Loc-RIB so the filter DSL's `ospf.router_id`
    /// field can surface it. Attached to every OSPFv2 / OSPFv3 route
    /// that has a known originating LSA; absent for non-OSPF routes.
    ///
    /// `router_id` is the raw 32-bit OSPF Router-ID (no masking - the
    /// field is 32-bit per RFC 2328 section A.4).
    pub fn set_ospf_router_id(&mut self, router_id: u32) {
        let value = router_id.to_be_bytes();
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::LrOspfRouterId,
            value.to_vec(),
        ));
    }

    /// Read back the OSPF advertising-router ID previously attached
    /// with [`Self::set_ospf_router_id`]. Returns `None` when the
    /// route carries no OSPF router-id attribute - i.e. it is not an
    /// OSPF route, or the OSPF route computation could not identify
    /// the originating LSA's advertising router.
    ///
    /// A malformed value (not exactly 4 bytes) returns `None` - the
    /// codec rejects partial-width stores at decode. Callers that need
    /// to distinguish "absent" from "present but malformed" should
    /// consult [`Self::has_ospf_router_id`].
    pub fn ospf_router_id(&self) -> Option<u32> {
        let a = self.get(AttrType::LrOspfRouterId)?;
        if a.value.len() != 4 {
            return None;
        }
        Some(u32::from_be_bytes([
            a.value[0], a.value[1], a.value[2], a.value[3],
        ]))
    }

    /// True when an `LrOspfRouterId` attribute is physically present on
    /// the route (RFC 2328 section A.4). Use this to distinguish "no
    /// attribute" from "present but malformed" - [`Self::ospf_router_id`]
    /// returns `None` for both, but `has_ospf_router_id()` reports the
    /// attribute's physical presence so the `defined(ospf.router_id)`
    /// filter DSL predicate can distinguish them exactly as BIRD's
    /// `defined(ospf_router_id)` does.
    pub fn has_ospf_router_id(&self) -> bool {
        self.get(AttrType::LrOspfRouterId).is_some()
    }

    /// Attach the Babel sequence number (RFC 8966 section 3.2 + section 4.6.9 -
    /// the 16-bit unsigned sequence number carried in every Update TLV) to this
    /// attribute set under the private [`AttrType::LrBabelSeqno`] tag. The tag
    /// is never transmitted on the wire; it carries the seqno the Babel route
    /// computation surfaced from `BabelRoute::seqno` through the Loc-RIB so the
    /// filter DSL's `babel.seqno` field can surface it. Attached to every Babel
    /// route the router's Babel runtime publishes; absent for non-Babel routes.
    pub fn set_babel_seqno(&mut self, seqno: u16) {
        let value = (u32::from(seqno)).to_be_bytes();
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::LrBabelSeqno,
            value.to_vec(),
        ));
    }

    /// Read back the Babel sequence number previously attached with
    /// [`Self::set_babel_seqno`]. Returns `None` when the route
    /// carries no Babel seqno attribute - i.e. it is not a Babel
    /// route (the Babel runtime is the only producer of the tag).
    ///
    /// A malformed value (not exactly 4 bytes) returns `None` - the
    /// codec rejects partial-width stores at decode. Callers that
    /// need to distinguish "absent" from "present but malformed"
    /// should consult [`Self::has_babel_seqno`].
    pub fn babel_seqno(&self) -> Option<u16> {
        let a = self.get(AttrType::LrBabelSeqno)?;
        if a.value.len() != 4 {
            return None;
        }
        Some(u16::from_be_bytes([a.value[2], a.value[3]]))
    }

    /// True when an `LrBabelSeqno` attribute is physically present on
    /// the route (RFC 8966 section 3.2). Use this to distinguish "no
    /// attribute" from "present but malformed" -
    /// [`Self::babel_seqno`] returns `None` for both, but
    /// `has_babel_seqno()` reports the attribute's physical presence
    /// so the `defined(babel.seqno)` filter DSL predicate can
    /// distinguish them exactly as BIRD's `defined(babel_seqno)`
    /// does.
    pub fn has_babel_seqno(&self) -> bool {
        self.get(AttrType::LrBabelSeqno).is_some()
    }

    /// Attach the Babel Router-ID (RFC 8966 section 3.2 + section 4.6.8 - the
    /// 64-bit EUI-64-style Router-ID carried in every Update TLV's
    /// Router-Id TLV) to this attribute set under the private
    /// [`AttrType::LrBabelRouterId`] tag. The tag is never
    /// transmitted on the wire; it carries the 64-bit Babel
    /// Router-ID of the router that originated the route's source
    /// (the upstream that injected the destination into the Babel
    /// network) through the Loc-RIB so the filter DSL's
    /// `babel.router_id` field can surface it. Attached to every
    /// Babel route the router's Babel runtime publishes; absent for
    /// non-Babel routes.
    pub fn set_babel_router_id(&mut self, router_id: u64) {
        let value = router_id.to_be_bytes();
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::LrBabelRouterId,
            value.to_vec(),
        ));
    }

    /// Read back the Babel Router-ID previously attached with
    /// [`Self::set_babel_router_id`]. Returns `None` when the
    /// route carries no Babel router-id attribute - i.e. it is not
    /// a Babel route (the Babel runtime is the only producer of
    /// the tag).
    ///
    /// A malformed value (not exactly 8 bytes) returns `None` - the
    /// codec rejects partial-width stores at decode. Callers that
    /// need to distinguish "absent" from "present but malformed"
    /// should consult [`Self::has_babel_router_id`].
    pub fn babel_router_id(&self) -> Option<u64> {
        let a = self.get(AttrType::LrBabelRouterId)?;
        if a.value.len() != 8 {
            return None;
        }
        Some(u64::from_be_bytes([
            a.value[0], a.value[1], a.value[2], a.value[3], a.value[4], a.value[5], a.value[6],
            a.value[7],
        ]))
    }

    /// True when an `LrBabelRouterId` attribute is physically
    /// present on the route (RFC 8966 section 3.2). Use this to distinguish
    /// "no attribute" from "present but malformed" -
    /// [`Self::babel_router_id`] returns `None` for both, but
    /// `has_babel_router_id()` reports the attribute's physical
    /// presence so the `defined(babel.router_id)` filter DSL
    /// predicate can distinguish them exactly as BIRD's
    /// `defined(babel_router_id)` does.
    pub fn has_babel_router_id(&self) -> bool {
        self.get(AttrType::LrBabelRouterId).is_some()
    }

    /// Attach the IGP metric to NEXT_HOP (RFC 4271 section 9.1.2.2 step (e))
    /// to this attribute set under the private [`AttrType::LrIgpMetric`]
    /// tag. The tag is never transmitted on the wire; it carries the
    /// IGP distance the embedder computed against its IGP RIB through
    /// the Loc-RIB so [`crate::best_path::BestPath::compare`] can read
    /// it for step 7 of the decision process - lower metric wins;
    /// an absent tag is treated as `u32::MAX` (worst). The daemon
    /// sets this when it has access to the IGP RIB (OSPF / Babel
    /// route to the route's `next_hop`); embedders without an IGP
    /// RIB leave it absent and the comparator falls back to the
    /// remaining tiebreakers.
    ///
    /// `metric` is masked to `u32::MAX` (no overflow - the comparator
    /// compares `u32` directly, and OSPF metrics fit in 24 bits while
    /// Babel metrics fit in 16 bits so the masked region is unused).
    pub fn set_igp_metric(&mut self, metric: u32) {
        let value = metric.to_be_bytes();
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::LrIgpMetric,
            value.to_vec(),
        ));
    }

    /// Read back the IGP metric to NEXT_HOP previously attached with
    /// [`Self::set_igp_metric`]. Returns `None` when the route carries
    /// no IGP metric - i.e. the embedder has no IGP RIB (or has not
    /// wired the per-route injection yet), so the comparator falls
    /// back to the remaining tiebreakers. A malformed value (not
    /// exactly 4 bytes) returns `None` - the codec rejects
    /// partial-width stores at decode.
    pub fn igp_metric(&self) -> Option<u32> {
        let a = self.get(AttrType::LrIgpMetric)?;
        if a.value.len() != 4 {
            return None;
        }
        Some(u32::from_be_bytes([
            a.value[0], a.value[1], a.value[2], a.value[3],
        ]))
    }

    /// True when an `LrIgpMetric` attribute is physically present on
    /// the route. Use this to distinguish "no metric" from "present
    /// but malformed" - [`Self::igp_metric`] returns `None` for both.
    pub fn has_igp_metric(&self) -> bool {
        self.get(AttrType::LrIgpMetric).is_some()
    }

    /// Attach the route-flap figure of merit (RFC 2439 section 4.1.2) to
    /// this attribute set under the private [`AttrType::LrDampFom`]
    /// tag. The tag is never transmitted on the wire; the damping
    /// import hook stamps it on every imported route whose prefix
    /// carries flap history, and the exchange-plane egress path reads
    /// it back (via [`Self::damp_fom`]) to fill the feasibility
    /// hint's `damp FoM` field. The caller skips the stamp for a
    /// zero FoM so a stable route keeps its attribute identity.
    ///
    /// `fom` is the table's `f64` FoM saturating at `u16::MAX`.
    pub fn set_damp_fom(&mut self, fom: u16) {
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::LrDampFom,
            fom.to_be_bytes().to_vec(),
        ));
    }

    /// Read back the route-flap figure of merit previously attached
    /// with [`Self::set_damp_fom`]. Returns `None` when the route
    /// carries no FoM - damping is off, or the prefix has no flap
    /// history - which every consumer maps to the documented "off"
    /// value 0. A malformed value (not exactly 2 bytes) also returns
    /// `None`.
    pub fn damp_fom(&self) -> Option<u16> {
        let a = self.get(AttrType::LrDampFom)?;
        if a.value.len() != 2 {
            return None;
        }
        Some(u16::from_be_bytes([a.value[0], a.value[1]]))
    }

    /// Attach the peer's transport source address to this attribute
    /// set under the private
    /// [`AttrType::LrPeerSourceAddress`] tag - the input to lr's
    /// step-8 tiebreak (past the RFC 4271 section 9.1.2.2 (a)-(g) list).
    /// The tag is never transmitted on the wire; it carries the IP
    /// address the peer's
    /// transport-level connection originates from, which is the
    /// address the BGP NEXT_HOP gets compared against at step 8 - a
    /// route whose NEXT_HOP is the peer's own transport source is the
    /// route the peer originated (IGP cost zero by construction),
    /// winning over a route the peer re-advertises (the NEXT_HOP
    /// points elsewhere).
    ///
    /// The daemon sets this on every BGP route learned from a peer
    /// whose transport source is known (inbound peer matched against
    /// the configured `address`; outbound peer is the configured
    /// `address`); embedders using the FFI or the programmatic API
    /// without a known peer source leave it absent.
    ///
    /// Value layout: 4 bytes for an IPv4 address, 16 bytes for an
    /// IPv6 address (the raw `IpAddr` octets - no discriminator byte;
    /// the address family is implied by the length).
    pub fn set_peer_source_address(&mut self, addr: IpAddr) {
        let value: Vec<u8> = match addr {
            IpAddr::V4(b) => b.to_vec(),
            IpAddr::V6(b) => b.to_vec(),
        };
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::LrPeerSourceAddress,
            value,
        ));
    }

    /// Attach the advertising peer's BGP Identifier (the
    /// `LrPeerBgpId` private tag). The best-path comparator's step 10
    /// reads it back via [`Self::peer_bgp_id`] when the route carries
    /// no ORIGINATOR_ID.
    pub fn set_peer_bgp_id(&mut self, id: u32) {
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::LrPeerBgpId,
            id.to_be_bytes().to_vec(),
        ));
    }

    /// Read back the peer's transport source address previously
    /// attached with [`Self::set_peer_source_address`]. Returns `None`
    /// when the route carries no peer source attribute (FFI sessions
    /// or redistributed BGP routes whose transport origin is not
    /// known). A malformed value (not 4 or 16 bytes) returns `None`.
    pub fn peer_source_address(&self) -> Option<IpAddr> {
        let a = self.get(AttrType::LrPeerSourceAddress)?;
        match a.value.len() {
            4 => {
                let mut b = [0u8; 4];
                b.copy_from_slice(&a.value);
                Some(IpAddr::V4(b))
            }
            16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&a.value);
                Some(IpAddr::V6(b))
            }
            _ => None,
        }
    }

    /// The advertising peer's BGP Identifier (the `LrPeerBgpId`
    /// private tag), when the embedder knows it. The best-path
    /// comparator's step 10 substitutes this for a missing
    /// ORIGINATOR_ID - the FRR/BIRD behaviour for the RFC 5004
    /// router-id tiebreak.
    pub fn peer_bgp_id(&self) -> Option<u32> {
        let a = self.get(AttrType::LrPeerBgpId)?;
        if a.value.len() != 4 {
            return None;
        }
        Some(u32::from_be_bytes([
            a.value[0], a.value[1], a.value[2], a.value[3],
        ]))
    }

    /// True when an `LrPeerSourceAddress` attribute is physically
    /// present on the route. Use this to distinguish "no peer source"
    /// from "present but malformed" - [`Self::peer_source_address`]
    /// returns `None` for both.
    pub fn has_peer_source_address(&self) -> bool {
        self.get(AttrType::LrPeerSourceAddress).is_some()
    }

    /// Attach the peer-health tier under the private
    /// [`AttrType::LrPeerHealthTier`] tag. `tier` is clamped to
    /// `0..=3`; values above 3 clamp to 3 (most-degraded).
    pub fn set_peer_health_tier(&mut self, tier: u8) {
        let v = tier.min(3);
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::LrPeerHealthTier,
            vec![v],
        ));
    }

    /// Read back the peer-health tier. `None` = absent (treated as
    /// L0 by selection). `Some(0..=3)` = the stamped tier.
    pub fn peer_health_tier(&self) -> Option<u8> {
        let a = self.get(AttrType::LrPeerHealthTier)?;
        if a.value.is_empty() {
            return Some(0);
        }
        Some(a.value[0].min(3))
    }

    pub fn has_peer_health_tier(&self) -> bool {
        self.get(AttrType::LrPeerHealthTier).is_some()
    }

    /// Attach the peer-health stale flag.
    pub fn set_peer_health_stale(&mut self, stale: bool) {
        self.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::LrPeerHealthStale,
            vec![if stale { 1 } else { 0 }],
        ));
    }

    /// Read back the stale flag. `false` = absent or fresh.
    pub fn peer_health_stale(&self) -> bool {
        self.get(AttrType::LrPeerHealthStale)
            .map(|a| !a.value.is_empty() && a.value[0] != 0)
            .unwrap_or(false)
    }

    pub fn has_peer_health_stale(&self) -> bool {
        self.get(AttrType::LrPeerHealthStale).is_some()
    }

    /// Decode MP_REACH_NLRI with RFC 7911 Add-Path awareness: `add_path`
    /// decides, per address family, whether each NLRI entry carries a
    /// 4-octet path identifier (the family is read from the attribute value
    /// itself before decoding the entries).
    pub fn mp_reach_with(&self, add_path: impl Fn(NlriFamily) -> bool) -> Option<MpReach> {
        let a = self.get(AttrType::MpReachNlri)?;
        let family = read_family_prefix(&a.value)?;
        MpReach::decode_ex(&a.value, add_path(family))
    }

    /// Decode MP_UNREACH_NLRI with RFC 7911 Add-Path awareness - see
    /// [`Self::mp_reach_with`].
    pub fn mp_unreach_with(&self, add_path: impl Fn(NlriFamily) -> bool) -> Option<MpUnreach> {
        let a = self.get(AttrType::MpUnreachNlri)?;
        let family = read_family_prefix(&a.value)?;
        MpUnreach::decode_ex(&a.value, add_path(family))
    }
}

/// Read the (AFI, SAFI) prefix of an MP_REACH/MP_UNREACH attribute value.
fn read_family_prefix(value: &[u8]) -> Option<lr_core::nlri::NlriFamily> {
    if value.len() < 3 {
        return None;
    }
    Some(lr_core::nlri::NlriFamily {
        afi: u16::from_be_bytes([value[0], value[1]]),
        safi: value[2],
    })
}

/// Stamp the private `LrPeerSourceAddress` tag on the contiguous
/// [`Attributes`] bag, in place - the bag-form counterpart of
/// [`PathAttributes::set_peer_source_address`]. The router applies
/// this stamp to every route a session learns; routing the stamp
/// through the map form (bag -> `PathAttributes` -> bag) rebuilt one
/// heap allocation per attribute the route carries just to attach two
/// tags. The bag's splice-based insert copies the buffer only when
/// clones share it, and the import side re-interns the stamped form
/// immediately after.
pub fn stamp_peer_source_address(bag: &mut Attributes, addr: IpAddr) {
    bag.insert(Attribute {
        tag: AttrTag(AttrType::LrPeerSourceAddress.to_u8()),
        flags: PathAttrFlags::new().set_optional(true).0,
        value: addr.octets().to_vec(),
    });
}

/// Stamp the private `LrPeerBgpId` tag on the bag, in place - the
/// bag-form counterpart of [`PathAttributes::set_peer_bgp_id`]; see
/// [`stamp_peer_source_address`] for why the stamp must not rebuild
/// the map form.
pub fn stamp_peer_bgp_id(bag: &mut Attributes, id: u32) {
    bag.insert(Attribute {
        tag: AttrTag(AttrType::LrPeerBgpId.to_u8()),
        flags: PathAttrFlags::new().set_optional(true).0,
        value: id.to_be_bytes().to_vec(),
    });
}

/// Decode the AS_PATH at its stored canonical width straight from the
/// bag. [`PathAttributes::as_path`] builds the map form first - one
/// heap allocation per attribute the route carries - which a caller
/// reading a single attribute must not pay: this walks the bag's
/// tag-sorted entries to the tag-2 view and decodes its value slice.
/// The stored width is 4-byte (the FSM normalizes AS_PATH on the way
/// in); the value is never a 2-byte legacy form on a route the FSM
/// decoded.
pub fn as_path_from_bag(attrs: &Attributes) -> Option<AsPath> {
    let view = attrs.get(AttrTag(AttrType::AsPath.to_u8()))?;
    AsPath::decode_4(view.value)
}

impl From<PathAttributes> for Attributes {
    fn from(p: PathAttributes) -> Self {
        let mut out = Self::new();
        for a in p.attrs {
            out.insert(Attribute {
                tag: AttrTag(a.attr_type.to_u8()),
                flags: a.flags.0,
                value: a.value,
            });
        }
        out
    }
}

impl From<Attributes> for PathAttributes {
    fn from(a: Attributes) -> Self {
        let mut out = Self::new();
        for attr in a.iter().map(Attribute::from) {
            out.insert(PathAttribute {
                flags: PathAttrFlags(attr.flags),
                attr_type: AttrType::from_u8(attr.tag.0),
                value: attr.value,
            });
        }
        out
    }
}
