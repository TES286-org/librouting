//! BGP capabilities (RFC 5492 + RFC 4760 MP-BGP + RFC 4893 4-byte AS +
//! RFC 7911 AddPath + RFC 4724 Graceful Restart + RFC 7313 Enhanced RR +
//! RFC 5549 Extended Next-Hop + RFC 9494 Long-Lived Graceful Restart +
//! the 2.x capability block: RFC 5291 ORF, RFC 8654 Extended Message,
//! RFC 9234 BGP Role, draft-walton-bgp-hostname-capability-02 FQDN,
//! draft-ietf-idr-bgp-bfd-strict-mode-19 BFD Strict-Mode,
//! draft-abraitis-bgp-version-capability-18 Software Version,
//! draft-ietf-idr-addpath-paths-limit-00 PATHS-LIMIT and
//! draft-ietf-idr-linklocal-capability-06 Link-Local Next Hop).
//!
//! Codec methods for the 2.x capability block live in
//! [`crate::capabilities_extra`] (`impl Capability` blocks; the type
//! is the same one this module declares).

use core::fmt;

/// Capability codes (subset; see IANA BGP Capability Codes registry).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CapabilityCode {
    /// RFC 4760: Multiprotocol extensions
    MultiprotocolExtensions = 1,
    /// RFC 2918: Route refresh
    RouteRefresh = 2,
    /// RFC 5291: Outbound Route Filtering (ORF)
    Orf = 3,
    /// RFC 5549: Extended Next-Hop for IPv4 NLRI over IPv6 transport
    ExtendedNextHop = 5,
    /// RFC 5492: Extended message support
    ExtendedMessage = 6,
    /// RFC 9234: BGP Role capability
    BgpRole = 9,
    /// RFC 4724: Graceful restart
    GracefulRestart = 64,
    /// RFC 4893: 4-byte AS number
    FourOctetAs = 65,
    /// RFC 7911: AddPath
    AddPath = 69,
    /// RFC 7313: Enhanced route refresh
    EnhancedRouteRefresh = 70,
    /// RFC 9494: Long-Lived Graceful Restart
    LongLivedGracefulRestart = 71,
    /// draft-walton-bgp-hostname-capability-02: FQDN/Hostname
    Fqdn = 73,
    /// draft-ietf-idr-bgp-bfd-strict-mode-19: BFD Strict-Mode
    BfdStrictMode = 74,
    /// draft-abraitis-bgp-version-capability-18: Software Version
    SoftwareVersion = 75,
    /// draft-ietf-idr-addpath-paths-limit-00: PATHS-LIMIT
    PathsLimit = 76,
    /// draft-ietf-idr-linklocal-capability-06: Link-Local Next Hop
    LinkLocalNextHop = 77,
    /// Unknown
    Other(u8),
}

impl CapabilityCode {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::MultiprotocolExtensions,
            2 => Self::RouteRefresh,
            3 => Self::Orf,
            5 => Self::ExtendedNextHop,
            6 => Self::ExtendedMessage,
            9 => Self::BgpRole,
            64 => Self::GracefulRestart,
            65 => Self::FourOctetAs,
            69 => Self::AddPath,
            70 => Self::EnhancedRouteRefresh,
            71 => Self::LongLivedGracefulRestart,
            73 => Self::Fqdn,
            74 => Self::BfdStrictMode,
            75 => Self::SoftwareVersion,
            76 => Self::PathsLimit,
            77 => Self::LinkLocalNextHop,
            _ => Self::Other(v),
        }
    }
}

impl fmt::Display for CapabilityCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CapabilityCode({})", self.to_u8())
    }
}

impl CapabilityCode {
    pub fn to_u8(self) -> u8 {
        match self {
            Self::MultiprotocolExtensions => 1,
            Self::RouteRefresh => 2,
            Self::Orf => 3,
            Self::ExtendedNextHop => 5,
            Self::ExtendedMessage => 6,
            Self::BgpRole => 9,
            Self::GracefulRestart => 64,
            Self::FourOctetAs => 65,
            Self::AddPath => 69,
            Self::EnhancedRouteRefresh => 70,
            Self::LongLivedGracefulRestart => 71,
            Self::Fqdn => 73,
            Self::BfdStrictMode => 74,
            Self::SoftwareVersion => 75,
            Self::PathsLimit => 76,
            Self::LinkLocalNextHop => 77,
            Self::Other(v) => v,
        }
    }
}

/// A capability as carried in the OPEN optional parameter (RFC 5492).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    pub code: CapabilityCode,
    pub value: Vec<u8>,
}

/// A capability whose value exceeds the one-octet length field
/// (255 octets) of the RFC 5492 section 3 wire form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "capability {} value is {} octets; the RFC 5492 section 3 length field caps it at 255",
    self.code,
    self.len
)]
pub struct CapabilityLengthError {
    /// The capability code that could not be encoded.
    pub code: CapabilityCode,
    /// The capability value length in octets (greater than 255).
    pub len: usize,
}

impl Capability {
    pub fn new(code: CapabilityCode, value: Vec<u8>) -> Self {
        Self { code, value }
    }

    /// 4-byte AS capability (RFC 4893). Value = 4-byte ASN.
    pub fn four_octet_as(asn: u32) -> Self {
        Self::new(CapabilityCode::FourOctetAs, asn.to_be_bytes().to_vec())
    }

    pub fn as_four_octet(&self) -> Option<u32> {
        if self.code != CapabilityCode::FourOctetAs || self.value.len() != 4 {
            return None;
        }
        Some(u32::from_be_bytes([
            self.value[0],
            self.value[1],
            self.value[2],
            self.value[3],
        ]))
    }

    /// Multiprotocol capability (RFC 4760). Value = AFI(2) | reserved(1) | SAFI(1).
    pub fn multiprotocol(afi: u16, safi: u8) -> Self {
        let mut v = Vec::with_capacity(4);
        v.extend_from_slice(&afi.to_be_bytes());
        v.push(0);
        v.push(safi);
        Self::new(CapabilityCode::MultiprotocolExtensions, v)
    }

    pub fn as_multiprotocol(&self) -> Option<(u16, u8)> {
        if self.code != CapabilityCode::MultiprotocolExtensions || self.value.len() != 4 {
            return None;
        }
        let afi = u16::from_be_bytes([self.value[0], self.value[1]]);
        let safi = self.value[3];
        Some((afi, safi))
    }

    /// Extended Next-Hop capability (RFC 5549 section 4, RFC 8950 section 4).
    /// The value is a sequence of 6-byte tuples
    /// `<NLRI AFI:2, NLRI SAFI:2, Nexthop AFI:2>`. A tuple `(1, 1, 2)` says
    /// "IPv4 unicast NLRI may be resolved over an IPv6 next-hop."
    pub fn extended_next_hop(tuples: &[(u16, u8, u16)]) -> Self {
        let mut v = Vec::with_capacity(tuples.len() * 6);
        for (nlri_afi, nlri_safi, nh_afi) in tuples {
            v.extend_from_slice(&nlri_afi.to_be_bytes());
            // RFC 5549 section 4 encodes the SAFI as 2 octets; real SAFI values
            // are < 256 so the high byte is zero. BIRD writes a reserved
            // zero byte in the same position - the two forms are
            // wire-identical.
            v.extend_from_slice(&(*nlri_safi as u16).to_be_bytes());
            v.extend_from_slice(&nh_afi.to_be_bytes());
        }
        Self::new(CapabilityCode::ExtendedNextHop, v)
    }

    /// Decode the RFC 5549 Extended Next-Hop capability value into its
    /// `(NLRI AFI, NLRI SAFI, Nexthop AFI)` tuples. Returns `None` when
    /// the value length is not a multiple of 6 - the RFC 5549 section 4 /
    /// RFC 8950 section 4 wire form `<AFI:2, SAFI:2, Nexthop-AFI:2>`, which is
    /// also what BIRD 2.x and FRR encode and the only length both accept
    /// (each rejects non-multiples of 6 with an OPEN error).
    pub fn as_extended_next_hop(&self) -> Option<Vec<(u16, u8, u16)>> {
        if self.code != CapabilityCode::ExtendedNextHop {
            return None;
        }
        if !self.value.len().is_multiple_of(6) {
            return None;
        }
        let mut out = Vec::new();
        for t in self.value.as_chunks::<6>().0 {
            let nlri_afi = u16::from_be_bytes([t[0], t[1]]);
            // 2-octet SAFI; reject values that do not fit the 1-octet
            // model used across the rest of the codec rather than
            // silently truncating.
            let nlri_safi = u16::from_be_bytes([t[2], t[3]]);
            if nlri_safi > u8::MAX as u16 {
                return None;
            }
            let nh_afi = u16::from_be_bytes([t[4], t[5]]);
            out.push((nlri_afi, nlri_safi as u8, nh_afi));
        }
        Some(out)
    }

    pub fn route_refresh() -> Self {
        Self::new(CapabilityCode::RouteRefresh, Vec::new())
    }

    /// AddPath capability (RFC 7911 section 4.4). Value = repeated
    /// `<AFI:2, SAFI:1, Send/Receive:1>` tuples where the Send/Receive
    /// field is 1 = receive (willing to receive multiple paths),
    /// 2 = send, 3 = both.
    pub fn add_path(families: &[(u16, u8, bool, bool)]) -> Self {
        let mut v = Vec::with_capacity(families.len() * 4);
        for (afi, safi, send, recv) in families {
            v.extend_from_slice(&afi.to_be_bytes());
            v.push(*safi);
            v.push((*recv as u8) | ((*send as u8) << 1));
        }
        Self::new(CapabilityCode::AddPath, v)
    }

    /// Enhanced Route Refresh capability (RFC 7313, code 70).
    pub fn enhanced_rr() -> Self {
        Self::new(CapabilityCode::EnhancedRouteRefresh, Vec::new())
    }

    /// Decode the RFC 7911 AddPath capability (code 69): a sequence of
    /// `<AFI:2, SAFI:1, Send/Receive:1>` tuples. The Send/Receive field is
    /// 1 = receive (the sender is willing to receive multiple paths),
    /// 2 = send, 3 = both (RFC 7911 section 4.4). Returns `(afi, safi, send,
    /// recv)` per family.
    pub fn as_add_path(&self) -> Option<Vec<(u16, u8, bool, bool)>> {
        // RFC 7911 section 4.4 fixes each tuple at four octets. A trailing
        // partial tuple is malformed; ignoring it would silently
        // negotiate a direction the peer never advertised.
        if self.code != CapabilityCode::AddPath
            || self.value.is_empty()
            || !self.value.len().is_multiple_of(4)
        {
            return None;
        }
        let mut out = Vec::new();
        for t in self.value.as_chunks::<4>().0 {
            let afi = u16::from_be_bytes([t[0], t[1]]);
            let send = t[3] & 0x02 != 0;
            let recv = t[3] & 0x01 != 0;
            out.push((afi, t[2], send, recv));
        }
        Some(out)
    }

    /// Graceful Restart capability (RFC 4724 section 3). `restart_flags` is a
    /// 4-bit field (bit 0x8 = Restart State, R); `restart_time_secs` is a
    /// 12-bit field. `families` lists `(afi, safi, forwarding_state)`
    /// tuples - a family is only listed when the speaker can preserve its
    /// state; per RFC 4724 section 4.2 the receiving speaker retains routes
    /// exactly for the listed families.
    pub fn graceful_restart(
        restart_flags: u8,
        restart_time_secs: u16,
        families: &[(u16, u8, bool)],
    ) -> Self {
        let encoded = (u16::from(restart_flags & 0x0f) << 12) | (restart_time_secs & 0x0fff);
        let mut v = encoded.to_be_bytes().to_vec();
        v.reserve(families.len() * 4);
        for (afi, safi, forwarding) in families {
            v.extend_from_slice(&afi.to_be_bytes());
            v.push(*safi);
            v.push(Self::GR_AF_FLAG_F * *forwarding as u8);
        }
        Self::new(CapabilityCode::GracefulRestart, v)
    }

    /// AF flags bit (RFC 4724 section 3): forwarding state preserved for the
    /// address family.
    const GR_AF_FLAG_F: u8 = 0x80;

    /// Decode the RFC 4724 restart flags and time from a capability.
    pub fn as_graceful_restart(&self) -> Option<(u8, u16)> {
        if self.code != CapabilityCode::GracefulRestart || self.value.len() < 2 {
            return None;
        }
        let encoded = u16::from_be_bytes([self.value[0], self.value[1]]);
        Some(((encoded >> 12) as u8, encoded & 0x0fff))
    }

    /// Decode the RFC 4724 per-address-family tuples: `(afi, safi,
    /// forwarding_state)`. An empty list means GR was negotiated without
    /// retaining any family (RFC 4724 section 4.2: nothing is retained).
    pub fn as_graceful_restart_families(&self) -> Option<Vec<(u16, u8, bool)>> {
        // RFC 4724 section 3: two octets of restart flags/time followed by
        // four-octet per-family tuples. Reject a partial tail rather
        // than silently retaining fewer families than advertised.
        if self.code != CapabilityCode::GracefulRestart
            || self.value.len() < 2
            || !(self.value.len() - 2).is_multiple_of(4)
        {
            return None;
        }
        let mut out = Vec::new();
        for t in self.value[2..].as_chunks::<4>().0 {
            let afi = u16::from_be_bytes([t[0], t[1]]);
            out.push((afi, t[2], t[3] & Self::GR_AF_FLAG_F != 0));
        }
        Some(out)
    }

    /// Long-Lived Graceful Restart capability (RFC 9494 section 3.1). The value
    /// is a sequence of `<AFI:2, SAFI:1, Flags:1, LLST:3>` tuples, where the
    /// flags field carries the F bit (0x80) and LLST is a 24-bit stale time in
    /// seconds.
    pub fn long_lived_gr(families: &[(u16, u8, bool, u32)]) -> Self {
        let mut v = Vec::with_capacity(families.len() * 7);
        for (afi, safi, forwarding, stale_time) in families {
            v.extend_from_slice(&afi.to_be_bytes());
            v.push(*safi);
            v.push(Self::llgr_flags(*forwarding));
            v.extend_from_slice(&stale_time.to_be_bytes()[1..]); // low 24 bits
        }
        Self::new(CapabilityCode::LongLivedGracefulRestart, v)
    }

    /// F bit (RFC 9494 section 3.1): forwarding state preserved during restart.
    const LLGR_FLAG_F: u8 = 0x80;

    fn llgr_flags(forwarding: bool) -> u8 {
        Self::LLGR_FLAG_F * forwarding as u8
    }

    /// Decode the RFC 9494 LLGR tuples: `(afi, safi, forwarding_bit,
    /// stale_time_secs)` per address family.
    pub fn as_long_lived_gr(&self) -> Option<Vec<(u16, u8, bool, u32)>> {
        if self.code != CapabilityCode::LongLivedGracefulRestart
            || !self.value.len().is_multiple_of(7)
        {
            return None;
        }
        let mut out = Vec::with_capacity(self.value.len() / 7);
        for t in self.value.as_chunks::<7>().0 {
            let afi = u16::from_be_bytes([t[0], t[1]]);
            let safi = t[2];
            let forwarding = t[3] & Self::LLGR_FLAG_F != 0;
            let stale_time = u32::from_be_bytes([0, t[4], t[5], t[6]]);
            out.push((afi, safi, forwarding, stale_time));
        }
        Some(out)
    }

    /// Encode all capabilities as the OPEN optional-parameter value
    /// (param_type=2). Each capability is encoded as
    /// `(code:1, len:1, value:0..)` per RFC 5492 section 3.
    ///
    /// Capabilities whose value exceeds the one-octet length field (255
    /// octets) are omitted rather than truncated. Use
    /// [`Capability::try_encode_set`] to detect that case; all the
    /// constructors bound their values to what the wire format can
    /// carry.
    pub fn encode_set(set: &[Capability]) -> Vec<u8> {
        let mut out = Vec::new();
        for c in set {
            if c.value.len() > u8::MAX as usize {
                continue;
            }
            out.push(c.code.to_u8());
            out.push(c.value.len() as u8);
            out.extend_from_slice(&c.value);
        }
        out
    }

    /// Like [`Capability::encode_set`], but returns
    /// [`CapabilityLengthError`] for the first capability whose value
    /// exceeds the one-octet length field of RFC 5492 section 3.
    pub fn try_encode_set(set: &[Capability]) -> Result<Vec<u8>, CapabilityLengthError> {
        let mut out = Vec::new();
        for c in set {
            let len = c.value.len();
            if len > u8::MAX as usize {
                return Err(CapabilityLengthError { code: c.code, len });
            }
            out.push(c.code.to_u8());
            out.push(len as u8);
            out.extend_from_slice(&c.value);
        }
        Ok(out)
    }

    /// Decode the value field of an OPEN optional parameter of type 2
    /// (RFC 5492 section 3). The chain must be internally consistent: a
    /// capability header or value that overruns the parameter's value
    /// is a malformed OPEN (RFC 4271 section 6.2), not a cue to stop
    /// parsing. FRR's `bgp_capability_parse` rejects the session on
    /// the same input; the old lenient decode dropped the truncated
    /// capability and every capability behind it, so one corrupt
    /// length could hide the Four-Octet-AS capability and silently
    /// downgrade the session to 2-byte AS_PATH (RFC 6793 section 4.2.2).
    pub fn decode_set(value: &[u8]) -> Result<Vec<Capability>, CapabilityDecodeError> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < value.len() {
            if i + 2 > value.len() {
                return Err(CapabilityDecodeError::header(value.len() - i));
            }
            let code = CapabilityCode::from_u8(value[i]);
            let len = value[i + 1] as usize;
            i += 2;
            if i + len > value.len() {
                return Err(CapabilityDecodeError::value(code, value.len()));
            }
            out.push(Capability::new(code, value[i..i + len].to_vec()));
            i += len;
        }
        Ok(out)
    }
}

/// A malformed capability chain inside an OPEN optional parameter: a
/// capability header or a capability value overruns the parameter's
/// value field.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CapabilityDecodeError {
    /// The chain ends inside a capability header (fewer than two
    /// octets left for `code` and `length`).
    #[error(
        "capability header overruns the optional parameter value: {remaining} trailing octet(s)"
    )]
    Header { remaining: usize },
    /// A capability's declared value length overruns the parameter's
    /// value field.
    #[error("capability {code} value overruns the optional parameter value ({value_len} octets)")]
    Value {
        code: CapabilityCode,
        value_len: usize,
    },
}

impl CapabilityDecodeError {
    fn header(remaining: usize) -> Self {
        Self::Header { remaining }
    }

    fn value(code: CapabilityCode, value_len: usize) -> Self {
        Self::Value { code, value_len }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5492 section 3 fixes the capability length at one octet. An
    /// oversized value cannot be represented: `encode_set` must drop
    /// it rather than write a wrapped length and corrupt the OPEN.
    #[test]
    fn encode_set_omits_oversized_capability() {
        let ok1 = Capability::four_octet_as(64512);
        let oversized = Capability::new(CapabilityCode::Other(200), vec![0xab; 256]);
        let ok2 = Capability::extended_message();
        let wire = Capability::encode_set(&[ok1.clone(), oversized.clone(), ok2.clone()]);
        let decoded = Capability::decode_set(&wire).unwrap();
        assert_eq!(decoded, vec![ok1.clone(), ok2.clone()]);

        let err = Capability::try_encode_set(&[ok1, oversized.clone(), ok2]).unwrap_err();
        assert_eq!(err.code, CapabilityCode::Other(200));
        assert_eq!(err.len, 256);
        assert!(err.to_string().contains("256"));
    }

    /// A capability chain that is internally inconsistent is a
    /// malformed OPEN (RFC 4271 section 6.2), not a cue to stop parsing:
    /// FRR's `bgp_capability_parse` and BIRD's `bgp_read_capabilities`
    /// both answer an Open Message Error NOTIFICATION for a truncated
    /// header or an overrun value. The decoder must reject, never
    /// truncate - the old lenient decode hid the truncated capability
    /// and every capability behind it (a corrupt Four-Octet-AS length
    /// silently downgraded the session to 2-byte AS_PATH, RFC 6793
    /// section 4.2.2).
    #[test]
    fn decode_set_rejects_a_malformed_chain() {
        // A value length that overruns the chain: the Four-Octet-AS
        // header promises 4 octets but only 3 remain.
        let wire = [0x41, 0x04, 0x00, 0x01, 0x11];
        let err = Capability::decode_set(&wire).unwrap_err();
        assert_eq!(
            err,
            CapabilityDecodeError::Value {
                code: CapabilityCode::FourOctetAs,
                value_len: 5,
            }
        );
        assert!(err.to_string().contains("65"));

        // A chain that ends inside a capability header: a dangling
        // code octet with no length octet behind it.
        let wire = [0x41, 0x00, 0x02];
        assert_eq!(
            Capability::decode_set(&wire).unwrap_err(),
            CapabilityDecodeError::Header { remaining: 1 }
        );

        // A corrupt length must not hide the capabilities behind it:
        // the same chain, with a valid length, decodes both. The old
        // `break` returned only the first.
        let good = [
            0x41, 0x04, 0x00, 0x01, 0x11, 0x70, // AS4: 70000
            0x02, 0x00, // Route Refresh
        ];
        let caps = Capability::decode_set(&good).unwrap();
        assert_eq!(caps.len(), 2);
        assert_eq!(caps[0].as_four_octet(), Some(70000));
        assert_eq!(caps[1].code, CapabilityCode::RouteRefresh);

        // An empty chain carries no capabilities and is well-formed.
        assert_eq!(Capability::decode_set(&[]).unwrap(), Vec::new());
    }

    #[test]
    fn encode_set_accepts_the_255_octet_boundary() {
        let cap = Capability::new(CapabilityCode::Other(201), vec![7; 255]);
        let wire = Capability::try_encode_set(std::slice::from_ref(&cap)).unwrap();
        assert_eq!(wire.len(), 257); // code + length + value
        assert_eq!(wire[1], 255);
        assert_eq!(Capability::decode_set(&wire).unwrap(), vec![cap]);
    }

    #[test]
    fn four_octet_as_roundtrip() {
        let cap = Capability::four_octet_as(70000);
        let v = Capability::encode_set(&[cap]);
        let dec = Capability::decode_set(&v).unwrap();
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].as_four_octet(), Some(70000));
    }

    #[test]
    fn multiprotocol_roundtrip() {
        let cap = Capability::multiprotocol(2, 1);
        let v = Capability::encode_set(&[cap]);
        let dec = Capability::decode_set(&v).unwrap();
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].as_multiprotocol(), Some((2, 1)));
    }

    /// RFC 5549 section 4 / RFC 8950 section 4: capability code 5, value =
    /// repeated 6-byte tuples `<NLRI AFI:2, NLRI SAFI:2, Nexthop AFI:2>`.
    #[test]
    fn extended_next_hop_roundtrip() {
        let cap = Capability::extended_next_hop(&[(1, 1, 2)]);
        assert_eq!(cap.code.to_u8(), 5);
        assert_eq!(CapabilityCode::from_u8(5), CapabilityCode::ExtendedNextHop);
        assert_eq!(cap.value.len(), 6);
        let v = Capability::encode_set(&[cap]);
        let dec = Capability::decode_set(&v).unwrap();
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].as_extended_next_hop(), Some(vec![(1, 1, 2)]));
    }

    /// The (1,1,2) tuple must serialize to the exact bytes BIRD 2.x and
    /// FRR put on the wire (verified against bird-2.17 `packets.c`
    /// `put_af4` + `put_u16(buf+4)` and FRR 10.2 `bgp_open.c`
    /// `stream_putw(pkt_afi) / stream_putw(pkt_safi) / stream_putw(AFI_IP6)`).
    #[test]
    fn extended_next_hop_wire_bytes_match_bird_and_frr() {
        let cap = Capability::extended_next_hop(&[(1, 1, 2)]);
        assert_eq!(cap.value, vec![0x00, 0x01, 0x00, 0x01, 0x00, 0x02]);

        // BIRD's layout puts a reserved zero byte between AFI and SAFI;
        // with SAFI < 256 the two encodings are byte-identical. Decode a
        // BIRD-shaped value to prove it.
        let bird = Capability::new(
            CapabilityCode::ExtendedNextHop,
            vec![0x00, 0x01, 0x00, 0x01, 0x00, 0x02],
        );
        assert_eq!(bird.as_extended_next_hop(), Some(vec![(1, 1, 2)]));
    }

    #[test]
    fn extended_next_hop_multiple_tuples() {
        let cap = Capability::extended_next_hop(&[(1, 1, 2), (1, 1, 25), (1, 128, 2)]);
        assert_eq!(cap.value.len(), 18);
        let v = Capability::encode_set(&[cap]);
        let dec = Capability::decode_set(&v).unwrap();
        assert_eq!(
            dec[0].as_extended_next_hop(),
            Some(vec![(1, 1, 2), (1, 1, 25), (1, 128, 2)])
        );
    }

    /// Malformed values must be rejected: lengths that are not a
    /// multiple of 6 (BIRD and FRR both send OPEN errors for those) and
    /// SAFIs that do not fit the 1-octet model.
    #[test]
    fn extended_next_hop_rejects_malformed_value() {
        // 5 bytes - the legacy librouting encoding; rejected exactly like
        // BIRD/FRR reject it.
        let cap = Capability::new(
            CapabilityCode::ExtendedNextHop,
            vec![0x00, 0x01, 0x01, 0x00, 0x02],
        );
        assert!(cap.as_extended_next_hop().is_none());

        // 4 bytes.
        let cap = Capability::new(CapabilityCode::ExtendedNextHop, vec![1, 2, 3, 4]);
        assert!(cap.as_extended_next_hop().is_none());

        // 6 bytes but a SAFI > 255 - cannot be represented.
        let cap = Capability::new(
            CapabilityCode::ExtendedNextHop,
            vec![0x00, 0x01, 0x01, 0x00, 0x00, 0x02],
        );
        assert!(cap.as_extended_next_hop().is_none());
    }

    #[test]
    fn long_lived_gr_roundtrip() {
        // RFC 9494 section 3.1: capability code 71, 7-byte tuples.
        let cap = Capability::long_lived_gr(&[(1, 1, true, 3600), (2, 1, false, 0xffffff)]);
        let v = Capability::encode_set(&[cap]);
        let dec = Capability::decode_set(&v).unwrap();
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].code, CapabilityCode::LongLivedGracefulRestart);
        assert_eq!(dec[0].value.len(), 14);
        let tuples = dec[0].as_long_lived_gr().unwrap();
        assert_eq!(tuples[0], (1, 1, true, 3600));
        assert_eq!(tuples[1], (2, 1, false, 0xffffff));
    }

    #[test]
    fn long_lived_gr_capability_code_is_71() {
        // RFC 9494 / IANA: 71 = Long-Lived Graceful Restart. (72 is
        // Routing Policy Distribution - a historical mix-up.)
        let cap = Capability::long_lived_gr(&[(1, 1, true, 10)]);
        assert_eq!(cap.code.to_u8(), 71);
        assert_eq!(
            CapabilityCode::from_u8(71),
            CapabilityCode::LongLivedGracefulRestart
        );
    }

    #[test]
    fn long_lived_gr_rejects_malformed_value() {
        let cap = Capability::new(CapabilityCode::LongLivedGracefulRestart, vec![1, 2, 3]);
        assert!(cap.as_long_lived_gr().is_none());
    }

    /// RFC 4724 section 3: the GR capability carries per-address-family tuples
    /// with the Forwarding State (F) bit; receivers retain routes exactly
    /// for the listed families (section 4.2).
    #[test]
    fn graceful_restart_lists_address_families() {
        let cap = Capability::graceful_restart(0, 120, &[(1, 1, true), (2, 1, false)]);
        let v = Capability::encode_set(&[cap]);
        let dec = Capability::decode_set(&v).unwrap();
        assert_eq!(dec.len(), 1);
        assert_eq!(dec[0].value.len(), 10); // 2 + 2 * 4
        assert_eq!(dec[0].as_graceful_restart(), Some((0, 120)));
        assert_eq!(
            dec[0].as_graceful_restart_families(),
            Some(vec![(1, 1, true), (2, 1, false)])
        );
    }

    /// A GR capability without family tuples negotiates GR but retains
    /// nothing (the encoding the library emits when no family tuples
    /// are configured).
    #[test]
    fn graceful_restart_empty_family_list_is_empty() {
        let cap = Capability::graceful_restart(0, 90, &[]);
        assert_eq!(cap.value.len(), 2);
        assert_eq!(cap.as_graceful_restart_families(), Some(vec![]));
    }

    #[test]
    fn add_path_rejects_partial_tuple() {
        let cap = Capability::add_path(&[(1, 1, true, true)]);
        let mut value = cap.value.clone();
        value.push(0); // a fifth octet cannot start a tuple
        let malformed = Capability::new(CapabilityCode::AddPath, value);
        assert!(malformed.as_add_path().is_none());
        assert!(Capability::new(CapabilityCode::AddPath, vec![])
            .as_add_path()
            .is_none());
    }

    #[test]
    fn graceful_restart_families_reject_partial_tuple() {
        let mut value = vec![0, 90]; // restart flags + time
        value.extend_from_slice(&[0, 1, 1, 0x80]); // one family
        value.push(0); // partial second tuple
        let cap = Capability::new(CapabilityCode::GracefulRestart, value);
        assert!(cap.as_graceful_restart_families().is_none());
    }
}
