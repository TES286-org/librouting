//! Concrete Babel message TLVs (RFC 8966 section 4.6).
//!
//! Every body layout below follows RFC 8966 section 4.6 byte-for-byte,
//! including the Reserved fields that MUST be sent as zero and ignored on
//! reception. Source-specific routing (RFC 9079) is carried as a mandatory
//! Source Prefix sub-TLV (type 128) inside Update, Route Request and Seqno
//! Request TLVs - see [`SourcePrefixSubTlv`].

use lr_core::addr::{IpAddr, Prefix};

/// The RFC 9079 Source Prefix sub-TLV (type 128, mandatory bit set).
/// Body: `Source Plen(1) | Source Prefix(ceil(Plen/8))`.
pub const SOURCE_PREFIX_SUBTLV: u8 = 128;

/// The Timestamp sub-TLV (type 3, the BABEL-RTT delay-based metric
/// extension - RFC 8966 section A.2.4 and the IANA Babel Sub-TLV registry row
/// `[BABEL-RTT]`). Carried inside a Hello TLV (4-octet value: the
/// sender's 32-bit microsecond clock at send time) or inside an IHU TLV
/// (8-octet value: the echoed pair from the Hello being acknowledged -
/// see [`Hello::timestamp`] / [`Ihu::timestamp_echo`]).
pub const TIMESTAMP_SUBTLV: u8 = 3;

/// The mandatory bit of a sub-TLV type (RFC 8966 section 4.4.2): sub-TLV
/// types 128 through 255 carry it. A receiver that meets an unknown
/// sub-TLV with the bit set MUST silently ignore the whole enclosing
/// TLV; an unknown sub-TLV without the bit is ignored by itself.
const SUBTLV_MANDATORY: u8 = 0x80;

/// Parse the trailing sub-TLVs of a TLV body for the Timestamp sub-TLV
/// (type 3) and return its raw value.
///
/// The outer `Option` is the validity of the enclosing TLV (RFC 8966
/// section 4.4.2): `None` means the sub-TLV sequence is truncated or an
/// unknown sub-TLV with the mandatory bit appears - the caller must
/// ignore the whole TLV (babeld's `parse_hello_subtlv`/`parse_ihu_subtlv`
/// return -1 on the same shapes). `Some(None)` means the tail is
/// well-formed and carries no Timestamp. A second Timestamp sub-TLV
/// overwrites the first - babeld keeps the last one, and no RFC gives
/// the Timestamp the RFC 9079 section 7.1 duplicate-invalidates rule the
/// Source Prefix sub-TLV carries. A Timestamp sub-TLV of a length
/// other than the 4 (Hello) or 8 (IHU) octets section A.2.4 defines is the
/// sender's error, not a framing fault: the value is returned and the
/// caller drops the sub-TLV without invalidating the TLV (babeld's
/// "don't break").
fn parse_timestamp_subtlv(tail: &[u8]) -> Option<Option<Vec<u8>>> {
    let mut ts: Option<Vec<u8>> = None;
    let mut i = 0;
    while i < tail.len() {
        if tail[i] == 0 {
            i += 1; // Pad1
            continue;
        }
        if i + 2 > tail.len() {
            return None; // truncated sub-TLV header -> corrupt TLV
        }
        let kind = tail[i];
        let len = tail[i + 1] as usize;
        let end = i + 2 + len;
        if end > tail.len() {
            return None; // truncated sub-TLV
        }
        if kind == TIMESTAMP_SUBTLV {
            // A duplicate Timestamp overwrites, matching babeld.
            ts = Some(tail[i + 2..end].to_vec());
        } else if kind & SUBTLV_MANDATORY != 0 {
            // Unknown mandatory sub-TLV -> ignore the whole TLV.
            return None;
        }
        i = end;
    }
    Some(ts)
}

/// Serialize a Timestamp sub-TLV with a raw value.
fn encode_timestamp_subtlv(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + value.len());
    out.push(TIMESTAMP_SUBTLV);
    out.push(value.len() as u8);
    out.extend_from_slice(value);
    out
}

/// Parse the trailing sub-TLVs of a self-terminating TLV body and return
/// the source-prefix sub-TLV's (plen, octets) if present.
///
/// The outer `Option` is the validity of the enclosing TLV: `None` means
/// a Source Prefix sub-TLV is corrupt, duplicated, or has a zero Source
/// Plen, the sub-TLV sequence is truncated, or an unknown sub-TLV with
/// the mandatory bit appears (RFC 8966 section 4.4.2 - only the Source Prefix
/// sub-TLV, type 128, is known here); the caller must ignore the whole
/// TLV (RFC 9079 section 7.1 - the sub-TLV is mandatory, so a malformed one
/// takes the parent with it). `Some(None)` means the TLV carries no
/// source prefix. Unknown optional sub-TLVs are silently ignored.
fn parse_source_subtlv(tail: &[u8]) -> Option<Option<(u8, Vec<u8>)>> {
    let mut src: Option<(u8, Vec<u8>)> = None;
    let mut i = 0;
    while i < tail.len() {
        if tail[i] == 0 {
            i += 1; // Pad1
            continue;
        }
        if i + 2 > tail.len() {
            return None; // truncated sub-TLV -> corrupt enclosing TLV
        }
        let kind = tail[i];
        let len = tail[i + 1] as usize;
        let end = i + 2 + len;
        if end > tail.len() {
            return None; // truncated sub-TLV
        }
        if kind == SOURCE_PREFIX_SUBTLV {
            let body = &tail[i + 2..end];
            if body.is_empty() {
                return None; // no Source Plen octet
            }
            if body[0] == 0 {
                // RFC 9079 section 7.1: Source Plen MUST NOT be 0 - a
                // zero-length source prefix is encoded as no sub-TLV.
                return None;
            }
            let need = (body[0] as usize).div_ceil(8);
            if 1 + need > body.len() {
                return None; // Length below Source Plen -> corrupt
            }
            if src.is_some() {
                return None; // multiple Source Prefix sub-TLVs -> ignore TLV
            }
            // RFC 9079 section 7.1: octets beyond the encoded prefix are
            // ignored.
            src = Some((body[0], body[1..1 + need].to_vec()));
        } else if kind & SUBTLV_MANDATORY != 0 {
            // Unknown mandatory sub-TLV -> ignore the whole TLV.
            return None;
        }
        i = end;
    }
    Some(src)
}

/// Validate a sub-TLV tail for a TLV that interprets no sub-TLVs
/// (AckReq, Ack - RFC 8966 section 4.6.3/section 4.6.4). The framing must be
/// intact and no unknown sub-TLV with the mandatory bit (section 4.4.2) may
/// appear; unknown optional sub-TLVs are silently ignored. The
/// Router-Id and Next Hop TLVs do not go through here: their only
/// effect is the parser state, which section 4.5 orders before any tail
/// walk (see [`RouterId::decode`] and [`NextHop::decode`]).
fn plain_subtlv_tail_valid(tail: &[u8]) -> bool {
    let mut i = 0;
    while i < tail.len() {
        if tail[i] == 0 {
            i += 1; // Pad1
            continue;
        }
        if i + 2 > tail.len() {
            return false; // truncated sub-TLV header
        }
        let kind = tail[i];
        let len = tail[i + 1] as usize;
        let end = i + 2 + len;
        if end > tail.len() {
            return false; // truncated sub-TLV
        }
        if kind & SUBTLV_MANDATORY != 0 {
            // Unknown mandatory sub-TLV -> the whole TLV is ignored.
            return false;
        }
        i = end;
    }
    true
}

/// Serialize a Source Prefix sub-TLV.
fn encode_source_subtlv(plen: u8, octets: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 1 + octets.len());
    out.push(SOURCE_PREFIX_SUBTLV);
    out.push((1 + octets.len()) as u8);
    out.push(plen);
    out.extend_from_slice(octets);
    out
}

/// Hello TLV body (RFC 8966 section 4.6.5):
/// `Flags(2) | Seqno(2) | Interval(2)`, optionally followed by sub-TLVs.
///
/// Only the Unicast flag (0x8000) is defined; all other flag bits MUST be
/// sent as zero and silently ignored on reception.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    pub flags: u16,
    pub seqno: u16,
    pub interval_cs: u16,
    /// Timestamp sub-TLV value (BABEL-RTT): the sender's 32-bit
    /// microsecond clock at the moment the Hello was sent. `None` when
    /// the sender does not enable timestamps. The receiver records it
    /// together with its own receive time so a later IHU can echo the
    /// pair back and let the *sender* compute the round-trip time
    /// (RFC 8966 section A.2.4).
    pub timestamp: Option<u32>,
}

impl Hello {
    pub const UNICAST: u16 = 0x8000;

    pub fn new(seqno: u16, interval_cs: u16) -> Self {
        Self {
            flags: 0,
            seqno,
            interval_cs,
            timestamp: None,
        }
    }

    /// Attach the BABEL-RTT timestamp sub-TLV (the sender's 32-bit
    /// microsecond clock).
    pub fn with_timestamp(mut self, ts_us: u32) -> Self {
        self.timestamp = Some(ts_us);
        self
    }

    pub fn decode(v: &[u8]) -> Option<Self> {
        if v.len() < 6 {
            return None;
        }
        let flags = u16::from_be_bytes([v[0], v[1]]);
        let seqno = u16::from_be_bytes([v[2], v[3]]);
        let interval_cs = u16::from_be_bytes([v[4], v[5]]);
        // Trailing bytes are sub-TLVs; only the Timestamp is defined for
        // Hello. A truncated sub-TLV sequence or an unknown mandatory
        // sub-TLV invalidates the whole TLV (RFC 8966 section 4.4.2).
        let timestamp = match parse_timestamp_subtlv(&v[6..]) {
            None => return None, // corrupt tail -> ignore the TLV
            // Exactly 4 octets per the BABEL-RTT wire format; any other
            // length is the sender's error - the sub-TLV is dropped
            // without invalidating the TLV (babeld's "don't break").
            Some(Some(v)) if v.len() == 4 => Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]])),
            _ => None,
        };
        Some(Self {
            flags,
            seqno,
            interval_cs,
            timestamp,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut a = Vec::with_capacity(6 + self.timestamp.is_some() as usize * 6);
        a.extend_from_slice(&self.flags.to_be_bytes());
        a.extend_from_slice(&self.seqno.to_be_bytes());
        a.extend_from_slice(&self.interval_cs.to_be_bytes());
        if let Some(ts) = self.timestamp {
            a.extend_from_slice(&encode_timestamp_subtlv(&ts.to_be_bytes()));
        }
        a
    }
}

/// IHU TLV body (RFC 8966 section 4.6.6):
/// `AE(1) | Reserved(1) | Rxcost(2) | Interval(2) | Address`, optionally
/// followed by sub-TLVs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ihu {
    pub ae: u8,
    pub rxcost: u16,
    pub interval_cs: u16,
    pub address: Option<IpAddr>,
    /// Timestamp sub-TLV value (BABEL-RTT): the echoed `(peer Hello send
    /// time, our receive time of that Hello)` pair, both 32-bit
    /// microsecond clocks - the first in the *peer's* clock (echoed
    /// verbatim from the peer's Hello), the second in *ours*. The peer
    /// combines them with its own records to compute the round-trip
    /// time (RFC 8966 section A.2.4).
    pub timestamp_echo: Option<(u32, u32)>,
}

impl Ihu {
    pub fn new(rxcost: u16, interval_cs: u16) -> Self {
        Self {
            ae: 0,
            rxcost,
            interval_cs,
            address: None,
            timestamp_echo: None,
        }
    }

    /// Attach the BABEL-RTT echo pair (see [`Ihu::timestamp_echo`]).
    pub fn with_timestamp_echo(mut self, hello_send_us: u32, receive_us: u32) -> Self {
        self.timestamp_echo = Some((hello_send_us, receive_us));
        self
    }

    pub fn decode(v: &[u8]) -> Option<Self> {
        if v.len() < 6 {
            return None;
        }
        let ae = v[0];
        let rxcost = u16::from_be_bytes([v[2], v[3]]);
        let interval_cs = u16::from_be_bytes([v[4], v[5]]);
        let addr_len = match ae {
            0 => 0, // wildcard: no address octets
            1 => 4,
            2 => 16,
            3 => 8,           // link-local IPv6 with implied fe80::/64
            _ => return None, // unknown AE -> silently ignored
        };
        let address = if addr_len == 0 {
            None
        } else {
            let b = v.get(6..6 + addr_len)?;
            match ae {
                1 => Some(IpAddr::from_bytes(b)?),
                2 => Some(IpAddr::from_bytes(b)?),
                // RFC 8966 section 4.1.4: "AE 3: Link-local IPv6 address.
                // Compression is not allowed. The value is 8 octets
                // long, a prefix of fe80::/64 is implied" - the 8 wire
                // octets are the interface identifier (bytes 8..16 of
                // the reconstructed address), not its first 8 bytes.
                // babeld (network_prefix) and BIRD reconstruct the
                // same way; writing the octets into a[..8] yielded
                // `XXXX::` - an IHU from a compliant peer never
                // matched and v6 next-hops resolved wrongly.
                _ => {
                    let mut a = [0u8; 16];
                    a[0] = 0xfe;
                    a[1] = 0x80;
                    a[8..].copy_from_slice(b);
                    Some(IpAddr::V6(a))
                }
            }
        };
        // Trailing bytes after the address are sub-TLVs. A truncated
        // sub-TLV sequence or an unknown mandatory sub-TLV invalidates
        // the whole TLV (RFC 8966 section 4.4.2).
        let timestamp_echo = match parse_timestamp_subtlv(&v[6 + addr_len..]) {
            None => return None, // corrupt tail -> ignore the TLV
            Some(Some(v)) if v.len() == 8 => Some((
                u32::from_be_bytes([v[0], v[1], v[2], v[3]]),
                u32::from_be_bytes([v[4], v[5], v[6], v[7]]),
            )),
            _ => None,
        };
        Some(Self {
            ae,
            rxcost,
            interval_cs,
            address,
            timestamp_echo,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut a = Vec::with_capacity(6 + 16 + 10);
        a.push(self.ae);
        a.push(0); // Reserved
        a.extend_from_slice(&self.rxcost.to_be_bytes());
        a.extend_from_slice(&self.interval_cs.to_be_bytes());
        if let Some(addr) = &self.address {
            match (self.ae, addr) {
                (1, IpAddr::V4(b)) => a.extend_from_slice(b),
                (2, IpAddr::V6(b)) => a.extend_from_slice(b),
                // RFC 8966 section 4.1.4: AE 3 carries the 8 interface-id
                // octets - the fe80::/64 prefix is implied, never
                // sent. Encoding b[..8] shipped the prefix and
                // dropped the interface identifier.
                (3, IpAddr::V6(b)) => a.extend_from_slice(&b[8..]),
                _ => {} // cannot encode; caller should not construct this
            }
        }
        if let Some((send, recv)) = self.timestamp_echo {
            let mut pair = [0u8; 8];
            pair[..4].copy_from_slice(&send.to_be_bytes());
            pair[4..].copy_from_slice(&recv.to_be_bytes());
            a.extend_from_slice(&encode_timestamp_subtlv(&pair));
        }
        a
    }
}

/// Router-Id TLV body (RFC 8966 section 4.6.7): `Reserved(2) | Router-Id(8)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterId {
    pub id: [u8; 8],
}

impl RouterId {
    pub fn decode(v: &[u8]) -> Option<Self> {
        if v.len() < 10 {
            return None;
        }
        let mut id = [0u8; 8];
        id.copy_from_slice(&v[2..10]);
        // The tail never invalidates this TLV. RFC 8966 section 4.4.2 sends
        // the unknown-mandatory-sub-TLV rule to "the whole enclosing
        // TLV MUST be silently ignored (except for updating the
        // parser state by a Router-Id, Next Hop, or Update TLV)" and
        // section 4.5 orders the state update first: "parsing a TLV MUST
        // update the parser state even if the TLV is otherwise
        // ignored". This TLV's only effect IS the parser state, so
        // the decode stands on its fixed part alone. Both references
        // walk it that way: BIRD's `babel_read_router_id` sets the
        // state and returns PARSE_IGNORE before any sub-TLV pass,
        // and babeld copies the id before `parse_other_subtlv` runs.
        // No sub-TLV is defined for this TLV (section 4.6.7), so the tail is
        // uninterpreted bytes.
        Some(Self { id })
    }

    pub fn encode(&self) -> [u8; 10] {
        let mut a = [0u8; 10];
        a[2..].copy_from_slice(&self.id);
        a
    }
}

/// Next Hop TLV body (RFC 8966 section 4.6.8):
/// `AE(1) | Reserved(1) | Next hop`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextHop {
    pub ae: u8,
    pub address: IpAddr,
}

impl NextHop {
    pub fn decode(v: &[u8]) -> Option<Self> {
        if v.len() < 2 {
            return None;
        }
        let ae = v[0];
        // AE 0 is forbidden and an unknown AE names no family
        // (section 4.6.8); AE 1/2/3 are the four-, sixteen- and
        // eight-octet forms (section 4.1.4 - AE 3 carries the interface
        // identifier with fe80::/64 implied).
        if !matches!(ae, 1..=3) {
            return None;
        }
        let address = match ae {
            1 => IpAddr::from_bytes(v.get(2..6)?)?,
            2 => IpAddr::from_bytes(v.get(2..18)?)?,
            _ => {
                let b = v.get(2..10)?;
                let mut a = [0u8; 16];
                a[0] = 0xfe;
                a[1] = 0x80;
                a[8..].copy_from_slice(b);
                IpAddr::V6(a)
            }
        };
        // The tail never invalidates this TLV, for the section 4.5 reason
        // `RouterId::decode` records: the per-family next hop is
        // parser state, ordered before any sub-TLV rule. BIRD's
        // `babel_read_next_hop` sets the state and returns
        // PARSE_IGNORE before any sub-TLV pass; babeld resolves the
        // address before `parse_other_subtlv` runs. No sub-TLV is
        // defined for this TLV (section 4.6.8), so the tail is uninterpreted
        // bytes. The fixed part still must parse: AE 0 is forbidden,
        // an unknown AE names no family, and a truncated address is
        // a framing fault.
        Some(Self { ae, address })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut a = Vec::with_capacity(2 + 16);
        a.push(self.ae);
        a.push(0); // Reserved
        match (&self.address, self.ae) {
            (IpAddr::V4(b), 1) => a.extend_from_slice(b),
            (IpAddr::V6(b), 2) => a.extend_from_slice(b),
            // RFC 8966 section 4.1.4: AE 3 carries the 8 interface-id octets;
            // the fe80::/64 prefix is implied and never sent.
            (IpAddr::V6(b), 3) => a.extend_from_slice(&b[8..]),
            _ => {}
        }
        a
    }
}

/// Update TLV body (RFC 8966 section 4.6.9):
/// `AE(1) | Flags(1) | Plen(1) | Omitted(1) | Interval(2) | Seqno(2) |
/// Metric(2) | Prefix`, optionally followed by sub-TLVs (RFC 9079 Source
/// Prefix).
///
/// `prefix_len` is the advertised length in bits; `prefix` carries
/// `ceil(Plen/8) - Omitted` octets (with `Omitted` taken from the previous
/// Prefix-flagged Update). Metric 0xFFFF is infinity (retraction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    pub ae: u8,
    pub flags: u8,
    /// Prefix length in bits.
    pub prefix_len: u8,
    /// Octets omitted at the start of the prefix (taken from a previous
    /// Update with the Prefix flag set).
    pub omitted: u8,
    /// Upper bound on the update interval, in centiseconds.
    pub interval_cs: u16,
    pub seqno: u16,
    pub metric: u16,
    /// The advertised prefix octets (without omitted octets).
    pub prefix: Vec<u8>,
    /// RFC 9079 source prefix length in bits (0 = not source-specific).
    pub src_prefix_len: u8,
    /// RFC 9079 source prefix octets.
    pub src_prefix: Vec<u8>,
}

impl Update {
    pub const FLAG_PREFIX: u8 = 0x80;
    pub const FLAG_ROUTER_ID: u8 = 0x40;

    pub fn new(prefix_len: u8, prefix: Vec<u8>, seqno: u16, metric: u16) -> Self {
        Self {
            ae: 1,
            flags: 0,
            prefix_len,
            omitted: 0,
            interval_cs: 0,
            seqno,
            metric,
            prefix,
            src_prefix_len: 0,
            src_prefix: Vec::new(),
        }
    }

    pub fn decode(v: &[u8]) -> Option<Self> {
        let h = parse_update_head(v)?;
        // Remaining bytes are sub-TLVs. A malformed Source Prefix
        // sub-TLV invalidates the whole Update: the sub-TLV is
        // mandatory, and treating it as absent would turn a
        // source-specific route into an ordinary one (RFC 9079 section 7.1);
        // an unknown sub-TLV with the mandatory bit does the same
        // (RFC 8966 section 4.4.2).
        let source = parse_source_subtlv(&v[h.tail.0..h.tail.1])?;
        let omitted = h.omitted;
        let prefix = h.prefix.clone();
        update_from_head(h, prefix, omitted, source)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut a = Vec::with_capacity(10 + self.prefix.len() + self.src_prefix.len() + 3);
        a.push(self.ae);
        a.push(self.flags);
        a.push(self.prefix_len);
        a.push(self.omitted);
        a.extend_from_slice(&self.interval_cs.to_be_bytes());
        a.extend_from_slice(&self.seqno.to_be_bytes());
        a.extend_from_slice(&self.metric.to_be_bytes());
        a.extend_from_slice(&self.prefix);
        if self.src_prefix_len > 0 {
            a.extend_from_slice(&encode_source_subtlv(self.src_prefix_len, &self.src_prefix));
        }
        a
    }

    /// The destination prefix of this Update, if AE is known and the
    /// prefix is fully in-band (`omitted == 0`). RFC 8966 section 4.6.9: bits
    /// beyond Plen are cleared, so two spellings padded differently
    /// decode to one equal `Prefix`.
    pub fn prefix_value(&self) -> Option<Prefix> {
        if self.omitted != 0 {
            return None; // needs the previous Prefix-flagged Update
        }
        match self.ae {
            1 => {
                let mut addr = [0u8; 4];
                let n = self.prefix.len().min(4);
                addr[..n].copy_from_slice(&self.prefix[..n]);
                Some(Prefix::new_v4(addr, self.prefix_len).normalized())
            }
            2 | 3 => {
                let mut addr = [0u8; 16];
                let n = self.prefix.len().min(16);
                addr[..n].copy_from_slice(&self.prefix[..n]);
                Some(Prefix::new_v6(addr, self.prefix_len).normalized())
            }
            _ => None,
        }
    }

    /// The destination prefix of this Update with the RFC 8966 section 4.5.2
    /// omitted-octet compression already applied by
    /// [`PrefixCache::expand`]: `omitted == 0` and the full octets
    /// in-band. AE 4 (IPv4-via-IPv6, RFC 9229 section 2.4) decodes like AE 1 -
    /// an IPv4 destination announced over an IPv6 next hop. Bits
    /// beyond Plen are cleared (RFC 8966 section 4.6.9), matching
    /// [`Update::prefix_value`].
    pub fn expanded_prefix_value(&self) -> Option<Prefix> {
        if self.omitted != 0 {
            return None;
        }
        match self.ae {
            1 | 4 => {
                let mut addr = [0u8; 4];
                let n = self.prefix.len().min(4);
                addr[..n].copy_from_slice(&self.prefix[..n]);
                Some(Prefix::new_v4(addr, self.prefix_len).normalized())
            }
            2 | 3 => {
                let mut addr = [0u8; 16];
                let n = self.prefix.len().min(16);
                addr[..n].copy_from_slice(&self.prefix[..n]);
                Some(Prefix::new_v6(addr, self.prefix_len).normalized())
            }
            _ => None,
        }
    }

    /// The router-id the Router-Id flag (R bit) of this Update
    /// establishes, RFC 8966 section 4.6.9: the first address of the
    /// advertised prefix, zero-padded to the address-family width.
    /// An address of 8 or more octets yields its last 8 octets (an
    /// IPv6 prefix); a shorter address is stored right-aligned with
    /// zero octets in front (an IPv4 address becomes 4 zero octets
    /// followed by itself).
    ///
    /// Only meaningful on an Update whose `prefix` carries the full
    /// in-band octets - i.e. one that went through
    /// [`PrefixCache::expand`]. AE 0 (wildcard retraction) and
    /// unknown AEs establish nothing and return `None`.
    pub fn router_id_from_prefix(&self) -> Option<[u8; 8]> {
        if self.omitted != 0 {
            return None;
        }
        router_id_from_octets(self.ae, &self.prefix)
    }
}

/// The fixed head of one Update TLV body (RFC 8966 section 4.6.9): everything
/// both decode paths ([`Update::decode`] for a standalone decode and
/// [`PrefixCache::decode_update`] for the section 4.5-ordered one) share.
struct UpdateHead {
    ae: u8,
    flags: u8,
    prefix_len: u8,
    omitted: u8,
    interval_cs: u16,
    seqno: u16,
    metric: u16,
    /// The in-band prefix octets (`omitted` leading octets not carried).
    prefix: Vec<u8>,
    /// The sub-TLV tail as a byte range over the original body.
    tail: (usize, usize),
}

/// The prefix-length ceiling of one address encoding (RFC 8966
/// section 4.1.4): AE 1 (IPv4) and AE 4 (IPv4-via-IPv6, RFC 9229 section 2.4)
/// carry an IPv4 prefix; every other encoding tops out at 128 bits.
/// babeld's `network_prefix` enforces the same ceiling (`pb > 4` for
/// the IPv4 AEs, `pb > 16` otherwise) and BIRD answers PARSE_ERROR
/// (`IP4_MAX_PREFIX_LENGTH` / `IP6_MAX_PREFIX_LENGTH`).
fn family_plen_max(ae: u8) -> u8 {
    match ae {
        1 | 4 => 32,
        _ => 128,
    }
}

/// Parse the fixed head and the prefix of one Update TLV body.
fn parse_update_head(v: &[u8]) -> Option<UpdateHead> {
    // Fixed header is 10 bytes: AE Flags Plen Omitted Interval Seqno
    // Metric; the Prefix follows.
    if v.len() < 10 {
        return None;
    }
    let ae = v[0];
    let flags = v[1];
    let prefix_len = v[2];
    let omitted = v[3];
    let interval_cs = u16::from_be_bytes([v[4], v[5]]);
    let seqno = u16::from_be_bytes([v[6], v[7]]);
    let metric = u16::from_be_bytes([v[8], v[9]]);
    // The AE names the family, and Plen is bounded by that family. A
    // wider Plen must not decode: it would surface through the
    // embedder API as an IPv4 `Prefix` whose length exceeds the
    // family.
    if prefix_len > family_plen_max(ae) {
        return None;
    }
    // RFC 8966 section 4.6.9: "If AE is 3 (link-local IPv6), the Omitted
    // field MUST be 0" - section 4.1.4 allows no compression for AE 3. The
    // omitted-octet machinery belongs to the IPv4/IPv6 AEs alone.
    if ae == 3 && omitted != 0 {
        return None;
    }
    // RFC 8966 section 4.6.9: "If AE is 0, the Update TLV carries a wildcard
    // retraction. In that case, Plen MUST be 0 and Omitted MUST be 0,
    // and the prefix is empty." Reject the malformed TLV - babeld and
    // BIRD ignore the whole TLV in that case, and a non-empty prefix on
    // AE=0 would otherwise leak into the route cache as a route with no
    // address family.
    if ae == 0 && (prefix_len != 0 || omitted != 0) {
        return None;
    }
    // RFC 8966 section 4.6.9: "If the metric is finite, AE MUST NOT be 0;
    // Update TLVs with finite metric and AE equal to 0 MUST be
    // ignored." The wildcard shape only retracts - a finite metric on
    // it has no legal meaning, and left undecoded it would surface as
    // a route with no address family but a finite metric.
    if ae == 0 && metric != crate::metric::METRIC_INFINITY {
        return None;
    }
    // Prefix size is ceil(Plen/8) - Omitted octets.
    let full_octets = (prefix_len as usize).div_ceil(8);
    let pfx_octets = full_octets.checked_sub(omitted as usize)?;
    let mut i = 10usize;
    if i + pfx_octets > v.len() {
        return None;
    }
    let prefix = v[i..i + pfx_octets].to_vec();
    i += pfx_octets;
    Some(UpdateHead {
        ae,
        flags,
        prefix_len,
        omitted,
        interval_cs,
        seqno,
        metric,
        prefix,
        tail: (i, v.len()),
    })
}

/// Finish an Update from a parsed head, a prefix body (the head's
/// in-band octets, or the compression-expanded ones) and a decoded
/// Source Prefix sub-TLV. `None` when a semantic fault makes the TLV
/// unusable: a wildcard carrying a source prefix, or a source prefix
/// wider than the Update's address family.
fn update_from_head(
    h: UpdateHead,
    prefix: Vec<u8>,
    omitted: u8,
    source: Option<(u8, Vec<u8>)>,
) -> Option<Update> {
    if h.ae == 0 && source.is_some() {
        return None; // wildcard TLVs must not carry a source prefix
    }
    let (src_prefix_len, src_prefix) = match source {
        Some((plen, octets)) => {
            let max = match h.ae {
                // RFC 9229 section 4.1: AE 4 (v4-via-v6) prefixes are
                // encoded exactly like AE 1, so the source prefix
                // is an IPv4 prefix too.
                1 | 4 => 32,
                2 | 3 => 128,
                _ => 0,
            };
            if usize::from(plen) > max {
                return None; // wider than the TLV's address family
            }
            (plen, octets)
        }
        None => (0, Vec::new()),
    };
    Some(Update {
        ae: h.ae,
        flags: h.flags,
        prefix_len: h.prefix_len,
        omitted,
        interval_cs: h.interval_cs,
        seqno: h.seqno,
        metric: h.metric,
        prefix,
        src_prefix_len,
        src_prefix,
    })
}

/// The router-id the Router-Id flag derives from a prefix carried in
/// full in-band octets (RFC 8966 section 4.6.9): the first address of the
/// advertised prefix, zero-padded to the address-family width. An
/// address of 8 or more octets yields its last 8 octets (an IPv6
/// prefix); a shorter address is stored right-aligned with zero octets
/// in front (an IPv4 address becomes 4 zero octets followed by itself).
fn router_id_from_octets(ae: u8, prefix: &[u8]) -> Option<[u8; 8]> {
    match ae {
        1 | 4 => {
            let mut rid = [0u8; 8];
            let n = prefix.len().min(4);
            rid[4..4 + n].copy_from_slice(&prefix[..n]);
            Some(rid)
        }
        2 | 3 => {
            let mut addr = [0u8; 16];
            let n = prefix.len().min(16);
            addr[..n].copy_from_slice(&prefix[..n]);
            let mut rid = [0u8; 8];
            rid.copy_from_slice(&addr[8..]);
            Some(rid)
        }
        _ => None,
    }
}

/// The RFC 8966 section 4.5-ordered decode outcome of one Update TLV body,
/// produced by [`PrefixCache::decode_update`].
#[derive(Debug, PartialEq)]
pub enum DecodedUpdate {
    /// A valid Update with the compression already applied (`omitted`
    /// = 0, full prefix octets in `prefix`); the caller applies it.
    Apply(Update),
    /// The TLV parsed but the receiver must ignore it: it carries an
    /// unknown mandatory sub-TLV (section 4.4.2), or a semantic fault was
    /// found after the parser state advanced. `router_id` is the
    /// router-id an R-flag Update establishes - section 4.5: "parsing a TLV
    /// MUST update the parser state even if the TLV is otherwise
    /// ignored", and the R-flag router-id is parser state (section 4.5), so
    /// the caller establishes it even though the Update itself is
    /// not applied.
    Ignore {
        /// The router-id the R flag derived from the (expanded)
        /// prefix, when the flag was set and the AE carries one.
        router_id: Option<[u8; 8]>,
    },
    /// The TLV is corrupt (truncated head, or compression lengths
    /// inconsistent with the saved state); ignored with no
    /// parser-state change.
    Corrupt,
    /// The TLV names a destination this receiver does not apply: AE 3
    /// (link-local IPv6) or an unknown AE. Skipped whole - not
    /// applied, and no parser state advances from it. Both references
    /// agree on the posture: BIRD answers PARSE_IGNORE for AE 3 (its
    /// `/* ??? */` case) and every unknown AE, and babeld's `known_ae`
    /// gate ignores unknown AEs while its default-prefix switch has no
    /// AE 3 case - so a Prefix-flagged Update of a skipped AE never
    /// seeds the compression state of another address encoding (RFC
    /// 8966 section 4.5.2 keys the omitted octets on "the same address
    /// encoding").
    Skip,
}

/// Per-packet prefix-compression state (RFC 8966 section 4.5.2): the last
/// Update of each address encoding that carried the Prefix flag
/// (`FLAG_PREFIX`, 0x80). BIRD and babeld both compress consecutive
/// Updates sharing leading octets - BIRD's v6 announcements routinely
/// omit 6 or 7 of every 8 prefix octets - so a receiver that ignores
/// the compression learns *corrupted* prefixes (the in-band tail
/// octets read as the head) and drops fully-compressed Updates
/// outright. One cache lives per decoded packet ("within the same
/// packet", section 4.5.2), keyed per AE exactly like BIRD's parse state
/// (`def_ip4_prefix` / `def_ip4_via_ip6_prefix` / `def_ip6_prefix`).
#[derive(Debug, Default, Clone)]
pub struct PrefixCache {
    v4: Option<[u8; 4]>,
    v4_via_v6: Option<[u8; 4]>,
    v6: Option<[u8; 16]>,
}

impl PrefixCache {
    /// Decode one Update TLV body in the order RFC 8966 section 4.5
    /// mandates: the parser state (the prefix-compression cache and
    /// the R-flag router-id) advances *before* the mandatory-sub-TLV
    /// rule (section 4.4.2) is applied, so a TLV that is subsequently
    /// ignored still leaves its state behind - exactly the walk
    /// babeld (`parse_packet`'s Update arm) and BIRD
    /// (`babel_read_update` then `babel_read_subtlvs`) perform.
    pub fn decode_update(&mut self, v: &[u8]) -> DecodedUpdate {
        let Some(h) = parse_update_head(v) else {
            return DecodedUpdate::Corrupt;
        };
        // A destination this receiver does not apply - AE 3
        // (link-local IPv6) or an unknown AE - is skipped before any
        // state advances. The references agree on the compression
        // state at least: BIRD answers PARSE_IGNORE for both shapes,
        // babeld's `known_ae` gate ignores unknown AEs, and its
        // default-prefix switch has no AE 3 case, so neither lets a
        // skipped AE seed another encoding's omitted octets (the
        // section 4.5.2 state-advance rule belongs to the mandatory-sub-TLV
        // ignore, not to an unsupported family). On the one point the
        // references differ - babeld still reads an AE 3 R-flag
        // router-id - the BIRD posture wins: babeld never originates
        // AE 3 destinations, and the RFC's own field-size formula
        // (section 4.6.9, "Plen/8 - Omitted" with Omitted 0) contradicts
        // babeld's implied-fe80::/64 wire reading.
        if h.ae == 3 || h.ae > 4 {
            return DecodedUpdate::Skip;
        }
        let Some(full_octets) = self.expand_octets(h.ae, h.omitted, h.prefix_len, &h.prefix) else {
            return DecodedUpdate::Corrupt;
        };
        // section 4.5: the compression state advances here, before the
        // sub-TLV walk that may invalidate the TLV.
        if h.flags & Update::FLAG_PREFIX != 0 && h.ae != 0 {
            self.save(h.ae, &full_octets);
        }
        // The R-flag router-id is parser state too (section 4.5) - carry it on
        // the Ignore path so the caller still establishes it.
        let router_id = if h.flags & Update::FLAG_ROUTER_ID != 0 && h.ae != 0 {
            router_id_from_octets(h.ae, &full_octets)
        } else {
            None
        };
        let source = match parse_source_subtlv(&v[h.tail.0..h.tail.1]) {
            // Unknown mandatory sub-TLV or a malformed Source Prefix sub-TLV ->
            // the TLV is ignored (section 4.4.2 / RFC 9079 section 7.1), with
            // the state already advanced.
            None => return DecodedUpdate::Ignore { router_id },
            Some(s) => s,
        };
        match update_from_head(h, full_octets, 0, source) {
            Some(u) => DecodedUpdate::Apply(u),
            None => DecodedUpdate::Ignore { router_id },
        }
    }

    /// Expand one decoded Update against the compression state and
    /// update the state when the Update carries the Prefix flag.
    /// Returns a copy with the full prefix octets in-band and
    /// `omitted = 0`, or `None` when the Update is corrupt
    /// (`omitted` without a saved prefix, or inconsistent lengths).
    pub fn expand(&mut self, u: &Update) -> Option<Update> {
        if u.ae == 0 {
            // Wildcard retraction: no prefix to expand.
            return Some(u.clone());
        }
        let full_octets = self.expand_octets(u.ae, u.omitted, u.prefix_len, &u.prefix)?;
        if u.flags & Update::FLAG_PREFIX != 0 {
            self.save(u.ae, &full_octets);
        }
        let mut out = u.clone();
        out.omitted = 0;
        out.prefix = full_octets;
        Some(out)
    }

    /// Fill `prefix` up to the full `ceil(Plen/8)` octets by pulling
    /// the `omitted` leading octets from the saved prefix of `ae`
    /// (RFC 8966 section 4.5.2). `None` on inconsistent lengths or an
    /// `omitted` count the saved prefix cannot cover - "cannot omit
    /// data if there is no saved prefix".
    fn expand_octets(&self, ae: u8, omitted: u8, prefix_len: u8, prefix: &[u8]) -> Option<Vec<u8>> {
        let full = usize::from(prefix_len).div_ceil(8);
        let omit = usize::from(omitted);
        if omit > full || prefix.len() + omit != full {
            return None; // corrupt lengths (section 4.5.2)
        }
        if omit > 0 {
            let saved_len = self.saved(ae).map_or(0, |s| s.len());
            if saved_len < omit {
                return None;
            }
        }
        let mut full_octets = vec![0u8; full];
        if omit > 0 {
            let saved = self.saved(ae)?;
            full_octets[..omit].copy_from_slice(&saved[..omit]);
        }
        full_octets[omit..].copy_from_slice(prefix);
        Some(full_octets)
    }

    /// The saved prefix octets of the cache matching `ae`. Only the
    /// compressible AEs have a slot: RFC 8966 section 4.1.4 allows no
    /// compression for AE 3, an unknown AE names no family, and
    /// section 4.5.2 keys the omitted octets on "the same address
    /// encoding" - so neither may read or write another family's
    /// slot.
    fn saved(&self, ae: u8) -> Option<&[u8]> {
        match ae {
            1 => self.v4.as_ref().map(|a| &a[..]),
            2 => self.v6.as_ref().map(|a| &a[..]),
            4 => self.v4_via_v6.as_ref().map(|a| &a[..]),
            _ => None,
        }
    }

    /// Save `octets` as the new default prefix of the cache for `ae`
    /// (the Prefix flag, section 4.5.2). Only the compressible AEs have a
    /// slot ([`saved`]); babeld's default-prefix switch skips every
    /// other AE the same way, so an AE 3 or unknown-AE Update cannot
    /// seed the state a later compressed Update of another encoding
    /// reads.
    fn save(&mut self, ae: u8, octets: &[u8]) {
        match ae {
            1 => {
                let mut a = [0u8; 4];
                let n = octets.len().min(4);
                a[..n].copy_from_slice(&octets[..n]);
                self.v4 = Some(a);
            }
            4 => {
                let mut a = [0u8; 4];
                let n = octets.len().min(4);
                a[..n].copy_from_slice(&octets[..n]);
                self.v4_via_v6 = Some(a);
            }
            2 => {
                let mut a = [0u8; 16];
                let n = octets.len().min(16);
                a[..n].copy_from_slice(&octets[..n]);
                self.v6 = Some(a);
            }
            _ => {}
        }
    }
}

/// Route-Request TLV body (RFC 8966 section 4.6.10):
/// `AE(1) | Plen(1) | Prefix`, optionally followed by sub-TLVs - RFC 9079's
/// Source Prefix sub-TLV makes the request source-specific ("routes with this
/// source prefix only").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRequest {
    pub ae: u8,
    /// Requested prefix length in bits (0 with AE=0 = full dump).
    pub prefix_len: u8,
    pub prefix: Vec<u8>,
    /// RFC 9079 source prefix length in bits (0 = not source-specific).
    pub src_prefix_len: u8,
    /// RFC 9079 source prefix octets.
    pub src_prefix: Vec<u8>,
}

impl RouteRequest {
    pub fn decode(v: &[u8]) -> Option<Self> {
        if v.len() < 2 {
            return None;
        }
        let ae = v[0];
        let prefix_len = v[1];
        // babeld's `known_ae` gate: an unknown address encoding names
        // a prefix no route can ever match - ignore the request.
        if ae > 4 {
            return None;
        }
        // AE 3 (link-local IPv6) names no routable destination, and
        // its prefix wire form is ambiguous - the RFC's section 4.6.10
        // "Plen/8 rounded upwards" conflicts with babeld's
        // implied-fe80::/64 reading, and babeld never originates the
        // shape. BIRD answers PARSE_ERROR for an AE 3 request.
        if ae == 3 {
            return None;
        }
        if ae == 0 && prefix_len != 0 {
            return None; // wildcard request with non-zero Plen MUST be ignored
        }
        // The family bounds the Plen (RFC 8966 section 4.1.4): AE 1 and AE 4
        // carry an IPv4 prefix, AE 2 tops out at 128. A wider Plen
        // would surface as a family-oversized `Prefix`.
        if prefix_len > family_plen_max(ae) {
            return None;
        }
        let n = (prefix_len as usize).div_ceil(8);
        if 2 + n > v.len() {
            return None;
        }
        let prefix = v[2..2 + n].to_vec();
        // The trailing sub-TLVs (RFC 8966 section 4.6.10): the Source Prefix
        // sub-TLV is interpreted, everything else follows section 4.4.2.
        let source = parse_source_subtlv(&v[2 + n..])?;
        // babeld rejects a source-specific wildcard request - "all
        // routes" and "routes from this source" do not compose.
        if ae == 0 && source.is_some() {
            return None;
        }
        let (src_prefix_len, src_prefix) = match source {
            Some((plen, octets)) => (plen, octets),
            None => (0, Vec::new()),
        };
        // RFC 9079's Source Plen is bounded by the request's address
        // family the same way the destination Plen is - babeld runs
        // the sub-TLV prefix through `network_prefix` with the
        // enclosing AE, so a v4 request cannot name a source prefix
        // wider than 32 bits.
        if src_prefix_len > family_plen_max(ae) {
            return None;
        }
        Some(Self {
            ae,
            prefix_len,
            prefix,
            src_prefix_len,
            src_prefix,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut a = Vec::with_capacity(2 + self.prefix.len());
        a.push(self.ae);
        a.push(self.prefix_len);
        a.extend_from_slice(&self.prefix);
        if self.src_prefix_len > 0 {
            a.extend_from_slice(&encode_source_subtlv(self.src_prefix_len, &self.src_prefix));
        }
        a
    }
}

/// Seqno-Request TLV body (RFC 8966 section 4.6.11):
/// `AE(1) | Plen(1) | Seqno(2) | Hop Count(1) | Reserved(1) | Router-Id(8)
/// | Prefix`, optionally followed by sub-TLVs - RFC 9079's Source Prefix
/// sub-TLV makes the request name a source-specific claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqnoRequest {
    pub ae: u8,
    pub prefix_len: u8,
    pub prefix: Vec<u8>,
    pub seqno: u16,
    pub hop_count: u8,
    pub router_id: [u8; 8],
    /// RFC 9079 source prefix length in bits (0 = not source-specific).
    pub src_prefix_len: u8,
    /// RFC 9079 source prefix octets.
    pub src_prefix: Vec<u8>,
}

impl SeqnoRequest {
    pub fn decode(v: &[u8]) -> Option<Self> {
        if v.len() < 14 {
            return None;
        }
        let ae = v[0];
        let prefix_len = v[1];
        let seqno = u16::from_be_bytes([v[2], v[3]]);
        let hop_count = v[4];
        let mut rid = [0u8; 8];
        rid.copy_from_slice(&v[6..14]);
        // RFC 8966 section 4.6.11: "AE ... MUST NOT be 0"; an unknown address
        // encoding is babeld's `known_ae` reject.
        if ae == 0 || ae > 4 {
            return None;
        }
        // AE 3 (link-local IPv6) names no routable destination and its
        // prefix wire form is ambiguous (the section 4.6.11 "Plen/8 rounded
        // upwards" formula vs babeld's implied-fe80::/64 reading, a
        // shape babeld never originates). BIRD answers PARSE_ERROR
        // for an AE 3 seqno request.
        if ae == 3 {
            return None;
        }
        // RFC 8966 section 4.6.11: the Router-Id "MUST NOT consist of all
        // zeroes or all ones" - a request naming either names no
        // real source.
        if rid == [0u8; 8] || rid == [0xffu8; 8] {
            return None;
        }
        // The family bounds the Plen (RFC 8966 section 4.1.4): AE 1 and AE 4
        // carry an IPv4 prefix, AE 2 tops out at 128.
        if prefix_len > family_plen_max(ae) {
            return None;
        }
        let n = (prefix_len as usize).div_ceil(8);
        if 14 + n > v.len() {
            return None;
        }
        let prefix = v[14..14 + n].to_vec();
        // The trailing sub-TLVs (RFC 8966 section 4.6.11): the Source Prefix
        // sub-TLV is interpreted, everything else follows section 4.4.2.
        let (src_prefix_len, src_prefix) = match parse_source_subtlv(&v[14 + n..])? {
            Some((plen, octets)) => (plen, octets),
            None => (0, Vec::new()),
        };
        // RFC 9079's Source Plen is bounded by the request's address
        // family, the same rule the Route Request applies - babeld
        // parses the sub-TLV prefix through `network_prefix` with the
        // enclosing AE.
        if src_prefix_len > family_plen_max(ae) {
            return None;
        }
        Some(Self {
            ae,
            prefix_len,
            prefix,
            seqno,
            hop_count,
            router_id: rid,
            src_prefix_len,
            src_prefix,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut a = Vec::with_capacity(14 + self.prefix.len());
        a.push(self.ae);
        a.push(self.prefix_len);
        a.extend_from_slice(&self.seqno.to_be_bytes());
        a.push(self.hop_count);
        a.push(0); // Reserved
        a.extend_from_slice(&self.router_id);
        a.extend_from_slice(&self.prefix);
        if self.src_prefix_len > 0 {
            a.extend_from_slice(&encode_source_subtlv(self.src_prefix_len, &self.src_prefix));
        }
        a
    }
}

/// Acknowledgment Request TLV body (RFC 8966 section 4.6.3):
/// `Reserved(2) | Opaque(2) | Interval(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckReq {
    pub opaque: u16,
    pub interval_cs: u16,
}

impl AckReq {
    pub fn decode(v: &[u8]) -> Option<Self> {
        if v.len() < 6 {
            return None;
        }
        // Trailing bytes are sub-TLVs (RFC 8966 section 4.6.3 allows them);
        // none is defined, so only the framing and the mandatory rule
        // (section 4.4.2) apply.
        if !plain_subtlv_tail_valid(&v[6..]) {
            return None; // corrupt tail or unknown mandatory sub-TLV
        }
        Some(Self {
            opaque: u16::from_be_bytes([v[2], v[3]]),
            interval_cs: u16::from_be_bytes([v[4], v[5]]),
        })
    }

    pub fn encode(&self) -> [u8; 6] {
        let mut a = [0u8; 6];
        a[2..4].copy_from_slice(&self.opaque.to_be_bytes());
        a[4..].copy_from_slice(&self.interval_cs.to_be_bytes());
        a
    }
}

/// Acknowledgment TLV body (RFC 8966 section 4.6.4): `Opaque(2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    pub opaque: u16,
}

impl Ack {
    pub fn decode(v: &[u8]) -> Option<Self> {
        if v.len() < 2 {
            return None;
        }
        // Trailing bytes are sub-TLVs (RFC 8966 section 4.6.4 allows them);
        // none is defined, so only the framing and the mandatory rule
        // (section 4.4.2) apply. The old decoder required exactly 2 octets,
        // which rejected every Ack carrying a legal optional sub-TLV.
        if !plain_subtlv_tail_valid(&v[2..]) {
            return None; // corrupt tail or unknown mandatory sub-TLV
        }
        Some(Self {
            opaque: u16::from_be_bytes([v[0], v[1]]),
        })
    }

    pub fn encode(&self) -> [u8; 2] {
        self.opaque.to_be_bytes()
    }
}

#[cfg(test)]
#[path = "message_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "message_prefix_cache_tests.rs"]
mod prefix_cache_tests;
