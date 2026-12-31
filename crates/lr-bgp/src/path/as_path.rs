//! AS_PATH attribute (RFC 4271 section 5.1.2 + RFC 4893 section 7 AS4_PATH).

use core::fmt;
use lr_core::addr::Asn;

/// RFC 6793 section 3: the reserved two-octet AS number that stands in for a
/// non-mappable four-octet AS number inside an AS_PATH encoded with
/// two-octet AS numbers.
pub const AS_TRANS: u32 = 23_456;

/// RFC 4271 section 4.3: the Path Segment Length field is one octet, so a
/// wire segment carries at most 255 AS numbers. `encode_2` /
/// `encode_4` split a longer segment into consecutive segments of the
/// same kind - concatenation preserves an AS_SEQUENCE exactly, and
/// consecutive AS_SETs union to the original set (the unordered
/// semantics of section 4.3 are unchanged). Writing the count with a bare
/// `as u8` instead wrapped: a 256-AS path produced a zero-length
/// segment, which RFC 7606 section 7.2 makes malformed - the receiver
/// treat-as-withdrew the whole UPDATE.
pub const MAX_SEGMENT_ASES: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AsPathType {
    /// AS_SET: an unordered set of ASes.
    Set = 1,
    /// AS_SEQUENCE: an ordered list of ASes.
    Sequence = 2,
    /// RFC 6793: AS_CONFED_SEQUENCE
    ConfedSequence = 3,
    /// RFC 6793: AS_CONFED_SET
    ConfedSet = 4,
}

impl AsPathType {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Set,
            2 => Self::Sequence,
            3 => Self::ConfedSequence,
            4 => Self::ConfedSet,
            _ => return None,
        })
    }
}

/// A single AS_PATH segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsPathSegment {
    pub kind: AsPathType,
    pub ases: Vec<Asn>,
}

/// AS_PATH attribute. Stored as a list of segments. The wire encoding is
/// `[seg-type:1, seg-len:1, asn..., asn...]` repeated.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AsPath {
    pub segments: Vec<AsPathSegment>,
}

impl AsPath {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_sequence(ases: impl IntoIterator<Item = Asn>) -> Self {
        Self {
            segments: vec![AsPathSegment {
                kind: AsPathType::Sequence,
                ases: ases.into_iter().collect(),
            }],
        }
    }

    /// Length of the AS_PATH in number of AS hops per RFC 4271 section
    /// 9.1.2.2(a): each AS in an AS_SEQUENCE counts as one and an AS_SET counts
    /// as 1 regardless of how many ASes it contains. AS_CONFED_SEQUENCE and
    /// AS_CONFED_SET segments are not counted (RFC 5065 section 5.3).
    pub fn length(&self) -> usize {
        self.segments
            .iter()
            .map(|s| match s.kind {
                AsPathType::Sequence => s.ases.len(),
                AsPathType::Set => 1,
                AsPathType::ConfedSequence | AsPathType::ConfedSet => 0,
            })
            .sum()
    }

    /// Length of the AS_PATH counting every member of every segment
    /// (used when the operator opts into counting confederation segments
    /// via `BestPathConfig::count_confed_in_path_len`; the AS_SET rule
    /// from RFC 4271 section 9.1.2.2(a) still applies).
    pub fn length_with_confed(&self) -> usize {
        self.segments
            .iter()
            .map(|s| match s.kind {
                AsPathType::Sequence | AsPathType::ConfedSequence => s.ases.len(),
                AsPathType::Set | AsPathType::ConfedSet => 1,
            })
            .sum()
    }

    /// The sequence of ASes (flattening only sequence segments). Useful for
    /// loop detection. The FFI surface
    /// (`lr_bgp_as_path_as_sequence`) freezes this sequence-only view.
    pub fn as_sequence(&self) -> Vec<Asn> {
        self.segments
            .iter()
            .filter(|s| s.kind == AsPathType::Sequence || s.kind == AsPathType::ConfedSequence)
            .flat_map(|s| s.ases.clone())
            .collect()
    }

    /// Every AS number in the path, in wire order, every segment kind
    /// flattened - AS_SET and AS_CONFED_SET members each become one
    /// element. This is the view an AS-path filter matches against:
    /// FRR's `bgp as-path access-list` translates `_` into
    /// `(^|[,{}() ]|$)` (`bgpd/bgp_regex.c`) and runs the regex over the
    /// rendered path, so a set member is matchable exactly like a
    /// sequence member; a space-joined flat list of `as_all_ases`
    /// preserves that for `_`-separated patterns.
    pub fn as_all_ases(&self) -> Vec<Asn> {
        self.segments
            .iter()
            .flat_map(|s| s.ases.iter().copied())
            .collect()
    }

    /// The route's origin AS for prefix-origin validation (RFC 6811):
    /// the rightmost AS of the final AS_SEQUENCE, or `None` when the
    /// path is empty or ends in an AS_SET - an aggregate's origin is
    /// a set, not a single AS, so no origin can be validated
    /// (FRR `bgp_rpki.c` `rpki_validate_prefix` returns NOTFOUND for
    /// the same case). A path ending in AS_CONFED_* is likewise not
    /// externally originated; FRR falls back to the local AS there,
    /// which the caller must know - this method returns `None` and
    /// the caller decides.
    pub fn origin_as(&self) -> Option<Asn> {
        let last = self.segments.last()?;
        if last.kind != AsPathType::Sequence {
            return None;
        }
        last.ases.last().copied()
    }

    /// True if `my_as` appears anywhere in the path (AS loop): any
    /// segment kind, sequence or set, confederation included. RFC 4271
    /// section 9.1.2: "AS loop detection is done by scanning the full AS path
    /// (as specified in the AS_PATH attribute)" - an aggregate that
    /// folded the local AS into an AS_SET (section 9.2.4.2) is as much a loop
    /// as a sequence containing it.
    pub fn loop_check(&self, my_as: Asn) -> bool {
        self.segments.iter().any(|s| s.ases.contains(&my_as))
    }

    /// Prepend an AS at the start of the path (RFC 4271 section 5.1.2).
    /// Extend the first segment if it is a sequence with room.
    pub fn prepend(&mut self, as_: Asn) {
        self.prepend_to_path(AsPathType::Sequence, as_);
    }

    /// Prepend `as` as an `AS_CONFED_SEQUENCE` segment (RFC 5065 section
    /// 4.1(b)): used when advertising to a peer in another Member-AS of the
    /// same confederation. The local AS is recorded in a confederation segment
    /// so it is invisible to peers outside the confederation after the
    /// confederation identifier is substituted on egress (see
    /// [`AsPath::strip_confed`]).
    ///
    /// Extend the first segment if it is a confederation sequence with room.
    pub fn prepend_confed(&mut self, as_: Asn) {
        self.prepend_to_path(AsPathType::ConfedSequence, as_);
    }

    fn prepend_to_path(&mut self, kind: AsPathType, asn: Asn) {
        if let Some(first) = self.segments.first_mut() {
            if first.kind == kind && first.ases.len() < MAX_SEGMENT_ASES {
                first.ases.insert(0, asn);
                return;
            }
        }
        self.segments.insert(
            0,
            AsPathSegment {
                kind,
                ases: vec![asn],
            },
        );
    }

    /// Remove every `AS_CONFED_SEQUENCE` / `AS_CONFED_SET` segment in place
    /// (RFC 5065 section 4.1(c)(1)). A speaker advertising to a peer outside
    /// its confederation MUST strip the confederation-private segments: leaving
    /// them on the wire is a malformed-AS_PATH error that resets the session
    /// (RFC 4271 section 6.3, RFC 5065 section 5). Returns `true` if any
    /// segment was removed so the caller can decide whether to re-encode.
    pub fn strip_confed(&mut self) -> bool {
        let before = self.segments.len();
        self.segments
            .retain(|s| !matches!(s.kind, AsPathType::ConfedSequence | AsPathType::ConfedSet));
        self.segments.len() != before
    }

    /// True if the path carries any confederation-private segment
    /// (`AS_CONFED_SEQUENCE` / `AS_CONFED_SET`). Used by the ingress
    /// validator: a peer that is not a member of the local confederation
    /// MUST NOT send these (RFC 5065 section 5).
    pub fn has_confed(&self) -> bool {
        self.segments
            .iter()
            .any(|s| matches!(s.kind, AsPathType::ConfedSequence | AsPathType::ConfedSet))
    }

    /// Decode 2-byte-AS AS_PATH.
    pub fn decode(b: &[u8]) -> Option<Self> {
        Self::decode_inner(b, false)
    }

    /// Decode 4-byte-AS AS4_PATH (RFC 4893).
    pub fn decode_4(b: &[u8]) -> Option<Self> {
        Self::decode_inner(b, true)
    }

    fn decode_inner(b: &[u8], wide: bool) -> Option<Self> {
        let mut out = Self::new();
        let mut i = 0;
        let as_width = if wide { 4 } else { 2 };
        while i < b.len() {
            if i + 2 > b.len() {
                return None;
            }
            let kind = AsPathType::from_u8(b[i])?;
            let count = b[i + 1] as usize;
            i += 2;
            // RFC 7606 section 7.2: a Path Segment Length of zero is a
            // malformed segment. Reject the attribute rather than
            // carrying an empty segment no conforming peer emits.
            if count == 0 {
                return None;
            }
            if i + count * as_width > b.len() {
                return None;
            }
            let mut ases = Vec::with_capacity(count);
            for _ in 0..count {
                let a = if wide {
                    Asn(u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]))
                } else {
                    Asn(u16::from_be_bytes([b[i], b[i + 1]]) as u32)
                };
                ases.push(a);
                i += as_width;
            }
            out.segments.push(AsPathSegment { kind, ases });
        }
        Some(out)
    }

    /// Encode with 2-byte ASNs (legacy AS_PATH). Per RFC 6793 section 4.2.2
    /// a non-mappable four-octet AS number is represented by AS_TRANS
    /// (23456), preserving the path-length property - never truncated
    /// to its low 16 bits.
    pub fn encode_2(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for seg in &self.segments {
            for chunk in seg.ases.chunks(MAX_SEGMENT_ASES) {
                out.push(seg.kind as u8);
                out.push(chunk.len() as u8);
                for a in chunk {
                    let v = if a.0 > 0xffff { AS_TRANS } else { a.0 } as u16;
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
        }
        out
    }

    /// Encode with 4-byte ASNs (AS4_PATH, RFC 4893).
    pub fn encode_4(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for seg in &self.segments {
            for chunk in seg.ases.chunks(MAX_SEGMENT_ASES) {
                out.push(seg.kind as u8);
                out.push(chunk.len() as u8);
                for a in chunk {
                    out.extend_from_slice(&a.0.to_be_bytes());
                }
            }
        }
        out
    }

    /// Whether every AS number is mappable to the two-octet space
    /// (RFC 6793 section 3). A NEW speaker paired with an OLD peer uses this
    /// to decide whether the AS4_PATH attribute carries information
    /// beyond the two-octet AS_PATH (section 4.2.2: AS4_PATH is sent except
    /// when all of the path is mappable).
    pub fn all_mappable(&self) -> bool {
        self.segments
            .iter()
            .all(|s| s.ases.iter().all(|a| a.0 <= 0xffff))
    }

    /// The path with every AS_CONFED_SEQUENCE / AS_CONFED_SET segment
    /// removed (RFC 6793 section 4.2.2: those segments are excluded from the
    /// AS4_PATH attribute a NEW speaker constructs for an OLD peer).
    /// The non-mutating form of [`Self::strip_confed`].
    pub fn without_confed_segments(&self) -> AsPath {
        AsPath {
            segments: self
                .segments
                .iter()
                .filter(|s| !matches!(s.kind, AsPathType::ConfedSequence | AsPathType::ConfedSet))
                .cloned()
                .collect(),
        }
    }
}

/// Reconstruct the canonical (4-byte) AS path from the 2-byte AS_PATH and
/// the AS4_PATH attributes per RFC 6793 section 4.2.3.
///
/// Rules applied:
/// - If `as4` is absent, the wire path is the answer.
/// - If the AS_PATH count is smaller than the AS4_PATH count, the AS4_PATH
///   is ignored and the wire path is used.
/// - Otherwise the leading `count(AS_PATH) - count(AS4_PATH)` AS numbers
///   are taken from the wire path and prepended to the AS4_PATH. The
///   prefix includes leading and adjacent confederation segments.
///
/// Both inputs are already decoded; `wire` is the AS_PATH decoded at the
/// session's negotiated width (2-byte when talking to an OLD speaker).
pub fn reconcile_as4(wire: &AsPath, as4: Option<&AsPath>) -> AsPath {
    let as4 = match as4 {
        Some(a) if !a.segments.is_empty() => a,
        _ => return wire.clone(),
    };
    let Some(mut remaining) = wire.length().checked_sub(as4.length()) else {
        return wire.clone();
    };

    let mut segments = Vec::new();
    for seg in &wire.segments {
        match seg.kind {
            AsPathType::ConfedSequence | AsPathType::ConfedSet => {}
            _ if remaining == 0 => break,
            AsPathType::Set => remaining -= 1,
            AsPathType::Sequence if seg.ases.len() <= remaining => remaining -= seg.ases.len(),
            AsPathType::Sequence => {
                segments.push(AsPathSegment {
                    kind: AsPathType::Sequence,
                    ases: seg.ases[..remaining].to_vec(),
                });
                break;
            }
        }
        segments.push(seg.clone());
    }
    segments.extend(as4.segments.iter().cloned());
    AsPath { segments }
}

impl fmt::Display for AsPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, seg) in self.segments.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            match seg.kind {
                AsPathType::Set | AsPathType::ConfedSet => {
                    f.write_str("{")?;
                    for (j, a) in seg.ases.iter().enumerate() {
                        if j > 0 {
                            f.write_str(",")?;
                        }
                        write!(f, "{}", a)?;
                    }
                    f.write_str("}")?;
                }
                AsPathType::Sequence | AsPathType::ConfedSequence => {
                    for (j, a) in seg.ases.iter().enumerate() {
                        if j > 0 {
                            f.write_str(" ")?;
                        }
                        write!(f, "{}", a)?;
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "as_path_tests.rs"]
mod tests;
