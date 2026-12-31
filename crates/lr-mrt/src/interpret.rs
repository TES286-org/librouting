//! Typed interpretation of RIB-entry path attributes (feature `bgp`).
//!
//! The codec keeps attributes as raw `flags | type | len | value` TLVs
//! (the format layer stays `lr-bgp`-free); this module walks the TLV
//! sequence and decodes the display-relevant attributes through the
//! `lr-bgp` decoders - one source of truth for AS paths, next hops and
//! communities.

use lr_bgp::path::{AttrType, MpReach, PathAttrFlags, PathAttribute, PathAttributes};
use lr_core::addr::IpAddr;

use crate::RibEntry;

/// The display-relevant projection of one RIB entry's attributes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttrSummary {
    /// NEXT_HOP (type 3) or, failing that, the MP_REACH_NLRI next hop.
    pub next_hop: Option<IpAddr>,
    /// AS path in display form (`"65001 65002"`); empty when absent.
    pub as_path: String,
    pub local_pref: Option<u32>,
    pub med: Option<u32>,
    /// Communities in `asn:value` form.
    pub communities: Vec<String>,
    /// Total size of the raw attribute set.
    pub raw_len: usize,
}

/// Walk `entry.attributes` and decode the interesting parts.
///
/// The AS path is resolved at 4-byte width by default (modern dumps);
/// when the entry carries both AS_PATH and AS4_PATH - the RFC 4893
/// transition encoding where AS_PATH holds `AS_TRANS` placeholders -
/// the 4-byte path wins. A 2-byte-only path is decoded as such when no
/// 4-byte form decodes.
pub fn walk_attributes(entry: &RibEntry) -> AttrSummary {
    let attrs = decode_tlv_set(&entry.attributes);
    let mut summary = AttrSummary {
        raw_len: entry.attributes.len(),
        ..Default::default()
    };
    let next_hop = attrs.next_hop().map(|n| n.to_ip());
    summary.next_hop = match next_hop {
        Some(ip) => Some(ip),
        None => mp_reach_next_hop(&attrs),
    };
    // Prefer the AS4_PATH when present (RFC 4893 section 4.2.2 transition
    // encoding); otherwise decode AS_PATH at 4-byte width, falling back
    // to 2-byte.
    summary.as_path = attrs
        .as4_path()
        .or_else(|| attrs.as_path())
        .or_else(|| attrs.as_path_wire(false))
        .map(|p| p.to_string())
        .unwrap_or_default();
    summary.local_pref = attrs.local_pref().map(|lp| lp.0);
    summary.med = attrs.med().map(|m| m.0);
    summary.communities = attrs.communities().iter().map(|c| c.to_string()).collect();
    summary
}

/// Decode a raw `flags | type | len | value` sequence. Malformed
/// trailing bytes are dropped (a dump tool must not die on one bad
/// entry - BIRD/FRR agree).
fn decode_tlv_set(bytes: &[u8]) -> PathAttributes {
    let mut out = PathAttributes::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let flags = PathAttrFlags(bytes[i]);
        let ty = AttrType::from_u8(bytes[i + 1]);
        let len_size = if flags.extended_length() { 2 } else { 1 };
        let len_start = i + 2;
        let Some(len) = read_len(&bytes[len_start..], flags.extended_length()) else {
            break;
        };
        let value_start = len_start + len_size;
        if value_start + len > bytes.len() {
            break;
        }
        out.insert(PathAttribute {
            flags,
            attr_type: ty,
            value: bytes[value_start..value_start + len].to_vec(),
        });
        i = value_start + len;
    }
    let _ = i;
    out
}

fn read_len(bytes: &[u8], extended: bool) -> Option<usize> {
    if extended {
        if bytes.len() < 2 {
            return None;
        }
        Some(u16::from_be_bytes([bytes[0], bytes[1]]) as usize)
    } else {
        bytes.first().map(|b| *b as usize)
    }
}

/// The MP_REACH_NLRI (type 14) next hop, when NEXT_HOP is absent.
///
/// RFC 6396 section 4.3.4 keeps only the next-hop length and address in a
/// RIB entry. Some writers retain the full RFC 4760 UPDATE form.
fn mp_reach_next_hop(attrs: &PathAttributes) -> Option<IpAddr> {
    let value = &attrs.get(AttrType::MpReachNlri)?.value;
    let (&next_hop_len, next_hop_bytes) = value.split_first()?;
    if next_hop_bytes.len() == usize::from(next_hop_len) {
        return reduced_next_hop(next_hop_bytes);
    }
    MpReach::decode(value).map(|reach| reach.next_hop.primary())
}

/// Decode a bare next-hop blob from the reduced RFC 6396 section 4.3.4
/// form. The length names the family: 4 = IPv4, 16 = IPv6 global,
/// 32 = IPv6 global followed by link-local (RFC 8950 section 3) - the
/// global address is the one the summary reports.
fn reduced_next_hop(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4([bytes[0], bytes[1], bytes[2], bytes[3]])),
        16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(bytes);
            Some(IpAddr::V6(o))
        }
        32 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&bytes[..16]);
            Some(IpAddr::V6(o))
        }
        _ => None,
    }
}
