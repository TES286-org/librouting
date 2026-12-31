//! Self-origination helpers for OSPF speakers.
//!
//! The router pipeline ([`lr_router`]) is poll-driven and deliberately
//! leaves LSA/packet origination to the embedder: it processes what
//! arrives on a session and floods what changed. A real speaker -
//! `lr-daemon` or an embedder - must additionally *produce* its own
//! artifacts. This module is the unified entry point for both OSPFv2
//! and OSPFv3 self-origination.
//!
//! # OSPFv2 (RFC 2328)
//!
//! - **Router-LSAs** (RFC 2328 section 12.4.1) describing the router's
//!   interfaces: one stub link per attached network plus one
//!   point-to-point link per adjacent neighbor.
//! - **Network-LSAs** (RFC 2328 section 12.4.2) describing the transit
//!   network's attached routers when the local router is the DR.
//! - **Hello packets** (RFC 2328 section A.3.2) with a correct OSPFv2 packet
//!   checksum so peers that validate checksums (BIRD, FRR) accept them.
//!
//! Both constructors return *finalized* artifacts: the Router-LSA gets
//! its length and RFC 2328 section C.4 checksum; [`finalize_v2_packet`] patches
//! the one's-complement checksum into an encoded OSPFv2 packet (the
//! codec leaves it zeroed).
//!
//! # OSPFv3 (RFC 5340 + RFC 8362)
//!
//! - **Packet checksum finalize** lives in this module:
//!   [`finalize_v3_packet`] / [`finalize_v3_stream`] patch the IPv6
//!   pseudo-header one's-complement checksum into encoded OSPFv3
//!   packets (RFC 5340 section 3.3 - the codec leaves it zeroed because it
//!   cannot reach the IPv6 pseudo-header), and [`v3_packet_checksum_ok`]
//!   is the receive-side gate the codec uses to drop forged or
//!   corrupted v3 frames.
//! - **LSA origination** lives in three sibling modules and is
//!   re-exported here so an embedder building an OSPFv3 speaker has one
//!   module to grep - `lr_ospf::origination::originate_v3_*` mirrors the
//!   v2 origination helpers (`originate_router_lsa`,
//!   `originate_network_lsa`) already in this module:
//!   - [`crate::lsa::v3`] - the fixed-format RFC 5340 LSAs:
//!     [`originate_v3_router_lsa`], [`originate_v3_router_lsa_fragment`],
//!     [`originate_v3_network_lsa`], [`originate_v3_link_lsa`],
//!     [`originate_v3_intra_area_prefix_lsa`],
//!     [`originate_v3_inter_area_router_lsa`],
//!     [`originate_v3_as_external_lsa`], [`originate_v3_nssa_lsa`].
//!   - [`crate::lsa::e_v3`] - the TLV-bodied RFC 8362 Extended LSAs:
//!     [`originate_v3_e_router_lsa`],
//!     [`originate_v3_e_router_lsa_fragment`],
//!     [`originate_v3_e_network_lsa`], [`originate_v3_e_link_lsa`],
//!     [`originate_v3_e_intra_area_prefix_lsa`],
//!     [`originate_v3_e_inter_area_prefix_lsa`],
//!     [`originate_v3_e_inter_area_router_lsa`],
//!     [`originate_v3_e_as_external_lsa`].
//!   - [`crate::abr::originate_v3_inter_area_prefix_lsa`] - the v3
//!     type-3 summary-LSA equivalent (the ABR owns the LS-ID-to-prefix
//!     mapping, so the helper lives in `abr`, not in `lsa`).
//!
//!   The re-exports are name aliases; they do not change behaviour. A
//!   call through the unified path produces the same LSA as a call
//!   through the original module path - see
//!   `v3_origination_re_exports_alias_the_originals` in
//!   `origination_v3_tests.rs`.

use crate::abr::next_sequence;
use crate::lsa::{Lsa, LsaHeader, LsaTypeV2, RouterLink, RouterLinkType};

// Unified v3 LSA origination surface. The v3 LSA origination helpers
// live in `crate::lsa::v3` (the fixed-format RFC 5340 LSAs),
// `crate::lsa::e_v3` (the TLV-bodied RFC 8362 Extended LSAs) and
// `crate::abr` (`originate_v3_inter_area_prefix_lsa` for the type-3
// summary-LSA equivalent - the ABR owns the LS-ID-to-prefix mapping).
// They are re-exported here so an embedder building an OSPFv3 speaker
// has one module to grep - `lr_ospf::origination::originate_v3_*` -
// mirroring the v2 origination helpers (`originate_router_lsa`,
// `originate_network_lsa`) already in this module. The re-exports are
// name aliases; they do not change behaviour.
pub use crate::abr::originate_v3_inter_area_prefix_lsa;
pub use crate::lsa::e_v3::{
    originate_v3_e_as_external_lsa, originate_v3_e_inter_area_prefix_lsa,
    originate_v3_e_inter_area_router_lsa, originate_v3_e_intra_area_prefix_lsa,
    originate_v3_e_link_lsa, originate_v3_e_network_lsa, originate_v3_e_router_lsa,
    originate_v3_e_router_lsa_fragment,
};
pub use crate::lsa::v3::{
    originate_v3_as_external_lsa, originate_v3_inter_area_router_lsa,
    originate_v3_intra_area_prefix_lsa, originate_v3_link_lsa, originate_v3_network_lsa,
    originate_v3_nssa_lsa, originate_v3_router_lsa, originate_v3_router_lsa_fragment,
};

/// One entry in a Router-LSA under construction: one [`Stub`] per
/// attached network plus one [`PointToPoint`] per adjacent neighbor.
/// Broadcast/NBMA segments with an elected DR advertise a [`Transit`]
/// link instead of a p2p link (RFC 2328 section 12.4.1.2); raw links cover
/// virtual links.
///
/// [`Stub`]: RouterLsaLink::Stub
/// [`PointToPoint`]: RouterLsaLink::PointToPoint
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouterLsaLink {
    /// Stub network (section A.4.2 type 3): `link_id` = network address,
    /// `link_data` = network mask, `metric` = interface cost.
    Stub {
        network: u32,
        mask: u32,
        metric: u16,
    },
    /// Point-to-point link to a neighboring router (type 1):
    /// `link_id` = neighbor's router-id, `link_data` = our interface
    /// address, `metric` = interface cost.
    PointToPoint {
        neighbor: u32,
        local_addr: u32,
        metric: u16,
    },
    /// Transit network link (type 2, RFC 2328 section 12.4.1.2): `dr_addr` is
    /// the DR's IP interface address on the segment (our own address
    /// when we are the DR), `local_addr` is our interface address,
    /// `metric` = interface cost.
    Transit {
        dr_addr: u32,
        local_addr: u32,
        metric: u16,
    },
    /// Raw link with explicit fields (virtual links).
    Raw(RouterLink),
}

impl RouterLsaLink {
    fn into_router_link(self) -> RouterLink {
        match self {
            Self::Stub {
                network,
                mask,
                metric,
            } => RouterLink {
                link_id: network,
                link_data: mask,
                link_type: RouterLinkType::StubNetwork as u8,
                tos: 0,
                metric,
            },
            Self::PointToPoint {
                neighbor,
                local_addr,
                metric,
            } => RouterLink {
                link_id: neighbor,
                link_data: local_addr,
                link_type: RouterLinkType::PointToPoint as u8,
                tos: 0,
                metric,
            },
            Self::Transit {
                dr_addr,
                local_addr,
                metric,
            } => RouterLink {
                link_id: dr_addr,
                link_data: local_addr,
                link_type: RouterLinkType::TransitNetwork as u8,
                tos: 0,
                metric,
            },
            Self::Raw(l) => l,
        }
    }
}

/// Router-LSA body flag bits (RFC 2328 section A.4.2).
///
/// * `V` - the router is an endpoint of an active virtual link
///   (advertised in the *transit* area's Router-LSA, section 15).
/// * `E` - the router is an AS boundary router: it originates
///   AS-external (type-5) LSAs. Peers key section 16.4 external-route
///   eligibility on this bit - BIRD and FRR skip a type-5 LSA whose
///   advertising router's Router-LSA lacks it.
/// * `B` - the router is an area border router (attached to multiple
///   areas, section 12.4.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouterLsaFlags {
    pub virtual_link: bool,
    pub asbr: bool,
    pub border: bool,
}

impl RouterLsaFlags {
    pub const V_BIT: u8 = 0x04;
    pub const E_BIT: u8 = 0x02;
    pub const B_BIT: u8 = 0x01;

    /// The 2-byte flags word that opens the Router-LSA body: the V/E/B
    /// bits live in the FIRST byte (FRR `stream_putc(router_lsa_flags)`
    /// then a zero byte; BIRD serializes `OPT_RT_E = 0x02 << 24` through
    /// htonl - both leave byte 1 zero), so the bits shift up into the
    /// high half of the word.
    pub fn to_word(self) -> u16 {
        let mut bits = 0u8;
        if self.virtual_link {
            bits |= Self::V_BIT;
        }
        if self.asbr {
            bits |= Self::E_BIT;
        }
        if self.border {
            bits |= Self::B_BIT;
        }
        (bits as u16) << 8
    }

    /// Decode the 2-byte flags word at the head of a Router-LSA body
    /// (the mirror of [`Self::to_word`]).
    pub fn from_word(word: u16) -> Self {
        let bits = (word >> 8) as u8;
        Self {
            virtual_link: bits & Self::V_BIT != 0,
            asbr: bits & Self::E_BIT != 0,
            border: bits & Self::B_BIT != 0,
        }
    }
}

/// Originate the router's own Router-LSA for an area (RFC 2328 section 12.4.1).
///
/// `flags` carries the V/E/B body bits (section A.4.2) - `E` (ASBR) must be
/// set whenever this router redistributes external routes, or peers
/// will refuse to compute section 16.4 routes from its type-5 LSAs.
///
/// `prev_seq` carries the sequence number of the router's current
/// instance (if any) so re-origination advances the sequence space;
/// otherwise the LSA starts at the initial sequence number. The link
/// state id of a Router-LSA is the originating router-id itself.
///
/// The returned LSA is finalized - length fixed, RFC 2328 section C.4 checksum
/// computed. Returns `None` only when the sequence space is exhausted
/// (section 12.1.2: the caller must flush and re-originate).
pub fn originate_router_lsa(
    router_id: u32,
    flags: RouterLsaFlags,
    links: &[RouterLsaLink],
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let seq = next_sequence(prev_seq)?;
    let mut body = Vec::with_capacity(4 + links.len() * 12);
    body.extend_from_slice(&flags.to_word().to_be_bytes());
    body.extend_from_slice(&(links.len() as u16).to_be_bytes());
    for link in links {
        let raw = link.clone().into_router_link();
        body.extend_from_slice(&raw.link_id.to_be_bytes());
        body.extend_from_slice(&raw.link_data.to_be_bytes());
        body.push(raw.link_type);
        body.push(raw.tos);
        body.extend_from_slice(&raw.metric.to_be_bytes());
    }
    let mut lsa = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02, // E-bit: the area can carry external routes
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: router_id,
            advertising_router: router_id,
            ls_sequence_number: seq,
            ls_checksum: 0,
            length: 0,
        },
        body,
    };
    lsa.finalize();
    Some(lsa)
}

/// Originate a Network-LSA for a transit broadcast/NBMA segment where
/// this router is the Designated Router (RFC 2328 section 12.4.2).
///
/// `dr_router_id` is the DR's OSPF Router ID (the LSA's Advertising
/// Router, section 12.1.4); `dr_addr` is the DR's IP interface address on the
/// segment - the Link State ID (section 12.4.2: "The Link State ID for a
/// network-LSA is the IP interface address of the Designated Router").
/// The two differ in general; the RFC's example shows the same value
/// only because RT4's router-id happens to equal its interface
/// address. `mask` is the network's address mask; `attached_routers`
/// are the router-ids of every router fully adjacent to the DR
/// **including the DR itself** (section 12.4.2: "The Designated Router
/// includes itself in this list"). The caller only originates when at
/// least one other router is fully adjacent (section 12.4.2).
///
/// `prev_seq` carries the sequence number of the current instance (if
/// any) so re-origination advances the sequence space. The returned LSA
/// is finalized - length fixed, RFC 2328 section C.4 checksum computed.
/// Returns `None` only when the sequence space is exhausted (section 12.1.2).
pub fn originate_network_lsa(
    dr_router_id: u32,
    dr_addr: u32,
    mask: u32,
    attached_routers: &[u32],
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let seq = next_sequence(prev_seq)?;
    let mut body = Vec::with_capacity(4 + attached_routers.len() * 4);
    body.extend_from_slice(&mask.to_be_bytes());
    for rid in attached_routers {
        body.extend_from_slice(&rid.to_be_bytes());
    }
    let mut lsa = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02, // E-bit: the area can carry external routes
            ls_type: LsaTypeV2::NetworkLsa as u16,
            link_state_id: dr_addr,
            advertising_router: dr_router_id,
            ls_sequence_number: seq,
            ls_checksum: 0,
            length: 0,
        },
        body,
    };
    lsa.finalize();
    Some(lsa)
}

/// Patch the OSPFv2 packet checksum into an encoded packet.
///
/// The codec emits the checksum field zeroed; RFC 2328 section A.1 requires the
/// standard one's-complement checksum over the whole packet (header
/// *excluding* the 8 authentication bytes, plus body) with the checksum
/// field treated as zero. The AuType and authentication bytes are
/// excluded, exactly like OSPFv2's own definition (section A.1: "the checksum
/// ... is calculated over the whole OSPF packet, excluding the 64-bit
/// authentication field").
///
/// A packet already marked for cryptographic authentication (AuType 2)
/// does not get a checksum: RFC 2328 section D.4.3(2) sets the checksum field
/// to 0 - "The checksum field in the standard OSPF header is not
/// calculated, but is instead set to 0" - and the appended digest
/// carries the integrity. The field is written as zero so a re-run on
/// a finalized packet leaves it as the RFC's wire form.
///
/// `bytes` must be a complete encoded packet of at least the 24-byte
/// header. The value at offset 12..14 is overwritten.
pub fn finalize_v2_packet(bytes: &mut [u8]) -> bool {
    if bytes.len() < crate::packet::OspfHeader::LEN {
        return false;
    }
    if v2_au_type(bytes) == 2 {
        bytes[12..14].copy_from_slice(&0u16.to_be_bytes());
        return true;
    }
    let sum = v2_packet_checksum(bytes);
    bytes[12..14].copy_from_slice(&sum.to_be_bytes());
    true
}

/// Finalize a stream of back-to-back encoded OSPFv2 packets (the shape
/// `drain_output` produces): each packet's checksum is patched in
/// place, walking the length-framed stream. Returns the number of
/// finalized packets.
pub fn finalize_v2_stream(bytes: &mut [u8]) -> usize {
    let mut off = 0usize;
    let mut count = 0usize;
    while off + crate::packet::OspfHeader::LEN <= bytes.len() {
        let len = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
        if len < crate::packet::OspfHeader::LEN || off + len > bytes.len() {
            break; // malformed tail - leave the rest untouched
        }
        finalize_v2_packet(&mut bytes[off..off + len]);
        off += len;
        count += 1;
    }
    count
}

/// The OSPFv2 packet checksum of `bytes` (checksum field assumed zero /
/// ignored, authentication bytes excluded). The body slice is bounded by
/// the OSPF length field at offset 2..4 so that an appended RFC 5709
/// authentication trailer (which is NOT counted in the OSPF length per
/// section 3) stays out of the checksum - exactly the same shape the receive
/// path's `v2_packet_checksum_ok(&bytes[..ospf_len])` verifier uses.
///
/// The checksum field itself (offsets 12..14) is excluded from the
/// sum: a finalized packet whose checksum already holds the correct
/// value re-computes to the same value, so [`finalize_v2_packet`]
/// is idempotent. The previous shape included the checksum field in
/// the fold and would return `0` for an already-finalized packet
/// (because the standard IP checksum makes the all-words sum equal
/// to `0xffff`), causing [`finalize_v2_packet`] to overwrite the
/// correct value with `0` whenever the caller re-finalized. Crypto
/// auth (AuType 2, RFC 2328 section D.4.3(2)) keeps the checksum field at 0
/// on the wire, so a re-finalize of a crypto packet writes 0 back and
/// never corrupts the already-MAC'd header.
fn v2_packet_checksum(bytes: &[u8]) -> u16 {
    if bytes.len() < crate::packet::OspfHeader::LEN {
        return 0;
    }
    let ospf_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    // Clamp the body end to the OSPF length, then to the buffer's
    // actual length - a mis-set OSPF length on a malformed packet
    // cannot read past the buffer.
    let body_end = ospf_len
        .min(bytes.len())
        .max(crate::packet::OspfHeader::LEN);
    let mut sum: u32 = 0;
    // Header bytes 0..12 (everything before the checksum field).
    fold(&bytes[..12], &mut sum);
    // Header bytes 14..16 (the AuType field) - the 8-byte
    // authentication field at offsets 16..24 is excluded per RFC 2328
    // section A.1, and the 2-byte checksum field at offsets 12..14 is
    // excluded so the helper is idempotent on a finalized packet.
    fold(&bytes[14..16], &mut sum);
    // Body: from the 24-byte header to the OSPF length (excludes the
    // RFC 5709 trailer when one is appended).
    fold(&bytes[crate::packet::OspfHeader::LEN..body_end], &mut sum);
    finish(sum)
}

/// Verify the checksum of a received OSPFv2 packet.
///
/// The whole-packet sum (checksum field included, authentication bytes
/// excluded) must be `0xffff` for an intact packet - the defining
/// property of one's-complement checksums.
pub fn v2_packet_checksum_ok(bytes: &[u8]) -> bool {
    if bytes.len() < crate::packet::OspfHeader::LEN {
        return false;
    }
    let mut sum: u32 = 0;
    // Header (checksum field included) without the authentication field,
    // then the body.
    fold(&bytes[..16], &mut sum);
    fold(&bytes[crate::packet::OspfHeader::LEN..], &mut sum);
    finish(sum) == 0
}

/// The AuType field (header offset 14..16) of an OSPFv2 packet, or 0
/// for a short slice. AuType 2 is cryptographic authentication
/// (RFC 2328 section D.3).
fn v2_au_type(bytes: &[u8]) -> u16 {
    if bytes.len() < 16 {
        return 0;
    }
    u16::from_be_bytes([bytes[14], bytes[15]])
}

/// The receive-side OSPFv2 checksum gate (RFC 2328 section 8.2: packets whose
/// checksum fails are discarded).
///
/// Cryptographic-auth packets (AuType 2) pass without a checksum: the
/// sender sets the checksum field to 0 (RFC 2328 section D.4.3(2)) and there
/// is nothing to verify - the appended digest carries the packet's
/// integrity. The reference implementations gate the same way: BIRD's
/// `ospf_rx_hook` verifies the checksum only when
/// `pkt->autype != OSPF_AUTH_CRYPT`, and FRR's `ospf_fill_header`
/// writes checksum 0 for crypto packets while its receive path runs
/// no packet checksum check at all. A checksum-0 crypto packet from
/// FRR or BIRD must reach the session FSM, not the drop counter.
pub fn v2_packet_checksum_gate_ok(bytes: &[u8]) -> bool {
    if bytes.len() < crate::packet::OspfHeader::LEN {
        return false;
    }
    if v2_au_type(bytes) == 2 {
        return true;
    }
    v2_packet_checksum_ok(bytes)
}

/// Patch the OSPFv3 packet checksum into an encoded packet.
///
/// RFC 5340 section A.3.1: the v3 checksum is the standard IPv6 upper-layer
/// checksum (RFC 1071 / RFC 2460 section 8.1) - the one's complement of the
/// one's complement sum over the IPv6 pseudo-header (source, destination,
/// upper-layer packet length, next header 89) plus the OSPF packet, with
/// the checksum field itself treated as zero. `src` and `dst` are the
/// IPv6 addresses the packet is sent from/to (link-local for multicast,
/// RFC 5340 section 4.2.1).
///
/// `bytes` must be a complete encoded packet of at least the 16-byte
/// header. The value at offset 12..14 is overwritten.
pub fn finalize_v3_packet(bytes: &mut [u8], src: &[u8; 16], dst: &[u8; 16]) -> bool {
    if bytes.len() < crate::packet::OspfHeader::LEN_V3 {
        return false;
    }
    let sum = v3_packet_checksum(bytes, src, dst);
    bytes[12..14].copy_from_slice(&sum.to_be_bytes());
    true
}

/// Finalize a stream of back-to-back encoded OSPFv3 packets (the shape
/// `drain_output` produces): each packet's checksum is patched in place,
/// walking the length-framed stream. Returns the number of finalized
/// packets.
pub fn finalize_v3_stream(bytes: &mut [u8], src: &[u8; 16], dst: &[u8; 16]) -> usize {
    let mut off = 0usize;
    let mut count = 0usize;
    while off + crate::packet::OspfHeader::LEN_V3 <= bytes.len() {
        let len = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
        if len < crate::packet::OspfHeader::LEN_V3 || off + len > bytes.len() {
            break; // malformed tail - leave the rest untouched
        }
        finalize_v3_packet(&mut bytes[off..off + len], src, dst);
        off += len;
        count += 1;
    }
    count
}

/// The OSPFv3 checksum of one packet: the IPv6 pseudo-header checksum
/// over `src`/`dst`, next header 89, upper-layer length = packet length,
/// then the packet bytes with the checksum field zeroed.
fn v3_packet_checksum(bytes: &[u8], src: &[u8; 16], dst: &[u8; 16]) -> u16 {
    let mut sum: u32 = 0;
    // Pseudo-header: source, destination.
    fold(src, &mut sum);
    fold(dst, &mut sum);
    // Upper-layer packet length (4 bytes, big endian).
    fold(&(bytes.len() as u32).to_be_bytes(), &mut sum);
    // 3 zero bytes + next header 89 (IPPROTO_OSPFIGP).
    fold(&[0, 0, 0, 89], &mut sum);
    // The packet with the checksum field zeroed (offsets 12..14).
    fold(&bytes[..12], &mut sum);
    fold(&bytes[14..], &mut sum);
    finish(sum)
}

/// Verify the checksum of a received OSPFv3 packet.
///
/// RFC 5340 section A.4.3.3 (carried from RFC 2328 section 8.2): a packet whose
/// checksum does not verify MUST be discarded. The codec's
/// [`decode_slice`](crate::codec::OspfCodec::decode_slice) cannot
/// compute the v3 checksum because it does not see the IPv6 header -
/// the v3 checksum folds in the IPv6 pseudo-header (source, destination,
/// upper-layer packet length, next header 89) per RFC 5340 section A.3.1 /
/// RFC 2460 section 8.1. Embedders that own the L3 frame (the daemon does,
/// via raw `IPPROTO_OSPF` socket) supply the IPv6 source and
/// destination observed on receive and call this helper, or use
/// [`OspfCodec::decode_slice_v3_with_checksum`](crate::codec::OspfCodec::decode_slice_v3_with_checksum)
/// to fold the verification into the decode step.
///
/// The whole-packet sum (IPv6 pseudo-header + checksum field included)
/// must be `0` for an intact packet - the defining property of
/// one's-complement checksums.
pub fn v3_packet_checksum_ok(bytes: &[u8], src: &[u8; 16], dst: &[u8; 16]) -> bool {
    if bytes.len() < crate::packet::OspfHeader::LEN_V3 {
        return false;
    }
    let mut sum: u32 = 0;
    // Pseudo-header: source, destination.
    fold(src, &mut sum);
    fold(dst, &mut sum);
    // Upper-layer packet length (4 bytes, big endian).
    fold(&(bytes.len() as u32).to_be_bytes(), &mut sum);
    // 3 zero bytes + next header 89 (IPPROTO_OSPFIGP).
    fold(&[0, 0, 0, 89], &mut sum);
    // The packet with the checksum field INCLUDED (offsets 12..14) -
    // a correct checksum makes the one's-complement sum fold to 0.
    fold(bytes, &mut sum);
    finish(sum) == 0
}

fn fold(bytes: &[u8], sum: &mut u32) {
    let mut i = 0;
    while i + 1 < bytes.len() {
        *sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    if i < bytes.len() {
        // Odd trailing byte: pad with a zero low byte.
        *sum += u32::from(bytes[i]) << 8;
    }
}
fn finish(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
#[path = "origination_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "origination_v3_tests.rs"]
mod v3_tests;
