//! MRT routing information export format (RFC 6396).
//!
//! MRT is *the* interchange format for routing tables: BIRD (`protocol
//! mrt`), FRR (`bgpd -M mrt`), RouteViews collectors and every
//! route-analysis tool speak it. This crate is the format half of the
//! operational tooling - the counterpart of [`lr_bmp`]:
//!
//! - **Reading** ([`MrtReader`], `parse_file`): streaming decoder for
//!   `TABLE_DUMP_V2` (peer index tables + per-prefix RIB records, IPv4
//!   and IPv6, plain and RFC 7911 Add-Path) and `BGP4MP` (state changes
//!   and messages, 2- and 4-byte AS). Unknown records surface as
//!   [`MrtRecord::Unknown`] so a forward-compatible tool keeps going.
//! - **Writing** ([`MrtRibDump`]): a full RIB dump - one peer index
//!   table plus one `RIB_IPV{4,6}_UNICAST[_ADDPATH]` record per prefix -
//!   the same shape BIRD's `protocol mrt` emits, verified against
//!   BIRD 2.17 output by the interop suite.
//!
//! Path attributes are carried as raw bytes (`flags | type | len |
//! value` TLVs); with the default `bgp` feature, [`AttrSummary`]
//! interprets them (AS path, next hop, communities, LOCAL_PREF, MED)
//! using the `lr-bgp` decoders.
//!
//! Layout reference (RFC 6396 section 4.3 / section 4.4), little detail worth
//! repeating: a `RIB_*` record is `sequence(4) | prefix_len(1) |
//! prefix(packed) | entry_count(2) | entries[]`, and each entry is
//! `peer_index(2) | originated_time(4) | [path_id(4)] |
//! attr_len(2) | attrs`. A `BGP4MP_MESSAGE` entry carries a *complete*
//! BGP message including the 16-byte marker.

#![cfg_attr(not(feature = "std"), forbid(unsafe_code))]

#[cfg(not(feature = "std"))]
extern crate alloc;
#[cfg(not(feature = "std"))]
use alloc::{string::String, vec, vec::Vec};

use lr_core::addr::{Asn, IpAddr, Prefix};
use lr_core::buf::ReadBuf;
use lr_core::codec::Decoder;
use lr_core::error::{EncodeError, ParseError};

/// MRT record types (RFC 6396 section 4). Only the types librouting consumes
/// are named; everything else decodes as [`MrtRecord::Unknown`].
pub mod msg_type {
    /// Legacy TABLE_DUMP (v1) - superseded by `TABLE_DUMP_V2`.
    pub const TABLE_DUMP: u16 = 12;
    /// TABLE_DUMP_V2 - peer index tables and per-prefix RIB records.
    pub const TABLE_DUMP_V2: u16 = 13;
    /// BGP4MP - BGP message and state-change log (2-byte AS).
    pub const BGP4MP: u16 = 16;
    /// BGP4MP with microsecond timestamps.
    pub const BGP4MP_ET: u16 = 17;
}

/// TABLE_DUMP_V2 subtypes (RFC 6396 section 4.3; Add-Path values per
/// RFC 8050 section 5.2, geo value per RFC 6397 section 8).
pub mod tdv2_subtype {
    pub const PEER_INDEX_TABLE: u16 = 1;
    pub const RIB_IPV4_UNICAST: u16 = 2;
    pub const RIB_IPV4_MULTICAST: u16 = 3;
    pub const RIB_IPV6_UNICAST: u16 = 4;
    pub const RIB_IPV6_MULTICAST: u16 = 5;
    pub const RIB_GENERIC: u16 = 6;
    /// RFC 6397 section 4.1 geo-located peer table. The peer entries carry
    /// latitude/longitude floats this crate does not model, so the
    /// subtype decodes as [`MrtRecord::Unknown`].
    pub const GEO_PEER_TABLE: u16 = 7;
    /// RFC 8050 section 4.1: the per-entry layout gains a 4-octet Path
    /// Identifier.
    pub const RIB_IPV4_UNICAST_ADDPATH: u16 = 8;
    pub const RIB_IPV4_MULTICAST_ADDPATH: u16 = 9;
    pub const RIB_IPV6_UNICAST_ADDPATH: u16 = 10;
    pub const RIB_IPV6_MULTICAST_ADDPATH: u16 = 11;
    /// RFC 8050 section 4.2: entries keep the RFC 6396 section 4.3.3 layout;
    /// the Path Identifier rides in the record's Add-Path NLRI.
    pub const RIB_GENERIC_ADDPATH: u16 = 12;
}

/// BGP4MP subtypes (RFC 6396 section 4.4).
pub mod bgp4mp_subtype {
    pub const STATE_CHANGE: u16 = 0;
    pub const MESSAGE: u16 = 1;
    /// Deprecated pre-publication layout (Zebra `BGP4MP_ENTRY`,
    /// RFC 6396 section B.2.6) - decodes as [`MrtRecord::Unknown`].
    pub const ENTRY: u16 = 2;
    /// Deprecated pre-publication layout (Zebra `BGP4MP_SNAPSHOT`,
    /// RFC 6396 section B.2.6) - decodes as [`MrtRecord::Unknown`].
    pub const SNAPSHOT: u16 = 3;
    pub const MESSAGE_AS4: u16 = 4;
    pub const STATE_CHANGE_AS4: u16 = 5;
    /// RFC 6396 section 4.4.5: a locally generated message; the layout is
    /// identical to [`MESSAGE`](Self::MESSAGE).
    pub const MESSAGE_LOCAL: u16 = 6;
    /// RFC 6396 section 4.4.6: a locally generated message; the layout is
    /// identical to [`MESSAGE_AS4`](Self::MESSAGE_AS4).
    pub const MESSAGE_AS4_LOCAL: u16 = 7;
}

/// One peer of a [`PeerIndexTable`]. Peers are referenced from RIB
/// entries by index; index 0 is conventionally a synthetic local peer
/// for non-BGP routes (BIRD does exactly that).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEntry {
    /// BGP identifier of the peer (0 for the synthetic local peer).
    pub bgp_id: u32,
    /// Peer IP address.
    pub ip: IpAddr,
    /// Peer AS number.
    pub asn: Asn,
}

/// TABLE_DUMP_V2 `PEER_INDEX_TABLE` (subtype 1): the collector's BGP
/// ID, the view name and the peer list RIB entries reference.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerIndexTable {
    /// BGP ID of the collector producing the dump.
    pub collector_bgp_id: u32,
    /// View name (BIRD: the table name, e.g. `"master4"`; may be empty).
    pub view_name: String,
    /// Peers, indexed by position (entry `peer_index` refers here).
    pub peers: Vec<PeerEntry>,
}

/// One RIB entry: the path attributes one peer contributed for a prefix.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RibEntry {
    /// Index into the dump's [`PeerIndexTable`].
    pub peer_index: u16,
    /// Unix time the route was originated/received.
    pub originated_time: u32,
    /// RFC 7911 path identifier (Add-Path records only; else 0).
    pub path_id: u32,
    /// Raw path attributes (`flags | type | len | value` TLVs).
    pub attributes: Vec<u8>,
}

/// One `RIB_*` record: every path (entry) one or more peers hold for a
/// single prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RibTable {
    /// Dump sequence number (increments per record).
    pub sequence: u32,
    /// The prefix this record describes.
    pub prefix: Prefix,
    /// True when the entries carry RFC 7911 path identifiers (the
    /// `_ADDPATH` subtypes).
    pub add_path: bool,
    /// One entry per contributing peer path.
    pub entries: Vec<RibEntry>,
}

/// The BGP4MP per-message header common to state changes and messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bgp4MpCommon {
    pub peer_as: Asn,
    pub local_as: Asn,
    /// Interface index the message was seen on.
    pub ifindex: u16,
    /// Address family (`1` = IPv4, `2` = IPv6).
    pub af: u16,
    pub peer_ip: IpAddr,
    pub local_ip: IpAddr,
}

/// `BGP4MP_STATE_CHANGE[_AS4]`: a BGP session transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bgp4MpStateChange {
    pub common: Bgp4MpCommon,
    pub old_state: u16,
    pub new_state: u16,
    /// MRT common-header timestamp (RFC 6396 section 2), seconds. BGP4MP
    /// records carry no other temporal data, so the decode path
    /// surfaces it here instead of dropping it.
    pub timestamp_s: u32,
    /// Microsecond fraction, `Some` only for `BGP4MP_ET` (type 17,
    /// RFC 6396 section 3) records.
    pub timestamp_us: Option<u32>,
}

/// `BGP4MP_MESSAGE[_AS4]`: a complete BGP message (marker included)
/// sent or received by the monitored session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bgp4MpMessage {
    pub common: Bgp4MpCommon,
    /// Complete BGP message - 16-byte marker + length + type + body.
    pub message: Vec<u8>,
    /// MRT common-header timestamp (RFC 6396 section 2), seconds.
    pub timestamp_s: u32,
    /// Microsecond fraction, `Some` only for `BGP4MP_ET` (type 17,
    /// RFC 6396 section 3) records.
    pub timestamp_us: Option<u32>,
}

/// One decoded MRT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MrtRecord {
    PeerIndexTable(PeerIndexTable),
    Rib(RibTable),
    Bgp4MpStateChange(Bgp4MpStateChange),
    Bgp4MpMessage(Bgp4MpMessage),
    /// A recognized-but-unsupported record (legacy TABLE_DUMP, BGP4MP_ET
    /// microsecond variants, ...). Parsing continues past it.
    Unknown {
        msg_type: u16,
        subtype: u16,
    },
}

impl MrtRecord {
    /// Whether this is one of the `RIB_*` subtypes.
    pub fn is_rib(&self) -> bool {
        matches!(self, MrtRecord::Rib(_))
    }
}

/// Fixed MRT header length: timestamp(4) + type(2) + subtype(2) +
/// length(4).
const HEADER_LEN: usize = 12;

/// Upper bound on a single MRT record body. RFC 6396 section 2 puts no
/// maximum on the 4-octet Length field, and legitimate records
/// exceed 64 KiB (a busy prefix held by hundreds of peers; a
/// PEER_INDEX_TABLE with more than ~2 600 peers; an entry whose
/// attributes fill most of the 16-bit Attribute Length). The bound
/// below is a sanity fence against a hostile declared length growing
/// the carryover without limit - four orders above the largest
/// records seen in public dumps.
const MAX_RECORD_BODY: usize = 16 * 1024 * 1024;

/// Streaming MRT decoder. Feed arbitrary chunks; complete records come
/// out one at a time (the same contract as `lr_bmp::BmpCodec`).
///
/// Consumed bytes are tracked with a read offset rather than drained
/// from the front on every record: a TABLE_DUMP_V2 RIB dump holds
/// millions of length-framed records, and draining each one makes a
/// full-file parse quadratic in the dump size (the 300 MiB RouteViews
/// dump took minutes instead of seconds). The buffer is compacted in
/// [`Self::feed`] once the consumed prefix is at least half the buffer,
/// which keeps the streaming path amortized linear.
#[derive(Default)]
pub struct MrtReader {
    carryover: Vec<u8>,
    /// Offset of the first unconsumed byte in `carryover`.
    start: usize,
}

impl MrtReader {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adopt an already-buffered file without copying it. Used by
    /// `parse_file`, which reads the dump once and then decodes from
    /// the same allocation.
    fn from_vec(bytes: Vec<u8>) -> Self {
        Self {
            carryover: bytes,
            start: 0,
        }
    }

    /// Drop the consumed prefix when it has grown large enough to pay
    /// for the move. Called on `feed` only, so a caller that feeds one
    /// whole file and drains it (the `parse_file` path) never moves the
    /// buffer at all.
    fn compact(&mut self) {
        if self.start == 0 {
            return;
        }
        if self.start == self.carryover.len() {
            self.carryover.clear();
            self.start = 0;
        } else if self.start >= self.carryover.len() / 2 {
            self.carryover.drain(..self.start);
            self.start = 0;
        }
    }

    /// Buffer raw bytes without decoding anything. Every byte fed is
    /// retained until a later [`Self::decode_slice`] or
    /// [`Self::next_record`] consumes it - unlike `decode_slice`, a chunk
    /// holding exactly one complete record does not pop that record
    /// out of the buffer.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.compact();
        self.carryover.extend_from_slice(bytes);
    }

    /// Decode the next complete buffered record, if any - the drain
    /// side of a [`Self::feed`] / `next_record` loop. (Named
    /// `next_record`, not `next`, so the reader is not mistaken for
    /// an [`std::iter::Iterator`].)
    pub fn next_record(&mut self) -> Result<Option<MrtRecord>, ParseError> {
        let buf = &self.carryover[self.start..];
        if buf.len() < HEADER_LEN {
            return Ok(None);
        }
        let length = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
        // A declared length beyond the record-size bound is malformed;
        // drop the buffer so one bad header cannot wedge the stream.
        if length > MAX_RECORD_BODY {
            self.carryover.clear();
            self.start = 0;
            return Err(ParseError::bad_length(8, "mrt.length"));
        }
        if buf.len() < HEADER_LEN + length {
            return Ok(None);
        }
        // Consume the framed record even when its body fails to decode:
        // the header gave a valid length, so the next record starts
        // after it. Leaving the cursor in place would retry the same
        // malformed record forever.
        let record = decode_record(&buf[..HEADER_LEN + length]);
        self.start += HEADER_LEN + length;
        record.map(Some)
    }

    /// Feed `bytes` and try to decode the next complete record.
    /// `Ok(None)` = need more bytes. Equivalent to [`Self::feed`]
    /// followed by [`Self::next_record`].
    pub fn decode_slice(&mut self, bytes: &[u8]) -> Result<Option<MrtRecord>, ParseError> {
        self.feed(bytes);
        self.next_record()
    }
}

impl Decoder<MrtRecord> for MrtReader {
    fn decode(&mut self, src: &mut ReadBuf<'_>) -> Result<Option<MrtRecord>, ParseError> {
        let chunk = src.chunk();
        let n = chunk.len();
        let record = self.decode_slice(chunk)?;
        src.advance(n);
        Ok(record)
    }
}

/// Decode one complete record (header + body).
fn decode_record(buf: &[u8]) -> Result<MrtRecord, ParseError> {
    let timestamp_s = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let msg_type = u16::from_be_bytes([buf[4], buf[5]]);
    let subtype = u16::from_be_bytes([buf[6], buf[7]]);
    let body = &buf[HEADER_LEN..];
    match msg_type {
        msg_type::TABLE_DUMP_V2 => decode_tdv2(subtype, body),
        msg_type::TABLE_DUMP => Ok(MrtRecord::Unknown { msg_type, subtype }),
        msg_type::BGP4MP => decode_bgp4mp(subtype, body, timestamp_s, None),
        msg_type::BGP4MP_ET => {
            // Same layout with a microsecond timestamp: the extra 4
            // bytes sit between the MRT header and the body (RFC
            // 6396 section 3).
            if body.len() < 4 {
                return Ok(MrtRecord::Unknown { msg_type, subtype });
            }
            let timestamp_us = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            decode_bgp4mp(subtype, &body[4..], timestamp_s, Some(timestamp_us))
        }
        _ => Ok(MrtRecord::Unknown { msg_type, subtype }),
    }
}

/// TABLE_DUMP_V2 body decoder.
fn decode_tdv2(subtype: u16, body: &[u8]) -> Result<MrtRecord, ParseError> {
    if subtype == tdv2_subtype::PEER_INDEX_TABLE {
        return Ok(MrtRecord::PeerIndexTable(decode_peer_index_table(body)?));
    }
    let add_path = matches!(
        subtype,
        tdv2_subtype::RIB_IPV4_UNICAST_ADDPATH
            | tdv2_subtype::RIB_IPV4_MULTICAST_ADDPATH
            | tdv2_subtype::RIB_IPV6_UNICAST_ADDPATH
            | tdv2_subtype::RIB_IPV6_MULTICAST_ADDPATH
            | tdv2_subtype::RIB_GENERIC_ADDPATH
    );
    match subtype {
        // RFC 6396 section 4.3.2: AFI/SAFI-specific RIB subtypes. The
        // multicast variants share the entry layout with their
        // unicast counterparts; only the implicit AFI/SAFI differs.
        // The decoder dispatches on the prefix family the same way
        // for both. RFC 8050 section 4.1 Figure 1: the Add-Path subtypes
        // insert a 4-octet Path Identifier into every entry.
        tdv2_subtype::RIB_IPV4_UNICAST
        | tdv2_subtype::RIB_IPV4_UNICAST_ADDPATH
        | tdv2_subtype::RIB_IPV4_MULTICAST
        | tdv2_subtype::RIB_IPV4_MULTICAST_ADDPATH => {
            Ok(MrtRecord::Rib(decode_rib_table(body, add_path, false)?))
        }
        tdv2_subtype::RIB_IPV6_UNICAST
        | tdv2_subtype::RIB_IPV6_UNICAST_ADDPATH
        | tdv2_subtype::RIB_IPV6_MULTICAST
        | tdv2_subtype::RIB_IPV6_MULTICAST_ADDPATH => {
            Ok(MrtRecord::Rib(decode_rib_table(body, add_path, true)?))
        }
        // RFC 6396 section 4.3.3: RIB_GENERIC prepends an AFI (2 octets)
        // and SAFI (1 octet) after the sequence number so the prefix
        // family is dynamic. Only AFI 1 (IPv4) and AFI 2 (IPv6) have
        // a known prefix layout here; an unknown AFI keeps the record
        // opaque so a forward-compatible tool can skip past it.
        tdv2_subtype::RIB_GENERIC | tdv2_subtype::RIB_GENERIC_ADDPATH => {
            decode_rib_generic(body, add_path)
        }
        _ => Ok(MrtRecord::Unknown {
            msg_type: msg_type::TABLE_DUMP_V2,
            subtype,
        }),
    }
}

/// `PEER_INDEX_TABLE` body: collector id, view name, peers.
fn decode_peer_index_table(body: &[u8]) -> Result<PeerIndexTable, ParseError> {
    let ctx = "mrt.peer_index_table";
    let mut r = Reader::new(body);
    let collector_bgp_id = r.u32(ctx)?;
    let name_len = r.u16(ctx)? as usize;
    let view_name = r.bytes(name_len, ctx)?;
    let view_name = String::from_utf8_lossy(view_name).into_owned();
    let peer_count = r.u16(ctx)? as usize;
    let mut peers = Vec::with_capacity(peer_count.min(1024));
    for i in 0..peer_count {
        let pctx = "mrt.peer_index_table.peer";
        let flags = r.u8(pctx)?;
        let ipv6 = flags & 0x01 != 0;
        let asn4 = flags & 0x02 != 0;
        let bgp_id = r.u32(pctx)?;
        let ip = if ipv6 {
            let b = r.bytes(16, pctx)?;
            IpAddr::V6([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
                b[13], b[14], b[15],
            ])
        } else {
            let b = r.bytes(4, pctx)?;
            IpAddr::V4([b[0], b[1], b[2], b[3]])
        };
        let asn = if asn4 {
            Asn(r.u32(pctx)?)
        } else {
            Asn(u32::from(r.u16(pctx)?))
        };
        let _ = i;
        peers.push(PeerEntry { bgp_id, ip, asn });
    }
    Ok(PeerIndexTable {
        collector_bgp_id,
        view_name,
        peers,
    })
}

/// `RIB_*` body (RFC 6396 section 4.3.2): sequence, prefix, entry count,
/// entries. The caller passes `ipv6` because the AFI/SAFI-specific
/// subtypes encode it implicitly in the subtype number; the generic
/// subtype derives it from the wire AFI.
fn decode_rib_table(body: &[u8], add_path: bool, ipv6: bool) -> Result<RibTable, ParseError> {
    let ctx = "mrt.rib_table";
    let mut r = Reader::new(body);
    let sequence = r.u32(ctx)?;
    let prefix = r.prefix(ipv6, ctx)?;
    let entry_count = r.u16(ctx)? as usize;
    let mut entries = Vec::with_capacity(entry_count.min(4096));
    for _ in 0..entry_count {
        let ectx = "mrt.rib_table.entry";
        let peer_index = r.u16(ectx)?;
        let originated_time = r.u32(ectx)?;
        let path_id = if add_path { r.u32(ectx)? } else { 0 };
        let attr_len = r.u16(ectx)? as usize;
        let attributes = r.bytes(attr_len, ectx)?.to_vec();
        entries.push(RibEntry {
            peer_index,
            originated_time,
            path_id,
            attributes,
        });
    }
    Ok(RibTable {
        sequence,
        prefix,
        add_path,
        entries,
    })
}

/// `RIB_GENERIC[_ADDPATH]` body (RFC 6396 section 4.3.3): the same RIB
/// layout as the AFI/SAFI-specific subtypes but with a 2-octet AFI
/// and 1-octet SAFI inserted between the sequence number and the
/// NLRI. The prefix family is derived from the AFI - IPv4 (AFI 1)
/// and IPv6 (AFI 2) are the only families whose NLRI layout this
/// crate decodes; any other AFI keeps the record opaque.
///
/// The SAFI is read for completeness (RFC 6396 section 4.3.3 requires it
/// on the wire) but does not influence the layout - the NLRI for a
/// given AFI is the same shape across SAFIs (unicast, multicast,
/// MPLS-labeled, ...). A future caller that needs to surface the
/// AFI/SAFI can extend [`RibTable`] with a separate field.
///
/// RFC 8050 section 4.2: the Add-Path generic subtype does NOT redefine
/// the entries - the Path Identifier rides in the record's Add-Path
/// NLRI (a 4-octet path id before the prefix, RFC 7911 section 3), and the
/// entries keep the RFC 6396 section 4.3.3 layout. Every entry of the
/// record shares that NLRI path id, so it is copied into each
/// decoded entry's `path_id`.
fn decode_rib_generic(body: &[u8], add_path: bool) -> Result<MrtRecord, ParseError> {
    let ctx = "mrt.rib_generic";
    let mut r = Reader::new(body);
    let sequence = r.u32(ctx)?;
    let afi = r.u16(ctx)?;
    let _safi = r.u8(ctx)?;
    let ipv6 = match afi {
        1 => false,
        2 => true,
        _ => {
            return Ok(MrtRecord::Unknown {
                msg_type: msg_type::TABLE_DUMP_V2,
                subtype: if add_path {
                    tdv2_subtype::RIB_GENERIC_ADDPATH
                } else {
                    tdv2_subtype::RIB_GENERIC
                },
            });
        }
    };
    // RFC 8050 section 4.2: the add-path NLRI is `path_id(4) + prefix`.
    let path_id = if add_path { r.u32(ctx)? } else { 0 };
    let prefix = r.prefix(ipv6, ctx)?;
    let entry_count = r.u16(ctx)? as usize;
    let mut entries = Vec::with_capacity(entry_count.min(4096));
    for _ in 0..entry_count {
        let ectx = "mrt.rib_generic.entry";
        let peer_index = r.u16(ectx)?;
        let originated_time = r.u32(ectx)?;
        let attr_len = r.u16(ectx)? as usize;
        let attributes = r.bytes(attr_len, ectx)?.to_vec();
        entries.push(RibEntry {
            peer_index,
            originated_time,
            path_id,
            attributes,
        });
    }
    Ok(MrtRecord::Rib(RibTable {
        sequence,
        prefix,
        add_path,
        entries,
    }))
}

/// BGP4MP body decoder (header already consumed; `timestamp_us` is
/// `Some` only for the `BGP4MP_ET` type, whose extra 4 bytes the
/// caller strips before handing over the body).
fn decode_bgp4mp(
    subtype: u16,
    body: &[u8],
    timestamp_s: u32,
    timestamp_us: Option<u32>,
) -> Result<MrtRecord, ParseError> {
    let ctx = "mrt.bgp4mp";
    // RFC 6396 section 4.4.5/section 4.4.6: the _LOCAL subtypes (6, 7) use the
    // MESSAGE / MESSAGE_AS4 layouts unchanged - they only mark the
    // message as locally generated.
    let asn4 = matches!(
        subtype,
        bgp4mp_subtype::MESSAGE_AS4
            | bgp4mp_subtype::STATE_CHANGE_AS4
            | bgp4mp_subtype::MESSAGE_AS4_LOCAL
    );
    let mut r = Reader::new(body);
    let common = read_bgp4mp_common(&mut r, asn4, ctx)?;
    match subtype {
        bgp4mp_subtype::STATE_CHANGE | bgp4mp_subtype::STATE_CHANGE_AS4 => {
            let old_state = r.u16(ctx)?;
            let new_state = r.u16(ctx)?;
            Ok(MrtRecord::Bgp4MpStateChange(Bgp4MpStateChange {
                common,
                old_state,
                new_state,
                timestamp_s,
                timestamp_us,
            }))
        }
        bgp4mp_subtype::MESSAGE
        | bgp4mp_subtype::MESSAGE_AS4
        | bgp4mp_subtype::MESSAGE_LOCAL
        | bgp4mp_subtype::MESSAGE_AS4_LOCAL => Ok(MrtRecord::Bgp4MpMessage(Bgp4MpMessage {
            common,
            message: r.rest().to_vec(),
            timestamp_s,
            timestamp_us,
        })),
        _ => Ok(MrtRecord::Unknown {
            msg_type: msg_type::BGP4MP,
            subtype,
        }),
    }
}

/// The common BGP4MP prefix: peer/local AS, interface index, AF, IPs.
fn read_bgp4mp_common(
    r: &mut Reader<'_>,
    asn4: bool,
    ctx: &'static str,
) -> Result<Bgp4MpCommon, ParseError> {
    let peer_as = if asn4 {
        Asn(r.u32(ctx)?)
    } else {
        Asn(u32::from(r.u16(ctx)?))
    };
    let local_as = if asn4 {
        Asn(r.u32(ctx)?)
    } else {
        Asn(u32::from(r.u16(ctx)?))
    };
    let ifindex = r.u16(ctx)?;
    let af = r.u16(ctx)?;
    // RFC 6396 section 4.4: the AFI names the endpoint address family -
    // AFI 1 (IPv4) or AFI 2 (IPv6). An unassigned AFI sizes both
    // endpoint addresses wrongly, so every field after them would
    // decode from the wrong offset; the record is rejected instead
    // of guessed at as IPv4.
    let ipv6 = match af {
        1 => false,
        2 => true,
        other => {
            return Err(ParseError::invalid(r.pos, "mrt.bgp4mp.af")
                .with_detail(format!("unassigned AFI {other}")));
        }
    };
    let peer_ip = r.ip(ipv6, ctx)?;
    let local_ip = r.ip(ipv6, ctx)?;
    Ok(Bgp4MpCommon {
        peer_as,
        local_as,
        ifindex,
        af,
        peer_ip,
        local_ip,
    })
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// A full RIB dump being written: the peer index table plus one record
/// per prefix. Mirrors the shape BIRD's `protocol mrt` produces.
#[derive(Debug, Clone, Default)]
pub struct MrtRibDump {
    pub collector_bgp_id: u32,
    pub view_name: String,
    pub peers: Vec<PeerEntry>,
    pub tables: Vec<RibTable>,
}

impl MrtRibDump {
    pub fn new(collector_bgp_id: u32, view_name: impl Into<String>) -> Self {
        Self {
            collector_bgp_id,
            view_name: view_name.into(),
            peers: Vec::new(),
            tables: Vec::new(),
        }
    }

    /// Append a peer and return its index. Indices wrap silently past
    /// 65 535 peers; the encoder refuses to emit a peer table that
    /// large, so the wrap cannot reach the wire.
    pub fn add_peer(&mut self, peer: PeerEntry) -> u16 {
        self.peers.push(peer);
        (self.peers.len() - 1) as u16
    }

    /// Append a per-prefix record.
    pub fn add_table(&mut self, table: RibTable) {
        self.tables.push(table);
    }

    /// Encode the whole dump: `PEER_INDEX_TABLE` first, then one
    /// `RIB_*` record per table, each stamped with `timestamp` and
    /// keeping the `sequence` the caller put on the table.
    pub fn encode(&self, timestamp: u32) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        out.extend_from_slice(&encode_peer_index_table(
            timestamp,
            self.collector_bgp_id,
            &self.view_name,
            &self.peers,
        )?);
        for table in &self.tables {
            out.extend_from_slice(&encode_rib_table(timestamp, table)?);
        }
        Ok(out)
    }
}

/// Encode one complete record (header + body).
fn encode_record(subtype: u16, msg_type: u16, timestamp: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&msg_type.to_be_bytes());
    out.extend_from_slice(&subtype.to_be_bytes());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Encode a `PEER_INDEX_TABLE` record.
pub fn encode_peer_index_table(
    timestamp: u32,
    collector_bgp_id: u32,
    view_name: &str,
    peers: &[PeerEntry],
) -> Result<Vec<u8>, EncodeError> {
    let mut body = Vec::new();
    body.extend_from_slice(&collector_bgp_id.to_be_bytes());
    if peers.len() > u16::MAX as usize {
        return Err(EncodeError::InvalidValue(
            "peer index table exceeds 65535 peers",
        ));
    }
    let name = view_name.as_bytes();
    let name = &name[..name.len().min(65535)];
    body.extend_from_slice(&(name.len() as u16).to_be_bytes());
    body.extend_from_slice(name);
    body.extend_from_slice(&(peers.len() as u16).to_be_bytes());
    for peer in peers {
        // Both BIRD and FRR always mark dumps 4-byte-AS these days; it
        // keeps the writer branch-free and matches the reference output.
        let flags: u8 = 0x02 | u32::from(peer.ip.is_ipv6()) as u8;
        body.push(flags);
        body.extend_from_slice(&peer.bgp_id.to_be_bytes());
        match &peer.ip {
            IpAddr::V4(b) => body.extend_from_slice(&b[..4]),
            IpAddr::V6(b) => body.extend_from_slice(&b[..16]),
        }
        body.extend_from_slice(&peer.asn.0.to_be_bytes());
    }
    Ok(encode_record(
        tdv2_subtype::PEER_INDEX_TABLE,
        msg_type::TABLE_DUMP_V2,
        timestamp,
        &body,
    ))
}

/// Encode one `RIB_*` record. The subtype is derived from the prefix
/// family and `table.add_path` (the AFI/SAFI-specific Add-Path
/// subtypes of RFC 8050 section 5.2; the generic Add-Path subtype's NLRI
/// framing is not expressible here, so it is never selected).
///
/// Each entry carries its own 16-bit Attribute Length (RFC 6396
/// section 4.3.4) and the record length is a 32-bit field, so a table with
/// many entries or a large aggregate attribute total is legal; only
/// a single entry whose attribute set exceeds 65 535 octets is not.
/// A prefix longer than its family's bit width is refused the same
/// way - the reader side rejects it, so the writer must not emit it.
pub fn encode_rib_table(timestamp: u32, table: &RibTable) -> Result<Vec<u8>, EncodeError> {
    let subtype = match (table.prefix.is_ipv4(), table.add_path) {
        (true, false) => tdv2_subtype::RIB_IPV4_UNICAST,
        (true, true) => tdv2_subtype::RIB_IPV4_UNICAST_ADDPATH,
        (false, false) => tdv2_subtype::RIB_IPV6_UNICAST,
        (false, true) => tdv2_subtype::RIB_IPV6_UNICAST_ADDPATH,
    };
    let plen_max: u8 = if table.prefix.is_ipv4() { 32 } else { 128 };
    if table.prefix.prefix_len > plen_max {
        return Err(EncodeError::InvalidValue(
            "prefix length exceeds the address family",
        ));
    }
    if table.entries.len() > u16::MAX as usize {
        return Err(EncodeError::InvalidValue("RIB table exceeds 65535 entries"));
    }
    for entry in &table.entries {
        if entry.attributes.len() > u16::MAX as usize {
            return Err(EncodeError::InvalidValue(
                "RIB entry attribute set exceeds 65535 bytes",
            ));
        }
    }
    let mut body = Vec::new();
    body.extend_from_slice(&table.sequence.to_be_bytes());
    put_prefix(&mut body, &table.prefix);
    body.extend_from_slice(&(table.entries.len() as u16).to_be_bytes());
    for entry in &table.entries {
        body.extend_from_slice(&entry.peer_index.to_be_bytes());
        body.extend_from_slice(&entry.originated_time.to_be_bytes());
        if table.add_path {
            body.extend_from_slice(&entry.path_id.to_be_bytes());
        }
        body.extend_from_slice(&(entry.attributes.len() as u16).to_be_bytes());
        body.extend_from_slice(&entry.attributes);
    }
    Ok(encode_record(
        subtype,
        msg_type::TABLE_DUMP_V2,
        timestamp,
        &body,
    ))
}

/// Write `prefix_len` + the packed prefix octets.
fn put_prefix(out: &mut Vec<u8>, prefix: &Prefix) {
    out.push(prefix.prefix_len);
    let n = (prefix.prefix_len as usize).div_ceil(8);
    match &prefix.addr {
        IpAddr::V4(b) => out.extend_from_slice(&b[..n.min(4)]),
        IpAddr::V6(b) => out.extend_from_slice(&b[..n.min(16)]),
    }
}

/// Path-attribute flags octet: extended-length bit (RFC 4271 section 4.3, bit
/// 4).
const ATTR_FLAG_EXT_LEN: u8 = 0x10;

/// Encode core [`Attributes`] as the raw path-attribute TLV sequence
/// RIB entries carry: each attribute is `flags | type | len[1|2] |
/// value` per RFC 4271 section 4.3 (extended-length bit `0x10` in the flags
/// octet selects the 2-octet length form; otherwise the length is one
/// octet). No `0xff` marker precedes the 2-octet length - the flag bit
/// is the selector, as the RFC specifies.
pub fn encode_attributes(attrs: &lr_core::attr::Attributes) -> Vec<u8> {
    let mut out = Vec::new();
    for a in attrs.iter() {
        // librouting-private tags (the RFC 8277 label stack, the W6.3
        // exchange-plane record store, and the Loc-RIB-only metadata
        // tags the router stamps - peer-health tier/stale, source
        // address, IGP metric, protocol router ids) live in the
        // Loc-RIB only and must never appear in a dump: MRT attribute
        // sets hold wire-form path attributes, and a dump is
        // byte-compared against reference implementations by the
        // parity harness. The private block starts at 243.
        if a.tag.0 >= 243 {
            continue;
        }
        // RFC 6396 section 4.3.4: inside a RIB entry the MP_REACH_NLRI
        // attribute drops the AFI, SAFI and Reserved fields (they are
        // implied by the record header) and carries only the Next Hop
        // Address Length and Next Hop Address.
        let value;
        let value: &[u8] = if a.tag.0 == 14 {
            value = reduce_mp_reach(a.value);
            &value
        } else {
            a.value
        };
        // RFC 4271 section 4.3 permits a two-octet length even for a short
        // value. Preserve that encoding when rewriting dump attributes.
        let flags = if value.len() > 255 {
            a.flags | ATTR_FLAG_EXT_LEN
        } else {
            a.flags
        };
        out.push(flags);
        out.push(a.tag.0);
        if flags & ATTR_FLAG_EXT_LEN != 0 {
            out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        } else {
            out.push(value.len() as u8);
        }
        out.extend_from_slice(value);
    }
    out
}

/// Reduce an MP_REACH_NLRI value to the RFC 6396 section 4.3.4 RIB-entry
/// form: `next_hop_length + next_hop(s)`, with the AFI, SAFI,
/// Reserved and NLRI removed. A value that does not parse as the full
/// UPDATE form (AFI/SAFI/len/nh) is passed through unchanged - a
/// caller that already stored a reduced form must not lose its next
/// hop.
fn reduce_mp_reach(value: &[u8]) -> Vec<u8> {
    // The two shapes never overlap, so the already-reduced form is
    // detectable: it is `[nh_len][next hops]` and ends exactly where
    // those next hops end. The full UPDATE form always carries the
    // four-octet AFI/SAFI/NH-length header before the next hops (plus
    // the Reserved octet after them), so its first octet is an AFI
    // high byte - never a plausible next-hop length - and its length
    // can never equal `1 + nh_len`. Reading `value[3]` as the
    // next-hop length of an already-reduced value instead treated a
    // next-hop octet as the length and erased the next hop on a
    // re-dump (`decode_attributes` keeps RIB-entry values verbatim,
    // and the daemon's MRT writer re-encodes through this path).
    if let Some(&nh_len) = value.first() {
        let nh_len = usize::from(nh_len);
        if matches!(nh_len, 4 | 16 | 32) && value.len() == 1 + nh_len {
            return value.to_vec();
        }
    }
    if value.len() < 4 {
        return value.to_vec();
    }
    let nh_len = value[3] as usize;
    if value.len() < 4 + nh_len {
        return value.to_vec();
    }
    let mut out = Vec::with_capacity(1 + nh_len);
    out.push(nh_len as u8);
    out.extend_from_slice(&value[4..4 + nh_len]);
    out
}

/// Decode a raw `flags | type | len | value` path-attribute sequence
/// into an [`Attributes`](lr_core::attr::Attributes) set - the inverse
/// of [`encode_attributes`].
///
/// Each entry in `bytes` is parsed per RFC 4271 section 4.3: a one-octet
/// flags field, a one-octet attribute type, a one- or two-octet
/// length (the two-octet form is selected by the extended-length
/// flag bit `0x10` in the flags octet), and `len` value octets. A
/// truncated trailing attribute is dropped: a dump tool must not die
/// on one bad entry, matching the [`interpret::walk_attributes`]
/// posture and BIRD/FRR's own MRT readers.
///
/// Used by the real-data benchmark
/// (`lr bench replay`), which builds Loc-RIB routes from a public
/// MRT RIB dump's raw attribute bytes without round-tripping through
/// the typed `lr-bgp::PathAttributes` projection.
pub fn decode_attributes(bytes: &[u8]) -> lr_core::attr::Attributes {
    use lr_core::attr::{AttrTag, Attribute};
    let mut out = lr_core::attr::Attributes::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let flags = bytes[i];
        let ty = bytes[i + 1];
        let extended = (flags & ATTR_FLAG_EXT_LEN) != 0;
        let len_size = if extended { 2 } else { 1 };
        let len_start = i + 2;
        if len_start + len_size > bytes.len() {
            break;
        }
        let len = if extended {
            u16::from_be_bytes([bytes[len_start], bytes[len_start + 1]]) as usize
        } else {
            bytes[len_start] as usize
        };
        let value_start = len_start + len_size;
        if value_start + len > bytes.len() {
            break;
        }
        out.insert(Attribute {
            tag: AttrTag(ty),
            flags,
            value: bytes[value_start..value_start + len].to_vec(),
        });
        i = value_start + len;
    }
    out
}

// ---------------------------------------------------------------------------
// Small cursor helper (body offsets make ParseError messages useful)
// ---------------------------------------------------------------------------

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize, ctx: &'static str) -> Result<&'a [u8], ParseError> {
        if self.pos + n > self.buf.len() {
            return Err(ParseError::truncated(ctx)
                .with_detail(format!("need {n} bytes at offset {}", self.pos)));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self, ctx: &'static str) -> Result<u8, ParseError> {
        Ok(self.take(1, ctx)?[0])
    }

    fn u16(&mut self, ctx: &'static str) -> Result<u16, ParseError> {
        let b = self.take(2, ctx)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, ctx: &'static str) -> Result<u32, ParseError> {
        let b = self.take(4, ctx)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn bytes(&mut self, n: usize, ctx: &'static str) -> Result<&'a [u8], ParseError> {
        self.take(n, ctx)
    }

    fn ip(&mut self, ipv6: bool, ctx: &'static str) -> Result<IpAddr, ParseError> {
        if ipv6 {
            let b = self.take(16, ctx)?;
            let mut o = [0u8; 16];
            o.copy_from_slice(b);
            Ok(IpAddr::V6(o))
        } else {
            let b = self.take(4, ctx)?;
            Ok(IpAddr::V4([b[0], b[1], b[2], b[3]]))
        }
    }

    /// Read `prefix_len` + packed octets into a [`Prefix`]. The
    /// trailing bits of the last octet are irrelevant per RFC 6396
    /// section 4.3.2 ("The value of trailing bits is irrelevant"), so they
    /// are masked off - two encoders emitting the same prefix with
    /// different padding decode to equal `Prefix` values.
    fn prefix(&mut self, ipv6: bool, ctx: &'static str) -> Result<Prefix, ParseError> {
        let len = self.u8(ctx)?;
        let max = if ipv6 { 128 } else { 32 };
        if len > max {
            return Err(ParseError::invalid(self.pos, ctx)
                .with_detail(format!("prefix length {len} > {max}")));
        }
        let n = (len as usize).div_ceil(8);
        let b = self.take(n, ctx)?;
        if ipv6 {
            let mut o = [0u8; 16];
            o[..n].copy_from_slice(b);
            mask_host_bits(&mut o, len);
            Ok(Prefix::new_v6(o, len))
        } else {
            let mut o = [0u8; 4];
            o[..n].copy_from_slice(b);
            mask_host_bits(&mut o, len);
            Ok(Prefix::new_v4(o, len))
        }
    }

    fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }
}

/// Zero the bits of `octets` past `prefix_len` (within the leading
/// `div_ceil(prefix_len, 8)` octets; the rest are already zero).
fn mask_host_bits(octets: &mut [u8], prefix_len: u8) {
    let rem = prefix_len % 8;
    if rem == 0 {
        return;
    }
    let last = (prefix_len as usize).div_ceil(8) - 1;
    octets[last] &= !((1u8 << (8 - rem)) - 1);
}

// ---------------------------------------------------------------------------
// Typed attribute interpretation (feature `bgp`)
// ---------------------------------------------------------------------------

#[cfg(feature = "bgp")]
mod interpret;

#[cfg(feature = "bgp")]
pub use interpret::{walk_attributes, AttrSummary};

// ---------------------------------------------------------------------------
// File helpers (std)
// ---------------------------------------------------------------------------

#[cfg(feature = "std")]
mod file {
    use super::{MrtReader, MrtRecord};

    /// Parse a complete MRT file (any chunking is fine - records are
    /// length-framed). Trailing truncation is reported as an error: a
    /// trailing partial record means the dump was cut short, which a
    /// tool must not mistake for a clean parse.
    pub fn parse_file(path: &str) -> Result<Vec<MrtRecord>, lr_core::error::ParseError> {
        let bytes = std::fs::read(path).map_err(|e| {
            lr_core::error::ParseError::truncated("mrt.file").with_detail(e.to_string())
        })?;
        // Hand the file buffer to the reader instead of copying it into
        // the carryover: `next` advances a read offset, so a whole-file
        // parse never moves or duplicates the dump.
        let mut reader = MrtReader::from_vec(bytes);
        let mut records = Vec::new();
        while let Some(record) = reader.next_record()? {
            records.push(record);
        }
        // `next_record` only returns `None` once the unconsumed tail
        // cannot hold a complete record; any leftover bytes are a
        // truncated trailing record.
        if reader.remaining() > 0 {
            return Err(
                lr_core::error::ParseError::truncated("mrt.file").with_detail(format!(
                    "trailing truncation: {} undecoded bytes",
                    reader.remaining()
                )),
            );
        }
        Ok(records)
    }

    impl MrtReader {
        /// Bytes buffered but not yet consumed (diagnostic helper).
        pub fn remaining(&self) -> usize {
            self.carryover.len() - self.start
        }
    }
}

#[cfg(feature = "std")]
pub use file::parse_file;

#[cfg(test)]
mod tests;
