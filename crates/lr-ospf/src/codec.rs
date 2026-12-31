//! OSPF codec for v2 and v3.

use crate::lsa::{Lsa, LsaHeader};
use crate::packet::{
    DbDescBody, HelloBody, LsAckBody, LsRequestBody, LsRequestEntry, LsUpdateBody, OspfBody,
    OspfHeader, OspfPacket, OspfPacketType, OspfVersion,
};

use lr_core::buf::{ReadBuf, WriteBuf};
use lr_core::codec::{Decoder, Encoder};
use lr_core::error::{EncodeError, ParseError};

/// OSPF codec parameterized by version.
pub struct OspfCodec {
    pub version: OspfVersion,
    carryover: Vec<u8>,
}

impl OspfCodec {
    pub fn new(version: OspfVersion) -> Self {
        Self {
            version,
            carryover: Vec::new(),
        }
    }

    pub fn v2() -> Self {
        Self::new(OspfVersion::V2)
    }

    pub fn v3() -> Self {
        Self::new(OspfVersion::V3)
    }

    pub fn decode_slice(&mut self, b: &[u8]) -> Result<Option<OspfPacket>, ParseError> {
        let hdr_len = OspfHeader::len_for(self.version);
        self.carryover.extend_from_slice(b);
        if self.carryover.len() < hdr_len {
            return Ok(None);
        }
        // Peek length field at offset 2..3.
        let length = u16::from_be_bytes([self.carryover[2], self.carryover[3]]) as usize;
        if length < hdr_len {
            // The declared frame cannot hold even the header - drop the
            // corrupt bytes so the decoder recovers.
            self.carryover.clear();
            return Err(ParseError::bad_length(2, "ospf.header.length"));
        }
        if self.carryover.len() < length {
            return Ok(None);
        }
        let buf = &self.carryover[..length];
        match decode_packet(buf, self.version) {
            Ok(pkt) => {
                self.carryover.drain(0..length);
                Ok(Some(pkt))
            }
            Err(e) => {
                // A malformed frame must not wedge the decoder: advance
                // past the offending frame so the next call starts at
                // the following bytes.
                self.carryover.drain(0..length);
                Err(e)
            }
        }
    }

    /// Decode a received OSPFv3 packet, verifying the IPv6 upper-layer
    /// checksum (RFC 5340 section A.4.3.3) against the IPv6 pseudo-header
    /// observed on the wire.
    ///
    /// The codec itself never sees the IPv6 header (the daemon hands it
    /// the OSPF payload via a raw `IPPROTO_OSPF` socket), so the regular
    /// [`decode_slice`](Self::decode_slice) cannot compute the v3
    /// checksum. This variant accepts the IPv6 source and destination
    /// the kernel reported for the datagram and folds them into the
    /// standard one's-complement verification - a packet whose checksum
    /// does not verify is dropped with `ParseError::checksum` (kind
    /// `ChecksumMismatch`), matching the v2 receive-side gate
    /// (`bad_v2_checksum_dropped_on_receive`).
    ///
    /// Returns `Ok(None)` when the buffer does not yet hold a whole
    /// frame so a streaming caller can keep reading. The codec must be
    /// `OspfCodec::v3()` - calling this on a v2 codec returns
    /// `ParseError::invalid(0, "ospf.header.version")` (the version
    /// byte check fires before the checksum check, so the contract is
    /// the same as `decode_slice` for non-v3 input).
    pub fn decode_slice_v3_with_checksum(
        &mut self,
        b: &[u8],
        src: &[u8; 16],
        dst: &[u8; 16],
    ) -> Result<Option<OspfPacket>, ParseError> {
        // This is the v3-only path; the header length is the 16-byte v3
        // form (RFC 5340 section A.3.1) regardless of `self.version`. A caller
        // that built `OspfCodec::v2()` and calls this method by mistake
        // sees the version-byte check fire inside
        // `decode_packet_v3_with_checksum`, matching the contract
        // `decode_slice` offers a non-v3 buffer.
        let hdr_len = OspfHeader::LEN_V3;
        self.carryover.extend_from_slice(b);
        if self.carryover.len() < hdr_len {
            return Ok(None);
        }
        // Peek length field at offset 2..3.
        let length = u16::from_be_bytes([self.carryover[2], self.carryover[3]]) as usize;
        if length < hdr_len {
            self.carryover.clear();
            return Err(ParseError::bad_length(2, "ospf.header.length"));
        }
        if self.carryover.len() < length {
            return Ok(None);
        }
        let buf = &self.carryover[..length];
        match decode_packet_v3_with_checksum(buf, src, dst) {
            Ok(pkt) => {
                self.carryover.drain(0..length);
                Ok(Some(pkt))
            }
            Err(e) => {
                self.carryover.drain(0..length);
                Err(e)
            }
        }
    }

    pub fn encode_vec(&self, msg: &OspfPacket) -> Result<Vec<u8>, EncodeError> {
        let mut out = vec![0u8; 65535];
        let mut w = WriteBuf::new(&mut out);
        let n = self.encode(msg, &mut w)?;
        out.truncate(n);
        Ok(out)
    }
}

impl Encoder<OspfPacket> for OspfCodec {
    fn encode(&self, msg: &OspfPacket, out: &mut WriteBuf<'_>) -> Result<usize, EncodeError> {
        let start = out.position();
        encode_header(&msg.header, out)?;
        match &msg.body {
            OspfBody::Hello(h) => encode_hello(h, self.version, out)?,
            OspfBody::DbDesc(d) => encode_dbdesc(d, self.version, out)?,
            OspfBody::LsRequest(r) => encode_lsreq(r, self.version, out)?,
            OspfBody::LsUpdate(u) => encode_lsupdate(u, self.version, out)?,
            OspfBody::LsAck(a) => encode_lsack(a, self.version, out)?,
            OspfBody::Raw(b) => out.put_bytes(b).ok_or(EncodeError::BufferFull)?,
        }
        let total = out.position() - start;
        // Patch length
        out.patch(start + 2, &(total as u16).to_be_bytes())
            .ok_or(EncodeError::BufferFull)?;
        // The checksum field at header offset 12 is written verbatim from
        // `h.checksum` (encode_header writes it once at the top of the
        // packet and is not patched here). The library does not compute
        // the OSPF checksum itself on encode: OSPFv2's checksum folds in
        // the IPv4 pseudo-header (RFC 2328 section A.1), which requires the IP
        // header the embedder will hand to sendto(); OSPFv3 folds in the
        // IPv6 pseudo-header (RFC 5340 section A.3). Embedders that own the L3
        // frame (the daemon does, raw `IPPROTO_OSPF` socket) recompute on
        // egress via [`finalize_v2_packet`](crate::origination::finalize_v2_packet)
        // / [`finalize_v3_packet`](crate::origination::finalize_v3_packet);
        // embedders that go through a transport abstraction must compute
        // the checksum before the wire too.
        //
        // On receive, [`decode_slice`](OspfCodec::decode_slice) verifies
        // the v2 checksum (it has no IP header dependency); v3 verification
        // requires the IPv6 pseudo-header, so the codec offers the
        // optional [`decode_slice_v3_with_checksum`](OspfCodec::decode_slice_v3_with_checksum)
        // path for embedders that can supply the observed source and
        // destination.
        Ok(total)
    }
}

impl Decoder<OspfPacket> for OspfCodec {
    fn decode(&mut self, src: &mut ReadBuf<'_>) -> Result<Option<OspfPacket>, ParseError> {
        let chunk = src.chunk().to_vec();
        src.advance(chunk.len());
        self.decode_slice(&chunk)
    }
}

fn encode_header(h: &OspfHeader, out: &mut WriteBuf<'_>) -> Result<(), EncodeError> {
    out.put_u8(h.version).ok_or(EncodeError::BufferFull)?;
    out.put_u8(h.kind).ok_or(EncodeError::BufferFull)?;
    out.put_u16_be(h.length).ok_or(EncodeError::BufferFull)?;
    out.put_u32_be(h.router_id).ok_or(EncodeError::BufferFull)?;
    out.put_u32_be(h.area_id).ok_or(EncodeError::BufferFull)?;
    out.put_u16_be(h.checksum).ok_or(EncodeError::BufferFull)?;
    if h.version == OspfVersion::V3 as u8 {
        // RFC 5340 section A.3.1: the header ends at 16 bytes -
        // Checksum | Instance ID (1) | 0 (1).
        out.put_u8(h.au_type_or_instance as u8)
            .ok_or(EncodeError::BufferFull)?;
        out.put_u8(0).ok_or(EncodeError::BufferFull)?;
        return Ok(());
    }
    // RFC 2328 section A.3.1: AuType + 64-bit authentication.
    out.put_u16_be(h.au_type_or_instance)
        .ok_or(EncodeError::BufferFull)?;
    out.put_u64_be(h.auth_data).ok_or(EncodeError::BufferFull)?;
    Ok(())
}

fn encode_hello(
    h: &HelloBody,
    version: OspfVersion,
    out: &mut WriteBuf<'_>,
) -> Result<(), EncodeError> {
    if version == OspfVersion::V2 {
        out.put_u32_be(h.network_mask())
            .ok_or(EncodeError::BufferFull)?;
    } else {
        // v3 has a 4-byte Interface ID instead of the network mask
        // (RFC 5340 section A.3.2.1). `interface_id()` reads the same wire
        // slot as `network_mask()`; the named accessor documents
        // the v3 intent at the call site (the slot is the Interface
        // ID, not a mask), where reading `h.network_mask` would look
        // like "the network mask is 7" on a v3 Hello.
        out.put_u32_be(h.interface_id())
            .ok_or(EncodeError::BufferFull)?;
    }
    if version == OspfVersion::V2 {
        out.put_u16_be(h.hello_interval)
            .ok_or(EncodeError::BufferFull)?;
        out.put_u8(h.options as u8).ok_or(EncodeError::BufferFull)?;
        out.put_u8(h.priority).ok_or(EncodeError::BufferFull)?;
        out.put_u32_be(h.dead_interval)
            .ok_or(EncodeError::BufferFull)?;
    } else {
        // RFC 5340 section A.3.2: Rtr Priority (1) | Options (3) |
        // Hello Interval (2) | Router Dead Interval (**16-bit**, the
        // v3 field is half the v2 width - FRR ospf6_make_hello parity)
        // | DR | BDR.
        out.put_u8(h.priority).ok_or(EncodeError::BufferFull)?;
        out.put_u8((h.options >> 16) as u8)
            .ok_or(EncodeError::BufferFull)?;
        out.put_u16_be(h.options as u16)
            .ok_or(EncodeError::BufferFull)?;
        out.put_u16_be(h.hello_interval)
            .ok_or(EncodeError::BufferFull)?;
        out.put_u16_be(h.dead_interval as u16)
            .ok_or(EncodeError::BufferFull)?;
    }
    out.put_u32_be(h.dr).ok_or(EncodeError::BufferFull)?;
    out.put_u32_be(h.bdr).ok_or(EncodeError::BufferFull)?;
    for n in &h.neighbors {
        out.put_u32_be(*n).ok_or(EncodeError::BufferFull)?;
    }
    Ok(())
}

fn encode_dbdesc(
    d: &DbDescBody,
    version: OspfVersion,
    out: &mut WriteBuf<'_>,
) -> Result<(), EncodeError> {
    if version == OspfVersion::V2 {
        // RFC 2328 section A.3.3: mtu(2) | options(1) | flags(1) | dd_seq(4).
        out.put_u16_be(d.mtu).ok_or(EncodeError::BufferFull)?;
        out.put_u8(d.options as u8).ok_or(EncodeError::BufferFull)?;
        out.put_u8(d.flags).ok_or(EncodeError::BufferFull)?;
        out.put_u32_be(d.dd_seq).ok_or(EncodeError::BufferFull)?;
    } else {
        // RFC 5340 section A.3.3: 0(1) | options(3) | mtu(2) | 0(1) | flags(1)
        // | dd_seq(4) - 12 bytes, the v3 shape FRR's ospf6_make_dbdesc
        // emits byte for byte (the reserved word leads, the MTU follows
        // the options - unlike v2's order).
        out.put_u8(0).ok_or(EncodeError::BufferFull)?;
        out.put_u8((d.options >> 16) as u8)
            .ok_or(EncodeError::BufferFull)?;
        out.put_u16_be(d.options as u16)
            .ok_or(EncodeError::BufferFull)?;
        out.put_u16_be(d.mtu).ok_or(EncodeError::BufferFull)?;
        out.put_u8(0).ok_or(EncodeError::BufferFull)?;
        out.put_u8(d.flags).ok_or(EncodeError::BufferFull)?;
        out.put_u32_be(d.dd_seq).ok_or(EncodeError::BufferFull)?;
    }
    for h in &d.lsa_headers {
        encode_lsa_header(h, version, out)?;
    }
    Ok(())
}

fn encode_lsreq(
    r: &LsRequestBody,
    version: OspfVersion,
    out: &mut WriteBuf<'_>,
) -> Result<(), EncodeError> {
    for e in &r.entries {
        if version == OspfVersion::V2 {
            // RFC 2328 section A.3.4: LS type(4) | LS ID(4) | Adv Router(4).
            out.put_u32_be(u32::from(e.ls_type))
                .ok_or(EncodeError::BufferFull)?;
        } else {
            // RFC 5340 section A.3.4: 0(2) | LS type(2) | LS ID(4) | Adv
            // Router(4)
            // - the reserved word LEADS the 16-bit type (FRR
            // ospf6_lsreq_entry parity).
            out.put_u16_be(0).ok_or(EncodeError::BufferFull)?;
            out.put_u16_be(e.ls_type).ok_or(EncodeError::BufferFull)?;
        }
        out.put_u32_be(e.ls_id).ok_or(EncodeError::BufferFull)?;
        out.put_u32_be(e.adv_router)
            .ok_or(EncodeError::BufferFull)?;
    }
    Ok(())
}

fn encode_lsupdate(
    u: &LsUpdateBody,
    _version: OspfVersion,
    out: &mut WriteBuf<'_>,
) -> Result<(), EncodeError> {
    out.put_u32_be(u.lsa_count).ok_or(EncodeError::BufferFull)?;
    for lsa in &u.lsas {
        out.put_bytes(&lsa.to_wire())
            .ok_or(EncodeError::BufferFull)?;
    }
    Ok(())
}

fn encode_lsack(
    a: &LsAckBody,
    version: OspfVersion,
    out: &mut WriteBuf<'_>,
) -> Result<(), EncodeError> {
    for h in &a.lsa_headers {
        encode_lsa_header(h, version, out)?;
    }
    Ok(())
}

fn encode_lsa_header(
    h: &LsaHeader,
    version: OspfVersion,
    out: &mut WriteBuf<'_>,
) -> Result<(), EncodeError> {
    out.put_u16_be(h.ls_age).ok_or(EncodeError::BufferFull)?;
    if version == OspfVersion::V2 {
        // RFC 2328 section A.4.1: age(2) | options(1) | type(1).
        out.put_u8(h.options).ok_or(EncodeError::BufferFull)?;
        out.put_u8(h.ls_type as u8).ok_or(EncodeError::BufferFull)?;
    } else {
        // RFC 5340 section A.4.2: age(2) | LS type(2) - no options byte.
        out.put_u16_be(h.ls_type).ok_or(EncodeError::BufferFull)?;
    }
    out.put_u32_be(h.link_state_id)
        .ok_or(EncodeError::BufferFull)?;
    out.put_u32_be(h.advertising_router)
        .ok_or(EncodeError::BufferFull)?;
    out.put_u32_be(h.ls_sequence_number)
        .ok_or(EncodeError::BufferFull)?;
    out.put_u16_be(h.ls_checksum)
        .ok_or(EncodeError::BufferFull)?;
    out.put_u16_be(h.length).ok_or(EncodeError::BufferFull)?;
    Ok(())
}

fn decode_packet(b: &[u8], version: OspfVersion) -> Result<OspfPacket, ParseError> {
    decode_packet_inner(b, version, None)
}

/// Decode a v3 packet and verify its IPv6 upper-layer checksum against
/// the pseudo-header observed on the wire (RFC 5340 section A.4.3.3 / RFC 2460
/// section 8.1). Used by [`OspfCodec::decode_slice_v3_with_checksum`].
///
/// The version byte must already be `3` - the caller is the v3-only
/// decode path; `decode_slice_v3_with_checksum` routes through here
/// instead of [`decode_packet`] so the codec can offer checksum
/// verification to embedders that own the IPv6 frame.
fn decode_packet_v3_with_checksum(
    b: &[u8],
    src: &[u8; 16],
    dst: &[u8; 16],
) -> Result<OspfPacket, ParseError> {
    decode_packet_inner(b, OspfVersion::V3, Some((src, dst)))
}

/// Shared decode path. `v3_pseudo` carries the IPv6 source/destination
/// observed on the wire for v3 checksum verification; `None` skips the
/// v3 checksum gate (the legacy [`decode_slice`](OspfCodec::decode_slice)
/// contract - the codec never sees the IPv6 header). The v2 checksum
/// gate exempts cryptographic-auth packets (RFC 2328 section D.4.3(2) sends
/// the checksum field as 0 under AuType 2) - see
/// [`v2_packet_checksum_gate_ok`](crate::origination::v2_packet_checksum_gate_ok).
fn decode_packet_inner(
    b: &[u8],
    version: OspfVersion,
    v3_pseudo: Option<(&[u8; 16], &[u8; 16])>,
) -> Result<OspfPacket, ParseError> {
    let hdr_len = OspfHeader::len_for(version);
    if b.len() < hdr_len {
        return Err(ParseError::truncated("ospf.header"));
    }
    if b[0] != version as u8 {
        return Err(ParseError::invalid(0, "ospf.header.version"));
    }
    let kind = b[1];
    let length = u16::from_be_bytes([b[2], b[3]]);
    if length as usize != b.len() {
        return Err(
            ParseError::bad_length(2, "ospf.header.length").with_detail(format!(
                "header says {} but buffer is {}",
                length,
                b.len()
            )),
        );
    }
    if version == OspfVersion::V2 && !crate::origination::v2_packet_checksum_gate_ok(b) {
        // RFC 2328 section 8.2: packets failing the checksum are discarded.
        // Crypto-auth packets (AuType 2) carry checksum 0 by section D.4.3(2)
        // and pass the gate - the digest, not the checksum, carries
        // their integrity.
        return Err(ParseError::invalid(12, "ospf.header.checksum"));
    }
    if version == OspfVersion::V3 {
        if let Some((src, dst)) = v3_pseudo {
            if !crate::origination::v3_packet_checksum_ok(b, src, dst) {
                // RFC 5340 section A.4.3.3 (carried from RFC 2328 section 8.2):
                // packets failing the IPv6 upper-layer checksum are
                // discarded.
                return Err(ParseError::checksum(12, "ospf.v3.checksum"));
            }
        }
    }
    let (au_type_or_instance, auth_data) = if version == OspfVersion::V3 {
        // RFC 5340 section A.3.1: byte 14 = Instance ID, byte 15 = reserved 0.
        (u16::from(b[14]), 0u64)
    } else {
        (
            u16::from_be_bytes([b[14], b[15]]),
            u64::from_be_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
        )
    };
    let header = OspfHeader {
        version: version as u8,
        kind,
        length,
        router_id: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        area_id: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        checksum: u16::from_be_bytes([b[12], b[13]]),
        au_type_or_instance,
        auth_data,
    };
    let body_bytes = &b[hdr_len..];
    let body = decode_body(kind, body_bytes, version)?;
    Ok(OspfPacket { header, body })
}

fn decode_body(kind: u8, b: &[u8], version: OspfVersion) -> Result<OspfBody, ParseError> {
    let pk = OspfPacketType::from_u8(kind)
        .ok_or_else(|| ParseError::unknown_type(1, "ospf.header.kind"))?;
    match pk {
        OspfPacketType::Hello => Ok(OspfBody::Hello(decode_hello(b, version)?)),
        OspfPacketType::DatabaseDescription => Ok(OspfBody::DbDesc(decode_dbdesc(b, version)?)),
        OspfPacketType::LinkStateRequest => Ok(OspfBody::LsRequest(decode_lsreq(b, version)?)),
        OspfPacketType::LinkStateUpdate => Ok(OspfBody::LsUpdate(decode_lsupdate(b, version)?)),
        OspfPacketType::LinkStateAck => Ok(OspfBody::LsAck(decode_lsack(b, version)?)),
    }
}

fn decode_hello(b: &[u8], version: OspfVersion) -> Result<HelloBody, ParseError> {
    if b.len() < 20 {
        return Err(ParseError::truncated("ospf.hello.body"));
    }
    // The first 4 bytes are version-overloaded: v2 reads them as the
    // network mask (RFC 2328 section A.3.2); v3 reads them as the 4-byte
    // Interface ID (RFC 5340 section A.3.2.1). The slot has the same wire
    // shape - `HelloBody` keeps one `network_mask` field named for
    // the v2 case and stays `pub` for ABI-stable construction; readers
    // disambiguate via the version-parameterised accessor below.
    let network_mask_or_interface_id = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    // The fixed part is 20 bytes in both versions; the middle fields
    // differ (RFC 5340 section A.3.2: priority | 24-bit options | hello(2) |
    // dead(2) - the v3 dead interval is 16 bits wide).
    let (options, priority, hello_interval, dead_interval, fixed) = if version == OspfVersion::V2 {
        (
            u32::from(b[6]),
            b[7],
            u16::from_be_bytes([b[4], b[5]]),
            u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
            12usize,
        )
    } else {
        (
            u32::from_be_bytes([0, b[5], b[6], b[7]]),
            b[4],
            u16::from_be_bytes([b[8], b[9]]),
            u32::from(u16::from_be_bytes([b[10], b[11]])),
            12usize,
        )
    };
    let dr = u32::from_be_bytes([b[fixed], b[fixed + 1], b[fixed + 2], b[fixed + 3]]);
    let bdr = u32::from_be_bytes([b[fixed + 4], b[fixed + 5], b[fixed + 6], b[fixed + 7]]);
    let mut neighbors = Vec::new();
    let mut i = fixed + 8;
    while i + 4 <= b.len() {
        neighbors.push(u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]));
        i += 4;
    }
    let hello = HelloBody {
        // The first 4 bytes are version-overloaded (RFC 2328 section A.3.2
        // vs RFC 5340 section A.3.2.1). The `network_mask` field stays `pub`
        // for ABI-stable struct-literal construction; readers use the
        // version-parameterised accessor (`network_mask()` for v2,
        // `interface_id()` for v3) on the decoded body, so the dual
        // semantics live at the call site instead of in the wire slot.
        network_mask: network_mask_or_interface_id,
        hello_interval,
        options,
        priority,
        dead_interval,
        dr,
        bdr,
        neighbors,
    };
    Ok(hello)
}

fn decode_dbdesc(b: &[u8], version: OspfVersion) -> Result<DbDescBody, ParseError> {
    let (fixed, opt_off, opt_len, mtu_off, flags_off) = if version == OspfVersion::V2 {
        (8usize, 2usize, 1usize, 0usize, 3usize)
    } else {
        // RFC 5340 section A.3.3: 0(1) | options(3) | mtu(2) | 0(1) | flags(1)
        // | dd_seq(4) - the reserved word leads, the MTU follows the
        // options.
        (12usize, 1usize, 3usize, 4usize, 7usize)
    };
    if b.len() < fixed {
        return Err(ParseError::truncated("ospf.dbdesc.body"));
    }
    let mtu = u16::from_be_bytes([b[mtu_off], b[mtu_off + 1]]);
    let options = match opt_len {
        1 => u32::from(b[opt_off]),
        _ => u32::from_be_bytes([0, b[opt_off], b[opt_off + 1], b[opt_off + 2]]),
    };
    let flags = b[flags_off];
    let dd_seq = u32::from_be_bytes([
        b[flags_off + 1],
        b[flags_off + 2],
        b[flags_off + 3],
        b[flags_off + 4],
    ]);
    let mut lsa_headers = Vec::new();
    let mut i = fixed;
    while i + LsaHeader::LEN <= b.len() {
        let h = decode_lsa_header(&b[i..i + LsaHeader::LEN], version)?;
        lsa_headers.push(h);
        i += LsaHeader::LEN;
    }
    Ok(DbDescBody {
        mtu,
        options,
        flags,
        dd_seq,
        lsa_headers,
    })
}

fn decode_lsreq(b: &[u8], version: OspfVersion) -> Result<LsRequestBody, ParseError> {
    let mut entries = Vec::new();
    let mut i = 0;
    const ENTRY: usize = 12;
    while i + ENTRY <= b.len() {
        let ls_type = if version == OspfVersion::V2 {
            // RFC 2328 section A.3.4: LS type is a 4-byte word.
            u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as u16
        } else {
            // RFC 5340 section A.3.4: 0(2) | LS type(2) - the 16-bit type
            // follows the reserved word.
            u16::from_be_bytes([b[i + 2], b[i + 3]])
        };
        let ls_id = u32::from_be_bytes([b[i + 4], b[i + 5], b[i + 6], b[i + 7]]);
        let adv_router = u32::from_be_bytes([b[i + 8], b[i + 9], b[i + 10], b[i + 11]]);
        entries.push(LsRequestEntry {
            ls_type,
            ls_id,
            adv_router,
        });
        i += ENTRY;
    }
    Ok(LsRequestBody { entries })
}

fn decode_lsupdate(b: &[u8], version: OspfVersion) -> Result<LsUpdateBody, ParseError> {
    if b.len() < 4 {
        return Err(ParseError::truncated("ospf.lsupdate.body"));
    }
    // RFC 2328 section A.3.5 / RFC 5340 section A.3.5: the 4-octet `# LS
    // advertisements` field is the exact count of LSAs that follow. Parse
    // every LSA that fits, then verify the count field matches. A
    // mismatch is malformed - BIRD and FRR drop the whole LSU when the
    // counts disagree - so the function returns `ParseError::bad_length`
    // instead of silently truncating or fabricating entries. Returning
    // the actual count (always equal to the wire count on success) keeps
    // a re-encode of the decoded value byte-faithful to the input.
    let declared_count = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
    // The declared count is attacker-controlled and up to 2^32-1;
    // every LSA is at least one header, so the buffer can never hold
    // more than b.len() / LEN entries. Clamp the capacity to that
    // bound (the v3 sibling decoders use the same min() pattern) - a
    // forged 24-byte LSU declaring 0xFFFFFFFF LSAs used to ask the
    // allocator for ~200 GB and abort the process.
    let mut lsas = Vec::with_capacity(declared_count.min(b.len() / LsaHeader::LEN));
    let mut i = 4;
    while i + LsaHeader::LEN <= b.len() {
        let h = decode_lsa_header(&b[i..i + LsaHeader::LEN], version)?;
        let body_len = h.length as usize;
        if body_len < LsaHeader::LEN {
            return Err(ParseError::bad_length(i + 18, "ospf.lsa.length"));
        }
        let body_total = body_len;
        if i + body_total > b.len() {
            return Err(ParseError::truncated("ospf.lsa.body"));
        }
        let body = b[i + LsaHeader::LEN..i + body_total].to_vec();
        lsas.push(Lsa { header: h, body });
        i += body_total;
    }
    if lsas.len() != declared_count {
        return Err(
            ParseError::bad_length(0, "ospf.lsupdate.count").with_detail(format!(
                "declared {} LSAs, parsed {}",
                declared_count,
                lsas.len()
            )),
        );
    }
    Ok(LsUpdateBody {
        lsa_count: lsas.len() as u32,
        lsas,
    })
}

fn decode_lsack(b: &[u8], version: OspfVersion) -> Result<LsAckBody, ParseError> {
    let mut lsa_headers = Vec::new();
    let mut i = 0;
    while i + LsaHeader::LEN <= b.len() {
        let h = decode_lsa_header(&b[i..i + LsaHeader::LEN], version)?;
        lsa_headers.push(h);
        i += LsaHeader::LEN;
    }
    Ok(LsAckBody { lsa_headers })
}

fn decode_lsa_header(b: &[u8], version: OspfVersion) -> Result<LsaHeader, ParseError> {
    if b.len() < LsaHeader::LEN {
        return Err(ParseError::truncated("ospf.lsa.header"));
    }
    let (options, ls_type) = if version == OspfVersion::V2 {
        (b[2], u16::from(b[3]))
    } else {
        // RFC 5340 section A.4.2: bytes 2-3 are the full 16-bit LS type; there
        // is no options byte in the v3 LSA header.
        (0u8, u16::from_be_bytes([b[2], b[3]]))
    };
    Ok(LsaHeader {
        ls_age: u16::from_be_bytes([b[0], b[1]]),
        options,
        ls_type,
        link_state_id: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        advertising_router: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        ls_sequence_number: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        ls_checksum: u16::from_be_bytes([b[16], b[17]]),
        length: u16::from_be_bytes([b[18], b[19]]),
    })
}

#[cfg(test)]
mod lsreq_wire_tests {
    use super::*;
    use crate::packet::{LsRequestBody, LsRequestEntry, OspfBody, OspfHeader, OspfPacket};

    /// RFC 2328 section A.3.4: one LS-Request entry is 12 bytes on the wire.
    #[test]
    fn lsreq_entry_is_twelve_bytes() {
        let pkt = OspfPacket {
            header: OspfHeader {
                version: 2,
                kind: 3,
                length: 0,
                router_id: 1,
                area_id: 0,
                checksum: 0,
                au_type_or_instance: 0,
                auth_data: 0,
            },
            body: OspfBody::LsRequest(LsRequestBody {
                entries: vec![LsRequestEntry {
                    ls_type: 1,
                    ls_id: 0x0a00_0001,
                    adv_router: 0x0a00_0001,
                }],
            }),
        };
        let mut wire = OspfCodec::v2().encode_vec(&pkt).unwrap();
        assert_eq!(wire.len(), 24 + 12, "header + one 12-byte entry");
        crate::origination::finalize_v2_packet(&mut wire);
        // Round-trip through the streaming decoder.
        let mut codec = OspfCodec::v2();
        let mut r = lr_core::buf::ReadBuf::new(&wire);
        let decoded = lr_core::codec::Decoder::decode(&mut codec, &mut r)
            .unwrap()
            .unwrap();
        match decoded.body {
            OspfBody::LsRequest(req) => {
                assert_eq!(req.entries.len(), 1);
                assert_eq!(req.entries[0].ls_type, 1);
                assert_eq!(req.entries[0].ls_id, 0x0a00_0001);
                assert_eq!(req.entries[0].adv_router, 0x0a00_0001);
            }
            other => panic!("expected LsRequest, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::OspfHeader;

    /// Patch the v2 checksum into an encoded packet so the receive-side
    /// validation (RFC 2328 section 8.2) accepts it.
    fn finalized_v2(bytes: &mut [u8]) {
        assert!(crate::origination::finalize_v2_packet(bytes));
    }

    fn header(kind: u8, router_id: u32) -> OspfHeader {
        OspfHeader {
            version: 2,
            kind,
            length: 0,
            router_id,
            area_id: 0,
            checksum: 0,
            au_type_or_instance: 0,
            auth_data: 0,
        }
    }

    #[test]
    fn hello_roundtrip() {
        let codec = OspfCodec::v2();
        let pkt = OspfPacket {
            header: header(1, 0x01020304),
            body: OspfBody::Hello(HelloBody {
                network_mask: 0xffffff00,
                hello_interval: 10,
                options: 0x02,
                priority: 1,
                dead_interval: 40,
                dr: 0,
                bdr: 0,
                neighbors: vec![0x01020304, 0x05060708],
            }),
        };
        let mut bytes = codec.encode_vec(&pkt).unwrap();
        finalized_v2(&mut bytes);
        let mut dec = OspfCodec::v2();
        let pkt2 = dec.decode_slice(&bytes).unwrap().unwrap();
        assert_eq!(pkt2.header.router_id, pkt.header.router_id);
        match pkt2.body {
            OspfBody::Hello(h) => {
                assert_eq!(h.hello_interval, 10);
                assert_eq!(h.options, 0x02);
                assert_eq!(h.neighbors, vec![0x01020304, 0x05060708]);
            }
            _ => panic!("expected Hello"),
        }
    }

    #[test]
    fn empty_lsack_roundtrip() {
        let codec = OspfCodec::v2();
        let pkt = OspfPacket {
            header: header(5, 0x01020304),
            body: OspfBody::LsAck(LsAckBody::default()),
        };
        let mut bytes = codec.encode_vec(&pkt).unwrap();
        finalized_v2(&mut bytes);
        let mut dec = OspfCodec::v2();
        let p2 = dec.decode_slice(&bytes).unwrap().unwrap();
        assert!(matches!(p2.body, OspfBody::LsAck(_)));
    }

    #[test]
    fn lsupdate_roundtrip_preserves_lsa_bytes() {
        // A finalized summary-LSA must survive an encode/decode cycle
        // byte-for-byte, checksum included.
        use crate::abr::{originate_summary_lsa, SummaryDestination};
        use lr_core::addr::Prefix;

        let dest = SummaryDestination::new(Prefix::new_v4([10, 10, 10, 0], 24), 10);
        let lsa = originate_summary_lsa(0x01020304, &dest, None).unwrap();
        let expected = lsa.to_wire();

        let codec = OspfCodec::v2();
        let pkt = OspfPacket {
            header: header(4, 0x01020304),
            body: OspfBody::LsUpdate(LsUpdateBody {
                lsa_count: 1,
                lsas: vec![lsa],
            }),
        };
        let mut bytes = codec.encode_vec(&pkt).unwrap();
        finalized_v2(&mut bytes);
        let mut dec = OspfCodec::v2();
        let p2 = dec.decode_slice(&bytes).unwrap().unwrap();
        match p2.body {
            OspfBody::LsUpdate(u) => {
                assert_eq!(u.lsas.len(), 1);
                assert_eq!(u.lsas[0].to_wire(), expected);
                assert!(u.lsas[0].checksum_ok());
            }
            _ => panic!("expected LS Update"),
        }
    }

    /// RFC 2328 section A.3.5: the 4-octet count field is the exact number of
    /// LSAs that follow. A mismatch is malformed and must surface as a
    /// `ParseError::bad_length`, never as a silently truncated body
    /// with a misleading count. Both directions of mismatch (declared
    /// higher than actual, declared lower than actual) are rejected.
    #[test]
    fn lsupdate_count_mismatch_is_rejected() {
        use crate::abr::{originate_summary_lsa, SummaryDestination};
        use lr_core::addr::Prefix;

        let dest = SummaryDestination::new(Prefix::new_v4([10, 10, 10, 0], 24), 10);
        let lsa = originate_summary_lsa(0x01020304, &dest, None).unwrap();
        let lsa_wire = lsa.to_wire();

        // Declared count (3) higher than the actual LSA count (1).
        let mut too_high = Vec::new();
        too_high.extend_from_slice(&3u32.to_be_bytes());
        too_high.extend_from_slice(&lsa_wire);
        let err = decode_lsupdate(&too_high, OspfVersion::V2);
        assert!(
            err.is_err(),
            "declared 3 with one LSA must be rejected, got {:?}",
            err
        );

        // Declared count (0) lower than the actual LSA count (1).
        let mut too_low = Vec::new();
        too_low.extend_from_slice(&0u32.to_be_bytes());
        too_low.extend_from_slice(&lsa_wire);
        let err = decode_lsupdate(&too_low, OspfVersion::V2);
        assert!(
            err.is_err(),
            "declared 0 with one LSA must be rejected, got {:?}",
            err
        );
    }

    /// The wire count and the actual LSA count agree: the decoded body
    /// carries the count verbatim and the LSA survives byte-for-byte.
    #[test]
    fn lsupdate_count_match_decodes() {
        use crate::abr::{originate_summary_lsa, SummaryDestination};
        use lr_core::addr::Prefix;

        let dest = SummaryDestination::new(Prefix::new_v4([10, 10, 10, 0], 24), 10);
        let lsa = originate_summary_lsa(0x01020304, &dest, None).unwrap();
        let lsa_wire = lsa.to_wire();

        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&lsa_wire);
        let decoded = decode_lsupdate(&body, OspfVersion::V2).expect("a well-formed LSU decodes");
        assert_eq!(decoded.lsa_count, 1);
        assert_eq!(decoded.lsas.len(), 1);
        assert_eq!(decoded.lsas[0].to_wire(), lsa_wire);
    }

    /// A zero-LSA LSU with only the count word is valid; a count word
    /// alone with a non-zero declared count is rejected. The latter
    /// previously returned a body with `lsa_count=N, lsas=[]`, which
    /// would re-emit as a malformed LSU declaring N LSAs but containing
    /// none. Verified on both v2 and v3.
    #[test]
    fn lsupdate_zero_count_is_valid_and_non_zero_count_with_no_lsas_is_rejected() {
        for version in [OspfVersion::V2, OspfVersion::V3] {
            let empty = 0u32.to_be_bytes();
            let decoded = decode_lsupdate(&empty, version).expect("a zero-count LSU decodes");
            assert_eq!(decoded.lsa_count, 0);
            assert!(decoded.lsas.is_empty());

            let bogus = 2u32.to_be_bytes();
            assert!(
                decode_lsupdate(&bogus, version).is_err(),
                "non-zero declared count with no LSAs must be rejected on {:?}",
                version
            );
        }
    }

    /// RFC 2328 section A.3.5: the declared LSA count is untrusted input. A
    /// tiny LSU declaring u32::MAX LSAs must surface as the count
    /// mismatch it is, never as a ~200 GB `Vec::with_capacity` request
    /// that aborts the process on allocation failure.
    #[test]
    fn lsupdate_huge_declared_count_is_rejected_not_aborted() {
        for version in [OspfVersion::V2, OspfVersion::V3] {
            // 24 bytes: the count word plus 20 bytes of one LSA header
            // (not decoded further - the count check fires first when
            // the header is malformed or the count disagrees).
            let mut forged = Vec::new();
            forged.extend_from_slice(&u32::MAX.to_be_bytes());
            forged.extend_from_slice(&[0u8; 20]);
            assert!(
                decode_lsupdate(&forged, version).is_err(),
                "u32::MAX declared count must be rejected on {:?}",
                version
            );
            // A mid-range forged count is equally harmless.
            let mut mid = Vec::new();
            mid.extend_from_slice(&1_000_000u32.to_be_bytes());
            mid.extend_from_slice(&[0u8; 20]);
            assert!(
                decode_lsupdate(&mid, version).is_err(),
                "1e6 declared count with one header must be rejected on {:?}",
                version
            );
        }
    }

    // ------------------------------------------------------------------
    // OSPFv3 codec tests (RFC 5340) - previously untested (audit M1).
    // ------------------------------------------------------------------

    fn v3_header(kind: u8, router_id: u32) -> OspfHeader {
        OspfHeader {
            version: 3,
            kind,
            length: 0,
            router_id,
            area_id: 0,
            checksum: 0,
            au_type_or_instance: 0,
            auth_data: 0,
        }
    }

    #[test]
    fn v3_hello_roundtrip_with_24bit_options_and_interface_id() {
        let codec = OspfCodec::v3();
        let pkt = OspfPacket {
            header: v3_header(1, 0x01020304),
            body: OspfBody::Hello(
                HelloBody {
                    // v3 reuses the v2 network_mask wire slot for the
                    // 4-byte Interface ID (RFC 5340 section A.3.2.1). The
                    // `with_interface_id` builder documents the v3
                    // intent at the construction site; the field
                    // itself stays `pub network_mask` so v2 callers
                    // keep the v2-shaped struct-literal form.
                    network_mask: 0,
                    hello_interval: 10,
                    options: 0x00_00_13, // v3: V6|R|E (RFC 5340 section A.2)
                    priority: 3,
                    dead_interval: 40,
                    dr: 0x0a00_0001,
                    bdr: 0,
                    neighbors: vec![0x0a00_0002],
                }
                .with_interface_id(7),
            ),
        };
        let bytes = codec.encode_vec(&pkt).unwrap();
        // RFC 5340 section A.3.1: the v3 packet header is 16 bytes, so the body
        // starts at 16.
        assert_eq!(bytes.len(), 16 + 20 + 4, "16B header + 20B body + 1 nbr");
        // Body: interface-id(4) | priority(1) | options(3) |
        // hello-interval(2) | dead-interval(2, 16-bit) | dr(4) | bdr(4)
        // | neighbors (FRR ospf6_make_hello layout).
        assert_eq!(&bytes[16..20], &[0, 0, 0, 7], "interface id");
        assert_eq!(bytes[20], 3, "priority");
        assert_eq!(&bytes[21..24], &[0, 0, 0x13], "24-bit options");
        assert_eq!(&bytes[24..26], &10u16.to_be_bytes(), "hello interval");
        assert_eq!(&bytes[26..28], &40u16.to_be_bytes(), "dead (16-bit)");
        assert_eq!(bytes[14], 0, "instance id byte 14 (zero here)");
        assert_eq!(bytes[15], 0, "reserved byte 15");
        let mut dec = OspfCodec::v3();
        let p2 = dec.decode_slice(&bytes).unwrap().unwrap();
        assert_eq!(p2.header.router_id, 0x01020304);
        assert_eq!(p2.header.au_type_or_instance, 0, "instance id low byte");
        match p2.body {
            OspfBody::Hello(h) => {
                // The v3-aware accessor reads the wire slot as the
                // Interface ID; the legacy `network_mask` field reads
                // the same bytes (the dual semantics live at the
                // accessor, not the field).
                assert_eq!(h.interface_id(), 7);
                assert_eq!(h.network_mask, 7);
                assert_eq!(h.options, 0x0000_0013);
                assert_eq!(h.priority, 3);
                assert_eq!(h.hello_interval, 10);
                assert_eq!(h.dead_interval, 40);
                assert_eq!(h.dr, 0x0a00_0001);
                assert_eq!(h.neighbors, vec![0x0a00_0002]);
            }
            _ => panic!("expected Hello"),
        }
    }

    /// The v3 Hello wire shape must match FRR's `ospf6_make_hello` byte
    /// for byte (header + interface_id/priority/options/hello/dead/DR/BDR),
    /// so this is the shape FRR's `ospf6_packet_examin` accepts (body size
    /// == 0 mod 4).
    #[test]
    fn v3_hello_wire_matches_frr_layout() {
        let codec = OspfCodec::v3();
        let pkt = OspfPacket {
            header: v3_header(1, 0x0a00_0001),
            body: OspfBody::Hello(
                HelloBody {
                    network_mask: 0,
                    hello_interval: 10,
                    options: 0x13, // V6|R|E
                    priority: 1,
                    dead_interval: 40,
                    dr: 0,
                    bdr: 0,
                    neighbors: vec![],
                }
                // v3 Interface ID - FRR writes the kernel ifindex
                // (ospf6_make_hello: `stream_putl(oi->interface->ifindex)`).
                .with_interface_id(5),
            ),
        };
        let bytes = codec.encode_vec(&pkt).unwrap();
        // FRR: stream_putl(ifindex); putc(priority); 3 option bytes;
        // putw(hello_interval); putw(dead_interval); put_ipv4(dr);
        // put_ipv4(bdr) - 20 bytes after the 16-byte header.
        assert_eq!(
            &bytes[16..36],
            &[
                0, 0, 0, 5, // interface id
                1, // priority
                0, 0, 0x13, // options (3)
                0, 10, // hello interval
                0, 40, // dead interval (16-bit)
                0, 0, 0, 0, // DR
                0, 0, 0, 0, // BDR
            ]
        );
        assert_eq!(u16::from_be_bytes([bytes[2], bytes[3]]), 36, "length");
    }

    #[test]
    fn v3_header_is_sixteen_bytes_with_instance_id() {
        let codec = OspfCodec::v3();
        let pkt = OspfPacket {
            header: OspfHeader {
                version: 3,
                kind: 1,
                length: 0,
                router_id: 0x01020304,
                area_id: 0,
                checksum: 0,
                au_type_or_instance: 7, // instance ID 7
                auth_data: 0xdead_beef,
            },
            // 20 zero bytes parse as a degenerate v3 Hello body.
            body: OspfBody::Raw(vec![0xaa; 20]),
        };
        let bytes = codec.encode_vec(&pkt).unwrap();
        assert_eq!(bytes.len(), 16 + 20, "v3 header must be 16 bytes");
        assert_eq!(&bytes[12..14], &[0, 0], "checksum zeroed");
        assert_eq!(bytes[14], 7, "instance id at byte 14");
        assert_eq!(bytes[15], 0, "byte 15 reserved zero");
        assert_eq!(&bytes[16..], &[0xaa; 20], "body directly after header");
        let mut dec = OspfCodec::v3();
        let p2 = dec.decode_slice(&bytes).unwrap().unwrap();
        assert_eq!(p2.header.au_type_or_instance, 7);
        assert_eq!(p2.header.auth_data, 0, "v3 carries no auth data");
        // v2 header stays 24 bytes with the full auth field.
        let pkt2 = OspfPacket {
            header: OspfHeader {
                version: 2,
                kind: 1,
                length: 0,
                router_id: 0x01020304,
                area_id: 0,
                checksum: 0,
                au_type_or_instance: 1,
                auth_data: 0x1122_3344_5566_7788,
            },
            body: OspfBody::Raw(vec![0xaa; 4]),
        };
        let bytes2 = OspfCodec::v2().encode_vec(&pkt2).unwrap();
        assert_eq!(bytes2.len(), 24 + 4, "v2 header stays 24 bytes");
    }

    #[test]
    fn v3_dbdesc_uses_24bit_options_and_flags_at_offset_5() {
        let codec = OspfCodec::v3();
        let pkt = OspfPacket {
            header: v3_header(2, 0x01020304),
            body: OspfBody::DbDesc(DbDescBody {
                mtu: 1500,
                options: 0x00_02_01,
                flags: 0x07, // I|M|MS
                dd_seq: 0x1122_3344,
                lsa_headers: vec![],
            }),
        };
        let bytes = codec.encode_vec(&pkt).unwrap();
        // RFC 5340 section A.3.3: the v3 DBD body is 12 bytes: 0(1) |
        // options(3) | mtu(2) | 0(1) | flags(1) | dd_seq(4).
        assert_eq!(bytes[16], 0, "reserved word");
        assert_eq!(&bytes[17..20], &[0, 2, 1], "24-bit options");
        assert_eq!(&bytes[20..22], &1500u16.to_be_bytes(), "mtu after options");
        assert_eq!(bytes[22], 0, "reserved byte");
        assert_eq!(bytes[23], 0x07, "flags at offset 7 of the body");
        assert_eq!(&bytes[24..28], &0x1122_3344u32.to_be_bytes(), "dd_seq");
        assert_eq!(bytes.len(), 16 + 12, "no LSA headers");

        let mut dec = OspfCodec::v3();
        let p2 = dec.decode_slice(&bytes).unwrap().unwrap();
        match p2.body {
            OspfBody::DbDesc(d) => {
                assert_eq!(d.mtu, 1500);
                assert_eq!(d.options, 0x0000_0201);
                assert_eq!(d.flags, 0x07);
                assert_eq!(d.dd_seq, 0x1122_3344);
            }
            _ => panic!("expected DBD"),
        }
    }

    #[test]
    fn v3_ls_request_reserved_word_leads_16bit_type() {
        let codec = OspfCodec::v3();
        let pkt = OspfPacket {
            header: v3_header(3, 0x01020304),
            body: OspfBody::LsRequest(LsRequestBody {
                entries: vec![
                    LsRequestEntry {
                        ls_type: 0x2003, // inter-area-prefix
                        ls_id: 1,
                        adv_router: 0x0a00_0002,
                    },
                    LsRequestEntry {
                        ls_type: 0x4005, // AS-external
                        ls_id: 0x0a0a_0a00,
                        adv_router: 0x0a00_0003,
                    },
                ],
            }),
        };
        let bytes = codec.encode_vec(&pkt).unwrap();
        // v3 entry: 0(2) | LS type(2) | LS ID(4) | Adv Router(4) - the
        // reserved word leads (RFC 5340 section A.3.4).
        assert_eq!(&bytes[16..18], &[0, 0], "reserved word leads");
        assert_eq!(&bytes[18..20], &0x2003u16.to_be_bytes());
        assert_eq!(&bytes[20..24], &1u32.to_be_bytes());
        assert_eq!(&bytes[24..28], &0x0a00_0002u32.to_be_bytes(), "adv router");
        assert_eq!(&bytes[28..30], &[0, 0], "second reserved word");
        assert_eq!(&bytes[30..32], &0x4005u16.to_be_bytes());

        let mut dec = OspfCodec::v3();
        let p2 = dec.decode_slice(&bytes).unwrap().unwrap();
        match p2.body {
            OspfBody::LsRequest(r) => {
                assert_eq!(r.entries.len(), 2);
                assert_eq!(r.entries[0].ls_type, 0x2003);
                assert_eq!(r.entries[0].ls_id, 1);
                assert_eq!(r.entries[1].ls_type, 0x4005);
            }
            _ => panic!("expected LS-Request"),
        }
    }

    #[test]
    fn v3_lsu_carries_full_16bit_lsa_type_on_the_wire() {
        // RFC 5340 section A.4.2: the v3 LSA header has no options byte; the
        // 16-bit LS type occupies header bytes 2-3.
        use crate::abr::{originate_v3_inter_area_prefix_lsa, SummaryDestination};
        use lr_core::addr::Prefix;

        let dest = SummaryDestination::new(
            Prefix::new_v6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                64,
            ),
            10,
        );
        let lsa = originate_v3_inter_area_prefix_lsa(0x01020304, 1, &dest, None).unwrap();
        let lsa_wire = lsa.to_wire();
        assert_eq!(
            &lsa_wire[2..4],
            &[0x20, 0x03],
            "v3 inter-area-prefix-LSA must carry type 0x2003 on the wire"
        );

        let codec = OspfCodec::v3();
        let pkt = OspfPacket {
            header: v3_header(4, 0x01020304),
            body: OspfBody::LsUpdate(LsUpdateBody {
                lsa_count: 1,
                lsas: vec![lsa.clone()],
            }),
        };
        let bytes = codec.encode_vec(&pkt).unwrap();
        // The LSU body starts with lsa_count(4), then the raw LSA.
        assert_eq!(&bytes[16 + 4 + 2..16 + 4 + 4], &[0x20, 0x03]);
        let mut dec = OspfCodec::v3();
        let p2 = dec.decode_slice(&bytes).unwrap().unwrap();
        match p2.body {
            OspfBody::LsUpdate(u) => {
                assert_eq!(u.lsas.len(), 1);
                assert_eq!(u.lsas[0].header.ls_type, 0x2003);
                assert_eq!(u.lsas[0].to_wire(), lsa_wire);
            }
            _ => panic!("expected LS-Update"),
        }
    }

    #[test]
    fn v3_lsa_header_decode_reads_full_16bit_type() {
        // A v3 LSA header with type 0x4005 (AS-external) must decode to
        // ls_type == 0x4005 (not the low byte 0x05).
        let mut hdr = [0u8; LsaHeader::LEN];
        hdr[2..4].copy_from_slice(&0x4005u16.to_be_bytes());
        hdr[4..8].copy_from_slice(&0x0a0a_0a00u32.to_be_bytes());
        let h = decode_lsa_header(&hdr, OspfVersion::V3).unwrap();
        assert_eq!(h.options, 0, "v3 LSA header has no options field");
        assert_eq!(h.ls_type, 0x4005);
        // The v2 decoder treats bytes 2-3 as options + 8-bit type.
        let h2 = decode_lsa_header(&hdr, OspfVersion::V2).unwrap();
        assert_eq!(h2.options, 0x40);
        assert_eq!(h2.ls_type, 0x05);
    }

    // ------------------------------------------------------------------
    // Robustness: malformed input must not wedge the decoder (audit C3),
    // and bad v2 checksums are dropped on receive (RFC 2328 section 8.2).
    // ------------------------------------------------------------------

    #[test]
    fn decoder_recovers_after_malformed_packet() {
        let mut codec = OspfCodec::v2();
        // A frame declaring a body length that cannot be parsed (kind 99).
        let mut bad = vec![0u8; 24 + 8];
        bad[0] = 2; // version
        bad[1] = 99; // unknown packet type
        bad[2..4].copy_from_slice(&32u16.to_be_bytes()); // length 32
        assert!(codec.decode_slice(&bad).is_err(), "bad frame errors");

        // The decoder must not re-parse the bad frame forever: a valid
        // packet offered afterwards decodes fine.
        let codec_e = OspfCodec::v2();
        let pkt = OspfPacket {
            header: header(1, 0x01020304),
            body: OspfBody::Hello(HelloBody {
                network_mask: 0xffffff00,
                hello_interval: 10,
                options: 0x02,
                priority: 1,
                dead_interval: 40,
                dr: 0,
                bdr: 0,
                neighbors: vec![],
            }),
        };
        let mut good = codec_e.encode_vec(&pkt).unwrap();
        finalized_v2(&mut good);
        let p2 = codec.decode_slice(&good).unwrap().expect("recovers");
        assert_eq!(p2.header.kind, 1);
        // And a burst of [bad][good] recovers on the second frame.
        let mut burst = bad;
        burst.extend_from_slice(&good);
        let mut codec2 = OspfCodec::v2();
        assert!(codec2.decode_slice(&burst).is_err(), "first frame bad");
        let p3 = codec2.decode_slice(&[]).unwrap().expect("second frame");
        assert_eq!(p3.header.kind, 1);
    }

    #[test]
    fn bad_v2_checksum_dropped_on_receive() {
        let codec = OspfCodec::v2();
        let pkt = OspfPacket {
            header: header(1, 0x01020304),
            body: OspfBody::Hello(HelloBody {
                network_mask: 0xffffff00,
                hello_interval: 10,
                options: 0x02,
                priority: 1,
                dead_interval: 40,
                dr: 0,
                bdr: 0,
                neighbors: vec![],
            }),
        };
        let mut bytes = codec.encode_vec(&pkt).unwrap();
        finalized_v2(&mut bytes);
        // Flip a body byte: the checksum must no longer verify.
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let mut dec = OspfCodec::v2();
        assert!(
            dec.decode_slice(&bytes).is_err(),
            "bad checksum packet must be dropped"
        );
    }

    #[test]
    fn v3_packets_are_not_checksum_gated() {
        // v3 uses the IPv6 upper-layer checksum (RFC 5340 section A.3 / RFC
        // 2460 section 8.1), which folds in the IPv6 pseudo-header (source,
        // destination, upper-layer length, next-header 89) the codec does not
        // see at this layer. `decode_slice` therefore passes v3 frames through
        // unverified - embedders that own the IPv6 frame (raw `IPPROTO_OSPF`
        // socket, daemon receive path) supply the observed source and
        // destination to
        // [`decode_slice_v3_with_checksum`](OspfCodec::decode_slice_v3_with_checksum)
        // for the receive-side gate; see `v3_decode_with_checksum_*` below for
        // the parity coverage.
        let codec = OspfCodec::v3();
        let pkt = OspfPacket {
            header: v3_header(5, 0x01020304),
            body: OspfBody::LsAck(LsAckBody::default()),
        };
        let bytes = codec.encode_vec(&pkt).unwrap();
        let mut dec = OspfCodec::v3();
        assert!(dec.decode_slice(&bytes).unwrap().is_some());
    }

    #[test]
    fn v2_crypto_auth_checksum_zero_decodes() {
        // RFC 2328 section D.4.3(2): a cryptographic-auth packet carries the
        // checksum field as 0 - the FRR and BIRD wire form. The decode
        // gate must exempt AuType 2 (BIRD verifies the checksum only
        // when `pkt->autype != OSPF_AUTH_CRYPT`), or an FRR/BIRD
        // authenticated peer's packets all die at the checksum gate and
        // the adjacency never forms.
        let codec = OspfCodec::v2();
        let pkt = OspfPacket {
            header: header(1, 0x01020304),
            body: OspfBody::Hello(HelloBody {
                network_mask: 0xffffff00,
                hello_interval: 10,
                options: 0x02,
                priority: 1,
                dead_interval: 40,
                dr: 0,
                bdr: 0,
                neighbors: vec![],
            }),
        };
        let mut bytes = codec.encode_vec(&pkt).unwrap();
        bytes[14..16].copy_from_slice(&2u16.to_be_bytes()); // au_type = 2
        finalized_v2(&mut bytes);
        assert_eq!(&bytes[12..14], &[0, 0], "checksum stays 0");
        let mut dec = OspfCodec::v2();
        let decoded = dec
            .decode_slice(&bytes)
            .expect("the crypto-auth form decodes (checksum 0 exempted)")
            .expect("one full packet");
        assert_eq!(decoded.header.router_id, pkt.header.router_id);
        // Corruption inside a crypto packet's body is the MAC's job to
        // catch, not the checksum gate's - the codec still decodes the
        // bytes; the daemon's `authenticated_ospf_packet` rejects the
        // bad digest before the codec is reached.
        let mut corrupted = bytes.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x01;
        let mut dec2 = OspfCodec::v2();
        assert!(
            dec2.decode_slice(&corrupted).is_ok(),
            "the checksum gate does not cover crypto-auth packets"
        );
    }

    #[test]
    fn v3_decode_with_checksum_accepts_intact_packet() {
        // The receive-side gate closes the v3 checksum verification gap:
        // a finalized v3 packet that the IPv6 kernel delivered to the
        // OSPF socket verifies against the pseudo-header the daemon
        // observed on the wire (source + destination), and the codec
        // returns the decoded body.
        let codec = OspfCodec::v3();
        let pkt = OspfPacket {
            header: v3_header(5, 0x01020304),
            body: OspfBody::LsAck(LsAckBody::default()),
        };
        let mut bytes = codec.encode_vec(&pkt).unwrap();
        let src = [0xfe_u8, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0xff_u8, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
        assert!(crate::origination::finalize_v3_packet(
            &mut bytes, &src, &dst
        ));
        let mut dec = OspfCodec::v3();
        let decoded = dec
            .decode_slice_v3_with_checksum(&bytes, &src, &dst)
            .expect("intact packet must decode")
            .expect("and the buffer was a complete frame");
        assert_eq!(decoded.header.kind, OspfPacketType::LinkStateAck as u8);
    }

    #[test]
    fn v3_decode_with_checksum_drops_corrupted_packet() {
        // The receive-side gate mirrors `bad_v2_checksum_dropped_on_receive`:
        // a single flipped body byte breaks the v3 checksum, so the
        // codec drops the frame with `ParseError::checksum` (kind
        // `ChecksumMismatch`) and the carryover is drained so a
        // following good frame can decode.
        let codec = OspfCodec::v3();
        let pkt = OspfPacket {
            header: v3_header(5, 0x01020304),
            body: OspfBody::LsAck(LsAckBody::default()),
        };
        let mut bytes = codec.encode_vec(&pkt).unwrap();
        let src = [0xfe_u8, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0xff_u8, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
        assert!(crate::origination::finalize_v3_packet(
            &mut bytes, &src, &dst
        ));
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let mut dec = OspfCodec::v3();
        let err = dec
            .decode_slice_v3_with_checksum(&bytes, &src, &dst)
            .expect_err("corrupted packet must be dropped");
        assert_eq!(
            err.kind,
            lr_core::error::ErrorKind::ChecksumMismatch,
            "v3 checksum failure must surface as ChecksumMismatch"
        );
        assert_eq!(err.offset, 12, "error pinned at the checksum field offset");
    }

    #[test]
    fn v3_decode_with_checksum_rejects_wrong_pseudo_header() {
        // A packet finalized under one pseudo-header must NOT verify
        // against a different one - the gate catches a receiver that
        // reconstructs the pseudo-header from the wrong source (a
        // misconfigured `ip protocol ospf area` address, a forged
        // outer IP header, etc.).
        let codec = OspfCodec::v3();
        let pkt = OspfPacket {
            header: v3_header(5, 0x01020304),
            body: OspfBody::LsAck(LsAckBody::default()),
        };
        let mut bytes = codec.encode_vec(&pkt).unwrap();
        let src = [0xfe_u8, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0xff_u8, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
        assert!(crate::origination::finalize_v3_packet(
            &mut bytes, &src, &dst
        ));
        let dst2 = [0xff_u8, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 6];
        let mut dec = OspfCodec::v3();
        let err = dec
            .decode_slice_v3_with_checksum(&bytes, &src, &dst2)
            .expect_err("pseudo-header mismatch must drop the frame");
        assert_eq!(
            err.kind,
            lr_core::error::ErrorKind::ChecksumMismatch,
            "wrong pseudo-header must surface as a checksum mismatch"
        );
    }

    #[test]
    fn v3_decode_with_checksum_returns_none_for_partial_frame() {
        // The streaming contract mirrors `decode_slice`: a buffer that
        // does not yet hold a whole frame returns `Ok(None)` so the
        // caller can keep reading.
        let mut dec = OspfCodec::v3();
        let src = [0u8; 16];
        let dst = [0u8; 16];
        // An empty buffer is below the 16-byte v3 header.
        assert!(dec
            .decode_slice_v3_with_checksum(&[], &src, &dst)
            .unwrap()
            .is_none());
        // A sub-header fragment is still partial.
        assert!(dec
            .decode_slice_v3_with_checksum(&[3, 1, 0, 20], &src, &dst)
            .unwrap()
            .is_none());
    }
}
