//! LDP messages and PDU framing (RFC 5036 section 3.5).
//!
//! Every message starts with a header word (U-bit + 15-bit type), a
//! 16-bit length covering the Message ID and all TLVs, and a 32-bit
//! Message ID, followed by mandatory and optional TLVs. A PDU is the
//! 10-byte header (version, length, 6-byte LDP Identifier) plus one or
//! more messages.
//!
//! [`LdpCodec`] implements the `lr-core` [`Encoder`]/[`Decoder`]
//! traits for [`LdpPdu`]: `decode` returns `Ok(None)` when the buffer
//! does not yet hold a complete PDU (the buffer is left untouched), and
//! parses one PDU at a time. Unknown TLVs are preserved in each
//! message's `unknown_tlvs` so the receiver can apply the section 3.3 U-bit
//! rules; unknown messages decode into [`LdpMessage::Unknown`].

use crate::pdu::{
    message_header_word, tlv_header_word, LdpId, MessageType, TlvClass, TlvType, LDP_VERSION,
};
use crate::tlv::{
    wire, AddressList, ConfigSequenceNumber, DualStackCapability, Fec, FtSessionParams,
    GenericLabel, HelloParams, HopCount, LabelRequestMessageId, PathVector, RawTlv, SessionParams,
    Status, StatusCode, TransportAddress,
};
#[cfg(not(feature = "std"))]
use alloc::string::ToString;
use alloc::vec::Vec;
use core::fmt;
use lr_core::buf::{ReadBuf, WriteBuf};
use lr_core::codec::{Decoder, Encoder};
use lr_core::error::{EncodeError, ErrorKind, ParseError};

// ---------------------------------------------------------------------------
// Message payloads
// ---------------------------------------------------------------------------

/// Notification (0x0001): carries a mandatory Status TLV (section 3.5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationMsg {
    pub message_id: u32,
    pub status: Status,
    pub unknown_tlvs: Vec<RawTlv>,
}

/// Hello (0x0100): discovery, sent over UDP (section 3.5.2).
///
/// RFC 7552 section 6.1: a Hello MUST carry at most one Transport Address
/// optional object, and only the one whose address family matches the
/// carrying IP packet. The codec keeps the two families apart so a
/// (noncompliant) Hello carrying both can still be accepted with the
/// same-AF one honoured - see [`HelloMsg::transport_addr_for`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloMsg {
    pub message_id: u32,
    pub params: HelloParams,
    /// IPv4 Transport Address TLV (0x0401), when one was present.
    pub transport_addr: Option<TransportAddress>,
    /// IPv6 Transport Address TLV (0x0403, RFC 7552), when one was
    /// present.
    pub transport_addr_v6: Option<TransportAddress>,
    /// Optional Configuration Sequence Number TLV.
    pub config_seq: Option<ConfigSequenceNumber>,
    /// RFC 7552 section 6.1.1 Dual-Stack capability (U=1, F=0), when present.
    pub dual_stack: Option<DualStackCapability>,
    pub unknown_tlvs: Vec<RawTlv>,
}

impl HelloMsg {
    /// The transport address whose family matches `carrying_af` -
    /// RFC 7552 section 6.1 rule 2: from a (possibly noncompliant) Hello
    /// carrying both families, only the same-AF one is ever used.
    /// `None` means "no same-AF TLV was carried": the discovery layer
    /// falls back to the Hello source per RFC 5036 section 3.5.2.1.
    pub fn transport_addr_for(
        &self,
        carrying_af: &lr_core::addr::IpAddr,
    ) -> Option<TransportAddress> {
        match carrying_af {
            lr_core::addr::IpAddr::V4(_) => self.transport_addr,
            lr_core::addr::IpAddr::V6(_) => self.transport_addr_v6,
        }
    }
}

/// Initialization (0x0200): session parameter negotiation (section 3.5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitMsg {
    pub message_id: u32,
    pub params: SessionParams,
    /// FT Session TLV (RFC 3478 section 2 / RFC 3479 section 8.2) -
    /// graceful-restart advertisement, when the session is configured for it.
    pub ft_session: Option<FtSessionParams>,
    /// Optional parameters (e.g. RFC 5561 LDP Capability TLVs).
    pub unknown_tlvs: Vec<RawTlv>,
}

/// KeepAlive (0x0201): session liveness (section 3.5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepAliveMsg {
    pub message_id: u32,
}

/// Address (0x0300): interface address advertisement (section 3.5.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressMsg {
    pub message_id: u32,
    pub addresses: AddressList,
    pub unknown_tlvs: Vec<RawTlv>,
}

/// Address Withdraw (0x0301): withdraw advertised addresses (section 3.5.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressWithdrawMsg {
    pub message_id: u32,
    pub addresses: AddressList,
    pub unknown_tlvs: Vec<RawTlv>,
}

/// Label Mapping (0x0400): advertise a FEC-label binding (section 3.5.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelMappingMsg {
    pub message_id: u32,
    pub fec: Fec,
    pub label: GenericLabel,
    pub hop_count: Option<HopCount>,
    pub path_vector: Option<PathVector>,
    /// Present when this mapping answers a Label Request.
    pub request_message_id: Option<LabelRequestMessageId>,
    pub unknown_tlvs: Vec<RawTlv>,
}

/// Label Request (0x0401): request a binding for a FEC (section 3.5.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelRequestMsg {
    pub message_id: u32,
    pub fec: Fec,
    pub hop_count: Option<HopCount>,
    pub path_vector: Option<PathVector>,
    pub unknown_tlvs: Vec<RawTlv>,
}

/// Label Withdraw (0x0402): retract a previously advertised mapping
/// (section 3.5.10). The receiver MUST respond with Label Release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelWithdrawMsg {
    pub message_id: u32,
    pub fec: Fec,
    /// When absent, all labels bound to the FEC are withdrawn.
    pub label: Option<GenericLabel>,
    pub unknown_tlvs: Vec<RawTlv>,
}

/// Label Release (0x0403): the peer no longer needs mappings (section 3.5.11).
///
/// `status` carries the optional Status TLV of section 3.5.11.2 - the Loop
/// Detected release of section 3.4.5.1.2 (a receiver of a looping Label
/// Mapping rejects it by releasing the label with the status code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelReleaseMsg {
    pub message_id: u32,
    pub fec: Fec,
    pub label: Option<GenericLabel>,
    pub status: Option<Status>,
    pub unknown_tlvs: Vec<RawTlv>,
}

/// Label Abort Request (0x0404): abort an outstanding Label Request
/// (section 3.5.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelAbortMsg {
    pub message_id: u32,
    pub fec: Fec,
    /// Message ID of the Label Request being aborted.
    pub request_message_id: LabelRequestMessageId,
    pub unknown_tlvs: Vec<RawTlv>,
}

/// An unrecognized message preserved verbatim (U-bit handling is the
/// receiver's job, section 3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMessage {
    pub u_bit: bool,
    pub msg_type: u16,
    pub message_id: u32,
    pub tlvs: Vec<RawTlv>,
}

/// One LDP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LdpMessage {
    Notification(NotificationMsg),
    Hello(HelloMsg),
    Initialization(InitMsg),
    KeepAlive(KeepAliveMsg),
    Address(AddressMsg),
    AddressWithdraw(AddressWithdrawMsg),
    LabelMapping(LabelMappingMsg),
    LabelRequest(LabelRequestMsg),
    LabelWithdraw(LabelWithdrawMsg),
    LabelRelease(LabelReleaseMsg),
    LabelAbortRequest(LabelAbortMsg),
    Unknown(RawMessage),
}

impl LdpMessage {
    /// The message type for header encoding.
    pub fn message_type(&self) -> u16 {
        match self {
            Self::Notification(_) => MessageType::Notification as u16,
            Self::Hello(_) => MessageType::Hello as u16,
            Self::Initialization(_) => MessageType::Initialization as u16,
            Self::KeepAlive(_) => MessageType::KeepAlive as u16,
            Self::Address(_) => MessageType::Address as u16,
            Self::AddressWithdraw(_) => MessageType::AddressWithdraw as u16,
            Self::LabelMapping(_) => MessageType::LabelMapping as u16,
            Self::LabelRequest(_) => MessageType::LabelRequest as u16,
            Self::LabelWithdraw(_) => MessageType::LabelWithdraw as u16,
            Self::LabelRelease(_) => MessageType::LabelRelease as u16,
            Self::LabelAbortRequest(_) => MessageType::LabelAbortRequest as u16,
            Self::Unknown(m) => m.msg_type & 0x7fff,
        }
    }

    /// The U-bit for header encoding (0 for all RFC 5036 messages;
    /// preserved verbatim for unknown messages).
    pub fn u_bit(&self) -> bool {
        match self {
            Self::Unknown(m) => m.u_bit,
            _ => false,
        }
    }

    /// The Message ID.
    pub fn message_id(&self) -> u32 {
        match self {
            Self::Notification(m) => m.message_id,
            Self::Hello(m) => m.message_id,
            Self::Initialization(m) => m.message_id,
            Self::KeepAlive(m) => m.message_id,
            Self::Address(m) => m.message_id,
            Self::AddressWithdraw(m) => m.message_id,
            Self::LabelMapping(m) => m.message_id,
            Self::LabelRequest(m) => m.message_id,
            Self::LabelWithdraw(m) => m.message_id,
            Self::LabelRelease(m) => m.message_id,
            Self::LabelAbortRequest(m) => m.message_id,
            Self::Unknown(m) => m.message_id,
        }
    }

    /// The TLVs the decoder did not recognize, carried verbatim so the
    /// receiver can apply the section 3.3 U-bit rule: a U=0 unknown TLV is
    /// answered with an Unknown TLV notification and the containing
    /// message is ignored; a U=1 one is silently ignored.
    pub fn unknown_tlvs(&self) -> &[RawTlv] {
        match self {
            Self::Notification(m) => &m.unknown_tlvs,
            Self::Hello(m) => &m.unknown_tlvs,
            Self::Initialization(m) => &m.unknown_tlvs,
            // `KeepAliveMsg` carries no unknown TLVs: section 3.5.4 defines
            // no optional TLVs for it, so the decoder discards any
            // trailing TLVs it carries rather than buffering them.
            Self::KeepAlive(_) => &[],
            Self::Address(m) => &m.unknown_tlvs,
            Self::AddressWithdraw(m) => &m.unknown_tlvs,
            Self::LabelMapping(m) => &m.unknown_tlvs,
            Self::LabelRequest(m) => &m.unknown_tlvs,
            Self::LabelWithdraw(m) => &m.unknown_tlvs,
            Self::LabelRelease(m) => &m.unknown_tlvs,
            Self::LabelAbortRequest(m) => &m.unknown_tlvs,
            Self::Unknown(_) => &[],
        }
    }
}

impl fmt::Display for LdpMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(m) => write!(f, "Unknown(0x{:04x})", m.msg_type),
            other => write!(f, "{}", type_name_of(other.message_type())),
        }
    }
}

fn type_name_of(t: u16) -> &'static str {
    match MessageType::from_u16(t) {
        Some(m) => match m {
            MessageType::Notification => "Notification",
            MessageType::Hello => "Hello",
            MessageType::Initialization => "Initialization",
            MessageType::KeepAlive => "KeepAlive",
            MessageType::Capability => "Capability",
            MessageType::Address => "Address",
            MessageType::AddressWithdraw => "AddressWithdraw",
            MessageType::LabelMapping => "LabelMapping",
            MessageType::LabelRequest => "LabelRequest",
            MessageType::LabelWithdraw => "LabelWithdraw",
            MessageType::LabelRelease => "LabelRelease",
            MessageType::LabelAbortRequest => "LabelAbortRequest",
        },
        None => "Unknown",
    }
}

/// One LDP PDU: a sender identifier plus one or more messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdpPdu {
    /// Protocol version (must be 1).
    pub version: u16,
    /// The sending LSR's label space.
    pub sender: LdpId,
    pub messages: Vec<LdpMessage>,
    /// Messages the codec dropped instead of decoding: a message
    /// missing a mandatory parameter (section 3.5.1.2.1) is skipped by its
    /// own - boundary-checked - length so the following messages of
    /// the PDU still decode, and the receiver answers each with a
    /// Missing Message Parameters notification instead of taking the
    /// session down. Empty on the encode side.
    pub defects: Vec<DefectiveMessage>,
}

/// One message the decoder skipped: enough of its header to answer
/// with a notification naming it (section 3.5.1.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefectiveMessage {
    /// The 15-bit message type word (U-bit stripped).
    pub message_type: u16,
    /// The message's Message ID.
    pub message_id: u32,
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

/// Write one TLV (header + patched length + value produced by `value`).
pub fn write_tlv(
    out: &mut WriteBuf<'_>,
    u_bit: bool,
    f_bit: bool,
    tlv_type: u16,
    value: impl FnOnce(&mut WriteBuf<'_>) -> Result<(), EncodeError>,
) -> Result<(), EncodeError> {
    out.put_u16_be(tlv_header_word(u_bit, f_bit, tlv_type))
        .ok_or(EncodeError::BufferFull)?;
    let len_pos = out.reserve(2).ok_or(EncodeError::BufferFull)?;
    value(out)?;
    let written = out.written().len();
    let len = written
        .checked_sub(len_pos + 2)
        .ok_or(EncodeError::InvalidValue("TLV length underflow"))?;
    u16::try_from(len)
        .map_err(|_| EncodeError::InvalidValue("TLV exceeds 65535 octets"))
        .and_then(|l| {
            out.patch(len_pos, &l.to_be_bytes())
                .ok_or(EncodeError::BufferFull)
        })
}

fn write_raw_tlv(out: &mut WriteBuf<'_>, raw: &RawTlv) -> Result<(), EncodeError> {
    write_tlv(out, raw.u_bit, raw.f_bit, raw.tlv_type, |out| {
        out.put_bytes(&raw.value).ok_or(EncodeError::BufferFull)
    })
}

/// Write one message (header + patched length + Message ID + TLVs
/// produced by `tlvs`).
pub fn write_message(
    out: &mut WriteBuf<'_>,
    msg: &LdpMessage,
    tlvs: impl FnOnce(&mut WriteBuf<'_>) -> Result<(), EncodeError>,
) -> Result<(), EncodeError> {
    out.put_u16_be(message_header_word(msg.u_bit(), msg.message_type()))
        .ok_or(EncodeError::BufferFull)?;
    let len_pos = out.reserve(2).ok_or(EncodeError::BufferFull)?;
    out.put_u32_be(msg.message_id())
        .ok_or(EncodeError::BufferFull)?;
    tlvs(out)?;
    let written = out.written().len();
    let len = written
        .checked_sub(len_pos + 2)
        .ok_or(EncodeError::InvalidValue("message length underflow"))?;
    u16::try_from(len)
        .map_err(|_| EncodeError::InvalidValue("message exceeds 65535 octets"))
        .and_then(|l| {
            out.patch(len_pos, &l.to_be_bytes())
                .ok_or(EncodeError::BufferFull)
        })
}

fn encode_message_body(msg: &LdpMessage, out: &mut WriteBuf<'_>) -> Result<(), EncodeError> {
    match msg {
        LdpMessage::Notification(m) => write_message(out, msg, |out| {
            write_tlv(out, false, false, TlvType::Status as u16, |out| {
                wire::status(out, &m.status)
            })?;
            for raw in &m.unknown_tlvs {
                write_raw_tlv(out, raw)?;
            }
            Ok(())
        }),
        LdpMessage::Hello(m) => write_message(out, msg, |out| {
            write_tlv(
                out,
                false,
                false,
                TlvType::CommonHelloParameters as u16,
                |out| wire::hello_params(out, &m.params),
            )?;
            if let Some(t) = &m.transport_addr {
                write_tlv(out, false, false, t.tlv_type() as u16, |out| {
                    wire::transport_address(out, t)
                })?;
            }
            if let Some(t) = &m.transport_addr_v6 {
                write_tlv(out, false, false, t.tlv_type() as u16, |out| {
                    wire::transport_address(out, t)
                })?;
            }
            if let Some(c) = &m.dual_stack {
                // RFC 7552 section 6.1.1: U=1, F=0.
                write_tlv(
                    out,
                    true,
                    false,
                    TlvType::DualStackCapability as u16,
                    |out| wire::dual_stack_capability(out, c),
                )?;
            }
            if let Some(c) = &m.config_seq {
                write_tlv(
                    out,
                    false,
                    false,
                    TlvType::ConfigSequenceNumber as u16,
                    |out| wire::config_sequence_number(out, c),
                )?;
            }
            for raw in &m.unknown_tlvs {
                write_raw_tlv(out, raw)?;
            }
            Ok(())
        }),
        LdpMessage::Initialization(m) => write_message(out, msg, |out| {
            write_tlv(
                out,
                false,
                false,
                TlvType::CommonSessionParameters as u16,
                |out| wire::session_params(out, &m.params),
            )?;
            if let Some(ft) = &m.ft_session {
                // RFC 3479 section 8.2: U=1, F=0.
                write_tlv(out, true, false, TlvType::FtSession as u16, |out| {
                    wire::ft_session(out, ft)
                })?;
            }
            for raw in &m.unknown_tlvs {
                write_raw_tlv(out, raw)?;
            }
            Ok(())
        }),
        LdpMessage::KeepAlive(_) => write_message(out, msg, |_| Ok(())),
        LdpMessage::Address(m) => write_message(out, msg, |out| {
            write_tlv(out, false, false, TlvType::AddressList as u16, |out| {
                wire::address_list(out, &m.addresses)
            })?;
            for raw in &m.unknown_tlvs {
                write_raw_tlv(out, raw)?;
            }
            Ok(())
        }),
        LdpMessage::AddressWithdraw(m) => write_message(out, msg, |out| {
            write_tlv(out, false, false, TlvType::AddressList as u16, |out| {
                wire::address_list(out, &m.addresses)
            })?;
            for raw in &m.unknown_tlvs {
                write_raw_tlv(out, raw)?;
            }
            Ok(())
        }),
        LdpMessage::LabelMapping(m) => write_message(out, msg, |out| {
            write_fec_tlv(out, &m.fec)?;
            write_tlv(out, false, false, TlvType::GenericLabel as u16, |out| {
                wire::generic_label(out, &m.label)
            })?;
            if let Some(h) = &m.hop_count {
                write_tlv(out, false, false, TlvType::HopCount as u16, |out| {
                    wire::hop_count(out, h)
                })?;
            }
            if let Some(pv) = &m.path_vector {
                write_tlv(out, false, false, TlvType::PathVector as u16, |out| {
                    wire::path_vector(out, pv)
                })?;
            }
            if let Some(r) = &m.request_message_id {
                write_tlv(
                    out,
                    false,
                    false,
                    TlvType::LabelRequestMessageId as u16,
                    |out| wire::label_request_message_id(out, r),
                )?;
            }
            for raw in &m.unknown_tlvs {
                write_raw_tlv(out, raw)?;
            }
            Ok(())
        }),
        LdpMessage::LabelRequest(m) => write_message(out, msg, |out| {
            write_fec_tlv(out, &m.fec)?;
            if let Some(h) = &m.hop_count {
                write_tlv(out, false, false, TlvType::HopCount as u16, |out| {
                    wire::hop_count(out, h)
                })?;
            }
            if let Some(pv) = &m.path_vector {
                write_tlv(out, false, false, TlvType::PathVector as u16, |out| {
                    wire::path_vector(out, pv)
                })?;
            }
            for raw in &m.unknown_tlvs {
                write_raw_tlv(out, raw)?;
            }
            Ok(())
        }),
        LdpMessage::LabelWithdraw(m) => write_message(out, msg, |out| {
            write_fec_tlv(out, &m.fec)?;
            if let Some(l) = &m.label {
                write_tlv(out, false, false, TlvType::GenericLabel as u16, |out| {
                    wire::generic_label(out, l)
                })?;
            }
            for raw in &m.unknown_tlvs {
                write_raw_tlv(out, raw)?;
            }
            Ok(())
        }),
        LdpMessage::LabelRelease(m) => write_message(out, msg, |out| {
            write_fec_tlv(out, &m.fec)?;
            if let Some(l) = &m.label {
                write_tlv(out, false, false, TlvType::GenericLabel as u16, |out| {
                    wire::generic_label(out, l)
                })?;
            }
            if let Some(st) = &m.status {
                write_tlv(out, false, false, TlvType::Status as u16, |out| {
                    wire::status(out, st)
                })?;
            }
            for raw in &m.unknown_tlvs {
                write_raw_tlv(out, raw)?;
            }
            Ok(())
        }),
        LdpMessage::LabelAbortRequest(m) => write_message(out, msg, |out| {
            write_fec_tlv(out, &m.fec)?;
            write_tlv(
                out,
                false,
                false,
                TlvType::LabelRequestMessageId as u16,
                |out| wire::label_request_message_id(out, &m.request_message_id),
            )?;
            for raw in &m.unknown_tlvs {
                write_raw_tlv(out, raw)?;
            }
            Ok(())
        }),
        LdpMessage::Unknown(m) => write_message(out, msg, |out| {
            for raw in &m.tlvs {
                write_raw_tlv(out, raw)?;
            }
            Ok(())
        }),
    }
}

fn write_fec_tlv(out: &mut WriteBuf<'_>, fec: &Fec) -> Result<(), EncodeError> {
    write_tlv(out, false, false, TlvType::Fec as u16, |out| {
        for el in &fec.elements {
            el.encode(out)?;
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

/// One parsed TLV from a message body: either a recognized type with
/// its decoded value or a raw unknown TLV.
enum ParsedTlv {
    Fec(Fec),
    AddressList(AddressList),
    GenericLabel(GenericLabel),
    HelloParams(HelloParams),
    SessionParams(SessionParams),
    FtSession(FtSessionParams),
    Status(Status),
    HopCount(HopCount),
    PathVector(PathVector),
    TransportAddress(TransportAddress),
    ConfigSequenceNumber(ConfigSequenceNumber),
    LabelRequestMessageId(LabelRequestMessageId),
    DualStackCapability(DualStackCapability),
    Raw(RawTlv),
}

/// Parse a TLV stream from `body` (a message's TLV area). Offsets in
/// errors are relative to `body`.
fn parse_tlv_stream(body: &[u8]) -> Result<Vec<ParsedTlv>, ParseError> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < body.len() {
        if body.len() < off + 4 {
            return Err(ParseError::new(
                ErrorKind::Truncated,
                off,
                "truncated TLV header",
            ));
        }
        let header = u16::from_be_bytes([body[off], body[off + 1]]);
        let len = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        let end = off + 4 + len;
        if body.len() < end {
            return Err(ParseError::new(
                ErrorKind::Truncated,
                off,
                "truncated TLV value",
            ));
        }
        let value = &body[off + 4..end];
        match TlvClass::from_header(header) {
            TlvClass::Known(TlvType::Fec) => {
                out.push(ParsedTlv::Fec(Fec::decode_value(value)?));
            }
            TlvClass::Known(TlvType::AddressList) => {
                out.push(ParsedTlv::AddressList(AddressList::decode_value(value)?));
            }
            TlvClass::Known(TlvType::GenericLabel) => {
                out.push(ParsedTlv::GenericLabel(GenericLabel::decode_value(value)?));
            }
            TlvClass::Known(TlvType::CommonHelloParameters) => {
                out.push(ParsedTlv::HelloParams(HelloParams::decode_value(value)?));
            }
            TlvClass::Known(TlvType::CommonSessionParameters) => {
                out.push(ParsedTlv::SessionParams(SessionParams::decode_value(
                    value,
                )?));
            }
            TlvClass::Known(TlvType::FtSession) => {
                out.push(ParsedTlv::FtSession(FtSessionParams::decode_value(value)?));
            }
            TlvClass::Known(TlvType::Status) => {
                out.push(ParsedTlv::Status(Status::decode_value(value)?));
            }
            TlvClass::Known(TlvType::HopCount) => {
                out.push(ParsedTlv::HopCount(HopCount::decode_value(value)?));
            }
            TlvClass::Known(TlvType::PathVector) => {
                out.push(ParsedTlv::PathVector(PathVector::decode_value(value)?));
            }
            TlvClass::Known(TlvType::Ipv4TransportAddress)
            | TlvClass::Known(TlvType::Ipv6TransportAddress) => {
                out.push(ParsedTlv::TransportAddress(TransportAddress::decode_value(
                    value,
                )?));
            }
            TlvClass::Known(TlvType::ConfigSequenceNumber) => {
                out.push(ParsedTlv::ConfigSequenceNumber(
                    ConfigSequenceNumber::decode_value(value)?,
                ));
            }
            TlvClass::Known(TlvType::LabelRequestMessageId) => {
                out.push(ParsedTlv::LabelRequestMessageId(
                    LabelRequestMessageId::decode_value(value)?,
                ));
            }
            TlvClass::Known(TlvType::DualStackCapability) => {
                out.push(ParsedTlv::DualStackCapability(
                    DualStackCapability::decode_value(value)?,
                ));
            }
            class => {
                let (u_bit, f_bit, tlv_type) = match class {
                    TlvClass::Unknown {
                        u_bit,
                        f_bit,
                        tlv_type,
                    } => (u_bit, f_bit, tlv_type),
                    TlvClass::Known(t) => (false, false, t as u16),
                };
                out.push(ParsedTlv::Raw(RawTlv {
                    u_bit,
                    f_bit,
                    tlv_type,
                    value: Vec::from(value),
                }));
            }
        }
        off = end;
    }
    Ok(out)
}

/// Collect the unrecognized TLVs of a parsed stream, applying the
/// section 3.3 U-bit rule: U=0 TLVs are a notification-worthy error the
/// caller surfaces; here they are simply kept so the receiver can
/// decide (the session layer emits Unknown TLV notifications for them).
fn unknown_of(parsed: &[ParsedTlv]) -> Vec<RawTlv> {
    parsed
        .iter()
        .filter_map(|t| match t {
            ParsedTlv::Raw(r) => Some(r.clone()),
            _ => None,
        })
        .collect()
}

fn parse_message(body: &[u8]) -> Result<LdpMessage, ParseError> {
    if body.len() < 8 {
        return Err(ParseError::new(
            ErrorKind::Truncated,
            0,
            "truncated message header",
        ));
    }
    let header = u16::from_be_bytes([body[0], body[1]]);
    let msg_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    let u_bit = header & 0x8000 != 0;
    let msg_type = header & 0x7fff;
    if msg_len < 4 {
        return Err(ParseError::new(
            ErrorKind::BadLength,
            2,
            "message length smaller than the Message ID",
        ));
    }
    if body.len() < 4 + msg_len {
        return Err(ParseError::new(
            ErrorKind::Truncated,
            4,
            "truncated message body",
        ));
    }
    let message_id = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let tlvs = parse_tlv_stream(&body[8..4 + msg_len])?;

    let unknown = unknown_of(&tlvs);
    let msg = match MessageType::from_u16(msg_type) {
        Some(MessageType::Notification) => {
            let status = tlvs
                .iter()
                .find_map(|t| match t {
                    ParsedTlv::Status(s) => Some(*s),
                    _ => None,
                })
                .ok_or_else(|| {
                    ParseError::new(ErrorKind::BadLength, 8, "Notification without a Status TLV")
                })?;
            LdpMessage::Notification(NotificationMsg {
                message_id,
                status,
                unknown_tlvs: unknown,
            })
        }
        Some(MessageType::Hello) => {
            let params = tlvs
                .iter()
                .find_map(|t| match t {
                    ParsedTlv::HelloParams(p) => Some(*p),
                    _ => None,
                })
                .ok_or_else(|| {
                    ParseError::new(
                        ErrorKind::BadLength,
                        8,
                        "Hello without Common Hello Parameters TLV",
                    )
                })?;
            // RFC 7552 section 6.1 rule 2: accept (noncompliant) Hellos
            // carrying both families but keep only the first transport
            // address per family; the same-AF one is honoured at use
            // time.
            let transport_addr = tlvs.iter().find_map(|t| match t {
                ParsedTlv::TransportAddress(a) if matches!(a.0, lr_core::addr::IpAddr::V4(_)) => {
                    Some(*a)
                }
                _ => None,
            });
            let transport_addr_v6 = tlvs.iter().find_map(|t| match t {
                ParsedTlv::TransportAddress(a) if matches!(a.0, lr_core::addr::IpAddr::V6(_)) => {
                    Some(*a)
                }
                _ => None,
            });
            let config_seq = tlvs.iter().find_map(|t| match t {
                ParsedTlv::ConfigSequenceNumber(c) => Some(*c),
                _ => None,
            });
            let dual_stack = tlvs.iter().find_map(|t| match t {
                ParsedTlv::DualStackCapability(c) => Some(*c),
                _ => None,
            });
            LdpMessage::Hello(HelloMsg {
                message_id,
                params,
                transport_addr,
                transport_addr_v6,
                config_seq,
                dual_stack,
                unknown_tlvs: unknown,
            })
        }
        Some(MessageType::Initialization) => {
            let params = tlvs
                .iter()
                .find_map(|t| match t {
                    ParsedTlv::SessionParams(p) => Some(*p),
                    _ => None,
                })
                .ok_or_else(|| {
                    ParseError::new(
                        ErrorKind::BadLength,
                        8,
                        "Initialization without Common Session Parameters TLV",
                    )
                })?;
            let ft_session = tlvs.iter().find_map(|t| match t {
                ParsedTlv::FtSession(f) => Some(*f),
                _ => None,
            });
            LdpMessage::Initialization(InitMsg {
                message_id,
                params,
                ft_session,
                unknown_tlvs: unknown,
            })
        }
        Some(MessageType::KeepAlive) => LdpMessage::KeepAlive(KeepAliveMsg { message_id }),
        Some(MessageType::Address) => {
            let addresses = tlvs
                .iter()
                .find_map(|t| match t {
                    ParsedTlv::AddressList(a) => Some(a.clone()),
                    _ => None,
                })
                .ok_or_else(|| {
                    ParseError::new(ErrorKind::BadLength, 8, "Address without Address List TLV")
                })?;
            LdpMessage::Address(AddressMsg {
                message_id,
                addresses,
                unknown_tlvs: unknown,
            })
        }
        Some(MessageType::AddressWithdraw) => {
            let addresses = tlvs
                .iter()
                .find_map(|t| match t {
                    ParsedTlv::AddressList(a) => Some(a.clone()),
                    _ => None,
                })
                .ok_or_else(|| {
                    ParseError::new(
                        ErrorKind::BadLength,
                        8,
                        "Address Withdraw without Address List TLV",
                    )
                })?;
            LdpMessage::AddressWithdraw(AddressWithdrawMsg {
                message_id,
                addresses,
                unknown_tlvs: unknown,
            })
        }
        Some(MessageType::LabelMapping) => {
            let fec = tlvs
                .iter()
                .find_map(|t| match t {
                    ParsedTlv::Fec(f) => Some(f.clone()),
                    _ => None,
                })
                .ok_or_else(|| {
                    ParseError::new(ErrorKind::BadLength, 8, "Label Mapping without FEC TLV")
                })?;
            let label = tlvs
                .iter()
                .find_map(|t| match t {
                    ParsedTlv::GenericLabel(l) => Some(*l),
                    _ => None,
                })
                .ok_or_else(|| {
                    ParseError::new(ErrorKind::BadLength, 8, "Label Mapping without Label TLV")
                })?;
            let hop_count = tlvs.iter().find_map(|t| match t {
                ParsedTlv::HopCount(h) => Some(*h),
                _ => None,
            });
            let path_vector = tlvs.iter().find_map(|t| match t {
                ParsedTlv::PathVector(pv) => Some(pv.clone()),
                _ => None,
            });
            let request_message_id = tlvs.iter().find_map(|t| match t {
                ParsedTlv::LabelRequestMessageId(r) => Some(*r),
                _ => None,
            });
            LdpMessage::LabelMapping(LabelMappingMsg {
                message_id,
                fec,
                label,
                hop_count,
                path_vector,
                request_message_id,
                unknown_tlvs: unknown,
            })
        }
        Some(MessageType::LabelRequest) => {
            let fec = tlvs
                .iter()
                .find_map(|t| match t {
                    ParsedTlv::Fec(f) => Some(f.clone()),
                    _ => None,
                })
                .ok_or_else(|| {
                    ParseError::new(ErrorKind::BadLength, 8, "Label Request without FEC TLV")
                })?;
            let hop_count = tlvs.iter().find_map(|t| match t {
                ParsedTlv::HopCount(h) => Some(*h),
                _ => None,
            });
            let path_vector = tlvs.iter().find_map(|t| match t {
                ParsedTlv::PathVector(pv) => Some(pv.clone()),
                _ => None,
            });
            LdpMessage::LabelRequest(LabelRequestMsg {
                message_id,
                fec,
                hop_count,
                path_vector,
                unknown_tlvs: unknown,
            })
        }
        Some(MessageType::LabelWithdraw) => {
            let (fec, label) = parse_fec_label(&tlvs, "Label Withdraw")?;
            LdpMessage::LabelWithdraw(LabelWithdrawMsg {
                message_id,
                fec,
                label,
                unknown_tlvs: unknown,
            })
        }
        Some(MessageType::LabelRelease) => {
            let (fec, label) = parse_fec_label(&tlvs, "Label Release")?;
            let status = tlvs.iter().find_map(|t| match t {
                ParsedTlv::Status(s) => Some(*s),
                _ => None,
            });
            LdpMessage::LabelRelease(LabelReleaseMsg {
                message_id,
                fec,
                label,
                status,
                unknown_tlvs: unknown,
            })
        }
        Some(MessageType::LabelAbortRequest) => {
            let fec = tlvs
                .iter()
                .find_map(|t| match t {
                    ParsedTlv::Fec(f) => Some(f.clone()),
                    _ => None,
                })
                .ok_or_else(|| {
                    ParseError::new(
                        ErrorKind::BadLength,
                        8,
                        "Label Abort Request without FEC TLV",
                    )
                })?;
            let request_message_id = tlvs
                .iter()
                .find_map(|t| match t {
                    ParsedTlv::LabelRequestMessageId(r) => Some(*r),
                    _ => None,
                })
                .ok_or_else(|| {
                    ParseError::new(
                        ErrorKind::BadLength,
                        8,
                        "Label Abort Request without Label Request Message ID TLV",
                    )
                })?;
            LdpMessage::LabelAbortRequest(LabelAbortMsg {
                message_id,
                fec,
                request_message_id,
                unknown_tlvs: unknown,
            })
        }
        Some(MessageType::Capability) | None => {
            // RFC 5561 Capability messages carry U=1 and are silently
            // ignored by receivers that do not implement them; other
            // unknown messages keep their own U-bit for the receiver.
            LdpMessage::Unknown(RawMessage {
                u_bit,
                msg_type,
                message_id,
                tlvs: unknown,
            })
        }
    };
    Ok(msg)
}

fn parse_fec_label(
    tlvs: &[ParsedTlv],
    what: &'static str,
) -> Result<(Fec, Option<GenericLabel>), ParseError> {
    let fec = tlvs
        .iter()
        .find_map(|t| match t {
            ParsedTlv::Fec(f) => Some(f.clone()),
            _ => None,
        })
        .ok_or_else(|| {
            ParseError::new(ErrorKind::BadLength, 8, "message without FEC TLV").with_detail(what)
        })?;
    let label = tlvs.iter().find_map(|t| match t {
        ParsedTlv::GenericLabel(l) => Some(*l),
        _ => None,
    });
    Ok((fec, label))
}

// ---------------------------------------------------------------------------
// Codec
// ---------------------------------------------------------------------------

/// The LDP PDU codec (RFC 5036 section 3.1 framing).
#[derive(Debug, Clone, Copy, Default)]
pub struct LdpCodec;

impl Encoder<LdpPdu> for LdpCodec {
    fn encode(&self, pdu: &LdpPdu, out: &mut WriteBuf<'_>) -> Result<usize, EncodeError> {
        if pdu.version != LDP_VERSION {
            return Err(EncodeError::InvalidValue("LDP version must be 1"));
        }
        if pdu.messages.is_empty() {
            return Err(EncodeError::InvalidValue(
                "PDU must carry at least one message",
            ));
        }
        let start = out.written().len();
        out.put_u16_be(pdu.version).ok_or(EncodeError::BufferFull)?;
        let len_pos = out.reserve(2).ok_or(EncodeError::BufferFull)?;
        out.put_bytes(&pdu.sender.as_bytes())
            .ok_or(EncodeError::BufferFull)?;
        for msg in &pdu.messages {
            encode_message_body(msg, out)?;
        }
        let written = out.written().len();
        let pdu_len = written
            .checked_sub(len_pos + 2)
            .ok_or(EncodeError::InvalidValue("PDU length underflow"))?;
        u16::try_from(pdu_len)
            .map_err(|_| EncodeError::InvalidValue("PDU exceeds 65535 octets"))
            .and_then(|l| {
                out.patch(len_pos, &l.to_be_bytes())
                    .ok_or(EncodeError::BufferFull)
            })?;
        Ok(written - start)
    }
}

impl Decoder<LdpPdu> for LdpCodec {
    fn decode(&mut self, src: &mut ReadBuf<'_>) -> Result<Option<LdpPdu>, ParseError> {
        // Need the 4-byte PDU header first.
        if src.remaining() < 4 {
            return Ok(None);
        }
        let chunk = src.chunk();
        let version = u16::from_be_bytes([chunk[0], chunk[1]]);
        let pdu_len = u16::from_be_bytes([chunk[2], chunk[3]]) as usize;
        if version != LDP_VERSION {
            return Err(ParseError::new(
                ErrorKind::InvalidValue,
                0,
                "unsupported LDP protocol version",
            )
            .with_detail(version.to_string()));
        }
        if pdu_len < 6 {
            return Err(ParseError::new(
                ErrorKind::BadLength,
                2,
                "PDU length smaller than the LDP Identifier",
            ));
        }
        let total = 4 + pdu_len;
        if src.remaining() < total {
            return Ok(None);
        }
        let whole = src.chunk();
        let sender = LdpId::from_bytes(&whole[4..10])
            .ok_or_else(|| ParseError::truncated("LDP Identifier"))?;
        let mut off = 10usize;
        let end = total;
        let mut messages = Vec::new();
        let mut defects = Vec::new();
        while off < end {
            if end - off < 4 {
                return Err(ParseError::new(
                    ErrorKind::BadLength,
                    off,
                    "trailing garbage instead of a message header",
                ));
            }
            // The message header word (U-bit + 15-bit type) is parsed
            // by `parse_message`; an unknown - or zero - type lands in
            // `LdpMessage::Unknown` and follows the section 3.3 U-bit rules
            // there instead of failing the framing. The header word is
            // kept for the defect path below, which answers a skipped
            // message by naming its type and Message ID.
            let header = u16::from_be_bytes([whole[off], whole[off + 1]]);
            let msg_len = u16::from_be_bytes([whole[off + 2], whole[off + 3]]) as usize;
            if msg_len < 4 {
                return Err(ParseError::new(
                    ErrorKind::BadLength,
                    off + 2,
                    "message length smaller than the Message ID",
                ));
            }
            let msg_end = off + 4 + msg_len;
            if msg_end > end {
                return Err(ParseError::new(
                    ErrorKind::BadLength,
                    off + 2,
                    "message extends past the PDU boundary",
                ));
            }
            match parse_message(&whole[off..msg_end]) {
                Ok(msg) => messages.push(msg),
                Err(e) if is_missing_parameter(&e) => {
                    // section 3.5.1.2.1: a message missing a mandatory
                    // parameter is a *non-fatal* error. The message
                    // length was boundary-checked above, so the codec
                    // can step over this message and keep decoding the
                    // rest of the PDU; the receiver answers with a
                    // Missing Message Parameters notification in-flow
                    // instead of closing the session.
                    defects.push(DefectiveMessage {
                        message_type: header & 0x7fff,
                        message_id: u32::from_be_bytes([
                            whole[off + 4],
                            whole[off + 5],
                            whole[off + 6],
                            whole[off + 7],
                        ]),
                    });
                }
                Err(e) => return Err(e),
            }
            off = msg_end;
        }
        // PDU fully parsed - consume it.
        src.advance(total);
        debug_assert_eq!(off, end);
        Ok(Some(LdpPdu {
            version,
            sender,
            messages,
            defects,
        }))
    }
}

/// Encode a single message (used by tests and embedders that build
/// PDUs incrementally).
pub fn encode_message(msg: &LdpMessage, out: &mut WriteBuf<'_>) -> Result<usize, EncodeError> {
    let start = out.written().len();
    encode_message_body(msg, out)?;
    Ok(out.written().len() - start)
}

/// Whether a `parse_message` failure is the section 3.5.1.2.1 "message is
/// missing one or more Mandatory Parameters" case: a well-framed
/// message whose required TLV is absent. The RFC calls this a
/// non-fatal error answered with the Missing Message Parameters
/// status code, so the codec steps over the message (its length was
/// boundary-checked, so the following messages still decode) and the
/// receiver notifies in-flow. Every other message-parse failure keeps
/// the fatal framing classification.
pub(crate) fn is_missing_parameter(err: &ParseError) -> bool {
    matches!(
        err.context,
        "Notification without a Status TLV"
            | "Hello without Common Hello Parameters TLV"
            | "Initialization without Common Session Parameters TLV"
            | "Address without Address List TLV"
            | "Address Withdraw without Address List TLV"
            | "Label Mapping without FEC TLV"
            | "Label Mapping without Label TLV"
            | "Label Request without FEC TLV"
            | "Label Abort Request without FEC TLV"
            | "Label Abort Request without Label Request Message ID TLV"
            | "message without FEC TLV"
    )
}

/// The RFC 5036 section 3.5.1.2 status code a PDU or message framing failure
/// answers with before the transport connection closes: the codec's version and
/// PDU-length failures map to Bad Protocol Version and Bad PDU Length, the
/// message-length failures to Bad Message Length, the TLV-length failures to
/// Bad TLV Length, and a value that a decoded TLV could not accept to Malformed
/// TLV Value - the five fatal codes section 3.5.1.2.1 and section 3.5.1.2.2
/// name. Framing failures in the Discovery mechanism are silently discarded
/// instead (section 3.5.1.2.1) and never reach this classifier.
pub(crate) fn framing_status_code(err: &ParseError) -> StatusCode {
    match err.context {
        "unsupported LDP protocol version" => StatusCode::BAD_PROTOCOL_VERSION,
        "PDU length smaller than the LDP Identifier"
        | "trailing garbage instead of a message header"
        | "LDP Identifier" => StatusCode::BAD_PDU_LENGTH,
        "message length smaller than the Message ID"
        | "message extends past the PDU boundary"
        | "truncated message header"
        | "truncated message body" => StatusCode::BAD_MESSAGE_LENGTH,
        "truncated TLV header" | "truncated TLV value" => StatusCode::BAD_TLV_LENGTH,
        // A TLV whose value failed its own decode: section 3.5.1.2.2's
        // Malformed TLV Value. (A message missing a mandatory TLV no
        // longer reaches this classifier - `is_missing_parameter`
        // routes it to the non-fatal section 3.5.1.2.1 path in the decode
        // loop, answered in-flow with Missing Message Parameters.)
        _ => StatusCode::MALFORMED_TLV_VALUE,
    }
}

#[cfg(test)]
#[path = "message_tests.rs"]
mod tests;
