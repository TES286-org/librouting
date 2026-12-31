//! LDP session FSM FFI (RFC 5036 section 2.5.4).
//!
//! Mirrors the public Rust API of `lr_ldp::session::{LdpSession,
//! SessionConfig, SessionState, SessionRole, AdvertisementMode}`
//! so an embedder can drive a single LDP session FSM without going
//! through the daemon's `LdpEngine`. The session FSM was previously
//! invisible across the C ABI - only the stateless PDU codec
//! (`lr_ldp_decode` / `lr_ldp_encode_hello_pdu`) was exposed.
//!
//! # Surface
//!
//! - `lr_ldp_session_new` - construct a `LdpSession` for the active
//!   role (the local LSR initiates the TCP connection).
//! - `lr_ldp_session_free` - drop the handle (safe on NULL).
//! - `lr_ldp_session_state` - read the current FSM state as one of
//!   the `LR_LDP_SESSION_STATE_*` constants.
//! - `lr_ldp_session_is_operational` - 1 when the session is in
//!   Operational state.
//! - `lr_ldp_session_start` - drive the FSM with the `start` event
//!   (RFC 5036 section 2.5.4 - emits the Initialization message).
//! - `lr_ldp_session_drain_outgoing` - drain the session's outbound
//!   PDU buffer (returns `lr_bytes_t` the caller frees via
//!   `lr_bytes_free`).
//! - `lr_ldp_session_take_events` - drain the session events the
//!   drivers buffer (`start` / `tick` / `shutdown` / `feed_pdu` /
//!   `transport_closed`) into a fixed-layout C struct array. Events
//!   that do not fit stay queued at the front, in order, so polling
//!   with a small buffer delivers every event exactly once.
//!
//! Every entry point runs inside the crate's `catch_unwind` barrier
//! ([`crate::guarded`]): a panic returns `LR_ERR_PANIC` and sets the
//! thread-local last-error string.

#![allow(unused_unsafe)]

use std::collections::VecDeque;

use lr_core::addr::IpAddr;
use lr_core::buf::WriteBuf;
use lr_core::codec::Encoder;
use lr_core::time::Instant;
use lr_ldp::message::{LdpCodec, LdpPdu};
use lr_ldp::pdu::{AdvertisementMode, LdpId, LDP_VERSION};
use lr_ldp::session::{
    compare_transport_addrs, role_for, LdpSession, SessionConfig, SessionDownReason, SessionEvent,
    SessionRole, SessionState,
};

use crate::error::{set_last_error, LrError, LR_ERR_PANIC};
use crate::guarded;
use crate::handle::lr_bytes_t;

const LR_ERR_NULL: i32 = LrError::Null as i32;
const LR_ERR_OTHER: i32 = LrError::Other as i32;

// ---- LDP session state constants (mirrors SessionState enum) ----

pub const LR_LDP_SESSION_STATE_NON_EXISTENT: i32 = 1;
pub const LR_LDP_SESSION_STATE_INITIALIZED: i32 = 2;
pub const LR_LDP_SESSION_STATE_OPEN_REC: i32 = 3;
pub const LR_LDP_SESSION_STATE_OPEN_SENT: i32 = 4;
pub const LR_LDP_SESSION_STATE_OPERATIONAL: i32 = 5;

fn session_state_to_i32(s: SessionState) -> i32 {
    match s {
        SessionState::NonExistent => LR_LDP_SESSION_STATE_NON_EXISTENT,
        SessionState::Initialized => LR_LDP_SESSION_STATE_INITIALIZED,
        SessionState::OpenRec => LR_LDP_SESSION_STATE_OPEN_REC,
        SessionState::OpenSent => LR_LDP_SESSION_STATE_OPEN_SENT,
        SessionState::Operational => LR_LDP_SESSION_STATE_OPERATIONAL,
    }
}

// ---- Opaque handle type ----

#[repr(C)]
pub struct OpaqueLdpSession {
    _private: [u8; 0],
}
pub type lr_ldp_session_t = *mut OpaqueLdpSession;

/// One FFI-owned session: the FSM plus the event queue the five
/// drivers buffer into. The Rust API hands `SessionEvent`s straight
/// to the caller; the C ABI returns only a status code, so every
/// driver appends its events here and
/// [`lr_ldp_session_take_events`] drains them.
struct FfiLdpSession {
    session: LdpSession,
    events: VecDeque<SessionEvent>,
}

fn box_session(s: LdpSession) -> lr_ldp_session_t {
    let ffi = FfiLdpSession {
        session: s,
        events: VecDeque::new(),
    };
    Box::into_raw(Box::new(ffi)) as lr_ldp_session_t
}
unsafe fn borrow_session_mut(r: lr_ldp_session_t) -> Option<&'static mut FfiLdpSession> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &mut *(r as *mut FfiLdpSession) })
}
unsafe fn borrow_session(r: lr_ldp_session_t) -> Option<&'static FfiLdpSession> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &*(r as *const FfiLdpSession) })
}
unsafe fn unbox_session(r: lr_ldp_session_t) -> Option<Box<FfiLdpSession>> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { Box::from_raw(r as *mut FfiLdpSession) })
}

// ---- LdpSession surface ----

/// Construct a `LdpSession` for the active role (RFC 5036 section 2.5.2 -
/// the local LSR initiates the TCP connection). `local_lsr_id` and
/// `local_label_space` identify the local label space; `peer_lsr_id`
/// and `peer_label_space` identify the peer's.
///
/// `keepalive_time` is the proposed KeepAlive time (seconds, RFC
/// 5036 section 3.5.3); 0 means use the default (180 s).
/// `max_pdu_len` is the proposed Max PDU Length (octets); 0 means
/// use the default (4096).
///
/// Returns NULL on a panic.
#[no_mangle]
pub extern "C" fn lr_ldp_session_new(
    local_lsr_id: u32,
    local_label_space: u16,
    peer_lsr_id: u32,
    peer_label_space: u16,
    keepalive_time: u16,
    max_pdu_len: u16,
) -> lr_ldp_session_t {
    guarded(
        || {
            let local_id = LdpId::new(local_lsr_id.to_be_bytes(), local_label_space);
            let peer_id = LdpId::new(peer_lsr_id.to_be_bytes(), peer_label_space);
            let cfg = SessionConfig {
                local_id,
                role: SessionRole::Active,
                peer: Some(peer_id),
                keepalive_time: if keepalive_time == 0 {
                    180
                } else {
                    keepalive_time
                },
                max_pdu_len: if max_pdu_len == 0 { 4096 } else { max_pdu_len },
                advertisement: AdvertisementMode::DownstreamUnsolicited,
                supports_downstream_unsolicited: true,
                supports_downstream_on_demand: false,
                loop_detection: false,
                path_vector_limit: 0,
                graceful_restart: None,
            };
            box_session(LdpSession::new(cfg))
        },
        std::ptr::null_mut(),
    )
}

/// Drop a boxed LdpSession. Safe to call with NULL.
///
/// # Safety
/// `r` must have been produced by `lr_ldp_session_new` and not
/// already freed.
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_free(r: lr_ldp_session_t) {
    guarded(
        || unsafe {
            drop(unbox_session(r));
        },
        (),
    )
}

/// Read the current FSM state. Returns 0 on a NULL handle.
///
/// # Safety
/// `r` must be a valid LdpSession handle.
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_state(r: lr_ldp_session_t) -> i32 {
    guarded(
        || unsafe {
            borrow_session(r)
                .map(|s| session_state_to_i32(s.session.state()))
                .unwrap_or(0)
        },
        0,
    )
}

/// 1 when the session is in Operational state (RFC 5036 section 2.5.4 -
/// the FSM has completed the Initialization negotiation and is
/// ready to exchange label mappings). Returns 0 on a NULL handle.
///
/// # Safety
/// See [`lr_ldp_session_state`].
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_is_operational(r: lr_ldp_session_t) -> u8 {
    guarded(
        || unsafe {
            borrow_session(r)
                .map(|s| s.session.is_operational() as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// Drive the FSM with the `start` event (RFC 5036 section 2.5.4 - emits the
/// Initialization message and transitions to OpenSent). `now_ms`
/// is the wall-clock millisecond timestamp.
///
/// # Safety
/// `r` must be a valid LdpSession handle.
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_start(r: lr_ldp_session_t, now_ms: u64) -> i32 {
    guarded(
        || unsafe {
            let Some(s) = borrow_session_mut(r) else {
                return LR_ERR_NULL;
            };
            let events = s.session.start(Instant(now_ms));
            s.events.extend(events);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Drain the session's outbound PDU buffer. Returns 0 on success and
/// writes a freshly-allocated `lr_bytes_t` to `*out`. The caller
/// frees it via `lr_bytes_free`.
///
/// Each drained message is wrapped in a single-message LDP PDU (the
/// smallest unit an LDP peer can decode) sized to the session's
/// negotiated Max PDU Length - the RFC 5036 section 3.5.3 default of 4096
/// before negotiation completes. A message that does not fit fails
/// the whole call with the codec error (`LR_ERR_CODEC`, -5) and a
/// diagnostic in `lr_last_error`: the peer would reject an oversized
/// PDU with a fatal Notification (section 3.5.3), so the bytes are withheld
/// rather than silently dropped the way a fixed undersized buffer
/// silently dropped them.
///
/// # Safety
/// `r` must be a valid LdpSession handle. `out` must point to
/// writable memory.
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_drain_outgoing(
    r: lr_ldp_session_t,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(s) = borrow_session_mut(r) else {
                return LR_ERR_NULL;
            };
            let messages = s.session.drain_outgoing();
            // The PDU length field counts the octets after the
            // 4-byte version+length header (the 6-byte LDP identifier
            // plus the messages, section 3.2), so a whole PDU occupies at
            // most 4 + max_pdu_len bytes.
            let effective_max_pdu = s
                .session
                .negotiated()
                .map(|n| n.max_pdu_len)
                .unwrap_or(lr_ldp::pdu::DEFAULT_MAX_PDU_LEN);
            let mut buf = vec![0u8; 4 + effective_max_pdu as usize];
            // Encode each LdpMessage via the LdpCodec - wrap each in
            // a single-message LdpPDU (the smallest unit an LDP peer
            // can decode) and concatenate the resulting bytes. An
            // embedder that wants per-message granularity can use the
            // existing lr_ldp_decode reader to walk the PDU stream.
            // The PDU header's sender is *this* session's LDP-ID
            // (RFC 5036 section 3.1) - the engine's own egress uses
            // cfg.local_id; the previous peer()-based value put the
            // peer's identifier on the wire.
            let codec = LdpCodec;
            let sender = s.session.local_id();
            let mut bytes = Vec::new();
            for msg in messages {
                let pdu = LdpPdu {
                    defects: Vec::new(),
                    version: LDP_VERSION,
                    sender,
                    messages: vec![msg],
                };
                let mut wb = WriteBuf::new(&mut buf);
                match codec.encode(&pdu, &mut wb) {
                    Ok(n) => bytes.extend_from_slice(&wb.written()[..n]),
                    Err(e) => {
                        set_last_error(format!("ldp session drain: PDU encode failed: {e:?}"));
                        return LrError::Codec as i32;
                    }
                }
            }
            unsafe { *out = lr_bytes_t::from_vec(bytes) }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Read the peer's LDP identifier (RFC 5036 section 2.2.2 - the 6-byte
/// LDP identifier the peer advertised in its Initialization
/// message). Returns 0 on success and writes the id to `*out`; returns
/// 1 when no peer has been established yet (the session is still in
/// NonExistent / OpenSent); returns `LR_ERR_NULL` (-1) on a NULL
/// handle / null out pointer.
///
/// # Safety
/// `r` must be a valid LdpSession handle. `out` must point to a
/// writable `lr_ldp_id_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_peer(
    r: lr_ldp_session_t,
    out: *mut crate::ldp::lr_ldp_id_t,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(s) = borrow_session(r) else {
                return LR_ERR_NULL;
            };
            match s.session.peer() {
                Some(id) => {
                    unsafe { *out = crate::ldp::lr_ldp_id_t::from(id) };
                    0
                }
                None => 1,
            }
        },
        LR_ERR_PANIC,
    )
}

/// Read the negotiated session parameters (RFC 5036 section 3.5.3 - the
/// KeepAlive time, Max PDU Length and other parameters the two
/// speakers agreed on during the Initialization exchange). Returns 0
/// on success and writes the parameters to `*out_keepalive` and
/// `*out_max_pdu_len`; returns 1 when no parameters have been
/// negotiated yet (the session is still in NonExistent / OpenSent /
/// OpenRec); returns `LR_ERR_NULL` (-1) on a NULL handle / null out
/// pointer.
///
/// # Safety
/// `r` must be a valid LdpSession handle. `out_keepalive` and
/// `out_max_pdu_len` must point to writable `uint16_t` values.
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_negotiated(
    r: lr_ldp_session_t,
    out_keepalive: *mut u16,
    out_max_pdu_len: *mut u16,
) -> i32 {
    guarded(
        || unsafe {
            if out_keepalive.is_null() || out_max_pdu_len.is_null() {
                return LR_ERR_NULL;
            }
            let Some(s) = borrow_session(r) else {
                return LR_ERR_NULL;
            };
            match s.session.negotiated() {
                Some(p) => {
                    unsafe {
                        *out_keepalive = p.keepalive_time;
                        *out_max_pdu_len = p.max_pdu_len;
                    }
                    0
                }
                None => 1,
            }
        },
        LR_ERR_PANIC,
    )
}

/// Drive the FSM with a tick event (RFC 5036 section 3.5.1.2 - the
/// KeepAlive timer fires; the session emits a KeepAlive message or
/// transitions to NonExistent on timeout). `now_ms` is the wall-clock
/// millisecond timestamp. Returns 0 on success; the outbound PDU
/// buffer is drained separately via [`lr_ldp_session_drain_outgoing`].
///
/// # Safety
/// `r` must be a valid LdpSession handle.
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_tick(r: lr_ldp_session_t, now_ms: u64) -> i32 {
    guarded(
        || unsafe {
            let Some(s) = borrow_session_mut(r) else {
                return LR_ERR_NULL;
            };
            let events = s.session.tick(Instant(now_ms));
            s.events.extend(events);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Drive the FSM with a transport-closed event (RFC 5036 section 2.5.4 -
/// the TCP connection was lost). The session transitions to
/// NonExistent; subsequent drain_outgoing / state calls reflect the
/// new state. Returns 0 on success.
///
/// # Safety
/// `r` must be a valid LdpSession handle.
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_transport_closed(r: lr_ldp_session_t) -> i32 {
    guarded(
        || unsafe {
            let Some(s) = borrow_session_mut(r) else {
                return LR_ERR_NULL;
            };
            let mut events = Vec::new();
            s.session.transport_closed(&mut events);
            s.events.extend(events);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Drive the FSM with a shutdown event (RFC 5036 section 3.5.7 - the local
/// speaker initiates a graceful shutdown by sending a Shutdown
/// Notification). `now_ms` is the wall-clock millisecond timestamp.
/// Returns 0 on success; the outbound PDU buffer is drained separately
/// via [`lr_ldp_session_drain_outgoing`].
///
/// # Safety
/// `r` must be a valid LdpSession handle.
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_shutdown(r: lr_ldp_session_t, now_ms: u64) -> i32 {
    guarded(
        || unsafe {
            let Some(s) = borrow_session_mut(r) else {
                return LR_ERR_NULL;
            };
            let events = s.session.shutdown(Instant(now_ms));
            s.events.extend(events);
            0
        },
        LR_ERR_PANIC,
    )
}

// ---- feed_pdu + send_label_* + enqueue_notification ----

/// Drive the FSM with a received, decoded PDU (RFC 5036 section 2.5.4 -
/// every message the peer sent rides the session's receive path).
/// `now_ms` is the wall-clock millisecond timestamp. The `pdu`
/// handle is borrowed, not consumed: the caller keeps ownership and
/// frees it via `lr_ldp_pdu_free` when done. Returns 0 on success;
/// the outbound PDU buffer is drained separately via
/// [`lr_ldp_session_drain_outgoing`].
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_feed_pdu(
    r: lr_ldp_session_t,
    pdu: crate::ldp::lr_ldp_pdu_t,
    now_ms: u64,
) -> i32 {
    guarded(
        || unsafe {
            let Some(s) = borrow_session_mut(r) else {
                return LR_ERR_NULL;
            };
            let Some(p) = crate::ldp::borrow_pdu(pdu) else {
                return LR_ERR_NULL;
            };
            let events = s.session.feed_pdu(p, Instant(now_ms));
            s.events.extend(events);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Queue a Label Mapping message (RFC 5036 section 3.4.1). The `fec` and
/// `label` handles are borrowed, not consumed: the caller keeps
/// ownership and frees them via `lr_ldp_fec_free` /
/// `lr_ldp_label_free` when done. Returns 0 on success; the outbound
/// PDU buffer is drained separately via
/// [`lr_ldp_session_drain_outgoing`].
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_send_label_mapping(
    r: lr_ldp_session_t,
    message_id: u32,
    fec: crate::ldp_tlv::lr_ldp_fec_t,
    label: crate::ldp_tlv::lr_ldp_label_t,
) -> i32 {
    guarded(
        || unsafe {
            let Some(s) = borrow_session_mut(r) else {
                return LR_ERR_NULL;
            };
            let Some(f) = crate::ldp_tlv::borrow_fec(fec) else {
                return LR_ERR_NULL;
            };
            let Some(l) = crate::ldp_tlv::borrow_label(label) else {
                return LR_ERR_NULL;
            };
            s.session
                .send_label_mapping(lr_ldp::message::LabelMappingMsg {
                    message_id,
                    fec: f.clone(),
                    label: *l,
                    hop_count: None,
                    path_vector: None,
                    request_message_id: None,
                    unknown_tlvs: Vec::new(),
                });
            0
        },
        LR_ERR_PANIC,
    )
}

/// Queue a Label Withdraw message (RFC 5036 section 3.4.2). A NULL `label`
/// withdraws every label for the FEC. The `fec` and `label` handles
/// are borrowed, not consumed: the caller keeps ownership and frees
/// them via `lr_ldp_fec_free` / `lr_ldp_label_free` when done.
/// Returns 0 on success; the outbound PDU buffer is drained
/// separately via [`lr_ldp_session_drain_outgoing`].
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_send_label_withdraw(
    r: lr_ldp_session_t,
    message_id: u32,
    fec: crate::ldp_tlv::lr_ldp_fec_t,
    label: crate::ldp_tlv::lr_ldp_label_t,
) -> i32 {
    guarded(
        || unsafe {
            let Some(s) = borrow_session_mut(r) else {
                return LR_ERR_NULL;
            };
            let Some(f) = crate::ldp_tlv::borrow_fec(fec) else {
                return LR_ERR_NULL;
            };
            let label_opt = if label.is_null() {
                None
            } else {
                let Some(l) = crate::ldp_tlv::borrow_label(label) else {
                    return LR_ERR_NULL;
                };
                Some(*l)
            };
            s.session
                .send_label_withdraw(lr_ldp::message::LabelWithdrawMsg {
                    message_id,
                    fec: f.clone(),
                    label: label_opt,
                    unknown_tlvs: Vec::new(),
                });
            0
        },
        LR_ERR_PANIC,
    )
}

/// Queue a Label Request message (RFC 5036 section 3.4.3). The `fec` handle
/// is borrowed, not consumed: the caller keeps ownership and frees it
/// via `lr_ldp_fec_free` when done. Returns 0 on success; the outbound
/// PDU buffer is drained separately via
/// [`lr_ldp_session_drain_outgoing`].
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_send_label_request(
    r: lr_ldp_session_t,
    message_id: u32,
    fec: crate::ldp_tlv::lr_ldp_fec_t,
) -> i32 {
    guarded(
        || unsafe {
            let Some(s) = borrow_session_mut(r) else {
                return LR_ERR_NULL;
            };
            let Some(f) = crate::ldp_tlv::borrow_fec(fec) else {
                return LR_ERR_NULL;
            };
            s.session
                .send_label_request(lr_ldp::message::LabelRequestMsg {
                    message_id,
                    fec: f.clone(),
                    hop_count: None,
                    path_vector: None,
                    unknown_tlvs: Vec::new(),
                });
            0
        },
        LR_ERR_PANIC,
    )
}

/// Queue a Label Release message (RFC 5036 section 3.4.4). A NULL `label`
/// releases every label for the FEC; a zero `status_code` omits
/// the Status TLV. The `fec` and `label` handles are borrowed, not
/// consumed: the caller keeps ownership and frees them via
/// `lr_ldp_fec_free` / `lr_ldp_label_free` when done. Returns 0 on
/// success; the outbound PDU buffer is drained separately via
/// [`lr_ldp_session_drain_outgoing`].
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_send_label_release(
    r: lr_ldp_session_t,
    message_id: u32,
    fec: crate::ldp_tlv::lr_ldp_fec_t,
    label: crate::ldp_tlv::lr_ldp_label_t,
    status_code: u32,
) -> i32 {
    guarded(
        || unsafe {
            let Some(s) = borrow_session_mut(r) else {
                return LR_ERR_NULL;
            };
            let Some(f) = crate::ldp_tlv::borrow_fec(fec) else {
                return LR_ERR_NULL;
            };
            let label_opt = if label.is_null() {
                None
            } else {
                let Some(l) = crate::ldp_tlv::borrow_label(label) else {
                    return LR_ERR_NULL;
                };
                Some(*l)
            };
            let status_opt = if status_code == 0 {
                None
            } else {
                Some(lr_ldp::tlv::Status {
                    code: lr_ldp::tlv::StatusCode(status_code),
                    message_id: 0,
                    message_type: 0,
                })
            };
            s.session
                .send_label_release(lr_ldp::message::LabelReleaseMsg {
                    message_id,
                    fec: f.clone(),
                    label: label_opt,
                    status: status_opt,
                    unknown_tlvs: Vec::new(),
                });
            0
        },
        LR_ERR_PANIC,
    )
}

#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_send_address_message(
    r: lr_ldp_session_t,
    addrs: *const u8,
    count: usize,
    is_ipv6: u8,
) -> i32 {
    guarded(
        || unsafe {
            let Some(s) = borrow_session_mut(r) else {
                return LR_ERR_NULL;
            };
            if addrs.is_null() && count != 0 {
                return LR_ERR_NULL;
            }
            let entry_len = if is_ipv6 != 0 { 16 } else { 4 };
            // A count whose byte length overflows `usize` cannot name
            // a readable buffer - reject with the typed error rather
            // than letting the slice arithmetic below panic (the
            // catch_unwind barrier would surface it as a generic
            // LR_ERR_PANIC instead of a typed rejection).
            let Some(total) = count.checked_mul(entry_len) else {
                set_last_error("address count overflows the address buffer length".into());
                return LrError::Other as i32;
            };
            let slice = if total == 0 {
                &[][..]
            } else {
                unsafe { std::slice::from_raw_parts(addrs, total) }
            };
            let mut addresses = Vec::with_capacity(count);
            for i in 0..count {
                let off = i * entry_len;
                if is_ipv6 != 0 {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(&slice[off..off + 16]);
                    addresses.push(lr_core::addr::IpAddr::V6(a));
                } else {
                    let mut a = [0u8; 4];
                    a.copy_from_slice(&slice[off..off + 4]);
                    addresses.push(lr_core::addr::IpAddr::V4(a));
                }
            }
            s.session
                .send_address_message(lr_ldp::tlv::AddressList { addresses });
            0
        },
        LR_ERR_PANIC,
    )
}

#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_enqueue_notification(
    r: lr_ldp_session_t,
    status_code: u32,
    msg_id: u32,
    msg_type: u16,
) -> i32 {
    guarded(
        || unsafe {
            let Some(s) = borrow_session_mut(r) else {
                return LR_ERR_NULL;
            };
            s.session.enqueue_notification(lr_ldp::tlv::Status {
                code: lr_ldp::tlv::StatusCode(status_code),
                message_id: msg_id,
                message_type: msg_type,
            });
            0
        },
        LR_ERR_PANIC,
    )
}

// ---- Session events ----

/// Session event kinds. Mirrors `lr_ldp::session::SessionEvent`.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum lr_ldp_session_event_kind_t {
    /// The session reached Operational (section 2.5.4). Use the
    /// `negotiated_*`, `advertisement`, `loop_detection`,
    /// `peer_path_vector_limit` and `graceful_restart_*` fields.
    SessionUp = 1,
    /// The session went down. Use `session_down_reason` (0 = the
    /// peer's Notification, which also fills `status_code`), 1 =
    /// KeepAlive expired, 2 = the embedder closed the transport,
    /// 3 = protocol error, 4 = parameter mismatch, 5 = local
    /// shutdown.
    SessionDown = 2,
    /// A Notification arrived in the Operational state. Use
    /// `status_code`, `status_message_id`, `status_message_type`
    /// and `status_is_fatal`.
    NotificationReceived = 3,
    /// The peer advertised interface addresses. Use `addresses`
    /// (entries of `(is_ipv6 u8, 16 bytes addr)`) and
    /// `address_count`.
    AddressReceived = 4,
    /// The peer withdrew interface addresses. Same fields as
    /// AddressReceived.
    AddressWithdrawReceived = 5,
    /// A Label Mapping arrived (section 3.5.7). Use `message_id`, `fec`,
    /// `label`, the optional `request_message_id_present` /
    /// `request_message_id` (an answer to our Label Request), and
    /// the optional `hop_count` / `path_vector` loop-detection
    /// fields.
    LabelMappingReceived = 6,
    /// A Label Request arrived (section 3.5.8). Use `message_id`, `fec`
    /// and the optional `hop_count` / `path_vector` fields.
    LabelRequestReceived = 7,
    /// A Label Withdraw arrived (section 3.5.10). Use `message_id`, `fec`
    /// and the optional `label` / `label_present` (absent = all
    /// labels bound to the FEC).
    LabelWithdrawReceived = 8,
    /// A Label Release arrived (section 3.5.11). Use `message_id`, `fec`,
    /// the optional `label` / `label_present`, and the optional
    /// Status fields (a Loop Detected release carries
    /// `status_code`).
    LabelReleaseReceived = 9,
    /// A Label Abort Request arrived (section 3.5.9). Use `message_id`,
    /// `fec` and `request_message_id` (the aborted request).
    LabelAbortReceived = 10,
    /// An unrecognized message arrived. Use `u_bit` (1 = the peer
    /// cannot handle a Notification for it), `msg_type` and
    /// `message_id`.
    UnknownMessage = 11,
}

/// One serialized session event. Only the fields meaningful for
/// `kind` are populated; the rest are zero. The variable-length
/// lists are `lr_bytes_t`-owned buffers the caller frees with
/// `lr_bytes_free`:
///
/// - `addresses` (AddressReceived / AddressWithdrawReceived):
///   entries of `(is_ipv6 u8, 16 bytes addr)`.
/// - `fec` (every Label*Received): entries of `(element u8`
///   `[1 = wildcard, 2 = prefix]`, `is_ipv6 u8`, `prefix_len u8`,
///   `16 bytes addr`)`.
/// - `path_vector` (LabelMappingReceived / LabelRequestReceived):
///   the traversed LSR ids, 4 bytes big-endian each.
#[repr(C)]
pub struct lr_ldp_session_event_t {
    /// One of the `lr_ldp_session_event_kind_t` constants.
    pub kind: i32,
    /// Negotiated KeepAlive time in seconds (SessionUp).
    pub negotiated_keepalive_time: u16,
    /// Negotiated maximum PDU length (SessionUp).
    pub negotiated_max_pdu_len: u16,
    /// Advertisement mode (SessionUp): 1 = Downstream Unsolicited,
    /// 2 = Downstream On Demand.
    pub advertisement: i32,
    /// 1 when loop detection was negotiated (SessionUp).
    pub loop_detection: u8,
    /// The peer's path-vector limit (SessionUp; 0 = none offered).
    pub peer_path_vector_limit: u8,
    /// 1 when the peer's Initialization carried an FT Session TLV
    /// (SessionUp); the following two fields then hold it.
    pub graceful_restart_present: u8,
    /// FT Reconnect Timeout in milliseconds (SessionUp,
    /// RFC 3478 section 2).
    pub graceful_restart_reconnect_ms: u32,
    /// FT Recovery Time in milliseconds (SessionUp, RFC 3478 section 2).
    pub graceful_restart_recovery_ms: u32,
    /// Why the session went down (SessionDown) - see the
    /// `lr_ldp_session_event_kind_t::SessionDown` documentation.
    pub session_down_reason: i32,
    /// Status code (SessionDown with reason 0, NotificationReceived,
    /// LabelReleaseReceived with `status_present`).
    pub status_code: u32,
    /// Message ID of the message the Status reports (0 = none).
    pub status_message_id: u32,
    /// Message type of the message the Status reports (0 = none).
    pub status_message_type: u16,
    /// 1 when the status code's E bit is set (NotificationReceived).
    pub status_is_fatal: u8,
    /// 1 when LabelReleaseReceived carries a Status TLV.
    pub status_present: u8,
    /// Number of entries in `addresses`.
    pub address_count: u32,
    /// Address list - see the struct documentation.
    pub addresses: lr_bytes_t,
    /// Message ID of the Label* message.
    pub message_id: u32,
    /// The Label Request being answered (LabelMappingReceived with
    /// `request_message_id_present`, LabelAbortReceived).
    pub request_message_id: u32,
    /// 1 when `request_message_id` is populated.
    pub request_message_id_present: u8,
    /// Label value (LabelMappingReceived always; LabelWithdraw /
    /// LabelRelease when `label_present` is 1).
    pub label: u32,
    /// 1 when `label` is populated.
    pub label_present: u8,
    /// Hop count (LabelMappingReceived / LabelRequestReceived when
    /// `hop_count_present` is 1).
    pub hop_count: u32,
    /// 1 when `hop_count` is populated.
    pub hop_count_present: u8,
    /// Number of LSR ids in `path_vector`.
    pub path_vector_count: u32,
    /// Path vector - see the struct documentation.
    pub path_vector: lr_bytes_t,
    /// Number of entries in `fec`.
    pub fec_count: u32,
    /// FEC element list - see the struct documentation.
    pub fec: lr_bytes_t,
    /// 1 when the unrecognized message set the U bit
    /// (UnknownMessage).
    pub u_bit: u8,
    /// The unrecognized message's type code (UnknownMessage).
    pub msg_type: u16,
}

impl Default for lr_ldp_session_event_t {
    fn default() -> Self {
        Self {
            kind: 0,
            negotiated_keepalive_time: 0,
            negotiated_max_pdu_len: 0,
            advertisement: 0,
            loop_detection: 0,
            peer_path_vector_limit: 0,
            graceful_restart_present: 0,
            graceful_restart_reconnect_ms: 0,
            graceful_restart_recovery_ms: 0,
            session_down_reason: 0,
            status_code: 0,
            status_message_id: 0,
            status_message_type: 0,
            status_is_fatal: 0,
            status_present: 0,
            address_count: 0,
            addresses: lr_bytes_t {
                ptr: std::ptr::null_mut(),
                len: 0,
                cap: 0,
            },
            message_id: 0,
            request_message_id: 0,
            request_message_id_present: 0,
            label: 0,
            label_present: 0,
            hop_count: 0,
            hop_count_present: 0,
            path_vector_count: 0,
            path_vector: lr_bytes_t {
                ptr: std::ptr::null_mut(),
                len: 0,
                cap: 0,
            },
            fec_count: 0,
            fec: lr_bytes_t {
                ptr: std::ptr::null_mut(),
                len: 0,
                cap: 0,
            },
            u_bit: 0,
            msg_type: 0,
        }
    }
}

/// Address list encoding shared with the engine event surface:
/// `(is_ipv6 u8, 16 bytes addr)` per entry.
fn write_address_list(out: &mut lr_ldp_session_event_t, addresses: &[IpAddr]) {
    let mut bytes = Vec::with_capacity(addresses.len() * 17);
    for a in addresses {
        match a {
            IpAddr::V4(b) => {
                bytes.push(0);
                bytes.extend_from_slice(b);
                bytes.extend_from_slice(&[0u8; 12]);
            }
            IpAddr::V6(b) => {
                bytes.push(1);
                bytes.extend_from_slice(b);
            }
        }
    }
    out.address_count = addresses.len() as u32;
    out.addresses = lr_bytes_t::from_vec(bytes);
}

/// FEC element encoding: `(element u8, is_ipv6 u8, prefix_len u8,
/// 16 bytes addr)` per entry (element 1 = wildcard, 2 = prefix).
fn write_fec(out: &mut lr_ldp_session_event_t, fec: &lr_ldp::tlv::Fec) {
    let mut bytes = Vec::with_capacity(fec.elements.len() * 19);
    for el in &fec.elements {
        match el {
            lr_ldp::tlv::FecElement::Wildcard => {
                bytes.push(1);
                bytes.extend_from_slice(&[0u8; 18]);
            }
            lr_ldp::tlv::FecElement::Prefix(p) => {
                bytes.push(2);
                match p.addr {
                    IpAddr::V4(v4) => {
                        bytes.push(0);
                        bytes.push(p.prefix_len);
                        bytes.extend_from_slice(&v4);
                        bytes.extend_from_slice(&[0u8; 12]);
                    }
                    IpAddr::V6(v6) => {
                        bytes.push(1);
                        bytes.push(p.prefix_len);
                        bytes.extend_from_slice(&v6);
                    }
                }
            }
        }
    }
    out.fec_count = fec.elements.len() as u32;
    out.fec = lr_bytes_t::from_vec(bytes);
}

fn write_status(out: &mut lr_ldp_session_event_t, status: &lr_ldp::tlv::Status) {
    out.status_code = status.code.0;
    out.status_message_id = status.message_id;
    out.status_message_type = status.message_type;
    out.status_is_fatal = if status.code.is_fatal() { 1 } else { 0 };
    out.status_present = 1;
}

fn write_negotiated_params(
    out: &mut lr_ldp_session_event_t,
    p: &lr_ldp::session::NegotiatedParams,
) {
    out.negotiated_keepalive_time = p.keepalive_time;
    out.negotiated_max_pdu_len = p.max_pdu_len;
    out.advertisement = match p.advertisement {
        AdvertisementMode::DownstreamUnsolicited => 1,
        AdvertisementMode::DownstreamOnDemand => 2,
    };
    out.loop_detection = u8::from(p.loop_detection);
    out.peer_path_vector_limit = p.peer_path_vector_limit;
    if let Some(ft) = p.peer_graceful_restart {
        out.graceful_restart_present = 1;
        out.graceful_restart_reconnect_ms = ft.reconnect_ms;
        out.graceful_restart_recovery_ms = ft.recovery_ms;
    }
}

fn session_event_to_c(ev: SessionEvent) -> lr_ldp_session_event_t {
    use lr_ldp::message::{
        LabelAbortMsg, LabelMappingMsg, LabelReleaseMsg, LabelRequestMsg, LabelWithdrawMsg,
    };
    let mut out = lr_ldp_session_event_t::default();
    match ev {
        SessionEvent::SessionUp(p) => {
            out.kind = lr_ldp_session_event_kind_t::SessionUp as i32;
            write_negotiated_params(&mut out, &p);
        }
        SessionEvent::SessionDown(reason) => {
            out.kind = lr_ldp_session_event_kind_t::SessionDown as i32;
            out.session_down_reason = match reason {
                SessionDownReason::PeerNotification(code) => {
                    out.status_code = code.0;
                    0
                }
                SessionDownReason::KeepAliveExpired => 1,
                SessionDownReason::TransportClosed => 2,
                SessionDownReason::ProtocolError => 3,
                SessionDownReason::ParameterMismatch => 4,
                SessionDownReason::LocalShutdown => 5,
            };
        }
        SessionEvent::NotificationReceived(status) => {
            out.kind = lr_ldp_session_event_kind_t::NotificationReceived as i32;
            write_status(&mut out, &status);
        }
        SessionEvent::AddressReceived(list) => {
            out.kind = lr_ldp_session_event_kind_t::AddressReceived as i32;
            write_address_list(&mut out, &list.addresses);
        }
        SessionEvent::AddressWithdrawReceived(list) => {
            out.kind = lr_ldp_session_event_kind_t::AddressWithdrawReceived as i32;
            write_address_list(&mut out, &list.addresses);
        }
        SessionEvent::LabelMappingReceived(m) => {
            let LabelMappingMsg {
                message_id,
                fec,
                label,
                hop_count,
                path_vector,
                request_message_id,
                ..
            } = m;
            out.kind = lr_ldp_session_event_kind_t::LabelMappingReceived as i32;
            out.message_id = message_id;
            write_fec(&mut out, &fec);
            out.label = label.0;
            out.label_present = 1;
            if let Some(hc) = hop_count {
                out.hop_count = u32::from(hc.0);
                out.hop_count_present = 1;
            }
            if let Some(pv) = path_vector {
                out.path_vector_count = pv.0.len() as u32;
                let mut bytes = Vec::with_capacity(pv.0.len() * 4);
                for lsr in pv.0 {
                    bytes.extend_from_slice(&lsr.to_be_bytes());
                }
                out.path_vector = lr_bytes_t::from_vec(bytes);
            }
            if let Some(req) = request_message_id {
                out.request_message_id = req.0;
                out.request_message_id_present = 1;
            }
        }
        SessionEvent::LabelRequestReceived(m) => {
            let LabelRequestMsg {
                message_id,
                fec,
                hop_count,
                path_vector,
                ..
            } = m;
            out.kind = lr_ldp_session_event_kind_t::LabelRequestReceived as i32;
            out.message_id = message_id;
            write_fec(&mut out, &fec);
            if let Some(hc) = hop_count {
                out.hop_count = u32::from(hc.0);
                out.hop_count_present = 1;
            }
            if let Some(pv) = path_vector {
                out.path_vector_count = pv.0.len() as u32;
                let mut bytes = Vec::with_capacity(pv.0.len() * 4);
                for lsr in pv.0 {
                    bytes.extend_from_slice(&lsr.to_be_bytes());
                }
                out.path_vector = lr_bytes_t::from_vec(bytes);
            }
        }
        SessionEvent::LabelWithdrawReceived(m) => {
            let LabelWithdrawMsg {
                message_id,
                fec,
                label,
                ..
            } = m;
            out.kind = lr_ldp_session_event_kind_t::LabelWithdrawReceived as i32;
            out.message_id = message_id;
            write_fec(&mut out, &fec);
            if let Some(l) = label {
                out.label = l.0;
                out.label_present = 1;
            }
        }
        SessionEvent::LabelReleaseReceived(m) => {
            let LabelReleaseMsg {
                message_id,
                fec,
                label,
                status,
                ..
            } = m;
            out.kind = lr_ldp_session_event_kind_t::LabelReleaseReceived as i32;
            out.message_id = message_id;
            write_fec(&mut out, &fec);
            if let Some(l) = label {
                out.label = l.0;
                out.label_present = 1;
            }
            if let Some(s) = status {
                write_status(&mut out, &s);
            }
        }
        SessionEvent::LabelAbortReceived(m) => {
            let LabelAbortMsg {
                message_id,
                fec,
                request_message_id,
                ..
            } = m;
            out.kind = lr_ldp_session_event_kind_t::LabelAbortReceived as i32;
            out.message_id = message_id;
            write_fec(&mut out, &fec);
            out.request_message_id = request_message_id.0;
            out.request_message_id_present = 1;
        }
        SessionEvent::UnknownMessage(raw) => {
            out.kind = lr_ldp_session_event_kind_t::UnknownMessage as i32;
            out.u_bit = u8::from(raw.u_bit);
            out.msg_type = raw.msg_type;
            out.message_id = raw.message_id;
        }
    }
    out
}

/// Drain the buffered session events into `out` (an array of `cap`
/// `lr_ldp_session_event_t`). Returns the number written; events
/// that do not fit stay queued at the front, in order, so polling
/// with a small buffer delivers every event exactly once and
/// nothing is lost. The variable-length buffers inside each event
/// (`addresses`, `fec`, `path_vector`) are owned by the caller and
/// freed with `lr_bytes_free`. Returns 0 for a NULL handle or a
/// NULL/empty `out`.
///
/// # Safety
/// `out` must point to `cap` writable `lr_ldp_session_event_t`
/// structs, and `r` must be a valid LdpSession handle.
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_session_take_events(
    r: lr_ldp_session_t,
    out: *mut lr_ldp_session_event_t,
    cap: usize,
) -> usize {
    guarded(
        || unsafe {
            let Some(s) = borrow_session_mut(r) else {
                return 0;
            };
            if out.is_null() || cap == 0 {
                return 0;
            }
            // Drain only what fits the caller's buffer; the rest
            // stays queued at the front, in order (the engine
            // surface takes the same contract).
            let n = s.events.len().min(cap);
            let mut written = 0usize;
            while written < n {
                let ev = s.events.pop_front();
                match ev {
                    Some(ev) => {
                        let c_event = session_event_to_c(ev);
                        unsafe {
                            *out.add(written) = c_event;
                        }
                        written += 1;
                    }
                    None => break,
                }
            }
            written
        },
        0,
    )
}

// ---- Transport-address comparison (RFC 5036 section 2.5.2) ----
//
// The section 2.5.2 establishment decisions are pure functions of the two
// transport addresses; they ride the session surface because that is
// where an embedder consults them (before opening the TCP
// connection).

/// Compare two transport addresses per RFC 5036 section 2.5.2. Returns:
/// - `-1` when `a < b`
/// - `0` when `a == b`
/// - `1` when `a > b`
/// - `-2` (`LR_ERR_OTHER`) when the addresses are in different
///   families (incomparable - no session can be established).
///
/// # Safety
/// `a` must point to 4 (v4) or 16 (v6) readable bytes; `b` likewise.
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_compare_transport_addrs(
    a_is_v6: u8,
    a: *const u8,
    b_is_v6: u8,
    b: *const u8,
) -> i32 {
    guarded(
        || unsafe {
            if a.is_null() || b.is_null() {
                return LR_ERR_NULL;
            }
            let addr_a = if a_is_v6 != 0 {
                let bytes = unsafe { core::slice::from_raw_parts(a, 16) };
                let mut arr = [0u8; 16];
                arr.copy_from_slice(bytes);
                IpAddr::V6(arr)
            } else {
                let bytes = unsafe { core::slice::from_raw_parts(a, 4) };
                let mut arr = [0u8; 4];
                arr.copy_from_slice(bytes);
                IpAddr::V4(arr)
            };
            let addr_b = if b_is_v6 != 0 {
                let bytes = unsafe { core::slice::from_raw_parts(b, 16) };
                let mut arr = [0u8; 16];
                arr.copy_from_slice(bytes);
                IpAddr::V6(arr)
            } else {
                let bytes = unsafe { core::slice::from_raw_parts(b, 4) };
                let mut arr = [0u8; 4];
                arr.copy_from_slice(bytes);
                IpAddr::V4(arr)
            };
            match compare_transport_addrs(&addr_a, &addr_b) {
                Some(core::cmp::Ordering::Less) => -1,
                Some(core::cmp::Ordering::Equal) => 0,
                Some(core::cmp::Ordering::Greater) => 1,
                None => LR_ERR_OTHER,
            }
        },
        LR_ERR_PANIC,
    )
}

/// The section 2.5.2 role decision: the LSR with the higher transport
/// address plays the active role (RFC 5036 section 2.5.2). Returns:
/// - `0` = Active (local > remote)
/// - `1` = Passive (local <= remote)
/// - `-1` = None (different families - no session)
///
/// # Safety
/// See [`lr_ldp_compare_transport_addrs`].
#[no_mangle]
pub unsafe extern "C" fn lr_ldp_role_for(
    local_is_v6: u8,
    local: *const u8,
    remote_is_v6: u8,
    remote: *const u8,
) -> i32 {
    guarded(
        || unsafe {
            if local.is_null() || remote.is_null() {
                return LR_ERR_NULL;
            }
            let addr_local = if local_is_v6 != 0 {
                let bytes = unsafe { core::slice::from_raw_parts(local, 16) };
                let mut arr = [0u8; 16];
                arr.copy_from_slice(bytes);
                IpAddr::V6(arr)
            } else {
                let bytes = unsafe { core::slice::from_raw_parts(local, 4) };
                let mut arr = [0u8; 4];
                arr.copy_from_slice(bytes);
                IpAddr::V4(arr)
            };
            let addr_remote = if remote_is_v6 != 0 {
                let bytes = unsafe { core::slice::from_raw_parts(remote, 16) };
                let mut arr = [0u8; 16];
                arr.copy_from_slice(bytes);
                IpAddr::V6(arr)
            } else {
                let bytes = unsafe { core::slice::from_raw_parts(remote, 4) };
                let mut arr = [0u8; 4];
                arr.copy_from_slice(bytes);
                IpAddr::V4(arr)
            };
            match role_for(&addr_local, &addr_remote) {
                Some(SessionRole::Active) => 0,
                Some(SessionRole::Passive) => 1,
                None => -1,
            }
        },
        LR_ERR_PANIC,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_ldp_session_new_and_state() {
        let s = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);
        assert!(!s.is_null());
        // A fresh session is in NonExistent.
        assert_eq!(
            unsafe { lr_ldp_session_state(s) },
            LR_LDP_SESSION_STATE_NON_EXISTENT,
        );
        assert_eq!(unsafe { lr_ldp_session_is_operational(s) }, 0);

        // Start the session - transitions out of NonExistent.
        let rc = unsafe { lr_ldp_session_start(s, 0) };
        assert_eq!(rc, 0);
        // The state should now be OpenSent (active role sends Init
        // first, then waits for the peer's Init).
        let st = unsafe { lr_ldp_session_state(s) };
        assert!(
            st == LR_LDP_SESSION_STATE_OPEN_SENT || st == LR_LDP_SESSION_STATE_INITIALIZED,
            "state after start = {st} (expected OpenSent or Initialized)"
        );

        unsafe { lr_ldp_session_free(s) };
    }

    #[test]
    fn ffi_ldp_session_handles_null_safely() {
        assert_eq!(unsafe { lr_ldp_session_state(std::ptr::null_mut()) }, 0);
        assert_eq!(
            unsafe { lr_ldp_session_is_operational(std::ptr::null_mut()) },
            0,
        );
        unsafe { lr_ldp_session_free(std::ptr::null_mut()) };
    }

    #[test]
    fn ffi_ldp_session_drain_outgoing_returns_bytes() {
        let s = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);
        // Drain on a fresh session returns empty bytes (no PDU yet).
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_ldp_session_drain_outgoing(s, &raw mut out) };
        assert_eq!(rc, 0);
        assert_eq!(out.len, 0);
        // No buffer was allocated - no free needed.

        // Start the session - drain should now carry the Init PDU.
        let _ = unsafe { lr_ldp_session_start(s, 0) };
        let rc = unsafe { lr_ldp_session_drain_outgoing(s, &raw mut out) };
        assert_eq!(rc, 0);
        if !out.ptr.is_null() {
            unsafe { crate::bytes::lr_bytes_free(&raw mut out) };
        }

        unsafe { lr_ldp_session_free(s) };
    }

    /// RFC 5036 section 3.1: the PDU header's LDP identifier is the sender's
    /// own. `drain_outgoing` used to stamp the *peer's* identifier
    /// there, making every PDU it produced invalid on the wire.
    #[test]
    fn ffi_ldp_session_drain_outgoing_pdu_sender_is_local_id() {
        let s = lr_ldp_session_new(0x0a000001, 3, 0x0a000002, 7, 0, 0);
        let _ = unsafe { lr_ldp_session_start(s, 0) };
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_ldp_session_drain_outgoing(s, &raw mut out) };
        assert_eq!(rc, 0);
        assert!(out.len >= 10, "at least one PDU header came back");
        let bytes = unsafe { std::slice::from_raw_parts(out.ptr, out.len) };
        // PDU header: version(2) | PDU length(2) | LDP identifier(6).
        assert_eq!(&bytes[..2], &[0, 1], "version 1");
        assert_eq!(
            &bytes[4..10],
            &[10, 0, 0, 1, 0, 3],
            "the PDU sender is the local LDP-ID (10.0.0.1:3), not the peer's"
        );
        unsafe { crate::bytes::lr_bytes_free(&raw mut out) };
        unsafe { lr_ldp_session_free(s) };
    }

    /// RFC 5036 section 3.5.3: the peer rejects a PDU above the negotiated
    /// Max PDU Length with a fatal Notification. A drain carrying a
    /// message that does not fit must fail the call with the codec
    /// error instead of silently withholding the message the way the
    /// fixed 4096-byte buffer did.
    #[test]
    fn ffi_ldp_session_drain_outgoing_reports_an_oversized_message() {
        let s = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);
        let _ = unsafe { lr_ldp_session_start(s, 0) };
        // One address message larger than the 4096-octet default PDU
        // cap: 1100 addresses x 4 octets + the message and TLV
        // headers.
        let addrs: Vec<u8> = (0..1100u32).flat_map(|i| i.to_be_bytes()).collect();
        let rc = unsafe { lr_ldp_session_send_address_message(s, addrs.as_ptr(), 1100, 0) };
        assert_eq!(rc, 0);
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_ldp_session_drain_outgoing(s, &raw mut out) };
        assert_eq!(
            rc,
            LrError::Codec as i32,
            "an oversized PDU fails the drain, it is not silently dropped"
        );
        assert!(out.ptr.is_null(), "the error path does not write *out");
        unsafe { lr_ldp_session_free(s) };
    }

    #[test]
    fn ffi_ldp_session_peer_returns_1_on_fresh_session() {
        let s = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);
        let mut id = crate::ldp::lr_ldp_id_t::default();
        let rc = unsafe { lr_ldp_session_peer(s, &raw mut id) };
        assert_eq!(rc, 1, "fresh session has no peer yet");
        unsafe { lr_ldp_session_free(s) };
    }

    #[test]
    fn ffi_ldp_session_negotiated_returns_1_on_fresh_session() {
        let s = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);
        let mut keepalive: u16 = 0;
        let mut max_pdu: u16 = 0;
        let rc = unsafe { lr_ldp_session_negotiated(s, &raw mut keepalive, &raw mut max_pdu) };
        assert_eq!(rc, 1, "fresh session has no negotiated params yet");
        unsafe { lr_ldp_session_free(s) };
    }

    /// The feed/send entry points borrow the `pdu` / `fec` / `label`
    /// handles: the caller keeps ownership and frees each handle
    /// exactly once. The Go and Python wrappers free on finalization,
    /// so a consuming entry point would double-free every handle it
    /// touched; the borrow contract is what makes that pattern sound.
    #[test]
    fn ffi_session_feed_and_send_entry_points_borrow_their_handles() {
        use lr_core::buf::WriteBuf;
        use lr_core::codec::Encoder;
        use lr_ldp::message::{KeepAliveMsg, LdpCodec, LdpMessage, LdpPdu};
        use lr_ldp::pdu::LdpId;

        let s = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);

        // feed_pdu borrows the pdu handle: the handle stays valid after
        // the call (the reads below), a second feed is sound, and the
        // caller frees the handle exactly once.
        let pdu_val = LdpPdu {
            defects: Vec::new(),
            version: 1,
            sender: LdpId::new([10, 0, 0, 2], 0),
            messages: vec![LdpMessage::KeepAlive(KeepAliveMsg { message_id: 7 })],
        };
        let mut bytes = [0u8; 1024];
        let mut w = WriteBuf::new(&mut bytes);
        let n = LdpCodec.encode(&pdu_val, &mut w).unwrap();
        let mut pdu: crate::ldp::lr_ldp_pdu_t = std::ptr::null_mut();
        let rc = unsafe { crate::ldp::lr_ldp_decode(bytes.as_ptr(), n, &raw mut pdu) };
        assert_eq!(rc, 0);
        let rc = unsafe { lr_ldp_session_feed_pdu(s, pdu, 0) };
        assert_eq!(rc, 0);
        assert_eq!(
            unsafe { crate::ldp::lr_ldp_pdu_version(pdu) },
            1,
            "the pdu handle must stay valid after feed_pdu"
        );
        assert_eq!(unsafe { crate::ldp::lr_ldp_pdu_message_count(pdu) }, 1);
        let rc = unsafe { lr_ldp_session_feed_pdu(s, pdu, 10) };
        assert_eq!(rc, 0);
        unsafe { crate::ldp::lr_ldp_pdu_free(pdu) };

        // send_label_mapping borrows the fec and label handles: both
        // stay valid after the call and the caller frees each once.
        let fec = unsafe {
            crate::ldp_tlv::lr_ldp_fec_new_prefix([10, 0, 0, 1].as_ptr(), std::ptr::null(), 24)
        };
        let label = crate::ldp_tlv::lr_ldp_label_new(1001);
        let rc = unsafe { lr_ldp_session_send_label_mapping(s, 1, fec, label) };
        assert_eq!(rc, 0);
        assert_eq!(
            unsafe { crate::ldp_tlv::lr_ldp_label_value(label) },
            1001,
            "the label handle must stay valid after send_label_mapping"
        );
        unsafe {
            crate::ldp_tlv::lr_ldp_fec_free(fec);
            crate::ldp_tlv::lr_ldp_label_free(label);
        }

        unsafe { lr_ldp_session_free(s) };
    }

    #[test]
    fn ffi_ldp_session_tick_does_not_panic() {
        let s = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);
        // Start + tick - neither should panic.
        let _ = unsafe { lr_ldp_session_start(s, 0) };
        let rc = unsafe { lr_ldp_session_tick(s, 1000) };
        assert_eq!(rc, 0);
        unsafe { lr_ldp_session_free(s) };
    }

    #[test]
    fn ffi_ldp_session_shutdown_transitions_to_nonexistent() {
        let s = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);
        let _ = unsafe { lr_ldp_session_start(s, 0) };
        let rc = unsafe { lr_ldp_session_shutdown(s, 1000) };
        assert_eq!(rc, 0);
        // After shutdown the state should be NonExistent.
        let st = unsafe { lr_ldp_session_state(s) };
        assert_eq!(
            st, LR_LDP_SESSION_STATE_NON_EXISTENT,
            "shutdown transitions to NonExistent (got {st})"
        );
        unsafe { lr_ldp_session_free(s) };
    }

    #[test]
    fn ffi_ldp_session_transport_closed_transitions_to_nonexistent() {
        let s = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);
        let _ = unsafe { lr_ldp_session_start(s, 0) };
        let rc = unsafe { lr_ldp_session_transport_closed(s) };
        assert_eq!(rc, 0);
        let st = unsafe { lr_ldp_session_state(s) };
        assert_eq!(
            st, LR_LDP_SESSION_STATE_NON_EXISTENT,
            "transport_closed transitions to NonExistent (got {st})"
        );
        unsafe { lr_ldp_session_free(s) };
    }

    #[test]
    fn ffi_ldp_session_peer_null_handle_returns_lr_err_null() {
        let mut id = crate::ldp::lr_ldp_id_t::default();
        let rc = unsafe { lr_ldp_session_peer(std::ptr::null_mut(), &raw mut id) };
        assert_eq!(rc, LR_ERR_NULL);
    }

    #[test]
    fn ffi_ldp_session_negotiated_null_handle_returns_lr_err_null() {
        let mut keepalive: u16 = 0;
        let mut max_pdu: u16 = 0;
        let rc = unsafe {
            lr_ldp_session_negotiated(std::ptr::null_mut(), &raw mut keepalive, &raw mut max_pdu)
        };
        assert_eq!(rc, LR_ERR_NULL);
    }

    #[test]
    fn ffi_ldp_session_tick_null_handle_returns_lr_err_null() {
        let rc = unsafe { lr_ldp_session_tick(std::ptr::null_mut(), 0) };
        assert_eq!(rc, LR_ERR_NULL);
    }

    #[test]
    fn ffi_ldp_session_shutdown_null_handle_returns_lr_err_null() {
        let rc = unsafe { lr_ldp_session_shutdown(std::ptr::null_mut(), 0) };
        assert_eq!(rc, LR_ERR_NULL);
    }

    #[test]
    fn ffi_ldp_session_transport_closed_null_handle_returns_lr_err_null() {
        let rc = unsafe { lr_ldp_session_transport_closed(std::ptr::null_mut()) };
        assert_eq!(rc, LR_ERR_NULL);
    }

    #[test]
    fn ffi_ldp_session_address_message_rejects_overflowing_count() {
        // A count whose byte length overflows usize cannot name a
        // readable buffer - the typed rejection predates the
        // catch_unwind barrier turning the slice panic into a
        // generic LR_ERR_PANIC.
        let s = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);
        assert!(!s.is_null());
        // A real (readable) buffer with an impossible count: the
        // overflow check fires before the buffer is ever read.
        let buf = [0u8; 4];
        let rc = unsafe { lr_ldp_session_send_address_message(s, buf.as_ptr(), usize::MAX, 0) };
        assert_eq!(rc, LrError::Other as i32);
        unsafe { lr_ldp_session_free(s) };
    }

    #[test]
    fn ffi_ldp_compare_transport_addrs_v4() {
        let a = [10u8, 0, 0, 1];
        let b = [10u8, 0, 0, 2];
        assert_eq!(
            unsafe { lr_ldp_compare_transport_addrs(0, a.as_ptr(), 0, b.as_ptr()) },
            -1,
            "10.0.0.1 < 10.0.0.2"
        );
        assert_eq!(
            unsafe { lr_ldp_compare_transport_addrs(0, b.as_ptr(), 0, a.as_ptr()) },
            1,
            "10.0.0.2 > 10.0.0.1"
        );
        assert_eq!(
            unsafe { lr_ldp_compare_transport_addrs(0, a.as_ptr(), 0, a.as_ptr()) },
            0,
            "10.0.0.1 == 10.0.0.1"
        );
    }

    #[test]
    fn ffi_ldp_compare_transport_addrs_mismatched_families() {
        let a = [10u8, 0, 0, 1];
        let b = [0u8; 16];
        assert_eq!(
            unsafe { lr_ldp_compare_transport_addrs(0, a.as_ptr(), 1, b.as_ptr()) },
            LR_ERR_OTHER,
            "v4 vs v6 is incomparable"
        );
    }

    #[test]
    fn ffi_ldp_role_for() {
        let lower = [10u8, 0, 0, 1];
        let higher = [10u8, 0, 0, 2];
        // local=10.0.0.1, remote=10.0.0.2 -> local < remote -> Passive (1).
        assert_eq!(
            unsafe { lr_ldp_role_for(0, lower.as_ptr(), 0, higher.as_ptr()) },
            1,
            "lower local -> Passive"
        );
        // local=10.0.0.2, remote=10.0.0.1 -> local > remote -> Active (0).
        assert_eq!(
            unsafe { lr_ldp_role_for(0, higher.as_ptr(), 0, lower.as_ptr()) },
            0,
            "higher local -> Active"
        );
    }

    #[test]
    fn ffi_ldp_role_for_mismatched_families() {
        let v4 = [10u8, 0, 0, 1];
        let v6 = [0u8; 16];
        assert_eq!(
            unsafe { lr_ldp_role_for(0, v4.as_ptr(), 1, v6.as_ptr()) },
            -1,
            "mismatched families -> None (-1)"
        );
    }

    #[test]
    fn ffi_null_handle_returns_err_null() {
        let rc =
            unsafe { lr_ldp_compare_transport_addrs(0, std::ptr::null(), 0, std::ptr::null()) };
        assert_eq!(rc, LR_ERR_NULL);
    }

    // ---- take_events ----

    fn drain_ffi(a: lr_ldp_session_t) -> Vec<u8> {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        assert_eq!(unsafe { lr_ldp_session_drain_outgoing(a, &raw mut out) }, 0);
        if out.ptr.is_null() {
            return Vec::new();
        }
        let bytes = unsafe { std::slice::from_raw_parts(out.ptr, out.len) }.to_vec();
        unsafe { crate::bytes::lr_bytes_free(&raw mut out) };
        bytes
    }

    fn encode_pdu(
        sender: lr_ldp::pdu::LdpId,
        messages: Vec<lr_ldp::message::LdpMessage>,
    ) -> Vec<u8> {
        let pdu = lr_ldp::message::LdpPdu {
            defects: Vec::new(),
            version: 1,
            sender,
            messages,
        };
        let mut bytes = [0u8; 8192];
        let mut w = WriteBuf::new(&mut bytes);
        let n = LdpCodec.encode(&pdu, &mut w).unwrap();
        bytes[..n].to_vec()
    }

    fn decode_pdu(bytes: &[u8]) -> lr_ldp::message::LdpPdu {
        use lr_core::codec::Decoder;
        let mut r = lr_core::buf::ReadBuf::new(bytes);
        LdpCodec
            .decode(&mut r)
            .unwrap()
            .expect("a whole PDU decodes")
    }

    fn decode_to_handle(bytes: &[u8]) -> crate::ldp::lr_ldp_pdu_t {
        let mut pdu: crate::ldp::lr_ldp_pdu_t = std::ptr::null_mut();
        assert_eq!(
            unsafe { crate::ldp::lr_ldp_decode(bytes.as_ptr(), bytes.len(), &raw mut pdu) },
            0
        );
        pdu
    }

    /// The full section 2.5.4 handshake against a Rust-side passive session,
    /// then the buffered events taken across the C ABI: the
    /// SessionUp negotiated parameters, an AddressReceived list and
    /// a LabelMappingReceived FEC/label pair all round-trip, and a
    /// too-small take buffer keeps the rest queued in order.
    #[test]
    fn ffi_session_events_reach_the_c_abi() {
        let a = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);
        let mut b = LdpSession::new(lr_ldp::session::SessionConfig {
            local_id: lr_ldp::pdu::LdpId::new([10, 0, 0, 2], 0),
            role: SessionRole::Passive,
            ..lr_ldp::session::SessionConfig::default()
        });
        assert!(b.start(Instant(0)).is_empty());

        // A's Init -> B, B's [Init, KeepAlive] -> A, A's KeepAlive ->
        // B: both sessions reach Operational.
        assert_eq!(unsafe { lr_ldp_session_start(a, 0) }, 0);
        let a_init = drain_ffi(a);
        assert!(b.feed_pdu(&decode_pdu(&a_init), Instant(0)).is_empty());
        let b_out = b.drain_outgoing();
        assert_eq!(b_out.len(), 2, "Init + KeepAlive per section 2.5.4");
        let b_pdu = encode_pdu(lr_ldp::pdu::LdpId::new([10, 0, 0, 2], 0), b_out);
        let pdu = decode_to_handle(&b_pdu);
        assert_eq!(unsafe { lr_ldp_session_feed_pdu(a, pdu, 0) }, 0);
        unsafe { crate::ldp::lr_ldp_pdu_free(pdu) };
        let a_ka = drain_ffi(a);
        b.feed_pdu(&decode_pdu(&a_ka), Instant(0));
        assert_eq!(unsafe { lr_ldp_session_is_operational(a) }, 1);

        // B advertises an interface address and a label mapping;
        // both arrive at A as buffered events.
        b.send_address_message(lr_ldp::tlv::AddressList {
            addresses: vec![IpAddr::V4([192, 0, 2, 10])],
        });
        b.send_label_mapping(lr_ldp::message::LabelMappingMsg {
            message_id: 42,
            fec: lr_ldp::tlv::Fec {
                elements: vec![lr_ldp::tlv::FecElement::Prefix(
                    lr_core::addr::Prefix::new_v4([10, 0, 0, 1], 24),
                )],
            },
            label: lr_ldp::tlv::GenericLabel(1001),
            hop_count: Some(lr_ldp::tlv::HopCount(3)),
            path_vector: None,
            request_message_id: None,
            unknown_tlvs: Vec::new(),
        });
        let b_data = encode_pdu(
            lr_ldp::pdu::LdpId::new([10, 0, 0, 2], 0),
            b.drain_outgoing(),
        );
        let pdu = decode_to_handle(&b_data);
        assert_eq!(unsafe { lr_ldp_session_feed_pdu(a, pdu, 0) }, 0);
        unsafe { crate::ldp::lr_ldp_pdu_free(pdu) };

        // A too-small buffer delivers SessionUp and keeps the two
        // label-plane events queued.
        let mut ev: [lr_ldp_session_event_t; 1] =
            std::array::from_fn(|_| lr_ldp_session_event_t::default());
        let n = unsafe { lr_ldp_session_take_events(a, ev.as_mut_ptr(), 1) };
        assert_eq!(n, 1);
        assert_eq!(ev[0].kind, lr_ldp_session_event_kind_t::SessionUp as i32);
        // The FFI side proposed 180 s, the passive Rust side defaults
        // to 15 s - the negotiation takes the minimum (section 3.5.3).
        assert_eq!(ev[0].negotiated_keepalive_time, 15);
        assert_eq!(ev[0].negotiated_max_pdu_len, 4096);
        assert_eq!(ev[0].advertisement, 1, "Downstream Unsolicited");
        assert_eq!(ev[0].loop_detection, 0);
        assert_eq!(ev[0].peer_path_vector_limit, 0);
        assert_eq!(ev[0].graceful_restart_present, 0);

        let mut ev: [lr_ldp_session_event_t; 4] =
            std::array::from_fn(|_| lr_ldp_session_event_t::default());
        let n = unsafe { lr_ldp_session_take_events(a, ev.as_mut_ptr(), 4) };
        assert_eq!(n, 2, "the address and mapping events, in order");

        assert_eq!(
            ev[0].kind,
            lr_ldp_session_event_kind_t::AddressReceived as i32
        );
        assert_eq!(ev[0].address_count, 1);
        assert_eq!(ev[0].addresses.len, 17, "(is_ipv6 u8, 16 bytes) per entry");
        let addr = unsafe { std::slice::from_raw_parts(ev[0].addresses.ptr, ev[0].addresses.len) };
        assert_eq!(&addr[..5], &[0, 192, 0, 2, 10]);

        assert_eq!(
            ev[1].kind,
            lr_ldp_session_event_kind_t::LabelMappingReceived as i32
        );
        assert_eq!(ev[1].message_id, 42);
        assert_eq!(ev[1].label, 1001);
        assert_eq!(ev[1].label_present, 1);
        assert_eq!(ev[1].hop_count, 3);
        assert_eq!(ev[1].hop_count_present, 1);
        assert_eq!(ev[1].request_message_id_present, 0);
        assert_eq!(ev[1].path_vector_count, 0);
        assert_eq!(ev[1].fec_count, 1);
        assert_eq!(
            ev[1].fec.len, 19,
            "(element, is_ipv6, len, 16 bytes) per entry"
        );
        let fec = unsafe { std::slice::from_raw_parts(ev[1].fec.ptr, ev[1].fec.len) };
        // The 10.0.0.1/24 mapping crossed the wire, and the wire
        // form masks the host bits (RFC 5036 section 3.4.1: trailing bits
        // are irrelevant), so the prefix that arrived is 10.0.0.0/24.
        assert_eq!(&fec[..8], &[2, 0, 24, 10, 0, 0, 0, 0]);

        // Free the variable-length buffers, then the handle.
        unsafe {
            crate::bytes::lr_bytes_free(&raw mut ev[0].addresses);
            crate::bytes::lr_bytes_free(&raw mut ev[1].fec);
            lr_ldp_session_free(a);
        }
    }

    /// A transport close reports its SessionDown event - the reason
    /// code names the transport - and the queue drains empty.
    #[test]
    fn ffi_session_transport_closed_reports_the_down_event() {
        let s = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);
        assert_eq!(unsafe { lr_ldp_session_start(s, 0) }, 0);
        assert_eq!(unsafe { lr_ldp_session_transport_closed(s) }, 0);

        let mut ev: [lr_ldp_session_event_t; 2] =
            std::array::from_fn(|_| lr_ldp_session_event_t::default());
        let n = unsafe { lr_ldp_session_take_events(s, ev.as_mut_ptr(), 2) };
        assert_eq!(n, 1);
        assert_eq!(ev[0].kind, lr_ldp_session_event_kind_t::SessionDown as i32);
        assert_eq!(ev[0].session_down_reason, 2, "TransportClosed");

        let n = unsafe { lr_ldp_session_take_events(s, ev.as_mut_ptr(), 2) };
        assert_eq!(n, 0, "the queue drains empty");
        unsafe { lr_ldp_session_free(s) };
    }

    #[test]
    fn ffi_session_take_events_null_and_zero_cap_are_safe() {
        let s = lr_ldp_session_new(0x0a000001, 0, 0x0a000002, 0, 0, 0);
        assert_eq!(unsafe { lr_ldp_session_start(s, 0) }, 0);
        // Queue one event, then prove the null/zero-cap probes do
        // not consume it.
        assert_eq!(unsafe { lr_ldp_session_transport_closed(s) }, 0);
        let mut ev: [lr_ldp_session_event_t; 1] =
            std::array::from_fn(|_| lr_ldp_session_event_t::default());
        assert_eq!(
            unsafe { lr_ldp_session_take_events(std::ptr::null_mut(), ev.as_mut_ptr(), 1) },
            0
        );
        assert_eq!(
            unsafe { lr_ldp_session_take_events(s, std::ptr::null_mut(), 1) },
            0
        );
        assert_eq!(
            unsafe { lr_ldp_session_take_events(s, ev.as_mut_ptr(), 0) },
            0
        );
        // The event survived the probes.
        let n = unsafe { lr_ldp_session_take_events(s, ev.as_mut_ptr(), 1) };
        assert_eq!(n, 1);
        assert_eq!(ev[0].kind, lr_ldp_session_event_kind_t::SessionDown as i32);
        unsafe { lr_ldp_session_free(s) };
    }
}
