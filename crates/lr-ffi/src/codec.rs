//! Layer-1 codec FFI: `lr_bgp_decode`, `lr_bgp_encode`, `lr_ospf_decode`,
//! `lr_babel_decode`.
//!
//! Stateless. Accepts raw byte slices; returns `lr_bytes_t` of the
//! re-encoded canonical bytes for the parsed message:
//!
//! - `lr_bgp_decode` round-trips the parsed message through
//!   `BgpCodec::encode_vec`, producing a canonical byte form whose
//!   first byte is the type code (RFC 4271 section 4.1 message type). Useful
//!   for codec-level fuzzing / differential checks against a peer's
//!   raw bytes.
//! - `lr_ospf_decode_v2` and `lr_babel_decode` round-trip the parsed
//!   message through `OspfCodec::encode_vec` / `BabelCodec::encode_vec`
//!   the same way the BGP path does. The parse is checked; a
//!   successful re-encode returns the canonical byte form so FFI
//!   consumers see a stable shape regardless of which optional
//!   fields the peer set.
//!
//! The three decode entry points share one error contract (the same
//! one every codec-class entry point in this crate returns): 0 on
//! success; `LR_ERR_NULL` (-1) on a NULL argument; `LR_ERR_OTHER`
//! (-6) when the bytes hold only an incomplete message (the
//! last-error string is "truncated"); `LR_ERR_CODEC` (-5) when the
//! bytes fail to decode or the canonical re-encode fails (the
//! last-error string carries the codec error).
//!
//! The `lr_bgp_encode_*` builder family returns the same codes for
//! its own failure classes: `LR_ERR_NULL` (-1) on a NULL argument,
//! `LR_ERR_OTHER` (-6) on a rejected parameter, namely an illegal hold
//! time or ORIGIN per RFC 4271, an AS the 16-bit form cannot carry
//! without `as4`, or a prefix that cannot ride the legacy NLRI
//! section, and `LR_ERR_CODEC` (-5) when the assembled message fails
//! to encode. The last-error string names the rejected value or the
//! encode error.
//!
//! Every entry point runs inside the crate's `catch_unwind` barrier
//! ([`crate::guarded`]): a panic returns `LR_ERR_PANIC` and sets the
//! thread-local last-error string.

// The closure body passed to `guarded` is wrapped in a single
// `unsafe` block to mirror the `pub unsafe extern "C" fn` shape -
// the inner `unsafe { ... }` blocks would otherwise trip
// `unused_unsafe` under the crate's `-D warnings` clippy gate.
#![allow(unused_unsafe)]

use lr_babel::BabelCodec as BabelC;
use lr_bgp::{BgpCodec as BgpC, BgpMessage};
use lr_ospf::OspfCodec as OspfC;

use crate::error::{set_last_error, LrError, LR_ERR_PANIC};
use crate::guarded;
use crate::handle::lr_bytes_t;
use crate::policy::lr_prefix_t;

/// `LR_ERR_NULL` (-1) - null pointer or null handle.
const LR_ERR_NULL: i32 = LrError::Null as i32;
/// `LR_ERR_INVALID_HANDLE` (-2) - wrong message variant for this reader.
const LR_ERR_INVALID_HANDLE: i32 = LrError::InvalidHandle as i32;
/// `LR_ERR_CODEC` (-5) - the decode or canonical re-encode failed.
const LR_ERR_CODEC: i32 = LrError::Codec as i32;
/// `LR_ERR_OTHER` (-6) - index out of range or other documented failure.
const LR_ERR_OTHER: i32 = LrError::Other as i32;

/// Decode one BGP message from `data`. Returns 0 on success (and writes a
/// `lr_bytes_t` containing the message type byte at offset 0 + body to
/// `out`). Negative on error - see the module doc for the shared
/// code table (`LR_ERR_NULL` / `LR_ERR_OTHER` / `LR_ERR_CODEC`).
#[no_mangle]
pub extern "C" fn lr_bgp_decode(data: *const u8, len: usize, out: *mut lr_bytes_t) -> i32 {
    guarded(
        || {
            if data.is_null() || out.is_null() {
                return -1;
            }
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            let mut codec = BgpC::new();
            match codec.decode_slice(slice) {
                Ok(Some(m)) => {
                    // Encode the message back into bytes (round-trip) - this gives
                    // callers a canonical bytes form. The first byte is the type.
                    let bytes = match codec.encode_vec(&m) {
                        Ok(b) => b,
                        Err(e) => {
                            set_last_error(e.to_string());
                            return LR_ERR_CODEC;
                        }
                    };
                    unsafe { *out = lr_bytes_t::from_vec(bytes) }
                    0
                }
                Ok(None) => {
                    set_last_error("truncated".into());
                    LR_ERR_OTHER
                }
                Err(e) => {
                    set_last_error(format!("{:?}", e));
                    LR_ERR_CODEC
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Encode a KEEPALIVE message (RFC 4271 section 4.4). Part of the
/// encoder surface: see also [`lr_bgp_encode_open`],
/// [`lr_bgp_encode_notification`], [`lr_bgp_encode_update_withdraw_v4`]
/// and [`lr_bgp_encode_update_announce_v4`]. Returns 0 on success,
/// `LR_ERR_NULL` (-1) on a NULL out-pointer, `LR_ERR_CODEC` (-5)
/// when the encode fails (the last-error string carries it).
#[no_mangle]
pub extern "C" fn lr_bgp_encode_keepalive(out: *mut lr_bytes_t) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return -1;
            }
            let codec = BgpC::new();
            match codec.encode_vec(&BgpMessage::Keepalive(
                lr_bgp::message::keepalive::Keepalive,
            )) {
                Ok(b) => {
                    unsafe { *out = lr_bytes_t::from_vec(b) }
                    0
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    LR_ERR_CODEC
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Encode an OPEN message (RFC 4271 section 4.2): version 4,
/// the given AS, hold time and BGP identifier. When `as4` is non-zero
/// the RFC 6793 four-octet-AS capability (code 65) is appended with the
/// full 32-bit AS - an AS above 65535 then travels as AS_TRANS (23456)
/// in the 16-bit field per RFC 4893 section 7. An AS above 65535 with `as4`
/// unset is rejected because it cannot be represented on the wire.
///
/// Hold time 0 (use the negotiated default) or >= 3 per RFC 4271 section 4.2;
/// the illegal 1-2 second values are rejected up front.
///
/// Returns 0 on success, `LR_ERR_NULL` (-1) on a NULL pointer,
/// `LR_ERR_OTHER` (-6) on an illegal hold time or an unrepresentable
/// AS, `LR_ERR_CODEC` (-5) when the encode fails (the last-error
/// string names the rejected value or the encode error).
///
/// # Safety
/// `bgp_id` must point to 4 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_encode_open(
    my_as: u32,
    hold_time: u16,
    bgp_id: *const u8,
    as4: u8,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || {
            if bgp_id.is_null() || out.is_null() {
                return -1;
            }
            if hold_time == 1 || hold_time == 2 {
                set_last_error(format!(
                    "illegal hold time {hold_time}s: RFC 4271 section 4.2 wants 0 or >= 3"
                ));
                return LR_ERR_OTHER;
            }
            if my_as > 0xffff && as4 == 0 {
                set_last_error(format!(
                    "AS {my_as} exceeds 16 bits and as4 is off: the wire form is unrepresentable"
                ));
                return LR_ERR_OTHER;
            }
            let mut id = [0u8; 4];
            unsafe { id.copy_from_slice(std::slice::from_raw_parts(bgp_id, 4)) };
            let mut open = lr_bgp::message::Open::new(
                lr_core::addr::Asn(my_as),
                hold_time,
                lr_core::addr::RouterId::from_v4(id),
            );
            if as4 != 0 {
                // RFC 6793: the four-octet AS capability carries the
                // real AS; the 16-bit field reads AS_TRANS when needed.
                let mut value = vec![65u8, 4];
                value.extend_from_slice(&my_as.to_be_bytes());
                open.params.push(lr_bgp::message::OpenParam {
                    param_type: lr_bgp::message::OpenParam::PARAM_TYPE_CAPABILITY,
                    value,
                });
            }
            let codec = BgpC::new();
            match codec.encode_vec(&BgpMessage::Open(open)) {
                Ok(b) => {
                    unsafe { *out = lr_bytes_t::from_vec(b) }
                    0
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    LR_ERR_CODEC
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Encode a NOTIFICATION message (RFC 4271 section 4.5): the error code, the
/// subcode and the optional data payload (NULL when `data_len` is 0).
/// Returns 0 on success, `LR_ERR_NULL` (-1) on a NULL pointer,
/// `LR_ERR_CODEC` (-5) when the encode fails (the last-error string
/// carries it).
///
/// # Safety
/// `data` must point to `data_len` readable bytes (NULL only when
/// `data_len` is 0).
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_encode_notification(
    error_code: u8,
    error_subcode: u8,
    data: *const u8,
    data_len: usize,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || {
            if out.is_null() || (data.is_null() && data_len != 0) {
                return -1;
            }
            let payload = if data.is_null() {
                Vec::new()
            } else {
                unsafe { std::slice::from_raw_parts(data, data_len).to_vec() }
            };
            let codec = BgpC::new();
            let msg = BgpMessage::Notification(lr_bgp::error::BgpNotification::new(
                error_code,
                error_subcode,
                payload,
            ));
            match codec.encode_vec(&msg) {
                Ok(b) => {
                    unsafe { *out = lr_bytes_t::from_vec(b) }
                    0
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    LR_ERR_CODEC
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Collect and validate an IPv4 prefix array from C. Returns `None`
/// after recording the error when any entry is IPv6 (the legacy NLRI
/// sections are IPv4-only; MP-BGP UPDATEs are a router-level concern)
/// or malformed.
unsafe fn collect_v4_prefixes(
    prefixes: *const lr_prefix_t,
    n: usize,
) -> Option<Vec<lr_core::addr::Prefix>> {
    if n == 0 {
        return Some(Vec::new());
    }
    if prefixes.is_null() {
        set_last_error("prefix array is NULL".to_string());
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(prefixes, n) };
    let mut out = Vec::with_capacity(crate::prealloc(n));
    for (i, p) in slice.iter().enumerate() {
        if p.is_ipv6 != 0 {
            set_last_error(format!(
                "prefix {i} is IPv6: the legacy NLRI section carries IPv4 only"
            ));
            return None;
        }
        if p.prefix_len > 32 {
            set_last_error(format!(
                "prefix {i}: invalid IPv4 prefix length {} (must be <= 32)",
                p.prefix_len
            ));
            return None;
        }
        out.push(lr_core::addr::Prefix::new_v4(
            [p.addr[0], p.addr[1], p.addr[2], p.addr[3]],
            p.prefix_len,
        ));
    }
    Some(out)
}

/// Encode a withdraw-only UPDATE (RFC 4271 section 4.3): every listed IPv4
/// prefix goes into the withdrawn-routes section; no path attributes,
/// no NLRI. Returns 0 on success, `LR_ERR_NULL` (-1) on a NULL pointer,
/// `LR_ERR_OTHER` (-6) on a prefix that cannot ride the legacy NLRI
/// section (IPv6 or a length above 32), `LR_ERR_CODEC` (-5) when the
/// encode fails (the last-error string carries the failure).
///
/// # Safety
/// `prefixes` must point to `n_prefixes` readable `lr_prefix_t` values.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_encode_update_withdraw_v4(
    prefixes: *const lr_prefix_t,
    n_prefixes: usize,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return -1;
            }
            let list = match unsafe { collect_v4_prefixes(prefixes, n_prefixes) } {
                Some(l) => l,
                None => return LR_ERR_OTHER,
            };
            let update = lr_bgp::message::update::Update::new().with_withdrawn(list);
            let codec = BgpC::new();
            match codec.encode_vec(&BgpMessage::Update(update)) {
                Ok(b) => {
                    unsafe { *out = lr_bytes_t::from_vec(b) }
                    0
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    LR_ERR_CODEC
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Encode an announcement UPDATE (RFC 4271 section 4.3): ORIGIN + AS_PATH +
/// NEXT_HOP attributes and the IPv4 prefixes in the NLRI section.
///
/// `origin` selects the ORIGIN value (0 = IGP, 1 = EGP, 2 = INCOMPLETE;
/// anything else is rejected). `as_path` is an AS_SEQUENCE in wire order
/// (the origin AS first); with `as4` set the segments use the RFC 6793
/// four-octet encoding. An empty AS_PATH (locally originated) is legal.
///
/// Returns 0 on success, `LR_ERR_NULL` (-1) on a NULL pointer,
/// `LR_ERR_OTHER` (-6) on an invalid ORIGIN, a prefix that cannot ride
/// the legacy NLRI section or an AS above 16 bits with `as4` unset,
/// `LR_ERR_CODEC` (-5) when the encode fails (the last-error string
/// names the rejected value or the encode error).
///
/// # Safety
/// `prefixes` must point to `n_prefixes` readable `lr_prefix_t` values,
/// `next_hop` to 4 readable bytes and `as_path` to `as_path_len` readable
/// `uint32_t` values.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_encode_update_announce_v4(
    prefixes: *const lr_prefix_t,
    n_prefixes: usize,
    next_hop: *const u8,
    as_path: *const u32,
    as_path_len: usize,
    origin: u8,
    as4: u8,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || {
            if out.is_null() || next_hop.is_null() || (as_path_len > 0 && as_path.is_null()) {
                return -1;
            }
            if origin > 2 {
                set_last_error(format!(
                    "invalid ORIGIN {origin}: RFC 4271 section 5.1.1 defines 0 (IGP), 1 (EGP), 2 (INCOMPLETE)"
                ));
                return LR_ERR_OTHER;
            }
            let list = match unsafe { collect_v4_prefixes(prefixes, n_prefixes) } {
                Some(l) => l,
                None => return LR_ERR_OTHER,
            };
            let ases: Vec<lr_core::addr::Asn> = if as_path.is_null() {
                Vec::new()
            } else {
                unsafe { std::slice::from_raw_parts(as_path, as_path_len) }
                    .iter()
                    .map(|&a| lr_core::addr::Asn(a))
                    .collect()
            };
            for asn in &ases {
                if asn.0 > 0xffff && as4 == 0 {
                    set_last_error(format!(
                        "AS {} in the path exceeds 16 bits and as4 is off",
                        asn.0
                    ));
                    return LR_ERR_OTHER;
                }
            }
            let mut nh = [0u8; 4];
            unsafe { nh.copy_from_slice(std::slice::from_raw_parts(next_hop, 4)) };
            let path = lr_bgp::path::AsPath::from_sequence(ases);
            let path_value = if as4 != 0 {
                path.encode_4()
            } else {
                path.encode_2()
            };
            let update = lr_bgp::message::update::Update::new()
                .with_attribute(lr_bgp::path::PathAttribute::new(
                    lr_bgp::path::PathAttrFlags::new().set_transitive(true),
                    lr_bgp::path::AttrType::Origin,
                    vec![origin],
                ))
                .with_attribute(lr_bgp::path::PathAttribute::new(
                    lr_bgp::path::PathAttrFlags::new().set_transitive(true),
                    lr_bgp::path::AttrType::AsPath,
                    path_value,
                ))
                .with_attribute(lr_bgp::path::PathAttribute::new(
                    lr_bgp::path::PathAttrFlags::new().set_transitive(true),
                    lr_bgp::path::AttrType::NextHop,
                    nh.to_vec(),
                ))
                .with_nlri(list);
            let codec = BgpC::new();
            match codec.encode_vec(&BgpMessage::Update(update)) {
                Ok(b) => {
                    unsafe { *out = lr_bytes_t::from_vec(b) }
                    0
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    LR_ERR_CODEC
                }
            }
        },
        LR_ERR_PANIC,
    )
}

#[no_mangle]
pub extern "C" fn lr_ospf_decode_v2(data: *const u8, len: usize, out: *mut lr_bytes_t) -> i32 {
    guarded(
        || {
            if data.is_null() || out.is_null() {
                return -1;
            }
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            let mut codec = OspfC::v2();
            match codec.decode_slice(slice) {
                Ok(Some(p)) => {
                    // Round-trip through the encoder so callers get the
                    // canonical byte form, same as `lr_bgp_decode`. The
                    // raw input bytes were a placeholder; the parsed
                    // structure is now projected through `encode_vec`.
                    let bytes = match codec.encode_vec(&p) {
                        Ok(b) => b,
                        Err(e) => {
                            set_last_error(e.to_string());
                            return LR_ERR_CODEC;
                        }
                    };
                    unsafe { *out = lr_bytes_t::from_vec(bytes) }
                    0
                }
                Ok(None) => {
                    set_last_error("truncated".into());
                    LR_ERR_OTHER
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    LR_ERR_CODEC
                }
            }
        },
        LR_ERR_PANIC,
    )
}

#[no_mangle]
pub extern "C" fn lr_babel_decode(data: *const u8, len: usize, out: *mut lr_bytes_t) -> i32 {
    guarded(
        || {
            if data.is_null() || out.is_null() {
                return -1;
            }
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            let mut codec = BabelC::new();
            match codec.decode_slice(slice) {
                Ok(Some(f)) => {
                    // Round-trip through the encoder so callers get the
                    // canonical byte form, same as `lr_bgp_decode`. The
                    // raw input bytes were a placeholder; the parsed
                    // structure is now projected through `encode_vec`.
                    let bytes = match codec.encode_vec(&f) {
                        Ok(b) => b,
                        Err(e) => {
                            set_last_error(e.to_string());
                            return LR_ERR_CODEC;
                        }
                    };
                    unsafe { *out = lr_bytes_t::from_vec(bytes) }
                    0
                }
                Ok(None) => {
                    set_last_error("truncated".into());
                    LR_ERR_OTHER
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    LR_ERR_CODEC
                }
            }
        },
        LR_ERR_PANIC,
    )
}

// ============================================================================
// Structured BGP message inspection
// ----------------------------------------------------------------------------
// The `lr_bgp_decode` round-trip surface above is useful for differential
// checks but useless for an embedder that needs to read the parsed fields:
// the C side cannot crack open a Rust enum, so OPEN's AS, NOTIFICATION's
// code/subcode, ROUTE-REFRESH's AFI/SAFI, UPDATE's NLRI list, etc. were all
// invisible across the ABI. The handles + readers below mirror the
// `BgpMessage` enum and its variants so an embedder can decode a message
// once and walk its structured form field-by-field - the same shape a Rust
// embedder gets from `match msg { ... }`.
//
// The design follows the existing handle convention (see `handle.rs`):
// `lr_bgp_decode_message` returns a heap-allocated `lr_bgp_message_t` owned
// by the caller; every reader takes a non-null handle and returns the
// documented error code on mismatch (`LR_ERR_INVALID_HANDLE` when the
// message is not the variant the reader expects, `LR_ERR_NULL` on a null
// handle). The handle is freed with `lr_bgp_message_free`.
//
// Future OSPF/Babel message inspection surfaces (`lr_ospf_message_t`,
// `lr_babel_message_t`) will follow the same pattern.
// ============================================================================

/// BGP message type codes (RFC 4271 section 4.1 + RFC 2918). Mirrors
/// [`lr_bgp::BgpMessageType`] but exposed as plain `u8` constants so C
/// consumers can `switch` on the value returned by
/// [`lr_bgp_message_type`] without depending on a generated enum.
pub const LR_BGP_MSG_OPEN: u8 = 1;
pub const LR_BGP_MSG_UPDATE: u8 = 2;
pub const LR_BGP_MSG_NOTIFICATION: u8 = 3;
pub const LR_BGP_MSG_KEEPALIVE: u8 = 4;
pub const LR_BGP_MSG_ROUTE_REFRESH: u8 = 5;

/// Route-Refresh subtype (RFC 7313 section 3.2). The third body octet of a
/// ROUTE-REFRESH message; ROUTE-REFRESH readers surface this via
/// [`lr_bgp_message_route_refresh_subtype`].
pub const LR_BGP_RR_SUBTYPE_NORMAL: u8 = 0;
pub const LR_BGP_RR_SUBTYPE_BORR: u8 = 1;
pub const LR_BGP_RR_SUBTYPE_EORR: u8 = 2;

/// Decode one BGP message and return an opaque handle to the parsed
/// form. The caller owns the handle and must release it with
/// [`lr_bgp_message_free`]. Returns NULL on failure (the thread-local
/// last-error string is set).
///
/// Unlike [`lr_bgp_decode`] (which round-trips the parsed message
/// through `encode_vec` and hands back canonical bytes), this entry
/// point keeps the structured `BgpMessage` alive so its variant fields
/// can be read by the matching `lr_bgp_message_*` readers.
///
/// # Safety
/// `data` must point to `len` readable bytes.
#[no_mangle]
pub extern "C" fn lr_bgp_decode_message(
    data: *const u8,
    len: usize,
) -> crate::handle::lr_bgp_message_t {
    guarded(
        || {
            if data.is_null() {
                set_last_error("null data pointer".into());
                return std::ptr::null_mut();
            }
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            let mut codec = BgpC::new();
            match codec.decode_slice(slice) {
                Ok(Some(m)) => crate::handle::box_bgp_message(m),
                Ok(None) => {
                    set_last_error("truncated".into());
                    std::ptr::null_mut()
                }
                Err(e) => {
                    set_last_error(format!("{e:?}"));
                    std::ptr::null_mut()
                }
            }
        },
        std::ptr::null_mut(),
    )
}

/// Free a BGP-message handle produced by [`lr_bgp_decode_message`]. Safe
/// to call with NULL.
///
/// # Safety
/// `m` must have been produced by [`lr_bgp_decode_message`] and must not
/// be destroyed while another thread is inside a call on the same handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_free(m: crate::handle::lr_bgp_message_t) {
    guarded(
        || {
            let _ = unsafe { crate::handle::unbox_bgp_message(m) };
        },
        (),
    )
}

/// Write the BGP message type code (1..5, see `LR_BGP_MSG_*`) to `out`.
/// Returns 0 on success, `LR_ERR_NULL` on a null handle.
///
/// # Safety
/// `out` must point to a writable `uint8_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_type(
    m: crate::handle::lr_bgp_message_t,
    out: *mut u8,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let kind = match msg {
                BgpMessage::Open(_) => LR_BGP_MSG_OPEN,
                BgpMessage::Update(_) => LR_BGP_MSG_UPDATE,
                BgpMessage::Notification(_) => LR_BGP_MSG_NOTIFICATION,
                BgpMessage::Keepalive(_) => LR_BGP_MSG_KEEPALIVE,
                BgpMessage::RouteRefresh(_) => LR_BGP_MSG_ROUTE_REFRESH,
            };
            unsafe { *out = kind };
            0
        },
        LR_ERR_PANIC,
    )
}

// ---------- OPEN readers (RFC 4271 section 4.2) ----------

/// Write the OPEN version (always 4 on a well-formed message) to `out`.
/// Returns 0 on success, `LR_ERR_NULL` on a null handle, and
/// `LR_ERR_INVALID_HANDLE` when the message is not an OPEN.
///
/// # Safety
/// `out` must point to a writable `uint8_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_open_version(
    m: crate::handle::lr_bgp_message_t,
    out: *mut u8,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Open(o) = msg else {
                set_last_error("message is not OPEN".into());
                return LR_ERR_INVALID_HANDLE;
            };
            unsafe { *out = o.version };
            0
        },
        LR_ERR_PANIC,
    )
}

/// Write the sender AS to `out`. When the OPEN carries the RFC 6793
/// four-octet-AS capability (param type 2, capability code 65), the
/// real 32-bit AS is read from the capability; otherwise the 16-bit
/// `my_as` field is returned. Returns 0 on success, `LR_ERR_NULL`
/// on a null handle, `LR_ERR_INVALID_HANDLE` when not OPEN.
///
/// # Safety
/// `out` must point to a writable `uint32_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_open_my_as(
    m: crate::handle::lr_bgp_message_t,
    out: *mut u32,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Open(o) = msg else {
                set_last_error("message is not OPEN".into());
                return LR_ERR_INVALID_HANDLE;
            };
            // RFC 6793 section 7: when AS_TRANS (23456) is announced in the
            // 16-bit field, the real 4-byte AS lives in the
            // Four-Octet-AS capability (param type 2, cap code 65).
            // `decode_set` parses the capability value as 4 BE bytes;
            // a malformed chain leaves the 2-byte field in place -
            // the accessor reports what the OPEN says, it does not
            // gate the session (the FSM rejects such an OPEN before
            // an embedder could ask for its peer AS).
            let mut asn = o.my_as.as_u32();
            if o.uses_as_trans() {
                for p in &o.params {
                    if p.param_type != lr_bgp::message::OpenParam::PARAM_TYPE_CAPABILITY {
                        continue;
                    }
                    if let Ok(caps) = lr_bgp::capabilities::Capability::decode_set(&p.value) {
                        for cap in caps {
                            if let Some(real) = cap.as_four_octet() {
                                asn = real;
                            }
                        }
                    }
                }
            }
            unsafe { *out = asn };
            0
        },
        LR_ERR_PANIC,
    )
}

/// Write the OPEN hold time (seconds) to `out`. Returns 0 on success,
/// `LR_ERR_NULL` on a null handle, `LR_ERR_INVALID_HANDLE` when not OPEN.
///
/// # Safety
/// `out` must point to a writable `uint16_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_open_hold_time(
    m: crate::handle::lr_bgp_message_t,
    out: *mut u16,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Open(o) = msg else {
                set_last_error("message is not OPEN".into());
                return LR_ERR_INVALID_HANDLE;
            };
            unsafe { *out = o.hold_time };
            0
        },
        LR_ERR_PANIC,
    )
}

/// Write the OPEN BGP identifier (4 bytes, network order) to `out`.
/// Returns 0 on success, `LR_ERR_NULL` on a null handle or null `out`,
/// `LR_ERR_INVALID_HANDLE` when not OPEN.
///
/// # Safety
/// `out` must point to 4 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_open_bgp_id(
    m: crate::handle::lr_bgp_message_t,
    out: *mut u8,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Open(o) = msg else {
                set_last_error("message is not OPEN".into());
                return LR_ERR_INVALID_HANDLE;
            };
            let id_bytes = o.bgp_id.as_u32().to_be_bytes();
            unsafe {
                std::ptr::copy_nonoverlapping(id_bytes.as_ptr(), out, 4);
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Number of optional parameters in the OPEN. Returns the count
/// directly (0 on a null handle or non-OPEN message - the last-error
/// string is set on the latter so the caller can distinguish).
#[no_mangle]
pub extern "C" fn lr_bgp_message_open_param_count(m: crate::handle::lr_bgp_message_t) -> usize {
    guarded(
        || {
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return 0;
            };
            let BgpMessage::Open(o) = msg else {
                set_last_error("message is not OPEN".into());
                return 0;
            };
            o.params.len()
        },
        0,
    )
}

/// Write the optional parameter at `idx` to `out_type` and `out_value`.
/// Returns 0 on success, `LR_ERR_NULL` on a null handle or null outputs,
/// `LR_ERR_INVALID_HANDLE` when the message is not OPEN, and
/// `LR_ERR_OTHER` when `idx` is out of range.
///
/// `out_value` is a freshly allocated `lr_bytes_t` the caller must free
/// with [`crate::bytes::lr_bytes_free`]. The param `value` is the raw
/// capability payload (RFC 5492 section 3): a sequence of `(code:1, length:1,
/// value:length)` capability triples that an embedder can crack open
/// with [`lr_bgp::Capability::decode_set`] on the Rust side or by hand
/// from C - see `tests/ffi/harness.c` for the wire layout.
///
/// # Safety
/// `out_type` must point to a writable `uint8_t`, `out_value` to a
/// writable `lr_bytes_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_open_param_at(
    m: crate::handle::lr_bgp_message_t,
    idx: usize,
    out_type: *mut u8,
    out_value: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || {
            if out_type.is_null() || out_value.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Open(o) = msg else {
                set_last_error("message is not OPEN".into());
                return LR_ERR_INVALID_HANDLE;
            };
            let Some(p) = o.params.get(idx) else {
                set_last_error(format!(
                    "param index {idx} out of range ({})",
                    o.params.len()
                ));
                return LR_ERR_OTHER;
            };
            unsafe {
                *out_type = p.param_type;
                *out_value = lr_bytes_t::from_vec(p.value.clone());
            }
            0
        },
        LR_ERR_PANIC,
    )
}

// ---------- NOTIFICATION readers (RFC 4271 section 4.5) ----------

/// Write the NOTIFICATION error code to `out`. Returns 0 on success,
/// `LR_ERR_NULL` on a null handle or null `out`, `LR_ERR_INVALID_HANDLE`
/// when the message is not a NOTIFICATION.
///
/// # Safety
/// `out` must point to a writable `uint8_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_notification_code(
    m: crate::handle::lr_bgp_message_t,
    out: *mut u8,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Notification(n) = msg else {
                set_last_error("message is not NOTIFICATION".into());
                return LR_ERR_INVALID_HANDLE;
            };
            unsafe { *out = n.error_code };
            0
        },
        LR_ERR_PANIC,
    )
}

/// Write the NOTIFICATION error subcode to `out`. See
/// [`lr_bgp_message_notification_code`].
///
/// # Safety
/// `out` must point to a writable `uint8_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_notification_subcode(
    m: crate::handle::lr_bgp_message_t,
    out: *mut u8,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Notification(n) = msg else {
                set_last_error("message is not NOTIFICATION".into());
                return LR_ERR_INVALID_HANDLE;
            };
            unsafe { *out = n.error_subcode };
            0
        },
        LR_ERR_PANIC,
    )
}

/// Write the NOTIFICATION data payload (variable-length, often empty)
/// to `out`. Returns 0 on success, `LR_ERR_NULL` on a null handle or
/// null `out`, `LR_ERR_INVALID_HANDLE` when not a NOTIFICATION.
///
/// `out` is a freshly allocated `lr_bytes_t` the caller must free with
/// [`crate::bytes::lr_bytes_free`]. The payload is empty for the
/// compact NOTIFICATIONs BIRD/FRR emit on Cease/Administrative Reset,
/// and carries diagnostic text (RFC 4271 section 4.5) for Header/OPEN/UPDATE
/// errors.
///
/// # Safety
/// `out` must point to a writable `lr_bytes_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_notification_data(
    m: crate::handle::lr_bgp_message_t,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Notification(n) = msg else {
                set_last_error("message is not NOTIFICATION".into());
                return LR_ERR_INVALID_HANDLE;
            };
            unsafe { *out = lr_bytes_t::from_vec(n.data.clone()) };
            0
        },
        LR_ERR_PANIC,
    )
}

// ---------- ROUTE-REFRESH readers (RFC 2918 + RFC 7313) ----------

/// Write the ROUTE-REFRESH AFI (RFC 4271 address-family identifier) to
/// `out`. Returns 0 on success, `LR_ERR_NULL` on a null handle or null
/// `out`, `LR_ERR_INVALID_HANDLE` when the message is not a
/// ROUTE-REFRESH.
///
/// # Safety
/// `out` must point to a writable `uint16_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_route_refresh_afi(
    m: crate::handle::lr_bgp_message_t,
    out: *mut u16,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::RouteRefresh(r) = msg else {
                set_last_error("message is not ROUTE-REFRESH".into());
                return LR_ERR_INVALID_HANDLE;
            };
            unsafe { *out = r.family.afi };
            0
        },
        LR_ERR_PANIC,
    )
}

/// Write the ROUTE-REFRESH SAFI (RFC 4271 sub-address-family
/// identifier) to `out`. See [`lr_bgp_message_route_refresh_afi`].
///
/// # Safety
/// `out` must point to a writable `uint8_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_route_refresh_safi(
    m: crate::handle::lr_bgp_message_t,
    out: *mut u8,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::RouteRefresh(r) = msg else {
                set_last_error("message is not ROUTE-REFRESH".into());
                return LR_ERR_INVALID_HANDLE;
            };
            unsafe { *out = r.family.safi };
            0
        },
        LR_ERR_PANIC,
    )
}

/// Write the ROUTE-REFRESH subtype (RFC 7313 section 3.2) to `out`: 0 = Normal,
/// 1 = BoRR, 2 = EoRR, 0xff = unknown (RFC 7313 section 3.2 requires the
/// message be silently ignored, so the decoder maps unrecognized values
/// here). See [`LR_BGP_RR_SUBTYPE_*`] for the named constants.
///
/// # Safety
/// `out` must point to a writable `uint8_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_route_refresh_subtype(
    m: crate::handle::lr_bgp_message_t,
    out: *mut u8,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::RouteRefresh(r) = msg else {
                set_last_error("message is not ROUTE-REFRESH".into());
                return LR_ERR_INVALID_HANDLE;
            };
            unsafe { *out = r.subtype as u8 };
            0
        },
        LR_ERR_PANIC,
    )
}

// ---------- UPDATE readers (RFC 4271 section 4.3) ----------
//
// The UPDATE surface here covers the IPv4 withdrawn-routes + NLRI
// sections and the path-attribute list. MP-BGP NLRI (RFC 4760) carried
// inside MpReach/MpUnreach is reachable through the typed readers
// below (`lr_bgp_message_update_mp_reach_*` /
// `lr_bgp_message_update_mp_unreach_*`) - they decode the attribute
// bytes once and expose each NLRI entry as a `(path_id, lr_prefix_t)`
// tuple, mirroring the legacy IPv4 NLRI / withdrawn readers.

/// Number of withdrawn routes in the UPDATE. Returns the count
/// directly (0 on a null handle or non-UPDATE message - the last-error
/// string is set on the latter).
#[no_mangle]
pub extern "C" fn lr_bgp_message_update_withdrawn_count(
    m: crate::handle::lr_bgp_message_t,
) -> usize {
    guarded(
        || {
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return 0;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return 0;
            };
            u.withdrawn.len()
        },
        0,
    )
}

/// Number of NLRI entries in the UPDATE (IPv4 unicast legacy NLRI only;
/// MP-BGP NLRI lives inside the MpReach/MpUnreach path attributes). See
/// [`lr_bgp_message_update_withdrawn_count`] for return semantics.
#[no_mangle]
pub extern "C" fn lr_bgp_message_update_nlri_count(m: crate::handle::lr_bgp_message_t) -> usize {
    guarded(
        || {
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return 0;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return 0;
            };
            u.nlri.len()
        },
        0,
    )
}

/// Number of path attributes in the UPDATE. The attribute at index `i`
/// is read with [`lr_bgp_message_update_attr_at`].
#[no_mangle]
pub extern "C" fn lr_bgp_message_update_attr_count(m: crate::handle::lr_bgp_message_t) -> usize {
    guarded(
        || {
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return 0;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return 0;
            };
            u.attributes.iter().count()
        },
        0,
    )
}

/// Write the withdrawn route at `idx` to `out`. Returns 0 on success,
/// `LR_ERR_NULL` on a null handle or null `out`, `LR_ERR_INVALID_HANDLE`
/// when the message is not an UPDATE, and `LR_ERR_OTHER` when `idx` is
/// out of range. The prefix's `addr` is zero-padded to 16 bytes (the
/// first 4 carry the IPv4 octets); `is_ipv6` is 0; `prefix_len` carries
/// the prefix length.
///
/// # Safety
/// `out` must point to a writable `lr_prefix_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_update_withdrawn_at(
    m: crate::handle::lr_bgp_message_t,
    idx: usize,
    out: *mut crate::policy::lr_prefix_t,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return LR_ERR_INVALID_HANDLE;
            };
            let Some(nlri) = u.withdrawn.get(idx) else {
                set_last_error(format!(
                    "withdrawn index {idx} out of range ({})",
                    u.withdrawn.len()
                ));
                return LR_ERR_OTHER;
            };
            unsafe { *out = prefix_to_lr_prefix(&nlri.prefix) };
            0
        },
        LR_ERR_PANIC,
    )
}

/// Write the NLRI entry at `idx` to `out`. Same contract as
/// [`lr_bgp_message_update_withdrawn_at`] but for the announce section.
///
/// # Safety
/// `out` must point to a writable `lr_prefix_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_update_nlri_at(
    m: crate::handle::lr_bgp_message_t,
    idx: usize,
    out: *mut crate::policy::lr_prefix_t,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return LR_ERR_INVALID_HANDLE;
            };
            let Some(nlri) = u.nlri.get(idx) else {
                set_last_error(format!("nlri index {idx} out of range ({})", u.nlri.len()));
                return LR_ERR_OTHER;
            };
            unsafe { *out = prefix_to_lr_prefix(&nlri.prefix) };
            0
        },
        LR_ERR_PANIC,
    )
}

/// Write the path attribute at `idx` to `out_type`, `out_flags` and
/// `out_value`. Returns 0 on success, `LR_ERR_NULL` on a null handle or
/// null outputs, `LR_ERR_INVALID_HANDLE` when not an UPDATE, and
/// `LR_ERR_OTHER` when `idx` is out of range.
///
/// `out_value` is a freshly allocated `lr_bytes_t` the caller must free with
/// [`crate::bytes::lr_bytes_free`]. The flags byte layout is RFC 4271 section
/// 5.1 + RFC 9072 section 2: bit 7 optional, bit 6 transitive, bit 5 partial,
/// bit 4 extended-length.
///
/// # Safety
/// `out_type` and `out_flags` must point to writable `uint8_t` values,
/// `out_value` to a writable `lr_bytes_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_update_attr_at(
    m: crate::handle::lr_bgp_message_t,
    idx: usize,
    out_type: *mut u8,
    out_flags: *mut u8,
    out_value: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || {
            if out_type.is_null() || out_flags.is_null() || out_value.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return LR_ERR_INVALID_HANDLE;
            };
            let Some(attr) = u.attributes.iter().nth(idx) else {
                set_last_error(format!("attr index {idx} out of range"));
                return LR_ERR_OTHER;
            };
            unsafe {
                *out_type = attr.attr_type.to_u8();
                *out_flags = attr.flags.0;
                *out_value = lr_bytes_t::from_vec(attr.value.clone());
            }
            0
        },
        LR_ERR_PANIC,
    )
}

// ---------- MP-BGP typed readers (RFC 4760) ----------
//
// `lr_bgp_message_update_attr_at` exposes the raw attribute bytes for
// every path attribute, but a C embedder cannot crack open the
// `MpReach` / `MpUnreach` Rust structs. The readers below decode the
// attribute once via `PathAttributes::mp_reach` / `mp_unreach` and
// surface each NLRI entry as a `(path_id, lr_prefix_t)` tuple - the
// same shape the legacy IPv4 NLRI / withdrawn readers use - so an
// embedder can walk an MP-BGP UPDATE's NLRI list without going through
// the codec a second time. Family (`AFI`, `SAFI`) and (for MP_REACH)
// the next-hop are exposed via dedicated readers that mirror the
// `lr_bgp_path_attrs_mp_*` shape on the path-attributes handle. Those
// readers inspect only the attribute's fixed header, so they also work
// for labelled families whose NLRI the plain decoder rejects.

/// Returns 1 when the UPDATE carries an MP_REACH_NLRI attribute (RFC
/// 4760 section 3), 0 otherwise (including when the handle is null or the
/// message is not an UPDATE). Use this before
/// [`lr_bgp_message_update_mp_reach_family`] /
/// [`lr_bgp_message_update_mp_reach_next_hop`] /
/// [`lr_bgp_message_update_mp_reach_nlri_count`]: those readers
/// return `LR_ERR_INVALID_HANDLE` when the attribute is absent.
///
/// # Safety
/// `m` must be a valid `lr_bgp_message_t` (or NULL - NULL returns 0).
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_update_mp_reach_present(
    m: crate::handle::lr_bgp_message_t,
) -> u8 {
    guarded(
        || unsafe {
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return 0;
            };
            let BgpMessage::Update(u) = msg else {
                return 0;
            };
            // Presence is about the attribute, not about whether its
            // NLRI parses as plain (unlabelled) NLRI.
            u.attributes
                .get(lr_bgp::path::AttrType::MpReachNlri)
                .is_some() as u8
        },
        0,
    )
}

/// Write the MP_REACH_NLRI family (RFC 4760 section 3) to `*out_afi` and
/// `*out_safi`. Either out-pointer may be NULL, in which case it is
/// skipped (only the non-NULL half is written) - this matches the
/// `lr_bgp_path_attrs_mp_reach` shape.
///
/// Returns 0 on success, `LR_ERR_NULL` on a null handle, and
/// `LR_ERR_INVALID_HANDLE` when the message is not an UPDATE or the
/// UPDATE has no MP_REACH_NLRI attribute.
///
/// # Safety
/// `m` must be a valid `lr_bgp_message_t`. `out_afi` (when non-NULL)
/// must point to a writable `uint16_t`; `out_safi` (when non-NULL) to
/// a writable `uint8_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_update_mp_reach_family(
    m: crate::handle::lr_bgp_message_t,
    out_afi: *mut u16,
    out_safi: *mut u8,
) -> i32 {
    guarded(
        || unsafe {
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return LR_ERR_INVALID_HANDLE;
            };
            let Some(family) = u.attributes.mp_reach_family() else {
                set_last_error("UPDATE has no MP_REACH_NLRI attribute".into());
                return LR_ERR_INVALID_HANDLE;
            };
            if !out_afi.is_null() {
                unsafe { *out_afi = family.afi };
            }
            if !out_safi.is_null() {
                unsafe { *out_safi = family.safi };
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Write the MP_REACH_NLRI next-hop (RFC 4760 section 3) to `*out`. The
/// `kind` field mirrors `lr_bgp_next_hop_t`: 0 = IPv4 (the first 4
/// bytes of `addr` carry the address), 1 = IPv6 global, 2 = IPv4-over-
/// IPv6 (RFC 5549, 16 bytes), 3 = IPv6 link-local, 4 = IPv6 global +
/// link-local (only the global half is exposed in `addr`; the
/// link-local half is dropped, matching the `lr_bgp_path_attrs_mp_reach`
/// behaviour - embedders that need both halves read the raw attribute
/// bytes via [`lr_bgp_message_update_attr_at`] for the MP_REACH_NLRI
/// index). `present` is always 1 on success.
///
/// Returns 0 on success, `LR_ERR_NULL` on a null handle or null
/// `out`, `LR_ERR_INVALID_HANDLE` when the message is not an UPDATE
/// or has no MP_REACH_NLRI attribute.
///
/// # Safety
/// `m` must be a valid `lr_bgp_message_t`. `out` must point to a
/// writable `lr_bgp_next_hop_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_update_mp_reach_next_hop(
    m: crate::handle::lr_bgp_message_t,
    out: *mut crate::bgp_path::lr_bgp_next_hop_t,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return LR_ERR_INVALID_HANDLE;
            };
            // The next hop lives in the fixed header and is available
            // even when the NLRI needs a specialised decoder.
            let Some(reach) = u.attributes.mp_reach_header() else {
                set_last_error("UPDATE has no decodable MP_REACH_NLRI header".into());
                return LR_ERR_INVALID_HANDLE;
            };
            let (addr, kind) = match &reach.next_hop {
                lr_bgp::path::MpNextHop::V4(b) => {
                    let mut a16 = [0u8; 16];
                    a16[..4].copy_from_slice(b);
                    (a16, 0u8)
                }
                lr_bgp::path::MpNextHop::V6Global(b) => (*b, 1u8),
                lr_bgp::path::MpNextHop::V4OverV6(b) => (*b, 2u8),
                lr_bgp::path::MpNextHop::V6LinkLocal(b) => (*b, 3u8),
                lr_bgp::path::MpNextHop::V6GlobalLinkLocal(g, _l) => {
                    let mut a16 = [0u8; 16];
                    a16.copy_from_slice(g);
                    (a16, 4u8)
                }
            };
            unsafe {
                *out = crate::bgp_path::lr_bgp_next_hop_t {
                    addr,
                    kind,
                    present: 1,
                };
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Number of NLRI entries carried inside the MP_REACH_NLRI attribute
/// (RFC 4760 section 3). Returns 0 on a null handle, a non-UPDATE message, or
/// an UPDATE without MP_REACH_NLRI. An MP_REACH_NLRI that decodes
/// successfully but carries no NLRI entries (End-of-RIB marker for an
/// MP family) returns 0 - distinguish the "absent" case with
/// [`lr_bgp_message_update_mp_reach_present`].
#[no_mangle]
pub extern "C" fn lr_bgp_message_update_mp_reach_nlri_count(
    m: crate::handle::lr_bgp_message_t,
) -> usize {
    guarded(
        || unsafe {
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return 0;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return 0;
            };
            u.attributes.mp_reach().map(|r| r.nlri.len()).unwrap_or(0)
        },
        0,
    )
}

/// Write the MP_REACH_NLRI entry at `idx` (RFC 4760 section 3) to
/// `*out_path_id` and `*out_prefix`. The path identifier is the RFC
/// 7911 Add-Path identifier (0 when Add-Path was not negotiated for the
/// family). The prefix is the family's `Prefix` projected into the
/// 16-byte zero-padded `lr_prefix_t` shape (the same projection the
/// legacy IPv4 NLRI / withdrawn readers use).
///
/// Returns 0 on success, `LR_ERR_NULL` on a null handle or null
/// outputs, `LR_ERR_INVALID_HANDLE` when the message is not an UPDATE
/// or has no MP_REACH_NLRI attribute, `LR_ERR_OTHER` when `idx` is out
/// of range.
///
/// # Safety
/// `m` must be a valid `lr_bgp_message_t`. `out_path_id` must point to
/// a writable `uint32_t`; `out_prefix` to a writable `lr_prefix_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_update_mp_reach_nlri_at(
    m: crate::handle::lr_bgp_message_t,
    idx: usize,
    out_path_id: *mut u32,
    out_prefix: *mut crate::policy::lr_prefix_t,
) -> i32 {
    guarded(
        || unsafe {
            if out_path_id.is_null() || out_prefix.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return LR_ERR_INVALID_HANDLE;
            };
            let Some(reach) = u.attributes.mp_reach() else {
                set_last_error("UPDATE has no MP_REACH_NLRI attribute".into());
                return LR_ERR_INVALID_HANDLE;
            };
            let Some(nlri) = reach.nlri.get(idx) else {
                set_last_error(format!(
                    "MP_REACH_NLRI index {idx} out of range ({})",
                    reach.nlri.len()
                ));
                return LR_ERR_OTHER;
            };
            unsafe {
                *out_path_id = nlri.path_id;
                *out_prefix = prefix_to_lr_prefix(&nlri.prefix);
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Returns 1 when the UPDATE carries an MP_UNREACH_NLRI attribute
/// (RFC 4760 section 4), 0 otherwise (including when the handle is null or the
/// message is not an UPDATE). MP_UNREACH_NLRI with zero NLRI entries is
/// the End-of-RIB marker for an MP family - the `present` reader is the
/// only way to distinguish "EoR marker" from "no MP_UNREACH at all".
///
/// # Safety
/// `m` must be a valid `lr_bgp_message_t` (or NULL - NULL returns 0).
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_update_mp_unreach_present(
    m: crate::handle::lr_bgp_message_t,
) -> u8 {
    guarded(
        || unsafe {
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return 0;
            };
            let BgpMessage::Update(u) = msg else {
                return 0;
            };
            u.attributes
                .get(lr_bgp::path::AttrType::MpUnreachNlri)
                .is_some() as u8
        },
        0,
    )
}

/// Write the MP_UNREACH_NLRI family (RFC 4760 section 4) to `*out_afi` and
/// `*out_safi`. Either out-pointer may be NULL, in which case it is
/// skipped. Returns 0 on success, `LR_ERR_NULL` on a null handle, and
/// `LR_ERR_INVALID_HANDLE` when the message is not an UPDATE or has
/// no MP_UNREACH_NLRI attribute.
///
/// # Safety
/// `m` must be a valid `lr_bgp_message_t`. `out_afi` (when non-NULL)
/// must point to a writable `uint16_t`; `out_safi` (when non-NULL) to
/// a writable `uint8_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_update_mp_unreach_family(
    m: crate::handle::lr_bgp_message_t,
    out_afi: *mut u16,
    out_safi: *mut u8,
) -> i32 {
    guarded(
        || unsafe {
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return LR_ERR_INVALID_HANDLE;
            };
            let Some(family) = u.attributes.mp_unreach_family() else {
                set_last_error("UPDATE has no MP_UNREACH_NLRI attribute".into());
                return LR_ERR_INVALID_HANDLE;
            };
            if !out_afi.is_null() {
                unsafe { *out_afi = family.afi };
            }
            if !out_safi.is_null() {
                unsafe { *out_safi = family.safi };
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Number of NLRI entries carried inside the MP_UNREACH_NLRI attribute
/// (RFC 4760 section 4). Returns 0 on a null handle, a non-UPDATE message, an
/// UPDATE without MP_UNREACH_NLRI, or an MP_UNREACH_NLRI that decodes
/// successfully but carries no NLRI entries (End-of-RIB marker for an
/// MP family) - distinguish the "absent" case with
/// [`lr_bgp_message_update_mp_unreach_present`].
#[no_mangle]
pub extern "C" fn lr_bgp_message_update_mp_unreach_nlri_count(
    m: crate::handle::lr_bgp_message_t,
) -> usize {
    guarded(
        || unsafe {
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return 0;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return 0;
            };
            u.attributes.mp_unreach().map(|r| r.nlri.len()).unwrap_or(0)
        },
        0,
    )
}

/// Write the MP_UNREACH_NLRI entry at `idx` (RFC 4760 section 4) to
/// `*out_path_id` and `*out_prefix`. Same contract as
/// [`lr_bgp_message_update_mp_reach_nlri_at`] but for the withdrawal
/// section.
///
/// Returns 0 on success, `LR_ERR_NULL` on a null handle or null
/// outputs, `LR_ERR_INVALID_HANDLE` when the message is not an UPDATE
/// or has no MP_UNREACH_NLRI attribute, `LR_ERR_OTHER` when `idx` is
/// out of range.
///
/// # Safety
/// `m` must be a valid `lr_bgp_message_t`. `out_path_id` must point to
/// a writable `uint32_t`; `out_prefix` to a writable `lr_prefix_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_message_update_mp_unreach_nlri_at(
    m: crate::handle::lr_bgp_message_t,
    idx: usize,
    out_path_id: *mut u32,
    out_prefix: *mut crate::policy::lr_prefix_t,
) -> i32 {
    guarded(
        || unsafe {
            if out_path_id.is_null() || out_prefix.is_null() {
                return LR_ERR_NULL;
            }
            let Some(msg) = (unsafe { crate::handle::borrow_bgp_message(m) }) else {
                return LR_ERR_NULL;
            };
            let BgpMessage::Update(u) = msg else {
                set_last_error("message is not UPDATE".into());
                return LR_ERR_INVALID_HANDLE;
            };
            let Some(unreach) = u.attributes.mp_unreach() else {
                set_last_error("UPDATE has no MP_UNREACH_NLRI attribute".into());
                return LR_ERR_INVALID_HANDLE;
            };
            let Some(nlri) = unreach.nlri.get(idx) else {
                set_last_error(format!(
                    "MP_UNREACH_NLRI index {idx} out of range ({})",
                    unreach.nlri.len()
                ));
                return LR_ERR_OTHER;
            };
            unsafe {
                *out_path_id = nlri.path_id;
                *out_prefix = prefix_to_lr_prefix(&nlri.prefix);
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Project a `lr_core::addr::Prefix` into the C-ABI `lr_prefix_t` shape
/// (16-byte zero-padded `addr`, `is_ipv6` discriminator, `prefix_len`).
/// Used by the UPDATE readers above.
fn prefix_to_lr_prefix(p: &lr_core::addr::Prefix) -> crate::policy::lr_prefix_t {
    use lr_core::addr::IpAddr;
    let mut out = crate::policy::lr_prefix_t {
        addr: [0u8; 16],
        is_ipv6: 0,
        prefix_len: p.prefix_len,
    };
    match p.addr {
        IpAddr::V4(b) => {
            out.addr[..4].copy_from_slice(&b);
        }
        IpAddr::V6(b) => {
            out.addr = b;
            out.is_ipv6 = 1;
        }
    }
    out
}

// ---- IPv4 NLRI codec (RFC 4271 section 4.3) ----
//
// The legacy IPv4 NLRI codec lives in `lr_bgp::nlri` and is the form
// UPDATE messages carry outside of MP_REACH_NLRI / MP_UNREACH_NLRI.
// `lr_bgp_encode_update_announce_v4` already wraps it inside a full
// UPDATE; the helpers below expose the raw NLRI byte form so an
// embedder can build / parse NLRI lists directly (e.g. for a BGP-LS
// projection or a custom UPDATE encoder).

/// Encode a list of IPv4 prefixes as RFC 4271 section 4.3 NLRI bytes
/// (variable-length prefix-length + minimal address bytes). Each
/// prefix must be IPv4 (the `is_ipv6` flag of every `lr_prefix_t`
/// must be 0) with a prefix length of at most 32; a prefix that
/// violates either rule sets the last-error string and returns
/// `LR_ERR_OTHER` (-6).
///
/// `prefixes` points to `count` `lr_prefix_t` entries. The encoded
/// bytes are written to `*out` as a freshly-allocated `lr_bytes_t`
/// (caller frees via `lr_bytes_free`).
///
/// # Safety
/// `prefixes` (when `count > 0`) must point to `count` readable
/// `lr_prefix_t` entries. `out` must point to a writable
/// `lr_bytes_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_encode_ipv4_nlri(
    prefixes: *const crate::policy::lr_prefix_t,
    count: usize,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            if count == 0 {
                unsafe { *out = lr_bytes_t::from_vec(Vec::new()) }
                return 0;
            }
            if prefixes.is_null() {
                return LR_ERR_NULL;
            }
            let slice = unsafe { core::slice::from_raw_parts(prefixes, count) };
            let mut prefixes_vec: Vec<lr_core::addr::Prefix> =
                Vec::with_capacity(crate::prealloc(count));
            for spec in slice {
                let Some(p) = spec.to_prefix() else {
                    set_last_error(format!("invalid prefix length {}", spec.prefix_len));
                    return LR_ERR_OTHER;
                };
                if p.is_ipv6() {
                    set_last_error("ipv4 NLRI must contain IPv4 prefixes".to_string());
                    return LR_ERR_OTHER;
                }
                prefixes_vec.push(p);
            }
            let bytes = match lr_bgp::nlri::encode_ipv4_nlri(&prefixes_vec) {
                Ok(bytes) => bytes,
                Err(e) => {
                    set_last_error(e.to_string());
                    return LR_ERR_OTHER;
                }
            };
            unsafe { *out = lr_bytes_t::from_vec(bytes) }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Decode RFC 4271 section 4.3 NLRI bytes into a list of IPv4 prefixes.
/// On success writes a freshly-allocated `lr_bytes_t` to `*out`
/// carrying `n * 18` bytes: each prefix occupies 16 bytes of address
/// octets (zero-padded so the caller can re-use `lr_prefix_t`
/// regardless of family) + 1 byte of prefix length + 1 byte family
/// flag (always 0 here - IPv4; the IPv6 decoder writes 1). Returns
/// 0 on success, `LR_ERR_NULL` on
/// NULL pointers, `LR_ERR_OTHER` (-6) on a malformed NLRI stream
/// (prefix length > 32, or trailing bytes shorter than the prefix
/// length demands).
///
/// # Safety
/// `data` must point to `len` readable bytes. `out` must point to a
/// writable `lr_bytes_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_decode_ipv4_nlri(
    data: *const u8,
    len: usize,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || unsafe {
            if data.is_null() || out.is_null() {
                return LR_ERR_NULL;
            }
            let slice = unsafe { core::slice::from_raw_parts(data, len) };
            match lr_bgp::nlri::decode_ipv4_nlri(slice) {
                Some(prefixes) => {
                    // Each prefix: 16 bytes (IPv4 zero-padded to 16) +
                    // 1 byte prefix_len + 1 byte is_ipv6 (always 0).
                    let mut bytes = Vec::with_capacity(prefixes.len() * 18);
                    for p in &prefixes {
                        let mut addr16 = [0u8; 16];
                        if let lr_core::addr::IpAddr::V4(b) = &p.addr {
                            addr16[..4].copy_from_slice(b);
                        }
                        bytes.extend_from_slice(&addr16);
                        bytes.push(p.prefix_len);
                        bytes.push(0); // is_ipv6 = 0
                    }
                    unsafe { *out = lr_bytes_t::from_vec(bytes) }
                    0
                }
                None => {
                    set_last_error("malformed IPv4 NLRI stream".to_string());
                    LR_ERR_OTHER
                }
            }
        },
        LR_ERR_PANIC,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take(b: &lr_bytes_t) -> Vec<u8> {
        unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec()
    }

    fn drop_bytes(mut b: lr_bytes_t) {
        unsafe { crate::bytes::lr_bytes_free(&raw mut b) };
    }

    #[test]
    fn encode_open_round_trip() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let id = [10u8, 0, 0, 1];
        assert_eq!(
            unsafe { lr_bgp_encode_open(64512, 90, id.as_ptr(), 1, &raw mut out) },
            0
        );
        let bytes = take(&out);
        // Header: marker (16) + length (2) + type 1 (OPEN).
        assert_eq!(bytes[18], 1, "message type is OPEN");
        // Body: version 4, AS 64512, hold 90, id, opt-params len > 0
        // (the RFC 6793 capability), capability code 65 + 4-octet AS.
        assert_eq!(bytes[19], 4);
        assert_eq!(&bytes[20..22], &64512u16.to_be_bytes());
        assert_eq!(&bytes[22..24], &90u16.to_be_bytes());
        assert_eq!(&bytes[24..28], &id);
        let plen = bytes[28] as usize;
        assert!(plen > 0, "optional parameters present (ASN4 capability)");
        assert_eq!(bytes[29], 2, "param type 2 (capabilities, RFC 5492)");
        assert!(bytes.contains(&65), "capability code 65 present");
        // Decode with the library codec and verify the AS + capability.
        let mut codec = BgpC::new().with_asn4(true);
        let msg = codec.decode_slice(&bytes).unwrap().expect("full message");
        match msg {
            BgpMessage::Open(o) => {
                assert_eq!(o.my_as, lr_core::addr::Asn(64512));
                assert!(o
                    .params
                    .iter()
                    .any(|p| p.param_type == 2 && p.value.starts_with(&[65, 4])));
            }
            other => panic!("wrong message type: {other:?}"),
        }
        drop_bytes(out);
    }

    #[test]
    fn encode_open_rejects_bad_values() {
        let id = [10u8, 0, 0, 1];
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        // Hold time 1 is illegal (RFC 4271 section 4.2).
        assert_eq!(
            unsafe { lr_bgp_encode_open(64512, 1, id.as_ptr(), 0, &raw mut out) },
            LR_ERR_OTHER
        );
        // A 4-byte AS without as4 cannot be represented.
        assert_eq!(
            unsafe { lr_bgp_encode_open(4200000000, 90, id.as_ptr(), 0, &raw mut out) },
            LR_ERR_OTHER
        );
        // NULL BGP identifier.
        assert_eq!(
            unsafe { lr_bgp_encode_open(64512, 90, std::ptr::null(), 0, &raw mut out) },
            -1
        );
    }

    #[test]
    fn encode_open_as_trans_for_4byte_as() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let id = [10u8, 0, 0, 1];
        assert_eq!(
            unsafe { lr_bgp_encode_open(4200000000, 90, id.as_ptr(), 1, &raw mut out) },
            0
        );
        let bytes = take(&out);
        // The 16-bit field reads AS_TRANS (23456) per RFC 4893 section 7...
        assert_eq!(&bytes[20..22], &23456u16.to_be_bytes());
        // ...and the RFC 6793 capability carries the real 4-octet AS.
        let needle: Vec<u8> = {
            let mut v = vec![65u8, 4];
            v.extend_from_slice(&4200000000u32.to_be_bytes());
            v
        };
        assert!(
            bytes.windows(needle.len()).any(|w| w == needle),
            "four-octet AS capability present"
        );
        drop_bytes(out);
    }

    #[test]
    fn encode_notification_round_trip() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        assert_eq!(
            unsafe { lr_bgp_encode_notification(6, 3, std::ptr::null(), 0, &raw mut out) },
            0
        );
        let bytes = take(&out);
        assert_eq!(bytes[18], 3, "message type is NOTIFICATION");
        assert_eq!(&bytes[19..], &[6u8, 3], "code 6 (CEASE), subcode 3");
        assert_eq!(bytes.len(), 21, "no data payload");
        drop_bytes(out);
        out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };

        // With a data payload.
        let data = [1u8, 2, 3, 4];
        assert_eq!(
            unsafe { lr_bgp_encode_notification(3, 2, data.as_ptr(), data.len(), &raw mut out) },
            0
        );
        let bytes = take(&out);
        assert_eq!(&bytes[19..], &[3u8, 2, 1, 2, 3, 4]);
        drop_bytes(out);
    }

    #[test]
    fn encode_update_withdraw_v4_wire_form() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let prefixes = [
            lr_prefix_t {
                addr: [203, 0, 113, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                is_ipv6: 0,
                prefix_len: 24,
            },
            lr_prefix_t {
                addr: [198, 51, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                is_ipv6: 0,
                prefix_len: 24,
            },
        ];
        assert_eq!(
            unsafe { lr_bgp_encode_update_withdraw_v4(prefixes.as_ptr(), 2, &raw mut out) },
            0
        );
        let bytes = take(&out);
        assert_eq!(bytes[18], 2, "message type is UPDATE");
        // Withdrawn length = 2 * (1 + 3) = 8, then zero attribute
        // length, then the two NLRI entries.
        assert_eq!(&bytes[19..21], &8u16.to_be_bytes(), "withdrawn length");
        assert_eq!(&bytes[21..29], &[24, 203, 0, 113, 24, 198, 51, 100]);
        assert_eq!(&bytes[29..31], &0u16.to_be_bytes(), "empty attributes");
        assert_eq!(bytes.len(), 31, "nothing follows the attribute section");
        drop_bytes(out);
        out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };

        // Zero prefixes is a legal (if useless) empty withdrawal.
        assert_eq!(
            unsafe { lr_bgp_encode_update_withdraw_v4(std::ptr::null(), 0, &raw mut out) },
            0
        );
        let bytes = take(&out);
        assert_eq!(&bytes[19..23], &[0, 0, 0, 0]);
        drop_bytes(out);
    }

    #[test]
    fn encode_update_announce_v4_wire_form() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let prefixes = [lr_prefix_t {
            addr: [203, 0, 113, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            is_ipv6: 0,
            prefix_len: 24,
        }];
        let nh = [192u8, 0, 2, 1];
        let ases = [64513u32, 64512];
        assert_eq!(
            unsafe {
                lr_bgp_encode_update_announce_v4(
                    prefixes.as_ptr(),
                    1,
                    nh.as_ptr(),
                    ases.as_ptr(),
                    2,
                    0,
                    0,
                    &raw mut out,
                )
            },
            0
        );
        let bytes = take(&out);
        assert_eq!(&bytes[19..21], &0u16.to_be_bytes(), "nothing withdrawn");
        // Decode back and verify the attributes semantically.
        let mut codec = BgpC::new().with_asn4(false);
        let msg = codec.decode_slice(&bytes).unwrap().expect("full message");
        match msg {
            BgpMessage::Update(u) => {
                assert!(u.withdrawn.is_empty());
                assert_eq!(u.nlri.len(), 1);
                let attrs: lr_bgp::path::PathAttributes = u.attributes.clone();
                assert_eq!(
                    attrs.origin().map(|o| o.0),
                    Some(lr_bgp::path::OriginKind::Igp),
                    "ORIGIN = IGP"
                );
                let path = attrs.as_path_wire(false).expect("AS_PATH present");
                assert_eq!(
                    path.as_sequence(),
                    vec![lr_core::addr::Asn(64513), lr_core::addr::Asn(64512)]
                );
                assert_eq!(
                    attrs.next_hop().map(|n| n.0),
                    Some(lr_bgp::path::NextHopKind::V4([192, 0, 2, 1]))
                );
            }
            other => panic!("wrong message type: {other:?}"),
        }
        drop_bytes(out);
    }

    #[test]
    fn encode_update_announce_v4_as4_path() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let prefixes = [lr_prefix_t {
            addr: [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            is_ipv6: 0,
            prefix_len: 8,
        }];
        let nh = [192u8, 0, 2, 1];
        let ases = [4200000000u32];
        assert_eq!(
            unsafe {
                lr_bgp_encode_update_announce_v4(
                    prefixes.as_ptr(),
                    1,
                    nh.as_ptr(),
                    ases.as_ptr(),
                    1,
                    0,
                    1,
                    &raw mut out,
                )
            },
            0
        );
        let bytes = take(&out);
        let mut codec = BgpC::new().with_asn4(true);
        let msg = codec.decode_slice(&bytes).unwrap().expect("full message");
        match msg {
            BgpMessage::Update(u) => {
                let attrs: lr_bgp::path::PathAttributes = u.attributes.clone();
                assert_eq!(
                    attrs.as_path().expect("AS_PATH").as_sequence(),
                    vec![lr_core::addr::Asn(4200000000)]
                );
            }
            other => panic!("wrong message type: {other:?}"),
        }
        // A 4-byte AS with as4 off is rejected.
        assert_eq!(
            unsafe {
                lr_bgp_encode_update_announce_v4(
                    prefixes.as_ptr(),
                    1,
                    nh.as_ptr(),
                    ases.as_ptr(),
                    1,
                    0,
                    0,
                    &raw mut out,
                )
            },
            LR_ERR_OTHER
        );
        drop_bytes(out);
    }

    #[test]
    fn encode_update_announce_v4_rejects_bad_values() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let prefixes = [lr_prefix_t {
            addr: [203, 0, 113, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            is_ipv6: 0,
            prefix_len: 24,
        }];
        let nh = [192u8, 0, 2, 1];
        // ORIGIN 3 is not defined by RFC 4271 section 5.1.1.
        assert_eq!(
            unsafe {
                lr_bgp_encode_update_announce_v4(
                    prefixes.as_ptr(),
                    1,
                    nh.as_ptr(),
                    std::ptr::null(),
                    0,
                    3,
                    0,
                    &raw mut out,
                )
            },
            LR_ERR_OTHER
        );
        // IPv6 prefixes do not fit the legacy NLRI section.
        let v6 = [lr_prefix_t {
            addr: [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            is_ipv6: 1,
            prefix_len: 32,
        }];
        assert_eq!(
            unsafe { lr_bgp_encode_update_withdraw_v4(v6.as_ptr(), 1, &raw mut out) },
            LR_ERR_OTHER
        );
        // Prefix length 33 is invalid for IPv4.
        let bad = [lr_prefix_t {
            addr: [203, 0, 113, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            is_ipv6: 0,
            prefix_len: 33,
        }];
        assert_eq!(
            unsafe { lr_bgp_encode_update_withdraw_v4(bad.as_ptr(), 1, &raw mut out) },
            LR_ERR_OTHER
        );
        // NULL next-hop.
        assert_eq!(
            unsafe {
                lr_bgp_encode_update_announce_v4(
                    prefixes.as_ptr(),
                    1,
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    0,
                    0,
                    &raw mut out,
                )
            },
            -1
        );
    }

    fn new_out() -> lr_bytes_t {
        lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    #[test]
    fn ospf_decode_v2_round_trips_through_encoder() {
        // Build a minimal OSPFv2 Hello (RFC 2328 section A.3.1) via the
        // library codec so the FFI surface gets valid bytes to chew on.
        let codec = OspfC::v2();
        let pkt = lr_ospf::OspfPacket {
            header: lr_ospf::OspfHeader {
                version: 2,
                kind: 1, // Hello.
                length: 0,
                router_id: 0x01020304,
                area_id: 0,
                checksum: 0,
                au_type_or_instance: 0,
                auth_data: 0,
            },
            body: lr_ospf::packet::OspfBody::Hello(lr_ospf::packet::HelloBody {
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
        lr_ospf::origination::finalize_v2_packet(&mut bytes);

        let mut out = new_out();
        let rc = lr_ospf_decode_v2(bytes.as_ptr(), bytes.len(), &raw mut out);
        assert_eq!(rc, 0, "decode must succeed on a valid Hello");
        let got = take(&out);
        // The output is the re-encoded canonical form, not the raw
        // input bytes. The fixed header layout: version (1) + kind (1)
        // + length (2) + router-id (4) + area-id (4) + checksum (2)
        // + au_type (2) + auth_data (8) = 24 bytes.
        assert_eq!(got[0], 2, "OSPF version 2");
        assert_eq!(got[1], 1, "Hello kind");
        assert_eq!(&got[4..8], &0x01020304u32.to_be_bytes(), "router-id");
        // Length covers header (24) + Hello body (network_mask 4 +
        // hello_interval 2 + options 1 + priority 1 + dead_interval 4
        // + dr 4 + bdr 4 + neighbors 8 = 28) = 52.
        assert_eq!(&got[2..4], &52u16.to_be_bytes(), "packet length");
        drop_bytes(out);
    }

    #[test]
    fn ospf_decode_v2_rejects_null_pointers() {
        let mut out = new_out();
        assert_eq!(lr_ospf_decode_v2(std::ptr::null(), 0, &raw mut out), -1);
        let bytes = [0u8; 24];
        assert_eq!(
            lr_ospf_decode_v2(bytes.as_ptr(), bytes.len(), std::ptr::null_mut()),
            -1
        );
    }

    #[test]
    fn ospf_decode_v2_rejects_truncated_input() {
        // Three bytes cannot fit the OSPF fixed header (24 bytes).
        let bytes = [0u8, 2, 1];
        let mut out = new_out();
        let rc = lr_ospf_decode_v2(bytes.as_ptr(), bytes.len(), &raw mut out);
        assert_eq!(
            rc, LR_ERR_OTHER,
            "an incomplete packet is -6 (the old shape returned -3)"
        );
    }

    #[test]
    fn babel_decode_round_trips_through_encoder() {
        // A minimal Babel frame: one Hello TLV (RFC 8966 section A.2) plus a
        // single Pad1 to round the body up to a non-trivial length.
        let h = lr_babel::message::Hello::new(1, 200);
        let mut frame = lr_babel::BabelFrame::empty();
        frame.body.push(lr_babel::tlv::Tlv::new(
            lr_babel::tlv::TlvType::Hello,
            h.encode().to_vec(),
        ));
        frame.body.push(lr_babel::tlv::Tlv::pad1());
        let codec = BabelC::new();
        let bytes = codec.encode_vec(&frame).unwrap();

        let mut out = new_out();
        let rc = lr_babel_decode(bytes.as_ptr(), bytes.len(), &raw mut out);
        assert_eq!(rc, 0, "decode must succeed on a valid Babel frame");
        let got = take(&out);
        // Wire layout (RFC 8966 section 4.1): magic (1) + version (1) +
        // body_length (2 BE) + body. The body begins at offset 4 with
        // the Hello TLV: type (1) + length (1) + value (6 for the
        // encoded Hello - `Hello::new(1, 200)` packs seqno + interval
        // into 6 bytes).
        assert_eq!(got[0], 0x2a, "Babel magic");
        assert_eq!(got[1], 2, "Babel version 2");
        // Hello TLV type lives at offset 4, after the fixed header.
        assert_eq!(
            got[4],
            lr_babel::tlv::TlvType::Hello.to_u8(),
            "first TLV is Hello"
        );
        // The Hello TLV value is 6 bytes (RFC 8966 section A.2: 2-byte
        // seqno + 2-byte interval + 2 reserved bits).
        assert_eq!(got[5], 6, "Hello TLV value length is 6");
        drop_bytes(out);
    }

    #[test]
    fn babel_decode_rejects_null_pointers() {
        let mut out = new_out();
        assert_eq!(lr_babel_decode(std::ptr::null(), 0, &raw mut out), -1);
        let bytes = [0u8; 4];
        assert_eq!(
            lr_babel_decode(bytes.as_ptr(), bytes.len(), std::ptr::null_mut()),
            -1
        );
    }

    #[test]
    fn babel_decode_rejects_truncated_input() {
        // Two bytes cannot fit the magic + body.
        let bytes = [0x2a, 0x00];
        let mut out = new_out();
        let rc = lr_babel_decode(bytes.as_ptr(), bytes.len(), &raw mut out);
        assert_eq!(
            rc, LR_ERR_OTHER,
            "an incomplete frame is -6 (the old shape returned -3)"
        );
    }

    // ---------- structured BGP message inspection ----------

    use crate::handle::{box_bgp_message, lr_bgp_message_t};
    use lr_bgp::message::{Keepalive, Open, OpenParam, RouteRefresh, RouteRefreshSubtype};

    fn last_error() -> String {
        use std::ffi::CStr;
        unsafe {
            CStr::from_ptr(crate::error::lr_last_error())
                .to_string_lossy()
                .into_owned()
        }
    }

    /// Build a BGP-4 OPEN with the 4-byte AS capability so the AS_TRANS
    /// unwrap path is exercised end-to-end through the FFI.
    fn build_open_with_as4(asn: u32, hold: u16, id: [u8; 4]) -> Vec<u8> {
        let mut out = new_out();
        assert_eq!(
            unsafe { lr_bgp_encode_open(asn, hold, id.as_ptr(), 1, &raw mut out) },
            0,
            "encode_open must succeed"
        );
        take(&out)
    }

    fn build_keepalive() -> Vec<u8> {
        let mut out = new_out();
        assert_eq!(lr_bgp_encode_keepalive(&raw mut out), 0);
        take(&out)
    }

    fn build_notification(code: u8, subcode: u8, data: &[u8]) -> Vec<u8> {
        let mut out = new_out();
        assert_eq!(
            unsafe {
                lr_bgp_encode_notification(
                    code,
                    subcode,
                    if data.is_empty() {
                        std::ptr::null()
                    } else {
                        data.as_ptr()
                    },
                    data.len(),
                    &raw mut out,
                )
            },
            0
        );
        take(&out)
    }

    fn build_update_withdraw(prefixes: &[([u8; 4], u8)]) -> Vec<u8> {
        let mut out = new_out();
        let arr: Vec<lr_prefix_t> = prefixes
            .iter()
            .map(|(addr, len)| lr_prefix_t {
                addr: {
                    let mut a = [0u8; 16];
                    a[..4].copy_from_slice(addr);
                    a
                },
                is_ipv6: 0,
                prefix_len: *len,
            })
            .collect();
        assert_eq!(
            unsafe { lr_bgp_encode_update_withdraw_v4(arr.as_ptr(), arr.len(), &raw mut out,) },
            0
        );
        take(&out)
    }

    fn build_update_announce(
        prefixes: &[([u8; 4], u8)],
        next_hop: [u8; 4],
        as_path: &[u32],
        origin: u8,
    ) -> Vec<u8> {
        let mut out = new_out();
        let arr: Vec<lr_prefix_t> = prefixes
            .iter()
            .map(|(addr, len)| lr_prefix_t {
                addr: {
                    let mut a = [0u8; 16];
                    a[..4].copy_from_slice(addr);
                    a
                },
                is_ipv6: 0,
                prefix_len: *len,
            })
            .collect();
        assert_eq!(
            unsafe {
                lr_bgp_encode_update_announce_v4(
                    arr.as_ptr(),
                    arr.len(),
                    next_hop.as_ptr(),
                    as_path.as_ptr(),
                    as_path.len(),
                    origin,
                    1,
                    &raw mut out,
                )
            },
            0
        );
        take(&out)
    }

    #[test]
    fn decode_message_returns_null_on_null_data() {
        let m = lr_bgp_decode_message(std::ptr::null(), 0);
        assert!(m.is_null(), "null data must return NULL handle");
        let err = last_error();
        assert!(err.contains("null"), "expected null error, got: {err}");
    }

    #[test]
    fn decode_message_returns_null_on_truncated() {
        // 4 bytes cannot fit a 19-byte BGP header.
        let bytes = [0xffu8; 4];
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(m.is_null(), "truncated input must return NULL");
        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn message_type_round_trip() {
        for (label, bytes, want) in [
            (
                1u8,
                build_open_with_as4(64512, 90, [10, 0, 0, 1]),
                LR_BGP_MSG_OPEN,
            ),
            (2, build_keepalive(), LR_BGP_MSG_KEEPALIVE),
            (3, build_notification(6, 4, &[]), LR_BGP_MSG_NOTIFICATION),
            (
                4,
                build_update_withdraw(&[([203, 0, 113, 0], 24)]),
                LR_BGP_MSG_UPDATE,
            ),
        ] {
            let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
            assert!(!m.is_null(), "case {label}: decode must succeed");
            let mut kind = 0u8;
            assert_eq!(
                unsafe { lr_bgp_message_type(m, &raw mut kind) },
                0,
                "case {label}: type read must succeed"
            );
            assert_eq!(kind, want, "case {label}: type code mismatch");
            unsafe { lr_bgp_message_free(m) };
        }
    }

    #[test]
    fn message_type_null_handle_returns_null_err() {
        let mut kind = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_type(std::ptr::null_mut(), &raw mut kind) },
            LR_ERR_NULL
        );
    }

    #[test]
    fn open_readers_round_trip_as4() {
        // 4_200_000_000 cannot fit in 16 bits, so the OPEN must
        // announce AS_TRANS (23456) on the wire and carry the real
        // AS inside the RFC 6793 capability. The reader is
        // expected to unwrap and surface the 32-bit value.
        let bytes = build_open_with_as4(4_200_000_000, 180, [10, 0, 0, 1]);
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        let mut version = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_open_version(m, &raw mut version) },
            0
        );
        assert_eq!(version, 4, "BGP-4 only");

        let mut asn = 0u32;
        assert_eq!(unsafe { lr_bgp_message_open_my_as(m, &raw mut asn) }, 0);
        assert_eq!(asn, 4_200_000_000, "must unwrap AS_TRANS -> real AS");

        let mut hold = 0u16;
        assert_eq!(
            unsafe { lr_bgp_message_open_hold_time(m, &raw mut hold) },
            0
        );
        assert_eq!(hold, 180);

        let mut id = [0u8; 4];
        assert_eq!(unsafe { lr_bgp_message_open_bgp_id(m, id.as_mut_ptr()) }, 0);
        assert_eq!(id, [10, 0, 0, 1]);

        // The encoder appends exactly one optional parameter (the
        // capabilities TLV) holding the 4-byte-AS capability.
        let param_count = lr_bgp_message_open_param_count(m);
        assert_eq!(param_count, 1, "exactly one capabilities param");
        let mut ptype = 0u8;
        let mut pvalue = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        assert_eq!(
            unsafe { lr_bgp_message_open_param_at(m, 0, &raw mut ptype, &raw mut pvalue) },
            0
        );
        assert_eq!(ptype, 2, "param type 2 = capabilities (RFC 5492)");
        // The capabilities payload begins with (code=65, length=4, as_be).
        let value_bytes = take(&pvalue);
        drop_bytes(pvalue);
        assert_eq!(value_bytes[0], 65, "capability code 65 = Four-Octet-AS");
        assert_eq!(value_bytes[1], 4, "capability length 4");
        assert_eq!(
            &value_bytes[2..6],
            &4_200_000_000u32.to_be_bytes(),
            "real 4-byte AS in the capability value"
        );

        // Out-of-range index returns LR_ERR_OTHER. Use a fresh
        // `lr_bytes_t` since `drop_bytes(pvalue)` already consumed it.
        let mut ptype2 = 0u8;
        let mut pvalue2 = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_bgp_message_open_param_at(m, 1, &raw mut ptype2, &raw mut pvalue2) };
        assert_eq!(rc, LR_ERR_OTHER);

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn open_readers_reject_wrong_variant() {
        // A KEEPALIVE decoded through the OPEN readers must return
        // LR_ERR_INVALID_HANDLE and set the last-error string.
        let bytes = build_keepalive();
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());
        let mut version = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_open_version(m, &raw mut version) },
            LR_ERR_INVALID_HANDLE
        );
        assert!(last_error().contains("not OPEN"), "{}", last_error());
        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn open_readers_reject_null_handle_and_null_outputs() {
        let mut v = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_open_version(std::ptr::null_mut(), &raw mut v) },
            LR_ERR_NULL
        );
        // Build a real OPEN so we can verify null-output rejection too.
        let bytes = build_open_with_as4(64512, 90, [10, 0, 0, 1]);
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());
        assert_eq!(
            unsafe { lr_bgp_message_open_version(m, std::ptr::null_mut()) },
            LR_ERR_NULL
        );
        assert_eq!(
            unsafe { lr_bgp_message_open_my_as(m, std::ptr::null_mut()) },
            LR_ERR_NULL
        );
        assert_eq!(
            unsafe { lr_bgp_message_open_hold_time(m, std::ptr::null_mut()) },
            LR_ERR_NULL
        );
        assert_eq!(
            unsafe { lr_bgp_message_open_bgp_id(m, std::ptr::null_mut()) },
            LR_ERR_NULL
        );
        assert_eq!(
            unsafe {
                lr_bgp_message_open_param_at(m, 0, std::ptr::null_mut(), std::ptr::null_mut())
            },
            LR_ERR_NULL
        );
        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn notification_readers_round_trip() {
        // Cease / Administrative Reset, no data (the compact form BIRD/FRR emit).
        let bytes = build_notification(6, 4, &[]);
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        let mut code = 0u8;
        let mut subcode = 0u8;
        let mut data = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        assert_eq!(
            unsafe { lr_bgp_message_notification_code(m, &raw mut code) },
            0
        );
        assert_eq!(
            unsafe { lr_bgp_message_notification_subcode(m, &raw mut subcode) },
            0
        );
        assert_eq!(
            unsafe { lr_bgp_message_notification_data(m, &raw mut data) },
            0
        );
        assert_eq!(code, 6, "Cease");
        assert_eq!(subcode, 4, "Administrative Reset");
        assert_eq!(data.len, 0, "no diagnostic data");
        drop_bytes(data);
        unsafe { lr_bgp_message_free(m) };

        // NOTIFICATION with diagnostic data (Header/Conn-Not-Sync).
        let payload = [0xde, 0xad, 0xbe, 0xef];
        let bytes = build_notification(1, 2, &payload);
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());
        let mut data = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        assert_eq!(
            unsafe { lr_bgp_message_notification_data(m, &raw mut data) },
            0
        );
        assert_eq!(take(&data), payload);
        drop_bytes(data);
        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn notification_readers_reject_wrong_variant() {
        let bytes = build_keepalive();
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());
        let mut code = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_notification_code(m, &raw mut code) },
            LR_ERR_INVALID_HANDLE
        );
        assert!(last_error().contains("not NOTIFICATION"));
        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn route_refresh_readers_round_trip() {
        use lr_core::nlri::NlriFamily;
        // Construct a ROUTE-REFRESH for IPv6 unicast (AFI=2, SAFI=1)
        // with the BoRR subtype. Build the message via the Rust API
        // and encode it through BgpCodec so the decoder sees real
        // wire bytes.
        let rr = RouteRefresh {
            family: NlriFamily { afi: 2, safi: 1 },
            subtype: RouteRefreshSubtype::BeginOfRib,
            orf: None,
        };
        let codec = BgpC::new();
        let bytes = codec.encode_vec(&BgpMessage::RouteRefresh(rr)).unwrap();
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        let mut afi = 0u16;
        let mut safi = 0u8;
        let mut subtype = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_route_refresh_afi(m, &raw mut afi) },
            0
        );
        assert_eq!(
            unsafe { lr_bgp_message_route_refresh_safi(m, &raw mut safi) },
            0
        );
        assert_eq!(
            unsafe { lr_bgp_message_route_refresh_subtype(m, &raw mut subtype) },
            0
        );
        assert_eq!(afi, 2, "IPv6");
        assert_eq!(safi, 1, "unicast");
        assert_eq!(subtype, LR_BGP_RR_SUBTYPE_BORR, "BoRR");
        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn route_refresh_readers_reject_wrong_variant() {
        let bytes = build_keepalive();
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());
        let mut afi = 0u16;
        assert_eq!(
            unsafe { lr_bgp_message_route_refresh_afi(m, &raw mut afi) },
            LR_ERR_INVALID_HANDLE
        );
        assert!(last_error().contains("not ROUTE-REFRESH"));
        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn update_readers_round_trip_withdraw_only() {
        // Withdraw-only UPDATE: two prefixes, no attributes, no NLRI.
        let bytes = build_update_withdraw(&[([203, 0, 113, 0], 24), ([198, 51, 100, 0], 25)]);
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        assert_eq!(lr_bgp_message_update_withdrawn_count(m), 2);
        assert_eq!(
            lr_bgp_message_update_nlri_count(m),
            0,
            "no NLRI in withdraw-only"
        );

        let mut prefix = lr_prefix_t {
            addr: [0u8; 16],
            is_ipv6: 0,
            prefix_len: 0,
        };
        assert_eq!(
            unsafe { lr_bgp_message_update_withdrawn_at(m, 0, &raw mut prefix) },
            0
        );
        assert_eq!(&prefix.addr[..4], &[203, 0, 113, 0]);
        assert_eq!(prefix.prefix_len, 24);
        assert_eq!(prefix.is_ipv6, 0);

        assert_eq!(
            unsafe { lr_bgp_message_update_withdrawn_at(m, 1, &raw mut prefix) },
            0
        );
        assert_eq!(&prefix.addr[..4], &[198, 51, 100, 0]);
        assert_eq!(prefix.prefix_len, 25);

        // Out-of-range returns LR_ERR_OTHER.
        assert_eq!(
            unsafe { lr_bgp_message_update_withdrawn_at(m, 2, &raw mut prefix) },
            LR_ERR_OTHER
        );

        // No NLRI to read; the nlri_at reader must also reject the
        // out-of-range index.
        assert_eq!(
            unsafe { lr_bgp_message_update_nlri_at(m, 0, &raw mut prefix) },
            LR_ERR_OTHER
        );

        // Path attributes: the encoder writes ORIGIN + AS_PATH +
        // NEXT_HOP for an announce UPDATE; for a withdraw-only
        // UPDATE there are zero attributes.
        assert_eq!(lr_bgp_message_update_attr_count(m), 0);

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn update_readers_round_trip_announce() {
        let bytes = build_update_announce(
            &[([203, 0, 113, 0], 24)],
            [192, 0, 2, 1],
            &[64512, 64513, 64514],
            0, // IGP
        );
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        assert_eq!(lr_bgp_message_update_nlri_count(m), 1);
        assert_eq!(lr_bgp_message_update_withdrawn_count(m), 0);

        let mut prefix = lr_prefix_t {
            addr: [0u8; 16],
            is_ipv6: 0,
            prefix_len: 0,
        };
        assert_eq!(
            unsafe { lr_bgp_message_update_nlri_at(m, 0, &raw mut prefix) },
            0
        );
        assert_eq!(&prefix.addr[..4], &[203, 0, 113, 0]);
        assert_eq!(prefix.prefix_len, 24);

        // The encoder writes ORIGIN (1) + AS_PATH (2) + NEXT_HOP (3).
        assert!(lr_bgp_message_update_attr_count(m) >= 3);
        let mut found_origin = false;
        let mut found_next_hop = false;
        for i in 0..lr_bgp_message_update_attr_count(m) {
            let mut atype = 0u8;
            let mut aflags = 0u8;
            let mut avalue = lr_bytes_t {
                ptr: std::ptr::null_mut(),
                len: 0,
                cap: 0,
            };
            assert_eq!(
                unsafe {
                    lr_bgp_message_update_attr_at(
                        m,
                        i,
                        &raw mut atype,
                        &raw mut aflags,
                        &raw mut avalue,
                    )
                },
                0
            );
            if atype == 1 {
                found_origin = true;
                assert_eq!(avalue.len, 1, "ORIGIN value is 1 byte");
                assert_eq!(take(&avalue)[0], 0, "ORIGIN=IGP");
            }
            if atype == 3 {
                found_next_hop = true;
                assert_eq!(avalue.len, 4, "NEXT_HOP value is 4 bytes");
                assert_eq!(&take(&avalue)[..], &[192, 0, 2, 1]);
            }
            drop_bytes(avalue);
        }
        assert!(found_origin, "ORIGIN attribute present");
        assert!(found_next_hop, "NEXT_HOP attribute present");

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn update_readers_reject_wrong_variant() {
        let bytes = build_keepalive();
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());
        assert_eq!(lr_bgp_message_update_withdrawn_count(m), 0);
        assert!(last_error().contains("not UPDATE"));
        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn update_attr_at_rejects_null_outputs() {
        let bytes = build_update_announce(&[([203, 0, 113, 0], 24)], [192, 0, 2, 1], &[64512], 0);
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());
        assert_eq!(
            unsafe {
                lr_bgp_message_update_attr_at(
                    m,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            },
            LR_ERR_NULL
        );
        unsafe { lr_bgp_message_free(m) };
    }

    /// Build a BGP UPDATE message carrying an MP_REACH_NLRI attribute
    /// (RFC 4760 section 3) for the given family + next-hop + NLRI list.
    /// `family` selects AFI/SAFI (typically IPv6 unicast), `next_hop`
    /// is the MpNextHop to encode, `nlri` is the NLRI list to advertise.
    /// The resulting UPDATE has no IPv4 NLRI / withdrawn routes - the
    /// MP_REACH_NLRI attribute is the only payload.
    fn build_update_with_mp_reach(
        family: lr_core::nlri::NlriFamily,
        next_hop: lr_bgp::path::MpNextHop,
        nlri: Vec<lr_bgp::message::update::Nlri>,
    ) -> Vec<u8> {
        let mp = lr_bgp::path::MpReach::new(family, next_hop, nlri);
        let attr = lr_bgp::path::PathAttribute::new(
            lr_bgp::path::PathAttrFlags::new().set_optional(true),
            lr_bgp::path::AttrType::MpReachNlri,
            mp.encode(),
        );
        let update = lr_bgp::message::update::Update::new().with_attribute(attr);
        let msg = lr_bgp::BgpMessage::Update(update);
        let codec = BgpC::new();
        codec.encode_vec(&msg).expect("encode UPDATE")
    }

    /// Build a BGP UPDATE carrying an MP_UNREACH_NLRI attribute
    /// (RFC 4760 section 4) for the given family + NLRI list. Pass an empty
    /// NLRI list to produce an End-of-RIB marker for the family.
    fn build_update_with_mp_unreach(
        family: lr_core::nlri::NlriFamily,
        nlri: Vec<lr_bgp::message::update::Nlri>,
    ) -> Vec<u8> {
        let mp = lr_bgp::path::MpUnreach::new(family, nlri);
        let attr = lr_bgp::path::PathAttribute::new(
            lr_bgp::path::PathAttrFlags::new().set_optional(true),
            lr_bgp::path::AttrType::MpUnreachNlri,
            mp.encode(),
        );
        let update = lr_bgp::message::update::Update::new().with_attribute(attr);
        let msg = lr_bgp::BgpMessage::Update(update);
        let codec = BgpC::new();
        codec.encode_vec(&msg).expect("encode UPDATE")
    }

    /// RFC 8277: presence / family / next-hop readers look at the
    /// fixed MP_REACH header, so they stay usable for a labelled family
    /// whose NLRI the plain decoder refuses. NLRI readers still report
    /// zero entries - embedders use the labelled helpers for those.
    #[test]
    fn mp_reach_labelled_family_readers_use_header() {
        let bytes = build_update_with_mp_reach(
            lr_core::nlri::NlriFamily::IPV4_LABELED_UNICAST,
            lr_bgp::path::MpNextHop::V4([192, 0, 2, 1]),
            vec![lr_bgp::message::update::Nlri::plain(
                lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
            )],
        );
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());
        assert_eq!(unsafe { lr_bgp_message_update_mp_reach_present(m) }, 1);

        let mut afi = 0u16;
        let mut safi = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_family(m, &raw mut afi, &raw mut safi) },
            0
        );
        assert_eq!((afi, safi), (1, 4));

        let mut nh = crate::bgp_path::lr_bgp_next_hop_t::default();
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_next_hop(m, &raw mut nh) },
            0
        );
        assert_eq!(nh.present, 1);
        assert_eq!(nh.kind, 0);
        assert_eq!(&nh.addr[..4], &[192, 0, 2, 1]);

        // The raw attribute bytes are still the wire form.
        let mut raw = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let mut typ = 0u8;
        let mut flags = 0u8;
        assert_eq!(
            unsafe {
                lr_bgp_message_update_attr_at(m, 0, &raw mut typ, &raw mut flags, &raw mut raw)
            },
            0
        );
        assert_eq!(typ, 14); // MP_REACH_NLRI
        assert!(!take(&raw).is_empty());
        drop_bytes(raw);
        assert_eq!(lr_bgp_message_update_mp_reach_nlri_count(m), 0);
        unsafe { lr_bgp_message_free(m) };
    }

    /// MP_UNREACH presence and family are header-only too.
    #[test]
    fn mp_unreach_labelled_family_readers_use_header() {
        let bytes = build_update_with_mp_unreach(
            lr_core::nlri::NlriFamily::IPV6_LABELED_UNICAST,
            vec![lr_bgp::message::update::Nlri::plain(
                lr_core::addr::Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    64,
                ),
            )],
        );
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());
        assert_eq!(unsafe { lr_bgp_message_update_mp_unreach_present(m) }, 1);
        let mut afi = 0u16;
        let mut safi = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_unreach_family(m, &raw mut afi, &raw mut safi) },
            0
        );
        assert_eq!((afi, safi), (2, 4));
        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn mp_reach_round_trip_ipv6() {
        // IPv6 unicast MP_REACH with a global v6 next-hop + 2 NLRI entries.
        let bytes = build_update_with_mp_reach(
            lr_core::nlri::NlriFamily::IPV6_UNICAST,
            lr_bgp::path::MpNextHop::V6Global([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]),
            vec![
                lr_bgp::message::update::Nlri::plain(lr_core::addr::Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    64,
                )),
                lr_bgp::message::update::Nlri::plain(lr_core::addr::Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
                    65,
                )),
            ],
        );
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_present(m) },
            1,
            "MP_REACH_NLRI present"
        );
        // No MP_UNREACH in this UPDATE.
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_unreach_present(m) },
            0,
            "MP_UNREACH_NLRI absent"
        );

        let mut afi = 0u16;
        let mut safi = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_family(m, &raw mut afi, &raw mut safi) },
            0
        );
        assert_eq!(afi, 2, "AFI = IPv6");
        assert_eq!(safi, 1, "SAFI = unicast");

        let mut nh = crate::bgp_path::lr_bgp_next_hop_t {
            addr: [0u8; 16],
            kind: 0,
            present: 0,
        };
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_next_hop(m, &raw mut nh) },
            0
        );
        assert_eq!(nh.kind, 1, "V6Global kind");
        assert_eq!(nh.present, 1);
        assert_eq!(
            nh.addr,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );

        assert_eq!(lr_bgp_message_update_mp_reach_nlri_count(m), 2);

        let mut path_id = 0u32;
        let mut prefix = lr_prefix_t {
            addr: [0u8; 16],
            is_ipv6: 0,
            prefix_len: 0,
        };
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_reach_nlri_at(m, 0, &raw mut path_id, &raw mut prefix)
            },
            0
        );
        assert_eq!(path_id, 0, "no Add-Path id");
        assert_eq!(prefix.is_ipv6, 1);
        assert_eq!(prefix.prefix_len, 64);
        assert_eq!(
            prefix.addr,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );

        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_reach_nlri_at(m, 1, &raw mut path_id, &raw mut prefix)
            },
            0
        );
        assert_eq!(prefix.prefix_len, 65);
        assert_eq!(
            prefix.addr,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]
        );

        // Out-of-range returns LR_ERR_OTHER.
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_reach_nlri_at(m, 2, &raw mut path_id, &raw mut prefix)
            },
            LR_ERR_OTHER
        );

        // The MP_UNREACH_NLRI readers must reject this UPDATE (the
        // attribute is absent - LR_ERR_INVALID_HANDLE).
        assert_eq!(lr_bgp_message_update_mp_unreach_nlri_count(m), 0);
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_unreach_nlri_at(m, 0, &raw mut path_id, &raw mut prefix)
            },
            LR_ERR_INVALID_HANDLE
        );

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn mp_unreach_round_trip_ipv6() {
        // IPv6 unicast MP_UNREACH with 2 NLRI entries to withdraw.
        let bytes = build_update_with_mp_unreach(
            lr_core::nlri::NlriFamily::IPV6_UNICAST,
            vec![
                lr_bgp::message::update::Nlri::plain(lr_core::addr::Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    64,
                )),
                lr_bgp::message::update::Nlri::plain(lr_core::addr::Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
                    64,
                )),
            ],
        );
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        assert_eq!(
            unsafe { lr_bgp_message_update_mp_unreach_present(m) },
            1,
            "MP_UNREACH_NLRI present"
        );
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_present(m) },
            0,
            "MP_REACH_NLRI absent"
        );

        let mut afi = 0u16;
        let mut safi = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_unreach_family(m, &raw mut afi, &raw mut safi) },
            0
        );
        assert_eq!(afi, 2, "AFI = IPv6");
        assert_eq!(safi, 1, "SAFI = unicast");

        assert_eq!(lr_bgp_message_update_mp_unreach_nlri_count(m), 2);

        let mut path_id = 0u32;
        let mut prefix = lr_prefix_t {
            addr: [0u8; 16],
            is_ipv6: 0,
            prefix_len: 0,
        };
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_unreach_nlri_at(m, 0, &raw mut path_id, &raw mut prefix)
            },
            0
        );
        assert_eq!(path_id, 0);
        assert_eq!(prefix.is_ipv6, 1);
        assert_eq!(prefix.prefix_len, 64);
        assert_eq!(
            prefix.addr,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );

        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_unreach_nlri_at(m, 1, &raw mut path_id, &raw mut prefix)
            },
            0
        );
        assert_eq!(prefix.prefix_len, 64);
        assert_eq!(
            prefix.addr,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]
        );

        // Out-of-range returns LR_ERR_OTHER.
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_unreach_nlri_at(m, 2, &raw mut path_id, &raw mut prefix)
            },
            LR_ERR_OTHER
        );

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn mp_reach_absent_returns_invalid_handle() {
        // A plain IPv4 UPDATE has no MP_REACH_NLRI attribute.
        let bytes = build_update_announce(&[([203, 0, 113, 0], 24)], [192, 0, 2, 1], &[64512], 0);
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_present(m) },
            0,
            "MP_REACH_NLRI absent"
        );
        assert_eq!(
            lr_bgp_message_update_mp_reach_nlri_count(m),
            0,
            "no NLRI count without the attribute"
        );

        let mut afi = 0u16;
        let mut safi = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_family(m, &raw mut afi, &raw mut safi) },
            LR_ERR_INVALID_HANDLE
        );
        assert!(last_error().contains("no MP_REACH_NLRI"));

        let mut nh = crate::bgp_path::lr_bgp_next_hop_t {
            addr: [0u8; 16],
            kind: 0,
            present: 0,
        };
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_next_hop(m, &raw mut nh) },
            LR_ERR_INVALID_HANDLE
        );

        let mut path_id = 0u32;
        let mut prefix = lr_prefix_t::default();
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_reach_nlri_at(m, 0, &raw mut path_id, &raw mut prefix)
            },
            LR_ERR_INVALID_HANDLE
        );

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn mp_unreach_absent_returns_invalid_handle() {
        // A plain IPv4 withdraw UPDATE has no MP_UNREACH_NLRI attribute.
        let bytes = build_update_withdraw(&[([203, 0, 113, 0], 24)]);
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        assert_eq!(
            unsafe { lr_bgp_message_update_mp_unreach_present(m) },
            0,
            "MP_UNREACH_NLRI absent"
        );
        assert_eq!(
            lr_bgp_message_update_mp_unreach_nlri_count(m),
            0,
            "no NLRI count without the attribute"
        );

        let mut afi = 0u16;
        let mut safi = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_unreach_family(m, &raw mut afi, &raw mut safi) },
            LR_ERR_INVALID_HANDLE
        );
        assert!(last_error().contains("no MP_UNREACH_NLRI"));

        let mut path_id = 0u32;
        let mut prefix = lr_prefix_t::default();
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_unreach_nlri_at(m, 0, &raw mut path_id, &raw mut prefix)
            },
            LR_ERR_INVALID_HANDLE
        );

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn mp_reach_v4_over_v6_next_hop_kind_2() {
        // RFC 5549: MP_REACH_NLRI for IPv4 unicast with a 16-byte IPv6
        // next-hop. kind = 2 (V4OverV6).
        let bytes = build_update_with_mp_reach(
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
            lr_bgp::path::MpNextHop::V4OverV6([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]),
            vec![lr_bgp::message::update::Nlri::plain(
                lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
            )],
        );
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        let mut nh = crate::bgp_path::lr_bgp_next_hop_t {
            addr: [0u8; 16],
            kind: 0,
            present: 0,
        };
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_next_hop(m, &raw mut nh) },
            0
        );
        assert_eq!(nh.kind, 2, "V4OverV6 kind");
        assert_eq!(nh.present, 1);
        assert_eq!(
            nh.addr,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );

        // The IPv4 NLRI entry is decoded as a regular IPv4 prefix.
        assert_eq!(lr_bgp_message_update_mp_reach_nlri_count(m), 1);
        let mut path_id = 0u32;
        let mut prefix = lr_prefix_t::default();
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_reach_nlri_at(m, 0, &raw mut path_id, &raw mut prefix)
            },
            0
        );
        assert_eq!(prefix.is_ipv6, 0, "IPv4 prefix");
        assert_eq!(prefix.prefix_len, 24);
        assert_eq!(&prefix.addr[..4], &[203, 0, 113, 0]);

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn mp_reach_v6_link_local_preserved_on_wire() {
        // draft-ietf-idr-linklocal-capability-06 section 3: the codec
        // classifies a 16-octet MP_REACH_NLRI next-hop by its prefix -
        // an fe80::/10 address decodes as `MpNextHop::V6LinkLocal`
        // (FFI kind=3), and the round-trip preserves that
        // classification (the in-crate test
        // `link_local_sixteen_byte_next_hop_is_classified_by_prefix`
        // pins the same behaviour at the `MpReach` level). The
        // receiver still gates installation on the Link-Local Next Hop
        // capability or a link-local transport (see `fsm.rs`
        // `link_local_next_hop_allowed`); the codec only assigns the
        // variant.
        let bytes = build_update_with_mp_reach(
            lr_core::nlri::NlriFamily::IPV6_UNICAST,
            lr_bgp::path::MpNextHop::V6LinkLocal([
                0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]),
            vec![],
        );
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        let mut nh = crate::bgp_path::lr_bgp_next_hop_t {
            addr: [0u8; 16],
            kind: 0,
            present: 0,
        };
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_next_hop(m, &raw mut nh) },
            0
        );
        // Wire-level preservation: V6LinkLocal encodes as 16 bytes and
        // the fe80::/10 prefix classifies the round-trip back as
        // V6LinkLocal (kind=3).
        assert_eq!(nh.kind, 3, "wire round-trip preserves V6LinkLocal");
        assert_eq!(nh.present, 1);
        assert_eq!(
            nh.addr,
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn mp_reach_v6_global_link_local_drops_link_local_kind_4() {
        // V6GlobalLinkLocal next-hop - only the global half is surfaced
        // in `addr`; the link-local half is dropped (matches the
        // existing `lr_bgp_path_attrs_mp_reach` behaviour).
        let bytes = build_update_with_mp_reach(
            lr_core::nlri::NlriFamily::IPV6_UNICAST,
            lr_bgp::path::MpNextHop::V6GlobalLinkLocal(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
            vec![],
        );
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        let mut nh = crate::bgp_path::lr_bgp_next_hop_t {
            addr: [0u8; 16],
            kind: 0,
            present: 0,
        };
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_next_hop(m, &raw mut nh) },
            0
        );
        assert_eq!(nh.kind, 4, "V6GlobalLinkLocal kind");
        assert_eq!(nh.present, 1);
        // The global half is exposed in `addr`.
        assert_eq!(
            nh.addr,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn mp_reach_eor_marker_present_with_zero_nlri() {
        // An MP_REACH_NLRI with zero NLRI entries - a degenerate case
        // (an empty MP_REACH is not the EoR marker; MP_UNREACH is),
        // but the readers must surface it as present=1 + count=0
        // rather than absent.
        let bytes = build_update_with_mp_reach(
            lr_core::nlri::NlriFamily::IPV6_UNICAST,
            lr_bgp::path::MpNextHop::V6Global([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]),
            vec![],
        );
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_present(m) },
            1,
            "MP_REACH_NLRI present even with zero NLRI"
        );
        assert_eq!(lr_bgp_message_update_mp_reach_nlri_count(m), 0);

        let mut path_id = 0u32;
        let mut prefix = lr_prefix_t::default();
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_reach_nlri_at(m, 0, &raw mut path_id, &raw mut prefix)
            },
            LR_ERR_OTHER,
            "zero-NLRI -> first index out of range"
        );

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn mp_unreach_eor_marker_present_with_zero_nlri() {
        // An MP_UNREACH_NLRI with zero NLRI entries is the End-of-RIB
        // marker for an MP family (RFC 4760 section 4). The `present` reader
        // distinguishes "EoR marker" from "no MP_UNREACH at all".
        let bytes = build_update_with_mp_unreach(lr_core::nlri::NlriFamily::IPV6_UNICAST, vec![]);
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        assert_eq!(
            unsafe { lr_bgp_message_update_mp_unreach_present(m) },
            1,
            "EoR marker is present"
        );
        assert_eq!(lr_bgp_message_update_mp_unreach_nlri_count(m), 0);

        let mut afi = 0u16;
        let mut safi = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_unreach_family(m, &raw mut afi, &raw mut safi) },
            0
        );
        assert_eq!(afi, 2);
        assert_eq!(safi, 1);

        let mut path_id = 0u32;
        let mut prefix = lr_prefix_t::default();
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_unreach_nlri_at(m, 0, &raw mut path_id, &raw mut prefix)
            },
            LR_ERR_OTHER,
            "EoR marker -> first index out of range"
        );

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn mp_reach_nlri_at_rejects_null_outputs() {
        let bytes = build_update_with_mp_reach(
            lr_core::nlri::NlriFamily::IPV6_UNICAST,
            lr_bgp::path::MpNextHop::V6Global([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]),
            vec![lr_bgp::message::update::Nlri::plain(
                lr_core::addr::Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    64,
                ),
            )],
        );
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        let mut path_id = 0u32;
        // NULL out_prefix.
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_reach_nlri_at(m, 0, &raw mut path_id, std::ptr::null_mut())
            },
            LR_ERR_NULL
        );
        // NULL out_path_id.
        let mut prefix = lr_prefix_t::default();
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_reach_nlri_at(m, 0, std::ptr::null_mut(), &raw mut prefix)
            },
            LR_ERR_NULL
        );
        // NULL handle.
        assert_eq!(
            unsafe {
                lr_bgp_message_update_mp_reach_nlri_at(
                    std::ptr::null_mut(),
                    0,
                    &raw mut path_id,
                    &raw mut prefix,
                )
            },
            LR_ERR_NULL
        );
        // NULL next-hop out.
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_next_hop(m, std::ptr::null_mut()) },
            LR_ERR_NULL
        );

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn mp_readers_reject_non_update() {
        // A KEEPALIVE message must reject every MP_REACH/MP_UNREACH reader.
        let bytes = build_keepalive();
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());

        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_present(m) },
            0,
            "non-UPDATE -> present=0"
        );
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_unreach_present(m) },
            0,
            "non-UPDATE -> present=0"
        );
        assert_eq!(lr_bgp_message_update_mp_reach_nlri_count(m), 0);
        assert_eq!(lr_bgp_message_update_mp_unreach_nlri_count(m), 0);

        let mut afi = 0u16;
        let mut safi = 0u8;
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_reach_family(m, &raw mut afi, &raw mut safi) },
            LR_ERR_INVALID_HANDLE
        );
        assert_eq!(
            unsafe { lr_bgp_message_update_mp_unreach_family(m, &raw mut afi, &raw mut safi) },
            LR_ERR_INVALID_HANDLE
        );

        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn free_handles_null_safely() {
        // SAFE no-op on a NULL handle - no UB, no panic, no allocation.
        unsafe { lr_bgp_message_free(std::ptr::null_mut()) };
    }

    #[test]
    fn decode_then_free_does_not_leak() {
        // Sanity check the box/unbox lifecycle on a real message.
        // Repeated decode + free in a loop should not OOM in practice
        // (the test does not assert memory, only that the cycle
        // completes without panicking or returning NULL).
        let bytes = build_open_with_as4(64512, 90, [10, 0, 0, 1]);
        for _ in 0..100 {
            let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
            assert!(!m.is_null());
            unsafe { lr_bgp_message_free(m) };
        }
    }

    #[test]
    fn open_my_as_unwraps_as_trans_for_2_byte_as_with_capability() {
        // A 16-bit AS that ALSO carries the 4-byte-AS capability
        // (e.g. an AS_TRANS upgrade probe from BIRD) must surface
        // the capability's value, not the 16-bit field.
        let open = Open::new(
            lr_core::addr::Asn::new(23456),
            90,
            lr_core::addr::RouterId::from_u32(0x0a000001),
        );
        // Manually attach a Four-Octet-AS capability with AS 4_000_000.
        let mut cap_bytes = vec![65u8, 4];
        cap_bytes.extend_from_slice(&4_000_000u32.to_be_bytes());
        let param = OpenParam {
            param_type: OpenParam::PARAM_TYPE_CAPABILITY,
            value: cap_bytes,
        };
        let mut open = open;
        open.params.push(param);
        let codec = BgpC::new();
        let bytes = codec.encode_vec(&BgpMessage::Open(open)).unwrap();
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());
        let mut asn = 0u32;
        assert_eq!(unsafe { lr_bgp_message_open_my_as(m, &raw mut asn) }, 0);
        assert_eq!(
            asn, 4_000_000,
            "AS_TRANS must be unwrapped to the cap value"
        );
        unsafe { lr_bgp_message_free(m) };
    }

    #[test]
    fn open_my_as_returns_16bit_when_no_capability() {
        // A plain 2-byte AS without the 4-byte-AS capability returns
        // the raw 16-bit field value (no unwrap).
        let mut out = new_out();
        // as4=0 to suppress the capability; 64512 fits in 16 bits.
        assert_eq!(
            unsafe { lr_bgp_encode_open(64512, 90, [10, 0, 0, 1].as_ptr(), 0, &raw mut out) },
            0
        );
        let bytes = take(&out);
        let m = lr_bgp_decode_message(bytes.as_ptr(), bytes.len());
        assert!(!m.is_null());
        let mut asn = 0u32;
        assert_eq!(unsafe { lr_bgp_message_open_my_as(m, &raw mut asn) }, 0);
        assert_eq!(asn, 64512, "no capability -> raw 16-bit field");
        unsafe { lr_bgp_message_free(m) };
    }

    /// Box a hand-built message directly, exercising the box/unbox
    /// path that does not go through `lr_bgp_decode_message`.
    #[test]
    fn box_bgp_message_then_borrow_round_trip() {
        let msg = BgpMessage::Keepalive(Keepalive);
        let m: lr_bgp_message_t = box_bgp_message(msg);
        let mut kind = 0u8;
        assert_eq!(unsafe { lr_bgp_message_type(m, &raw mut kind) }, 0);
        assert_eq!(kind, LR_BGP_MSG_KEEPALIVE);
        unsafe { lr_bgp_message_free(m) };
    }

    // ---- IPv4 NLRI codec (RFC 4271 section 4.3) ----

    #[test]
    fn ffi_encode_ipv4_nlri_round_trip() {
        let prefixes = [
            crate::policy::lr_prefix_t {
                addr: [203, 0, 113, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                is_ipv6: 0,
                prefix_len: 24,
            },
            crate::policy::lr_prefix_t {
                addr: [198, 51, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                is_ipv6: 0,
                prefix_len: 16,
            },
        ];
        let mut out = new_out();
        let rc =
            unsafe { lr_bgp_encode_ipv4_nlri(prefixes.as_ptr(), prefixes.len(), &raw mut out) };
        assert_eq!(rc, 0);
        let bytes = take(&out);
        drop_bytes(out);
        // First prefix 203.0.113.0/24 -> 0x18 (24) + 3 bytes.
        // Second prefix 198.51.100.0/16 -> 0x10 (16) + 2 bytes.
        // Total = 4 + 3 = 7 bytes.
        assert_eq!(bytes.len(), 7);
        assert_eq!(bytes[0], 24); // prefix length
        assert_eq!(bytes[1..4], [203, 0, 113]); // 3 octets of /24
        assert_eq!(bytes[4], 16); // prefix length
        assert_eq!(bytes[5..7], [198, 51]); // 2 octets of /16
    }

    #[test]
    fn ffi_decode_ipv4_nlri_round_trip() {
        // Same wire form the encode test produces.
        let wire: [u8; 7] = [24, 203, 0, 113, 16, 198, 51];
        let mut out = new_out();
        let rc = unsafe { lr_bgp_decode_ipv4_nlri(wire.as_ptr(), wire.len(), &raw mut out) };
        assert_eq!(rc, 0);
        let bytes = take(&out);
        drop_bytes(out);
        // Two prefixes x 18 bytes (16 addr + 1 prefix_len + 1 is_ipv6).
        assert_eq!(bytes.len(), 36);
        // First prefix: 203.0.113.0/24, is_ipv6=0.
        assert_eq!(bytes[0..4], [203, 0, 113, 0]); // addr padded to 16
        assert_eq!(bytes[16], 24); // prefix_len
        assert_eq!(bytes[17], 0); // is_ipv6
                                  // Second prefix: 198.51.100.0/16, is_ipv6=0.
        assert_eq!(bytes[18..20], [198, 51]); // first 2 octets
        assert_eq!(bytes[18 + 16], 16); // prefix_len
        assert_eq!(bytes[18 + 17], 0); // is_ipv6
    }

    #[test]
    fn ffi_encode_ipv4_nlri_rejects_ipv6_prefix() {
        let prefixes = [crate::policy::lr_prefix_t {
            addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            is_ipv6: 1,
            prefix_len: 32,
        }];
        let mut out = new_out();
        let rc =
            unsafe { lr_bgp_encode_ipv4_nlri(prefixes.as_ptr(), prefixes.len(), &raw mut out) };
        assert_eq!(rc, LR_ERR_OTHER);
    }

    #[test]
    fn ffi_encode_ipv4_nlri_rejects_prefix_length_above_32() {
        // A 33-bit IPv4 prefix has no RFC 4271 section 4.3 representation: the
        // entry fails validation before the encoder runs, the
        // last-error string names the offending length, and the C ABI
        // stays panic-free.
        let prefixes = [crate::policy::lr_prefix_t {
            addr: [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            is_ipv6: 0,
            prefix_len: 33,
        }];
        let mut out = new_out();
        let rc =
            unsafe { lr_bgp_encode_ipv4_nlri(prefixes.as_ptr(), prefixes.len(), &raw mut out) };
        assert_eq!(rc, LR_ERR_OTHER);
        let msg = last_error();
        assert!(
            msg.contains("33"),
            "the last-error string must name the offending length, got: {msg}"
        );
    }

    #[test]
    fn ffi_encode_ipv4_nlri_handles_empty_input() {
        let mut out = new_out();
        let rc = unsafe { lr_bgp_encode_ipv4_nlri(std::ptr::null(), 0, &raw mut out) };
        assert_eq!(rc, 0);
        let bytes = take(&out);
        drop_bytes(out);
        assert!(bytes.is_empty());
    }

    #[test]
    fn ffi_decode_ipv4_nlri_rejects_malformed_stream() {
        // Prefix length 40 (> 32) -> invalid for IPv4.
        let bad: [u8; 2] = [40, 0];
        let mut out = new_out();
        let rc = unsafe { lr_bgp_decode_ipv4_nlri(bad.as_ptr(), bad.len(), &raw mut out) };
        assert_eq!(rc, LR_ERR_OTHER);
    }

    #[test]
    fn ffi_encode_ipv4_nlri_handles_null_safely() {
        let mut out = new_out();
        // NULL out -> LR_ERR_NULL.
        let rc = unsafe { lr_bgp_encode_ipv4_nlri(std::ptr::null(), 0, std::ptr::null_mut()) };
        assert_eq!(rc, LR_ERR_NULL);
        // Non-zero count + NULL prefixes -> LR_ERR_NULL.
        let rc = unsafe { lr_bgp_encode_ipv4_nlri(std::ptr::null(), 1, &raw mut out) };
        assert_eq!(rc, LR_ERR_NULL);
    }

    #[test]
    fn ffi_decode_ipv4_nlri_handles_null_safely() {
        let rc = unsafe { lr_bgp_decode_ipv4_nlri(std::ptr::null(), 0, std::ptr::null_mut()) };
        assert_eq!(rc, LR_ERR_NULL);
    }

    // ---- the three round-trip decoders' error contract ----
    //
    // The shared table (module doc): -1 NULL, -6 incomplete
    // ("truncated"), -5 decode failure. -4 is reserved for
    // `LR_ERR_PANIC` (owned by the catch_unwind barrier), so a caller
    // dispatching by the header cannot mistake a decode failure for a
    // caught panic.

    #[test]
    fn ffi_bgp_decode_error_codes() {
        let mut out = new_out();
        // NULL argument -> -1.
        assert_eq!(
            unsafe { lr_bgp_decode(std::ptr::null(), 4, &raw mut out) },
            LR_ERR_NULL
        );
        // An incomplete header -> -6 with "truncated" in last_error.
        let short = [0xffu8; 8];
        assert_eq!(
            unsafe { lr_bgp_decode(short.as_ptr(), short.len(), &raw mut out) },
            LR_ERR_OTHER
        );
        // A well-formed header with an unknown message type -> -5.
        let mut bad = [0xffu8; 19];
        bad[18] = 99;
        assert_eq!(
            unsafe { lr_bgp_decode(bad.as_ptr(), bad.len(), &raw mut out) },
            LR_ERR_CODEC
        );
    }

    #[test]
    fn ffi_ospf_decode_v2_error_codes() {
        let mut out = new_out();
        assert_eq!(
            unsafe { lr_ospf_decode_v2(std::ptr::null(), 4, &raw mut out) },
            LR_ERR_NULL
        );
        let short = [0u8; 8];
        assert_eq!(
            unsafe { lr_ospf_decode_v2(short.as_ptr(), short.len(), &raw mut out) },
            LR_ERR_OTHER
        );
    }

    #[test]
    fn ffi_babel_decode_error_codes() {
        let mut out = new_out();
        assert_eq!(
            unsafe { lr_babel_decode(std::ptr::null(), 4, &raw mut out) },
            LR_ERR_NULL
        );
        // A Babel packet header is 4 bytes (magic + version + body
        // length); anything shorter is an incomplete frame -> -6.
        let short = [0x2au8, 2, 0];
        assert_eq!(
            unsafe { lr_babel_decode(short.as_ptr(), short.len(), &raw mut out) },
            LR_ERR_OTHER
        );
    }

    // ---- the encoder family's error contract ----
    //
    // The shared table (module doc): -1 NULL, -6 rejected parameter,
    // -5 encode failure. A rejection also sets the last-error string
    // naming the value the surface refused.

    #[test]
    fn ffi_bgp_encode_error_codes() {
        let mut out = new_out();
        let id = [10u8, 0, 0, 1];
        let prefixes = [lr_prefix_t {
            addr: [203, 0, 113, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            is_ipv6: 0,
            prefix_len: 24,
        }];
        let nh = [192u8, 0, 2, 1];

        // NULL out-pointer -> LR_ERR_NULL for every builder.
        assert_eq!(lr_bgp_encode_keepalive(std::ptr::null_mut()), LR_ERR_NULL);
        assert_eq!(
            unsafe { lr_bgp_encode_open(64512, 90, id.as_ptr(), 0, std::ptr::null_mut()) },
            LR_ERR_NULL
        );
        assert_eq!(
            unsafe { lr_bgp_encode_notification(6, 3, std::ptr::null(), 0, std::ptr::null_mut()) },
            LR_ERR_NULL
        );
        assert_eq!(
            unsafe { lr_bgp_encode_update_withdraw_v4(prefixes.as_ptr(), 1, std::ptr::null_mut()) },
            LR_ERR_NULL
        );
        assert_eq!(
            unsafe {
                lr_bgp_encode_update_announce_v4(
                    prefixes.as_ptr(),
                    1,
                    nh.as_ptr(),
                    std::ptr::null(),
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                )
            },
            LR_ERR_NULL
        );

        // Rejected parameters -> LR_ERR_OTHER with a last-error
        // string naming the rejected value.
        assert_eq!(
            unsafe { lr_bgp_encode_open(64512, 1, id.as_ptr(), 0, &raw mut out) },
            LR_ERR_OTHER
        );
        assert!(last_error().contains("hold time"), "got: {}", last_error());
        assert_eq!(
            unsafe { lr_bgp_encode_open(4200000000, 90, id.as_ptr(), 0, &raw mut out) },
            LR_ERR_OTHER
        );
        assert!(
            last_error().contains("exceeds 16 bits"),
            "got: {}",
            last_error()
        );
        // A NULL prefix array with a non-zero count is rejected too.
        assert_eq!(
            unsafe { lr_bgp_encode_update_withdraw_v4(std::ptr::null(), 1, &raw mut out) },
            LR_ERR_OTHER
        );
    }
}
