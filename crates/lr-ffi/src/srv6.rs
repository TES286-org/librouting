//! SRv6 codec FFI: `lr_srv6_encode_srh`, `lr_srv6_decode_srh` plus
//! the `Behavior` / `Locator` / `Sid` type-level surface.
//!
//! Stateless. Accepts raw byte slices / SIDs; returns `lr_bytes_t`
//! carrying the SRH wire bytes (RFC 8754 section 2). The C surface is
//! documented in `include/lr_ffi.h` (cbindgen-generated).
//!
//! Every entry point runs inside the crate's `catch_unwind` barrier
//! ([`crate::guarded`]): a panic returns `LR_ERR_PANIC` and sets the
//! thread-local last-error string.

// The closure body passed to `guarded` is wrapped in a single `unsafe`
// block to mirror the `pub unsafe extern "C" fn` shape - the inner
// `unsafe { ... }` blocks would otherwise trip `unused_unsafe` under
// the crate's `-D warnings` clippy gate.
#![allow(unused_unsafe)]

use lr_srv6::{Behavior, Locator, Sid, Srh};

use crate::error::{name_ptr, set_last_error, LrError, LR_ERR_PANIC};
use crate::guarded;
use crate::handle::lr_bytes_t;

/// Encode an SRH from a list of SID bytes. Each SID is 16 bytes; the
/// caller passes a flat `data` of `len = n * 16` bytes. The encoded
/// SRH (RFC 8754 section 2 wire form) is written to `*out`.
///
/// Returns 0 on success, negative on error:
/// - `-1`: null pointer, `len` not a multiple of 16, or more SID
///   bytes than the wire maximum `LR_SRV6_MAX_SEGMENTS` allows.
/// - `-4`: panic.
/// - `LR_ERR_CODEC` (-5): SRH encode error (set via `lr_last_error`).
#[no_mangle]
pub extern "C" fn lr_srv6_encode_srh(data: *const u8, len: usize, out: *mut lr_bytes_t) -> i32 {
    guarded(
        || {
            if data.is_null() || out.is_null() {
                return -1;
            }
            if !len.is_multiple_of(16) {
                set_last_error("SRH input length must be a multiple of 16".into());
                return -1;
            }
            // `len / 16` above the wire maximum would abort inside
            // `Vec::with_capacity` before `Srh::new` could answer its
            // own too-many-segments error - an abort under
            // `panic = "abort"` that defeats the error contract. The
            // caller takes `len` straight from C.
            if len / 16 > crate::srv6_constants::LR_SRV6_MAX_SEGMENTS {
                set_last_error(format!(
                    "SRH input length {len} carries more than the {}-segment maximum",
                    crate::srv6_constants::LR_SRV6_MAX_SEGMENTS
                ));
                return -1;
            }
            let slice = unsafe { core::slice::from_raw_parts(data, len) };
            let mut sids = Vec::with_capacity(len / 16);
            for chunk in slice.as_chunks::<16>().0 {
                sids.push(Sid::from_octets(*chunk));
            }
            match Srh::new(sids) {
                Ok(srh) => match srh.encode_vec() {
                    Ok(bytes) => {
                        unsafe { *out = lr_bytes_t::from_vec(bytes) }
                        0
                    }
                    Err(e) => {
                        set_last_error(e.to_string());
                        LrError::Codec as i32
                    }
                },
                Err(e) => {
                    set_last_error(e.to_string());
                    LrError::Codec as i32
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Decode an SRH from `data` (RFC 8754 section 2 wire form). On success,
/// writes a freshly-allocated `lr_bytes_t` to `*out` carrying the
/// segment list bytes (16 octets per SID, concatenated in wire
/// order). The TLV bytes are appended after the segment list so the
/// caller can recover the full SRH body, but the typical caller
/// only needs the segment list.
///
/// Returns 0 on success, negative on error:
/// - `-1`: null pointer.
/// - `-3`: input too short.
/// - `-4`: panic.
/// - `LR_ERR_CODEC` (-5): SRH decode error (set via `lr_last_error`).
#[no_mangle]
pub extern "C" fn lr_srv6_decode_srh(data: *const u8, len: usize, out: *mut lr_bytes_t) -> i32 {
    guarded(
        || {
            if data.is_null() || out.is_null() {
                return -1;
            }
            let slice = unsafe { core::slice::from_raw_parts(data, len) };
            match Srh::decode(slice) {
                Ok(srh) => {
                    let mut bytes = Vec::with_capacity(srh.len() * 16);
                    for sid in srh.segments.iter() {
                        bytes.extend_from_slice(sid.as_bytes());
                    }
                    bytes.extend_from_slice(&srh.tlvs);
                    unsafe { *out = lr_bytes_t::from_vec(bytes) }
                    0
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    -5
                }
            }
        },
        LR_ERR_PANIC,
    )
}

// ---- Behavior (RFC 8986 endpoint behavior registry) ----

/// Look up a `Behavior` by its 16-bit wire value (RFC 8986 section 9.2,
/// IANA registry). Returns 1 when the value maps to a known behavior,
/// 0 when it is unassigned. The 16-bit wire value is written to
/// `*out_value` and the behavior's mnemonic name (e.g. `"End"`,
/// `"End.X with PSP"`) is written to `*out_name` as a NUL-terminated
/// C string copied into the caller-supplied `name_cap`-byte buffer.
///
/// # Safety
/// `out_name` must point to at least `name_cap` writable bytes (NULL
/// skips the name copy). `out_value` must be a writable `uint16_t*`
/// (NULL skips the value copy).
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_behavior_from_wire(
    wire: u16,
    out_value: *mut u16,
    out_name: *mut std::os::raw::c_char,
    name_cap: usize,
) -> u8 {
    guarded(
        || {
            let Some(b) = Behavior::from_wire(wire) else {
                return 0;
            };
            if !out_value.is_null() {
                unsafe { *out_value = b.wire_value() };
            }
            if !out_name.is_null() && name_cap > 0 {
                let name = b.name();
                let bytes = name.as_bytes();
                let take = bytes.len().min(name_cap - 1);
                unsafe {
                    // `out_name` is `*mut c_char`; use `.cast()` so the
                    // source compiles on both signed-char (x86_64,
                    // aarch64) and unsigned-char (riscv64, powerpc64)
                    // targets without clippy::unnecessary_cast firing.
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_name.cast::<u8>(), take);
                    *out_name.cast::<u8>().add(take) = 0;
                }
            }
            1
        },
        0,
    )
}

/// Get the 16-bit wire value of a `Behavior`. The behavior is identified
/// by its wire value `wire` - invalid values return 0.
#[no_mangle]
pub extern "C" fn lr_srv6_behavior_wire_value(wire: u16) -> u16 {
    guarded(
        || {
            Behavior::from_wire(wire)
                .map(|b| b.wire_value())
                .unwrap_or(0)
        },
        0,
    )
}

/// True when `wire` is one of the PSP-flavored End.* behaviors (PSP =
/// Penultimate Segment Pop, RFC 8986 section 4.16). Returns 0 for unknown
/// values.
#[no_mangle]
pub extern "C" fn lr_srv6_behavior_is_psp(wire: u16) -> u8 {
    guarded(
        || {
            Behavior::from_wire(wire)
                .map(|b| b.is_psp() as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// True when `wire` is one of the USP-flavored End.* behaviors (USP =
/// Ultimate Segment Pop, RFC 8986 section 4.16).
#[no_mangle]
pub extern "C" fn lr_srv6_behavior_is_usp(wire: u16) -> u8 {
    guarded(
        || {
            Behavior::from_wire(wire)
                .map(|b| b.is_usp() as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// True when `wire` is one of the USD-flavored End.* behaviors (USD =
/// Ultimate Segment Decap, RFC 8986 section 4.16).
#[no_mangle]
pub extern "C" fn lr_srv6_behavior_is_usd(wire: u16) -> u8 {
    guarded(
        || {
            Behavior::from_wire(wire)
                .map(|b| b.is_usd() as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// True when `wire` is a decap behavior (End.D*, RFC 8986 sections 4.5-4.13).
#[no_mangle]
pub extern "C" fn lr_srv6_behavior_is_decap(wire: u16) -> u8 {
    guarded(
        || {
            Behavior::from_wire(wire)
                .map(|b| b.is_decap() as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// True when `wire` is a cross-connect behavior (End.X*, RFC 8986 section 4.2).
#[no_mangle]
pub extern "C" fn lr_srv6_behavior_is_cross_connect(wire: u16) -> u8 {
    guarded(
        || {
            Behavior::from_wire(wire)
                .map(|b| b.is_cross_connect() as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// True when `wire` is a table-lookup behavior (End.DT*, RFC 8986
/// sections 4.7-4.9).
#[no_mangle]
pub extern "C" fn lr_srv6_behavior_is_table_lookup(wire: u16) -> u8 {
    guarded(
        || {
            Behavior::from_wire(wire)
                .map(|b| b.is_table_lookup() as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// Write the behavior's mnemonic name (e.g. `"End"`, `"End.DX6"`) into
/// the caller-supplied buffer. Returns the number of bytes written
/// (excluding the NUL terminator), or 0 if `wire` is unknown or
/// `out_name` is NULL.
///
/// # Safety
/// `out_name` must point to at least `name_cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_behavior_name(
    wire: u16,
    out_name: *mut std::os::raw::c_char,
    name_cap: usize,
) -> usize {
    guarded(
        || unsafe {
            let Some(b) = Behavior::from_wire(wire) else {
                return 0;
            };
            if out_name.is_null() || name_cap == 0 {
                return 0;
            }
            let name = b.name();
            let bytes = name.as_bytes();
            let take = bytes.len().min(name_cap - 1);
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_name.cast::<u8>(), take);
                *out_name.cast::<u8>().add(take) = 0;
            }
            take
        },
        0,
    )
}

// ---- Sid (RFC 8754 section 3) ----

/// Construct a `Sid` from 16 raw octets.
///
/// # Safety
/// `octets` must point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_sid_new(octets: *const u8) -> *mut OpaqueSrv6Sid {
    guarded(
        || unsafe {
            if octets.is_null() {
                return std::ptr::null_mut();
            }
            let mut buf = [0u8; 16];
            let src = unsafe { std::slice::from_raw_parts(octets, 16) };
            buf.copy_from_slice(src);
            Box::into_raw(Box::new(Sid::from_octets(buf))) as *mut OpaqueSrv6Sid
        },
        std::ptr::null_mut(),
    )
}

/// Opaque `Sid` handle.
#[repr(C)]
pub struct OpaqueSrv6Sid {
    _private: [u8; 0],
}

pub type lr_srv6_sid_t = *mut OpaqueSrv6Sid;

/// Write the SID's 16 octets to `out_octets`.
///
/// # Safety
/// `sid` must be a valid handle. `out_octets` must point to 16 writable
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_sid_octets(sid: lr_srv6_sid_t, out_octets: *mut u8) -> i32 {
    guarded(
        || unsafe {
            if sid.is_null() || out_octets.is_null() {
                return LrError::Null as i32;
            }
            let s = unsafe { &*(sid as *const Sid) };
            let octets = s.octets();
            unsafe {
                std::ptr::copy_nonoverlapping(octets.as_ptr(), out_octets, 16);
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// 1 when `sid` is the unspecified SID (`::`), 0 otherwise.
///
/// # Safety
/// `sid` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_sid_is_unspecified(sid: lr_srv6_sid_t) -> u8 {
    guarded(
        || unsafe {
            if sid.is_null() {
                return 0;
            }
            let s = unsafe { &*(sid as *const Sid) };
            s.is_unspecified() as u8
        },
        0,
    )
}

/// Drop a boxed `Sid`. Safe to call with NULL.
///
/// # Safety
/// `sid` must have been produced by [`lr_srv6_sid_new`] and must not
/// be used after this call.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_sid_free(sid: lr_srv6_sid_t) {
    guarded(
        || unsafe {
            if sid.is_null() {
                return;
            }
            let boxed: Box<Sid> = Box::from_raw(sid as *mut Sid);
            drop(boxed);
        },
        (),
    )
}

// ---- Locator (RFC 8754 section 3.1) ----

/// Opaque `Locator` handle.
#[repr(C)]
pub struct OpaqueSrv6Locator {
    _private: [u8; 0],
}

pub type lr_srv6_locator_t = *mut OpaqueSrv6Locator;

/// Construct a `Locator` from a 16-byte address and a block-bit width.
/// Returns NULL when `block_bits > 128` or `addr` is NULL.
///
/// # Safety
/// `addr` must point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_locator_new(addr: *const u8, block_bits: u8) -> lr_srv6_locator_t {
    guarded(
        || unsafe {
            if addr.is_null() {
                return std::ptr::null_mut();
            }
            let mut buf = [0u8; 16];
            let src = unsafe { std::slice::from_raw_parts(addr, 16) };
            buf.copy_from_slice(src);
            match Locator::new(buf, block_bits) {
                Some(l) => Box::into_raw(Box::new(l)) as lr_srv6_locator_t,
                None => std::ptr::null_mut(),
            }
        },
        std::ptr::null_mut(),
    )
}

/// Drop a boxed `Locator`. Safe to call with NULL.
///
/// # Safety
/// `loc` must have been produced by [`lr_srv6_locator_new`] and must
/// not be used after this call.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_locator_free(loc: lr_srv6_locator_t) {
    guarded(
        || unsafe {
            if loc.is_null() {
                return;
            }
            let boxed: Box<Locator> = Box::from_raw(loc as *mut Locator);
            drop(boxed);
        },
        (),
    )
}

/// Write the locator's 16-byte address to `out_addr`.
///
/// # Safety
/// `loc` must be a valid handle. `out_addr` must point to 16 writable
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_locator_addr(loc: lr_srv6_locator_t, out_addr: *mut u8) -> i32 {
    guarded(
        || unsafe {
            if loc.is_null() || out_addr.is_null() {
                return LrError::Null as i32;
            }
            let l = unsafe { &*(loc as *const Locator) };
            let addr = l.addr();
            unsafe {
                std::ptr::copy_nonoverlapping(addr.as_ptr(), out_addr, 16);
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Read the locator's block-bit width.
///
/// # Safety
/// `loc` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_locator_block_bits(loc: lr_srv6_locator_t) -> u8 {
    guarded(
        || unsafe {
            if loc.is_null() {
                return 0;
            }
            let l = unsafe { &*(loc as *const Locator) };
            l.block_bits()
        },
        0,
    )
}

/// 1 when `sid` falls inside this locator, 0 otherwise. Returns 0 on a
/// NULL handle.
///
/// # Safety
/// `loc` and `sid` must be valid handles.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_locator_contains_sid(
    loc: lr_srv6_locator_t,
    sid: lr_srv6_sid_t,
) -> u8 {
    guarded(
        || unsafe {
            if loc.is_null() || sid.is_null() {
                return 0;
            }
            let l = unsafe { &*(loc as *const Locator) };
            let s = unsafe { &*(sid as *const Sid) };
            l.contains_sid(*s) as u8
        },
        0,
    )
}

/// Build a SID by combining this locator's prefix with a 16-byte tail.
/// Returns NULL on a NULL locator or when the tail address is NULL.
///
/// # Safety
/// `loc` must be a valid handle. `tail` must point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_locator_sid_with_tail(
    loc: lr_srv6_locator_t,
    tail: *const u8,
) -> lr_srv6_sid_t {
    guarded(
        || unsafe {
            if loc.is_null() || tail.is_null() {
                return std::ptr::null_mut();
            }
            let l = unsafe { &*(loc as *const Locator) };
            let mut buf = [0u8; 16];
            let src = unsafe { std::slice::from_raw_parts(tail, 16) };
            buf.copy_from_slice(src);
            let sid = l.sid_with_tail(buf);
            Box::into_raw(Box::new(sid)) as lr_srv6_sid_t
        },
        std::ptr::null_mut(),
    )
}

/// Construct a locator from a SID and a block-bits count (RFC 8754
/// section 3.1). Returns NULL on a NULL `sid` handle or when the SID cannot
/// host a locator of the requested width.
///
/// # Safety
/// `sid` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_locator_from_sid(
    sid: lr_srv6_sid_t,
    block_bits: u8,
) -> lr_srv6_locator_t {
    guarded(
        || unsafe {
            if sid.is_null() {
                return std::ptr::null_mut();
            }
            let s = unsafe { &*(sid as *const Sid) };
            match Locator::from_sid(*s, block_bits) {
                Some(l) => Box::into_raw(Box::new(l)) as lr_srv6_locator_t,
                None => std::ptr::null_mut(),
            }
        },
        std::ptr::null_mut(),
    )
}

/// The locator's block byte width (block_bits / 8, rounded up).
/// Returns 0 on a NULL handle.
///
/// # Safety
/// `loc` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_locator_block_bytes(loc: lr_srv6_locator_t) -> usize {
    guarded(
        || unsafe {
            if loc.is_null() {
                return 0;
            }
            let l = unsafe { &*(loc as *const Locator) };
            l.block_bytes()
        },
        0,
    )
}

/// Build a SID by combining this locator with a 32-bit function
/// index (RFC 8754 section 3.2). The index is placed in the function-bits
/// portion of the SID. Returns NULL when the locator cannot host
/// the index (e.g. the locator's block width leaves no room).
///
/// # Safety
/// `loc` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_locator_sid_with_index(
    loc: lr_srv6_locator_t,
    function_index: u32,
) -> lr_srv6_sid_t {
    guarded(
        || unsafe {
            if loc.is_null() {
                return std::ptr::null_mut();
            }
            let l = unsafe { &*(loc as *const Locator) };
            match l.sid_with_index(function_index) {
                Some(sid) => Box::into_raw(Box::new(sid)) as lr_srv6_sid_t,
                None => std::ptr::null_mut(),
            }
        },
        std::ptr::null_mut(),
    )
}

/// Compute the (offset, length) byte range of the locator inside a
/// SID, given the locator's block-bits count. Writes the offset and
/// length to `*out_offset` and `*out_len`. Returns 1 on success, 0
/// when the locator block-bits value is invalid for this SID.
///
/// # Safety
/// `sid` must be a valid handle. `out_offset` and `out_len` must
/// point to writable `uintptr_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_sid_locator_slice(
    sid: lr_srv6_sid_t,
    locator_block_bits: u8,
    out_offset: *mut usize,
    out_len: *mut usize,
) -> u8 {
    guarded(
        || unsafe {
            if sid.is_null() || out_offset.is_null() || out_len.is_null() {
                return 0;
            }
            let s = unsafe { &*(sid as *const Sid) };
            match s.locator_slice(locator_block_bits) {
                Some((off, len)) => {
                    unsafe {
                        *out_offset = off;
                        *out_len = len;
                    }
                    1
                }
                None => 0,
            }
        },
        0,
    )
}

/// Build a SID by concatenating a locator byte string and a tail byte
/// string, given the locator's block-bits count. The locator and tail
/// lengths are passed explicitly so the C ABI mirrors the Rust
/// `Sid::from_locator_tail(locator: &[u8], tail: &[u8], block_bits)`
/// shape - the caller does not have to remember a "16-byte buffer"
/// contract. Returns NULL when the widths are inconsistent
/// (`locator.len() != block_bits / 8` or `tail.len() + loc_bytes != 16`).
///
/// # Safety
/// `locator` must point to `locator_len` readable bytes; `tail` must
/// point to `tail_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_sid_from_locator_tail(
    locator: *const u8,
    locator_len: usize,
    tail: *const u8,
    tail_len: usize,
    locator_block_bits: u8,
) -> lr_srv6_sid_t {
    guarded(
        || unsafe {
            if locator.is_null() || tail.is_null() {
                return std::ptr::null_mut();
            }
            let loc_bytes = unsafe { core::slice::from_raw_parts(locator, locator_len) };
            let tail_bytes = unsafe { core::slice::from_raw_parts(tail, tail_len) };
            match Sid::from_locator_tail(loc_bytes, tail_bytes, locator_block_bits) {
                Some(sid) => Box::into_raw(Box::new(sid)) as lr_srv6_sid_t,
                None => std::ptr::null_mut(),
            }
        },
        std::ptr::null_mut(),
    )
}

/// True when the SID lives inside the locator byte string of width
/// `locator_block_bits`. The `locator` pointer must point to
/// `locator_len` readable bytes; `locator_len` MUST equal
/// `block_bits / 8` (the Rust API enforces this - a mismatched length
/// returns `false` rather than reading past the buffer).
///
/// # Safety
/// `sid` must be a valid handle. `locator` must point to
/// `locator_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_sid_is_inside_locator(
    sid: lr_srv6_sid_t,
    locator: *const u8,
    locator_len: usize,
    locator_block_bits: u8,
) -> u8 {
    guarded(
        || unsafe {
            if sid.is_null() || locator.is_null() {
                return 0;
            }
            if locator_block_bits > 128 || !locator_block_bits.is_multiple_of(8) {
                return 0;
            }
            let loc_bytes = (locator_block_bits / 8) as usize;
            if locator_len != loc_bytes {
                return 0;
            }
            let s = unsafe { &*(sid as *const Sid) };
            let loc_slice = unsafe { core::slice::from_raw_parts(locator, loc_bytes) };
            s.is_inside_locator(loc_slice, locator_block_bits) as u8
        },
        0,
    )
}

/// Read the SID's byte slice as a `*const uint8_t` pointer (16 bytes
/// readable). The pointer is valid as long as the SID handle is alive.
/// Returns NULL on a NULL sid handle.
///
/// # Safety
/// `sid` must be a valid handle. The caller must not free the returned
/// pointer, which borrows from the SID handle.
#[no_mangle]
pub unsafe extern "C" fn lr_srv6_sid_as_ptr(sid: lr_srv6_sid_t) -> *const u8 {
    guarded(
        || unsafe {
            if sid.is_null() {
                return std::ptr::null();
            }
            let s = unsafe { &*(sid as *const Sid) };
            s.as_bytes().as_ptr()
        },
        std::ptr::null(),
    )
}

// ---- Parse-error name accessors (the bgp_enums.rs pattern) ----
//
// SidParseError / LocatorParseError are not #[repr(i32)] so they cannot
// be cast from an integer; the FFI exposes a fixed wire code per variant
// and the name accessor returns the documented variant name.

#[no_mangle]
pub extern "C" fn lr_srv6_sid_parse_error_name(v: i32) -> *const std::os::raw::c_char {
    guarded(
        || {
            let s = match v {
                1 => "Empty",
                2 => "DoubleDoubleColon",
                3 => "BadHextet",
                4 => "WrongLength",
                _ => "unknown",
            };
            name_ptr(s)
        },
        std::ptr::null(),
    )
}

#[no_mangle]
pub extern "C" fn lr_srv6_locator_parse_error_name(v: i32) -> *const std::os::raw::c_char {
    guarded(
        || {
            let s = match v {
                1 => "MissingPrefixLen",
                2 => "BadAddr",
                3 => "BadPrefixLen",
                _ => "unknown",
            };
            name_ptr(s)
        },
        std::ptr::null(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SAFETY: the tests read NUL-terminated C strings produced by
    /// name_ptr(); the buffers live until the next call on the same
    /// thread, which is fine for a sequential test.
    unsafe fn name_to_string(p: *const std::os::raw::c_char) -> String {
        if p.is_null() {
            return "<null>".to_string();
        }
        std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
    }
    use core::str::FromStr;

    /// Reclaim a `lr_bytes_t` into a Rust `Vec<u8>` for assertions.
    /// Takes ownership - the caller must not use the handle afterwards.
    unsafe fn bytes_to_vec(b: &mut lr_bytes_t) -> Vec<u8> {
        if b.ptr.is_null() {
            return Vec::new();
        }
        let v = unsafe { Vec::from_raw_parts(b.ptr, b.len, b.cap) };
        b.ptr = std::ptr::null_mut();
        b.len = 0;
        b.cap = 0;
        v
    }

    #[test]
    fn ffi_srh_roundtrip() {
        let sid1 = Sid::from_str("fcbb:bb00::1").unwrap();
        let sid2 = Sid::from_str("fcbb:bb01::1").unwrap();
        let mut input = Vec::new();
        input.extend_from_slice(sid1.as_bytes());
        input.extend_from_slice(sid2.as_bytes());
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = lr_srv6_encode_srh(input.as_ptr(), input.len(), &mut out);
        assert_eq!(rc, 0);
        // SAFETY: `out` was populated by `lr_srv6_encode_srh` above and
        // owns its bytes; we reclaim them into a Vec for assertions and
        // null out the handle so the cleanup is no-op.
        let srh_bytes = unsafe { bytes_to_vec(&mut out) };
        // SRH length: 8 fixed + 2*16 segments = 40.
        assert_eq!(srh_bytes.len(), 40);
        // Routing type at offset 2.
        assert_eq!(srh_bytes[2], lr_srv6::SRH_ROUTING_TYPE);

        // Decode back.
        let mut out2 = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = lr_srv6_decode_srh(srh_bytes.as_ptr(), srh_bytes.len(), &mut out2);
        assert_eq!(rc, 0);
        let decoded = unsafe { bytes_to_vec(&mut out2) };
        assert_eq!(decoded, input);
    }

    #[test]
    fn ffi_srh_encode_rejects_bad_length() {
        let input = [0u8; 17]; // not a multiple of 16
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = lr_srv6_encode_srh(input.as_ptr(), input.len(), &mut out);
        assert_eq!(rc, -1);
    }

    #[test]
    fn ffi_srh_encode_rejects_null() {
        let rc = lr_srv6_encode_srh(core::ptr::null(), 0, core::ptr::null_mut());
        assert_eq!(rc, -1);
    }

    /// `len` comes straight from C. A length above the wire maximum's
    /// byte width would reach `Vec::with_capacity(len / 16)` and abort
    /// the process on capacity overflow before `Srh::new` can answer
    /// its own too-many-segments error. The gate answers -1 with the
    /// length named in the last-error string; `data` points at one
    /// valid SID and nothing is read.
    #[test]
    fn ffi_srh_encode_rejects_len_above_the_wire_maximum() {
        let one_sid = [0u8; 16];
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        // (MAX_SEGMENTS + 1) * 16 bytes: a multiple of 16 one segment
        // past the maximum.
        let hostile_len = (crate::srv6_constants::LR_SRV6_MAX_SEGMENTS + 1) * 16;
        let rc = lr_srv6_encode_srh(one_sid.as_ptr(), hostile_len, &mut out);
        assert_eq!(rc, -1);
        assert!(out.ptr.is_null());
        assert_eq!(
            crate::srv6_constants::lr_srv6_srh_last_err_code(),
            crate::srv6_constants::LR_SRV6_SRH_ERR_TOO_MANY_SEGMENTS
        );
        // The maximum itself is accepted.
        let max_sids = [0u8; 16 * crate::srv6_constants::LR_SRV6_MAX_SEGMENTS];
        let rc = lr_srv6_encode_srh(max_sids.as_ptr(), max_sids.len(), &mut out);
        assert_eq!(rc, 0);
        let _ = unsafe { bytes_to_vec(&mut out) };
    }

    // ---- Behavior / Sid / Locator type-level tests ----

    #[test]
    fn ffi_behavior_from_wire_returns_known() {
        let mut v: u16 = 0;
        let mut name = [0u8; 64];
        let rc = unsafe {
            lr_srv6_behavior_from_wire(
                1, // End
                &raw mut v,
                name.as_mut_ptr() as *mut std::os::raw::c_char,
                name.len(),
            )
        };
        assert_eq!(rc, 1);
        assert_eq!(v, 1);
        let nul = name.iter().position(|&b| b == 0).unwrap();
        assert_eq!(&name[..nul], b"End");
    }

    #[test]
    fn ffi_behavior_from_wire_returns_zero_for_unknown() {
        let rc =
            unsafe { lr_srv6_behavior_from_wire(0, std::ptr::null_mut(), std::ptr::null_mut(), 0) };
        assert_eq!(rc, 0);
    }

    #[test]
    fn ffi_behavior_is_psp() {
        assert_eq!(lr_srv6_behavior_is_psp(2), 1); // EndPsp
        assert_eq!(lr_srv6_behavior_is_psp(1), 0); // End (no PSP)
    }

    #[test]
    fn ffi_behavior_is_decap() {
        // End.DX6 = 16, End.DX4 = 17, End.DT6 = 18.
        assert_eq!(lr_srv6_behavior_is_decap(16), 1);
        assert_eq!(lr_srv6_behavior_is_decap(17), 1);
        assert_eq!(lr_srv6_behavior_is_decap(18), 1);
        assert_eq!(lr_srv6_behavior_is_decap(1), 0); // End
    }

    #[test]
    fn ffi_behavior_is_cross_connect() {
        // End.X = 5, End.X with PSP = 6.
        assert_eq!(lr_srv6_behavior_is_cross_connect(5), 1);
        assert_eq!(lr_srv6_behavior_is_cross_connect(6), 1);
        assert_eq!(lr_srv6_behavior_is_cross_connect(1), 0);
    }

    #[test]
    fn ffi_behavior_name_writes_buffer() {
        let mut name = [0u8; 32];
        let n = unsafe {
            lr_srv6_behavior_name(
                16, // End.DX6
                name.as_mut_ptr() as *mut std::os::raw::c_char,
                name.len(),
            )
        };
        assert_eq!(n, 7); // "End.DX6"
        assert_eq!(&name[..n], b"End.DX6");
    }

    #[test]
    fn ffi_sid_roundtrip() {
        let octets: [u8; 16] = [0xfc, 0xbb, 0xbb, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let sid = unsafe { lr_srv6_sid_new(octets.as_ptr()) };
        assert!(!sid.is_null());
        let mut out = [0u8; 16];
        unsafe {
            assert_eq!(lr_srv6_sid_octets(sid, out.as_mut_ptr()), 0);
            assert_eq!(out, octets);
            assert_eq!(lr_srv6_sid_is_unspecified(sid), 0);
            lr_srv6_sid_free(sid);
        }
    }

    #[test]
    fn ffi_sid_is_unspecified_for_zero() {
        let octets: [u8; 16] = [0; 16];
        let sid = unsafe { lr_srv6_sid_new(octets.as_ptr()) };
        unsafe {
            assert_eq!(lr_srv6_sid_is_unspecified(sid), 1);
            lr_srv6_sid_free(sid);
        }
    }

    #[test]
    fn ffi_sid_new_returns_null_on_null() {
        let sid = unsafe { lr_srv6_sid_new(core::ptr::null()) };
        assert!(sid.is_null());
    }

    #[test]
    fn ffi_locator_roundtrip() {
        let addr: [u8; 16] = [0xfc, 0xbb, 0xbb, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let loc = unsafe { lr_srv6_locator_new(addr.as_ptr(), 32) };
        assert!(!loc.is_null());
        let mut out = [0u8; 16];
        unsafe {
            assert_eq!(lr_srv6_locator_addr(loc, out.as_mut_ptr()), 0);
            assert_eq!(out, addr);
            assert_eq!(lr_srv6_locator_block_bits(loc), 32);
            lr_srv6_locator_free(loc);
        }
    }

    #[test]
    fn ffi_locator_rejects_oversize_block_bits() {
        let addr: [u8; 16] = [0; 16];
        let loc = unsafe { lr_srv6_locator_new(addr.as_ptr(), 200) };
        assert!(loc.is_null());
    }

    #[test]
    fn ffi_locator_contains_sid() {
        // Locator fcbb:bb00::/32 should contain fcbb:bb00::1.
        let loc_addr: [u8; 16] = [0xfc, 0xbb, 0xbb, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let sid_octets: [u8; 16] = [0xfc, 0xbb, 0xbb, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let loc = unsafe { lr_srv6_locator_new(loc_addr.as_ptr(), 32) };
        let sid = unsafe { lr_srv6_sid_new(sid_octets.as_ptr()) };
        unsafe {
            assert_eq!(lr_srv6_locator_contains_sid(loc, sid), 1);
            lr_srv6_locator_free(loc);
            lr_srv6_sid_free(sid);
        }
    }

    #[test]
    fn ffi_locator_sid_with_tail() {
        let loc_addr: [u8; 16] = [0xfc, 0xbb, 0xbb, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let tail: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let loc = unsafe { lr_srv6_locator_new(loc_addr.as_ptr(), 32) };
        let sid = unsafe { lr_srv6_locator_sid_with_tail(loc, tail.as_ptr()) };
        assert!(!sid.is_null());
        let mut out = [0u8; 16];
        unsafe {
            assert_eq!(lr_srv6_sid_octets(sid, out.as_mut_ptr()), 0);
            // First 4 bytes are the locator prefix; last byte is the tail's last byte.
            assert_eq!(&out[..4], &loc_addr[..4]);
            assert_eq!(out[15], 1);
            lr_srv6_sid_free(sid);
            lr_srv6_locator_free(loc);
        }
    }

    #[test]
    fn ffi_sid_free_handles_null() {
        unsafe { lr_srv6_sid_free(std::ptr::null_mut()) };
    }

    #[test]
    fn ffi_locator_free_handles_null() {
        unsafe { lr_srv6_locator_free(std::ptr::null_mut()) };
    }

    #[test]
    fn ffi_locator_from_sid_round_trip() {
        let loc_addr: [u8; 16] = [0xfc, 0xbb, 0xbb, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let loc = unsafe { lr_srv6_locator_new(loc_addr.as_ptr(), 32) };
        assert!(!loc.is_null());
        // Build a SID from the locator + a tail.
        let tail: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let sid = unsafe { lr_srv6_locator_sid_with_tail(loc, tail.as_ptr()) };
        assert!(!sid.is_null());
        // Reconstruct a locator from the SID.
        let loc2 = unsafe { lr_srv6_locator_from_sid(sid, 32) };
        assert!(!loc2.is_null());
        let mut out_addr = [0u8; 16];
        unsafe {
            assert_eq!(lr_srv6_locator_addr(loc2, out_addr.as_mut_ptr()), 0);
            assert_eq!(&out_addr[..4], &loc_addr[..4]);
            lr_srv6_locator_free(loc2);
            lr_srv6_sid_free(sid);
            lr_srv6_locator_free(loc);
        }
    }

    #[test]
    fn ffi_locator_block_bytes() {
        let loc_addr: [u8; 16] = [0xfc, 0xbb, 0xbb, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let loc = unsafe { lr_srv6_locator_new(loc_addr.as_ptr(), 32) };
        assert_eq!(unsafe { lr_srv6_locator_block_bytes(loc) }, 4);
        unsafe { lr_srv6_locator_free(loc) };
    }

    #[test]
    fn ffi_locator_sid_with_index() {
        let loc_addr: [u8; 16] = [0xfc, 0xbb, 0xbb, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let loc = unsafe { lr_srv6_locator_new(loc_addr.as_ptr(), 32) };
        let sid = unsafe { lr_srv6_locator_sid_with_index(loc, 1) };
        assert!(!sid.is_null());
        let mut out = [0u8; 16];
        unsafe {
            assert_eq!(lr_srv6_sid_octets(sid, out.as_mut_ptr()), 0);
            // Locator prefix preserved.
            assert_eq!(&out[..4], &loc_addr[..4]);
            lr_srv6_sid_free(sid);
            lr_srv6_locator_free(loc);
        }
    }

    #[test]
    fn ffi_sid_locator_slice() {
        let loc_addr: [u8; 16] = [0xfc, 0xbb, 0xbb, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let loc = unsafe { lr_srv6_locator_new(loc_addr.as_ptr(), 32) };
        let tail: [u8; 16] = [0; 16];
        let sid = unsafe { lr_srv6_locator_sid_with_tail(loc, tail.as_ptr()) };
        let mut off = 0usize;
        let mut len = 0usize;
        assert_eq!(
            unsafe { lr_srv6_sid_locator_slice(sid, 32, &raw mut off, &raw mut len) },
            1
        );
        assert_eq!(off, 0);
        assert_eq!(len, 4);
        unsafe {
            lr_srv6_sid_free(sid);
            lr_srv6_locator_free(loc);
        }
    }

    #[test]
    fn ffi_sid_is_inside_locator() {
        let loc_addr: [u8; 16] = [0xfc, 0xbb, 0xbb, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let loc = unsafe { lr_srv6_locator_new(loc_addr.as_ptr(), 32) };
        let tail: [u8; 16] = [0; 16];
        let sid = unsafe { lr_srv6_locator_sid_with_tail(loc, tail.as_ptr()) };
        // The locator block prefix is 32 bits = 4 bytes.
        let loc_prefix: [u8; 4] = [0xfc, 0xbb, 0xbb, 0x00];
        assert_eq!(
            unsafe {
                lr_srv6_sid_is_inside_locator(sid, loc_prefix.as_ptr(), loc_prefix.len(), 32)
            },
            1
        );
        // Different locator prefix: not inside.
        let other_prefix: [u8; 4] = [0xfc, 0xbb, 0xbb, 0x01];
        assert_eq!(
            unsafe {
                lr_srv6_sid_is_inside_locator(sid, other_prefix.as_ptr(), other_prefix.len(), 32)
            },
            0
        );
        // Mismatched length: must be 4 for block_bits=32; pass 3 -> reject.
        assert_eq!(
            unsafe { lr_srv6_sid_is_inside_locator(sid, loc_prefix.as_ptr(), 3, 32) },
            0
        );
        unsafe {
            lr_srv6_sid_free(sid);
            lr_srv6_locator_free(loc);
        }
    }

    #[test]
    fn ffi_sid_as_ptr_round_trip() {
        let octets: [u8; 16] = [0xfc, 0xbb, 0xbb, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let sid = unsafe { lr_srv6_sid_new(octets.as_ptr()) };
        let p = unsafe { lr_srv6_sid_as_ptr(sid) };
        assert!(!p.is_null());
        // Read back 16 bytes via the pointer.
        let bytes = unsafe { std::slice::from_raw_parts(p, 16) };
        assert_eq!(bytes, &octets);
        unsafe { lr_srv6_sid_free(sid) };
    }

    #[test]
    fn srv6_sid_parse_error_name() {
        let name = unsafe { name_to_string(lr_srv6_sid_parse_error_name(1)) };
        assert_eq!(name, "Empty");
        let name = unsafe { name_to_string(lr_srv6_sid_parse_error_name(99)) };
        assert_eq!(name, "unknown");
    }

    #[test]
    fn srv6_locator_parse_error_name() {
        let name = unsafe { name_to_string(lr_srv6_locator_parse_error_name(1)) };
        assert_eq!(name, "MissingPrefixLen");
        let name = unsafe { name_to_string(lr_srv6_locator_parse_error_name(99)) };
        assert_eq!(name, "unknown");
    }
}
