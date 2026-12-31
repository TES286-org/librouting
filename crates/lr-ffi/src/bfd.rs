//! BFD Control packet wire codec FFI (RFC 5880 section 4.1).
//!
//! Stateless. Mirrors the public Rust API of `lr_bfd::{BfdCodec,
//! BfdPacket, State, Diagnostic, PacketFlags}` so an embedder can build,
//! inspect and round-trip BFD Control packets without going through the
//! Rust compiler.
//!
//! # Surface
//!
//! - `lr_bfd_decode` - decode one BFD Control packet from raw bytes,
//!   returns an opaque `lr_bfd_packet_t` handle.
//! - `lr_bfd_encode` - encode a `lr_bfd_packet_t` to its wire form.
//! - `lr_bfd_packet_new` / `lr_bfd_packet_heartbeat` - constructors.
//! - `lr_bfd_packet_*` readers for every field (version, diag, state,
//!   flags, detect_mult, my/your discriminator, tx/rx/echo intervals).
//! - `lr_bfd_packet_set_*` mutators for every settable field.
//! - `lr_bfd_packet_free` - drop the boxed packet.
//!
//! Every entry point runs inside the crate's `catch_unwind` barrier
//! ([`crate::guarded`]): a panic returns `LR_ERR_PANIC` and sets the
//! thread-local last-error string.

// The closure body passed to `guarded` is wrapped in a single `unsafe`
// block to mirror the `pub unsafe extern "C" fn` shape - the inner
// `unsafe { ... }` blocks would otherwise trip `unused_unsafe` under
// the crate's `-D warnings` clippy gate.
#![allow(unused_unsafe)]

use lr_bfd::auth::AuthType;
use lr_bfd::packet::{BfdCodec, BfdPacket, Diagnostic, PacketFlags, State, BFD_VERSION};
use lr_core::buf::{ReadBuf, WriteBuf};
use lr_core::codec::{Decoder, Encoder};

use crate::error::{name_ptr, set_last_error, LrError, LR_ERR_PANIC};
use crate::guarded;
use crate::handle::lr_bytes_t;

const LR_ERR_NULL: i32 = LrError::Null as i32;
const LR_ERR_OTHER: i32 = LrError::Other as i32;

/// Opaque `BfdPacket` handle.
#[repr(C)]
pub struct OpaqueBfdPacket {
    _private: [u8; 0],
}

pub type lr_bfd_packet_t = *mut OpaqueBfdPacket;

fn box_packet(p: BfdPacket) -> lr_bfd_packet_t {
    Box::into_raw(Box::new(p)) as lr_bfd_packet_t
}

/// Reclaim a packet handle.
///
/// # Safety
/// `p` must have been produced by [`box_packet`] and not freed.
unsafe fn unbox_packet(p: lr_bfd_packet_t) -> Option<Box<BfdPacket>> {
    if p.is_null() {
        return None;
    }
    Some(unsafe { Box::from_raw(p as *mut BfdPacket) })
}

/// Borrow a packet handle as `&BfdPacket` for read-only access.
///
/// # Safety
/// `p` must have been produced by [`box_packet`] and not be freed while
/// the returned reference is live.
unsafe fn borrow_packet(p: lr_bfd_packet_t) -> Option<&'static BfdPacket> {
    if p.is_null() {
        return None;
    }
    Some(unsafe { &*(p as *const BfdPacket) })
}

/// Borrow a packet handle as `&mut BfdPacket` for mutation.
///
/// # Safety
/// See [`borrow_packet`]; the caller must not race the mutation with
/// another `lr_bfd_packet_*` call on the same handle.
unsafe fn borrow_packet_mut(p: lr_bfd_packet_t) -> Option<&'static mut BfdPacket> {
    if p.is_null() {
        return None;
    }
    Some(unsafe { &mut *(p as *mut BfdPacket) })
}

// ---- State / Diagnostic constants (mirrors lr_bfd pub consts) ----

/// State: AdminDown (RFC 5880 section 6.1).
pub const LR_BFD_STATE_ADMIN_DOWN: u8 = 0;
/// State: Down.
pub const LR_BFD_STATE_DOWN: u8 = 1;
/// State: Init.
pub const LR_BFD_STATE_INIT: u8 = 2;
/// State: Up.
pub const LR_BFD_STATE_UP: u8 = 3;

/// Diagnostic: No Diagnostic.
pub const LR_BFD_DIAG_NONE: u8 = 0;
/// Diagnostic: Control Detection Time Expired.
pub const LR_BFD_DIAG_CTRL_EXPIRED: u8 = 1;
/// Diagnostic: Echo Function Failed.
pub const LR_BFD_DIAG_ECHO_FAILED: u8 = 2;
/// Diagnostic: Neighbor Signaled Session Down.
pub const LR_BFD_DIAG_NEIGHBOR_SIGNALLED: u8 = 3;
/// Diagnostic: Forwarding Plane Reset.
pub const LR_BFD_DIAG_FWD_RESET: u8 = 4;
/// Diagnostic: Path Down.
pub const LR_BFD_DIAG_PATH_DOWN: u8 = 5;
/// Diagnostic: Concatenated Path Down.
pub const LR_BFD_DIAG_CONCAT_PATH_DOWN: u8 = 6;
/// Diagnostic: Administratively Down.
pub const LR_BFD_DIAG_ADMIN_DOWN: u8 = 7;
/// Diagnostic: Reverse Concatenated Path Down.
pub const LR_BFD_DIAG_REV_PATH_DOWN: u8 = 8;
/// Diagnostic: Mis-Connectivity Defect.
pub const LR_BFD_DIAG_MISCONN_DEFECT: u8 = 9;

// ---- Packet surface ----

/// Decode one BFD Control packet from `data`. On success, writes a
/// freshly-allocated `lr_bfd_packet_t` to `*out`.
///
/// Returns 0 on success, `LR_ERR_NULL` (-1) on a NULL argument,
/// `LR_ERR_OTHER` (-6) when the bytes hold an incomplete message
/// (the last-error string is "truncated"), `LR_ERR_CODEC` (-5) on a
/// decode failure (the last-error string carries the error).
///
/// # Safety
/// `data` must point to `len` readable bytes. `out` must point to a
/// writable `lr_bfd_packet_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_decode(
    data: *const u8,
    len: usize,
    out: *mut lr_bfd_packet_t,
) -> i32 {
    guarded(
        || unsafe {
            if data.is_null() || out.is_null() {
                return LR_ERR_NULL;
            }
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            let mut codec = BfdCodec::new();
            let mut r = ReadBuf::new(slice);
            match codec.decode(&mut r) {
                Ok(Some(p)) => {
                    unsafe { *out = box_packet(p) }
                    0
                }
                Ok(None) => {
                    set_last_error("truncated".into());
                    LR_ERR_OTHER
                }
                Err(e) => {
                    set_last_error(format!("{e:?}"));
                    LrError::Codec as i32
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Encode a `lr_bfd_packet_t` to its wire form. On success, writes a
/// freshly-allocated `lr_bytes_t` to `*out`.
///
/// Returns 0 on success, `LR_ERR_NULL` (-1) on a NULL argument or
/// handle, `LR_ERR_CODEC` (-5) on an encode failure (the last-error
/// string carries the error).
///
/// # Safety
/// `packet` must be a valid handle. `out` must point to a writable
/// `lr_bytes_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_encode(packet: lr_bfd_packet_t, out: *mut lr_bytes_t) -> i32 {
    guarded(
        || unsafe {
            let Some(p) = borrow_packet(packet) else {
                return LR_ERR_NULL;
            };
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let codec = BfdCodec::new();
            // 24 bytes + auth trailer (max ~80 for keyed SHA1) -> 128
            // is generous.
            let mut buf = vec![0u8; 128];
            let mut wb = WriteBuf::new(&mut buf);
            match codec.encode(p, &mut wb) {
                Ok(n) => {
                    let bytes: Vec<u8> = buf[..n].to_vec();
                    unsafe { *out = lr_bytes_t::from_vec(bytes) }
                    0
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    LrError::Codec as i32
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Construct an empty `BfdPacket` with sensible defaults (state=Down,
/// diag=None, detect_mult=3, all intervals 1s). Returns NULL on panic.
#[no_mangle]
pub extern "C" fn lr_bfd_packet_new() -> lr_bfd_packet_t {
    guarded(
        || {
            box_packet(BfdPacket {
                diag: Diagnostic::None,
                state: State::Down,
                flags: PacketFlags::empty(),
                detect_mult: 3,
                my_discriminator: 0,
                your_discriminator: 0,
                desired_min_tx_interval: 1_000_000,
                required_min_rx_interval: 1_000_000,
                required_min_echo_interval: 0,
                auth: None,
            })
        },
        std::ptr::null_mut(),
    )
}

/// Construct an "Up" heartbeat packet (state=Up, diag=None,
/// detect_mult=3, intervals=1s, no auth). Convenience for the most
/// common on-wire shape.
#[no_mangle]
pub extern "C" fn lr_bfd_packet_heartbeat(my_disc: u32, your_disc: u32) -> lr_bfd_packet_t {
    guarded(
        || box_packet(BfdPacket::heartbeat(my_disc, your_disc)),
        std::ptr::null_mut(),
    )
}

/// Read the BFD version field (RFC 5880 section 4.1: always 1).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_version(packet: lr_bfd_packet_t) -> u8 {
    guarded(
        || {
            let _ = unsafe { borrow_packet(packet) };
            BFD_VERSION
        },
        0,
    )
}

/// Read the diagnostic code (`LR_BFD_DIAG_*`).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_diag(packet: lr_bfd_packet_t) -> u8 {
    guarded(
        || unsafe { borrow_packet(packet).map(|p| p.diag.to_u8()).unwrap_or(0) },
        0,
    )
}

/// Read the state (`LR_BFD_STATE_*`).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_state(packet: lr_bfd_packet_t) -> u8 {
    guarded(
        || unsafe { borrow_packet(packet).map(|p| p.state as u8).unwrap_or(0) },
        0,
    )
}

/// Read the flags bitmask (M | D | A | C | F | P - see RFC 5880 section 4.1).
/// Bit layout: bit 0 = M (Multipoint), bit 1 = D (Demand), bit 2 = A
/// (Auth), bit 3 = C (CPI), bit 4 = F (Final), bit 5 = P (Poll).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_flags(packet: lr_bfd_packet_t) -> u8 {
    guarded(
        || unsafe { borrow_packet(packet).map(|p| p.flags.bits()).unwrap_or(0) },
        0,
    )
}

/// Read the detect multiplier.
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_detect_mult(packet: lr_bfd_packet_t) -> u8 {
    guarded(
        || unsafe { borrow_packet(packet).map(|p| p.detect_mult).unwrap_or(0) },
        0,
    )
}

/// Read the My Discriminator field.
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_my_discriminator(packet: lr_bfd_packet_t) -> u32 {
    guarded(
        || unsafe {
            borrow_packet(packet)
                .map(|p| p.my_discriminator)
                .unwrap_or(0)
        },
        0,
    )
}

/// Read the Your Discriminator field.
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_your_discriminator(packet: lr_bfd_packet_t) -> u32 {
    guarded(
        || unsafe {
            borrow_packet(packet)
                .map(|p| p.your_discriminator)
                .unwrap_or(0)
        },
        0,
    )
}

/// Read the Desired Min TX Interval (microseconds).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_desired_min_tx_interval(packet: lr_bfd_packet_t) -> u32 {
    guarded(
        || unsafe {
            borrow_packet(packet)
                .map(|p| p.desired_min_tx_interval)
                .unwrap_or(0)
        },
        0,
    )
}

/// Read the Required Min RX Interval (microseconds).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_required_min_rx_interval(packet: lr_bfd_packet_t) -> u32 {
    guarded(
        || unsafe {
            borrow_packet(packet)
                .map(|p| p.required_min_rx_interval)
                .unwrap_or(0)
        },
        0,
    )
}

/// Read the Required Min Echo Interval (microseconds).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_required_min_echo_interval(packet: lr_bfd_packet_t) -> u32 {
    guarded(
        || unsafe {
            borrow_packet(packet)
                .map(|p| p.required_min_echo_interval)
                .unwrap_or(0)
        },
        0,
    )
}

/// Read the wire length (24 + auth section).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_length(packet: lr_bfd_packet_t) -> u8 {
    guarded(
        || unsafe { borrow_packet(packet).map(|p| p.length()).unwrap_or(0) },
        0,
    )
}

/// Set the diagnostic code (`LR_BFD_DIAG_*`).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_set_diag(packet: lr_bfd_packet_t, diag: u8) -> i32 {
    guarded(
        || unsafe {
            let Some(p) = borrow_packet_mut(packet) else {
                return LR_ERR_NULL;
            };
            p.diag = Diagnostic::from_u8(diag);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Set the state (`LR_BFD_STATE_*`). Out-of-range values are clamped
/// to AdminDown (0).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_set_state(packet: lr_bfd_packet_t, state: u8) -> i32 {
    guarded(
        || unsafe {
            let Some(p) = borrow_packet_mut(packet) else {
                return LR_ERR_NULL;
            };
            p.state = State::from_u8(state).unwrap_or(State::AdminDown);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Set the flags bitmask (M | D | A | C | F | P). Reserved bits are
/// masked off.
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_set_flags(packet: lr_bfd_packet_t, flags: u8) -> i32 {
    guarded(
        || unsafe {
            let Some(p) = borrow_packet_mut(packet) else {
                return LR_ERR_NULL;
            };
            // PacketFlags::from_bits_truncate keeps only valid bits.
            p.flags = PacketFlags::from_bits_truncate(flags);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Set the detect multiplier.
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_set_detect_mult(
    packet: lr_bfd_packet_t,
    detect_mult: u8,
) -> i32 {
    guarded(
        || unsafe {
            let Some(p) = borrow_packet_mut(packet) else {
                return LR_ERR_NULL;
            };
            p.detect_mult = detect_mult;
            0
        },
        LR_ERR_PANIC,
    )
}

/// Set the My Discriminator field.
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_set_my_discriminator(
    packet: lr_bfd_packet_t,
    disc: u32,
) -> i32 {
    guarded(
        || unsafe {
            let Some(p) = borrow_packet_mut(packet) else {
                return LR_ERR_NULL;
            };
            p.my_discriminator = disc;
            0
        },
        LR_ERR_PANIC,
    )
}

/// Set the Your Discriminator field.
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_set_your_discriminator(
    packet: lr_bfd_packet_t,
    disc: u32,
) -> i32 {
    guarded(
        || unsafe {
            let Some(p) = borrow_packet_mut(packet) else {
                return LR_ERR_NULL;
            };
            p.your_discriminator = disc;
            0
        },
        LR_ERR_PANIC,
    )
}

/// Set the Desired Min TX Interval (microseconds).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_set_desired_min_tx_interval(
    packet: lr_bfd_packet_t,
    interval: u32,
) -> i32 {
    guarded(
        || unsafe {
            let Some(p) = borrow_packet_mut(packet) else {
                return LR_ERR_NULL;
            };
            p.desired_min_tx_interval = interval;
            0
        },
        LR_ERR_PANIC,
    )
}

/// Set the Required Min RX Interval (microseconds).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_set_required_min_rx_interval(
    packet: lr_bfd_packet_t,
    interval: u32,
) -> i32 {
    guarded(
        || unsafe {
            let Some(p) = borrow_packet_mut(packet) else {
                return LR_ERR_NULL;
            };
            p.required_min_rx_interval = interval;
            0
        },
        LR_ERR_PANIC,
    )
}

/// Set the Required Min Echo Interval (microseconds).
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_set_required_min_echo_interval(
    packet: lr_bfd_packet_t,
    interval: u32,
) -> i32 {
    guarded(
        || unsafe {
            let Some(p) = borrow_packet_mut(packet) else {
                return LR_ERR_NULL;
            };
            p.required_min_echo_interval = interval;
            0
        },
        LR_ERR_PANIC,
    )
}

/// Drop a boxed `BfdPacket`. Safe to call with NULL.
///
/// # Safety
/// `packet` must have been produced by a `lr_bfd_packet_*` constructor
/// and must not be used after this call.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_free(packet: lr_bfd_packet_t) {
    guarded(
        || unsafe {
            drop(unbox_packet(packet));
        },
        (),
    )
}

// ---- BfdPacket auth section integration (RFC 5880 section 4.1 A bit) ----
//
// Mirrors `BfdPacket::auth: Option<AuthSection>` so an embedder can
// install / read / clear the Authentication Section that rides the
// packet when the A flag bit is set. The C ABI takes ownership of
// the `lr_bfd_auth_section_t` handle on `set_auth` (the boxed
// `AuthSection` is moved into the packet); a NULL `section` clears
// the field. `lr_bfd_packet_auth` returns a *copy* (a new handle the
// caller frees via `lr_bfd_auth_section_free`).

/// Install (or replace) the Authentication Section on a `BfdPacket`
/// (RFC 5880 section 4.1 A-bit). The `section` handle is *consumed* - the
/// boxed `AuthSection` is moved into the packet, so the caller must
/// NOT call `lr_bfd_auth_section_free` on the same handle afterwards.
/// Pass `NULL` to clear the auth field. Returns 0 on success,
/// `LR_ERR_NULL` (-1) on a NULL packet.
///
/// # Safety
/// `packet` must be a valid `lr_bfd_packet_t` handle. `section` (when
/// non-NULL) must have been produced by an
/// `lr_bfd_auth_section_*` constructor and not double-freed.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_set_auth(
    packet: lr_bfd_packet_t,
    section: crate::bfd_auth_section::lr_bfd_auth_section_t,
) -> i32 {
    guarded(
        || unsafe {
            let Some(p) = borrow_packet_mut(packet) else {
                return LR_ERR_NULL;
            };
            if section.is_null() {
                p.auth = None;
            } else {
                let Some(s) = crate::bfd_auth_section::unbox_section_pub(section) else {
                    return LR_ERR_NULL;
                };
                p.auth = Some(*s);
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// True (1) when the packet carries an Authentication Section
/// (RFC 5880 section 4.1 A-bit set). Returns 0 on a NULL handle.
///
/// # Safety
/// `packet` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_auth_present(packet: lr_bfd_packet_t) -> u8 {
    guarded(
        || unsafe {
            borrow_packet(packet)
                .map(|p| p.auth.is_some() as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// Read a *copy* of the packet's Authentication Section (RFC 5880
/// section 4.1 / sections 4.2-4.4). Returns 0 on success and writes a NEW
/// `lr_bfd_auth_section_t` handle (the caller frees it via
/// `lr_bfd_auth_section_free`). Returns 0 with `*out = NULL` when
/// the packet has no auth section. Returns `LR_ERR_NULL` (-1) on a
/// NULL packet or NULL out-pointer.
///
/// # Safety
/// `packet` must be a valid handle. `out` must point to a writable
/// `lr_bfd_auth_section_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bfd_packet_auth(
    packet: lr_bfd_packet_t,
    out: *mut crate::bfd_auth_section::lr_bfd_auth_section_t,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(p) = borrow_packet(packet) else {
                return LR_ERR_NULL;
            };
            match &p.auth {
                None => {
                    unsafe { *out = std::ptr::null_mut() };
                    0
                }
                Some(sec) => {
                    unsafe { *out = crate::bfd_auth_section::box_section_pub(sec.clone()) };
                    0
                }
            }
        },
        LR_ERR_PANIC,
    )
}

// ---- Enum accessor triplets (the bgp_enums.rs pattern, BFD edition) ----
//
// `from_u8` round-trips a wire value (0 - never a valid BFD variant -
// is the "unknown" sentinel), `to_u8` is the identity (the wire form
// IS the discriminant), `name` returns the variant's name from this
// thread's name buffer.

#[no_mangle]
pub extern "C" fn lr_bfd_auth_type_from_u8(v: u8) -> u8 {
    guarded(|| AuthType::from_u8(v).to_u8(), 0)
}

#[no_mangle]
pub extern "C" fn lr_bfd_auth_type_to_u8(v: u8) -> u8 {
    v
}

#[no_mangle]
pub extern "C" fn lr_bfd_auth_type_name(v: u8) -> *const std::os::raw::c_char {
    guarded(
        || {
            let t = AuthType::from_u8(v);
            name_ptr(&format!("{t:?}"))
        },
        std::ptr::null(),
    )
}

#[no_mangle]
pub extern "C" fn lr_bfd_diagnostic_from_u8(v: u8) -> u8 {
    guarded(|| Diagnostic::from_u8(v).to_u8(), 0)
}

#[no_mangle]
pub extern "C" fn lr_bfd_diagnostic_to_u8(v: u8) -> u8 {
    v
}

#[no_mangle]
pub extern "C" fn lr_bfd_diagnostic_name(v: u8) -> *const std::os::raw::c_char {
    guarded(
        || {
            let d = Diagnostic::from_u8(v);
            name_ptr(d.name())
        },
        std::ptr::null(),
    )
}

#[no_mangle]
pub extern "C" fn lr_bfd_state_from_u8(v: u8) -> u8 {
    guarded(|| State::from_u8(v).map(|s| s as u8).unwrap_or(0), 0)
}

#[no_mangle]
pub extern "C" fn lr_bfd_state_to_u8(v: u8) -> u8 {
    v
}

#[no_mangle]
pub extern "C" fn lr_bfd_state_name(v: u8) -> *const std::os::raw::c_char {
    guarded(
        || match State::from_u8(v) {
            Some(s) => name_ptr(s.name()),
            None => name_ptr("unknown"),
        },
        std::ptr::null(),
    )
}

#[no_mangle]
pub extern "C" fn lr_bfd_keyed_auth_algorithm_from_u8(v: u8) -> u8 {
    guarded(
        || {
            // KeyedAuthAlgorithm has no from_u8; reconstruct via the
            // AuthType round-trip (every algorithm corresponds to a
            // distinct auth_type code per RFC 5880 section 4.3/section 4.4).
            let auth = AuthType::from_u8(v);
            match auth {
                AuthType::KeyedMd5 => 2,
                AuthType::MeticulousKeyedMd5 => 3,
                AuthType::KeyedSha1 => 4,
                AuthType::MeticulousKeyedSha1 => 5,
                _ => 0,
            }
        },
        0,
    )
}

#[no_mangle]
pub extern "C" fn lr_bfd_keyed_auth_algorithm_to_u8(v: u8) -> u8 {
    v
}

#[no_mangle]
pub extern "C" fn lr_bfd_keyed_auth_algorithm_name(v: u8) -> *const std::os::raw::c_char {
    guarded(
        || {
            let auth = AuthType::from_u8(v);
            let s = match auth {
                AuthType::KeyedMd5 => "KeyedMd5",
                AuthType::MeticulousKeyedMd5 => "MeticulousKeyedMd5",
                AuthType::KeyedSha1 => "KeyedSha1",
                AuthType::MeticulousKeyedSha1 => "MeticulousKeyedSha1",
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

    /// Reclaim a `lr_bytes_t` into a Rust `Vec<u8>`.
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
    fn ffi_packet_new_defaults() {
        let p = lr_bfd_packet_new();
        assert!(!p.is_null());
        assert_eq!(unsafe { lr_bfd_packet_diag(p) }, 0);
        assert_eq!(unsafe { lr_bfd_packet_state(p) }, LR_BFD_STATE_DOWN);
        assert_eq!(unsafe { lr_bfd_packet_flags(p) }, 0);
        assert_eq!(unsafe { lr_bfd_packet_detect_mult(p) }, 3);
        assert_eq!(unsafe { lr_bfd_packet_my_discriminator(p) }, 0);
        assert_eq!(unsafe { lr_bfd_packet_your_discriminator(p) }, 0);
        assert_eq!(
            unsafe { lr_bfd_packet_desired_min_tx_interval(p) },
            1_000_000
        );
        assert_eq!(
            unsafe { lr_bfd_packet_required_min_rx_interval(p) },
            1_000_000
        );
        assert_eq!(unsafe { lr_bfd_packet_required_min_echo_interval(p) }, 0);
        assert_eq!(unsafe { lr_bfd_packet_length(p) }, 24);
        unsafe { lr_bfd_packet_free(p) };
    }

    #[test]
    fn ffi_packet_heartbeat() {
        let p = lr_bfd_packet_heartbeat(0x1234, 0x5678);
        assert!(!p.is_null());
        assert_eq!(unsafe { lr_bfd_packet_state(p) }, LR_BFD_STATE_UP);
        assert_eq!(unsafe { lr_bfd_packet_my_discriminator(p) }, 0x1234);
        assert_eq!(unsafe { lr_bfd_packet_your_discriminator(p) }, 0x5678);
        unsafe { lr_bfd_packet_free(p) };
    }

    #[test]
    fn ffi_packet_setters_mutate_in_place() {
        let p = lr_bfd_packet_new();
        unsafe {
            assert_eq!(lr_bfd_packet_set_diag(p, LR_BFD_DIAG_CTRL_EXPIRED), 0);
            assert_eq!(lr_bfd_packet_set_state(p, LR_BFD_STATE_UP), 0);
            assert_eq!(lr_bfd_packet_set_flags(p, 0b0010_0000), 0); // Poll bit
            assert_eq!(lr_bfd_packet_set_detect_mult(p, 5), 0);
            assert_eq!(lr_bfd_packet_set_my_discriminator(p, 0xaabbccdd), 0);
            assert_eq!(lr_bfd_packet_set_your_discriminator(p, 0x11223344), 0);
            assert_eq!(lr_bfd_packet_set_desired_min_tx_interval(p, 500_000), 0);
            assert_eq!(lr_bfd_packet_set_required_min_rx_interval(p, 750_000), 0);
            assert_eq!(lr_bfd_packet_set_required_min_echo_interval(p, 100_000), 0);

            assert_eq!(lr_bfd_packet_diag(p), LR_BFD_DIAG_CTRL_EXPIRED);
            assert_eq!(lr_bfd_packet_state(p), LR_BFD_STATE_UP);
            assert_eq!(lr_bfd_packet_flags(p), 0b0010_0000);
            assert_eq!(lr_bfd_packet_detect_mult(p), 5);
            assert_eq!(lr_bfd_packet_my_discriminator(p), 0xaabbccdd);
            assert_eq!(lr_bfd_packet_your_discriminator(p), 0x11223344);
            assert_eq!(lr_bfd_packet_desired_min_tx_interval(p), 500_000);
            assert_eq!(lr_bfd_packet_required_min_rx_interval(p), 750_000);
            assert_eq!(lr_bfd_packet_required_min_echo_interval(p), 100_000);
        }
        unsafe { lr_bfd_packet_free(p) };
    }

    #[test]
    fn ffi_set_state_clamps_invalid_to_admin_down() {
        let p = lr_bfd_packet_new();
        unsafe {
            assert_eq!(lr_bfd_packet_set_state(p, 99), 0);
            assert_eq!(lr_bfd_packet_state(p), LR_BFD_STATE_ADMIN_DOWN);
        }
        unsafe { lr_bfd_packet_free(p) };
    }

    #[test]
    fn ffi_set_flags_masks_reserved_bits() {
        let p = lr_bfd_packet_new();
        unsafe {
            // All 8 bits set; only M|D|A|C|F|P (bits 0..5) are valid.
            assert_eq!(lr_bfd_packet_set_flags(p, 0xff), 0);
            assert_eq!(lr_bfd_packet_flags(p), 0b0011_1111);
        }
        unsafe { lr_bfd_packet_free(p) };
    }

    #[test]
    fn ffi_encode_decode_roundtrip() {
        let p = lr_bfd_packet_heartbeat(0xdeadbeef, 0xcafebabe);
        unsafe {
            let mut out = lr_bytes_t {
                ptr: std::ptr::null_mut(),
                len: 0,
                cap: 0,
            };
            assert_eq!(lr_bfd_encode(p, &raw mut out), 0);
            let bytes = bytes_to_vec(&mut out);
            assert_eq!(bytes.len(), 24);

            // Decode back.
            let mut dec: lr_bfd_packet_t = std::ptr::null_mut();
            assert_eq!(lr_bfd_decode(bytes.as_ptr(), bytes.len(), &raw mut dec), 0);
            assert!(!dec.is_null());
            assert_eq!(lr_bfd_packet_state(dec), LR_BFD_STATE_UP);
            assert_eq!(lr_bfd_packet_my_discriminator(dec), 0xdeadbeef);
            assert_eq!(lr_bfd_packet_your_discriminator(dec), 0xcafebabe);
            assert_eq!(lr_bfd_packet_desired_min_tx_interval(dec), 1_000_000);
            lr_bfd_packet_free(dec);
        }
        unsafe { lr_bfd_packet_free(p) };
    }

    #[test]
    fn ffi_decode_rejects_too_short() {
        let bytes = [0u8; 10];
        let mut dec: lr_bfd_packet_t = std::ptr::null_mut();
        let rc = unsafe { lr_bfd_decode(bytes.as_ptr(), bytes.len(), &raw mut dec) };
        assert!(rc < 0);
        assert!(dec.is_null());
    }

    #[test]
    fn ffi_decode_rejects_null_input() {
        let mut dec: lr_bfd_packet_t = std::ptr::null_mut();
        let rc = unsafe { lr_bfd_decode(std::ptr::null(), 0, &raw mut dec) };
        assert_eq!(rc, LR_ERR_NULL);
    }

    #[test]
    fn ffi_encode_returns_null_on_null_handle() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_bfd_encode(std::ptr::null_mut(), &raw mut out) };
        assert_eq!(rc, LR_ERR_NULL);
    }

    #[test]
    fn ffi_free_handles_null_safely() {
        unsafe { lr_bfd_packet_free(std::ptr::null_mut()) };
    }

    #[test]
    fn ffi_packet_version_always_one() {
        let p = lr_bfd_packet_new();
        assert_eq!(unsafe { lr_bfd_packet_version(p) }, 1);
        unsafe { lr_bfd_packet_free(p) };
    }

    // ---- BfdPacket auth integration ----

    /// A fresh packet has no auth section attached; `auth_present`
    /// returns 0 and `auth` writes NULL to the out-pointer.
    #[test]
    fn ffi_packet_auth_absent_by_default() {
        use crate::bfd_auth_section::*;
        let p = lr_bfd_packet_new();
        assert_eq!(unsafe { lr_bfd_packet_auth_present(p) }, 0);
        let mut out: lr_bfd_auth_section_t = std::ptr::null_mut();
        let rc = unsafe { lr_bfd_packet_auth(p, &raw mut out) };
        assert_eq!(rc, 0);
        assert!(out.is_null(), "no auth section -> *out must be NULL");
        unsafe { lr_bfd_packet_free(p) };
    }

    /// Install a Simple Password auth section, read it back, clear
    /// it. `set_auth` consumes the section handle (the boxed
    /// AuthSection is moved into the packet); a NULL handle clears.
    #[test]
    fn ffi_packet_set_auth_simple_password_round_trip() {
        use crate::bfd_auth_section::*;
        let p = lr_bfd_packet_new();
        // Build a Simple Password section.
        let pw = b"hunter2";
        let s = unsafe { lr_bfd_auth_section_simple_password(pw.as_ptr(), pw.len(), 7) };
        assert!(!s.is_null());
        // Install it.
        let rc = unsafe { lr_bfd_packet_set_auth(p, s) };
        assert_eq!(rc, 0);
        assert_eq!(unsafe { lr_bfd_packet_auth_present(p) }, 1);
        // Read it back - a NEW handle.
        let mut out: lr_bfd_auth_section_t = std::ptr::null_mut();
        let rc = unsafe { lr_bfd_packet_auth(p, &raw mut out) };
        assert_eq!(rc, 0);
        assert!(!out.is_null());
        assert_eq!(
            unsafe { lr_bfd_auth_section_auth_type(out) },
            LR_BFD_AUTH_TYPE_SIMPLE_PASSWORD
        );
        assert_eq!(unsafe { lr_bfd_auth_section_key_id(out) }, 7);
        assert_eq!(unsafe { lr_bfd_auth_section_data_len(out) }, pw.len());
        unsafe { lr_bfd_auth_section_free(out) };
        // Clear via NULL section.
        let rc = unsafe { lr_bfd_packet_set_auth(p, std::ptr::null_mut()) };
        assert_eq!(rc, 0);
        assert_eq!(unsafe { lr_bfd_packet_auth_present(p) }, 0);
        unsafe { lr_bfd_packet_free(p) };
    }

    /// NULL packet on set_auth / auth / auth_present: LR_ERR_NULL / 0.
    #[test]
    fn ffi_packet_auth_handles_null_safely() {
        use crate::bfd_auth_section::*;
        // set_auth: NULL packet.
        let s = unsafe { lr_bfd_auth_section_simple_password(b"x".as_ptr(), 1, 1) };
        assert_eq!(
            unsafe { lr_bfd_packet_set_auth(std::ptr::null_mut(), s) },
            LR_ERR_NULL
        );
        unsafe { lr_bfd_auth_section_free(s) };
        // auth_present: NULL packet -> 0.
        assert_eq!(
            unsafe { lr_bfd_packet_auth_present(std::ptr::null_mut()) },
            0
        );
        // auth: NULL packet -> LR_ERR_NULL.
        let mut out: lr_bfd_auth_section_t = std::ptr::null_mut();
        assert_eq!(
            unsafe { lr_bfd_packet_auth(std::ptr::null_mut(), &raw mut out) },
            LR_ERR_NULL
        );
        // auth: NULL out-pointer -> LR_ERR_NULL.
        let p = lr_bfd_packet_new();
        assert_eq!(
            unsafe { lr_bfd_packet_auth(p, std::ptr::null_mut()) },
            LR_ERR_NULL
        );
        unsafe { lr_bfd_packet_free(p) };
    }

    /// SAFETY: the tests read NUL-terminated C strings produced by
    /// name_ptr(); the buffers live until the next call on the same
    /// thread, which is fine for a sequential test.
    unsafe fn name_to_string(p: *const std::os::raw::c_char) -> String {
        if p.is_null() {
            return "<null>".to_string();
        }
        std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
    }

    #[test]
    fn bfd_auth_type_round_trip() {
        assert_eq!(lr_bfd_auth_type_from_u8(2), 2); // KeyedMd5
        assert_eq!(lr_bfd_auth_type_to_u8(2), 2);
        let name = unsafe { name_to_string(lr_bfd_auth_type_name(2)) };
        assert!(name.contains("KeyedMd5"), "got: {name}");
        // Unknown value 99 falls through to Unknown(99); name still
        // surfaces the Debug form.
        let name = unsafe { name_to_string(lr_bfd_auth_type_name(99)) };
        assert!(name.contains("Unknown"), "got: {name}");
    }

    #[test]
    fn bfd_diagnostic_round_trip() {
        assert_eq!(lr_bfd_diagnostic_from_u8(1), 1); // ControlDetectionTimeExpired
        let name = unsafe { name_to_string(lr_bfd_diagnostic_name(1)) };
        assert!(!name.is_empty());
    }

    #[test]
    fn bfd_state_round_trip() {
        assert_eq!(lr_bfd_state_from_u8(3), 3); // Up
        let name = unsafe { name_to_string(lr_bfd_state_name(3)) };
        assert_eq!(name, "Up");
        // Unknown value 99 -> 0, name "unknown".
        assert_eq!(lr_bfd_state_from_u8(99), 0);
        let name = unsafe { name_to_string(lr_bfd_state_name(99)) };
        assert_eq!(name, "unknown");
    }

    #[test]
    fn bfd_keyed_auth_algorithm_round_trip() {
        assert_eq!(lr_bfd_keyed_auth_algorithm_from_u8(2), 2); // KeyedMd5
        assert_eq!(lr_bfd_keyed_auth_algorithm_from_u8(5), 5); // MeticulousKeyedSha1
        let name = unsafe { name_to_string(lr_bfd_keyed_auth_algorithm_name(2)) };
        assert_eq!(name, "KeyedMd5");
        let name = unsafe { name_to_string(lr_bfd_keyed_auth_algorithm_name(99)) };
        assert_eq!(name, "unknown");
    }
}
