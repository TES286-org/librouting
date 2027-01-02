//! BGP community value types - `Community` (RFC 1997),
//! `ExtendedCommunity` (RFC 4360/7153) and `LargeCommunity` (RFC 8092).
//!
//! Mirrors the public Rust API of `lr_bgp::path::communities`. The C
//! ABI surface exposes the value types themselves (via `lr_*_t` opaque
//! handles and `lr_*_spec_t` repr-C structs) plus the standalone
//! `encode_set` / `decode_set` codec helpers that the Rust types carry.
//!
//! # Surface
//!
//! - `lr_bgp_community_new` / `_new_well_known` / `_as_u32` / `_asn` /
//!   `_value` / `_kind` / `_free`.
//! - `lr_bgp_community_encode_set` / `_decode_set` (flat `u32`-array
//!   to / from wire bytes - RFC 1997 section 2).
//! - `lr_bgp_large_community_new` / `_global_admin` / `_local_data1` /
//!   `_local_data2` / `_free`.
//! - `lr_bgp_large_community_encode_set` / `_decode_set`.
//! - `lr_bgp_ext_community_new` / `_kind` / `_subtype` / `_global` /
//!   `_local` / `_free`.
//! - `lr_bgp_ext_community_encode_set` / `_decode_set`.
//!
//! Every entry point runs inside the crate's `catch_unwind` barrier
//! ([`crate::guarded`]).

// The closure body passed to `guarded` is wrapped in a single `unsafe`
// block to mirror the `pub unsafe extern "C" fn` shape - the inner
// `unsafe { ... }` blocks would otherwise trip `unused_unsafe` under
// the crate's `-D warnings` clippy gate.
#![allow(unused_unsafe)]

use lr_bgp::path::communities::{
    Community, CommunityKind, ExtendedCommunity, ExtendedCommunityForm, LargeCommunity,
};

use crate::error::{set_last_error, LrError, LR_ERR_PANIC};
use crate::guarded;
use crate::handle::lr_bytes_t;

const LR_ERR_NULL: i32 = LrError::Null as i32;
const LR_ERR_OTHER: i32 = LrError::Other as i32;

// ---- Opaque handles ----

/// Opaque BGP-standard-community handle (RFC 1997).
#[repr(C)]
pub struct OpaqueBgpCommunity {
    _private: [u8; 0],
}
pub type lr_bgp_community_t = *mut OpaqueBgpCommunity;

/// Opaque BGP-large-community handle (RFC 8092).
#[repr(C)]
pub struct OpaqueBgpLargeCommunity {
    _private: [u8; 0],
}
pub type lr_bgp_large_community_t = *mut OpaqueBgpLargeCommunity;

/// Opaque BGP-extended-community handle (RFC 4360/7153).
#[repr(C)]
pub struct OpaqueBgpExtCommunity {
    _private: [u8; 0],
}
pub type lr_bgp_ext_community_t = *mut OpaqueBgpExtCommunity;

fn box_community(c: Community) -> lr_bgp_community_t {
    Box::into_raw(Box::new(c)) as lr_bgp_community_t
}
unsafe fn unbox_community(c: lr_bgp_community_t) -> Option<Box<Community>> {
    if c.is_null() {
        return None;
    }
    Some(unsafe { Box::from_raw(c as *mut Community) })
}
pub(crate) unsafe fn borrow_community(c: lr_bgp_community_t) -> Option<&'static Community> {
    if c.is_null() {
        return None;
    }
    Some(unsafe { &*(c as *const Community) })
}

fn box_large(c: LargeCommunity) -> lr_bgp_large_community_t {
    Box::into_raw(Box::new(c)) as lr_bgp_large_community_t
}
pub(crate) unsafe fn borrow_large(c: lr_bgp_large_community_t) -> Option<&'static LargeCommunity> {
    if c.is_null() {
        return None;
    }
    Some(unsafe { &*(c as *const LargeCommunity) })
}

fn box_ext(c: ExtendedCommunity) -> lr_bgp_ext_community_t {
    Box::into_raw(Box::new(c)) as lr_bgp_ext_community_t
}
unsafe fn borrow_ext(c: lr_bgp_ext_community_t) -> Option<&'static ExtendedCommunity> {
    if c.is_null() {
        return None;
    }
    Some(unsafe { &*(c as *const ExtendedCommunity) })
}

/// Well-known community kind constants - mirror `CommunityKind::*`,
/// in the ENUM's discriminant order (RFC 1997 section 4 well-known
/// communities first, RFC 8326 section 4 GRACEFUL_SHUTDOWN, RFC 9494 section 3
/// LLGR_STALE / NO_LLGR, `Custom` last). Published as `#define`s in
/// `lr_ffi.h` so pre-C23 consumers can switch on them.
///
/// The values MUST match the numbering
/// [`crate::bgp_enums::lr_bgp_community_kind_from_u8`] /
/// [`crate::bgp_enums::lr_bgp_community_kind_name`] interpret. The
/// previous set numbered `Custom = 0` while the helpers numbered
/// `NoExport = 0`, so a consumer switching on the constants (or
/// calling `kind_name` on a `kind()` result) misidentified every
/// kind.
pub const LR_COMMUNITY_KIND_NO_EXPORT: i32 = 0;
pub const LR_COMMUNITY_KIND_NO_ADVERTISE: i32 = 1;
pub const LR_COMMUNITY_KIND_NO_EXPORT_SUBCONFED: i32 = 2;
pub const LR_COMMUNITY_KIND_NO_PEER: i32 = 3;
pub const LR_COMMUNITY_KIND_GRACEFUL_SHUTDOWN: i32 = 4;
pub const LR_COMMUNITY_KIND_LLGR_STALE: i32 = 5;
pub const LR_COMMUNITY_KIND_NO_LLGR: i32 = 6;
pub const LR_COMMUNITY_KIND_CUSTOM: i32 = 7;

fn kind_to_c(k: CommunityKind) -> i32 {
    match k {
        CommunityKind::Custom => LR_COMMUNITY_KIND_CUSTOM,
        CommunityKind::NoExport => LR_COMMUNITY_KIND_NO_EXPORT,
        CommunityKind::NoAdvertise => LR_COMMUNITY_KIND_NO_ADVERTISE,
        CommunityKind::NoExportSubconfed => LR_COMMUNITY_KIND_NO_EXPORT_SUBCONFED,
        CommunityKind::NoPeer => LR_COMMUNITY_KIND_NO_PEER,
        CommunityKind::GracefulShutdown => LR_COMMUNITY_KIND_GRACEFUL_SHUTDOWN,
        CommunityKind::LlgrStale => LR_COMMUNITY_KIND_LLGR_STALE,
        CommunityKind::NoLlgr => LR_COMMUNITY_KIND_NO_LLGR,
    }
}

/// Well-known community wire constants - mirror `Community::*` (RFC 1997
/// section 2 + RFC 8326 section 4 + RFC 9494 section 3.2/section 3.3).
pub const LR_BGP_COMMUNITY_NO_EXPORT: u32 = 0xFFFF_FF01;
pub const LR_BGP_COMMUNITY_NO_ADVERTISE: u32 = 0xFFFF_FF02;
pub const LR_BGP_COMMUNITY_NO_EXPORT_SUBCONFED: u32 = 0xFFFF_FF03;
pub const LR_BGP_COMMUNITY_NOPEER: u32 = 0xFFFF_FF04;
pub const LR_BGP_COMMUNITY_GRACEFUL_SHUTDOWN: u32 = 0xFFFF_0000;
pub const LR_BGP_COMMUNITY_LLGR_STALE: u32 = 0xFFFF_0006;
pub const LR_BGP_COMMUNITY_NO_LLGR: u32 = 0xFFFF_0007;

// ---- Community surface ----

/// Construct a `Community` from `(asn, value)` (RFC 1997 section 2:
/// `asn << 16 | value`).
#[no_mangle]
pub extern "C" fn lr_bgp_community_new(asn: u16, value: u16) -> lr_bgp_community_t {
    guarded(
        || box_community(Community::new(asn, value)),
        std::ptr::null_mut(),
    )
}

/// Construct a `Community` from a raw `u32` wire value.
#[no_mangle]
pub extern "C" fn lr_bgp_community_from_u32(value: u32) -> lr_bgp_community_t {
    guarded(
        || box_community(Community::from_u32(value)),
        std::ptr::null_mut(),
    )
}

/// Construct a well-known `Community` by kind id (one of the
/// `LR_COMMUNITY_KIND_*` constants). Returns `NULL` for an unknown
/// kind id.
#[no_mangle]
pub extern "C" fn lr_bgp_community_new_well_known(kind: i32) -> lr_bgp_community_t {
    guarded(
        || {
            let c = match kind {
                LR_COMMUNITY_KIND_NO_EXPORT => Community::NO_EXPORT,
                LR_COMMUNITY_KIND_NO_ADVERTISE => Community::NO_ADVERTISE,
                LR_COMMUNITY_KIND_NO_EXPORT_SUBCONFED => Community::NO_EXPORT_SUBCONFED,
                LR_COMMUNITY_KIND_NO_PEER => Community::NOPEER,
                LR_COMMUNITY_KIND_GRACEFUL_SHUTDOWN => Community::GRACEFUL_SHUTDOWN,
                LR_COMMUNITY_KIND_LLGR_STALE => Community::LLGR_STALE,
                LR_COMMUNITY_KIND_NO_LLGR => Community::NO_LLGR,
                _ => return std::ptr::null_mut(),
            };
            box_community(c)
        },
        std::ptr::null_mut(),
    )
}

/// Read the raw 32-bit wire value.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_community_as_u32(c: lr_bgp_community_t) -> u32 {
    guarded(
        || unsafe { borrow_community(c).map(|x| x.as_u32()).unwrap_or(0) },
        0,
    )
}

/// Read the high 16-bit AS field.
///
/// # Safety
/// See [`lr_bgp_community_as_u32`].
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_community_asn(c: lr_bgp_community_t) -> u16 {
    guarded(
        || unsafe {
            borrow_community(c)
                .map(|x| (x.as_u32() >> 16) as u16)
                .unwrap_or(0)
        },
        0,
    )
}

/// Read the low 16-bit value field.
///
/// # Safety
/// See [`lr_bgp_community_as_u32`].
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_community_value(c: lr_bgp_community_t) -> u16 {
    guarded(
        || unsafe {
            borrow_community(c)
                .map(|x| (x.as_u32() & 0xffff) as u16)
                .unwrap_or(0)
        },
        0,
    )
}

/// Read the well-known kind (one of `LR_COMMUNITY_KIND_*`).
///
/// # Safety
/// See [`lr_bgp_community_as_u32`].
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_community_kind(c: lr_bgp_community_t) -> i32 {
    guarded(
        || unsafe {
            borrow_community(c)
                .map(|x| kind_to_c(x.kind()))
                .unwrap_or(LR_COMMUNITY_KIND_CUSTOM)
        },
        LR_COMMUNITY_KIND_CUSTOM,
    )
}

/// Drop a boxed `Community`. Safe to call with `NULL`.
///
/// # Safety
/// `c` must have been produced by a `lr_bgp_community_*` constructor
/// and must not be used after this call.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_community_free(c: lr_bgp_community_t) {
    guarded(
        || unsafe {
            drop(unbox_community(c));
        },
        (),
    )
}

/// Encode a flat array of community wire values (`count * 4` bytes
/// big-endian) as the on-wire COMMUNITIES attribute body (RFC 1997
/// section 2). The caller frees `*out` with [`crate::bytes::lr_bytes_free`].
///
/// # Safety
/// `values` must point to `count` readable `uint32_t` values; `out`
/// must point to writable `lr_bytes_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_community_encode_set(
    values: *const u32,
    count: usize,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            if values.is_null() && count != 0 {
                return LR_ERR_NULL;
            }
            let slice: &[u32] = if count == 0 {
                &[]
            } else {
                unsafe { std::slice::from_raw_parts(values, count) }
            };
            let comms: Vec<Community> = slice.iter().copied().map(Community::from_u32).collect();
            let bytes = Community::encode_set(&comms);
            unsafe { *out = lr_bytes_t::from_vec(bytes) }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Decode a COMMUNITIES attribute body (RFC 1997 section 2 - flat `count * 4`
/// bytes big-endian) into a freshly-allocated `uint32_t` array. The
/// caller frees `*out_values` with [`crate::handle::lr_bytes_free`]
/// (treat it as a byte buffer of `count * 4` bytes).
///
/// Writes the element count to `*out_count`.
///
/// # Safety
/// `data` must point to `len` readable bytes; `out_values` and
/// `out_count` must point to writable memory.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_community_decode_set(
    data: *const u8,
    len: usize,
    out_values: *mut lr_bytes_t,
    out_count: *mut usize,
) -> i32 {
    guarded(
        || unsafe {
            if data.is_null() || out_values.is_null() {
                return LR_ERR_NULL;
            }
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            let comms = Community::decode_set(slice);
            let n = comms.len();
            // Reinterpret the u32 array as raw bytes for transport.
            let raw: Vec<u8> = comms
                .into_iter()
                .flat_map(|c| c.as_u32().to_be_bytes())
                .collect();
            unsafe {
                *out_values = lr_bytes_t::from_vec(raw);
                if !out_count.is_null() {
                    *out_count = n;
                }
            }
            0
        },
        LR_ERR_PANIC,
    )
}

// ---- LargeCommunity surface ----

/// Construct a `LargeCommunity` (RFC 8092 section 2:
/// `global_admin:local_data1:local_data2`).
#[no_mangle]
pub extern "C" fn lr_bgp_large_community_new(
    global_admin: u32,
    local_data1: u32,
    local_data2: u32,
) -> lr_bgp_large_community_t {
    guarded(
        || box_large(LargeCommunity::new(global_admin, local_data1, local_data2)),
        std::ptr::null_mut(),
    )
}

/// Read the global-administrator field (RFC 8092 section 2).
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_large_community_global_admin(c: lr_bgp_large_community_t) -> u32 {
    guarded(
        || unsafe { borrow_large(c).map(|x| x.global_admin).unwrap_or(0) },
        0,
    )
}

/// Read the local-data-1 field.
///
/// # Safety
/// See [`lr_bgp_large_community_global_admin`].
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_large_community_local_data1(c: lr_bgp_large_community_t) -> u32 {
    guarded(
        || unsafe { borrow_large(c).map(|x| x.local_data1).unwrap_or(0) },
        0,
    )
}

/// Read the local-data-2 field.
///
/// # Safety
/// See [`lr_bgp_large_community_global_admin`].
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_large_community_local_data2(c: lr_bgp_large_community_t) -> u32 {
    guarded(
        || unsafe { borrow_large(c).map(|x| x.local_data2).unwrap_or(0) },
        0,
    )
}

/// Drop a boxed `LargeCommunity`. Safe to call with `NULL`.
///
/// # Safety
/// `c` must have been produced by [`lr_bgp_large_community_new`] and
/// must not be used after this call.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_large_community_free(c: lr_bgp_large_community_t) {
    guarded(
        || unsafe {
            if c.is_null() {
                return;
            }
            drop(unsafe { Box::from_raw(c as *mut LargeCommunity) });
        },
        (),
    )
}

/// Encode a flat array of `(global_admin, local_data1, local_data2)`
/// triples as the on-wire LARGE_COMMUNITIES attribute body (RFC 8092
/// section 2). Each triple occupies `3 * sizeof(uint32_t)`; the caller frees
/// `*out` with [`crate::bytes::lr_bytes_free`].
///
/// `count` counts **triples**, matching the frozen header and the
/// decode counterpart (whose `*out_count` counts triples) as well as
/// [`crate::policy_objects::lr_route_set_large_communities`]. An
/// earlier build read it as the flat `uint32_t` element count, which
/// a header-conforming caller could not pass without silent
/// truncation or a spurious "multiple of 3" error.
///
/// # Safety
/// `triples` must point to `count * 3` readable `uint32_t` values;
/// `out` must point to writable `lr_bytes_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_large_community_encode_set(
    triples: *const u32,
    count: usize,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            if triples.is_null() && count != 0 {
                return LR_ERR_NULL;
            }
            let Some(n) = count.checked_mul(3) else {
                set_last_error(
                    "lr_bgp_large_community_encode_set: count overflows the element count".into(),
                );
                return LR_ERR_OTHER;
            };
            let slice: &[u32] = if n == 0 {
                &[]
            } else {
                unsafe { std::slice::from_raw_parts(triples, n) }
            };
            let mut comms = Vec::with_capacity(crate::prealloc(count));
            for chunk in slice.as_chunks::<3>().0 {
                comms.push(LargeCommunity::new(chunk[0], chunk[1], chunk[2]));
            }
            let bytes = LargeCommunity::encode_set(&comms);
            unsafe { *out = lr_bytes_t::from_vec(bytes) }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Decode a LARGE_COMMUNITIES attribute body (RFC 8092 section 2 - flat
/// `count * 12` bytes big-endian) into a flat `uint32_t` array (3
/// entries per community). The caller frees `*out_values` with
/// [`crate::handle::lr_bytes_free`] and reads `*out_count` triples.
///
/// # Safety
/// `data` must point to `len` readable bytes; `out_values` and
/// `out_count` must point to writable memory.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_large_community_decode_set(
    data: *const u8,
    len: usize,
    out_values: *mut lr_bytes_t,
    out_count: *mut usize,
) -> i32 {
    guarded(
        || unsafe {
            if data.is_null() || out_values.is_null() {
                return LR_ERR_NULL;
            }
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            let comms = LargeCommunity::decode_set(slice);
            let n = comms.len();
            let mut raw = Vec::with_capacity(n * 12);
            for c in comms {
                raw.extend_from_slice(&c.global_admin.to_be_bytes());
                raw.extend_from_slice(&c.local_data1.to_be_bytes());
                raw.extend_from_slice(&c.local_data2.to_be_bytes());
            }
            unsafe {
                *out_values = lr_bytes_t::from_vec(raw);
                if !out_count.is_null() {
                    *out_count = n;
                }
            }
            0
        },
        LR_ERR_PANIC,
    )
}

// ---- ExtendedCommunity surface ----

/// Construct an `ExtendedCommunity` (RFC 4360/7153). `value` points
/// to the six value octets in wire order - the kind byte picks their
/// layout (two-octet AS specific, IPv4-address specific, four-octet
/// AS specific or opaque), so every wire form round-trips through
/// this constructor unchanged.
///
/// # Safety
/// `value` must point to 6 readable bytes; the bytes are copied
/// before the call returns.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ext_community_new(
    kind: u8,
    subtype: u8,
    value: *const u8,
) -> lr_bgp_ext_community_t {
    guarded(
        || unsafe {
            if value.is_null() {
                set_last_error("lr_bgp_ext_community_new: value is NULL".to_string());
                return std::ptr::null_mut();
            }
            let mut raw = [0u8; 6];
            raw.copy_from_slice(std::slice::from_raw_parts(value, 6));
            box_ext(ExtendedCommunity {
                kind,
                subtype,
                value: raw,
            })
        },
        std::ptr::null_mut(),
    )
}

/// Read the kind (high) byte.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ext_community_kind(c: lr_bgp_ext_community_t) -> u8 {
    guarded(|| unsafe { borrow_ext(c).map(|x| x.kind).unwrap_or(0) }, 0)
}

/// Read the subtype byte.
///
/// # Safety
/// See [`lr_bgp_ext_community_kind`].
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ext_community_subtype(c: lr_bgp_ext_community_t) -> u8 {
    guarded(
        || unsafe { borrow_ext(c).map(|x| x.subtype).unwrap_or(0) },
        0,
    )
}

/// Read the interpreted global-administrator field. The kind byte
/// picks the layout (RFC 4360 section 2): a two-octet-AS community yields
/// the 2-byte AS number, an IPv4-address community yields the
/// address as a 32-bit integer in dotted order (10.0.0.1 is
/// 0x0A000001), a four-octet-AS community yields the 4-byte AS
/// number, and an opaque community yields the first four value
/// octets big-endian.
///
/// # Safety
/// See [`lr_bgp_ext_community_kind`].
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ext_community_global(c: lr_bgp_ext_community_t) -> u64 {
    guarded(
        || unsafe {
            borrow_ext(c)
                .map(|x| match x.form() {
                    ExtendedCommunityForm::TwoOctetAs { asn, .. } => asn as u64,
                    ExtendedCommunityForm::Ipv4 { addr, .. } => u32::from_be_bytes(addr) as u64,
                    ExtendedCommunityForm::FourOctetAs { asn, .. } => asn as u64,
                    ExtendedCommunityForm::Opaque(value) => {
                        u32::from_be_bytes([value[0], value[1], value[2], value[3]]) as u64
                    }
                })
                .unwrap_or(0)
        },
        0,
    )
}

/// Read the interpreted local-administrator field. The kind byte
/// picks the layout (RFC 4360 section 2): a two-octet-AS community yields
/// the 4-byte local administrator, the IPv4-address and
/// four-octet-AS communities yield the 2-byte local administrator,
/// and an opaque community yields the last two value octets
/// big-endian.
///
/// # Safety
/// See [`lr_bgp_ext_community_kind`].
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ext_community_local(c: lr_bgp_ext_community_t) -> u32 {
    guarded(
        || unsafe {
            borrow_ext(c)
                .map(|x| match x.form() {
                    ExtendedCommunityForm::TwoOctetAs { local, .. } => local,
                    ExtendedCommunityForm::Ipv4 { local, .. } => local as u32,
                    ExtendedCommunityForm::FourOctetAs { local, .. } => local as u32,
                    ExtendedCommunityForm::Opaque(value) => {
                        u32::from(value[4]) << 8 | u32::from(value[5])
                    }
                })
                .unwrap_or(0)
        },
        0,
    )
}

/// Write the six raw value octets, wire order, to `out`. Reading
/// them back through [`lr_bgp_ext_community_new`] with the same kind
/// and subtype reproduces the community exactly.
///
/// # Safety
/// `c` must be a valid handle; `out` must point to 6 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ext_community_value(
    c: lr_bgp_ext_community_t,
    out: *mut u8,
) -> i32 {
    guarded(
        || unsafe {
            let Some(x) = borrow_ext(c) else {
                return LrError::InvalidHandle as i32;
            };
            if out.is_null() {
                set_last_error("lr_bgp_ext_community_value: out is NULL".to_string());
                return LrError::Null as i32;
            }
            std::ptr::copy_nonoverlapping(x.value.as_ptr(), out, 6);
            LrError::Ok as i32
        },
        LrError::Panic as i32,
    )
}

/// Drop a boxed `ExtendedCommunity`. Safe to call with `NULL`.
///
/// # Safety
/// `c` must have been produced by [`lr_bgp_ext_community_new`] and
/// must not be used after this call.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ext_community_free(c: lr_bgp_ext_community_t) {
    guarded(
        || unsafe {
            if c.is_null() {
                return;
            }
            drop(unsafe { Box::from_raw(c as *mut ExtendedCommunity) });
        },
        (),
    )
}

/// Encode an array of `lr_ext_comm_t` records (the exact 8-byte wire
/// form each: kind, subtype, six value octets) as the on-wire
/// EXTENDED_COMMUNITIES attribute body (RFC 4360 section 3 - `count * 8`
/// bytes). The caller frees `*out` with
/// [`crate::bytes::lr_bytes_free`].
///
/// # Safety
/// `specs` must point to `count` readable `lr_ext_comm_t` values;
/// `out` must point to writable `lr_bytes_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ext_community_encode_set(
    specs: *const crate::policy_objects::lr_ext_comm_t,
    count: usize,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            if specs.is_null() && count != 0 {
                return LR_ERR_NULL;
            }
            let slice: &[crate::policy_objects::lr_ext_comm_t] = if count == 0 {
                &[]
            } else {
                unsafe { std::slice::from_raw_parts(specs, count) }
            };
            let comms: Vec<ExtendedCommunity> = slice
                .iter()
                .map(|e| ExtendedCommunity {
                    kind: e.kind,
                    subtype: e.subtype,
                    value: e.value,
                })
                .collect();
            let bytes = ExtendedCommunity::encode_set(&comms);
            unsafe { *out = lr_bytes_t::from_vec(bytes) }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Decode an EXTENDED_COMMUNITIES attribute body (RFC 4360 section 3 - flat
/// `count * 8` bytes) into packed `lr_ext_comm_t` records - the same
/// shape [`lr_bgp_ext_community_encode_set`] takes, so the pair
/// round-trips exactly. The caller frees `*out_values` with
/// [`crate::handle::lr_bytes_free`] and reads `*out_count` records.
///
/// # Safety
/// `data` must point to `len` readable bytes; `out_values` and
/// `out_count` must point to writable memory.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ext_community_decode_set(
    data: *const u8,
    len: usize,
    out_values: *mut lr_bytes_t,
    out_count: *mut usize,
) -> i32 {
    guarded(
        || unsafe {
            if data.is_null() || out_values.is_null() {
                return LR_ERR_NULL;
            }
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            let comms = ExtendedCommunity::decode_set(slice);
            let n = comms.len();
            // Packed lr_ext_comm_t records - 8 bytes each, the same
            // shape [`lr_bgp_ext_community_encode_set`] takes as
            // input, so the decoded output round-trips through the
            // encoder unchanged.
            let mut raw = Vec::with_capacity(n * 8);
            for c in comms {
                raw.push(c.kind);
                raw.push(c.subtype);
                raw.extend_from_slice(&c.value);
            }
            unsafe {
                *out_values = lr_bytes_t::from_vec(raw);
                if !out_count.is_null() {
                    *out_count = n;
                }
            }
            0
        },
        LR_ERR_PANIC,
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn ffi_community_kind_constants_match_the_helpers() {
        use super::*;
        // The #define numbering and the *_from_u8/_name helper
        // numbering must be the same numbering - they previously
        // disagreed on every value (Custom=0 vs NoExport=0).
        assert_eq!(LR_COMMUNITY_KIND_NO_EXPORT, 0);
        assert_eq!(LR_COMMUNITY_KIND_NO_ADVERTISE, 1);
        assert_eq!(LR_COMMUNITY_KIND_NO_EXPORT_SUBCONFED, 2);
        assert_eq!(LR_COMMUNITY_KIND_NO_PEER, 3);
        assert_eq!(LR_COMMUNITY_KIND_GRACEFUL_SHUTDOWN, 4);
        assert_eq!(LR_COMMUNITY_KIND_LLGR_STALE, 5);
        assert_eq!(LR_COMMUNITY_KIND_NO_LLGR, 6);
        assert_eq!(LR_COMMUNITY_KIND_CUSTOM, 7);
        // kind_to_c is the bridge a kind() result flows through; it
        // must return exactly the constants above.
        assert_eq!(
            kind_to_c(CommunityKind::NoExport),
            LR_COMMUNITY_KIND_NO_EXPORT
        );
        assert_eq!(kind_to_c(CommunityKind::Custom), LR_COMMUNITY_KIND_CUSTOM);
        // And the enum-cast numbering agrees (CommunityKind::NoExport
        // is discriminant 0 - the same value the constant carries).
        assert_eq!(CommunityKind::NoExport as i32, LR_COMMUNITY_KIND_NO_EXPORT);
        assert_eq!(CommunityKind::Custom as i32, LR_COMMUNITY_KIND_CUSTOM);
    }

    use super::*;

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
    fn ffi_community_new_and_readers() {
        let c = lr_bgp_community_new(64512, 100);
        assert!(!c.is_null());
        assert_eq!(unsafe { lr_bgp_community_asn(c) }, 64512);
        assert_eq!(unsafe { lr_bgp_community_value(c) }, 100);
        assert_eq!(unsafe { lr_bgp_community_as_u32(c) }, 0xFC00_0064);
        assert_eq!(
            unsafe { lr_bgp_community_kind(c) },
            LR_COMMUNITY_KIND_CUSTOM
        );
        unsafe { lr_bgp_community_free(c) };
    }

    #[test]
    fn ffi_community_well_known_no_export() {
        let c = lr_bgp_community_new_well_known(LR_COMMUNITY_KIND_NO_EXPORT);
        assert!(!c.is_null());
        assert_eq!(unsafe { lr_bgp_community_as_u32(c) }, 0xFFFF_FF01);
        assert_eq!(
            unsafe { lr_bgp_community_kind(c) },
            LR_COMMUNITY_KIND_NO_EXPORT
        );
        unsafe { lr_bgp_community_free(c) };
    }

    #[test]
    fn ffi_community_well_known_graceful_shutdown() {
        let c = lr_bgp_community_new_well_known(LR_COMMUNITY_KIND_GRACEFUL_SHUTDOWN);
        assert!(!c.is_null());
        assert_eq!(unsafe { lr_bgp_community_as_u32(c) }, 0xFFFF_0000);
        assert_eq!(
            unsafe { lr_bgp_community_kind(c) },
            LR_COMMUNITY_KIND_GRACEFUL_SHUTDOWN
        );
        unsafe { lr_bgp_community_free(c) };
    }

    #[test]
    fn ffi_community_well_known_unknown_returns_null() {
        let c = lr_bgp_community_new_well_known(999);
        assert!(c.is_null());
    }

    #[test]
    fn ffi_community_from_u32_roundtrip() {
        let c = lr_bgp_community_from_u32(0xFFFF_FF02);
        assert_eq!(
            unsafe { lr_bgp_community_kind(c) },
            LR_COMMUNITY_KIND_NO_ADVERTISE
        );
        unsafe { lr_bgp_community_free(c) };
    }

    #[test]
    fn ffi_community_encode_decode_roundtrip() {
        let values: [u32; 3] = [0xFFFF_FF01, 0xFFFF_FF02, 0xFC00_0064];
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_bgp_community_encode_set(values.as_ptr(), 3, &raw mut out) };
        assert_eq!(rc, 0);
        let bytes = unsafe { bytes_to_vec(&mut out) };
        assert_eq!(bytes.len(), 12);

        let mut dec = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let mut count = 0usize;
        let rc = unsafe {
            lr_bgp_community_decode_set(bytes.as_ptr(), bytes.len(), &raw mut dec, &raw mut count)
        };
        assert_eq!(rc, 0);
        assert_eq!(count, 3);
        let raw = unsafe { bytes_to_vec(&mut dec) };
        assert_eq!(raw.len(), 12);
        // Re-decode the values as u32.
        let mut got = [0u32; 3];
        for (i, chunk) in raw.as_chunks::<4>().0.iter().enumerate() {
            got[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        assert_eq!(got, values);
    }

    #[test]
    fn ffi_community_encode_null_ptr_returns_err() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_bgp_community_encode_set(std::ptr::null(), 0, &raw mut out) };
        // count=0 + null ptr is allowed (empty COMMUNITIES attribute).
        assert_eq!(rc, 0);
        let bytes = unsafe { bytes_to_vec(&mut out) };
        assert!(bytes.is_empty());
    }

    #[test]
    fn ffi_large_community_new_and_readers() {
        let c = lr_bgp_large_community_new(64512, 100, 200);
        assert!(!c.is_null());
        assert_eq!(unsafe { lr_bgp_large_community_global_admin(c) }, 64512);
        assert_eq!(unsafe { lr_bgp_large_community_local_data1(c) }, 100);
        assert_eq!(unsafe { lr_bgp_large_community_local_data2(c) }, 200);
        unsafe { lr_bgp_large_community_free(c) };
    }

    #[test]
    fn ffi_large_community_encode_decode_roundtrip() {
        let triples: [u32; 6] = [64512, 100, 200, 4200000000, 1, 2];
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        // `count` counts triples per the frozen header - the same
        // unit the decode counterpart's `*out_count` reports.
        let rc = unsafe { lr_bgp_large_community_encode_set(triples.as_ptr(), 2, &raw mut out) };
        assert_eq!(rc, 0);
        let bytes = unsafe { bytes_to_vec(&mut out) };
        assert_eq!(bytes.len(), 24);

        let mut dec = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let mut count = 0usize;
        let rc = unsafe {
            lr_bgp_large_community_decode_set(
                bytes.as_ptr(),
                bytes.len(),
                &raw mut dec,
                &raw mut count,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(count, 2);
        let raw = unsafe { bytes_to_vec(&mut dec) };
        assert_eq!(raw.len(), 24);
        // Encode and decode agree on the unit: count=2 triples in,
        // 2 triples out, 24 bytes on the wire both ways.
        let expect: Vec<u8> = triples.iter().flat_map(|v| v.to_be_bytes()).collect();
        assert_eq!(raw, expect);
    }

    #[test]
    fn ffi_large_community_encode_zero_and_single() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        // Zero triples: the empty attribute body.
        let rc = unsafe { lr_bgp_large_community_encode_set(std::ptr::null(), 0, &raw mut out) };
        assert_eq!(rc, 0);
        assert_eq!(unsafe { bytes_to_vec(&mut out) }, Vec::<u8>::new());

        // One triple: 12 bytes, the single-community wire form.
        let one: [u32; 3] = [64512, 1, 2];
        let rc = unsafe { lr_bgp_large_community_encode_set(one.as_ptr(), 1, &raw mut out) };
        assert_eq!(rc, 0);
        assert_eq!(unsafe { bytes_to_vec(&mut out) }.len(), 12);
    }

    #[test]
    fn ffi_ext_community_new_and_readers() {
        // Two-octet-AS form (RFC 4360 section 3.1): kind 0x00, subtype 0x02,
        // AS 64512, local 100 - the raw value octets in wire order.
        let c =
            unsafe { lr_bgp_ext_community_new(0x00, 0x02, [0xFC, 0x00, 0, 0, 0, 100].as_ptr()) };
        assert!(!c.is_null());
        assert_eq!(unsafe { lr_bgp_ext_community_kind(c) }, 0x00);
        assert_eq!(unsafe { lr_bgp_ext_community_subtype(c) }, 0x02);
        assert_eq!(unsafe { lr_bgp_ext_community_global(c) }, 64512);
        assert_eq!(unsafe { lr_bgp_ext_community_local(c) }, 100);
        let mut value = [0u8; 6];
        assert_eq!(
            unsafe { lr_bgp_ext_community_value(c, value.as_mut_ptr()) },
            0
        );
        assert_eq!(value, [0xFC, 0x00, 0, 0, 0, 100]);
        unsafe { lr_bgp_ext_community_free(c) };

        // IPv4 form (RFC 4360 section 3.2): kind 0x01, 10.0.0.1, local 7.
        let c = unsafe { lr_bgp_ext_community_new(0x01, 0x02, [10, 0, 0, 1, 0, 7].as_ptr()) };
        assert!(!c.is_null());
        assert_eq!(unsafe { lr_bgp_ext_community_global(c) }, 0x0A000001);
        assert_eq!(unsafe { lr_bgp_ext_community_local(c) }, 7);
        unsafe { lr_bgp_ext_community_free(c) };

        // Four-octet-AS form (RFC 5668 section 2): kind 0x02, AS 4200000000,
        // local 100.
        let c = unsafe {
            lr_bgp_ext_community_new(0x02, 0x02, [0xFA, 0x56, 0xEA, 0x00, 0, 100].as_ptr())
        };
        assert!(!c.is_null());
        assert_eq!(unsafe { lr_bgp_ext_community_global(c) }, 4200000000);
        assert_eq!(unsafe { lr_bgp_ext_community_local(c) }, 100);
        unsafe { lr_bgp_ext_community_free(c) };

        // Opaque form (RFC 4360 section 3.3): kind 0x03 - global/local read
        // the opaque octets big-endian.
        let c = unsafe { lr_bgp_ext_community_new(0x03, 0x0b, [1, 2, 3, 4, 5, 6].as_ptr()) };
        assert!(!c.is_null());
        assert_eq!(unsafe { lr_bgp_ext_community_global(c) }, 0x01020304);
        assert_eq!(unsafe { lr_bgp_ext_community_local(c) }, 0x0506);
        unsafe { lr_bgp_ext_community_free(c) };

        // NULL value is refused, not dereferenced.
        assert!(unsafe { lr_bgp_ext_community_new(0x00, 0x02, std::ptr::null()) }.is_null());
    }

    #[test]
    fn ffi_ext_community_encode_decode_roundtrip() {
        // Two records in the exact wire form: a two-octet-AS route
        // target (AS 64512, local 100) and an IPv4 route origin
        // (10.0.0.1, local 7).
        let specs = [
            crate::policy_objects::lr_ext_comm_t {
                kind: 0x00,
                subtype: 0x02,
                value: [0xFC, 0x00, 0, 0, 0, 100],
            },
            crate::policy_objects::lr_ext_comm_t {
                kind: 0x01,
                subtype: 0x03,
                value: [10, 0, 0, 1, 0, 7],
            },
        ];
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_bgp_ext_community_encode_set(specs.as_ptr(), 2, &raw mut out) };
        assert_eq!(rc, 0);
        let bytes = unsafe { bytes_to_vec(&mut out) };
        // The attribute body is the records themselves: 2 * 8 bytes.
        assert_eq!(
            bytes,
            [0x00, 0x02, 0xFC, 0x00, 0, 0, 0, 100, 0x01, 0x03, 10, 0, 0, 1, 0, 7]
        );

        let mut dec = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let mut count = 0usize;
        let rc = unsafe {
            lr_bgp_ext_community_decode_set(
                bytes.as_ptr(),
                bytes.len(),
                &raw mut dec,
                &raw mut count,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(count, 2);
        let raw = unsafe { bytes_to_vec(&mut dec) };
        // Packed lr_ext_comm_t records - the same shape the encoder
        // takes, so the round trip is byte-identical.
        assert_eq!(raw, bytes);
    }

    #[test]
    fn ffi_ext_community_encode_rejects_null() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_bgp_ext_community_encode_set(std::ptr::null(), 1, &raw mut out) };
        assert_eq!(rc, LR_ERR_NULL);
    }

    #[test]
    fn ffi_free_handles_null_safely() {
        unsafe {
            lr_bgp_community_free(std::ptr::null_mut());
            lr_bgp_large_community_free(std::ptr::null_mut());
            lr_bgp_ext_community_free(std::ptr::null_mut());
        }
    }
}
