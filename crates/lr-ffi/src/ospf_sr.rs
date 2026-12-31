//! OSPF Segment Routing stateless helpers FFI (RFC 8665 section 3/section 5).
//!
//! Stateless. Mirrors the public Rust API of `lr_ospf::lsa::sr` -
//! the SRGB index-to-label mapping (`remote_label`) and the RI-SR LSA
//! body codec - plus the RFC 5250 section 3.1 opaque-type extraction from an
//! Opaque LSA's Link State ID. The SR/SRv6 *database* surfaces live in
//! [`crate::ospf_sr_srv6_db`].
//!
//! Every entry point runs inside the crate's `catch_unwind` barrier
//! ([`crate::guarded`]): a panic returns the documented error code and
//! sets the thread-local last-error string.

// The closure body passed to `guarded` is wrapped in a single `unsafe`
// block to mirror the `pub unsafe extern "C" fn` shape.
#![allow(unused_unsafe)]

use crate::error::{set_last_error, LR_ERR_PANIC};
use crate::guarded;
use crate::handle::lr_bytes_t;

const LR_ERR_NULL: i32 = -1;
const LR_ERR_INVALID_HANDLE: i32 = -2;
const LR_ERR_OTHER: i32 = -6;

/// Compute the MPLS label a remote node's SRGB maps a SID index to
/// (RFC 8665 section 5 / RFC 8402 section 3.1.1). Returns the label, or 0 with
/// `*out_present = 0` when the index falls outside the originator's
/// advertised range, the SID carries the V/L flags (absolute/local
/// -- the global mapping does not apply), or the base + index sum is
/// not a representable label (an SRGB outside the MPLS label space -
/// refused, never wrapped).
///
/// `srgb_base` and `srgb_range` are the originator's SRGB; `sid` is
/// the SID index; `flags` are the Prefix-SID flags (bit 0 = V, bit 1
/// = L, per RFC 8665 section 5).
///
/// # Safety
/// `out` and `out_present` must point to writable `uint32_t` / `uint8_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_ospf_sr_remote_label(
    srgb_base: u32,
    srgb_range: u32,
    sid: u32,
    flags: u8,
    out: *mut u32,
    out_present: *mut u8,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() || out_present.is_null() {
                return LR_ERR_NULL;
            }
            // Reconstruct the Rust types so we can call the real
            // remote_label function - it validates the V/L flags and
            // the index-range check in one place.
            let srgb = lr_ospf::lsa::sr::RiSrBlock {
                srgb_base,
                srgb_range,
            };
            let sid_tlv = lr_ospf::lsa::sr::SrPrefixSidTlv {
                flags,
                mt_id: 0,
                algorithm: 0,
                sid,
            };
            match lr_ospf::lsa::sr::remote_label(&srgb, &sid_tlv) {
                Some(label) => unsafe {
                    *out = label;
                    *out_present = 1;
                },
                None => unsafe { *out_present = 0 },
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Encode an RI-SR LSA body (RFC 8665 section 3: the SRGB descriptor TLV).
/// Returns the wire bytes through `*out`. Returns `LR_ERR_OTHER`
/// when the SRGB range is zero (no SRGB to advertise).
///
/// # Safety
/// `out` must point to a writable `lr_bytes_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_ospf_sr_encode_ri_lsa_body(
    srgb_base: u32,
    srgb_range: u32,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            match lr_ospf::lsa::sr::encode_ri_sr_lsa_body(srgb_base, srgb_range) {
                Some(bytes) => {
                    unsafe { *out = lr_bytes_t::from_vec(bytes) }
                    0
                }
                None => {
                    set_last_error("encode_ri_sr_lsa_body: SRGB range is zero".into());
                    LR_ERR_OTHER
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Decode an RI-SR LSA body (RFC 8665 section 3). Writes the SRGB base to
/// `*out_srgb_base`, the SRGB range to `*out_srgb_range`, and `1`
/// to `*out_present` when the body carries a valid SRGB; `0` to
/// `*out_present` when the body is well-formed but carries no SRGB
/// block. Returns `LR_ERR_INVALID_HANDLE` (-2) on a malformed body.
///
/// # Safety
/// `data` must point to `len` readable bytes; all out-pointers must
/// point to writable memory of the documented type.
#[no_mangle]
pub unsafe extern "C" fn lr_ospf_sr_decode_ri_lsa_body(
    data: *const u8,
    len: usize,
    out_srgb_base: *mut u32,
    out_srgb_range: *mut u32,
    out_present: *mut u8,
) -> i32 {
    guarded(
        || unsafe {
            if data.is_null()
                || out_srgb_base.is_null()
                || out_srgb_range.is_null()
                || out_present.is_null()
            {
                return LR_ERR_NULL;
            }
            let slice = unsafe { core::slice::from_raw_parts(data, len) };
            match lr_ospf::lsa::sr::decode_ri_sr_lsa_body(slice) {
                Some(Some(block)) => unsafe {
                    *out_srgb_base = block.srgb_base;
                    *out_srgb_range = block.srgb_range;
                    *out_present = 1;
                },
                Some(None) => unsafe { *out_present = 0 },
                None => {
                    set_last_error("decode_ri_sr_lsa_body: malformed body".into());
                    return LR_ERR_INVALID_HANDLE;
                }
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Extract the Opaque Type from an Opaque LSA's Link State ID (RFC
/// 5250 section 3.1: the high 8 bits of the LS-ID). Takes the raw 32-bit
/// `link_state_id` field (not a full LSA handle).
#[no_mangle]
pub extern "C" fn lr_ospf_sr_opaque_type_from_lsid(link_state_id: u32) -> u8 {
    guarded(|| (link_state_id >> 24) as u8, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_ospf_sr_remote_label_in_range() {
        let mut label = 0u32;
        let mut present = 0u8;
        let rc = unsafe {
            lr_ospf_sr_remote_label(
                16000,
                9000,
                100,
                0, // no V/L flags
                &raw mut label,
                &raw mut present,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(present, 1);
        assert_eq!(label, 16100, "SRGB base 16000 + index 100 = 16100");
    }

    #[test]
    fn ffi_ospf_sr_remote_label_out_of_range() {
        let mut label = 0u32;
        let mut present = 0u8;
        let rc = unsafe {
            lr_ospf_sr_remote_label(
                16000,
                9000,
                99999, // way outside the range
                0,
                &raw mut label,
                &raw mut present,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(present, 0, "index outside range -> None");
    }

    #[test]
    fn ffi_ospf_sr_remote_label_v_flag_rejects() {
        let mut label = 0u32;
        let mut present = 0u8;
        // V flag (0x08) set -> absolute label, not a global mapping.
        let rc = unsafe {
            lr_ospf_sr_remote_label(
                16000,
                9000,
                100,
                0x08, // V flag
                &raw mut label,
                &raw mut present,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(present, 0, "V flag set -> None");
    }

    #[test]
    fn ffi_ospf_sr_opaque_type_from_lsid() {
        // Opaque type 3 (Grace-LSA) in the high byte, opaque ID 0x123456.
        let lsid = lr_ospf::lsa::grace::opaque_lsa_id(3, 0x123456);
        assert_eq!(lr_ospf_sr_opaque_type_from_lsid(lsid), 3);
    }

    #[test]
    fn ffi_ospf_sr_ri_lsa_body_roundtrip() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_ospf_sr_encode_ri_lsa_body(16000, 9000, &raw mut out) };
        assert_eq!(rc, 0);
        assert!(!out.ptr.is_null());

        // Reclaim the bytes for decoding.
        let bytes = if out.ptr.is_null() {
            Vec::new()
        } else {
            unsafe { Vec::from_raw_parts(out.ptr, out.len, out.cap) }
        };

        let mut base = 0u32;
        let mut range = 0u32;
        let mut present = 0u8;
        let rc = unsafe {
            lr_ospf_sr_decode_ri_lsa_body(
                bytes.as_ptr(),
                bytes.len(),
                &raw mut base,
                &raw mut range,
                &raw mut present,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(present, 1);
        assert_eq!(base, 16000);
        assert_eq!(range, 9000);
    }

    #[test]
    fn ffi_ospf_sr_encode_ri_lsa_body_rejects_zero_range() {
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_ospf_sr_encode_ri_lsa_body(16000, 0, &raw mut out) };
        assert_eq!(rc, LR_ERR_OTHER, "zero SRGB range -> LR_ERR_OTHER");
    }
}
