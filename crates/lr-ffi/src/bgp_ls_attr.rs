//! BGP-LS Attribute (`BgpLsAttr`) opaque handle + readers (issue #92 gap
//! closure).
//!
//! Mirrors the public Rust API of `lr_bgp::path::bgp_ls_attr::BgpLsAttr` (RFC
//! 7752 section 3.3 + RFC 9514 sections 7-8) so an embedder can build, inspect
//! and round-trip the BGP-LS Attribute that accompanies every BGP-LS NLRI.
//! Previously only the inner `BgpLsAttrTlv` was wrapped; the outer attribute
//! container was unreachable from C.

#![allow(unused_unsafe)]

use lr_bgp::path::bgp_ls_attr::{BgpLsAttr, BgpLsAttrTlv};

use crate::error::{set_last_error, LrError, LR_ERR_PANIC};
use crate::guarded;
use crate::handle::lr_bytes_t;

const LR_ERR_NULL: i32 = LrError::Null as i32;
const LR_ERR_OTHER: i32 = LrError::Other as i32;

/// Opaque `BgpLsAttr` handle. C side never touches internals.
#[repr(C)]
pub struct OpaqueBgpLsAttr {
    _private: [u8; 0],
}
pub type lr_bgp_ls_attr_t = *mut OpaqueBgpLsAttr;

fn box_attr(a: BgpLsAttr) -> lr_bgp_ls_attr_t {
    Box::into_raw(Box::new(a)) as lr_bgp_ls_attr_t
}
unsafe fn unbox_attr(a: lr_bgp_ls_attr_t) -> Option<Box<BgpLsAttr>> {
    if a.is_null() {
        return None;
    }
    Some(unsafe { Box::from_raw(a as *mut BgpLsAttr) })
}
unsafe fn borrow_attr(a: lr_bgp_ls_attr_t) -> Option<&'static BgpLsAttr> {
    if a.is_null() {
        return None;
    }
    Some(unsafe { &*(a as *const BgpLsAttr) })
}

/// Construct an empty `BgpLsAttr` (no TLVs).
#[no_mangle]
pub extern "C" fn lr_bgp_ls_attr_new() -> lr_bgp_ls_attr_t {
    guarded(
        || box_attr(BgpLsAttr::new(Vec::new())),
        std::ptr::null_mut(),
    )
}

/// Drop a boxed `BgpLsAttr`. Safe to call with NULL.
///
/// # Safety
/// `a` must have been produced by a `lr_bgp_ls_attr_*` constructor and
/// must not be used after this call.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ls_attr_free(a: lr_bgp_ls_attr_t) {
    guarded(
        || unsafe {
            drop(unbox_attr(a));
        },
        (),
    )
}

/// Number of TLVs in the attribute.
///
/// # Safety
/// `a` must be a live handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ls_attr_len(a: lr_bgp_ls_attr_t) -> usize {
    guarded(
        || unsafe { borrow_attr(a).map(|x| x.len()).unwrap_or(0) },
        0,
    )
}

/// True when no TLVs are present. Returns 1 on a NULL handle (the
/// safe default for "nothing to encode").
///
/// # Safety
/// See [`lr_bgp_ls_attr_len`].
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ls_attr_is_empty(a: lr_bgp_ls_attr_t) -> u8 {
    guarded(
        || unsafe { borrow_attr(a).map(|x| x.is_empty() as u8).unwrap_or(1) },
        1,
    )
}

/// Wire length of the attribute value (concatenation of all TLVs,
/// excluding the BGP path attribute header).
///
/// # Safety
/// See [`lr_bgp_ls_attr_len`].
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ls_attr_value_len(a: lr_bgp_ls_attr_t) -> usize {
    guarded(
        || unsafe { borrow_attr(a).map(|x| x.value_len()).unwrap_or(0) },
        0,
    )
}

/// Encode the attribute value (the TLV stream) into a freshly
/// allocated `lr_bytes_t`. The caller frees it via `lr_bytes_free`.
///
/// # Safety
/// `a` must be a live handle. `out` must point to a writable
/// `lr_bytes_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ls_attr_encode(a: lr_bgp_ls_attr_t, out: *mut lr_bytes_t) -> i32 {
    guarded(
        || unsafe {
            let Some(x) = borrow_attr(a) else {
                return LR_ERR_NULL;
            };
            if out.is_null() {
                return LR_ERR_NULL;
            }
            match x.encode() {
                Ok(bytes) => {
                    unsafe { *out = lr_bytes_t::from_vec(bytes) }
                    0
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    LR_ERR_OTHER
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Decode the attribute value (a TLV stream) from `data`. On success
/// writes a freshly-allocated `lr_bgp_ls_attr_t` to `*out`. Returns 0
/// on success, `LR_ERR_NULL` on a NULL pointer, `LR_ERR_OTHER` on a
/// parse error (the last-error string carries the detail).
///
/// # Safety
/// `data` must point to `len` readable bytes. `out` must point to a
/// writable `lr_bgp_ls_attr_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ls_attr_decode(
    data: *const u8,
    len: usize,
    out: *mut lr_bgp_ls_attr_t,
) -> i32 {
    guarded(
        || unsafe {
            if data.is_null() || out.is_null() {
                return LR_ERR_NULL;
            }
            let slice = unsafe { std::slice::from_raw_parts(data, len) };
            match BgpLsAttr::decode(slice) {
                Ok(a) => {
                    unsafe { *out = box_attr(a) }
                    0
                }
                Err(e) => {
                    set_last_error(e.to_string());
                    LR_ERR_OTHER
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Find the first TLV of a given `ty`. Returns 1 when one was found
/// (and writes the index to `*out_index`), 0 when the type is
/// absent, `LR_ERR_NULL` on a NULL handle.
///
/// Read the found TLV through the same `lr_bgp_ls_attr_t` handle -
/// [`lr_bgp_ls_attr_tlv_type_at`], [`lr_bgp_ls_attr_tlv_len_at`] and
/// [`lr_bgp_ls_attr_encode_tlv_at`] all take the index this call
/// writes. The `lr_bgp_ls_tlv_vec_at` accessor belongs to a different
/// handle type (`lr_bgp_ls_tlv_vec_t`, a decoded TLV stream): feeding
/// it an `lr_bgp_ls_attr_t` reinterprets one box as another and reads
/// garbage memory.
///
/// # Safety
/// `a` must be a live handle. `out_index` must point to a writable
/// `uintptr_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ls_attr_find(
    a: lr_bgp_ls_attr_t,
    ty: u16,
    out_index: *mut usize,
) -> i32 {
    guarded(
        || unsafe {
            let Some(x) = borrow_attr(a) else {
                return LR_ERR_NULL;
            };
            if out_index.is_null() {
                return LR_ERR_NULL;
            }
            // The Rust API returns `Option<&BgpLsAttrTlv>`; the C side
            // surfaces the index so the caller can fetch the TLV via
            // the attr-handle accessors below.
            for (i, t) in x.tlvs.iter().enumerate() {
                if t.ty() == ty {
                    unsafe { *out_index = i }
                    return 1;
                }
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Number of TLVs the attribute holds. Returns 0 on a NULL handle.
///
/// # Safety
/// `a` must be a live handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ls_attr_tlv_count(a: lr_bgp_ls_attr_t) -> usize {
    guarded(
        || unsafe { borrow_attr(a).map(|x| x.tlvs.len()).unwrap_or(0) },
        0,
    )
}

/// The type code of the TLV at `index`. Returns 0 on a NULL handle
/// or an out-of-range `index` - the registered BGP-LS TLV type space
/// starts at 256, so 0 names no real TLV. Compare against the
/// `LR_BGP_LS_TLV_*` constants the header exports.
///
/// # Safety
/// `a` must be a live handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ls_attr_tlv_type_at(a: lr_bgp_ls_attr_t, index: usize) -> u16 {
    guarded(
        || unsafe {
            borrow_attr(a)
                .and_then(|x| x.tlvs.get(index))
                .map(BgpLsAttrTlv::ty)
                .unwrap_or(0)
        },
        0,
    )
}

/// The value length (bytes after the 4-byte TLV header) of the TLV
/// at `index`. Returns 0 on a NULL handle or an out-of-range `index`.
///
/// # Safety
/// `a` must be a live handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ls_attr_tlv_len_at(a: lr_bgp_ls_attr_t, index: usize) -> usize {
    guarded(
        || unsafe {
            borrow_attr(a)
                .and_then(|x| x.tlvs.get(index))
                .map(BgpLsAttrTlv::value_len)
                .unwrap_or(0)
        },
        0,
    )
}

/// Encode the TLV at `index` into its full wire form (the 4-byte
/// type + length header followed by the value) as a freshly-allocated
/// `lr_bytes_t`; the caller frees it with `lr_bytes_free`. Returns 0
/// on success, `LR_ERR_NULL` on a NULL handle or out-pointer,
/// `LR_ERR_OTHER` on an out-of-range `index` (the last-error string
/// names the index).
///
/// # Safety
/// `a` must be a live handle. `out` must point to a writable
/// `lr_bytes_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_ls_attr_encode_tlv_at(
    a: lr_bgp_ls_attr_t,
    index: usize,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || unsafe {
            let Some(x) = borrow_attr(a) else {
                return LR_ERR_NULL;
            };
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(t) = x.tlvs.get(index) else {
                set_last_error(format!("bgp-ls-attr tlv index {index} out of range"));
                return LR_ERR_OTHER;
            };
            let mut bytes = vec![0u8; t.wire_len()];
            use lr_core::buf::WriteBuf;
            let mut buf = WriteBuf::new(&mut bytes);
            match t.encode(&mut buf) {
                Ok(_n) => {
                    unsafe { *out = lr_bytes_t::from_vec(bytes) };
                    0
                }
                Err(e) => {
                    set_last_error(e.to_string());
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
    use lr_bgp::path::bgp_ls_attr::BgpLsAttrTlv;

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
    fn ffi_bgp_ls_attr_new_is_empty() {
        let a = lr_bgp_ls_attr_new();
        assert!(!a.is_null());
        assert_eq!(unsafe { lr_bgp_ls_attr_len(a) }, 0);
        assert_eq!(unsafe { lr_bgp_ls_attr_is_empty(a) }, 1);
        unsafe { lr_bgp_ls_attr_free(a) };
    }

    #[test]
    fn ffi_bgp_ls_attr_free_handles_null() {
        unsafe { lr_bgp_ls_attr_free(std::ptr::null_mut()) };
    }

    #[test]
    fn ffi_bgp_ls_attr_round_trip_empty() {
        let a = lr_bgp_ls_attr_new();
        let mut out = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_bgp_ls_attr_encode(a, &raw mut out) };
        assert_eq!(rc, 0);
        let bytes = unsafe { bytes_to_vec(&mut out) };
        assert!(bytes.is_empty());
        unsafe { lr_bgp_ls_attr_free(a) };
    }

    #[test]
    fn ffi_bgp_ls_attr_decode_then_find() {
        // Build a one-TLV attribute in Rust, encode it, then decode
        // through the FFI and find the TLV by type.
        use lr_bgp::path::bgp_ls_attr::tlv_type::OPAQUE_NODE_ATTRIBUTE;
        let tlvs: Vec<BgpLsAttrTlv> = vec![BgpLsAttrTlv::OpaqueNodeAttribute(vec![0xab, 0xcd])];
        let rust_attr = BgpLsAttr::new(tlvs);
        let bytes = rust_attr.encode().unwrap();

        let mut decoded: lr_bgp_ls_attr_t = std::ptr::null_mut();
        let rc = unsafe { lr_bgp_ls_attr_decode(bytes.as_ptr(), bytes.len(), &raw mut decoded) };
        assert_eq!(rc, 0);
        assert!(!decoded.is_null());
        assert_eq!(unsafe { lr_bgp_ls_attr_len(decoded) }, 1);
        assert_eq!(unsafe { lr_bgp_ls_attr_is_empty(decoded) }, 0);

        // Find the TLV at its registered type.
        let mut idx = 0usize;
        let found = unsafe { lr_bgp_ls_attr_find(decoded, OPAQUE_NODE_ATTRIBUTE, &raw mut idx) };
        assert_eq!(found, 1);
        assert_eq!(idx, 0);

        // The typed-attribute read path the find's doc names:
        // type code, value length and the full wire form of the found
        // TLV, all read through the same `lr_bgp_ls_attr_t` handle.
        assert_eq!(unsafe { lr_bgp_ls_attr_tlv_count(decoded) }, 1);
        assert_eq!(
            unsafe { lr_bgp_ls_attr_tlv_type_at(decoded, idx) },
            OPAQUE_NODE_ATTRIBUTE
        );
        assert_eq!(unsafe { lr_bgp_ls_attr_tlv_len_at(decoded, idx) }, 2);
        let mut tlv_wire = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_bgp_ls_attr_encode_tlv_at(decoded, idx, &raw mut tlv_wire) };
        assert_eq!(rc, 0);
        let wire = unsafe { bytes_to_vec(&mut tlv_wire) };
        // 4-byte TLV header (type 1025, length 2) + the 2 value bytes.
        assert_eq!(wire, vec![0x04, 0x01, 0x00, 0x02, 0xab, 0xcd]);
        // Out-of-range and NULL-handle reads report the sentinel, and
        // an out-of-range encode is the OTHER error.
        assert_eq!(unsafe { lr_bgp_ls_attr_tlv_type_at(decoded, 99) }, 0);
        assert_eq!(unsafe { lr_bgp_ls_attr_tlv_len_at(decoded, 99) }, 0);
        assert_eq!(
            unsafe { lr_bgp_ls_attr_tlv_type_at(std::ptr::null_mut(), 0) },
            0
        );
        assert_eq!(unsafe { lr_bgp_ls_attr_tlv_count(std::ptr::null_mut()) }, 0);
        let mut scratch = lr_bytes_t {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        };
        let rc = unsafe { lr_bgp_ls_attr_encode_tlv_at(decoded, 99, &raw mut scratch) };
        assert_eq!(rc, LR_ERR_OTHER);

        // Find for an absent type.
        let mut idx2 = 0usize;
        let found2 = unsafe { lr_bgp_ls_attr_find(decoded, 0xFFFF, &raw mut idx2) };
        assert_eq!(found2, 0);

        unsafe { lr_bgp_ls_attr_free(decoded) };
    }

    #[test]
    fn ffi_bgp_ls_attr_decode_rejects_null() {
        let mut out: lr_bgp_ls_attr_t = std::ptr::null_mut();
        let rc = unsafe { lr_bgp_ls_attr_decode(std::ptr::null(), 0, &raw mut out) };
        assert_eq!(rc, LR_ERR_NULL);
    }

    #[test]
    fn ffi_bgp_ls_attr_len_returns_zero_on_null() {
        assert_eq!(unsafe { lr_bgp_ls_attr_len(std::ptr::null_mut()) }, 0);
        assert_eq!(unsafe { lr_bgp_ls_attr_value_len(std::ptr::null_mut()) }, 0);
    }
}
