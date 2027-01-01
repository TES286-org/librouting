//! Error code surface + thread-local last-error string.

use std::cell::RefCell;

/// Error code returned by FFI functions. 0 = success, negative = error.
///
/// `Codec` (`-5`) is the codec-class code: the SRv6 SRH entry points
/// (`lr_srv6_encode_srh` / `lr_srv6_decode_srh`), the wire-codec entry
/// points (`lr_bgp_decode`, `lr_bfd_decode`, `lr_ospf_decode_*`,
/// `lr_babel_decode`, `lr_ldp_decode`, `lr_bmp_decode`, the
/// `lr_*_codec_*` / `lr_mrt_reader_*` families and the peer/packet
/// feeders) and the `lr_bgp_encode_*` builder family return it for
/// their own encode/decode failures. It is intentionally **not** a
/// general-purpose error code - a non-codec entry point never returns
/// it. Consumers that want a single
/// ABI-compatibility check use
/// [`lr_abi_version`](crate::error::lr_abi_version) instead: the
/// library performs no runtime ABI mismatch detection, so
/// `AbiMismatch` is not a distinct code.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LrError {
    Ok = 0,
    Null = -1,
    InvalidHandle = -2,
    BadUtf8 = -3,
    Panic = -4,
    /// Codec encode/decode failure: the SRv6 SRH entry points and the
    /// wire-codec entry points (`lr_*_decode` / `lr_*_encode` /
    /// `lr_*_feed_*`). Never returned for anything that is not a
    /// wire parse or serialization failure.
    Codec = -5,
    Other = -6,
}

pub type lr_error_t = i32;

/// Error code the unwind panic path returns: the entry point's body
/// panicked and the `catch_unwind` barrier in `lib.rs`
/// (`guard`/`guarded`) caught it - the crate-level "Safety" docs
/// promise `LR_ERR_PANIC` there. This is the dev / `cargo test`
/// contract: the workspace's `[profile.release]` compiles with
/// `panic = "abort"`, so a release-built library terminates the
/// process on a panic instead of unwinding to the barrier, and this
/// code never surfaces from a release artifact. Equal to
/// `LrError::Panic` (-4). Pointer-returning entry points return NULL
/// instead; the thread-local last-error string is always set to
/// "panic caught in FFI" alongside.
pub const LR_ERR_PANIC: i32 = LrError::Panic as i32;

thread_local! {
    static LAST_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

pub fn set_last_error(s: String) {
    LAST_ERROR.with(|c| *c.borrow_mut() = s);
}

/// Peek the last-error string without copying it across the FFI
/// boundary. Used by in-crate helpers (e.g. `srv6_constants`'s
/// `lr_srv6_srh_last_err_code`) to re-parse an error's discriminant
/// from its Display form. Returns an owned `String` so the caller can
/// match on substrings without holding the thread-local lock.
pub(crate) fn last_error_string() -> String {
    LAST_ERROR.with(|c| c.borrow().clone())
}

/// Get the last error message. Returned string is NUL-terminated UTF-8.
///
/// # Safety
/// The returned pointer is valid until the next FFI call on this thread.
#[no_mangle]
pub extern "C" fn lr_last_error() -> *const std::os::raw::c_char {
    thread_local! {
        static BUF: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    BUF.with(|b| {
        let mut b = b.borrow_mut();
        b.clear();
        LAST_ERROR.with(|e| {
            b.extend_from_slice(e.borrow().as_bytes());
        });
        b.push(0);
        b.as_ptr() as *const std::os::raw::c_char
    })
}

/// Copy `s` into this thread's name buffer and return it as a
/// NUL-terminated C string - the shared backing of every
/// `lr_*_name` accessor. The pointer is valid until the next call
/// on the same thread, the same contract
/// [`lr_last_error`](crate::lr_last_error) has.
pub(crate) fn name_ptr(s: &str) -> *const std::os::raw::c_char {
    thread_local! {
        static BUF: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    BUF.with(|b| {
        let mut b = b.borrow_mut();
        b.clear();
        b.extend_from_slice(s.as_bytes());
        b.push(0);
        b.as_ptr() as *const std::os::raw::c_char
    })
}

/// ABI version packed as u32. Compare to `lr_core::ABI_VERSION`.
///
/// This is the **only** ABI-compatibility surface: the library performs no
/// runtime ABI-mismatch detection, so an embedder that wants to guard
/// against a header/library skew compares the value returned here against
/// the `LR_ABI_VERSION` the header it was compiled against advertises.
#[no_mangle]
pub extern "C" fn lr_abi_version() -> u32 {
    lr_core::ABI_VERSION
}
