//! `lr_bytes_t` helpers — free + clone + length.
//!
//! Every entry point runs inside the crate's `catch_unwind` barrier
//! ([`crate::guarded`]): on panic `lr_bytes_free` becomes a no-op, and
//! `lr_bytes_len`/`lr_bytes_ptr` return 0/NULL and set the thread-local
//! last-error string.

use crate::guarded;
use crate::handle::lr_bytes_t;

/// Release the buffer owned by an `lr_bytes_t` returned through an
/// `lr_*` out-parameter. Safe to call with a NULL pointer.
///
/// The struct itself belongs to the caller: out-parameters commonly
/// live on the embedder's stack, and a wrapper that heap-allocated the
/// struct deletes it after this call.
///
/// # Safety
/// `b` must be NULL or point to a live `lr_bytes_t` whose `ptr`, `len`
/// and `cap` came from an `lr_*` entry point, and no other thread may
/// use the struct concurrently.
#[no_mangle]
pub unsafe extern "C" fn lr_bytes_free(b: *mut lr_bytes_t) {
    guarded(
        || unsafe {
            if b.is_null() {
                return;
            }
            let b_ref = &mut *b;
            let _ = b_ref.reclaim_into_vec();
            // Drop the lr_bytes_t itself.
            drop(std::ptr::read(b));
        },
        (),
    )
}

/// Length of an `lr_bytes_t`.
#[no_mangle]
pub extern "C" fn lr_bytes_len(b: *const lr_bytes_t) -> usize {
    guarded(
        || {
            if b.is_null() {
                return 0;
            }
            unsafe { (*b).len }
        },
        0,
    )
}

/// Pointer to the data of an `lr_bytes_t`. NULL if `b` is NULL.
#[no_mangle]
pub extern "C" fn lr_bytes_ptr(b: *const lr_bytes_t) -> *const u8 {
    guarded(
        || {
            if b.is_null() {
                return std::ptr::null();
            }
            unsafe { (*b).ptr }
        },
        std::ptr::null(),
    )
}
