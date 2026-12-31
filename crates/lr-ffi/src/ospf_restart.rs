//! OSPF graceful-restart state FFI - the RFC 3623 / RFC 5187
//! helper-mode surfaces: [`HelperEntry`] and [`RestartTracker`] opaque
//! handles with their reader entry points, mirroring `lr_ospf::gr`.

#![allow(unused_unsafe)]

use lr_ospf::gr::{HelperEntry, RestartTracker};

use crate::guarded;

// ===========================================================================
// lr-ospf gap-fill: HelperEntry / RestartTracker accessors + srv6db
// ===========================================================================

/// Opaque HelperEntry handle.
#[repr(C)]
pub struct OpaqueOspfHelperEntry {
    _private: [u8; 0],
}
pub type lr_ospf_helper_entry_t = *mut OpaqueOspfHelperEntry;

unsafe fn borrow_helper(h: lr_ospf_helper_entry_t) -> Option<&'static HelperEntry> {
    if h.is_null() {
        return None;
    }
    Some(unsafe { &*(h as *const HelperEntry) })
}

/// Construct an empty HelperEntry (RFC 3623 section 3 helper state).
#[no_mangle]
pub extern "C" fn lr_ospf_helper_entry_new() -> lr_ospf_helper_entry_t {
    guarded(
        || Box::into_raw(Box::new(HelperEntry::default())) as lr_ospf_helper_entry_t,
        std::ptr::null_mut(),
    )
}

/// Drop a HelperEntry handle. Safe on NULL.
///
/// # Safety
/// `h` must have been produced by `lr_ospf_helper_entry_new` and not
/// already freed.
#[no_mangle]
pub unsafe extern "C" fn lr_ospf_helper_entry_free(h: lr_ospf_helper_entry_t) {
    guarded(
        || unsafe {
            if !h.is_null() {
                drop(Box::from_raw(h as *mut HelperEntry));
            }
        },
        (),
    )
}

/// True (1) when helper mode is currently active for this neighbour.
///
/// # Safety
/// `h` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_ospf_helper_entry_is_active(h: lr_ospf_helper_entry_t) -> u8 {
    guarded(
        || unsafe { borrow_helper(h).map(|e| e.is_active() as u8).unwrap_or(0) },
        0,
    )
}

/// The grace deadline on the caller's clock (0 when inactive).
///
/// # Safety
/// `h` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_ospf_helper_entry_grace_deadline_ms(h: lr_ospf_helper_entry_t) -> u64 {
    guarded(
        || unsafe { borrow_helper(h).map(|e| e.grace_deadline_ms()).unwrap_or(0) },
        0,
    )
}

/// The grace period last advertised by the restarting neighbour.
///
/// # Safety
/// `h` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_ospf_helper_entry_last_period_secs(h: lr_ospf_helper_entry_t) -> u32 {
    guarded(
        || unsafe { borrow_helper(h).map(|e| e.last_period_secs()).unwrap_or(0) },
        0,
    )
}

/// Opaque RestartTracker handle.
#[repr(C)]
pub struct OpaqueOspfRestartTracker {
    _private: [u8; 0],
}
pub type lr_ospf_restart_tracker_t = *mut OpaqueOspfRestartTracker;

unsafe fn borrow_tracker(t: lr_ospf_restart_tracker_t) -> Option<&'static RestartTracker> {
    if t.is_null() {
        return None;
    }
    Some(unsafe { &*(t as *const RestartTracker) })
}

/// True (1) when the tracker is in the recovering phase.
///
/// # Safety
/// `t` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_ospf_restart_tracker_recovering(t: lr_ospf_restart_tracker_t) -> u8 {
    guarded(
        || unsafe {
            borrow_tracker(t)
                .map(|tr| tr.recovering() as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// The grace deadline on the caller's clock (0 when inactive).
///
/// # Safety
/// `t` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_ospf_restart_tracker_grace_deadline_ms(
    t: lr_ospf_restart_tracker_t,
) -> u64 {
    guarded(
        || unsafe {
            borrow_tracker(t)
                .map(|tr| tr.grace_deadline_ms())
                .unwrap_or(0)
        },
        0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_ospf_helper_entry_lifecycle() {
        let h = lr_ospf_helper_entry_new();
        assert!(!h.is_null());
        assert_eq!(unsafe { lr_ospf_helper_entry_is_active(h) }, 0);
        assert_eq!(unsafe { lr_ospf_helper_entry_grace_deadline_ms(h) }, 0);
        unsafe { lr_ospf_helper_entry_free(h) };
    }
}
