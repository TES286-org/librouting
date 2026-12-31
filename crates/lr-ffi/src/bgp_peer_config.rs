//! lr-bgp `PeerConfig` FFI - the per-peer configuration type behind
//! `BgpPeer::new`, as an opaque C handle.
//!
//! Mirrors the public Rust API of `lr_bgp::peer::PeerConfig` so an
//! embedder can construct and inspect the same foundational
//! configuration every BGP session is built from.
//!
//! Every entry point runs inside the crate's `catch_unwind` barrier
//! ([`crate::guarded`]): a panic returns `LR_ERR_PANIC` and sets the
//! thread-local last-error string.

#![allow(unused_unsafe)]
#![allow(clippy::field_reassign_with_default)]

use lr_bgp::peer::PeerConfig;
use lr_core::addr::{Asn, RouterId};

use crate::error::{LrError, LR_ERR_PANIC};
use crate::guarded;

const LR_ERR_NULL: i32 = LrError::Null as i32;

// ---- PeerConfig surface ----

/// Opaque `PeerConfig` handle. C side never touches internals.
#[repr(C)]
pub struct OpaquePeerConfig {
    _private: [u8; 0],
}
pub type lr_bgp_peer_config_t = *mut OpaquePeerConfig;

fn box_cfg(c: PeerConfig) -> lr_bgp_peer_config_t {
    Box::into_raw(Box::new(c)) as lr_bgp_peer_config_t
}
unsafe fn unbox_cfg(c: lr_bgp_peer_config_t) -> Option<Box<PeerConfig>> {
    if c.is_null() {
        return None;
    }
    Some(unsafe { Box::from_raw(c as *mut PeerConfig) })
}
unsafe fn borrow_cfg(c: lr_bgp_peer_config_t) -> Option<&'static PeerConfig> {
    if c.is_null() {
        return None;
    }
    Some(unsafe { &*(c as *const PeerConfig) })
}
unsafe fn borrow_cfg_mut(c: lr_bgp_peer_config_t) -> Option<&'static mut PeerConfig> {
    if c.is_null() {
        return None;
    }
    Some(unsafe { &mut *(c as *mut PeerConfig) })
}

/// Construct a `PeerConfig` with default hold_time=90, asn4=true,
/// route_refresh=true, enhanced_rr=true, default_ipv4_unicast=true.
///
/// # Safety
/// `local_bgp_id` must point to 4 readable bytes (the BGP identifier
/// in network byte order).
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_new(
    local_as: u32,
    peer_as: u32,
    local_bgp_id: *const u8,
) -> lr_bgp_peer_config_t {
    guarded(
        || unsafe {
            if local_bgp_id.is_null() {
                return std::ptr::null_mut();
            }
            let mut id = [0u8; 4];
            id.copy_from_slice(unsafe { std::slice::from_raw_parts(local_bgp_id, 4) });
            let cfg = PeerConfig::new(Asn(local_as), Asn(peer_as), RouterId::from_v4(id));
            box_cfg(cfg)
        },
        std::ptr::null_mut(),
    )
}

/// Drop a boxed `PeerConfig`. Safe to call with NULL.
///
/// # Safety
/// `c` must have been produced by a `lr_bgp_peer_config_*` constructor
/// and must not be used after this call.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_free(c: lr_bgp_peer_config_t) {
    guarded(
        || unsafe {
            drop(unbox_cfg(c));
        },
        (),
    )
}

/// Read the local AS.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_local_as(c: lr_bgp_peer_config_t) -> u32 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.local_as.0).unwrap_or(0) },
        0,
    )
}

/// Read the peer AS.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_peer_as(c: lr_bgp_peer_config_t) -> u32 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.peer_as.0).unwrap_or(0) },
        0,
    )
}

/// Read the local BGP identifier as a 32-bit value (network byte
/// order - write `*out`'s bytes back to a `RouterId::from_v4` to
/// reconstruct).
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_local_bgp_id(
    c: lr_bgp_peer_config_t,
    out: *mut u32,
) -> i32 {
    guarded(
        || unsafe {
            let Some(x) = borrow_cfg(c) else {
                return LR_ERR_NULL;
            };
            if out.is_null() {
                return LR_ERR_NULL;
            }
            unsafe { *out = x.local_bgp_id.0 }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Read the proposed hold time (seconds). 0 disables the Hold Timer (RFC 4271
/// section 4.4: no periodic KEEPALIVEs; section 8: the HoldTimer is not
/// started) - it does not defer to the peer's value.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_hold_time(c: lr_bgp_peer_config_t) -> u16 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.hold_time).unwrap_or(0) },
        0,
    )
}

/// Read the keepalive interval (seconds). 0 = hold_time / 3.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_keepalive(c: lr_bgp_peer_config_t) -> u16 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.keepalive).unwrap_or(0) },
        0,
    )
}

/// True when 4-byte AS capability is enabled.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_asn4(c: lr_bgp_peer_config_t) -> u8 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.asn4 as u8).unwrap_or(0) },
        0,
    )
}

/// True when route-refresh (RFC 2918) is enabled.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_route_refresh(c: lr_bgp_peer_config_t) -> u8 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.route_refresh as u8).unwrap_or(0) },
        0,
    )
}

/// True when enhanced route-refresh (RFC 7313) is enabled.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_enhanced_rr(c: lr_bgp_peer_config_t) -> u8 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.enhanced_rr as u8).unwrap_or(0) },
        0,
    )
}

/// True when graceful restart (RFC 4724) is enabled.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_graceful_restart(c: lr_bgp_peer_config_t) -> u8 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.graceful_restart as u8).unwrap_or(0) },
        0,
    )
}

/// Read the graceful-restart time (seconds).
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_graceful_restart_time(c: lr_bgp_peer_config_t) -> u16 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.graceful_restart_time).unwrap_or(0) },
        0,
    )
}

/// True when long-lived graceful restart (RFC 9494) is enabled.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_long_lived(c: lr_bgp_peer_config_t) -> u8 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.long_lived as u8).unwrap_or(0) },
        0,
    )
}

/// Read the LLGR stale time (seconds).
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_long_lived_stale_time(c: lr_bgp_peer_config_t) -> u32 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.long_lived_stale_time).unwrap_or(0) },
        0,
    )
}

/// True when this is a route-reflector client.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_is_rr_client(c: lr_bgp_peer_config_t) -> u8 {
    guarded(
        || unsafe {
            borrow_cfg(c)
                .map(|x| x.route_reflector_client as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// True when this is a route-server client.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_is_rs_client(c: lr_bgp_peer_config_t) -> u8 {
    guarded(
        || unsafe {
            borrow_cfg(c)
                .map(|x| x.route_server.client as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// True when default IPv4 unicast is active.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_default_ipv4_unicast(c: lr_bgp_peer_config_t) -> u8 {
    guarded(
        || unsafe {
            borrow_cfg(c)
                .map(|x| x.default_ipv4_unicast as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// True when AddPath (RFC 7911) is enabled.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_add_path(c: lr_bgp_peer_config_t) -> u8 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.add_path as u8).unwrap_or(0) },
        0,
    )
}

/// True when this is an eBGP session (peer in a different AS).
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_is_ebgp(c: lr_bgp_peer_config_t) -> u8 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.is_ebgp() as u8).unwrap_or(0) },
        0,
    )
}

/// Read the keepalive interval derived from hold_time (RFC 4271
/// section 10 - `hold_time / 3` when `keepalive == 0`).
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_keepalive_interval(c: lr_bgp_peer_config_t) -> u16 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.keepalive_interval()).unwrap_or(0) },
        0,
    )
}

/// True when IPv4 unicast is active (either explicit MP family or the
/// implicit default).
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_ipv4_unicast_active(c: lr_bgp_peer_config_t) -> u8 {
    guarded(
        || unsafe {
            borrow_cfg(c)
                .map(|x| x.ipv4_unicast_active() as u8)
                .unwrap_or(0)
        },
        0,
    )
}

/// Read the peer role (one of `LR_PEER_ROLE_*` constants). Returns 255
/// on a NULL handle (no valid role).
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_peer_role(c: lr_bgp_peer_config_t) -> u8 {
    guarded(
        || unsafe { borrow_cfg(c).map(|x| x.peer_role() as u8).unwrap_or(255) },
        255,
    )
}

/// Set the hold time (seconds). The negotiated Hold Timer is the
/// smaller of the two OPENs' values (RFC 4271 section 4.2). 0 disables the
/// Hold Timer entirely (section 4.4: no periodic KEEPALIVEs) - it does not
/// defer to the peer's value.
///
/// # Safety
/// `c` must be a live handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_set_hold_time(
    c: lr_bgp_peer_config_t,
    hold_time: u16,
) -> i32 {
    guarded(
        || unsafe {
            let Some(x) = borrow_cfg_mut(c) else {
                return LR_ERR_NULL;
            };
            x.hold_time = hold_time;
            0
        },
        LR_ERR_PANIC,
    )
}

/// Set the keepalive interval (seconds). 0 = hold_time / 3.
///
/// # Safety
/// `c` must be a live handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_set_keepalive(
    c: lr_bgp_peer_config_t,
    keepalive: u16,
) -> i32 {
    guarded(
        || unsafe {
            let Some(x) = borrow_cfg_mut(c) else {
                return LR_ERR_NULL;
            };
            x.keepalive = keepalive;
            0
        },
        LR_ERR_PANIC,
    )
}

/// Enable or disable 4-byte AS capability.
///
/// # Safety
/// `c` must be a live handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_set_asn4(c: lr_bgp_peer_config_t, asn4: u8) -> i32 {
    guarded(
        || unsafe {
            let Some(x) = borrow_cfg_mut(c) else {
                return LR_ERR_NULL;
            };
            x.asn4 = asn4 != 0;
            0
        },
        LR_ERR_PANIC,
    )
}

/// Enable or disable the route-reflector-client flag.
///
/// # Safety
/// `c` must be a live handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_set_rr_client(
    c: lr_bgp_peer_config_t,
    enabled: u8,
) -> i32 {
    guarded(
        || unsafe {
            let Some(x) = borrow_cfg_mut(c) else {
                return LR_ERR_NULL;
            };
            x.route_reflector_client = enabled != 0;
            0
        },
        LR_ERR_PANIC,
    )
}

/// Enable or disable graceful restart.
///
/// # Safety
/// `c` must be a live handle.
#[no_mangle]
pub unsafe extern "C" fn lr_bgp_peer_config_set_graceful_restart(
    c: lr_bgp_peer_config_t,
    enabled: u8,
) -> i32 {
    guarded(
        || unsafe {
            let Some(x) = borrow_cfg_mut(c) else {
                return LR_ERR_NULL;
            };
            x.graceful_restart = enabled != 0;
            0
        },
        LR_ERR_PANIC,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_peer_config_new_and_readers() {
        let id = [10u8, 0, 0, 1];
        let c = unsafe { lr_bgp_peer_config_new(64512, 64513, id.as_ptr()) };
        assert!(!c.is_null());
        assert_eq!(unsafe { lr_bgp_peer_config_local_as(c) }, 64512);
        assert_eq!(unsafe { lr_bgp_peer_config_peer_as(c) }, 64513);
        let mut bgp_id = 0u32;
        assert_eq!(
            unsafe { lr_bgp_peer_config_local_bgp_id(c, &raw mut bgp_id) },
            0
        );
        assert_eq!(bgp_id, 0x0a000001);
        assert_eq!(unsafe { lr_bgp_peer_config_hold_time(c) }, 90);
        assert_eq!(unsafe { lr_bgp_peer_config_asn4(c) }, 1);
        assert_eq!(unsafe { lr_bgp_peer_config_route_refresh(c) }, 1);
        assert_eq!(unsafe { lr_bgp_peer_config_enhanced_rr(c) }, 1);
        assert_eq!(unsafe { lr_bgp_peer_config_graceful_restart(c) }, 0);
        assert_eq!(unsafe { lr_bgp_peer_config_default_ipv4_unicast(c) }, 1);
        assert_eq!(unsafe { lr_bgp_peer_config_add_path(c) }, 0);
        assert_eq!(unsafe { lr_bgp_peer_config_is_ebgp(c) }, 1);
        assert_eq!(unsafe { lr_bgp_peer_config_ipv4_unicast_active(c) }, 1);
        // keepalive_interval is hold_time / 3 = 30.
        assert_eq!(unsafe { lr_bgp_peer_config_keepalive_interval(c) }, 30);
        unsafe { lr_bgp_peer_config_free(c) };
    }

    #[test]
    fn ffi_peer_config_setters() {
        let id = [10u8, 0, 0, 1];
        let c = unsafe { lr_bgp_peer_config_new(64512, 64513, id.as_ptr()) };
        assert_eq!(unsafe { lr_bgp_peer_config_set_hold_time(c, 180) }, 0);
        assert_eq!(unsafe { lr_bgp_peer_config_set_keepalive(c, 60) }, 0);
        assert_eq!(unsafe { lr_bgp_peer_config_set_asn4(c, 0) }, 0);
        assert_eq!(unsafe { lr_bgp_peer_config_set_rr_client(c, 1) }, 0);
        assert_eq!(unsafe { lr_bgp_peer_config_set_graceful_restart(c, 1) }, 0);
        assert_eq!(unsafe { lr_bgp_peer_config_hold_time(c) }, 180);
        assert_eq!(unsafe { lr_bgp_peer_config_keepalive(c) }, 60);
        assert_eq!(unsafe { lr_bgp_peer_config_asn4(c) }, 0);
        assert_eq!(unsafe { lr_bgp_peer_config_is_rr_client(c) }, 1);
        assert_eq!(unsafe { lr_bgp_peer_config_graceful_restart(c) }, 1);
        unsafe { lr_bgp_peer_config_free(c) };
    }

    #[test]
    fn ffi_peer_config_free_handles_null() {
        unsafe { lr_bgp_peer_config_free(std::ptr::null_mut()) };
    }

    #[test]
    fn ffi_peer_config_local_as_returns_zero_on_null() {
        assert_eq!(
            unsafe { lr_bgp_peer_config_local_as(std::ptr::null_mut()) },
            0
        );
    }
}
