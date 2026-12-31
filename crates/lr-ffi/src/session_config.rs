//! Session-config FFI - the boxed [`SessionConfig`] handle and its
//! builder-style `with_*` mutators, mirroring `lr_router::SessionConfig`
//! for C embedders that assemble a session's configuration in steps.

#![allow(unused_unsafe)]

use lr_router::SessionConfig;

use crate::guarded;

// ===========================================================================
// lr-router gap-fill: SessionConfig builder-style with_* mutators
// ===========================================================================

/// Opaque SessionConfig handle. Constructed via
/// `lr_session_config_bgp` / `_ospfv2` / `_ospfv3` / `_babel`; the
/// `with_*` mutators below apply in place and return the same handle
/// so the embedder can chain.
#[repr(C)]
pub struct OpaqueSessionConfig {
    _private: [u8; 0],
}
pub type lr_session_config_t = *mut OpaqueSessionConfig;

fn box_session_config(c: SessionConfig) -> lr_session_config_t {
    Box::into_raw(Box::new(c)) as lr_session_config_t
}

unsafe fn borrow_session_config_mut(c: lr_session_config_t) -> Option<&'static mut SessionConfig> {
    if c.is_null() {
        return None;
    }
    Some(unsafe { &mut *(c as *mut SessionConfig) })
}

/// Construct a BGP SessionConfig with the default knobs (matches
/// `SessionConfig::bgp` in Rust).
#[no_mangle]
pub extern "C" fn lr_session_config_bgp(
    local_as: u32,
    peer_as: u32,
    local_bgp_id: u32,
) -> lr_session_config_t {
    guarded(
        || {
            let cfg = SessionConfig::bgp(
                lr_core::addr::Asn(local_as),
                lr_core::addr::Asn(peer_as),
                lr_core::addr::RouterId::from_u32(local_bgp_id),
            );
            box_session_config(cfg)
        },
        std::ptr::null_mut(),
    )
}

/// Construct an OSPFv2 SessionConfig (matches `SessionConfig::ospfv2`).
#[no_mangle]
pub extern "C" fn lr_session_config_ospfv2(router_id: u32, area_id: u32) -> lr_session_config_t {
    guarded(
        || {
            box_session_config(SessionConfig::ospfv2(
                lr_core::addr::RouterId::from_u32(router_id),
                area_id,
            ))
        },
        std::ptr::null_mut(),
    )
}

/// Construct an OSPFv3 SessionConfig (matches `SessionConfig::ospfv3`).
#[no_mangle]
pub extern "C" fn lr_session_config_ospfv3(router_id: u32, area_id: u32) -> lr_session_config_t {
    guarded(
        || {
            box_session_config(SessionConfig::ospfv3(
                lr_core::addr::RouterId::from_u32(router_id),
                area_id,
            ))
        },
        std::ptr::null_mut(),
    )
}

/// Construct a Babel SessionConfig (matches `SessionConfig::babel`).
///
/// # Safety
/// `addr` must point to 16 readable bytes (IPv6 link-local).
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_babel(
    addr: *const u8,
    addr_len: usize,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            if addr.is_null() || addr_len != 16 {
                return std::ptr::null_mut();
            }
            let mut b = [0u8; 16];
            std::ptr::copy_nonoverlapping(addr, b.as_mut_ptr(), 16);
            box_session_config(SessionConfig::babel(lr_core::addr::IpAddr::V6(b)))
        },
        std::ptr::null_mut(),
    )
}

/// Drop a SessionConfig handle. Safe on NULL.
///
/// # Safety
/// `c` must have been produced by one of the `lr_session_config_*`
/// constructors and not already freed.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_free(c: lr_session_config_t) {
    guarded(
        || unsafe {
            if !c.is_null() {
                drop(Box::from_raw(c as *mut SessionConfig));
            }
        },
        (),
    )
}

/// Apply `with_mp_families` (RFC 4760). Returns the same handle on
/// success, NULL on a NULL handle.
///
/// # Safety
/// `c` must be a valid handle. `families` must point to `count`
/// readable `lr_nlri_family_t` structs.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_mp_families(
    c: lr_session_config_t,
    families: *const crate::bgp_codec::lr_afi_safi_t,
    count: usize,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            let slice = if count == 0 || families.is_null() {
                &[]
            } else {
                unsafe { std::slice::from_raw_parts(families, count) }
            };
            cfg.mp_families = slice
                .iter()
                .map(|f| lr_core::nlri::NlriFamily {
                    afi: f.afi,
                    safi: f.safi,
                })
                .collect();
            c
        },
        std::ptr::null_mut(),
    )
}

/// Apply `with_add_path` (RFC 7911). Returns the same handle.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_add_path(
    c: lr_session_config_t,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            cfg.add_path = true;
            c
        },
        std::ptr::null_mut(),
    )
}

/// Apply `with_extended_next_hop` (RFC 5549 canonical tuple). Returns
/// the same handle.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_extended_next_hop(
    c: lr_session_config_t,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            let t = (1, 1, 2);
            if !cfg.extended_next_hop.contains(&t) {
                cfg.extended_next_hop.push(t);
            }
            c
        },
        std::ptr::null_mut(),
    )
}

/// Apply `with_extended_next_hop_tuple` (RFC 5549 arbitrary tuple).
/// Returns the same handle.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_extended_next_hop_tuple(
    c: lr_session_config_t,
    nlri_afi: u16,
    nlri_safi: u8,
    nexthop_afi: u16,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            let t = (nlri_afi, nlri_safi, nexthop_afi);
            if !cfg.extended_next_hop.contains(&t) {
                cfg.extended_next_hop.push(t);
            }
            c
        },
        std::ptr::null_mut(),
    )
}

/// Apply `with_graceful_restart` (RFC 4724). Returns the same handle.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_graceful_restart(
    c: lr_session_config_t,
    restart_time_secs: u16,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            cfg.graceful_restart = true;
            cfg.graceful_restart_time = restart_time_secs;
            c
        },
        std::ptr::null_mut(),
    )
}

/// Apply `with_graceful_restart_state` (RFC 4724 section 4.1): declare that
/// this speaker restarted with its forwarding state preserved, so the
/// OPEN carries the R bit until every family's End-of-RIB
/// re-advertisement finished. Returns the same handle.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_graceful_restart_state(
    c: lr_session_config_t,
    state: bool,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            cfg.graceful_restart_state = state;
            c
        },
        std::ptr::null_mut(),
    )
}

/// Apply `with_long_lived_gr` (RFC 9494). Returns the same handle.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_long_lived_gr(
    c: lr_session_config_t,
    stale_time_secs: u32,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            cfg.long_lived_gr = true;
            cfg.long_lived_stale_time = stale_time_secs;
            c
        },
        std::ptr::null_mut(),
    )
}

/// Apply `with_llgr_max_stale_time`. Returns the same handle.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_llgr_max_stale_time(
    c: lr_session_config_t,
    cap_secs: u32,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            cfg.llgr_max_stale_time = Some(cap_secs);
            c
        },
        std::ptr::null_mut(),
    )
}

/// Apply `with_mrai_ms`. Returns the same handle.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_mrai_ms(
    c: lr_session_config_t,
    mrai_ms: u64,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            cfg.mrai_ms = mrai_ms;
            c
        },
        std::ptr::null_mut(),
    )
}

/// Apply `with_route_reflector_client` (RFC 4456 section 3). Returns the
/// same handle.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_route_reflector_client(
    c: lr_session_config_t,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            cfg.route_reflector_client = true;
            c
        },
        std::ptr::null_mut(),
    )
}

/// Apply `with_maximum_prefix`. Returns the same handle. `action` is
/// one of the `LR_MAX_PREFIX_*` constants.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_maximum_prefix(
    c: lr_session_config_t,
    limit: u32,
    action: i32,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            let act = match action {
                0 => lr_bgp::MaxPrefixAction::Warn,
                1 => lr_bgp::MaxPrefixAction::Teardown,
                2 => lr_bgp::MaxPrefixAction::Restart,
                _ => lr_bgp::MaxPrefixAction::Warn,
            };
            cfg.maximum_prefix = Some(limit);
            cfg.maximum_prefix_action = act;
            c
        },
        std::ptr::null_mut(),
    )
}

/// Apply `with_maximum_prefix_threshold` (0-100 percent). Returns
/// the same handle.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_maximum_prefix_threshold(
    c: lr_session_config_t,
    pct: u8,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            cfg.maximum_prefix_threshold = pct;
            c
        },
        std::ptr::null_mut(),
    )
}

/// Apply `with_maximum_prefix_restart_time`. Returns the same handle.
///
/// # Safety
/// `c` must be a valid handle.
#[no_mangle]
pub unsafe extern "C" fn lr_session_config_with_maximum_prefix_restart_time(
    c: lr_session_config_t,
    secs: u32,
) -> lr_session_config_t {
    guarded(
        || unsafe {
            let Some(cfg) = borrow_session_config_mut(c) else {
                return std::ptr::null_mut();
            };
            cfg.maximum_prefix_restart_time = secs;
            c
        },
        std::ptr::null_mut(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_session_config_bgp_with_add_path() {
        let cfg = lr_session_config_bgp(64512, 64513, 0x0a000001);
        assert!(!cfg.is_null());
        let cfg = unsafe { lr_session_config_with_add_path(cfg) };
        assert!(!cfg.is_null());
        unsafe { lr_session_config_free(cfg) };
    }

    #[test]
    fn ffi_session_config_bgp_with_graceful_restart() {
        let cfg = lr_session_config_bgp(64512, 64513, 0x0a000001);
        let cfg = unsafe { lr_session_config_with_graceful_restart(cfg, 90) };
        assert!(!cfg.is_null());
        unsafe { lr_session_config_free(cfg) };
    }

    #[test]
    fn ffi_session_config_bgp_with_graceful_restart_state() {
        // RFC 4724 section 4.1: the restart posture is a settable knob on the
        // C surface, not a post-hoc capability rewrite.
        let cfg = lr_session_config_bgp(64512, 64513, 0x0a000001);
        let cfg = unsafe { lr_session_config_with_graceful_restart(cfg, 90) };
        let cfg = unsafe { lr_session_config_with_graceful_restart_state(cfg, true) };
        assert!(!cfg.is_null());
        unsafe { lr_session_config_free(cfg) };
    }

    #[test]
    fn ffi_session_config_bgp_with_route_reflector_client() {
        let cfg = lr_session_config_bgp(64512, 64513, 0x0a000001);
        let cfg = unsafe { lr_session_config_with_route_reflector_client(cfg) };
        assert!(!cfg.is_null());
        unsafe { lr_session_config_free(cfg) };
    }

    #[test]
    fn ffi_session_config_with_maximum_prefix() {
        let cfg = lr_session_config_bgp(64512, 64513, 0x0a000001);
        let cfg = unsafe { lr_session_config_with_maximum_prefix(cfg, 1000, 1) };
        assert!(!cfg.is_null());
        unsafe { lr_session_config_free(cfg) };
    }

    #[test]
    fn ffi_session_config_ospfv2() {
        let cfg = lr_session_config_ospfv2(0x01020304, 0);
        assert!(!cfg.is_null());
        unsafe { lr_session_config_free(cfg) };
    }

    #[test]
    fn ffi_session_config_ospfv3() {
        let cfg = lr_session_config_ospfv3(0x01020304, 0);
        assert!(!cfg.is_null());
        unsafe { lr_session_config_free(cfg) };
    }

    #[test]
    fn ffi_session_config_babel() {
        let addr = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let cfg = unsafe { lr_session_config_babel(addr.as_ptr(), 16) };
        assert!(!cfg.is_null());
        unsafe { lr_session_config_free(cfg) };
    }

    #[test]
    fn ffi_session_config_babel_rejects_bad_length() {
        let addr = [0u8; 8];
        let cfg = unsafe { lr_session_config_babel(addr.as_ptr(), 8) };
        assert!(cfg.is_null());
    }
}
