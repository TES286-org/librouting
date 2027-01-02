//! Loc-RIB + Adj-RIB-In/Out + cross-protocol mux FFI (RFC 4271 section 9).
//!
//! Mirrors the public Rust API of `lr_rib::{LocRib, AdjRibIn, AdjRibOut,
//! RibMux, RouteSelector, RibDiff}` so an embedder can build, populate
//! and inspect a Loc-RIB and the Adj-RIBs around it without going
//! through the daemon's `DefaultRouter`. This is the foundation for
//! embedders that want to bring their own protocol plumbing (e.g. a
//! custom BGP daemon that wires `BgpPeer` to its own Adj-RIB-In and a
//! `LocRib` for selection).
//!
//! # Surface
//!
//! - `lr_loc_rib_new` / `lr_loc_rib_free` - Loc-RIB lifecycle.
//! - `lr_loc_rib_install` - install one path (RFC 7911 path-id aware).
//! - `lr_loc_rib_uninstall` - withdraw a key.
//! - `lr_loc_rib_len` / `lr_loc_rib_is_empty` / `lr_loc_rib_paths_len`
//!   / `lr_loc_rib_generation` - readers.
//! - `lr_loc_rib_best_present` / `lr_loc_rib_best` - best-path reader
//!   (returns 1/0 for presence; the route handle is a *copy* the
//!   caller frees via `lr_route_free`).
//!
//! - `lr_adj_rib_in_new` / `lr_adj_rib_in_free` - Adj-RIB-In lifecycle.
//! - `lr_adj_rib_in_feed` - install one pre-policy route.
//! - `lr_adj_rib_in_withdraw` - withdraw by origin + key + path-id.
//! - `lr_adj_rib_in_len` / `lr_adj_rib_in_is_empty`.
//!
//! - `lr_adj_rib_out_new` / `lr_adj_rib_out_free` - Adj-RIB-Out lifecycle.
//! - `lr_adj_rib_out_advertise` - advertise a route to a destination.
//! - `lr_adj_rib_out_suppress` - withdraw a route from a destination.
//! - `lr_adj_rib_out_len` / `lr_adj_rib_out_is_empty`.
//!
//! - `lr_rib_mux_new` / `lr_rib_mux_free` - cross-protocol mux lifecycle.
//! - `lr_rib_mux_install` / `lr_rib_mux_uninstall` / `lr_rib_mux_get` /
//!   `lr_rib_mux_len` / `lr_rib_mux_is_empty`.
//!
//! - `lr_route_selector_select` / `lr_route_selector_select_bgp` -
//!   apply the BIRD/FRR best-path selector to a flat array of route
//!   handles; returns the index of the winner, or -1 if no route.
//!
//! Every entry point runs inside the crate's `catch_unwind` barrier
//! ([`crate::guarded`]): a panic returns `LR_ERR_PANIC` and sets the
//! thread-local last-error string.

#![allow(unused_unsafe)]

use lr_core::addr::Prefix;
use lr_core::nlri::NlriFamily;
use lr_core::rib::{Route, RouteKey, RouteOrigin};
use lr_rib::{AdjRibIn, AdjRibOut, LocRib, RibMux, RouteSelector};

use crate::error::{set_last_error, LrError, LR_ERR_PANIC};
use crate::guarded;
use crate::handle::{lr_route_t, OpaqueRoute};
use crate::policy::lr_prefix_t;

const LR_ERR_NULL: i32 = LrError::Null as i32;
#[allow(dead_code)]
const LR_ERR_INVALID_HANDLE: i32 = LrError::InvalidHandle as i32;
const LR_ERR_OTHER: i32 = LrError::Other as i32;

// ---- Opaque handle types ----

#[repr(C)]
pub struct OpaqueLocRib {
    _private: [u8; 0],
}
pub type lr_loc_rib_t = *mut OpaqueLocRib;

#[repr(C)]
pub struct OpaqueAdjRibIn {
    _private: [u8; 0],
}
pub type lr_adj_rib_in_t = *mut OpaqueAdjRibIn;

#[repr(C)]
pub struct OpaqueAdjRibOut {
    _private: [u8; 0],
}
pub type lr_adj_rib_out_t = *mut OpaqueAdjRibOut;

#[repr(C)]
pub struct OpaqueRibMux {
    _private: [u8; 0],
}
pub type lr_rib_mux_t = *mut OpaqueRibMux;

// ---- Box / unbox helpers ----

fn box_loc_rib(r: LocRib) -> lr_loc_rib_t {
    Box::into_raw(Box::new(r)) as lr_loc_rib_t
}
unsafe fn unbox_loc_rib(r: lr_loc_rib_t) -> Option<Box<LocRib>> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { Box::from_raw(r as *mut LocRib) })
}
unsafe fn borrow_loc_rib(r: lr_loc_rib_t) -> Option<&'static LocRib> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &*(r as *const LocRib) })
}
unsafe fn borrow_loc_rib_mut(r: lr_loc_rib_t) -> Option<&'static mut LocRib> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &mut *(r as *mut LocRib) })
}

fn box_adj_rib_in(r: AdjRibIn) -> lr_adj_rib_in_t {
    Box::into_raw(Box::new(r)) as lr_adj_rib_in_t
}
unsafe fn borrow_adj_rib_in_mut(r: lr_adj_rib_in_t) -> Option<&'static mut AdjRibIn> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &mut *(r as *mut AdjRibIn) })
}
pub(crate) unsafe fn borrow_adj_rib_in_mut_pub(
    r: lr_adj_rib_in_t,
) -> Option<&'static mut AdjRibIn> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &mut *(r as *mut AdjRibIn) })
}
unsafe fn borrow_adj_rib_in(r: lr_adj_rib_in_t) -> Option<&'static AdjRibIn> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &*(r as *const AdjRibIn) })
}
pub(crate) unsafe fn borrow_adj_rib_in_pub(r: lr_adj_rib_in_t) -> Option<&'static AdjRibIn> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &*(r as *const AdjRibIn) })
}
unsafe fn unbox_adj_rib_in(r: lr_adj_rib_in_t) -> Option<Box<AdjRibIn>> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { Box::from_raw(r as *mut AdjRibIn) })
}

fn box_adj_rib_out(r: AdjRibOut) -> lr_adj_rib_out_t {
    Box::into_raw(Box::new(r)) as lr_adj_rib_out_t
}
unsafe fn borrow_adj_rib_out_mut(r: lr_adj_rib_out_t) -> Option<&'static mut AdjRibOut> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &mut *(r as *mut AdjRibOut) })
}
pub(crate) unsafe fn borrow_adj_rib_out_mut_pub(
    r: lr_adj_rib_out_t,
) -> Option<&'static mut AdjRibOut> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &mut *(r as *mut AdjRibOut) })
}
unsafe fn borrow_adj_rib_out(r: lr_adj_rib_out_t) -> Option<&'static AdjRibOut> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &*(r as *const AdjRibOut) })
}
pub(crate) unsafe fn borrow_adj_rib_out_pub(r: lr_adj_rib_out_t) -> Option<&'static AdjRibOut> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &*(r as *const AdjRibOut) })
}
unsafe fn unbox_adj_rib_out(r: lr_adj_rib_out_t) -> Option<Box<AdjRibOut>> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { Box::from_raw(r as *mut AdjRibOut) })
}

fn box_rib_mux(r: RibMux) -> lr_rib_mux_t {
    Box::into_raw(Box::new(r)) as lr_rib_mux_t
}
unsafe fn borrow_rib_mux_mut(r: lr_rib_mux_t) -> Option<&'static mut RibMux> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &mut *(r as *mut RibMux) })
}
unsafe fn borrow_rib_mux(r: lr_rib_mux_t) -> Option<&'static RibMux> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { &*(r as *const RibMux) })
}
unsafe fn unbox_rib_mux(r: lr_rib_mux_t) -> Option<Box<RibMux>> {
    if r.is_null() {
        return None;
    }
    Some(unsafe { Box::from_raw(r as *mut RibMux) })
}

// ---- RouteKey + RouteOrigin helpers (mirror lr_prefix_t) ----

/// Build a `RouteKey` from a C-side `lr_prefix_t` plus protocol id.
/// `source` may be NULL when the route has no source prefix.
fn route_key_from_c(
    prefix: &lr_prefix_t,
    afi: u16,
    safi: u8,
    source: Option<&lr_prefix_t>,
) -> Option<RouteKey> {
    let p = prefix_to_rust(prefix)?;
    let family = NlriFamily { afi, safi };
    match source {
        None => Some(RouteKey::new(p, family)),
        Some(s) => {
            let src = prefix_to_rust(s)?;
            Some(RouteKey::with_source(p, family, src))
        }
    }
}

fn prefix_to_rust(p: &lr_prefix_t) -> Option<Prefix> {
    if p.is_ipv6 == 0 {
        if p.prefix_len > 32 {
            return None;
        }
        Some(Prefix::new_v4(
            [p.addr[0], p.addr[1], p.addr[2], p.addr[3]],
            p.prefix_len,
        ))
    } else {
        if p.prefix_len > 128 {
            return None;
        }
        Some(Prefix::new_v6(p.addr, p.prefix_len))
    }
}

/// Take ownership of a `lr_route_t` (the route is *moved* into the
/// Loc-RIB / Adj-RIB). Returns `None` on a NULL handle.
unsafe fn take_route(r: lr_route_t) -> Option<Route> {
    if r.is_null() {
        return None;
    }
    let boxed: Box<Route> = unsafe { Box::from_raw(r as *mut Route) };
    Some(*boxed)
}

/// Clone a `lr_route_t` so the caller keeps ownership. The returned
/// handle is owned by the caller and must be freed via `lr_route_free`.
fn clone_route_handle(r: &Route) -> lr_route_t {
    Box::into_raw(Box::new(r.clone())) as lr_route_t
}

// ---- Loc-RIB surface ----

/// Construct an empty Loc-RIB (RFC 4271 section 9).
#[no_mangle]
pub extern "C" fn lr_loc_rib_new() -> lr_loc_rib_t {
    guarded(|| box_loc_rib(LocRib::new()), std::ptr::null_mut())
}

/// Drop a boxed Loc-RIB. Safe to call with NULL.
///
/// # Safety
/// `r` must have been produced by `lr_loc_rib_new` and not already
/// freed. Double-free is undefined behaviour.
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_free(r: lr_loc_rib_t) {
    guarded(
        || unsafe {
            drop(unbox_loc_rib(r));
        },
        (),
    )
}

/// Install one path into the Loc-RIB (RFC 4271 section 9.1, RFC 7911
/// path-id aware). The `route` handle is *consumed* - the caller
/// must not use it after this call.
///
/// Returns 1 when the install actually changed the Loc-RIB (a new
/// path was added or an existing one replaced with changed
/// content); 0 for an unchanged no-op (no generation bump) - the
/// identity is `Route::same_path`, so re-installing the same path
/// with only its arrival age (`age_ms`) moved still answers 0, the
/// shape a live re-announcement of an unchanged path produces.
/// Negative on error.
///
/// # Safety
/// `r` must be a valid Loc-RIB handle. `route` must be a valid route
/// handle produced by `lr_route_new_v4` / `lr_route_new_v6`.
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_install(r: lr_loc_rib_t, route: lr_route_t) -> i32 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_loc_rib_mut(r) else {
                return LR_ERR_NULL;
            };
            let Some(route) = take_route(route) else {
                return LR_ERR_NULL;
            };
            if rib.install(route) {
                1
            } else {
                0
            }
        },
        LR_ERR_PANIC,
    )
}

/// Uninstall a key (RFC 4271 section 9.1 withdraw). Returns 1 when a route
/// was withdrawn, 0 when the key was not present.
///
/// # Safety
/// `r` must be a valid Loc-RIB handle. `prefix` must be a readable
/// `lr_prefix_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_uninstall(
    r: lr_loc_rib_t,
    prefix: *const lr_prefix_t,
    afi: u16,
    safi: u8,
    source: *const lr_prefix_t,
) -> i32 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_loc_rib_mut(r) else {
                return LR_ERR_NULL;
            };
            if prefix.is_null() {
                return LR_ERR_NULL;
            }
            let prefix_c = unsafe { &*prefix };
            let source_c = if source.is_null() {
                None
            } else {
                Some(unsafe { &*source })
            };
            let Some(key) = route_key_from_c(prefix_c, afi, safi, source_c) else {
                set_last_error("invalid prefix in lr_loc_rib_uninstall".into());
                return LR_ERR_OTHER;
            };
            if rib.uninstall(&key).is_some() {
                1
            } else {
                0
            }
        },
        LR_ERR_PANIC,
    )
}

/// Number of keys (prefixes) in the Loc-RIB. Returns 0 on a NULL handle.
///
/// # Safety
/// `r` must be a valid Loc-RIB handle.
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_len(r: lr_loc_rib_t) -> usize {
    guarded(
        || unsafe { borrow_loc_rib(r).map(|rib| rib.len()).unwrap_or(0) },
        0,
    )
}

/// True when the Loc-RIB holds no keys. Returns 1 (true) on a NULL
/// handle (the safe default for "no routes to advertise").
///
/// # Safety
/// See [`lr_loc_rib_len`].
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_is_empty(r: lr_loc_rib_t) -> u8 {
    guarded(
        || unsafe {
            borrow_loc_rib(r)
                .map(|rib| rib.is_empty() as u8)
                .unwrap_or(1)
        },
        1,
    )
}

/// Total number of stored paths (>= `len()` under RFC 7911 Add-Path).
/// Returns 0 on a NULL handle.
///
/// # Safety
/// See [`lr_loc_rib_len`].
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_paths_len(r: lr_loc_rib_t) -> usize {
    guarded(
        || unsafe { borrow_loc_rib(r).map(|rib| rib.paths_len()).unwrap_or(0) },
        0,
    )
}

/// Monotonic generation counter - callers can ask "what changed since
/// generation X?". Returns 0 on a NULL handle.
///
/// # Safety
/// See [`lr_loc_rib_len`].
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_generation(r: lr_loc_rib_t) -> u64 {
    guarded(
        || unsafe { borrow_loc_rib(r).map(|rib| rib.generation()).unwrap_or(0) },
        0,
    )
}

/// True when a route is present for the given key. Returns 0 on a NULL
/// handle or when the key is absent.
///
/// # Safety
/// `r` must be a valid Loc-RIB handle. `prefix` must be a readable
/// `lr_prefix_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_best_present(
    r: lr_loc_rib_t,
    prefix: *const lr_prefix_t,
    afi: u16,
    safi: u8,
    source: *const lr_prefix_t,
) -> u8 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_loc_rib(r) else {
                return 0;
            };
            if prefix.is_null() {
                return 0;
            }
            let prefix_c = unsafe { &*prefix };
            let source_c = if source.is_null() {
                None
            } else {
                Some(unsafe { &*source })
            };
            let Some(key) = route_key_from_c(prefix_c, afi, safi, source_c) else {
                return 0;
            };
            if rib.best(&key).is_some() {
                1
            } else {
                0
            }
        },
        0,
    )
}

/// Read the best path for a key. Returns 0 on success and writes a
/// NEW `lr_route_t` handle (a *copy* of the Loc-RIB's internal route)
/// to `*out`. The caller owns the copy and must free it via
/// `lr_route_free`. Returns `LR_ERR_NULL` on a NULL Loc-RIB, 0 with
/// `*out = NULL` when the key is absent.
///
/// # Safety
/// `r` must be a valid Loc-RIB handle. `prefix` and `out` must point
/// to writable memory.
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_best(
    r: lr_loc_rib_t,
    prefix: *const lr_prefix_t,
    afi: u16,
    safi: u8,
    source: *const lr_prefix_t,
    out: *mut lr_route_t,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(rib) = borrow_loc_rib(r) else {
                return LR_ERR_NULL;
            };
            if prefix.is_null() {
                return LR_ERR_NULL;
            }
            let prefix_c = unsafe { &*prefix };
            let source_c = if source.is_null() {
                None
            } else {
                Some(unsafe { &*source })
            };
            let Some(key) = route_key_from_c(prefix_c, afi, safi, source_c) else {
                set_last_error("invalid prefix in lr_loc_rib_best".into());
                return LR_ERR_OTHER;
            };
            match rib.best(&key) {
                None => {
                    unsafe { *out = std::ptr::null_mut() }
                    0
                }
                Some(route) => {
                    unsafe { *out = clone_route_handle(&route) }
                    0
                }
            }
        },
        LR_ERR_PANIC,
    )
}

// ---- Adj-RIB-In surface ----

/// Construct an empty Adj-RIB-In (RFC 4271 section 9).
#[no_mangle]
pub extern "C" fn lr_adj_rib_in_new() -> lr_adj_rib_in_t {
    guarded(|| box_adj_rib_in(AdjRibIn::new()), std::ptr::null_mut())
}

/// Drop a boxed Adj-RIB-In. Safe to call with NULL.
///
/// # Safety
/// `r` must have been produced by `lr_adj_rib_in_new` and not already
/// freed.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_in_free(r: lr_adj_rib_in_t) {
    guarded(
        || unsafe {
            drop(unbox_adj_rib_in(r));
        },
        (),
    )
}

/// Install one pre-policy route from `origin`. The `route` handle is
/// *consumed* - the caller must not use it after this call.
///
/// `origin_peer` is the peer's session handle (the `RouteOrigin::peer`
/// field); `origin_proto` is the `RouteOrigin::proto` field (one of
/// the `LR_PROTO_*` constants).
///
/// # Safety
/// `r` must be a valid Adj-RIB-In handle. `route` must be a valid route
/// handle.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_in_feed(
    r: lr_adj_rib_in_t,
    origin_peer: u64,
    origin_proto: i32,
    route: lr_route_t,
) -> i32 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_adj_rib_in_mut(r) else {
                return LR_ERR_NULL;
            };
            let Some(route) = take_route(route) else {
                return LR_ERR_NULL;
            };
            // Map the C-side proto id to the Rust Protocol enum by
            // reusing LrProtocol::from_i32 from policy.rs. Treat
            // unknown ids as Protocol::Other(0).
            let proto_u32 = match crate::policy::LrProtocol::from_i32(origin_proto) {
                Some(p) => p.to_proto_u32(),
                None => 0,
            };
            let origin = RouteOrigin {
                peer: origin_peer,
                proto: proto_u32,
            };
            rib.feed_pre_policy(origin, route);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Withdraw one (origin, key, path-id) tuple. Returns 1 when a route
/// was withdrawn, 0 when no matching entry existed.
///
/// # Safety
/// `r` must be a valid Adj-RIB-In handle. `prefix` must be readable.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_in_withdraw(
    r: lr_adj_rib_in_t,
    origin_peer: u64,
    origin_proto: i32,
    prefix: *const lr_prefix_t,
    afi: u16,
    safi: u8,
    source: *const lr_prefix_t,
    path_id: u32,
) -> i32 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_adj_rib_in_mut(r) else {
                return LR_ERR_NULL;
            };
            if prefix.is_null() {
                return LR_ERR_NULL;
            }
            let prefix_c = unsafe { &*prefix };
            let source_c = if source.is_null() {
                None
            } else {
                Some(unsafe { &*source })
            };
            let Some(key) = route_key_from_c(prefix_c, afi, safi, source_c) else {
                set_last_error("invalid prefix in lr_adj_rib_in_withdraw".into());
                return LR_ERR_OTHER;
            };
            let proto_u32 = match crate::policy::LrProtocol::from_i32(origin_proto) {
                Some(p) => p.to_proto_u32(),
                None => 0,
            };
            let origin = RouteOrigin {
                peer: origin_peer,
                proto: proto_u32,
            };
            if rib.withdraw(origin, &key, path_id).is_some() {
                1
            } else {
                0
            }
        },
        LR_ERR_PANIC,
    )
}

/// Total number of stored routes. Returns 0 on a NULL handle.
///
/// # Safety
/// `r` must be a valid Adj-RIB-In handle.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_in_len(r: lr_adj_rib_in_t) -> usize {
    guarded(
        || unsafe { borrow_adj_rib_in(r).map(|rib| rib.len()).unwrap_or(0) },
        0,
    )
}

/// True when the Adj-RIB-In holds no routes. Returns 1 on a NULL handle.
///
/// # Safety
/// See [`lr_adj_rib_in_len`].
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_in_is_empty(r: lr_adj_rib_in_t) -> u8 {
    guarded(
        || unsafe {
            borrow_adj_rib_in(r)
                .map(|rib| rib.is_empty() as u8)
                .unwrap_or(1)
        },
        1,
    )
}

// ---- Adj-RIB-Out surface ----

/// Construct an empty Adj-RIB-Out (RFC 4271 section 9).
#[no_mangle]
pub extern "C" fn lr_adj_rib_out_new() -> lr_adj_rib_out_t {
    guarded(|| box_adj_rib_out(AdjRibOut::new()), std::ptr::null_mut())
}

/// Drop a boxed Adj-RIB-Out. Safe to call with NULL.
///
/// # Safety
/// `r` must have been produced by `lr_adj_rib_out_new` and not already
/// freed.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_out_free(r: lr_adj_rib_out_t) {
    guarded(
        || unsafe {
            drop(unbox_adj_rib_out(r));
        },
        (),
    )
}

/// Advertise one route to a destination. The `route` handle is *not*
/// consumed (the Adj-RIB-Out stores a clone). `tx_path_id` is the
/// RFC 7911 path identifier sent on the wire.
///
/// # Safety
/// `r` must be a valid Adj-RIB-Out handle. `route` must be a valid
/// route handle.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_out_advertise(
    r: lr_adj_rib_out_t,
    dest_peer: u64,
    dest_proto: i32,
    route: lr_route_t,
    tx_path_id: u32,
) -> i32 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_adj_rib_out_mut(r) else {
                return LR_ERR_NULL;
            };
            if route.is_null() {
                return LR_ERR_NULL;
            }
            let route_ref: &Route = unsafe { &*(route as *const Route) };
            let proto_u32 = match crate::policy::LrProtocol::from_i32(dest_proto) {
                Some(p) => p.to_proto_u32(),
                None => 0,
            };
            let dest = RouteOrigin {
                peer: dest_peer,
                proto: proto_u32,
            };
            rib.advertise(dest, route_ref, tx_path_id);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Suppress (withdraw) one (dest, key, path-id) tuple. Returns 1 when
/// a route was suppressed, 0 when no matching entry existed.
///
/// # Safety
/// `r` must be a valid Adj-RIB-Out handle. `prefix` must be readable.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_out_suppress(
    r: lr_adj_rib_out_t,
    dest_peer: u64,
    dest_proto: i32,
    prefix: *const lr_prefix_t,
    afi: u16,
    safi: u8,
    source: *const lr_prefix_t,
    tx_path_id: u32,
) -> i32 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_adj_rib_out_mut(r) else {
                return LR_ERR_NULL;
            };
            if prefix.is_null() {
                return LR_ERR_NULL;
            }
            let prefix_c = unsafe { &*prefix };
            let source_c = if source.is_null() {
                None
            } else {
                Some(unsafe { &*source })
            };
            let Some(key) = route_key_from_c(prefix_c, afi, safi, source_c) else {
                set_last_error("invalid prefix in lr_adj_rib_out_suppress".into());
                return LR_ERR_OTHER;
            };
            let proto_u32 = match crate::policy::LrProtocol::from_i32(dest_proto) {
                Some(p) => p.to_proto_u32(),
                None => 0,
            };
            let dest = RouteOrigin {
                peer: dest_peer,
                proto: proto_u32,
            };
            rib.suppress(dest, &key, tx_path_id).is_some() as i32
        },
        LR_ERR_PANIC,
    )
}

/// Total number of stored routes. Returns 0 on a NULL handle.
///
/// # Safety
/// `r` must be a valid Adj-RIB-Out handle.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_out_len(r: lr_adj_rib_out_t) -> usize {
    guarded(
        || unsafe { borrow_adj_rib_out(r).map(|rib| rib.len()).unwrap_or(0) },
        0,
    )
}

/// True when the Adj-RIB-Out holds no routes. Returns 1 on a NULL handle.
///
/// # Safety
/// See [`lr_adj_rib_out_len`].
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_out_is_empty(r: lr_adj_rib_out_t) -> u8 {
    guarded(
        || unsafe {
            borrow_adj_rib_out(r)
                .map(|rib| rib.is_empty() as u8)
                .unwrap_or(1)
        },
        1,
    )
}

// ---- RibMux surface (cross-protocol merge by admin distance) ----

/// Construct an empty RibMux - cross-protocol mux (RFC 4271 section 9 + the
/// admin-distance model the daemon uses to merge BGP / OSPF / Babel
/// routes into one FIB).
#[no_mangle]
pub extern "C" fn lr_rib_mux_new() -> lr_rib_mux_t {
    guarded(|| box_rib_mux(RibMux::new()), std::ptr::null_mut())
}

/// Drop a boxed RibMux. Safe to call with NULL.
///
/// # Safety
/// `r` must have been produced by `lr_rib_mux_new` and not already freed.
#[no_mangle]
pub unsafe extern "C" fn lr_rib_mux_free(r: lr_rib_mux_t) {
    guarded(
        || unsafe {
            drop(unbox_rib_mux(r));
        },
        (),
    )
}

/// Install one route into the mux. The `route` handle is *consumed*.
///
/// # Safety
/// `r` must be a valid RibMux handle. `route` must be a valid route handle.
#[no_mangle]
pub unsafe extern "C" fn lr_rib_mux_install(r: lr_rib_mux_t, route: lr_route_t) -> i32 {
    guarded(
        || unsafe {
            let Some(mux) = borrow_rib_mux_mut(r) else {
                return LR_ERR_NULL;
            };
            let Some(route) = take_route(route) else {
                return LR_ERR_NULL;
            };
            mux.install(route);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Uninstall a key. Returns 1 when a route was withdrawn, 0 when the
/// key was not present.
///
/// # Safety
/// `r` must be a valid RibMux handle. `prefix` must be readable.
#[no_mangle]
pub unsafe extern "C" fn lr_rib_mux_uninstall(
    r: lr_rib_mux_t,
    prefix: *const lr_prefix_t,
    afi: u16,
    safi: u8,
    source: *const lr_prefix_t,
) -> i32 {
    guarded(
        || unsafe {
            let Some(mux) = borrow_rib_mux_mut(r) else {
                return LR_ERR_NULL;
            };
            if prefix.is_null() {
                return LR_ERR_NULL;
            }
            let prefix_c = unsafe { &*prefix };
            let source_c = if source.is_null() {
                None
            } else {
                Some(unsafe { &*source })
            };
            let Some(key) = route_key_from_c(prefix_c, afi, safi, source_c) else {
                set_last_error("invalid prefix in lr_rib_mux_uninstall".into());
                return LR_ERR_OTHER;
            };
            if mux.uninstall(&key).is_some() {
                1
            } else {
                0
            }
        },
        LR_ERR_PANIC,
    )
}

/// Read the merged route for a key. Returns 0 on success and writes a
/// NEW `lr_route_t` handle (a *copy*) to `*out`. `LR_ERR_NULL` on a
/// NULL mux; 0 with `*out = NULL` when the key is absent.
///
/// # Safety
/// `r` must be a valid RibMux handle. `prefix` and `out` must be readable.
#[no_mangle]
pub unsafe extern "C" fn lr_rib_mux_get(
    r: lr_rib_mux_t,
    prefix: *const lr_prefix_t,
    afi: u16,
    safi: u8,
    source: *const lr_prefix_t,
    out: *mut lr_route_t,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() {
                return LR_ERR_NULL;
            }
            let Some(mux) = borrow_rib_mux(r) else {
                return LR_ERR_NULL;
            };
            if prefix.is_null() {
                return LR_ERR_NULL;
            }
            let prefix_c = unsafe { &*prefix };
            let source_c = if source.is_null() {
                None
            } else {
                Some(unsafe { &*source })
            };
            let Some(key) = route_key_from_c(prefix_c, afi, safi, source_c) else {
                set_last_error("invalid prefix in lr_rib_mux_get".into());
                return LR_ERR_OTHER;
            };
            match mux.get(&key) {
                None => {
                    unsafe { *out = std::ptr::null_mut() }
                    0
                }
                Some(route) => {
                    unsafe { *out = clone_route_handle(route) }
                    0
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Number of merged routes. Returns 0 on a NULL handle.
///
/// # Safety
/// `r` must be a valid RibMux handle.
#[no_mangle]
pub unsafe extern "C" fn lr_rib_mux_len(r: lr_rib_mux_t) -> usize {
    guarded(
        || unsafe { borrow_rib_mux(r).map(|mux| mux.len()).unwrap_or(0) },
        0,
    )
}

/// True when the mux holds no routes. Returns 1 on a NULL handle.
///
/// # Safety
/// See [`lr_rib_mux_len`].
#[no_mangle]
pub unsafe extern "C" fn lr_rib_mux_is_empty(r: lr_rib_mux_t) -> u8 {
    guarded(
        || unsafe {
            borrow_rib_mux(r)
                .map(|mux| mux.is_empty() as u8)
                .unwrap_or(1)
        },
        1,
    )
}

// ---- RouteSelector ----

/// Apply the BIRD/FRR best-path selector to a flat array of route
/// handles. Returns the index of the winning route (>= 0), or -1 when
/// `count == 0` or every handle is NULL. The handles are *not*
/// consumed - the caller keeps ownership.
///
/// # Safety
/// `routes` must point to `count` readable `lr_route_t` values.
#[no_mangle]
pub unsafe extern "C" fn lr_route_selector_select(routes: *const lr_route_t, count: usize) -> i64 {
    guarded(
        || unsafe {
            if routes.is_null() || count == 0 {
                return -1;
            }
            let slice = unsafe { std::slice::from_raw_parts(routes, count) };
            // Build a Vec<Route> by cloning the routes the handles
            // point at. RouteSelector::select takes &[Route], not
            // &[&Route] - cloning is the simplest correct shape.
            let mut cloned: Vec<Route> = Vec::with_capacity(crate::prealloc(count));
            let mut index_map: Vec<usize> = Vec::with_capacity(crate::prealloc(count));
            for (i, &h) in slice.iter().enumerate() {
                if h.is_null() {
                    continue;
                }
                let r: &Route = unsafe { &*(h as *const Route) };
                cloned.push(r.clone());
                index_map.push(i);
            }
            if cloned.is_empty() {
                return -1;
            }
            let Some(winner) = RouteSelector::select(&cloned) else {
                return -1;
            };
            // Find which original index the winner came from. Compare by
            // pointer-equivalent identity: the winner is a reference into
            // `cloned`, so find the index in `cloned` and map back.
            let winner_ptr = winner as *const Route;
            for (rank, r) in cloned.iter().enumerate() {
                if std::ptr::eq(r as *const Route, winner_ptr) {
                    return index_map[rank] as i64;
                }
            }
            -1
        },
        -1,
    )
}

/// Apply the BGP-specific best-path selector (RFC 4271 section 9.1). Same
/// contract as [`lr_route_selector_select`].
///
/// # Safety
/// See [`lr_route_selector_select`].
#[no_mangle]
pub unsafe extern "C" fn lr_route_selector_select_bgp(
    routes: *const lr_route_t,
    count: usize,
) -> i64 {
    guarded(
        || unsafe {
            if routes.is_null() || count == 0 {
                return -1;
            }
            let slice = unsafe { std::slice::from_raw_parts(routes, count) };
            let mut cloned: Vec<Route> = Vec::with_capacity(crate::prealloc(count));
            let mut index_map: Vec<usize> = Vec::with_capacity(crate::prealloc(count));
            for (i, &h) in slice.iter().enumerate() {
                if h.is_null() {
                    continue;
                }
                let r: &Route = unsafe { &*(h as *const Route) };
                cloned.push(r.clone());
                index_map.push(i);
            }
            if cloned.is_empty() {
                return -1;
            }
            let Some(winner) = RouteSelector::select_bgp(&cloned) else {
                return -1;
            };
            let winner_ptr = winner as *const Route;
            for (rank, r) in cloned.iter().enumerate() {
                if std::ptr::eq(r as *const Route, winner_ptr) {
                    return index_map[rank] as i64;
                }
            }
            -1
        },
        -1,
    )
}

// ---- LocRib: install_set / paths / iter_best / diff_since ----
//
// The remaining LocRib pub API: install_set (RFC 7911 multi-path
// install), paths (read the multipath set for a key), iter_best
// (walk every best route), and diff_since (the generation-based
// delta the daemon uses to drive the BMP mirror / API socket
// thread / redistribution pipe).

/// Install a ranked set of paths for a key (RFC 7911 - Add-Path
/// keeps more than one path per prefix; the first element is the
/// best path the non-Add-Path consumers see). The `routes` array
/// carries `count` route handles; ownership is **transferred** -
/// each handle is consumed and freed by this call, exactly like
/// [`lr_loc_rib_install`] consumes its single handle.
///
/// A NULL entry anywhere in the array aborts with `LR_ERR_NULL`
/// **before anything is consumed** - on error every handle stays
/// owned by the caller, on success none does. The same holds for a
/// repeated handle: a duplicate never reaches the second
/// `Box::from_raw` (which would free the same route twice in one
/// call).
///
/// Returns 0 on success, `LR_ERR_NULL` (-1) on a NULL LocRib / NULL
/// routes / NULL key / a zero count / a NULL array entry,
/// `LR_ERR_OTHER` (-6) on a malformed key, a repeated route handle,
/// or a route whose key does not match the supplied `key`.
///
/// # Safety
/// `r` must be a valid LocRib handle. `routes` (when `count > 0`)
/// must point to `count` valid `lr_route_t` handles. `key` must
/// point to a readable `lr_route_key_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_install_set(
    r: lr_loc_rib_t,
    key: *const lr_route_key_t,
    routes: *const lr_route_t,
    count: usize,
) -> i32 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_loc_rib_mut(r) else {
                return LR_ERR_NULL;
            };
            if key.is_null() {
                return LR_ERR_NULL;
            }
            if count == 0 {
                return LR_ERR_NULL;
            }
            if routes.is_null() {
                return LR_ERR_NULL;
            }
            let key_c: lr_route_key_t = unsafe { *key };
            let key = match crate::core::try_route_key_from_c(&key_c) {
                Ok(k) => k,
                Err(e) => {
                    set_last_error(e);
                    return LR_ERR_OTHER;
                }
            };
            // Validate the whole array before consuming any handle so
            // the error contract above holds: NULL entry, repeated
            // handle, or a route filed under another key => nothing is
            // consumed.
            let mut seen = std::collections::HashSet::with_capacity(count.min(1024));
            for i in 0..count {
                let h = unsafe { *routes.add(i) };
                if h.is_null() {
                    return LR_ERR_NULL;
                }
                if !seen.insert(h) {
                    set_last_error("duplicate route handle in install_set input".into());
                    return LR_ERR_OTHER;
                }
                // `LocRib::install_set` only debug-asserts that every
                // route is filed under `key`; in a release build a
                // mismatch would install the route under the wrong key.
                if unsafe { &(*(h as *const Route)).key } != &key {
                    set_last_error("route handle key does not match the install_set key".into());
                    return LR_ERR_OTHER;
                }
            }
            // Cap the pre-allocation: `count` comes straight from C, so
            // a hostile count must not abort inside `Vec::with_capacity`
            // (uncatchable under `panic = "abort"`). Larger sets still
            // work; the Vec grows geometrically.
            let mut ranked: Vec<Route> = Vec::with_capacity(count.min(1024));
            for i in 0..count {
                let h = unsafe { *routes.add(i) };
                // The validation pass guarantees `h` is non-NULL; the
                // move into `ranked` is the consumption itself.
                let boxed: Box<Route> = unsafe { Box::from_raw(h as *mut Route) };
                ranked.push(*boxed);
            }
            rib.install_set(&key, ranked);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Number of paths stored for a key (RFC 7911 - Add-Path keeps more
/// than one). Returns 0 on a NULL handle or an unknown key.
///
/// # Safety
/// `r` must be a valid LocRib handle. `key` must point to a
/// readable `lr_route_key_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_paths(r: lr_loc_rib_t, key: *const lr_route_key_t) -> usize {
    guarded(
        || unsafe {
            let Some(rib) = borrow_loc_rib(r) else {
                return 0;
            };
            if key.is_null() {
                return 0;
            }
            let key_c: lr_route_key_t = unsafe { *key };
            let key = crate::core::route_key_from_c(&key_c);
            rib.paths(&key).len()
        },
        0,
    )
}

/// One route-key projection - (prefix, family) + optional source
/// prefix. Used by `lr_loc_rib_iter_best` / `lr_loc_rib_install_set`
/// so the C side can pass / receive keys without going through a
/// separate handle type.
///
/// This re-exports `crate::core::lr_route_key_t` so the C header
/// (which cbindgen generates from the canonical definition in
/// `core.rs`) and every FFI consumer agree on one layout. The
/// previous flat-field layout in this file did not match the
/// generated header, which silently corrupted every caller that
/// passed the structured `lr_route_key_t` the header documents.
pub use crate::core::lr_route_key_t;
pub use crate::core::lr_route_origin_t;

/// Walk every best route in the Loc-RIB. The caller provides a
/// callback that receives one route handle per iteration (the
/// handle is borrowed - the caller must NOT free it). Returns the
/// number of routes visited, or `LR_ERR_NULL` (-1) on a NULL LocRib
/// / NULL callback.
///
/// The callback signature is `void (*)(lr_route_t route, void
/// *user)`. The `user` pointer is passed through unchanged.
///
/// # Safety
/// `r` must be a valid LocRib handle. `cb` must be a non-NULL
/// function pointer that does not free `route` and does not call
/// back into the FFI on the same LocRib handle (re-entrancy is
/// undefined - the LocRib borrow is held for the duration of the
/// walk).
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_iter_best(
    r: lr_loc_rib_t,
    cb: Option<unsafe extern "C" fn(route: lr_route_t, user: *mut core::ffi::c_void)>,
    user: *mut core::ffi::c_void,
) -> i64 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_loc_rib(r) else {
                return -1;
            };
            let Some(cb_fn) = cb else {
                return -1;
            };
            let mut count: i64 = 0;
            for route in rib.iter_best() {
                // SAFETY: the caller's cb must not free the handle.
                let h: lr_route_t = &route as *const lr_core::rib::Route as *mut OpaqueRoute;
                unsafe { cb_fn(h, user) };
                count += 1;
            }
            count
        },
        -1,
    )
}

/// Compute the diff between the Loc-RIB's current state and its
/// state at generation `since_gen` (RFC 8277 section 3 / BMP section 3 - the
/// generation-based delta the daemon uses to drive the BMP mirror,
/// the API socket thread and the redistribution pipe). Writes the
/// added / modified / removed counts to `*out_added` /
/// `*out_modified` / `*out_removed` and returns 0 on success,
/// `LR_ERR_NULL` on a NULL handle / NULL out-pointer.
///
/// The diff is computed against the LocRib's history ring (16
/// entries deep). When `since_gen` is older than the ring retains,
/// the generations in between are gone and their counts cannot be
/// reconstructed: the function returns 1 with all three out-fields
/// set to 0 - the caller resynchronizes with a full walk
/// (`lr_loc_rib_iter_best`) and takes a fresh generation, instead of
/// reading the stale one as "no changes".
///
/// # Safety
/// `r` must be a valid LocRib handle. All three out-pointers must
/// point to writable `uintptr_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_diff_since(
    r: lr_loc_rib_t,
    since_gen: u64,
    out_added: *mut usize,
    out_modified: *mut usize,
    out_removed: *mut usize,
) -> i32 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_loc_rib(r) else {
                return -1;
            };
            if out_added.is_null() || out_modified.is_null() || out_removed.is_null() {
                return -1;
            }
            let Some(diff) = rib.diff_since(since_gen) else {
                // The window is lost: zero the fields so a caller that
                // reads only the counts sees "nothing", while the
                // return code carries the actual verdict -
                // resynchronize, the history is gone.
                unsafe {
                    *out_added = 0;
                    *out_modified = 0;
                    *out_removed = 0;
                }
                return 1;
            };
            unsafe {
                *out_added = diff.added.len();
                *out_modified = diff.modified.len();
                *out_removed = diff.removed.len();
            }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Walk every path (every multipath entry, not just the best) in the
/// Loc-RIB. The caller provides a callback that receives one route
/// handle per iteration (the handle is borrowed - the caller must NOT
/// free it). Returns the number of routes visited, or `LR_ERR_NULL`
/// (-1) on a NULL LocRib / NULL callback.
///
/// Use [`lr_loc_rib_iter_best`] when only the best path per prefix is
/// needed; use [`lr_loc_rib_iter_paths`] when multipath entries must
/// be enumerated (the equal-best set the decision process leaves
/// after its tiebreaks).
///
/// # Safety
/// `r` must be a valid LocRib handle. `cb` must be a non-NULL function
/// pointer that does not free `route` and does not call back into the
/// FFI on the same LocRib handle (re-entrancy is undefined).
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_iter_paths(
    r: lr_loc_rib_t,
    cb: Option<unsafe extern "C" fn(route: lr_route_t, user: *mut core::ffi::c_void)>,
    user: *mut core::ffi::c_void,
) -> i64 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_loc_rib(r) else {
                return -1;
            };
            let Some(cb_fn) = cb else {
                return -1;
            };
            let mut count: i64 = 0;
            for route in rib.iter_paths() {
                let h: lr_route_t = &route as *const Route as *mut OpaqueRoute;
                unsafe { cb_fn(h, user) };
                count += 1;
            }
            count
        },
        -1,
    )
}

/// Walk every `(RouteKey, paths)` set in the Loc-RIB. The caller
/// provides a callback that receives the prefix (as a flat
/// `(is_ipv6 u8, prefix_len u8, addr 16 bytes)` tuple via the
/// `prefix_out` pointer) plus the number of paths in that set. Returns
/// the number of sets visited, or `LR_ERR_NULL` (-1) on a NULL LocRib
/// / NULL callback.
///
/// The `prefix_out` the callback receives points at a library-owned
/// 16-byte buffer: the first 4 bytes carry an IPv4 prefix, all 16 an
/// IPv6 one. The buffer lives on the library's stack and is valid only
/// for the duration of the callback - writing past 16 bytes is
/// undefined behaviour.
///
/// # Safety
/// `r` must be a valid LocRib handle. `cb` must be a non-NULL function
/// pointer that does not retain the `prefix_out` pointer after it
/// returns.
#[no_mangle]
pub unsafe extern "C" fn lr_loc_rib_iter_sets(
    r: lr_loc_rib_t,
    cb: Option<
        unsafe extern "C" fn(
            prefix_out: *mut u8,
            prefix_len: u8,
            is_ipv6: u8,
            path_count: usize,
            user: *mut core::ffi::c_void,
        ),
    >,
    user: *mut core::ffi::c_void,
) -> i64 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_loc_rib(r) else {
                return -1;
            };
            let Some(cb_fn) = cb else {
                return -1;
            };
            let mut count: i64 = 0;
            for (key, paths) in rib.iter_sets() {
                let (is_ipv6, mut addr_buf) = match key.prefix.addr {
                    lr_core::addr::IpAddr::V4(b) => {
                        let mut buf = [0u8; 16];
                        buf[..4].copy_from_slice(&b);
                        (0u8, buf)
                    }
                    lr_core::addr::IpAddr::V6(b) => (1u8, b),
                };
                unsafe {
                    cb_fn(
                        addr_buf.as_mut_ptr(),
                        key.prefix.prefix_len,
                        is_ipv6,
                        paths.len(),
                        user,
                    );
                }
                count += 1;
            }
            count
        },
        -1,
    )
}

/// Walk every route in the Adj-RIB-In, regardless of origin. The
/// caller provides a callback that receives one route handle per
/// iteration (borrowed - do not free). Returns the number of routes
/// visited, or `LR_ERR_NULL` (-1) on a NULL AdjRibIn / NULL callback.
///
/// # Safety
/// `r` must be a valid AdjRibIn handle. `cb` must be a non-NULL
/// function pointer that does not free `route` and does not call back
/// into the FFI on the same AdjRibIn handle.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_in_iter_all(
    r: lr_adj_rib_in_t,
    cb: Option<unsafe extern "C" fn(route: lr_route_t, user: *mut core::ffi::c_void)>,
    user: *mut core::ffi::c_void,
) -> i64 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_adj_rib_in(r) else {
                return -1;
            };
            let Some(cb_fn) = cb else {
                return -1;
            };
            let mut count: i64 = 0;
            for route in rib.iter_all() {
                let h: lr_route_t = route as *const Route as *mut OpaqueRoute;
                unsafe { cb_fn(h, user) };
                count += 1;
            }
            count
        },
        -1,
    )
}

/// Walk every route in the Adj-RIB-In that originated from the given
/// peer/protocol origin. `origin_peer` is the session handle,
/// `origin_proto` is one of the `LR_PROTO_*` constants. Returns the
/// number of routes visited, or `LR_ERR_NULL` (-1) on a NULL AdjRibIn
/// / NULL callback.
///
/// # Safety
/// See [`lr_adj_rib_in_iter_all`].
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_in_iter_origin(
    r: lr_adj_rib_in_t,
    origin_peer: u64,
    origin_proto: i32,
    cb: Option<unsafe extern "C" fn(route: lr_route_t, user: *mut core::ffi::c_void)>,
    user: *mut core::ffi::c_void,
) -> i64 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_adj_rib_in(r) else {
                return -1;
            };
            let Some(cb_fn) = cb else {
                return -1;
            };
            let proto = crate::policy::LrProtocol::from_i32(origin_proto)
                .ok_or_else(|| {
                    crate::error::set_last_error(format!("unknown protocol id {origin_proto}"));
                })
                .map(|p| p.to_proto_u32())
                .unwrap_or(u32::MAX);
            if proto == u32::MAX {
                return -2;
            }
            let origin = RouteOrigin {
                peer: origin_peer,
                proto,
            };
            let mut count: i64 = 0;
            for route in rib.iter_origin(origin) {
                let h: lr_route_t = route as *const Route as *mut OpaqueRoute;
                unsafe { cb_fn(h, user) };
                count += 1;
            }
            count
        },
        -1,
    )
}

/// Walk every route advertised to a given destination in the
/// Adj-RIB-Out. `origin_peer` is the destination session handle,
/// `origin_proto` is one of the `LR_PROTO_*` constants. Returns the
/// number of routes visited, or `LR_ERR_NULL` (-1) on a NULL
/// AdjRibOut / NULL callback.
///
/// # Safety
/// See [`lr_adj_rib_in_iter_all`].
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_out_iter_for(
    r: lr_adj_rib_out_t,
    origin_peer: u64,
    origin_proto: i32,
    cb: Option<unsafe extern "C" fn(route: lr_route_t, user: *mut core::ffi::c_void)>,
    user: *mut core::ffi::c_void,
) -> i64 {
    guarded(
        || unsafe {
            let Some(rib) = borrow_adj_rib_out(r) else {
                return -1;
            };
            let Some(cb_fn) = cb else {
                return -1;
            };
            let proto = crate::policy::LrProtocol::from_i32(origin_proto)
                .ok_or_else(|| {
                    crate::error::set_last_error(format!("unknown protocol id {origin_proto}"));
                })
                .map(|p| p.to_proto_u32())
                .unwrap_or(u32::MAX);
            if proto == u32::MAX {
                return -2;
            }
            let origin = RouteOrigin {
                peer: origin_peer,
                proto,
            };
            let mut count: i64 = 0;
            for route in rib.iter_for(origin) {
                let h: lr_route_t = route as *const Route as *mut OpaqueRoute;
                unsafe { cb_fn(h, user) };
                count += 1;
            }
            count
        },
        -1,
    )
}

// ---- RibMux::iter + RouteSelector::compare ----
//
// The remaining lr-rib pub API: `RibMux::iter` (walk every merged
// route) and `RouteSelector::compare` (the per-route comparator,
// surfaced so an embedder can re-order routes without going through
// `select`). Both are deterministic readers - no allocation, no
// mutation, no handle ownership transfer.

/// Walk every merged route in the cross-protocol mux (RFC 4271 section 9 +
/// the daemon's admin-distance merge). The caller provides a callback
/// that receives one route handle per iteration (the handle is
/// *borrowed* - the caller must NOT free it). Returns the number of
/// routes visited, or `LR_ERR_NULL` (-1) on a NULL mux / NULL callback.
///
/// Mirrors `lr_rib::merging::RibMux::iter`.
///
/// # Safety
/// `r` must be a valid RibMux handle. `cb` must be a non-NULL function
/// pointer that does not free `route` and does not call back into the
/// FFI on the same RibMux handle (re-entrancy is undefined - the
/// borrow is held for the duration of the walk).
#[no_mangle]
pub unsafe extern "C" fn lr_rib_mux_iter(
    r: lr_rib_mux_t,
    cb: Option<unsafe extern "C" fn(route: lr_route_t, user: *mut core::ffi::c_void)>,
    user: *mut core::ffi::c_void,
) -> i64 {
    guarded(
        || unsafe {
            let Some(mux) = borrow_rib_mux(r) else {
                return -1;
            };
            let Some(cb_fn) = cb else {
                return -1;
            };
            let mut count: i64 = 0;
            for route in mux.iter() {
                // SAFETY: caller's cb must not free the handle and must
                // not re-enter the mux for the duration of the walk
                // (the borrow is held).
                let h: lr_route_t = route as *const Route as *mut OpaqueRoute;
                unsafe { cb_fn(h, user) };
                count += 1;
            }
            count
        },
        -1,
    )
}

/// Compare two routes for best-path selection using the daemon's
/// default comparator (`RouteSelector::compare` - admin distance,
/// then metric, then age, then protocol priority).
///
/// Return value:
/// - `-1` when `a` is preferred over `b`,
/// - `0` when they tie on every discriminator,
/// - `1` when `b` is preferred over `a`,
/// - `LR_ERR_INVALID_HANDLE` (`-2`) when either handle is NULL,
/// - `LR_ERR_PANIC` (`-4`) on a panic caught by the `catch_unwind`
///   barrier.
///
/// The `-1` collision with `LR_ERR_NULL` is intentional: `LR_ERR_NULL`
/// is never returned here (both inputs being NULL maps to
/// `LR_ERR_INVALID_HANDLE`), and a comparator that returns `Less` is a
/// legitimate result, not an error. Callers that need to distinguish
/// the error path can check `rc < -1` or null-check inputs before the
/// call.
///
/// Mirrors `lr_rib::selection::RouteSelector::compare`.
///
/// # Safety
/// `a` and `b` must be valid (non-NULL, live) `lr_route_t` handles.
#[no_mangle]
pub unsafe extern "C" fn lr_route_selector_compare(a: lr_route_t, b: lr_route_t) -> i32 {
    guarded(
        || unsafe {
            if a.is_null() || b.is_null() {
                return LrError::InvalidHandle as i32;
            }
            let a_r: &Route = unsafe { &*(a as *const Route) };
            let b_r: &Route = unsafe { &*(b as *const Route) };
            match RouteSelector::compare(a_r, b_r) {
                core::cmp::Ordering::Less => -1,
                core::cmp::Ordering::Equal => 0,
                core::cmp::Ordering::Greater => 1,
            }
        },
        LrError::Panic as i32,
    )
}

// ---- AdjRibIn accessors ----

fn origin_to_rust(o: lr_route_origin_t) -> RouteOrigin {
    RouteOrigin {
        proto: o.protocol as u32,
        peer: o.peer,
    }
}

/// Look up a route by `(origin, key, path_id)`. Returns 1 when found
/// (and writes a copy of the route's bytes to `*out_route` -
/// embedder frees with `lr_route_free`), 0 when absent, `LR_ERR_NULL`
/// on a NULL handle / pointer.
///
/// # Safety
/// `r` must be a live AdjRibIn handle. `key` must point to a readable
/// `lr_route_key_t`. `out_route` must point to a writable
/// `lr_route_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_in_get(
    r: lr_adj_rib_in_t,
    origin: lr_route_origin_t,
    key: *const lr_route_key_t,
    path_id: u32,
    out_route: *mut lr_route_t,
) -> i32 {
    guarded(
        || unsafe {
            if key.is_null() || out_route.is_null() {
                return LR_ERR_NULL;
            }
            let Some(rib) = crate::rib::borrow_adj_rib_in_pub(r) else {
                return LR_ERR_NULL;
            };
            let key_rust = crate::core::route_key_from_c(&unsafe { *key });
            let origin_rust = origin_to_rust(origin);
            match rib.get(origin_rust, &key_rust, path_id) {
                Some(route) => {
                    // Box a clone so the caller owns it via lr_route_free.
                    let boxed = Box::new(route.clone());
                    unsafe { *out_route = Box::into_raw(boxed) as lr_route_t }
                    1
                }
                None => 0,
            }
        },
        LR_ERR_PANIC,
    )
}

/// Count the origins that have a route for `key`. Returns the count,
/// or `LR_ERR_NULL` (-1) on a NULL handle / pointer.
///
/// # Safety
/// `r` must be a live AdjRibIn handle. `key` must point to a readable
/// `lr_route_key_t`. `out_origins` must point to a writable array of
/// `lr_route_origin_t` with capacity `cap`. The actual count is
/// written to `*out_count`.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_in_origins_for(
    r: lr_adj_rib_in_t,
    key: *const lr_route_key_t,
    out_origins: *mut lr_route_origin_t,
    cap: usize,
    out_count: *mut usize,
) -> i32 {
    guarded(
        || unsafe {
            if key.is_null() || out_count.is_null() {
                return LR_ERR_NULL;
            }
            let Some(rib) = crate::rib::borrow_adj_rib_in_pub(r) else {
                return LR_ERR_NULL;
            };
            let key_rust = crate::core::route_key_from_c(&unsafe { *key });
            let mut count = 0usize;
            for o in rib.origins_for(&key_rust) {
                if count < cap && !out_origins.is_null() {
                    unsafe {
                        *out_origins.add(count) = lr_route_origin_t {
                            protocol: o.proto as u8,
                            peer: o.peer,
                        };
                    }
                }
                count += 1;
            }
            unsafe { *out_count = count }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Drop every route from every origin. The RIB becomes empty.
///
/// # Safety
/// `r` must be a live AdjRibIn handle.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_in_clear(r: lr_adj_rib_in_t) -> i32 {
    guarded(
        || unsafe {
            let Some(rib) = crate::rib::borrow_adj_rib_in_mut_pub(r) else {
                return LR_ERR_NULL;
            };
            rib.clear();
            0
        },
        LR_ERR_PANIC,
    )
}

/// Drop every route from one origin.
///
/// # Safety
/// `r` must be a live AdjRibIn handle.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_in_clear_for(
    r: lr_adj_rib_in_t,
    origin: lr_route_origin_t,
) -> i32 {
    guarded(
        || unsafe {
            let Some(rib) = crate::rib::borrow_adj_rib_in_mut_pub(r) else {
                return LR_ERR_NULL;
            };
            rib.clear_for(origin_to_rust(origin));
            0
        },
        LR_ERR_PANIC,
    )
}

// ---- AdjRibOut accessors ----

/// Read the TX path IDs advertised to `dest` for `key`. Writes up to
/// `cap` IDs to `*out_path_ids` and the actual count to
/// `*out_count`.
///
/// # Safety
/// `r` must be a live AdjRibOut handle. `key` must point to a
/// readable `lr_route_key_t`. `out_path_ids` must point to a
/// writable array of `uint32_t` with capacity `cap`.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_out_tx_path_ids(
    r: lr_adj_rib_out_t,
    dest: lr_route_origin_t,
    key: *const lr_route_key_t,
    out_path_ids: *mut u32,
    cap: usize,
    out_count: *mut usize,
) -> i32 {
    guarded(
        || unsafe {
            if key.is_null() || out_count.is_null() {
                return LR_ERR_NULL;
            }
            let Some(rib) = crate::rib::borrow_adj_rib_out_pub(r) else {
                return LR_ERR_NULL;
            };
            let key_rust = crate::core::route_key_from_c(&unsafe { *key });
            let ids = rib.tx_path_ids(origin_to_rust(dest), &key_rust);
            let count = ids.len().min(cap);
            if !out_path_ids.is_null() {
                for (i, id) in ids.iter().take(count).enumerate() {
                    unsafe { *out_path_ids.add(i) = *id }
                }
            }
            unsafe { *out_count = ids.len() }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Drop every advertised route. The RIB becomes empty.
///
/// # Safety
/// `r` must be a live AdjRibOut handle.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_out_clear(r: lr_adj_rib_out_t) -> i32 {
    guarded(
        || unsafe {
            let Some(rib) = crate::rib::borrow_adj_rib_out_mut_pub(r) else {
                return LR_ERR_NULL;
            };
            rib.clear();
            0
        },
        LR_ERR_PANIC,
    )
}

/// Drop every advertised route for one destination.
///
/// # Safety
/// `r` must be a live AdjRibOut handle.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_out_clear_for(
    r: lr_adj_rib_out_t,
    dest: lr_route_origin_t,
) -> i32 {
    guarded(
        || unsafe {
            let Some(rib) = crate::rib::borrow_adj_rib_out_mut_pub(r) else {
                return LR_ERR_NULL;
            };
            rib.clear_for(origin_to_rust(dest));
            0
        },
        LR_ERR_PANIC,
    )
}

/// Walk every advertised path of `(dest, key)` - the full
/// `(tx_path_id, route)` pair, not just the TX path identifiers
/// [`lr_adj_rib_out_tx_path_ids`] surfaces. The callback fires once per
/// stored path, ascending by `tx_path_id`. Returns the number of
/// paths visited, or `LR_ERR_NULL` (-1) on a NULL handle / pointer /
/// callback.
///
/// The route handle passed to the callback is *borrowed* - the
/// Adj-RIB-Out owns the underlying `Route` for the duration of the
/// walk. The callback MUST NOT call `lr_route_free` on it, and MUST NOT
/// mutate the Adj-RIB-Out (the borrow is held for the duration of the
/// walk; re-entrancy is undefined).
///
/// Mirrors `lr_rib::adj_rib_out::AdjRibOut::paths_for`.
///
/// # Safety
/// `r` must be a live AdjRibOut handle. `key` must point to a readable
/// `lr_route_key_t`. `cb` must be a non-NULL function pointer that
/// respects the borrowing contract above.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_out_paths_for(
    r: lr_adj_rib_out_t,
    dest: lr_route_origin_t,
    key: *const lr_route_key_t,
    cb: Option<unsafe extern "C" fn(path_id: u32, route: lr_route_t, user: *mut core::ffi::c_void)>,
    user: *mut core::ffi::c_void,
) -> i64 {
    guarded(
        || unsafe {
            if key.is_null() {
                return -1;
            }
            let Some(cb_fn) = cb else {
                return -1;
            };
            let Some(rib) = crate::rib::borrow_adj_rib_out_pub(r) else {
                return -1;
            };
            let key_rust = crate::core::route_key_from_c(&unsafe { *key });
            let paths = rib.paths_for(origin_to_rust(dest), &key_rust);
            let mut count: i64 = 0;
            for (path_id, route) in paths.iter() {
                // SAFETY: caller's cb must not free the handle and must
                // not re-enter the Adj-RIB-Out for the duration of the
                // walk (the borrow is held).
                let h: lr_route_t =
                    route as *const lr_core::rib::Route as *mut crate::handle::OpaqueRoute;
                unsafe { cb_fn(*path_id, h, user) };
                count += 1;
            }
            count
        },
        -1,
    )
}

/// Walk every key advertised to `dest` belonging to `family` - the
/// full `(RouteKey, Vec<tx_path_id>)` pair, ascending by `RouteKey`.
/// Returns the number of keys visited, or `LR_ERR_NULL` (-1) on a
/// NULL handle / callback.
///
/// An `afi` above 255 is refused with the same `-1` and a
/// last-error string naming the limit: `lr_route_key_t.afi_safi`
/// packs `afi << 8 | safi` into 16 bits, so a wider AFI (BGP-LS's
/// 16388) would surface a truncated - silently wrong - family in
/// every key the callback received. The family-taking Loc-RIB and
/// Adj-RIB-In entry points receive `afi` / `safi` as separate
/// arguments and accept the full range.
///
/// The callback receives a *borrowed* `lr_route_key_t` pointer and a
/// *borrowed* `uint32_t` array; the underlying storage lives only for
/// the duration of one callback invocation. The callback MUST copy any
/// data it needs to persist before returning.
///
/// Mirrors `lr_rib::adj_rib_out::AdjRibOut::advertised_keys`.
///
/// # Safety
/// `r` must be a live AdjRibOut handle. `cb` must be a non-NULL
/// function pointer that respects the borrowing contract above.
#[no_mangle]
pub unsafe extern "C" fn lr_adj_rib_out_advertised_keys(
    r: lr_adj_rib_out_t,
    dest: lr_route_origin_t,
    afi: u16,
    safi: u8,
    cb: Option<
        unsafe extern "C" fn(
            key: *const lr_route_key_t,
            path_ids: *const u32,
            path_id_count: usize,
            user: *mut core::ffi::c_void,
        ),
    >,
    user: *mut core::ffi::c_void,
) -> i64 {
    guarded(
        || unsafe {
            let Some(cb_fn) = cb else {
                return -1;
            };
            let Some(rib) = crate::rib::borrow_adj_rib_out_pub(r) else {
                return -1;
            };
            // Fail closed before the first callback: the packed
            // `afi_safi` field cannot carry an AFI above 255, so the
            // walk would hand the callback truncated keys.
            if afi > 255 {
                set_last_error(format!(
                    "lr_adj_rib_out_advertised_keys: afi {afi} exceeds the 255 ceiling \
                     of the lr_route_key_t packed family field"
                ));
                return -1;
            }
            let family = lr_core::nlri::NlriFamily { afi, safi };
            let entries = rib.advertised_keys(origin_to_rust(dest), family);
            let mut count: i64 = 0;
            for (key, ids) in entries.iter() {
                let key_c = crate::core::route_key_to_c(key);
                // Pass the ids slice as a raw pointer + length. The
                // slice lives only for this callback invocation.
                let ids_ptr = if ids.is_empty() {
                    std::ptr::null()
                } else {
                    ids.as_ptr()
                };
                unsafe { cb_fn(&key_c, ids_ptr, ids.len(), user) };
                count += 1;
            }
            count
        },
        -1,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_core::rib::Protocol;

    /// Build a Route for tests - minimal v4 with the given prefix,
    /// local-pref, and AS path.
    fn build_route(prefix: [u8; 4], plen: u8, local_pref: u32) -> lr_route_t {
        let route = Route {
            key: RouteKey::new(Prefix::new_v4(prefix, plen), NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin {
                peer: 1,
                proto: crate::policy::LrProtocol::Bgp.to_proto_u32(),
            },
            protocol: Protocol::Bgp,
            preference: lr_core::rib::Preference::new(100, 0),
            next_hop: Some(lr_core::addr::IpAddr::V4([10, 0, 0, 1])),
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        let mut route = route;
        // Use the public path-attribute API to set LOCAL_PREF.
        route.attributes.insert(lr_core::attr::Attribute {
            tag: lr_core::attr::AttrTag::raw(lr_bgp::path::AttrType::LocalPref.to_u8()),
            flags: 0x40,
            value: local_pref.to_be_bytes().to_vec(),
        });
        Box::into_raw(Box::new(route)) as lr_route_t
    }

    /// Build an OSPF Route with a specific metric in
    /// `preference.metric` - the field [`RouteSelector::compare`]
    /// actually looks at, unlike `local_pref`, which is a BGP
    /// attribute the generic comparator does not consult. OSPF (not
    /// BGP) so the mixed selector reaches the generic comparator: a
    /// BGP-only candidate set falls to the BGP decision process,
    /// which compares path attributes and never the admin metric.
    fn build_route_with_metric(prefix: [u8; 4], plen: u8, metric: u32) -> lr_route_t {
        let route = Route {
            key: RouteKey::new(Prefix::new_v4(prefix, plen), NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin {
                peer: 1,
                proto: crate::policy::LrProtocol::Ospf.to_proto_u32(),
            },
            protocol: Protocol::Ospfv2,
            preference: lr_core::rib::Preference::new(100, metric),
            next_hop: Some(lr_core::addr::IpAddr::V4([10, 0, 0, 1])),
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        Box::into_raw(Box::new(route)) as lr_route_t
    }

    /// Build a Route carrying both a LOCAL_PREF attribute and a
    /// `preference.metric`, so a test can make the two selectors
    /// disagree: the generic comparator reads the metric, the BGP
    /// decision process reads LOCAL_PREF first (RFC 4271 section 9.1.1).
    fn build_route_with_local_pref_and_metric(
        prefix: [u8; 4],
        plen: u8,
        local_pref: u32,
        metric: u32,
    ) -> lr_route_t {
        let mut route = Route {
            key: RouteKey::new(Prefix::new_v4(prefix, plen), NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin {
                peer: 1,
                proto: crate::policy::LrProtocol::Bgp.to_proto_u32(),
            },
            protocol: Protocol::Bgp,
            preference: lr_core::rib::Preference::new(100, metric),
            next_hop: Some(lr_core::addr::IpAddr::V4([10, 0, 0, 1])),
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        route.attributes.insert(lr_core::attr::Attribute {
            tag: lr_core::attr::AttrTag::raw(lr_bgp::path::AttrType::LocalPref.to_u8()),
            flags: 0x40,
            value: local_pref.to_be_bytes().to_vec(),
        });
        Box::into_raw(Box::new(route)) as lr_route_t
    }

    fn v4_prefix(addr: [u8; 4], plen: u8) -> lr_prefix_t {
        let mut p = lr_prefix_t {
            addr: [0; 16],
            is_ipv6: 0,
            prefix_len: plen,
        };
        p.addr[..4].copy_from_slice(&addr);
        p
    }

    #[test]
    fn ffi_loc_rib_install_and_best() {
        let rib = lr_loc_rib_new();
        assert!(!rib.is_null());

        let r = build_route([10, 0, 0, 0], 24, 100);
        let rc = unsafe { lr_loc_rib_install(rib, r) };
        assert_eq!(rc, 1, "first install changes the Loc-RIB");

        // Re-install identical route - no change.
        let r2 = build_route([10, 0, 0, 0], 24, 100);
        let rc = unsafe { lr_loc_rib_install(rib, r2) };
        assert_eq!(rc, 0, "byte-identical reinstall is a no-op");

        // An unchanged re-arrival - the same path re-imported with
        // only its arrival age refreshed, the shape a live
        // re-announcement produces - is still a no-op: the identity
        // is `Route::same_path`, which excludes `age_ms`.
        let aged = {
            let mut route = Route {
                key: RouteKey::new(Prefix::new_v4([10, 0, 0, 0], 24), NlriFamily::IPV4_UNICAST),
                origin: RouteOrigin {
                    peer: 1,
                    proto: crate::policy::LrProtocol::Bgp.to_proto_u32(),
                },
                protocol: Protocol::Bgp,
                preference: lr_core::rib::Preference::new(100, 0),
                next_hop: Some(lr_core::addr::IpAddr::V4([10, 0, 0, 1])),
                attributes: lr_core::attr::Attributes::new(),
                age_ms: 60_000,
                path_id: 0,
                tag: None,
            };
            route.attributes.insert(lr_core::attr::Attribute {
                tag: lr_core::attr::AttrTag::raw(lr_bgp::path::AttrType::LocalPref.to_u8()),
                flags: 0x40,
                value: 100u32.to_be_bytes().to_vec(),
            });
            Box::into_raw(Box::new(route)) as lr_route_t
        };
        let rc = unsafe { lr_loc_rib_install(rib, aged) };
        assert_eq!(rc, 0, "an age-only re-arrival is a no-op");

        assert_eq!(unsafe { lr_loc_rib_len(rib) }, 1);
        assert_eq!(unsafe { lr_loc_rib_is_empty(rib) }, 0);
        assert_eq!(unsafe { lr_loc_rib_paths_len(rib) }, 1);
        assert!(unsafe { lr_loc_rib_generation(rib) } >= 1);

        let p = v4_prefix([10, 0, 0, 0], 24);
        assert_eq!(
            unsafe { lr_loc_rib_best_present(rib, &p, 1, 1, std::ptr::null()) },
            1
        );

        let mut out: lr_route_t = std::ptr::null_mut();
        let rc = unsafe { lr_loc_rib_best(rib, &p, 1, 1, std::ptr::null(), &raw mut out) };
        assert_eq!(rc, 0);
        assert!(!out.is_null());
        unsafe { crate::policy_objects::lr_route_free(out) };

        // Uninstall.
        let rc = unsafe { lr_loc_rib_uninstall(rib, &p, 1, 1, std::ptr::null()) };
        assert_eq!(rc, 1);
        assert_eq!(unsafe { lr_loc_rib_is_empty(rib) }, 1);

        unsafe { lr_loc_rib_free(rib) };
    }

    #[test]
    fn ffi_loc_rib_handles_null_safely() {
        assert_eq!(unsafe { lr_loc_rib_len(std::ptr::null_mut()) }, 0);
        assert_eq!(unsafe { lr_loc_rib_is_empty(std::ptr::null_mut()) }, 1);
        unsafe { lr_loc_rib_free(std::ptr::null_mut()) };
    }

    #[test]
    fn ffi_adj_rib_in_feed_and_len() {
        let rib = lr_adj_rib_in_new();
        assert!(!rib.is_null());
        assert_eq!(unsafe { lr_adj_rib_in_is_empty(rib) }, 1);

        let r = build_route([10, 0, 0, 0], 24, 100);
        let rc = unsafe {
            lr_adj_rib_in_feed(rib, 1, 0 /* LR_PROTO_BGP */, r)
        };
        assert_eq!(rc, 0);
        assert_eq!(unsafe { lr_adj_rib_in_len(rib) }, 1);
        assert_eq!(unsafe { lr_adj_rib_in_is_empty(rib) }, 0);

        let p = v4_prefix([10, 0, 0, 0], 24);
        let rc = unsafe { lr_adj_rib_in_withdraw(rib, 1, 0, &p, 1, 1, std::ptr::null(), 0) };
        assert_eq!(rc, 1);
        assert_eq!(unsafe { lr_adj_rib_in_len(rib) }, 0);

        unsafe { lr_adj_rib_in_free(rib) };
    }

    #[test]
    fn ffi_adj_rib_out_advertise_and_len() {
        let rib = lr_adj_rib_out_new();
        assert!(!rib.is_null());
        assert_eq!(unsafe { lr_adj_rib_out_is_empty(rib) }, 1);

        let r = build_route([10, 0, 0, 0], 24, 100);
        let rc = unsafe { lr_adj_rib_out_advertise(rib, 1, 0, r, 0) };
        assert_eq!(rc, 0);
        assert_eq!(unsafe { lr_adj_rib_out_len(rib) }, 1);
        assert_eq!(unsafe { lr_adj_rib_out_is_empty(rib) }, 0);

        // The route handle is NOT consumed - free it.
        unsafe { crate::policy_objects::lr_route_free(r) };

        let p = v4_prefix([10, 0, 0, 0], 24);
        let rc = unsafe { lr_adj_rib_out_suppress(rib, 1, 0, &p, 1, 1, std::ptr::null(), 0) };
        // suppress now returns 1 when a route was suppressed (the
        // previous always-0 implementation was a bug - the Rust
        // `suppress` returns `Option<Route>` and the C ABI was
        // discarding the result).
        assert_eq!(rc, 1);
        assert_eq!(unsafe { lr_adj_rib_out_len(rib) }, 0);
        // A second suppress on the same key is a no-op (returns 0).
        let rc = unsafe { lr_adj_rib_out_suppress(rib, 1, 0, &p, 1, 1, std::ptr::null(), 0) };
        assert_eq!(rc, 0);

        unsafe { lr_adj_rib_out_free(rib) };
    }

    #[test]
    fn ffi_rib_mux_install_and_get() {
        let mux = lr_rib_mux_new();
        assert!(!mux.is_null());

        let r = build_route([10, 0, 0, 0], 24, 100);
        let rc = unsafe { lr_rib_mux_install(mux, r) };
        assert_eq!(rc, 0);
        assert_eq!(unsafe { lr_rib_mux_len(mux) }, 1);
        assert_eq!(unsafe { lr_rib_mux_is_empty(mux) }, 0);

        let p = v4_prefix([10, 0, 0, 0], 24);
        let mut out: lr_route_t = std::ptr::null_mut();
        let rc = unsafe { lr_rib_mux_get(mux, &p, 1, 1, std::ptr::null(), &raw mut out) };
        assert_eq!(rc, 0);
        assert!(!out.is_null());
        unsafe { crate::policy_objects::lr_route_free(out) };

        let rc = unsafe { lr_rib_mux_uninstall(mux, &p, 1, 1, std::ptr::null()) };
        assert_eq!(rc, 1);
        assert_eq!(unsafe { lr_rib_mux_is_empty(mux) }, 1);

        unsafe { lr_rib_mux_free(mux) };
    }

    #[test]
    fn ffi_route_selectors_apply_their_own_decision_process() {
        // The generic comparator orders by admin distance, then metric:
        // the route with metric=10 wins.
        let r1 = build_route_with_metric([10, 0, 0, 0], 24, 100);
        let r2 = build_route_with_metric([10, 0, 0, 0], 24, 10);
        let routes = [r1, r2];
        let winner = unsafe { lr_route_selector_select(routes.as_ptr(), routes.len()) };
        assert_eq!(winner, 1, "the lower-metric route wins");
        for r in routes {
            unsafe { crate::policy_objects::lr_route_free(r) };
        }

        // RFC 4271 section 9.1.1 sets the degree of preference from
        // LOCAL_PREF before any metric: the route with LOCAL_PREF 200
        // wins even though its metric is worse.
        let preferred = build_route_with_local_pref_and_metric([10, 0, 0, 0], 24, 200, 100);
        let metric_better = build_route_with_local_pref_and_metric([10, 0, 0, 0], 24, 100, 10);
        let routes = [preferred, metric_better];
        let winner_bgp = unsafe { lr_route_selector_select_bgp(routes.as_ptr(), routes.len()) };
        assert_eq!(winner_bgp, 0, "the higher LOCAL_PREF route wins");
        for r in routes {
            unsafe { crate::policy_objects::lr_route_free(r) };
        }
    }

    #[test]
    fn ffi_route_selector_select_returns_minus_one_on_empty() {
        let winner = unsafe { lr_route_selector_select(std::ptr::null(), 0) };
        assert_eq!(winner, -1);
    }

    // ---- LocRib: install_set / paths / iter_best / diff_since ----

    fn build_key_v4(addr: [u8; 4], prefix_len: u8) -> lr_route_key_t {
        // The structured `lr_route_key_t` (now re-exported from
        // `crate::core`) carries the address in `lr_ip_addr_t` with
        // IPv4 occupying the *last* 4 bytes of the 16-byte `octets`
        // array (the IPv4-mapped IPv6 layout).
        let mut k = lr_route_key_t::default();
        k.prefix.addr.is_ipv6 = 0;
        k.prefix.addr.octets[12..16].copy_from_slice(&addr);
        k.prefix.prefix_len = prefix_len;
        k.afi_safi = (1u16 << 8) | 1u16;
        k.has_source = 0;
        k
    }

    #[test]
    fn ffi_loc_rib_install_set_and_paths() {
        let rib = lr_loc_rib_new();
        // Build two route handles for the same key.
        let r1 = build_route_with_metric([203, 0, 113, 0], 24, 100);
        let r2 = build_route_with_metric([203, 0, 113, 0], 24, 200);
        let key = build_key_v4([203, 0, 113, 0], 24);
        let routes = [r1, r2];
        let rc = unsafe { lr_loc_rib_install_set(rib, &key, routes.as_ptr(), routes.len()) };
        assert_eq!(rc, 0);
        // The handles were consumed by the call - the documented
        // ownership-transfer contract; freeing them here would be a
        // double-free. The LocRib holds 2 paths for this key.
        assert_eq!(unsafe { lr_loc_rib_paths(rib, &key) }, 2);
        // An unknown key returns 0 paths.
        let key2 = build_key_v4([198, 51, 100, 0], 24);
        assert_eq!(unsafe { lr_loc_rib_paths(rib, &key2) }, 0);
        unsafe { lr_loc_rib_free(rib) };
    }

    #[test]
    fn ffi_loc_rib_install_set_null_entry_consumes_nothing() {
        let rib = lr_loc_rib_new();
        let key = build_key_v4([203, 0, 113, 0], 24);
        // A NULL entry mid-array must abort without consuming any
        // handle: r1 stays owned by the caller (freeing it below proves
        // the documented contract, rather than a clone-and-keep shape
        // that leaks it).
        let r1 = build_route_with_metric([203, 0, 113, 0], 24, 100);
        let routes = [r1, std::ptr::null_mut()];
        let rc = unsafe { lr_loc_rib_install_set(rib, &key, routes.as_ptr(), routes.len()) };
        assert_eq!(rc, LR_ERR_NULL);
        assert_eq!(unsafe { lr_loc_rib_paths(rib, &key) }, 0);
        // Nothing was consumed - the caller still owns r1 and frees
        // it without a double-free.
        unsafe { crate::policy_objects::lr_route_free(r1) };
        unsafe { lr_loc_rib_free(rib) };
    }

    #[test]
    fn ffi_loc_rib_install_set_handles_null_safely() {
        let rib = lr_loc_rib_new();
        let key = build_key_v4([203, 0, 113, 0], 24);
        let r1 = build_route_with_metric([203, 0, 113, 0], 24, 100);
        let routes = [r1];
        // NULL LocRib -> LR_ERR_NULL.
        let rc = unsafe { lr_loc_rib_install_set(std::ptr::null_mut(), &key, routes.as_ptr(), 1) };
        assert_eq!(rc, LR_ERR_NULL);
        // NULL key -> LR_ERR_NULL.
        let rc = unsafe { lr_loc_rib_install_set(rib, std::ptr::null(), routes.as_ptr(), 1) };
        assert_eq!(rc, LR_ERR_NULL);
        // NULL routes -> LR_ERR_NULL.
        let rc = unsafe { lr_loc_rib_install_set(rib, &key, std::ptr::null(), 1) };
        assert_eq!(rc, LR_ERR_NULL);
        // Zero count -> LR_ERR_NULL.
        let rc = unsafe { lr_loc_rib_install_set(rib, &key, routes.as_ptr(), 0) };
        assert_eq!(rc, LR_ERR_NULL);
        // Every error path above consumed nothing: r1 is still a
        // live handle the caller owns, so installing it works and
        // the caller frees nothing (install consumed it).
        let rc = unsafe { lr_loc_rib_install(rib, r1) };
        assert_eq!(rc, 1);
        unsafe { lr_loc_rib_free(rib) };
    }

    /// A repeated handle must never reach the second `Box::from_raw`
    /// -- that would free the same route twice in one call. The guard
    /// rejects the whole array with `LR_ERR_OTHER` before anything is
    /// consumed, so the caller keeps owning every handle.
    #[test]
    fn ffi_loc_rib_install_set_repeated_handle_consumes_nothing() {
        let rib = lr_loc_rib_new();
        let key = build_key_v4([203, 0, 113, 0], 24);
        let r1 = build_route_with_metric([203, 0, 113, 0], 24, 100);
        let routes = [r1, r1];
        let rc = unsafe { lr_loc_rib_install_set(rib, &key, routes.as_ptr(), routes.len()) };
        assert_eq!(rc, LR_ERR_OTHER);
        assert_eq!(unsafe { lr_loc_rib_paths(rib, &key) }, 0);
        // Nothing consumed: the caller owns r1 once and frees it once.
        unsafe { crate::policy_objects::lr_route_free(r1) };
        unsafe { lr_loc_rib_free(rib) };
    }

    /// The documented `LR_ERR_OTHER` for a malformed key: a prefix
    /// length above the address family's width is rejected before
    /// any handle is consumed, instead of installing under a prefix
    /// no encoder can render.
    #[test]
    fn ffi_loc_rib_install_set_malformed_key_rejected() {
        let rib = lr_loc_rib_new();
        let mut key = build_key_v4([203, 0, 113, 0], 24);
        key.prefix.prefix_len = 200; // IPv4 width is 32
        let r1 = build_route_with_metric([203, 0, 113, 0], 24, 100);
        let routes = [r1];
        let rc = unsafe { lr_loc_rib_install_set(rib, &key, routes.as_ptr(), routes.len()) };
        assert_eq!(rc, LR_ERR_OTHER);
        // Nothing consumed; the caller frees r1.
        unsafe { crate::policy_objects::lr_route_free(r1) };

        // A malformed source prefix is rejected the same way.
        let mut key = build_key_v4([203, 0, 113, 0], 24);
        key.has_source = 1;
        key.source_prefix.addr.is_ipv6 = 1;
        key.source_prefix.prefix_len = 130; // IPv6 width is 128
        let r1 = build_route_with_metric([203, 0, 113, 0], 24, 100);
        let routes = [r1];
        let rc = unsafe { lr_loc_rib_install_set(rib, &key, routes.as_ptr(), routes.len()) };
        assert_eq!(rc, LR_ERR_OTHER);
        unsafe { crate::policy_objects::lr_route_free(r1) };

        // The in-range form still installs.
        let key = build_key_v4([203, 0, 113, 0], 24);
        let r1 = build_route_with_metric([203, 0, 113, 0], 24, 100);
        let routes = [r1];
        let rc = unsafe { lr_loc_rib_install_set(rib, &key, routes.as_ptr(), routes.len()) };
        assert_eq!(rc, 0);
        assert_eq!(unsafe { lr_loc_rib_paths(rib, &key) }, 1);
        unsafe { lr_loc_rib_free(rib) };
    }

    /// Every route handle must be filed under the supplied key. A
    /// mismatched route is rejected with `LR_ERR_OTHER` before any
    /// handle is consumed - `LocRib::install_set` only debug-asserts
    /// key equality, so a release build would otherwise install the
    /// route under the wrong key.
    #[test]
    fn ffi_loc_rib_install_set_key_mismatch_consumes_nothing() {
        let rib = lr_loc_rib_new();
        let key = build_key_v4([203, 0, 113, 0], 24);
        let r1 = build_route_with_metric([203, 0, 113, 0], 24, 100);
        let r2 = build_route_with_metric([198, 51, 100, 0], 24, 200);
        let routes = [r1, r2];
        let rc = unsafe { lr_loc_rib_install_set(rib, &key, routes.as_ptr(), routes.len()) };
        assert_eq!(rc, LR_ERR_OTHER);
        assert_eq!(unsafe { lr_loc_rib_paths(rib, &key) }, 0);
        // Nothing consumed: the caller still owns both handles.
        unsafe {
            crate::policy_objects::lr_route_free(r1);
            crate::policy_objects::lr_route_free(r2);
            lr_loc_rib_free(rib);
        }
    }

    #[test]
    fn ffi_loc_rib_paths_handles_null_safely() {
        let rib = lr_loc_rib_new();
        let key = build_key_v4([203, 0, 113, 0], 24);
        // NULL LocRib -> 0.
        assert_eq!(unsafe { lr_loc_rib_paths(std::ptr::null_mut(), &key) }, 0);
        // NULL key -> 0.
        assert_eq!(unsafe { lr_loc_rib_paths(rib, std::ptr::null()) }, 0);
        // Empty LocRib -> 0.
        assert_eq!(unsafe { lr_loc_rib_paths(rib, &key) }, 0);
        unsafe { lr_loc_rib_free(rib) };
    }

    #[test]
    fn ffi_loc_rib_iter_best_walks_installed_routes() {
        let rib = lr_loc_rib_new();
        // Install one route so the iterator has something to walk.
        // NOTE: `lr_loc_rib_install` takes ownership of the route
        // handle (calls `take_route`), so we must NOT free r1
        // afterwards - the LocRib owns it now.
        let r1 = build_route_with_metric([203, 0, 113, 0], 24, 100);
        let rc = unsafe { lr_loc_rib_install(rib, r1) };
        // install returns 1 when the install actually changed the
        // Loc-RIB (a fresh route always does).
        assert_eq!(rc, 1);
        // NULL LocRib -> -1.
        let count =
            unsafe { lr_loc_rib_iter_best(std::ptr::null_mut(), None, std::ptr::null_mut()) };
        assert_eq!(count, -1);
        // NULL callback -> -1.
        let count = unsafe { lr_loc_rib_iter_best(rib, None, std::ptr::null_mut()) };
        assert_eq!(count, -1);
        // Real callback - count the routes visited.
        extern "C" fn counter(_route: lr_route_t, user: *mut core::ffi::c_void) {
            unsafe {
                let n: *mut i64 = user as *mut i64;
                *n += 1;
            }
        }
        let mut n: i64 = 0;
        let count = unsafe {
            lr_loc_rib_iter_best(rib, Some(counter), &raw mut n as *mut core::ffi::c_void)
        };
        assert_eq!(count, 1);
        assert_eq!(n, 1);
        unsafe {
            lr_loc_rib_free(rib);
        }
    }

    #[test]
    fn ffi_loc_rib_diff_since_returns_zero_on_no_changes() {
        let rib = lr_loc_rib_new();
        let mut added = 0usize;
        let mut modified = 0usize;
        let mut removed = 0usize;
        // diff_since against the current generation returns 0/0/0
        // (no changes since "now").
        let gen = unsafe { lr_loc_rib_generation(rib) };
        let rc = unsafe {
            lr_loc_rib_diff_since(
                rib,
                gen,
                &raw mut added,
                &raw mut modified,
                &raw mut removed,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(added, 0);
        assert_eq!(modified, 0);
        assert_eq!(removed, 0);
        // NULL handle -> -1.
        let rc = unsafe {
            lr_loc_rib_diff_since(
                std::ptr::null_mut(),
                gen,
                &raw mut added,
                &raw mut modified,
                &raw mut removed,
            )
        };
        assert_eq!(rc, -1);
        // NULL out-pointer -> -1.
        let rc = unsafe {
            lr_loc_rib_diff_since(
                rib,
                gen,
                std::ptr::null_mut(),
                &raw mut modified,
                &raw mut removed,
            )
        };
        assert_eq!(rc, -1);
        unsafe { lr_loc_rib_free(rib) };
    }

    #[test]
    fn ffi_loc_rib_diff_since_reports_a_lost_history_window() {
        let rib = lr_loc_rib_new();
        // More installs than the 16-entry history ring retains.
        for i in 0..20u8 {
            let r = build_route([10, i, 0, 0], 24, 100);
            unsafe { lr_loc_rib_install(rib, r) };
        }
        let gen = unsafe { lr_loc_rib_generation(rib) };
        assert_eq!(gen, 20);
        // A generation the ring no longer covers answers rc=1 with
        // zeroed counts - the caller resynchronizes with a full walk,
        // it does not read "no changes".
        let mut added = 0usize;
        let mut modified = 0usize;
        let mut removed = 0usize;
        let rc = unsafe {
            lr_loc_rib_diff_since(rib, 0, &raw mut added, &raw mut modified, &raw mut removed)
        };
        assert_eq!(rc, 1, "generation 0 left the 16-entry window");
        assert_eq!(added, 0);
        assert_eq!(modified, 0);
        assert_eq!(removed, 0);
        // The window's edge still answers with rc=0 and the full
        // ring's worth of entries.
        let rc = unsafe {
            lr_loc_rib_diff_since(
                rib,
                gen - 16,
                &raw mut added,
                &raw mut modified,
                &raw mut removed,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(added, 16);
        unsafe { lr_loc_rib_free(rib) };
    }

    #[test]
    fn loc_rib_iter_paths_walks_multipath_entries() {
        let rib = lr_loc_rib_new();
        // Install one route.
        let r1 = build_route([10, 0, 0, 0], 24, 100);
        unsafe { lr_loc_rib_install(rib, r1) };
        // Install_set with two paths for the same prefix -> multipath.
        let r2 = build_route_with_metric([10, 0, 1, 0], 24, 50);
        let r3 = build_route_with_metric([10, 0, 1, 0], 24, 60);
        let key = build_key_v4([10, 0, 1, 0], 24);
        let routes = [r2, r3];
        unsafe { lr_loc_rib_install_set(rib, &key, routes.as_ptr(), routes.len()) };
        // iter_paths walks every installed path (1 + 2 = 3).
        extern "C" fn counter(_route: lr_route_t, user: *mut core::ffi::c_void) {
            unsafe {
                let c: *mut i64 = user as *mut i64;
                *c += 1;
            }
        }
        let mut count: i64 = 0;
        unsafe {
            count =
                lr_loc_rib_iter_paths(rib, Some(counter), &raw mut count as *mut core::ffi::c_void);
        }
        assert_eq!(count, 3, "iter_paths visited {count} routes, expected 3");
        unsafe { lr_loc_rib_free(rib) };
    }

    #[test]
    fn loc_rib_iter_paths_rejects_null_handle_and_null_cb() {
        extern "C" fn noop(_route: lr_route_t, _user: *mut core::ffi::c_void) {}
        // NULL handle -> -1.
        let rc = unsafe {
            lr_loc_rib_iter_paths(std::ptr::null_mut(), Some(noop), std::ptr::null_mut())
        };
        assert_eq!(rc, -1);
        // NULL cb -> -1.
        let rib = lr_loc_rib_new();
        let rc = unsafe { lr_loc_rib_iter_paths(rib, None, std::ptr::null_mut()) };
        assert_eq!(rc, -1);
        unsafe { lr_loc_rib_free(rib) };
    }

    #[test]
    fn loc_rib_iter_sets_walks_keys() {
        let rib = lr_loc_rib_new();
        let r1 = build_route([10, 0, 0, 0], 24, 100);
        unsafe { lr_loc_rib_install(rib, r1) };
        let r2 = build_route([10, 0, 1, 0], 24, 100);
        unsafe { lr_loc_rib_install(rib, r2) };
        // iter_sets walks every (key, paths) pair -> 2 sets.
        extern "C" fn counter(
            _prefix: *mut u8,
            _prefix_len: u8,
            _is_ipv6: u8,
            _path_count: usize,
            user: *mut core::ffi::c_void,
        ) {
            unsafe {
                let c: *mut i64 = user as *mut i64;
                *c += 1;
            }
        }
        let mut seen: i64 = 0;
        unsafe {
            seen =
                lr_loc_rib_iter_sets(rib, Some(counter), &raw mut seen as *mut core::ffi::c_void);
        }
        assert_eq!(seen, 2, "iter_sets visited {seen} sets, expected 2");
        unsafe { lr_loc_rib_free(rib) };
    }

    #[test]
    fn adj_rib_in_iter_all_walks_every_route() {
        extern "C" fn noop(_route: lr_route_t, _user: *mut core::ffi::c_void) {}
        extern "C" fn counter(_route: lr_route_t, user: *mut core::ffi::c_void) {
            unsafe {
                let c: *mut i64 = user as *mut i64;
                *c += 1;
            }
        }
        let rib = lr_adj_rib_in_new();
        // NULL handle -> -1.
        let rc = unsafe {
            lr_adj_rib_in_iter_all(std::ptr::null_mut(), Some(noop), std::ptr::null_mut())
        };
        assert_eq!(rc, -1);
        // NULL cb -> -1.
        let rc = unsafe { lr_adj_rib_in_iter_all(rib, None, std::ptr::null_mut()) };
        assert_eq!(rc, -1);
        // Empty rib -> 0 routes.
        let mut count: i64 = 0;
        unsafe {
            count = lr_adj_rib_in_iter_all(
                rib,
                Some(counter),
                &raw mut count as *mut core::ffi::c_void,
            );
        }
        assert_eq!(
            count, 0,
            "iter_all on empty AdjRibIn visited {count} routes, expected 0"
        );
        unsafe { lr_adj_rib_in_free(rib) };
    }

    #[test]
    fn adj_rib_out_iter_for_rejects_null_handle_and_bad_proto() {
        extern "C" fn noop(_route: lr_route_t, _user: *mut core::ffi::c_void) {}
        // NULL handle -> -1.
        let rc = unsafe {
            lr_adj_rib_out_iter_for(std::ptr::null_mut(), 0, 0, Some(noop), std::ptr::null_mut())
        };
        assert_eq!(rc, -1);
        let rib = lr_adj_rib_out_new();
        // NULL cb -> -1.
        let rc = unsafe { lr_adj_rib_out_iter_for(rib, 0, 0, None, std::ptr::null_mut()) };
        assert_eq!(rc, -1);
        // Bad protocol id -> -2.
        let rc = unsafe { lr_adj_rib_out_iter_for(rib, 0, 99, Some(noop), std::ptr::null_mut()) };
        assert_eq!(rc, -2);
        unsafe { lr_adj_rib_out_free(rib) };
    }

    // ---- RibMux::iter + RouteSelector::compare ----

    #[test]
    fn rib_mux_iter_walks_every_merged_route() {
        extern "C" fn counter(_route: lr_route_t, user: *mut core::ffi::c_void) {
            unsafe {
                let c: *mut i64 = user as *mut i64;
                *c += 1;
            }
        }
        // NULL handle -> -1.
        let rc =
            unsafe { lr_rib_mux_iter(std::ptr::null_mut(), Some(counter), std::ptr::null_mut()) };
        assert_eq!(rc, -1);

        let mux = lr_rib_mux_new();
        // NULL cb -> -1.
        let rc = unsafe { lr_rib_mux_iter(mux, None, std::ptr::null_mut()) };
        assert_eq!(rc, -1);

        // Empty mux -> 0.
        let mut count: i64 = 0;
        let rc = unsafe {
            lr_rib_mux_iter(mux, Some(counter), &raw mut count as *mut core::ffi::c_void)
        };
        assert_eq!(rc, 0);
        assert_eq!(count, 0);

        // Install two routes (different keys so they don't dedupe).
        let r1 = build_route_with_metric([10, 0, 0, 0], 24, 100);
        let rc = unsafe { lr_rib_mux_install(mux, r1) };
        assert_eq!(rc, 0);
        let r2 = build_route_with_metric([10, 0, 1, 0], 24, 100);
        let rc = unsafe { lr_rib_mux_install(mux, r2) };
        assert_eq!(rc, 0);

        let mut count: i64 = 0;
        let rc = unsafe {
            lr_rib_mux_iter(mux, Some(counter), &raw mut count as *mut core::ffi::c_void)
        };
        assert_eq!(rc, 2, "iter walked {rc} routes, expected 2");
        assert_eq!(count, 2);
        assert_eq!(unsafe { lr_rib_mux_len(mux) }, 2);

        unsafe { lr_rib_mux_free(mux) };
    }

    #[test]
    fn route_selector_compare_orders_by_admin_distance_then_metric() {
        // Higher-pref route wins: admin distance 20 (BGP eBGP) beats 110 (OSPF).
        let a = build_route_with_metric([10, 0, 0, 0], 24, 100); // admin 100, metric 100
        let b = build_route_with_metric([10, 0, 0, 0], 24, 50); // admin 100, metric 50
                                                                // Same admin
                                                                // distance, b
                                                                // has lower
                                                                // metric -> b
                                                                // preferred ->
                                                                // return 1.
        let rc = unsafe { lr_route_selector_compare(a, b) };
        assert_eq!(rc, 1, "lower metric should be preferred");

        // Swap argument order - should mirror result.
        let rc = unsafe { lr_route_selector_compare(b, a) };
        assert_eq!(rc, -1, "lower metric as `a` should be preferred (Less)");

        // Identical routes -> 0.
        let a2 = build_route_with_metric([10, 0, 0, 0], 24, 100);
        let b2 = build_route_with_metric([10, 0, 0, 0], 24, 100);
        let rc = unsafe { lr_route_selector_compare(a2, b2) };
        assert_eq!(rc, 0, "identical routes tie");

        // NULL handle -> LR_ERR_INVALID_HANDLE (-2).
        let rc = unsafe { lr_route_selector_compare(std::ptr::null_mut(), b) };
        assert_eq!(rc, LR_ERR_INVALID_HANDLE);
        let rc = unsafe { lr_route_selector_compare(a, std::ptr::null_mut()) };
        assert_eq!(rc, LR_ERR_INVALID_HANDLE);

        unsafe {
            crate::policy_objects::lr_route_free(a);
            crate::policy_objects::lr_route_free(b);
            crate::policy_objects::lr_route_free(a2);
            crate::policy_objects::lr_route_free(b2);
        }
    }

    /// Minimal v4 route for AdjRibOut tests - the Adj-RIB-Out clones
    /// every advertised route, so we can drop the handle immediately.
    fn build_route_v4(prefix: [u8; 4], plen: u8) -> lr_route_t {
        let route = lr_core::rib::Route {
            key: lr_core::rib::RouteKey::new(
                lr_core::addr::Prefix::new_v4(prefix, plen),
                lr_core::nlri::NlriFamily::IPV4_UNICAST,
            ),
            origin: RouteOrigin { proto: 0, peer: 0 },
            protocol: lr_core::rib::Protocol::Bgp,
            preference: lr_core::rib::Preference::new(100, 0),
            next_hop: None,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        Box::into_raw(Box::new(route)) as lr_route_t
    }

    fn build_route_v6(prefix: [u8; 16], plen: u8) -> lr_route_t {
        let route = lr_core::rib::Route {
            key: lr_core::rib::RouteKey::new(
                lr_core::addr::Prefix::new_v6(prefix, plen),
                lr_core::nlri::NlriFamily::IPV6_UNICAST,
            ),
            origin: RouteOrigin { proto: 0, peer: 0 },
            protocol: lr_core::rib::Protocol::Bgp,
            preference: lr_core::rib::Preference::new(100, 0),
            next_hop: None,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        Box::into_raw(Box::new(route)) as lr_route_t
    }

    #[test]
    fn ffi_adj_rib_in_clear_on_empty() {
        let r = crate::rib::lr_adj_rib_in_new();
        assert_eq!(unsafe { lr_adj_rib_in_clear(r) }, 0);
        assert_eq!(unsafe { crate::rib::lr_adj_rib_in_len(r) }, 0);
        assert_eq!(unsafe { crate::rib::lr_adj_rib_in_is_empty(r) }, 1);
        unsafe { crate::rib::lr_adj_rib_in_free(r) };
    }

    #[test]
    fn ffi_adj_rib_in_clear_for_origin() {
        let r = crate::rib::lr_adj_rib_in_new();
        let origin = lr_route_origin_t {
            protocol: 0, // BGP
            peer: 1,
        };
        assert_eq!(unsafe { lr_adj_rib_in_clear_for(r, origin) }, 0);
        unsafe { crate::rib::lr_adj_rib_in_free(r) };
    }

    #[test]
    fn ffi_adj_rib_out_clear_on_empty() {
        let r = crate::rib::lr_adj_rib_out_new();
        assert_eq!(unsafe { lr_adj_rib_out_clear(r) }, 0);
        assert_eq!(unsafe { crate::rib::lr_adj_rib_out_is_empty(r) }, 1);
        unsafe { crate::rib::lr_adj_rib_out_free(r) };
    }

    #[test]
    fn ffi_adj_rib_out_paths_for_visits_each_advertised_path() {
        // Counter callback: records the (path_id, route_addr) pairs.
        extern "C" fn collector(path_id: u32, route: lr_route_t, user: *mut core::ffi::c_void) {
            unsafe {
                let r: &lr_core::rib::Route = &*(route as *const lr_core::rib::Route);
                let (addr, plen) = match r.key.prefix.addr {
                    lr_core::addr::IpAddr::V4(b) => (b.to_vec(), r.key.prefix.prefix_len),
                    lr_core::addr::IpAddr::V6(b) => (b.to_vec(), r.key.prefix.prefix_len),
                };
                let bag: &mut Vec<(u32, Vec<u8>, u8)> =
                    &mut *(user as *mut Vec<(u32, Vec<u8>, u8)>);
                bag.push((path_id, addr, plen));
            }
        }

        let rib = crate::rib::lr_adj_rib_out_new();
        let dest = lr_route_origin_t {
            protocol: 0, // BGP
            peer: 7,
        };
        let key = build_key_v4([203, 0, 113, 0], 24);
        // Advertise two paths for the same key under different path IDs.
        let r1 = build_route_v4([203, 0, 113, 0], 24);
        let rc = unsafe {
            crate::rib::lr_adj_rib_out_advertise(rib, dest.peer, dest.protocol as i32, r1, 1)
        };
        assert_eq!(rc, 0);
        // r1 was cloned into the RIB; drop our copy.
        unsafe { crate::policy_objects::lr_route_free(r1) };
        let r2 = build_route_v4([203, 0, 113, 0], 24);
        let rc = unsafe {
            crate::rib::lr_adj_rib_out_advertise(rib, dest.peer, dest.protocol as i32, r2, 2)
        };
        assert_eq!(rc, 0);
        unsafe { crate::policy_objects::lr_route_free(r2) };

        let mut seen: Vec<(u32, Vec<u8>, u8)> = Vec::new();
        let rc = unsafe {
            lr_adj_rib_out_paths_for(
                rib,
                dest,
                &key,
                Some(collector),
                &raw mut seen as *mut core::ffi::c_void,
            )
        };
        assert_eq!(rc, 2, "paths_for visited {rc} paths, expected 2");
        assert_eq!(seen.len(), 2);
        // Path IDs ascending.
        assert_eq!(seen[0].0, 1);
        assert_eq!(seen[1].0, 2);
        // Each route is the v4 prefix we advertised.
        assert_eq!(seen[0].1, vec![203, 0, 113, 0]);
        assert_eq!(seen[0].2, 24);

        // NULL handle / NULL key / NULL cb -> -1.
        let rc = unsafe {
            lr_adj_rib_out_paths_for(
                std::ptr::null_mut(),
                dest,
                &key,
                Some(collector),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, -1);
        let rc = unsafe {
            lr_adj_rib_out_paths_for(
                rib,
                dest,
                std::ptr::null(),
                Some(collector),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, -1);
        let rc = unsafe { lr_adj_rib_out_paths_for(rib, dest, &key, None, std::ptr::null_mut()) };
        assert_eq!(rc, -1);

        // Empty result for an unknown key.
        let unknown_key = build_key_v4([10, 0, 0, 0], 8);
        let mut empty: Vec<(u32, Vec<u8>, u8)> = Vec::new();
        let rc = unsafe {
            lr_adj_rib_out_paths_for(
                rib,
                dest,
                &unknown_key,
                Some(collector),
                &raw mut empty as *mut core::ffi::c_void,
            )
        };
        assert_eq!(rc, 0, "paths_for on unknown key returns 0 visited");
        assert!(empty.is_empty());

        unsafe { crate::rib::lr_adj_rib_out_free(rib) };
    }

    #[test]
    fn ffi_adj_rib_out_advertised_keys_filters_by_dest_and_family() {
        // Collector: record (key_prefix, key_is_ipv6, path_ids).
        extern "C" fn collector(
            key: *const lr_route_key_t,
            path_ids: *const u32,
            path_id_count: usize,
            user: *mut core::ffi::c_void,
        ) {
            unsafe {
                let k = &*key;
                let (addr, is_ipv6) = if k.prefix.addr.is_ipv6 != 0 {
                    (k.prefix.addr.octets.to_vec(), true)
                } else {
                    (k.prefix.addr.octets[12..16].to_vec(), false)
                };
                let ids: Vec<u32> = if path_ids.is_null() || path_id_count == 0 {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(path_ids, path_id_count).to_vec()
                };
                let bag: &mut Vec<(Vec<u8>, u8, bool, Vec<u32>)> =
                    &mut *(user as *mut Vec<(Vec<u8>, u8, bool, Vec<u32>)>);
                bag.push((addr, k.prefix.prefix_len, is_ipv6, ids));
            }
        }

        let rib = crate::rib::lr_adj_rib_out_new();
        let dest = lr_route_origin_t {
            protocol: 0,
            peer: 7,
        };
        // v4 path under tx_path_id = 1.
        let r_v4 = build_route_v4([203, 0, 113, 0], 24);
        let rc = unsafe {
            crate::rib::lr_adj_rib_out_advertise(rib, dest.peer, dest.protocol as i32, r_v4, 1)
        };
        assert_eq!(rc, 0);
        unsafe { crate::policy_objects::lr_route_free(r_v4) };
        // v6 path under tx_path_id = 1.
        let r_v6 = build_route_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            32,
        );
        let rc = unsafe {
            crate::rib::lr_adj_rib_out_advertise(rib, dest.peer, dest.protocol as i32, r_v6, 1)
        };
        assert_eq!(rc, 0);
        unsafe { crate::policy_objects::lr_route_free(r_v6) };

        // Filter: v4 unicast (AFI=1, SAFI=1) -> only the v4 key.
        let mut seen: Vec<(Vec<u8>, u8, bool, Vec<u32>)> = Vec::new();
        let rc = unsafe {
            lr_adj_rib_out_advertised_keys(
                rib,
                dest,
                1, // AFI_IPV4
                1, // SAFI_UNICAST
                Some(collector),
                &raw mut seen as *mut core::ffi::c_void,
            )
        };
        assert_eq!(
            rc, 1,
            "advertised_keys for v4 returned {rc} keys, expected 1"
        );
        assert_eq!(seen.len(), 1);
        assert!(!seen[0].2, "v4 key has is_ipv6=false");
        assert_eq!(seen[0].0, vec![203, 0, 113, 0]);
        assert_eq!(seen[0].1, 24);
        assert_eq!(seen[0].3, vec![1], "one tx path id");

        // Filter: v6 unicast (AFI=2, SAFI=1) -> only the v6 key.
        let mut seen: Vec<(Vec<u8>, u8, bool, Vec<u32>)> = Vec::new();
        let rc = unsafe {
            lr_adj_rib_out_advertised_keys(
                rib,
                dest,
                2, // AFI_IPV6
                1, // SAFI_UNICAST
                Some(collector),
                &raw mut seen as *mut core::ffi::c_void,
            )
        };
        assert_eq!(
            rc, 1,
            "advertised_keys for v6 returned {rc} keys, expected 1"
        );
        assert_eq!(seen.len(), 1);
        assert!(seen[0].2, "v6 key has is_ipv6=true");

        // Filter: v4 labelled-unicast (AFI=1, SAFI=4) -> no keys.
        let mut seen: Vec<(Vec<u8>, u8, bool, Vec<u32>)> = Vec::new();
        let rc = unsafe {
            lr_adj_rib_out_advertised_keys(
                rib,
                dest,
                1,
                4, // SAFI_LABELED_UNICAST
                Some(collector),
                &raw mut seen as *mut core::ffi::c_void,
            )
        };
        assert_eq!(rc, 0);
        assert!(seen.is_empty());

        // Wrong destination peer -> no keys.
        let other_dest = lr_route_origin_t {
            protocol: 0,
            peer: 99,
        };
        let mut seen: Vec<(Vec<u8>, u8, bool, Vec<u32>)> = Vec::new();
        let rc = unsafe {
            lr_adj_rib_out_advertised_keys(
                rib,
                other_dest,
                1,
                1,
                Some(collector),
                &raw mut seen as *mut core::ffi::c_void,
            )
        };
        assert_eq!(rc, 0);

        // NULL handle / NULL cb -> -1.
        let rc = unsafe {
            lr_adj_rib_out_advertised_keys(
                std::ptr::null_mut(),
                dest,
                1,
                1,
                Some(collector),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, -1);
        let rc =
            unsafe { lr_adj_rib_out_advertised_keys(rib, dest, 1, 1, None, std::ptr::null_mut()) };
        assert_eq!(rc, -1);

        // A BGP-LS-width AFI (16388) is refused before the first
        // callback fires: the packed `afi_safi` field would truncate
        // it to a silently wrong family in every key.
        let mut seen: Vec<(Vec<u8>, u8, bool, Vec<u32>)> = Vec::new();
        let rc = unsafe {
            lr_adj_rib_out_advertised_keys(
                rib,
                dest,
                16388, // AFI_BGP_LS (RFC 7752 section 3.1)
                71,    // SAFI_BGP_LS
                Some(collector),
                &raw mut seen as *mut core::ffi::c_void,
            )
        };
        assert_eq!(rc, -1, "an AFI above the packing ceiling must refuse");
        assert!(seen.is_empty(), "no callback may fire on refusal");

        unsafe { crate::rib::lr_adj_rib_out_free(rib) };
    }
}
