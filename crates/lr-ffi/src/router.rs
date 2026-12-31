//! Router lifecycle - `lr_router_new`, `lr_router_destroy`, `lr_router_tick`,
//! `lr_router_add_session`, `lr_router_feed_input`, `lr_router_drain_output`,
//! `lr_router_poll_events`.

#![allow(unused_unsafe)]
use lr_core::addr::{Asn, RouterId};
use lr_core::time::Instant;
use lr_router::{
    DefaultRouter, OspfAreaType, OspfNetworkType, RouterInstance, SessionConfig, SessionHandle,
};

use lr_core::rib::RouteKey;

use crate::error::{set_last_error, LR_ERR_PANIC};
use crate::guarded;
use crate::handle::{box_router, lock_router, lr_bytes_t, lr_router_t, unbox_router};

/// Sanity cap for `lr_router_set_extended_next_hop` tuple counts. A caller
/// can never legitimately configure more than this many RFC 5549 tuples, and
/// the cap bounds the `count * 5` byte-length computation before it feeds
/// `std::slice::from_raw_parts` (no overflow, no garbage-length slice).
const MAX_EXT_NEXT_HOP_TUPLES: usize = 1024;

/// Sanity cap for `lr_router_set_mp_families` entries (see
/// [`MAX_EXT_NEXT_HOP_TUPLES`]).
const MAX_MP_FAMILIES: usize = 1024;

/// Sanity cap for RFC 8277 label stacks built by `build_label_stack`
/// (real-world stacks are a handful of labels; 16 is generous). Bounds the
/// `n_labels` value before it feeds `std::slice::from_raw_parts`.
const MAX_LABEL_STACK_DEPTH: usize = 16;

/// Create a new router instance.
#[no_mangle]
pub extern "C" fn lr_router_new() -> lr_router_t {
    guarded(|| box_router(DefaultRouter::new()), std::ptr::null_mut())
}

/// Destroy a router instance. Safe to call with NULL.
///
/// # Safety
/// `r` must have been returned by `lr_router_new` and not yet destroyed.
#[no_mangle]
pub unsafe extern "C" fn lr_router_destroy(r: lr_router_t) {
    guarded(|| unsafe { unbox_router(r) }, ())
}

/// Add a BGP session. Returns 0 on success, negative on error. The session
/// handle is written to `out_handle`.
///
/// Graceful restart (RFC 4724) is enabled with a 120 s restart time;
/// Long-Lived Graceful Restart (RFC 9494) is disabled. Use
/// [`lr_router_add_bgp_session_ext`] to configure both.
#[no_mangle]
pub extern "C" fn lr_router_add_bgp_session(
    r: lr_router_t,
    local_as: u32,
    peer_as: u32,
    local_bgp_id: u32,
    hold_time: u16,
    keepalive: u16,
    asn4: u8,
    out_handle: *mut u64,
) -> i32 {
    guarded(
        || unsafe {
            lr_router_add_bgp_session_ext(
                r,
                local_as,
                peer_as,
                local_bgp_id,
                hold_time,
                keepalive,
                asn4,
                1,
                120,
                0,
                0,
                0,
                out_handle,
            )
        },
        LR_ERR_PANIC,
    )
}

/// Extended session creation with graceful-restart knobs.
///
/// - `graceful_restart` / `gr_restart_time`: RFC 4724 advertisement and
///   stale-route retention (seconds; restart time is clamped to 12 bits).
/// - `long_lived_gr` / `llgr_stale_time`: RFC 9494 Long-Lived Graceful
///   Restart - LLGR requires GR per RFC 9494 section 4.1, so when
///   `long_lived_gr` is set with `graceful_restart` clear the LLGR
///   capability is not advertised.
/// - `llgr_max_stale_time`: optional local cap (seconds) on the stale time
///   received from the peer; 0 disables the cap (RFC 9494 section 4.2).
#[no_mangle]
pub unsafe extern "C" fn lr_router_add_bgp_session_ext(
    r: lr_router_t,
    local_as: u32,
    peer_as: u32,
    local_bgp_id: u32,
    hold_time: u16,
    keepalive: u16,
    asn4: u8,
    graceful_restart: u8,
    gr_restart_time: u16,
    long_lived_gr: u8,
    llgr_stale_time: u32,
    llgr_max_stale_time: u32,
    out_handle: *mut u64,
) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            // `SessionConfig` is `#[non_exhaustive]` and has no
            // `Default` impl (the BGP/OSPF defaults are not the
            // same - there is no single zero value across
            // `kind`/`local_as`/`peer_as`). The base form pulls in
            // the documented defaults for any future fields the FFI
            // surface has not learned yet; the explicit overrides
            // below carry the FFI-callable subset.
            let mut cfg = SessionConfig::bgp(
                Asn(local_as),
                Asn(peer_as),
                RouterId::from_u32(local_bgp_id),
            );
            cfg.hold_time = hold_time;
            cfg.keepalive = keepalive;
            cfg.asn4 = asn4 != 0;
            cfg.route_refresh = true;
            cfg.enhanced_route_refresh = true;
            cfg.add_path = false;
            cfg.extended_next_hop = Vec::new();
            cfg.graceful_restart = graceful_restart != 0;
            cfg.graceful_restart_time = gr_restart_time;
            cfg.long_lived_gr = long_lived_gr != 0;
            cfg.long_lived_stale_time = llgr_stale_time;
            cfg.llgr_max_stale_time = if llgr_max_stale_time != 0 {
                Some(llgr_max_stale_time)
            } else {
                None
            };
            // MRAI defaults to 0 (off), matching SessionConfig::bgp,
            // the daemon default and the reference implementations;
            // embedders turn pacing on with lr_router_set_mrai or
            // lr_session_config_with_mrai_ms.
            cfg.mrai_ms = 0;
            // W2.1: FRR `bgp default ipv4-unicast` defaults to on, and
            // the library default for a session with no explicit
            // families is `[IPV4_UNICAST]` (SessionConfig::bgp). The
            // FFI's ext entry point has no parameter for the default -
            // it is always on here - so advertise the IPv4-unicast
            // MP-BGP capability in OPEN: BIRD 2 refuses sessions whose
            // required capability is missing. This mirrors the daemon's
            // family-list builder (crates/lr-cli/src/daemon.rs), which
            // inserts IPV4_UNICAST when the effective default is on.
            // Embedders who want the `no bgp default ipv4-unicast`
            // posture call `lr_router_set_default_ipv4_unicast(0)` and
            // `lr_router_set_mp_families` before starting the session.
            cfg.mp_families = vec![lr_core::nlri::NlriFamily::IPV4_UNICAST];
            cfg.default_ipv4_unicast = true;
            // W2.3: FRR `neighbor X allowas-in N` defaults to 0 (reject any
            // local AS in the AS_PATH). Embedders flip it via
            // `lr_router_set_local_as_tolerance`.
            cfg.local_as_tolerance = 0;
            // W2.4: FRR `neighbor X soft-reconfiguration inbound` defaults
            // to off. Embedders flip it via
            // `lr_router_set_soft_reconfig_inbound`.
            cfg.soft_reconfig_inbound = false;
            cfg.local_address = None;
            cfg.area_id = 0;
            cfg.ospf_area_type = OspfAreaType::Normal;
            cfg.ospf_mtu = 1500;
            cfg.ospf_network_type = OspfNetworkType::PointToPoint;
            cfg.ospf_interface_ip = None;
            cfg.ospf_neighbor_ip = None;
            cfg.maximum_prefix = None;
            cfg.maximum_prefix_action = lr_bgp::MaxPrefixAction::Warn;
            cfg.maximum_prefix_threshold = 75;
            cfg.maximum_prefix_restart_time = 0;
            // RFC 4271 section 6.8: FFI sessions are single-transport; the
            // collision group is reserved for embedders that run
            // both transports of a bidirectional peer (the daemon).
            cfg.collision_group = None;
            cfg.locally_initiated = false;
            // RFC 4456: route-reflector posture is off by default
            // for FFI-constructed sessions; embedders wanting
            // reflection call `lr_router_add_session` then
            // `DefaultRouter::add_session` propagates these into
            // `PeerConfig`. The FFI surface does not (yet) expose
            // dedicated setters for these two fields; tracked as
            // part of the defects.txt follow-up for the RR API.
            cfg.route_reflector_client = false;
            cfg.route_reflector = lr_bgp::role::RouteReflectorConfig::default();
            // The FFI surface does not (yet) accept a peer
            // transport source address; the comparator's step 8
            // (lr's tiebreak past the RFC 4271 section 9.1.2.2 (a)-(g)
            // list) ties through to the remaining tiebreakers when
            // this is `None`. Embedders using the
            // programmatic API call `SessionConfig::with_peer_address`
            // before `add_session` instead.
            cfg.peer_address = None;
            match router.add_session(cfg) {
                Ok(h) => {
                    if !out_handle.is_null() {
                        unsafe { *out_handle = h.0 }
                    }
                    0
                }
                Err(e) => {
                    set_last_error(e);
                    -3
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Push bytes from the peer transport into a session.
///
/// # Safety
/// `bytes` must be a valid pointer to `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_feed_input(
    r: lr_router_t,
    session: u64,
    bytes: *const u8,
    len: usize,
) -> i32 {
    guarded(
        || {
            if bytes.is_null() {
                return -1;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let slice = unsafe { std::slice::from_raw_parts(bytes, len) };
            match router.feed_input(SessionHandle(session), slice) {
                Ok(_) => 0,
                Err(e) => {
                    set_last_error(e);
                    -3
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Drain bytes from a session to send to the peer transport.
///
/// # Safety
/// `out` must point to a valid `lr_bytes_t` slot.
#[no_mangle]
pub unsafe extern "C" fn lr_router_drain_output(
    r: lr_router_t,
    session: u64,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return -1;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let bytes = router.drain_output(SessionHandle(session));
            unsafe { *out = lr_bytes_t::from_vec(bytes) }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Advance the router clock.
#[no_mangle]
pub extern "C" fn lr_router_tick(r: lr_router_t, now_ms: u64) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            router.tick(Instant(now_ms));
            0
        },
        LR_ERR_PANIC,
    )
}

/// Start a session: drives the protocol FSM into operation (BGP:
/// ManualStart + TransportOpen). Call once the transport is connected.
#[no_mangle]
pub extern "C" fn lr_router_start_session(r: lr_router_t, session: u64) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            match router.start_session(SessionHandle(session)) {
                Ok(_) => 0,
                Err(e) => {
                    set_last_error(e);
                    -3
                }
            }
        },
        LR_ERR_PANIC,
    )
}

// ---- close/shutdown_session + remove_redistribution_pipe + adj_rib_in_snapshot + ospf_set_area_type + SR/SRv6/E-LSA toggles ----

#[no_mangle]
pub extern "C" fn lr_router_close_session(r: lr_router_t, session: u64) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            router.close_session(SessionHandle(session));
            0
        },
        LR_ERR_PANIC,
    )
}

#[no_mangle]
pub extern "C" fn lr_router_shutdown_session(r: lr_router_t, session: u64) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            router.shutdown_session(SessionHandle(session));
            0
        },
        LR_ERR_PANIC,
    )
}

/// Close a live session with a Cease / Administrative Reset NOTIFICATION
/// (RFC 4486 section 4.1 subcode 4) - the configuration-reload semantics for a
/// peer whose session-affecting fields changed: the peer flushes the
/// routes it learned (no RFC 4724/9494 retention; the close is
/// deliberate). Mirrors `lr_router_shutdown_session` with the subcode a
/// reconfiguration carries.
#[no_mangle]
pub extern "C" fn lr_router_reset_session(r: lr_router_t, session: u64) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            router.reset_session(SessionHandle(session));
            0
        },
        LR_ERR_PANIC,
    )
}

/// Close a live session with a Cease / Peer De-configured NOTIFICATION
/// (RFC 4486 section 4.1 subcode 3) - the runtime semantics for a peer removed
/// from the configuration. Mirrors `lr_router_shutdown_session` with the
/// subcode a removal carries.
#[no_mangle]
pub extern "C" fn lr_router_deconfigure_session(r: lr_router_t, session: u64) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            router.deconfigure_session(SessionHandle(session));
            0
        },
        LR_ERR_PANIC,
    )
}

#[no_mangle]
pub unsafe extern "C" fn lr_router_remove_redistribution_pipe(
    r: lr_router_t,
    source: i32,
    target: i32,
) -> i32 {
    guarded(
        || unsafe {
            let Some(src) = crate::policy::LrProtocol::from_i32(source) else {
                set_last_error(format!("unknown source protocol id {source}"));
                return -3;
            };
            let Some(dst) = crate::policy::LrProtocol::from_i32(target) else {
                set_last_error(format!("unknown target protocol id {target}"));
                return -3;
            };
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            router.remove_redistribution_pipe(src.to_protocol(), dst.to_protocol()) as i32
        },
        LR_ERR_PANIC,
    )
}

#[no_mangle]
pub unsafe extern "C" fn lr_router_adj_rib_in_snapshot(
    r: lr_router_t,
    session: u64,
    out: *mut lr_bytes_t,
) -> i32 {
    guarded(
        || unsafe {
            if out.is_null() {
                return -1;
            }
            let router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let snap = router.adj_rib_in_snapshot(SessionHandle(session));
            let mut json = String::from("[");
            for (i, route) in snap.iter().enumerate() {
                if i > 0 {
                    json.push(',');
                }
                json.push_str(&format!(
                    "{{\"prefix\":\"{:?}\",\"protocol\":\"{:?}\"}}",
                    route.key.prefix, route.protocol
                ));
            }
            json.push(']');
            unsafe { *out = lr_bytes_t::from_vec(json.into_bytes()) }
            0
        },
        LR_ERR_PANIC,
    )
}

pub const LR_AREA_NORMAL: i32 = 0;
pub const LR_AREA_STUB: i32 = 1;
pub const LR_AREA_STUB_NO_SUMMARY: i32 = 2;
pub const LR_AREA_NSSA: i32 = 3;
pub const LR_AREA_NSSA_NO_SUMMARY: i32 = 4;

fn area_kind_from_i32(v: i32) -> Option<OspfAreaType> {
    match v {
        LR_AREA_NORMAL => Some(OspfAreaType::Normal),
        LR_AREA_STUB => Some(OspfAreaType::Stub {
            default_metric: 0,
            no_summary: false,
        }),
        LR_AREA_STUB_NO_SUMMARY => Some(OspfAreaType::Stub {
            default_metric: 0,
            no_summary: true,
        }),
        LR_AREA_NSSA => Some(OspfAreaType::Nssa {
            default_metric: 0,
            no_summary: false,
        }),
        LR_AREA_NSSA_NO_SUMMARY => Some(OspfAreaType::Nssa {
            default_metric: 0,
            no_summary: true,
        }),
        _ => None,
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_router_ospf_set_area_type(
    r: lr_router_t,
    area_id: u32,
    kind: i32,
) -> i32 {
    guarded(
        || unsafe {
            let Some(area_kind) = area_kind_from_i32(kind) else {
                set_last_error(format!("unknown OSPF area kind id {kind}"));
                return -3;
            };
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            router.ospf_set_area_type(area_id, area_kind) as i32
        },
        LR_ERR_PANIC,
    )
}

#[no_mangle]
pub extern "C" fn lr_router_set_ospf_sr_receive(r: lr_router_t, on: u8) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            router.set_ospf_sr_receive(on != 0);
            0
        },
        LR_ERR_PANIC,
    )
}
#[no_mangle]
pub extern "C" fn lr_router_ospf_sr_receive(r: lr_router_t) -> u8 {
    guarded(
        || {
            let router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return 0,
            };
            router.ospf_sr_receive() as u8
        },
        0,
    )
}
#[no_mangle]
pub extern "C" fn lr_router_set_ospf_srv6_receive(r: lr_router_t, on: u8) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            router.set_ospf_srv6_receive(on != 0);
            0
        },
        LR_ERR_PANIC,
    )
}
#[no_mangle]
pub extern "C" fn lr_router_ospf_srv6_receive(r: lr_router_t) -> u8 {
    guarded(
        || {
            let router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return 0,
            };
            router.ospf_srv6_receive() as u8
        },
        0,
    )
}
#[no_mangle]
pub extern "C" fn lr_router_set_ospf_v3_extended_lsas(r: lr_router_t, on: u8) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            router.set_ospf_v3_extended_lsas(on != 0);
            0
        },
        LR_ERR_PANIC,
    )
}
#[no_mangle]
pub extern "C" fn lr_router_ospf_v3_extended_lsas(r: lr_router_t) -> u8 {
    guarded(
        || {
            let router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return 0,
            };
            router.ospf_v3_extended_lsas() as u8
        },
        0,
    )
}

/// Set the per-prefix RFC 4271 MRAI interval for a BGP session.
///
/// A zero interval disables batching and flushes any pending UPDATEs.
#[no_mangle]
pub extern "C" fn lr_router_set_mrai(r: lr_router_t, session: u64, interval_ms: u64) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            match router.set_mrai(SessionHandle(session), interval_ms) {
                Ok(()) => 0,
                Err(error) => {
                    set_last_error(error);
                    -2
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Enable or disable RFC 7911 Add-Path on one BGP session.
///
/// Must be called after `lr_router_add_bgp_session*` and before
/// `lr_router_start_session` - the capability is negotiated in OPEN.
/// `enabled` is 0 (off) or non-zero (on).
#[no_mangle]
pub extern "C" fn lr_router_set_add_path(r: lr_router_t, session: u64, enabled: u8) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            match router.set_session_add_path(SessionHandle(session), enabled != 0) {
                Ok(()) => 0,
                Err(error) => {
                    set_last_error(error);
                    -2
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Set how many paths per prefix the RFC 7911 decision process keeps in
/// Loc-RIB and advertises to Add-Path peers (router-wide).
///
/// Values below 1 are clamped to 1 (single-path). Takes effect for
/// sessions whose Add-Path capability was negotiated.
#[no_mangle]
pub extern "C" fn lr_router_set_add_path_max_paths(r: lr_router_t, max_paths: u32) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            router.set_add_path_max_paths(max_paths.max(1) as usize);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Enable or disable the RFC 8212 default eBGP route behaviors
/// (router-wide).
///
/// When enabled, an external BGP session (eBGP or a confederation
/// boundary) with no explicit import policy declared via
/// `lr_router_set_session_policy` discards received routes, and one
/// with no export policy advertises nothing (RFC 8212 section 3). `enabled`
/// is 0 (off - the RFC 4271 default-accept) or non-zero (on).
#[no_mangle]
pub extern "C" fn lr_router_set_ebgp_requires_policy(r: lr_router_t, enabled: u8) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            router.set_ebgp_requires_policy(enabled != 0);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Enable or disable FRR `bgp enforce-first-as`.
///
/// When on, an UPDATE received from an external BGP peer (eBGP or a
/// confederation boundary) whose AS_PATH leftmost sequence segment's
/// first AS is not the peer's negotiated AS is rejected before the
/// Adj-RIB-In. When off (the default - `no bgp enforce-first-as`),
/// the route is admitted subject to the ordinary policy and safety
/// checks. `enabled` is 0 (off) or non-zero (on).
#[no_mangle]
pub extern "C" fn lr_router_set_enforce_first_as(r: lr_router_t, enabled: u8) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            router.set_enforce_first_as(enabled != 0);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Reader for [`lr_router_set_enforce_first_as`]. Mirrors
/// `DefaultRouter::enforce_first_as`. Returns `1` when the
/// enforce-first-as check is on, `0` when off (or on a NULL / panicked
/// handle - both fall back to the `0` default the router constructs
/// with, so a panic cannot be observed through this reader).
#[no_mangle]
pub extern "C" fn lr_router_enforce_first_as(r: lr_router_t) -> u8 {
    guarded(
        || {
            let router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return 0,
            };
            u8::from(router.enforce_first_as())
        },
        0,
    )
}

/// Reader for [`lr_router_set_add_path_max_paths`]. Mirrors
/// `DefaultRouter::add_path_max_paths`. Returns the router-wide
/// Add-Path cap (>= 1; default `1` for a freshly-constructed router).
/// Returns `0` on a NULL / panicked handle so a panic cannot be
/// observed through this reader.
#[no_mangle]
pub extern "C" fn lr_router_add_path_max_paths(r: lr_router_t) -> u32 {
    guarded(
        || {
            let router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return 0,
            };
            router.add_path_max_paths() as u32
        },
        0,
    )
}

/// Reader for [`lr_router_set_roa_validate`]. Mirrors
/// `DefaultRouter::roa_validate_enabled`. Returns `1` when the RFC 6811
/// section 2 prefix-origin validation hook is installed at import time, `0`
/// when off. Returns `0` on a NULL / panicked handle so a panic cannot
/// be observed through this reader.
#[no_mangle]
pub extern "C" fn lr_router_roa_validate_enabled(r: lr_router_t) -> u8 {
    guarded(
        || {
            let router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return 0,
            };
            u8::from(router.roa_validate_enabled())
        },
        0,
    )
}

/// Declare which directions of a BGP session carry an explicit policy
/// (RFC 8212 section 3).
///
/// `import`/`export` are 0 (no policy - the direction is subject to
/// the RFC 8212 default deny when enabled) or non-zero (explicit
/// policy attached; the policy itself runs through the hook chain).
/// Call after `lr_router_add_bgp_session*`; unknown handles fail with
/// -2 and set the last-error string.
#[no_mangle]
pub extern "C" fn lr_router_set_session_policy(
    r: lr_router_t,
    session: u64,
    import: u8,
    export: u8,
) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            match router.set_session_policy(SessionHandle(session), import != 0, export != 0) {
                Ok(()) => 0,
                Err(error) => {
                    set_last_error(error);
                    -2
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Configure RFC 5549 Extended Next-Hop on a BGP session.
///
/// `tuples` points to `count` 5-byte records, each laid out as
/// `<NLRI AFI:2 (big-endian), NLRI SAFI:1, Nexthop AFI:2 (big-endian)>`.
/// The canonical tuple is `00 01 01 00 02` - IPv4 unicast NLRI resolved
/// over an IPv6 next-hop. Pass `count = 0` to clear the configuration.
/// (This is the FFI input layout, not the wire form: RFC 5549 section 4
/// encodes the capability on the wire as 6-byte tuples with a 2-octet
/// SAFI - librouting performs that conversion internally.)
///
/// Must be called after `lr_router_add_bgp_session*` and before
/// `lr_router_start_session` - the capability is negotiated in OPEN.
///
/// `count` must not exceed [`MAX_EXT_NEXT_HOP_TUPLES`]; larger values are
/// rejected with -3 (the cap keeps `count * 5` free of overflow before the
/// caller's memory is read).
///
/// # Safety
/// `tuples` must point to at least `count * 5` readable bytes when
/// `count > 0`.
#[no_mangle]
pub unsafe extern "C" fn lr_router_set_extended_next_hop(
    r: lr_router_t,
    session: u64,
    tuples: *const u8,
    count: usize,
) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            let parsed: Vec<(u16, u8, u16)> = if count == 0 || tuples.is_null() {
                Vec::new()
            } else if count > MAX_EXT_NEXT_HOP_TUPLES || count.checked_mul(5).is_none() {
                set_last_error(format!(
                    "count {count} too large for extended-next-hop tuples \
                     (max {MAX_EXT_NEXT_HOP_TUPLES})"
                ));
                return -3;
            } else {
                let slice = unsafe { std::slice::from_raw_parts(tuples, count * 5) };
                let mut out = Vec::with_capacity(count);
                for t in slice.as_chunks::<5>().0 {
                    let nlri_afi = u16::from_be_bytes([t[0], t[1]]);
                    let nlri_safi = t[2];
                    let nh_afi = u16::from_be_bytes([t[3], t[4]]);
                    out.push((nlri_afi, nlri_safi, nh_afi));
                }
                out
            };
            match router.set_session_extended_next_hop(SessionHandle(session), &parsed) {
                Ok(()) => 0,
                Err(error) => {
                    set_last_error(error);
                    -2
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Override the MP-BGP address families advertised in OPEN.
///
/// `families` points to `count` 4-byte records, each laid out as
/// `<AFI:2 (big-endian), reserved:1, SAFI:1>` - the same encoding used
/// by the RFC 4760 multiprotocol capability. The two well-known values
/// are `00 01 00 01` (IPv4 unicast) and `00 02 00 01` (IPv6 unicast).
///
/// Must be called before `lr_router_start_session`. Replaces the default
/// IPv4-unicast-only family list.
///
/// `count` must not exceed [`MAX_MP_FAMILIES`]; larger values are rejected
/// with -3 (the cap keeps `count * 4` free of overflow before the caller's
/// memory is read).
///
/// # Safety
/// `families` must point to at least `count * 4` readable bytes when
/// `count > 0`.
#[no_mangle]
pub unsafe extern "C" fn lr_router_set_mp_families(
    r: lr_router_t,
    session: u64,
    families: *const u8,
    count: usize,
) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            let parsed: Vec<lr_core::nlri::NlriFamily> = if count == 0 || families.is_null() {
                Vec::new()
            } else if count > MAX_MP_FAMILIES || count.checked_mul(4).is_none() {
                set_last_error(format!(
                    "count {count} too large for mp_families (max {MAX_MP_FAMILIES})"
                ));
                return -3;
            } else {
                let slice = unsafe { std::slice::from_raw_parts(families, count * 4) };
                let mut out = Vec::with_capacity(count);
                for t in slice.as_chunks::<4>().0 {
                    let afi = u16::from_be_bytes([t[0], t[1]]);
                    let safi = t[3];
                    out.push(lr_core::nlri::NlriFamily { afi, safi });
                }
                out
            };
            match router.set_session_mp_families(SessionHandle(session), &parsed) {
                Ok(()) => 0,
                Err(error) => {
                    set_last_error(error);
                    -2
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Set the local source address for next-hop-self egress on a BGP session.
///
/// `addr_family` is `1` for IPv4 (4 bytes) or `2` for IPv6 (16 bytes).
/// `addr_bytes` must point to the appropriate number of bytes. Must be
/// called before `lr_router_start_session`.
///
/// # Safety
/// `addr_bytes` must point to 4 (IPv4) or 16 (IPv6) readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_set_local_address(
    r: lr_router_t,
    session: u64,
    addr_family: u16,
    addr_bytes: *const u8,
    addr_len: usize,
) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            if addr_bytes.is_null() {
                set_last_error("null address".into());
                return -3;
            }
            // Validate the family/length pairing BEFORE touching the
            // caller's memory: `from_raw_parts` must only ever see a length
            // we have already verified (4 or 16), never a caller-supplied
            // garbage length.
            let (is_v4, expected_len) = match addr_family {
                1 => (true, 4),
                2 => (false, 16),
                _ => {
                    set_last_error(format!("bad address family: afi={addr_family}"));
                    return -3;
                }
            };
            if addr_len != expected_len {
                set_last_error(format!(
                    "bad address family/length: afi={addr_family} len={addr_len}"
                ));
                return -3;
            }
            let slice = unsafe { std::slice::from_raw_parts(addr_bytes, addr_len) };
            let addr = if is_v4 {
                let mut a = [0u8; 4];
                a.copy_from_slice(slice);
                lr_core::addr::IpAddr::V4(a)
            } else {
                let mut a = [0u8; 16];
                a.copy_from_slice(slice);
                lr_core::addr::IpAddr::V6(a)
            };
            match router.set_session_local_address(SessionHandle(session), addr) {
                Ok(()) => 0,
                Err(error) => {
                    set_last_error(error);
                    -2
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Configure FRR `bgp default ipv4-unicast` for a BGP session.
///
/// When `enabled` is non-zero (the default), IPv4 unicast is implicitly
/// active even when `lr_router_set_mp_families` did not list it. When
/// zero, IPv4 unicast must be added explicitly via
/// `lr_router_set_mp_families` to be active - the FRR
/// `no bgp default ipv4-unicast` posture. Must be called after
/// `lr_router_add_bgp_session*` and before `lr_router_start_session`;
/// unknown handles or already-established sessions fail with -2.
#[no_mangle]
pub extern "C" fn lr_router_set_default_ipv4_unicast(
    r: lr_router_t,
    session: u64,
    enabled: u8,
) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            match router.set_session_default_ipv4_unicast(SessionHandle(session), enabled != 0) {
                Ok(()) => 0,
                Err(error) => {
                    set_last_error(error);
                    -2
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Configure FRR `neighbor X allowas-in N` / BIRD `allow local as`
/// for a BGP session.
///
/// `tolerance = 0` (the default) rejects any occurrence of the local
/// AS in a received AS_PATH (RFC 4271 section 9.1.2). `N > 0` admits a
/// route whose AS_PATH contains the local AS up to N times (FRR
/// `allowas-in N`, default N=1). The special value `u32::MAX` admits
/// any number (FRR `allowas-any`). iBGP sessions are exempt
/// (FRR/BIRD scope the relaxation to eBGP). Must be called after
/// `lr_router_add_bgp_session*` and before `lr_router_start_session`;
/// unknown handles or already-established sessions fail with -2.
#[no_mangle]
pub extern "C" fn lr_router_set_local_as_tolerance(
    r: lr_router_t,
    session: u64,
    tolerance: u32,
) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            match router.set_session_local_as_tolerance(SessionHandle(session), tolerance) {
                Ok(()) => 0,
                Err(error) => {
                    set_last_error(error);
                    -2
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// Configure FRR `neighbor X soft-reconfiguration inbound` for
/// a BGP session.
///
/// When `enabled` is non-zero, the router retains the pre-policy
/// Adj-RIB-In for this session - the raw received routes before the
/// import hook chain runs - so [`lr_router_soft_reconfig_inbound`] can
/// re-evaluate the policy without re-fetching from the peer. Off by
/// default (FRR's default; the cost is duplicate RIB memory per peer).
/// Must be called after `lr_router_add_bgp_session*` and before
/// `lr_router_start_session`; unknown handles or already-established
/// sessions fail with -2.
#[no_mangle]
pub extern "C" fn lr_router_set_soft_reconfig_inbound(
    r: lr_router_t,
    session: u64,
    enabled: u8,
) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            match router.set_session_soft_reconfig_inbound(SessionHandle(session), enabled != 0) {
                Ok(()) => 0,
                Err(error) => {
                    set_last_error(error);
                    -2
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// FRR `neighbor X next-hop-self [force]` / BIRD `next hop self` /
/// `next hop keep`: the per-session NEXT_HOP egress policy.
///
/// `mode` is one of `LR_NEXT_HOP_POLICY_*`:
/// - `0` (`Role`) - the RFC 4271 section 5.1.3/section 10 default: the local
///   address toward an external peer when one is configured, the
///   received NEXT_HOP preserved toward an internal one.
/// - `1` (`SelfAddress`) - FRR `neighbor X next-hop-self` / BIRD
///   `next hop self`: the local address for every route except an
///   iBGP-learned route advertised to an internal peer (FRR's
///   `ibgp_to_ibgp` exception).
/// - `2` (`Force`) - FRR `neighbor X next-hop-self force`: the
///   local address even for iBGP-learned routes (route reflection).
/// - `3` (`Preserve`) - FRR `neighbor X attribute-unchanged
///   next-hop` / BIRD `next hop keep`: the received NEXT_HOP
///   survives even toward an external peer.
///
/// Any other value fails with -2 (fail closed on a typo). Must be
/// called after `lr_router_add_bgp_session*` and before
/// `lr_router_start_session`; unknown handles or already-established
/// sessions fail with -2.
#[no_mangle]
pub extern "C" fn lr_router_set_next_hop_policy(r: lr_router_t, session: u64, mode: u8) -> i32 {
    guarded(
        || {
            let policy = match mode {
                0 => lr_bgp::NextHopPolicy::Role,
                1 => lr_bgp::NextHopPolicy::SelfAddress,
                2 => lr_bgp::NextHopPolicy::Force,
                3 => lr_bgp::NextHopPolicy::Preserve,
                other => {
                    set_last_error(format!(
                        "bad next hop policy {other} (expected 0 Role, 1 SelfAddress, \
                         2 Force or 3 Preserve)"
                    ));
                    return -2;
                }
            };
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            match router.set_session_next_hop_policy(SessionHandle(session), policy) {
                Ok(()) => 0,
                Err(error) => {
                    set_last_error(error);
                    -2
                }
            }
        },
        LR_ERR_PANIC,
    )
}

/// FRR `clear ip bgp * soft in`: re-evaluate the import policy
/// against the pre-policy Adj-RIB-In for `session`, replacing the
/// session's entries in the post-policy RIB with the re-imported
/// routes.
///
/// Returns the number of routes re-evaluated (as a non-negative
/// integer), or a negative value on error (-1 for an invalid router
/// handle, -2 on unknown session handles). No-ops (returns 0) when
/// the session did not have `soft_reconfig_inbound` enabled - the
/// pre-policy RIB was not retained.
#[no_mangle]
pub extern "C" fn lr_router_soft_reconfig_inbound(r: lr_router_t, session: u64) -> i64 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            match router.soft_reconfig_inbound(SessionHandle(session)) {
                Ok(count) => count as i64,
                Err(error) => {
                    set_last_error(error);
                    -2
                }
            }
        },
        LR_ERR_PANIC as i64,
    )
}

/// Request an RFC 2918 route refresh from an established BGP peer.
///
/// Returns 1 when a request was queued, 0 when the session has not negotiated
/// route refresh, and a negative value for invalid handles or inputs.
#[no_mangle]
pub extern "C" fn lr_router_request_route_refresh(
    r: lr_router_t,
    session: u64,
    afi: u16,
    safi: u8,
) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            if afi == 0 || safi == 0 {
                set_last_error("AFI and SAFI must be non-zero".to_string());
                return -2;
            }
            if router.request_route_refresh(
                SessionHandle(session),
                lr_core::nlri::NlriFamily { afi, safi },
            ) {
                1
            } else {
                0
            }
        },
        LR_ERR_PANIC,
    )
}

/// Originate a local IPv4 route: `prefix_addr` is 4 bytes, `prefix_len` is
/// the prefix length, `next_hop` is 4 bytes or NULL. The route is injected
/// into Loc-RIB and advertised to all established BGP peers.
///
/// `prefix_len` must be <= 32; larger values are rejected with -3 before any
/// NLRI is encoded (an out-of-range length would otherwise panic inside the
/// BGP NLRI encoder the first time the route is exported).
///
/// # Safety
/// `prefix_addr` and `next_hop` (when non-NULL) must be valid pointers to
/// 4 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_originate_v4(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
    next_hop: *const u8,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() {
                return -1;
            }
            if prefix_len > 32 {
                set_last_error(format!(
                    "invalid IPv4 prefix length {prefix_len}: must be <= 32"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 4];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 4)) };
            let nh = if next_hop.is_null() {
                None
            } else {
                let mut n = [0u8; 4];
                unsafe { n.copy_from_slice(std::slice::from_raw_parts(next_hop, 4)) };
                Some(lr_core::addr::IpAddr::V4(n))
            };
            router.originate(lr_core::addr::Prefix::new_v4(addr, prefix_len), nh);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Originate an RFC 8277 labelled IPv4 BGP route (AFI=1, SAFI=4). The
/// label stack is supplied as a flat array of 20-bit label values; the
/// codec wraps each into a `Label` with TC=0, TTL=64, and sets the
/// bottom-of-stack bit on the last entry. Returns 0 on success, negative
/// on error.
///
/// `prefix_len` must be <= 32 (see [`lr_router_originate_v4`]) and
/// `n_labels` must not exceed [`MAX_LABEL_STACK_DEPTH`].
///
/// # Safety
/// `prefix_addr` and `next_hop` (when non-NULL) must point to 4 readable
/// bytes; `labels` must point to `n_labels` readable `uint32_t` values.
#[no_mangle]
pub unsafe extern "C" fn lr_router_originate_labeled_v4(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
    labels: *const u32,
    n_labels: usize,
    next_hop: *const u8,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() || (n_labels > 0 && labels.is_null()) {
                return -1;
            }
            if prefix_len > 32 {
                set_last_error(format!(
                    "invalid IPv4 prefix length {prefix_len}: must be <= 32"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 4];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 4)) };
            let stack = build_label_stack(labels, n_labels);
            let Some(stack) = stack else {
                return -3; // invalid label stack (value out of 20-bit range or too deep)
            };
            let nh = if next_hop.is_null() {
                None
            } else {
                let mut n = [0u8; 4];
                unsafe { n.copy_from_slice(std::slice::from_raw_parts(next_hop, 4)) };
                Some(lr_core::addr::IpAddr::V4(n))
            };
            router.originate_labeled(
                lr_core::addr::Prefix::new_v4(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV4_LABELED_UNICAST,
                stack,
                nh,
            );
            0
        },
        LR_ERR_PANIC,
    )
}

/// Originate an RFC 8277 labelled IPv6 BGP route (AFI=2, SAFI=4). See
/// [`lr_router_originate_labeled_v4`] for the label-stack semantics.
///
/// `prefix_len` must be <= 128; larger values are rejected with -3 before
/// any NLRI is encoded.
///
/// # Safety
/// `prefix_addr` and `next_hop` (when non-NULL) must point to 16 readable
/// bytes; `labels` must point to `n_labels` readable `uint32_t` values.
#[no_mangle]
pub unsafe extern "C" fn lr_router_originate_labeled_v6(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
    labels: *const u32,
    n_labels: usize,
    next_hop: *const u8,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() || (n_labels > 0 && labels.is_null()) {
                return -1;
            }
            if prefix_len > 128 {
                set_last_error(format!(
                    "invalid IPv6 prefix length {prefix_len}: must be <= 128"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 16];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 16)) };
            let stack = build_label_stack(labels, n_labels);
            let Some(stack) = stack else {
                return -3; // invalid label stack (value out of 20-bit range or too deep)
            };
            let nh = if next_hop.is_null() {
                None
            } else {
                let mut n = [0u8; 16];
                unsafe { n.copy_from_slice(std::slice::from_raw_parts(next_hop, 16)) };
                Some(lr_core::addr::IpAddr::V6(n))
            };
            router.originate_labeled(
                lr_core::addr::Prefix::new_v6(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV6_LABELED_UNICAST,
                stack,
                nh,
            );
            0
        },
        LR_ERR_PANIC,
    )
}

/// Originate a local IPv6 unicast route (AFI=2, SAFI=1): injects it into
/// Loc-RIB (ORIGIN=IGP, empty AS_PATH) and advertises it to established
/// MP-BGP peers. The v6 counterpart of [`lr_router_originate_v4`]; the
/// next-hop is carried by MP_REACH_NLRI on egress.
///
/// Returns 0 on success, negative on error.
///
/// # Safety
/// `prefix_addr` and `next_hop` (when non-NULL) must point to 16 readable
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_originate_v6(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
    next_hop: *const u8,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() {
                return -1;
            }
            if prefix_len > 128 {
                set_last_error(format!(
                    "invalid IPv6 prefix length {prefix_len}: must be <= 128"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 16];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 16)) };
            let nh = if next_hop.is_null() {
                None
            } else {
                let mut n = [0u8; 16];
                unsafe { n.copy_from_slice(std::slice::from_raw_parts(next_hop, 16)) };
                Some(lr_core::addr::IpAddr::V6(n))
            };
            router.originate_family(
                lr_core::addr::Prefix::new_v6(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV6_UNICAST,
                nh,
            );
            0
        },
        LR_ERR_PANIC,
    )
}

/// Withdraw a locally originated IPv4 route (FRR `no network ...`): the
/// prefix leaves the originated set, the decision process re-runs (a
/// beaten peer path is restored; an empty set withdraws the prefix from
/// every session) and any redistribution-sourced copy is flushed.
/// Returns 0 when the route was withdrawn, **1 when the prefix was not
/// locally originated** (idempotent no-op, matching FRR/BIRD `no
/// network` on an absent statement - nothing changes), negative on
/// error.
///
/// # Safety
/// `prefix_addr` must point to 4 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_withdraw_v4(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() {
                return -1;
            }
            if prefix_len > 32 {
                set_last_error(format!(
                    "invalid IPv4 prefix length {prefix_len}: must be <= 32"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 4];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 4)) };
            let key = RouteKey::new(
                lr_core::addr::Prefix::new_v4(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV4_UNICAST,
            );
            i32::from(!router.unoriginate(&key))
        },
        LR_ERR_PANIC,
    )
}

/// Withdraw a locally originated IPv6 unicast route. See
/// [`lr_router_withdraw_v4`] for the semantics and return codes (0 =
/// withdrawn, 1 = not locally originated, negative = error).
///
/// # Safety
/// `prefix_addr` must point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_withdraw_v6(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() {
                return -1;
            }
            if prefix_len > 128 {
                set_last_error(format!(
                    "invalid IPv6 prefix length {prefix_len}: must be <= 128"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 16];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 16)) };
            let key = RouteKey::new(
                lr_core::addr::Prefix::new_v6(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV6_UNICAST,
            );
            i32::from(!router.unoriginate(&key))
        },
        LR_ERR_PANIC,
    )
}

/// Install a static IPv4 route into the Loc-RIB (BIRD `protocol
/// static`, FRR `ip route`). The route's `protocol` is
/// `Protocol::Static` and its admin distance is 1, so it wins over
/// every dynamic protocol except Connected. When `next_hop` is NULL,
/// the route is a blackhole (FRR `Null0`, BIRD `blackhole`). Returns
/// 0 on success, negative on error.
///
/// `metric` is the per-route metric within the static protocol
/// (FRR's `metric` keyword on `ip route`); lower wins. `tag` is an
/// optional 32-bit route tag carried through redistribution pipes;
/// pass `0` when not set.
///
/// # Safety
/// `prefix_addr` and `next_hop` (when non-NULL) must be valid
/// pointers to 4 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_install_static_v4(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
    next_hop: *const u8,
    metric: u32,
    tag: u32,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() {
                return -1;
            }
            if prefix_len > 32 {
                set_last_error(format!(
                    "invalid IPv4 prefix length {prefix_len}: must be <= 32"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 4];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 4)) };
            let nh = if next_hop.is_null() {
                None
            } else {
                let mut n = [0u8; 4];
                unsafe { n.copy_from_slice(std::slice::from_raw_parts(next_hop, 4)) };
                Some(lr_core::addr::IpAddr::V4(n))
            };
            let tag_opt = if tag == 0 { None } else { Some(tag) };
            router.install_static(
                lr_core::addr::Prefix::new_v4(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV4_UNICAST,
                nh,
                metric,
                tag_opt,
            );
            0
        },
        LR_ERR_PANIC,
    )
}

/// Install a static IPv6 route into the Loc-RIB. The v6 counterpart
/// of [`lr_router_install_static_v4`]; see that function for the
/// semantics. `prefix_len` must be <= 128.
///
/// # Safety
/// `prefix_addr` and `next_hop` (when non-NULL) must be valid
/// pointers to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_install_static_v6(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
    next_hop: *const u8,
    metric: u32,
    tag: u32,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() {
                return -1;
            }
            if prefix_len > 128 {
                set_last_error(format!(
                    "invalid IPv6 prefix length {prefix_len}: must be <= 128"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 16];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 16)) };
            let nh = if next_hop.is_null() {
                None
            } else {
                let mut n = [0u8; 16];
                unsafe { n.copy_from_slice(std::slice::from_raw_parts(next_hop, 16)) };
                Some(lr_core::addr::IpAddr::V6(n))
            };
            let tag_opt = if tag == 0 { None } else { Some(tag) };
            router.install_static(
                lr_core::addr::Prefix::new_v6(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV6_UNICAST,
                nh,
                metric,
                tag_opt,
            );
            0
        },
        LR_ERR_PANIC,
    )
}

/// Withdraw a previously-installed static IPv4 route. Returns 0 when
/// a static route was removed, **1 when the prefix was not a static
/// route** (idempotent no-op, matching `unoriginate`'s contract),
/// negative on error.
///
/// # Safety
/// `prefix_addr` must point to 4 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_uninstall_static_v4(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() {
                return -1;
            }
            if prefix_len > 32 {
                set_last_error(format!(
                    "invalid IPv4 prefix length {prefix_len}: must be <= 32"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 4];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 4)) };
            let key = RouteKey::new(
                lr_core::addr::Prefix::new_v4(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV4_UNICAST,
            );
            i32::from(!router.uninstall_static(&key))
        },
        LR_ERR_PANIC,
    )
}

/// Withdraw a previously-installed static IPv6 route. The v6
/// counterpart of [`lr_router_uninstall_static_v4`].
///
/// # Safety
/// `prefix_addr` must point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_uninstall_static_v6(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() {
                return -1;
            }
            if prefix_len > 128 {
                set_last_error(format!(
                    "invalid IPv6 prefix length {prefix_len}: must be <= 128"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 16];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 16)) };
            let key = RouteKey::new(
                lr_core::addr::Prefix::new_v6(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV6_UNICAST,
            );
            i32::from(!router.uninstall_static(&key))
        },
        LR_ERR_PANIC,
    )
}

/// Install an interface-connected IPv4 route into the Loc-RIB (BIRD
/// `protocol direct`, FRR `redistribute connected`).
///
/// The route's `protocol` is `Protocol::Connected` and its admin
/// distance is 0, so it wins over a static route of the same prefix
/// (admin distance 1) and competes with the dynamic protocols' lower
/// preferences by admin distance. When `next_hop` is NULL, the route
/// is a blackhole (a kernel p2p /32 the daemon has no gateway for).
/// Returns 0 on success, negative on error.
///
/// `metric` is the per-route metric within the connected protocol;
/// lower wins. `if_id` is a small opaque stable id the daemon
/// allocates per interface - it is carried in the route's
/// `origin.peer` field so a status renderer can attribute the route
/// back to the interface it came from. Pass 0 when the caller does
/// not allocate per-interface ids (the daemon's
/// `install_connected_routes` helper allocates a fresh id per
/// non-loopback UP interface).
///
/// # Safety
///
/// `prefix_addr` and `next_hop` (when non-NULL) must be valid
/// pointers to 4 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_install_connected_v4(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
    next_hop: *const u8,
    metric: u32,
    if_id: u64,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() {
                return -1;
            }
            if prefix_len > 32 {
                set_last_error(format!(
                    "invalid IPv4 prefix length {prefix_len}: must be <= 32"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 4];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 4)) };
            let nh = if next_hop.is_null() {
                None
            } else {
                let mut n = [0u8; 4];
                unsafe { n.copy_from_slice(std::slice::from_raw_parts(next_hop, 4)) };
                Some(lr_core::addr::IpAddr::V4(n))
            };
            router.install_connected(
                lr_core::addr::Prefix::new_v4(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV4_UNICAST,
                nh,
                metric,
                if_id,
            );
            0
        },
        LR_ERR_PANIC,
    )
}

/// Install an interface-connected IPv6 route into the Loc-RIB. The
/// v6 counterpart of [`lr_router_install_connected_v4`]; see that
/// function for the semantics. `prefix_len` must be <= 128.
///
/// # Safety
///
/// `prefix_addr` and `next_hop` (when non-NULL) must be valid
/// pointers to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_install_connected_v6(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
    next_hop: *const u8,
    metric: u32,
    if_id: u64,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() {
                return -1;
            }
            if prefix_len > 128 {
                set_last_error(format!(
                    "invalid IPv6 prefix length {prefix_len}: must be <= 128"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 16];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 16)) };
            let nh = if next_hop.is_null() {
                None
            } else {
                let mut n = [0u8; 16];
                unsafe { n.copy_from_slice(std::slice::from_raw_parts(next_hop, 16)) };
                Some(lr_core::addr::IpAddr::V6(n))
            };
            router.install_connected(
                lr_core::addr::Prefix::new_v6(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV6_UNICAST,
                nh,
                metric,
                if_id,
            );
            0
        },
        LR_ERR_PANIC,
    )
}

/// Withdraw a previously-installed connected IPv4 route. Returns 0
/// when a connected route was removed, **1 when the prefix was not
/// a connected route** (idempotent no-op, matching
/// [`lr_router_uninstall_static_v4`]'s contract), negative on error.
///
/// # Safety
///
/// `prefix_addr` must point to 4 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_uninstall_connected_v4(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() {
                return -1;
            }
            if prefix_len > 32 {
                set_last_error(format!(
                    "invalid IPv4 prefix length {prefix_len}: must be <= 32"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 4];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 4)) };
            let key = RouteKey::new(
                lr_core::addr::Prefix::new_v4(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV4_UNICAST,
            );
            i32::from(!router.uninstall_connected(&key))
        },
        LR_ERR_PANIC,
    )
}

/// Withdraw a previously-installed connected IPv6 route. The v6
/// counterpart of [`lr_router_uninstall_connected_v4`].
///
/// # Safety
///
/// `prefix_addr` must point to 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_uninstall_connected_v6(
    r: lr_router_t,
    prefix_addr: *const u8,
    prefix_len: u8,
) -> i32 {
    guarded(
        || {
            if prefix_addr.is_null() {
                return -1;
            }
            if prefix_len > 128 {
                set_last_error(format!(
                    "invalid IPv6 prefix length {prefix_len}: must be <= 128"
                ));
                return -3;
            }
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut addr = [0u8; 16];
            unsafe { addr.copy_from_slice(std::slice::from_raw_parts(prefix_addr, 16)) };
            let key = RouteKey::new(
                lr_core::addr::Prefix::new_v6(addr, prefix_len),
                lr_core::nlri::NlriFamily::IPV6_UNICAST,
            );
            i32::from(!router.uninstall_connected(&key))
        },
        LR_ERR_PANIC,
    )
}

/// Build a `LabelStack` from a flat C array of 20-bit label values.
/// Returns `None` (after recording the last error) when any value exceeds
/// `Label::MAX_VALUE` or when `n_labels` exceeds [`MAX_LABEL_STACK_DEPTH`] -
/// the length is validated *before* `from_raw_parts` so a garbage
/// `n_labels` can never construct an invalid slice.
unsafe fn build_label_stack(labels: *const u32, n_labels: usize) -> Option<lr_mpls::LabelStack> {
    if n_labels == 0 {
        return Some(lr_mpls::LabelStack::new());
    }
    if n_labels > MAX_LABEL_STACK_DEPTH {
        set_last_error(format!(
            "label stack too deep: {n_labels} > {MAX_LABEL_STACK_DEPTH}"
        ));
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(labels, n_labels) };
    let mut out = Vec::with_capacity(n_labels);
    for v in slice {
        if !lr_mpls::Label::is_valid_value(*v) {
            set_last_error(format!("label value {v} exceeds the 20-bit range"));
            return None;
        }
        out.push(lr_mpls::Label::new(*v));
    }
    Some(lr_mpls::LabelStack::from_vec(out))
}

/// Query the kernel's MPLS platform-labels capability (Linux only).
/// Returns the value of `/proc/sys/net/mpls/platform_labels` (0 when
/// MPLS routing is not enabled, 16 or 20 when it is). On non-Linux
/// platforms this always returns 0.
#[no_mangle]
pub extern "C" fn lr_mpls_platform_labels() -> u32 {
    guarded(
        || {
            #[cfg(target_os = "linux")]
            {
                std::fs::read_to_string("/proc/sys/net/mpls/platform_labels")
                    .ok()
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0)
            }
            #[cfg(not(target_os = "linux"))]
            {
                0
            }
        },
        0,
    )
}

/// Number of routes currently in Loc-RIB.
#[no_mangle]
pub extern "C" fn lr_router_rib_len(r: lr_router_t) -> i64 {
    guarded(
        || {
            let router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            router.rib_len() as i64
        },
        LR_ERR_PANIC as i64,
    )
}

/// Dump the Loc-RIB as a text table (one route per line). The caller owns
/// the returned bytes and must free them with `lr_bytes_free`.
///
/// # Safety
/// `out` must point to a valid `lr_bytes_t` slot.
#[no_mangle]
pub unsafe extern "C" fn lr_router_rib_dump(r: lr_router_t, out: *mut lr_bytes_t) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return -1;
            }
            let router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut text = String::new();
            for route in router.rib_paths_snapshot() {
                use std::fmt::Write as _;
                let _ = writeln!(
                    text,
                    "{}/{} via {} proto={:?} metric={} path-id={}",
                    route.key.prefix,
                    route.key.prefix.prefix_len,
                    route
                        .next_hop
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "(none)".to_string()),
                    route.protocol,
                    route.preference.metric,
                    route.path_id
                );
            }
            unsafe { *out = lr_bytes_t::from_vec(text.into_bytes()) }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Dump every session's operational summary as a text table (one line
/// per session: handle, kind, ASNs, state, establishment, peer BGP id,
/// negotiated hold time, Adj-RIB-In size). The caller owns the returned
/// bytes and must free them with `lr_bytes_free`.
///
/// # Safety
/// `out` must point to a valid `lr_bytes_t` slot.
#[no_mangle]
pub unsafe extern "C" fn lr_router_sessions_dump(r: lr_router_t, out: *mut lr_bytes_t) -> i32 {
    guarded(
        || {
            if out.is_null() {
                return -1;
            }
            let router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -2,
            };
            let mut text = String::new();
            for s in router.session_summaries() {
                use std::fmt::Write as _;
                let _ = writeln!(
                    text,
                    "#{} kind={} local-as={} peer-as={} state={} established={} peer-id={} \
                     hold-time={} adj-rib-in={} updates-rx={} updates-tx={}",
                    s.handle.0,
                    s.kind,
                    s.local_as.0,
                    s.peer_as.0,
                    s.state,
                    s.established,
                    s.peer_bgp_id
                        .map(|i| i.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    s.negotiated_hold_time,
                    s.adj_rib_in_len,
                    s.updates_received,
                    s.updates_sent
                );
            }
            unsafe { *out = lr_bytes_t::from_vec(text.into_bytes()) }
            0
        },
        LR_ERR_PANIC,
    )
}

/// Add one ROA entry to the router's ROA table (RFC 6482 section 3 /
/// RFC 6811 section 2). The router uses the table when a route is
/// imported and `lr_router_set_roa_validate(r, 1)` is set; the
/// filter DSL's `roa.state` accessor reads the same table.
///
/// Parameters:
/// - `r`: router handle (from [`lr_router_new`]).
/// - `prefix_v4` / `prefix_v6`: the authorized prefix's address
///   bytes. For IPv4, pass the first 4 bytes of `prefix_v4` and
///   leave `prefix_v6` NULL. For IPv6, pass the 16-byte IPv6
///   address through `prefix_v6` and leave `prefix_v4` NULL.
/// - `prefix_len`: the prefix length (0..=32 for v4, 0..=128 for v6).
/// - `max_length`: the maximum authorized prefix length (>=
///   `prefix_len`, <= family width). Pass `0` to default to the
///   exact prefix length.
/// - `asn`: the authorized origin AS (u32). AS 0 marks a
///   blackhole-range ROA (RFC 6483 section 4); it never matches a real
///   origin AS but produces `Invalid` for any route under the
///   prefix.
///
/// Returns 0 on success, negative on error.
///
/// # Safety
/// `r` must be a valid `lr_router_t`. `prefix_v4` (when non-NULL)
/// must point at 4 readable bytes; `prefix_v6` (when non-NULL)
/// must point at 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn lr_router_add_roa_entry(
    r: lr_router_t,
    prefix_v4: *const u8,
    prefix_v6: *const u8,
    prefix_len: u8,
    max_length: u8,
    asn: u32,
) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            // Build the Prefix from the caller-supplied bytes. At
            // most one of v4 / v6 is non-NULL - a non-NULL v4 wins
            // (matches the parameter order in the docstring).
            let addr = if !prefix_v4.is_null() {
                let b = unsafe { std::slice::from_raw_parts(prefix_v4, 4) };
                lr_core::addr::IpAddr::V4([b[0], b[1], b[2], b[3]])
            } else if !prefix_v6.is_null() {
                let b = unsafe { std::slice::from_raw_parts(prefix_v6, 16) };
                let mut octets = [0u8; 16];
                octets.copy_from_slice(b);
                lr_core::addr::IpAddr::V6(octets)
            } else {
                set_last_error(
                    "lr_router_add_roa_entry: both prefix_v4 and prefix_v6 are NULL".to_string(),
                );
                return -3;
            };
            let prefix = match crate::roa_store::checked_prefix(addr, prefix_len) {
                Ok(p) => p,
                Err(e) => {
                    set_last_error(format!("lr_router_add_roa_entry: {e}"));
                    return -3;
                }
            };
            let asn = lr_core::addr::Asn(asn);
            let entry = if max_length == 0 || max_length == prefix_len {
                lr_bgp::RoaEntry::exact(prefix, asn)
            } else {
                match lr_bgp::RoaEntry::with_max_length(prefix, max_length, asn) {
                    Ok(e) => e,
                    Err(e) => {
                        set_last_error(e.to_string());
                        return -3;
                    }
                }
            };
            // Actually install the entry on the router's static ROA
            // layer. The previous implementation validated the entry
            // here (fail-closed on malformed input) and then discarded
            // the data with `let _ = (_router, entry); 0` - a
            // silent-success fake-impl that misled embedders into
            // thinking the entry had landed. With
            // `DefaultRouter::add_roa_entry` wired through to
            // `RoaStore::add_static`, the entry now lands on the
            // live ROA table the import hook consults (when
            // `lr_router_set_roa_validate(r, 1)` is set) and the
            // `roa.state` filter DSL accessor reads.
            router.add_roa_entry(entry);
            0
        },
        LR_ERR_PANIC,
    )
}

/// Toggle RFC 6811 section 2 prefix-origin validation on (1) or off (0).
/// When on, every received BGP UPDATE is validated against the
/// router's ROA table at import time; routes whose origin AS is
/// not authorized are rejected.
///
/// Returns 0 on success, negative on error.
///
/// # Safety
/// `r` must be a valid `lr_router_t`.
#[no_mangle]
pub unsafe extern "C" fn lr_router_set_roa_validate(r: lr_router_t, enable: u8) -> i32 {
    guarded(
        || {
            let mut router = match unsafe { lock_router(r) } {
                Some(g) => g,
                None => return -1,
            };
            // Actually install / remove the RFC 6811 section 2 import hook
            // on the router's hook chain. The previous
            // implementation did `let _ = enable; 0` - a silent
            // no-op that pretended to record the flag for the next
            // reload but never actually toggled validation. With
            // `DefaultRouter::set_roa_validate` wired through to
            // `RoaValidationImportHook`, the toggle now lands on
            // the live import pipeline.
            router.set_roa_validate(enable != 0);
            0
        },
        LR_ERR_PANIC,
    )
}

#[cfg(test)]
#[path = "router_tests.rs"]
mod tests;
