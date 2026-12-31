use super::*;
use crate::error::lr_last_error;
use crate::guard;
use std::ffi::CStr;

fn last_error() -> String {
    unsafe { CStr::from_ptr(lr_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn drain_all(r: lr_router_t, session: u64) -> Vec<u8> {
    let mut out = lr_bytes_t {
        ptr: std::ptr::null_mut(),
        len: 0,
        cap: 0,
    };
    assert_eq!(unsafe { lr_router_drain_output(r, session, &mut out) }, 0);
    let bytes = unsafe { std::slice::from_raw_parts(out.ptr, out.len) }.to_vec();
    unsafe { crate::bytes::lr_bytes_free(&mut out) };
    bytes
}

/// The `catch_unwind` barrier catches panics and the wrapper records the
/// documented panic error + last-error string instead of unwinding.
#[test]
fn guard_catches_panics_and_guarded_returns_fallback() {
    assert_eq!(guard(|| 42), Some(42));
    assert!(guard(|| -> i32 { panic!("boom") }).is_none());
    // The exact wrapper path used by every entry point:
    assert_eq!(
        guarded(|| -> i32 { panic!("boom") }, LR_ERR_PANIC),
        LR_ERR_PANIC
    );
    assert_eq!(last_error(), "panic caught in FFI");
}

#[test]
fn originate_v4_rejects_prefix_len_33() {
    let r = lr_router_new();
    let addr = [10u8, 0, 0, 1];
    // 33 > 32 must be rejected up front (no panic in the NLRI encoder).
    assert_eq!(
        unsafe { lr_router_originate_v4(r, addr.as_ptr(), 33, std::ptr::null()) },
        -3
    );
    assert!(last_error().contains("prefix length"), "{}", last_error());
    // 32 is the legal maximum.
    assert_eq!(
        unsafe { lr_router_originate_v4(r, addr.as_ptr(), 32, std::ptr::null()) },
        0
    );
    unsafe { unbox_router(r) };
}

#[test]
fn originate_v6_round_trip() {
    let r = lr_router_new();
    let v6 = [0x20u8, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        unsafe { lr_router_originate_v6(r, v6.as_ptr(), 32, std::ptr::null()) },
        0
    );
    assert_eq!(lr_router_rib_len(r), 1);
    // 129 > 128 must be rejected up front.
    assert_eq!(
        unsafe { lr_router_originate_v6(r, v6.as_ptr(), 129, std::ptr::null()) },
        -3
    );
    assert!(last_error().contains("prefix length"), "{}", last_error());
    unsafe { unbox_router(r) };
}

#[test]
fn withdraw_v4_lifecycle() {
    let r = lr_router_new();
    let addr = [203u8, 0, 113, 0];
    // Not originated yet: idempotent no-op (FRR `no network` on an
    // absent statement).
    assert_eq!(unsafe { lr_router_withdraw_v4(r, addr.as_ptr(), 24) }, 1);
    assert_eq!(
        unsafe { lr_router_originate_v4(r, addr.as_ptr(), 24, std::ptr::null()) },
        0
    );
    assert_eq!(lr_router_rib_len(r), 1);
    assert_eq!(unsafe { lr_router_withdraw_v4(r, addr.as_ptr(), 24) }, 0);
    assert_eq!(lr_router_rib_len(r), 0);
    // A second withdraw of the same prefix is a no-op again.
    assert_eq!(unsafe { lr_router_withdraw_v4(r, addr.as_ptr(), 24) }, 1);
    // Prefix-length validation mirrors originate.
    assert_eq!(unsafe { lr_router_withdraw_v4(r, addr.as_ptr(), 33) }, -3);
    unsafe { unbox_router(r) };
}

#[test]
fn withdraw_v6_lifecycle() {
    let r = lr_router_new();
    let v6 = [0x20u8, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(unsafe { lr_router_withdraw_v6(r, v6.as_ptr(), 32) }, 1);
    assert_eq!(
        unsafe { lr_router_originate_v6(r, v6.as_ptr(), 32, std::ptr::null()) },
        0
    );
    assert_eq!(unsafe { lr_router_withdraw_v6(r, v6.as_ptr(), 32) }, 0);
    assert_eq!(lr_router_rib_len(r), 0);
    assert_eq!(unsafe { lr_router_withdraw_v6(r, v6.as_ptr(), 129) }, -3);
    unsafe { unbox_router(r) };
}

#[test]
fn originate_labeled_rejects_out_of_range_prefix_lens() {
    let r = lr_router_new();
    let v4 = [10u8, 0, 0, 1];
    let labels = [100u32];
    assert_eq!(
        unsafe {
            lr_router_originate_labeled_v4(r, v4.as_ptr(), 33, labels.as_ptr(), 1, std::ptr::null())
        },
        -3
    );
    let v6 = [0x20u8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    assert_eq!(
        unsafe {
            lr_router_originate_labeled_v6(
                r,
                v6.as_ptr(),
                129,
                labels.as_ptr(),
                1,
                std::ptr::null(),
            )
        },
        -3
    );
    assert!(last_error().contains("prefix length"), "{}", last_error());
    assert_eq!(
        unsafe {
            lr_router_originate_labeled_v6(
                r,
                v6.as_ptr(),
                128,
                labels.as_ptr(),
                1,
                std::ptr::null(),
            )
        },
        0
    );
    unsafe { unbox_router(r) };
}

#[test]
fn set_local_address_rejects_bad_length_without_ub() {
    let r = lr_router_new();
    let bytes = [1u8, 2, 3]; // 3 bytes: neither 4 (v4) nor 16 (v6)
                             // Must fail with -3 before any slice of length 3 is constructed.
    assert_eq!(
        unsafe { lr_router_set_local_address(r, 0, 1, bytes.as_ptr(), 3) },
        -3
    );
    // Same for an unknown address family.
    assert_eq!(
        unsafe { lr_router_set_local_address(r, 0, 7, bytes.as_ptr(), 4) },
        -3
    );
    // A valid length reaches the router, which rejects the unknown
    // session handle with -2.
    assert_eq!(
        unsafe { lr_router_set_local_address(r, 0, 1, bytes.as_ptr(), 4) },
        -2
    );
    unsafe { unbox_router(r) };
}

#[test]
fn tuple_count_overflow_is_rejected_before_from_raw_parts() {
    let r = lr_router_new();
    let buf = [0u8; 8];
    // usize::MAX * 5 and usize::MAX * 4 would wrap; both must be
    // rejected before any slice is built.
    assert_eq!(
        unsafe { lr_router_set_extended_next_hop(r, 0, buf.as_ptr(), usize::MAX) },
        -3
    );
    assert_eq!(
        unsafe { lr_router_set_mp_families(r, 0, buf.as_ptr(), usize::MAX) },
        -3
    );
    assert!(last_error().contains("too large"), "{}", last_error());
    unsafe { unbox_router(r) };
}

#[test]
fn label_stack_depth_is_capped() {
    let r = lr_router_new();
    let v4 = [10u8, 0, 0, 1];
    let labels = [0u32; MAX_LABEL_STACK_DEPTH + 1];
    assert_eq!(
        unsafe {
            lr_router_originate_labeled_v4(
                r,
                v4.as_ptr(),
                24,
                labels.as_ptr(),
                labels.len(),
                std::ptr::null(),
            )
        },
        -3
    );
    assert!(last_error().contains("label stack"), "{}", last_error());
    unsafe { unbox_router(r) };
}

/// W2.1/BIRD: with the default `default_ipv4_unicast` on and no explicit
/// families, the OPEN must still advertise the IPv4-unicast MP-BGP
/// capability (BIRD 2 refuses sessions whose required capability is
/// missing).
#[test]
fn add_bgp_session_ext_advertises_ipv4_unicast_mp_by_default() {
    let r = lr_router_new();
    let mut h = 0u64;
    assert_eq!(
        unsafe {
            lr_router_add_bgp_session_ext(
                r,
                64512,
                64513,
                0x0a00_0001,
                90,
                30,
                1,
                1,
                120,
                0,
                0,
                0,
                &mut h,
            )
        },
        0
    );
    assert_ne!(h, 0);
    assert_eq!(lr_router_start_session(r, h), 0);
    let open = drain_all(r, h);
    // RFC 4760 multiprotocol capability for (AFI=1, SAFI=1):
    // cap-code 1, cap-len 4, value 00 01 00 01.
    let mp_v4: &[u8] = &[0x01, 0x04, 0x00, 0x01, 0x00, 0x01];
    assert!(
        open.windows(6).any(|w| w == mp_v4),
        "OPEN should advertise the IPv4-unicast MP capability, got {open:?}"
    );
    unsafe { unbox_router(r) };
}

/// The FRR `no bgp default ipv4-unicast` posture: with the default
/// flipped off and no explicit families, the OPEN must NOT advertise
/// the IPv4-unicast MP capability.
#[test]
fn add_bgp_session_ext_omits_ipv4_unicast_mp_when_disabled() {
    let r = lr_router_new();
    let mut h = 0u64;
    assert_eq!(
        unsafe {
            lr_router_add_bgp_session_ext(
                r,
                64512,
                64513,
                0x0a00_0002,
                90,
                30,
                1,
                1,
                120,
                0,
                0,
                0,
                &mut h,
            )
        },
        0
    );
    // Flip the default off and clear the family list (the embedder's
    // equivalent of FRR `no bgp default ipv4-unicast` with no
    // `neighbor X address-family`).
    assert_eq!(lr_router_set_default_ipv4_unicast(r, h, 0), 0);
    assert_eq!(
        unsafe { lr_router_set_mp_families(r, h, std::ptr::null(), 0) },
        0
    );
    assert_eq!(lr_router_start_session(r, h), 0);
    let open = drain_all(r, h);
    let mp_v4: &[u8] = &[0x01, 0x04, 0x00, 0x01, 0x00, 0x01];
    assert!(
        !open.windows(6).any(|w| w == mp_v4),
        "OPEN must not advertise the IPv4-unicast MP capability, got {open:?}"
    );
    unsafe { unbox_router(r) };
}

/// Regression: `lr_router_add_roa_entry` previously validated the
/// caller-supplied ROA entry (fail-closed on malformed input) and
/// then discarded the data with `let _ = (_router, entry); 0` - a
/// silent-success fake-impl. The entry never landed on the router's
/// ROA table. Verify the entry now actually reaches the table by
/// re-locking the router and consulting the live `RoaStore`.
#[test]
fn add_roa_entry_installs_into_router_roa_store() {
    use lr_router::DefaultRouter;
    let r = lr_router_new();
    let prefix_v4 = [203u8, 0, 113, 0];
    // Insert (203.0.113.0/24, max_length=24, ASN=65001) - exact-prefix
    // authorization, the canonical ROA shape.
    assert_eq!(
        unsafe { lr_router_add_roa_entry(r, prefix_v4.as_ptr(), std::ptr::null(), 24, 24, 65001,) },
        0
    );
    // Walk back into the boxed DefaultRouter and read the live ROA
    // snapshot. The store starts empty, so a non-empty snapshot means
    // the entry landed.
    unsafe {
        let boxed: &std::sync::Mutex<DefaultRouter> =
            &*(r as *const std::sync::Mutex<DefaultRouter>);
        let g = boxed.lock().unwrap();
        let store = g.roa_store();
        assert_eq!(store.len(), 1, "ROA store should hold one entry after add");
        let snapshot = store.load();
        let prefix = lr_core::addr::Prefix::v4([203, 0, 113, 0], 24);
        // The route's origin AS is authorized: Valid.
        assert_eq!(
            snapshot.validate(&prefix, Some(lr_core::addr::Asn(65001))),
            lr_bgp::RoaState::Valid,
        );
        // A different origin AS under the same prefix: Invalid.
        assert_eq!(
            snapshot.validate(&prefix, Some(lr_core::addr::Asn(666))),
            lr_bgp::RoaState::Invalid,
        );
    }
    unsafe { unbox_router(r) };
}

/// Regression: `lr_router_add_roa_entry` accepted any `prefix_len`
/// and the store's trie lookup silently truncated it to the family
/// width (a v4 `prefix_len` of 200 landed as a /32 ROA) - the
/// address authorized a different prefix than the caller asked for,
/// with no error and no `config check`-style signal. The documented
/// range (include/lr_ffi.h: 0..=32 for v4, 0..=128 for v6) must be
/// enforced at the boundary, like the sibling
/// `lr_roa_store_replace_static` entry point already does.
#[test]
fn add_roa_entry_rejects_prefix_len_past_the_family_width() {
    let r = lr_router_new();
    let prefix_v4 = [203u8, 0, 113, 0];
    let prefix_v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

    // v4: 33 is one past the family width.
    assert_eq!(
        unsafe { lr_router_add_roa_entry(r, prefix_v4.as_ptr(), std::ptr::null(), 33, 0, 65001) },
        -3
    );
    // v6: 129 is one past the family width.
    assert_eq!(
        unsafe { lr_router_add_roa_entry(r, std::ptr::null(), prefix_v6.as_ptr(), 129, 0, 65001) },
        -3
    );
    // The rejected entries must not land: the store stays empty.
    unsafe {
        let boxed: &std::sync::Mutex<lr_router::DefaultRouter> =
            &*(r as *const std::sync::Mutex<lr_router::DefaultRouter>);
        let g = boxed.lock().unwrap();
        assert_eq!(
            g.roa_store().len(),
            0,
            "a rejected prefix_len must not land on the ROA store"
        );
    }

    // The family-edge lengths are the boundary and must still land.
    assert_eq!(
        unsafe { lr_router_add_roa_entry(r, prefix_v4.as_ptr(), std::ptr::null(), 32, 0, 65001) },
        0
    );
    assert_eq!(
        unsafe { lr_router_add_roa_entry(r, std::ptr::null(), prefix_v6.as_ptr(), 128, 0, 65001) },
        0
    );
    unsafe {
        let boxed: &std::sync::Mutex<lr_router::DefaultRouter> =
            &*(r as *const std::sync::Mutex<lr_router::DefaultRouter>);
        let g = boxed.lock().unwrap();
        assert_eq!(g.roa_store().len(), 2);
    }
    unsafe { unbox_router(r) };
}

/// Regression: `lr_router_set_roa_validate` previously did
/// `let _ = enable; 0` - a silent no-op that never installed the
/// RFC 6811 section 2 import hook. Verify the toggle now actually installs
/// (and removes) the hook on the live router.
#[test]
fn set_roa_validate_toggles_import_hook() {
    use lr_router::DefaultRouter;
    let r = lr_router_new();
    unsafe {
        let boxed: &std::sync::Mutex<DefaultRouter> =
            &*(r as *const std::sync::Mutex<DefaultRouter>);
        {
            let g = boxed.lock().unwrap();
            assert!(
                !g.roa_validate_enabled(),
                "ROA validation must start disabled"
            );
        }
        // Install the hook.
        assert_eq!(lr_router_set_roa_validate(r, 1), 0);
        {
            let g = boxed.lock().unwrap();
            assert!(
                g.roa_validate_enabled(),
                "ROA validation must be enabled after set_roa_validate(1)"
            );
        }
        // Remove the hook.
        assert_eq!(lr_router_set_roa_validate(r, 0), 0);
        {
            let g = boxed.lock().unwrap();
            assert!(
                !g.roa_validate_enabled(),
                "ROA validation must be disabled after set_roa_validate(0)"
            );
        }
        // Idempotent: on twice in a row installs once.
        assert_eq!(lr_router_set_roa_validate(r, 1), 0);
        assert_eq!(lr_router_set_roa_validate(r, 1), 0);
        {
            let g = boxed.lock().unwrap();
            assert!(g.roa_validate_enabled());
        }
    }
    unsafe { unbox_router(r) };
}

/// Regression for the previous fake-impl contract: passing NULL for
/// both prefix pointers must still fail closed with -3 (and a clear
/// last-error string), not silently succeed.
#[test]
fn add_roa_entry_rejects_null_prefix_pointers() {
    let r = lr_router_new();
    assert_eq!(
        unsafe { lr_router_add_roa_entry(r, std::ptr::null(), std::ptr::null(), 24, 24, 65001,) },
        -3
    );
    assert!(
        last_error().contains("both prefix_v4 and prefix_v6 are NULL"),
        "{}",
        last_error()
    );
    unsafe { unbox_router(r) };
}

/// Regression for malformed input: a `max_length` below the prefix
/// length is rejected by `RoaEntry::with_max_length` (RFC 6482 section 3).
/// The FFI surface must surface that error as -3, not silently
/// discard the entry with success.
#[test]
fn add_roa_entry_rejects_max_length_below_prefix_len() {
    let r = lr_router_new();
    let prefix_v4 = [203u8, 0, 113, 0];
    assert_eq!(
        unsafe {
            lr_router_add_roa_entry(
                r,
                prefix_v4.as_ptr(),
                std::ptr::null(),
                24,
                16, // < prefix_len - RFC 6482 invariant violation
                65001,
            )
        },
        -3
    );
    assert!(last_error().contains("max_length"), "{}", last_error());
    unsafe { unbox_router(r) };
}

/// Reader for `lr_router_set_enforce_first_as`. Mirrors
/// `DefaultRouter::enforce_first_as`: starts off (0), flips on (1)
/// after `set_enforce_first_as(1)`, flips back off (0) after
/// `set_enforce_first_as(0)`. The reader must never observe a panic
/// through this surface (returns `0` on a NULL handle).
#[test]
fn enforce_first_as_reader_round_trips() {
    let r = lr_router_new();
    // Default: off.
    assert_eq!(
        lr_router_enforce_first_as(r),
        0,
        "enforce_first_as default = 0"
    );
    // On.
    assert_eq!(lr_router_set_enforce_first_as(r, 1), 0);
    assert_eq!(lr_router_enforce_first_as(r), 1, "enforce_first_as(1) -> 1");
    // Off.
    assert_eq!(lr_router_set_enforce_first_as(r, 0), 0);
    assert_eq!(lr_router_enforce_first_as(r), 0, "enforce_first_as(0) -> 0");
    // NULL handle: reader returns 0, never panics.
    assert_eq!(lr_router_enforce_first_as(std::ptr::null_mut()), 0);
    unsafe { unbox_router(r) };
}

/// Reader for `lr_router_set_add_path_max_paths`. Mirrors
/// `DefaultRouter::add_path_max_paths`: defaults to `1` for a fresh
/// router, takes the configured value after `set_add_path_max_paths`.
#[test]
fn add_path_max_paths_reader_round_trips() {
    let r = lr_router_new();
    // The Rust API's default is 1 (single-path). The reader must
    // return that value before any setter is called.
    assert_eq!(
        lr_router_add_path_max_paths(r),
        1,
        "add_path_max_paths default = 1"
    );
    // Set 4, read back 4.
    assert_eq!(lr_router_set_add_path_max_paths(r, 4), 0);
    assert_eq!(lr_router_add_path_max_paths(r), 4, "set(4) -> 4");
    // The setter clamps values below 1 to 1.
    assert_eq!(lr_router_set_add_path_max_paths(r, 0), 0);
    assert_eq!(lr_router_add_path_max_paths(r), 1, "set(0) clamped to 1");
    // NULL handle: reader returns 0.
    assert_eq!(lr_router_add_path_max_paths(std::ptr::null_mut()), 0);
    unsafe { unbox_router(r) };
}

/// Reader for `lr_router_set_roa_validate`. Mirrors
/// `DefaultRouter::roa_validate_enabled`: starts off, flips on after
/// `set_roa_validate(1)`, flips back off after `set_roa_validate(0)`.
#[test]
fn roa_validate_enabled_reader_round_trips() {
    let r = lr_router_new();
    assert_eq!(lr_router_roa_validate_enabled(r), 0, "default off");
    assert_eq!(unsafe { lr_router_set_roa_validate(r, 1) }, 0);
    assert_eq!(
        lr_router_roa_validate_enabled(r),
        1,
        "after set_roa_validate(1) -> 1"
    );
    assert_eq!(unsafe { lr_router_set_roa_validate(r, 0) }, 0);
    assert_eq!(
        lr_router_roa_validate_enabled(r),
        0,
        "after set_roa_validate(0) -> 0"
    );
    // NULL handle: reader returns 0, never panics.
    assert_eq!(lr_router_roa_validate_enabled(std::ptr::null_mut()), 0);
    unsafe { unbox_router(r) };
}

/// FRR `neighbor X next-hop-self [force]` / BIRD `next hop self` /
/// `next hop keep`: the per-session policy setter round-trips through
/// the C ABI. Unknown handles and unknown mode values fail closed
/// with -2 and a last-error message.
#[test]
fn set_next_hop_policy_round_trips() {
    let r = lr_router_new();
    let mut h = 0u64;
    assert_eq!(
        unsafe { lr_router_add_bgp_session(r, 64512, 64513, 0x0a00_0001, 90, 30, 1, &mut h) },
        0
    );
    assert_eq!(lr_router_set_next_hop_policy(r, h, 0), 0); // Role
    assert_eq!(lr_router_set_next_hop_policy(r, h, 1), 0); // SelfAddress
    assert_eq!(lr_router_set_next_hop_policy(r, h, 2), 0); // Force
    assert_eq!(lr_router_set_next_hop_policy(r, h, 3), 0); // Preserve
                                                           // Unknown handle: -2, message set.
    assert_eq!(lr_router_set_next_hop_policy(r, 9999, 1), -2);
    assert!(last_error().contains("not found"), "got: {}", last_error());
    // Unknown mode: -2, message names the accepted values.
    assert_eq!(lr_router_set_next_hop_policy(r, h, 4), -2);
    assert!(
        last_error().contains("bad next hop policy"),
        "got: {}",
        last_error()
    );
    // NULL router: -1.
    assert_eq!(
        lr_router_set_next_hop_policy(std::ptr::null_mut(), h, 1),
        -1
    );
    unsafe { unbox_router(r) };
}
