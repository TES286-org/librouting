//! Unit tests for the LDP daemon's SIGHUP-driven `[[ldp.bind]]` reload.
//!
//! The diff + queue shape is pure (no engine, no sockets), so the
//! tests stay in the unit-test crate and exercise the contract
//! end-to-end through [`compute_rebind_diff`], [`parse_ldp_binds`]
//! and [`reload_ldp_binds`] without spinning up a full daemon.
//!
//! End-to-end coverage (the SIGHUP-driven apply path through the
//! pump's `drain_rebinds` and the kernel MPLS mirror) lives in the
//! `tests/daemon_ldp_reload.rs` integration test, which spawns the
//! real `lr-daemon --protocol ldp` binary against an in-process LDP
//! peer and asserts the wire-level Label Mapping / Label Withdraw
//! messages flow on SIGHUP.

use super::*;
use crate::daemon_config::DaemonConfig;
use lr_core::addr::Prefix;
use std::collections::BTreeMap;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

fn p(octets: [u8; 4], plen: u8) -> Prefix {
    Prefix::new_v4(octets, plen)
}

fn lbl(v: u32) -> GenericLabel {
    GenericLabel(v)
}

/// Two empty bind sets produce no ops.
#[test]
fn compute_rebind_diff_empty_to_empty() {
    let cur = BTreeMap::new();
    let tgt = BTreeMap::new();
    assert!(compute_rebind_diff(&cur, &tgt).is_empty());
}

/// Identical bind sets produce no ops - the steady-state SIGHUP that
/// re-parses the same config the daemon is already running.
#[test]
fn compute_rebind_diff_identical() {
    let mut cur = BTreeMap::new();
    cur.insert(p([10, 0, 0, 0], 24), lbl(100));
    cur.insert(p([10, 0, 1, 0], 24), lbl(101));
    let tgt = cur.clone();
    assert!(
        compute_rebind_diff(&cur, &tgt).is_empty(),
        "identical bind sets must produce zero ops"
    );
}

/// A new prefix advertises.
#[test]
fn compute_rebind_diff_add_prefix() {
    let cur = BTreeMap::new();
    let mut tgt = BTreeMap::new();
    tgt.insert(p([10, 0, 0, 0], 24), lbl(100));
    let ops = compute_rebind_diff(&cur, &tgt);
    assert_eq!(ops.len(), 1);
    assert_eq!(
        ops[0],
        RebindOp::Advertise {
            prefix: p([10, 0, 0, 0], 24),
            label: lbl(100)
        }
    );
}

/// A removed prefix withdraws.
#[test]
fn compute_rebind_diff_remove_prefix() {
    let mut cur = BTreeMap::new();
    cur.insert(p([10, 0, 0, 0], 24), lbl(100));
    let tgt = BTreeMap::new();
    let ops = compute_rebind_diff(&cur, &tgt);
    assert_eq!(ops.len(), 1);
    assert_eq!(
        ops[0],
        RebindOp::Withdraw {
            prefix: p([10, 0, 0, 0], 24),
            label: lbl(100)
        }
    );
}

/// A label change emits withdraw(OLD) then advertise(NEW) - RFC 5036
/// section 3.5.7 ordering: a peer that has the old label must release it
/// before installing the new one.
#[test]
fn compute_rebind_diff_label_change_emits_withdraw_then_advertise() {
    let mut cur = BTreeMap::new();
    cur.insert(p([10, 0, 0, 0], 24), lbl(100));
    let mut tgt = BTreeMap::new();
    tgt.insert(p([10, 0, 0, 0], 24), lbl(200));
    let ops = compute_rebind_diff(&cur, &tgt);
    assert_eq!(ops.len(), 2);
    assert_eq!(
        ops[0],
        RebindOp::Withdraw {
            prefix: p([10, 0, 0, 0], 24),
            label: lbl(100)
        }
    );
    assert_eq!(
        ops[1],
        RebindOp::Advertise {
            prefix: p([10, 0, 0, 0], 24),
            label: lbl(200)
        }
    );
}

/// A SIGHUP that adds, removes, and changes labels all at once
/// produces the right mix in the right order - withdraws first
/// (regardless of cause), then advertises.
#[test]
fn compute_rebind_diff_mixed_change_orders_withdraws_first() {
    let mut cur = BTreeMap::new();
    cur.insert(p([10, 0, 0, 0], 24), lbl(100)); // kept
    cur.insert(p([10, 0, 1, 0], 24), lbl(101)); // removed
    cur.insert(p([10, 0, 2, 0], 24), lbl(102)); // label-changed
    let mut tgt = BTreeMap::new();
    tgt.insert(p([10, 0, 0, 0], 24), lbl(100)); // kept
    tgt.insert(p([10, 0, 2, 0], 24), lbl(200)); // label-changed
    tgt.insert(p([10, 0, 3, 0], 24), lbl(103)); // new
    let ops = compute_rebind_diff(&cur, &tgt);
    // Two withdraws (10.0.1.0/24 removed, 10.0.2.0/24 label-changed)
    // then two advertises (10.0.2.0/24 new label, 10.0.3.0/24 new).
    assert_eq!(ops.len(), 4);
    // First two are withdraws.
    assert!(matches!(ops[0], RebindOp::Withdraw { .. }));
    assert!(matches!(ops[1], RebindOp::Withdraw { .. }));
    // Last two are advertises.
    assert!(matches!(ops[2], RebindOp::Advertise { .. }));
    assert!(matches!(ops[3], RebindOp::Advertise { .. }));
    // The withdraws are in BTreeMap key-ascending order:
    // 10.0.1.0/24 then 10.0.2.0/24.
    assert_eq!(
        ops[0],
        RebindOp::Withdraw {
            prefix: p([10, 0, 1, 0], 24),
            label: lbl(101)
        }
    );
    assert_eq!(
        ops[1],
        RebindOp::Withdraw {
            prefix: p([10, 0, 2, 0], 24),
            label: lbl(102)
        }
    );
    // The advertises are also in key-ascending order:
    // 10.0.2.0/24 (new label) then 10.0.3.0/24 (new prefix).
    assert_eq!(
        ops[2],
        RebindOp::Advertise {
            prefix: p([10, 0, 2, 0], 24),
            label: lbl(200)
        }
    );
    assert_eq!(
        ops[3],
        RebindOp::Advertise {
            prefix: p([10, 0, 3, 0], 24),
            label: lbl(103)
        }
    );
}

/// `parse_ldp_binds` rounds a `DaemonConfig` with no binds to an
/// empty map (the startup path with no `[[ldp.bind]]` table).
#[test]
fn parse_ldp_binds_empty() {
    let cfg = DaemonConfig::default();
    let binds = parse_ldp_binds(&cfg).expect("empty config has no binds");
    assert!(binds.is_empty());
}

/// `parse_ldp_binds` parses a `[[ldp.bind]]` table with explicit
/// labels into a `BTreeMap<Prefix, GenericLabel>`. The label value
/// is what the daemon advertises downstream - auto-allocation (label
/// 0) was already resolved by `finalize_ldp` before this function
/// runs, so `parse_ldp_binds` sees the resolved value.
#[test]
fn parse_ldp_binds_explicit_labels() {
    let cfg = DaemonConfig {
        ldp_binds: vec![
            crate::daemon_config::LdpBindSpec {
                prefix: Some("10.0.0.0/24".into()),
                label: 100,
            },
            crate::daemon_config::LdpBindSpec {
                prefix: Some("10.0.1.0/24".into()),
                label: 101,
            },
        ],
        ..Default::default()
    };
    let binds = parse_ldp_binds(&cfg).expect("parses");
    assert_eq!(binds.len(), 2);
    assert_eq!(binds.get(&p([10, 0, 0, 0], 24)), Some(&lbl(100)));
    assert_eq!(binds.get(&p([10, 0, 1, 0], 24)), Some(&lbl(101)));
}

/// `parse_ldp_binds` skips a `[[ldp.bind]]` entry whose `prefix` is
/// `None` (`finalize_ldp` would already have rejected it; the
/// defensive skip keeps `parse_ldp_binds` safe to call on a
/// partially-finalized config in tests).
#[test]
fn parse_ldp_binds_skips_none_prefix() {
    let cfg = DaemonConfig {
        ldp_binds: vec![
            crate::daemon_config::LdpBindSpec {
                prefix: None,
                label: 100,
            },
            crate::daemon_config::LdpBindSpec {
                prefix: Some("10.0.0.0/24".into()),
                label: 101,
            },
        ],
        ..Default::default()
    };
    let binds = parse_ldp_binds(&cfg).expect("parses");
    assert_eq!(binds.len(), 1);
    assert_eq!(binds.get(&p([10, 0, 0, 0], 24)), Some(&lbl(101)));
}

/// `parse_ldp_binds` returns Err on a malformed prefix. The error
/// message names the offending entry so the operator can grep for it
/// in the config.
#[test]
fn parse_ldp_binds_rejects_bad_prefix() {
    let cfg = DaemonConfig {
        ldp_binds: vec![crate::daemon_config::LdpBindSpec {
            prefix: Some("not a prefix".into()),
            label: 100,
        }],
        ..Default::default()
    };
    let err = parse_ldp_binds(&cfg).expect_err("malformed prefix must Err");
    assert!(
        err.contains("not a prefix"),
        "error names the offending entry: {err}"
    );
}

/// `reload_ldp_binds` with `path = None` (a daemon started without
/// The speaker identity the reload seeds its fresh parse with - the
/// values a daemon started with `--protocol ldp --router-id ...` would
/// hold. The seed keeps `finalize`'s speaker gates satisfied for
/// config files that carry only the LDP tables.
fn ldp_identity() -> LdpReloadIdentity {
    LdpReloadIdentity {
        protocol: "ldp".to_string(),
        router_id: "192.0.2.254".to_string(),
        local_as: 65001,
        ospf_version: "v2".to_string(),
        labeled_networks: Vec::new(),
        mrt_feed: None,
        mrt_feed_cap: 0,
        shutdown_mode: "immediate".into(),
        shutdown_drain_rate_per_sec: 50,
        shutdown_drain_max_wait_secs: 600,
    }
}

/// `--config`, e.g. via CLI flags) re-opens the log file and reports
/// "nothing to reload" - the queue and `current_binds` stay empty.
#[test]
fn reload_ldp_binds_no_path_no_op() {
    let pending = Arc::new(Mutex::new(Vec::<RebindOp>::new()));
    let current = Arc::new(Mutex::new(BTreeMap::new()));
    let lines = reload_ldp_binds(
        None,
        None,
        ldp_identity(),
        None,
        &pending,
        &current,
        None,
        None,
    );
    // The log file reopen line is always present (best-effort).
    assert!(
        lines
            .iter()
            .any(|l| l.contains("log file re-opened") || l.contains("log file reopen failed")),
        "reload always reports log file reopen status: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.contains("no config file in use")),
        "no-path reload reports 'no config file': {lines:?}"
    );
    assert!(pending.lock().unwrap().is_empty(), "queue untouched");
    assert!(
        current.lock().unwrap().is_empty(),
        "current_binds untouched"
    );
}

/// `reload_ldp_binds` with a path that does not exist reports the
/// read failure and keeps the queue + current_binds untouched -
/// never half-apply a SIGHUP that failed to parse.
#[test]
fn reload_ldp_binds_missing_file_keeps_state() {
    let pending = Arc::new(Mutex::new(vec![RebindOp::Advertise {
        prefix: p([10, 0, 0, 0], 24),
        label: lbl(100),
    }]));
    let mut current = BTreeMap::new();
    current.insert(p([10, 0, 0, 0], 24), lbl(100));
    let current = Arc::new(Mutex::new(current));
    let lines = reload_ldp_binds(
        Some("/nonexistent/ldp-config-that-does-not-exist.lr"),
        None,
        ldp_identity(),
        None,
        &pending,
        &current,
        None,
        None,
    );
    assert!(
        lines.iter().any(|l| l.contains("keeping current config")),
        "missing-file reload reports 'keeping current config': {lines:?}"
    );
    // The pre-existing op stays in the queue (the reload did not
    // touch it); the pre-existing bind stays in current_binds.
    assert_eq!(pending.lock().unwrap().len(), 1, "queue untouched");
    assert_eq!(current.lock().unwrap().len(), 1, "current_binds untouched");
}

/// A SIGHUP that re-parses the same config the daemon is already
/// running (the steady-state case) re-opens the log, reports zero
/// ops queued, and leaves the queue empty - a no-op SIGHUP that
/// the operator can run as a heartbeat.
#[test]
fn reload_ldp_binds_same_config_zero_ops() {
    // Write a `.lr` config file with one `ldp.bind` entry, then
    // re-parse it through the same path the daemon's reload closure
    // uses.
    let tmp = std::env::temp_dir().join(format!("lr-ldp-reload-same-{}.lr", std::process::id()));
    std::fs::write(
        &tmp,
        "ldp {\n    interface lo {\n    }\n    bind \"10.0.0.0/24\" {\n        label 100;\n    }\n}\n",
    )
    .expect("write tmp config");
    let pending = Arc::new(Mutex::new(Vec::<RebindOp>::new()));
    let mut current = BTreeMap::new();
    current.insert(p([10, 0, 0, 0], 24), lbl(100));
    let current = Arc::new(Mutex::new(current));
    let lines = reload_ldp_binds(
        tmp.to_str(),
        Some("lr"),
        ldp_identity(),
        None,
        &pending,
        &current,
        None,
        None,
    );
    let _ = std::fs::remove_file(&tmp);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("0 op(s) queued") || l.contains("0 ops queued")),
        "same-config reload reports zero ops: {lines:?}"
    );
    assert!(pending.lock().unwrap().is_empty(), "no ops queued");
}

/// A daemon whose startup never stamped a dialect name re-detects
/// the file's dialect on reload instead of being forced onto one -
/// the same contract as a startup without `--config-dialect`. This
/// path once forced the TOML dialect, which the removal turned into
/// "every unstamped SIGHUP answers with the migration error", so the
/// test pins that an unstamped `.lr` reload actually reloads.
#[test]
fn reload_ldp_binds_unstamped_dialect_detects() {
    let tmp = std::env::temp_dir().join(format!(
        "lr-ldp-reload-detect-{}-{}.lr",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(
        &tmp,
        "ldp {\n    interface lo {\n    }\n    bind \"10.0.0.0/24\" {\n        label 100;\n    }\n}\n",
    )
    .expect("write tmp config");
    let pending = Arc::new(Mutex::new(Vec::<RebindOp>::new()));
    let mut current = BTreeMap::new();
    current.insert(p([10, 0, 0, 0], 24), lbl(100));
    let current = Arc::new(Mutex::new(current));
    // `None`: no `--config-dialect` flag, no stamp from a detected
    // startup - the reload must detect the `.lr` DSL itself.
    let lines = reload_ldp_binds(
        tmp.to_str(),
        None,
        ldp_identity(),
        None,
        &pending,
        &current,
        None,
        None,
    );
    let _ = std::fs::remove_file(&tmp);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("0 op(s) queued") || l.contains("0 ops queued")),
        "unstamped reload re-detects the .lr dialect: {lines:?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("TOML configuration dialect is no longer loadable")),
        "an unstamped .lr reload must not hit the TOML migration error: {lines:?}"
    );
    assert!(pending.lock().unwrap().is_empty(), "no ops queued");
}

/// A SIGHUP re-applies the `[[static.route]]` table the daemon
/// installed at startup - added routes install, removed ones
/// withdraw - and reports the `[shutdown]` block it cannot apply,
/// the same receipts the shared reload path gives the BGP and Babel
/// daemons.
#[test]
fn reload_ldp_binds_reapplies_statics_and_reports_shutdown() {
    let tmp = std::env::temp_dir().join(format!("lr-ldp-reload-statics-{}.lr", std::process::id()));
    std::fs::write(
        &tmp,
        "ldp {\n    interface lo {\n    }\n    bind \"10.0.0.0/24\" {\n        label 100;\n    }\n}\n\
         static {\n    route \"10.9.0.0/24\" {\n        next_hop \"192.0.2.9\";\n    }\n}\n\
         shutdown {\n    mode \"drain\";\n    drain_rate_per_sec 75;\n}\n",
    )
    .expect("write tmp config");
    let pending = Arc::new(Mutex::new(Vec::<RebindOp>::new()));
    let current = Arc::new(Mutex::new(BTreeMap::new()));
    // The startup state: one static route the fresh table drops, an
    // empty bind set matching the file, and the default shutdown
    // posture (immediate, 50/s).
    let router = Arc::new(RwLock::new(lr_router::DefaultRouter::new()));
    router.write().unwrap().install_static(
        p([10, 8, 0, 0], 24),
        lr_core::nlri::NlriFamily::IPV4_UNICAST,
        None,
        0,
        None,
    );
    let shutdown_base = crate::daemon_static_surface::ShutdownSurface {
        mode: "immediate".into(),
        drain_rate: 50,
        max_wait: 600,
    };
    let lines = reload_ldp_binds(
        tmp.to_str(),
        Some("lr"),
        ldp_identity(),
        None,
        &pending,
        &current,
        Some(&router),
        Some(&shutdown_base),
    );
    let _ = std::fs::remove_file(&tmp);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("static 10.8.0.0/24 withdrawn")),
        "the dropped static is withdrawn: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("static 10.9.0.0/24 installed")),
        "the added static is installed: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("shutdown mode immediate -> drain")
                && l.contains("drain-rate 50/s -> 75/s")
                && l.contains("restart required to apply")),
        "the moved shutdown keys carry the receipt: {lines:?}"
    );
    let r = router.read().unwrap();
    let kept = lr_core::rib::RouteKey::new(
        p([10, 9, 0, 0], 24),
        lr_core::nlri::NlriFamily::IPV4_UNICAST,
    );
    let gone = lr_core::rib::RouteKey::new(
        p([10, 8, 0, 0], 24),
        lr_core::nlri::NlriFamily::IPV4_UNICAST,
    );
    assert!(
        r.static_routes().contains_key(&kept),
        "the new static lives in the Loc-RIB"
    );
    assert!(
        !r.static_routes().contains_key(&gone),
        "the dropped static left the Loc-RIB"
    );
}

/// A SIGHUP that adds a new `ldp.bind` entry to the running
/// config pushes exactly one `Advertise` op onto the queue and
/// updates `current_binds` to the new target.
#[test]
fn reload_ldp_binds_adds_new_bind() {
    let tmp = std::env::temp_dir().join(format!("lr-ldp-reload-add-{}.lr", std::process::id()));
    std::fs::write(
        &tmp,
        "ldp {\n    interface lo {\n    }\n    bind \"10.0.0.0/24\" {\n        label 100;\n    }\n\
         bind \"10.0.1.0/24\" {\n        label 101;\n    }\n}\n",
    )
    .expect("write tmp config");
    let pending = Arc::new(Mutex::new(Vec::<RebindOp>::new()));
    let mut current = BTreeMap::new();
    current.insert(p([10, 0, 0, 0], 24), lbl(100));
    let current = Arc::new(Mutex::new(current));
    let lines = reload_ldp_binds(
        tmp.to_str(),
        Some("lr"),
        ldp_identity(),
        None,
        &pending,
        &current,
        None,
        None,
    );
    let _ = std::fs::remove_file(&tmp);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("1 op(s) queued") || l.contains("1 ops queued")),
        "reload-with-one-add reports 1 op queued: {lines:?}"
    );
    let ops = pending.lock().unwrap().clone();
    assert_eq!(ops.len(), 1);
    assert_eq!(
        ops[0],
        RebindOp::Advertise {
            prefix: p([10, 0, 1, 0], 24),
            label: lbl(101)
        }
    );
    // `current_binds` is updated to the new target.
    let live = current.lock().unwrap();
    assert_eq!(live.len(), 2, "current_binds reflects the new target");
    assert_eq!(live.get(&p([10, 0, 1, 0], 24)), Some(&lbl(101)));
}

/// A SIGHUP that changes a label for an existing `ldp.bind` and
/// removes another pushes a withdraw+advertise pair for the
/// label-changed one and a withdraw for the removed one - withdraws
/// first, then advertises.
#[test]
fn reload_ldp_binds_label_change_and_remove() {
    let tmp = std::env::temp_dir().join(format!("lr-ldp-reload-mix-{}.lr", std::process::id()));
    std::fs::write(
        &tmp,
        "ldp {\n    interface lo {\n    }\n    bind \"10.0.0.0/24\" {\n        label 200;\n    }\n}\n",
    )
    .expect("write tmp config");
    let pending = Arc::new(Mutex::new(Vec::<RebindOp>::new()));
    let mut current = BTreeMap::new();
    current.insert(p([10, 0, 0, 0], 24), lbl(100));
    current.insert(p([10, 0, 1, 0], 24), lbl(101));
    let current = Arc::new(Mutex::new(current));
    let lines = reload_ldp_binds(
        tmp.to_str(),
        Some("lr"),
        ldp_identity(),
        None,
        &pending,
        &current,
        None,
        None,
    );
    let _ = std::fs::remove_file(&tmp);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("3 op(s) queued") || l.contains("3 ops queued")),
        "reload-with-label-change-and-remove reports 3 ops queued: {lines:?}"
    );
    let ops = pending.lock().unwrap().clone();
    assert_eq!(ops.len(), 3);
    // Withdraws first: 10.0.0.0/24 (label 100, label-change case)
    // then 10.0.1.0/24 (label 101, removed).
    assert!(matches!(ops[0], RebindOp::Withdraw { .. }));
    assert!(matches!(ops[1], RebindOp::Withdraw { .. }));
    // Advertise last: 10.0.0.0/24 with new label 200.
    assert!(matches!(ops[2], RebindOp::Advertise { .. }));
    assert_eq!(
        ops[0],
        RebindOp::Withdraw {
            prefix: p([10, 0, 0, 0], 24),
            label: lbl(100)
        }
    );
    assert_eq!(
        ops[1],
        RebindOp::Withdraw {
            prefix: p([10, 0, 1, 0], 24),
            label: lbl(101)
        }
    );
    assert_eq!(
        ops[2],
        RebindOp::Advertise {
            prefix: p([10, 0, 0, 0], 24),
            label: lbl(200)
        }
    );
}

// ---------------------------------------------------------------------------
// Restart-required reporting for the keys the bind reload does not apply
// ---------------------------------------------------------------------------

/// One config body the reload can parse: an interface, a targeted peer
/// and a bind, so the file carries every discovery-scope and bind
/// shape the reporting diffs.
const REPORTABLE_BODY: &str = "ldp {\n    interface lo {\n    }\n    \
     targeted \"192.0.2.5\" {\n    }\n    bind \"10.0.0.0/24\" {\n        label 100;\n    }\n\
     }\n";

/// A SIGHUP over an unedited file reports no restart-required lines:
/// the startup snapshot came from the same file-only parse, so the
/// steady-state reload stays quiet (no false positives).
#[test]
fn reload_ldp_binds_unchanged_file_has_no_restart_lines() {
    let tmp = std::env::temp_dir().join(format!(
        "lr-ldp-reload-quiet-{}-{}.lr",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(&tmp, REPORTABLE_BODY).expect("write tmp config");
    let identity = ldp_identity();
    let surface = ldp_static_surface_of_file(tmp.to_str().unwrap(), Some("lr"), &identity);
    assert!(surface.is_some(), "startup snapshot parses the same file");
    let pending = Arc::new(Mutex::new(Vec::<RebindOp>::new()));
    let mut current = BTreeMap::new();
    current.insert(p([10, 0, 0, 0], 24), lbl(100));
    let current = Arc::new(Mutex::new(current));
    let lines = reload_ldp_binds(
        tmp.to_str(),
        Some("lr"),
        identity,
        surface.as_ref(),
        &pending,
        &current,
        None,
        None,
    );
    let _ = std::fs::remove_file(&tmp);
    assert!(
        lines.iter().any(|l| l.contains("0 op(s) queued")),
        "steady-state reload still reports the bind table: {lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("require a restart")),
        "an unedited file must not raise restart-required lines: {lines:?}"
    );
}

/// A SIGHUP whose file edits keys outside the bind table reports one
/// line per moved group - timers, loop detection, label space and
/// discovery scope - while the bind diff still queues its own ops.
#[test]
fn reload_ldp_binds_reports_restart_required_groups() {
    let tmp = std::env::temp_dir().join(format!(
        "lr-ldp-reload-report-{}-{}.lr",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(&tmp, REPORTABLE_BODY).expect("write tmp config");
    let identity = ldp_identity();
    let surface = ldp_static_surface_of_file(tmp.to_str().unwrap(), Some("lr"), &identity);
    assert!(surface.is_some(), "startup snapshot parses the same file");
    // The operator edits the file: new keepalive, tighter loop
    // limits, a higher label floor, the interface dropped and a
    // different targeted peer.
    std::fs::write(
        &tmp,
        "ldp {\n    keepalive_time 30s;\n    loop_hop_count_limit 20;\n    \
         loop_path_vector_limit 20;\n    label_min 100;\n    \
         targeted \"192.0.2.6\" {\n    }\n    \
         bind \"10.0.0.0/24\" {\n        label 100;\n    }\n}\n",
    )
    .expect("rewrite tmp config");
    let pending = Arc::new(Mutex::new(Vec::<RebindOp>::new()));
    let mut current = BTreeMap::new();
    current.insert(p([10, 0, 0, 0], 24), lbl(100));
    let current = Arc::new(Mutex::new(current));
    let lines = reload_ldp_binds(
        tmp.to_str(),
        Some("lr"),
        identity,
        surface.as_ref(),
        &pending,
        &current,
        None,
        None,
    );
    let _ = std::fs::remove_file(&tmp);
    for needle in [
        "keepalive / hold-time / port changes require a restart",
        "loop-detection changes require a restart",
        "label-space changes require a restart",
        "discovery-scope changes require a restart",
    ] {
        assert!(
            lines.iter().any(|l| l.contains(needle)),
            "moved group reported ({needle}): {lines:?}"
        );
    }
    // Groups the file left alone stay quiet.
    assert!(
        !lines.iter().any(|l| l.contains("graceful-restart")),
        "unchanged graceful-restart group not reported: {lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("transport-address")),
        "unchanged transport group not reported: {lines:?}"
    );
    // The bind table still reloads (zero ops - same bind).
    assert!(
        lines.iter().any(|l| l.contains("0 op(s) queued")),
        "the bind diff still runs: {lines:?}"
    );
}

/// A SIGHUP that edits the session password reports it as
/// restart-required: the key rides the armed listener and every dial,
/// and an in-place change would leave established sessions signed with
/// the old key while new dials use the new one.
#[test]
fn reload_ldp_binds_reports_md5_key_as_restart_required() {
    let tmp = std::env::temp_dir().join(format!(
        "lr-ldp-reload-md5-{}-{}.lr",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::write(
        &tmp,
        "ldp {\n    interface lo {\n    }\n    md5_key \"alpha\";\n}\n",
    )
    .expect("write tmp config");
    let identity = ldp_identity();
    let surface = ldp_static_surface_of_file(tmp.to_str().unwrap(), Some("lr"), &identity);
    assert!(surface.is_some(), "startup snapshot parses the same file");
    // The operator rotates the password in the file.
    std::fs::write(
        &tmp,
        "ldp {\n    interface lo {\n    }\n    md5_key \"new-alpha\";\n}\n",
    )
    .expect("edit tmp config");
    let pending = Arc::new(Mutex::new(Vec::<RebindOp>::new()));
    let current = Arc::new(Mutex::new(BTreeMap::new()));
    let lines = reload_ldp_binds(
        tmp.to_str(),
        Some("lr"),
        identity,
        surface.as_ref(),
        &pending,
        &current,
        None,
        None,
    );
    let _ = std::fs::remove_file(&tmp);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("session-auth change requires a restart (md5_key)")),
        "password rotation reported: {lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("transport-address")),
        "an unrelated group must not fire: {lines:?}"
    );
}

/// A file that changes the router-id reports the speaker identity as
/// restart-required. The `.lr` DSL carries the id on the `bgp`
/// block's `router_id` key (the speaker-wide field every protocol
/// reads), with an LDP discovery source so `finalize` accepts the
/// parse.
#[test]
fn reload_ldp_binds_router_id_change_requires_restart() {
    let tmp = std::env::temp_dir().join(format!(
        "lr-ldp-reload-rid-{}-{}.lr",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let identity = ldp_identity();
    std::fs::write(
        &tmp,
        format!(
            "protocol ldp;\nbgp {{\n    router_id {};\n}}\nldp {{\n    \
             interface lo {{\n    }}\n}}\n",
            identity.router_id
        ),
    )
    .expect("write tmp config");
    let surface = ldp_static_surface_of_file(tmp.to_str().unwrap(), Some("lr"), &identity);
    assert!(surface.is_some(), "startup snapshot parses the same file");
    // The operator edits the id in the file.
    std::fs::write(
        &tmp,
        "protocol ldp;\nbgp {\n    router_id 192.0.2.99;\n}\nldp {\n    \
         interface lo {\n    }\n}\n",
    )
    .expect("rewrite tmp config");
    let pending = Arc::new(Mutex::new(Vec::<RebindOp>::new()));
    let current = Arc::new(Mutex::new(BTreeMap::new()));
    let lines = reload_ldp_binds(
        tmp.to_str(),
        Some("lr"),
        identity,
        surface.as_ref(),
        &pending,
        &current,
        None,
        None,
    );
    let _ = std::fs::remove_file(&tmp);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("router-id change requires a restart")),
        "a changed id is reported, not silently ignored: {lines:?}"
    );
}

// ---------------------------------------------------------------------------
// Session transport: a partial write parks the tail instead of tearing a PDU
// ---------------------------------------------------------------------------

/// A loopback connection whose daemon end is non-blocking.
fn loopback_pair() -> (TcpStream, Conn) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("loopback addr");
    let peer = TcpStream::connect(addr).expect("connect loopback");
    let (stream, _) = listener.accept().expect("accept loopback");
    stream
        .set_nonblocking(true)
        .expect("non-blocking daemon end");
    (peer, Conn::new(stream))
}

/// A sink that accepts `budget` bytes and then reports `WouldBlock`,
/// modelling a full send buffer. A real socket is a poor fixture for
/// this: the kernel's loopback path absorbs far more than `SO_SNDBUF`
/// suggests, so the write never reports the would-block point the
/// queue must survive.
struct FullBuffer {
    budget: usize,
    accepted: usize,
    out: Vec<u8>,
}

impl std::io::Write for FullBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.accepted == self.budget {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        let n = buf.len().min(self.budget - self.accepted);
        self.out.extend_from_slice(&buf[..n]);
        self.accepted += n;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A sink that reports a zero-byte write forever.
struct Stalled;

impl std::io::Write for Stalled {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Ok(0)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A payload shaped like the byte stream of several PDUs.
fn stream_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Read exactly `want` bytes from `peer` on its own thread, so the
/// sender's queue drains while the test flushes.
fn read_exactly(mut peer: TcpStream, want: usize) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        peer.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        let mut got = Vec::with_capacity(want);
        let mut buf = [0u8; 16 * 1024];
        while got.len() < want {
            match peer.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        got
    })
}

/// The contract the pre-fix path broke: when the send buffer fills
/// mid-payload, the unsent tail stays queued instead of being
/// discarded, and resuming the flush reproduces the exact byte stream
/// the engine produced - no gap, no duplicated prefix (RFC 5036 section 1.2:
/// the PDU framing has no resynchronisation point, so a torn PDU costs
/// the session).
#[test]
fn flush_parks_at_the_would_block_point_and_resumes_from_there() {
    let payload = stream_bytes(1000);
    let mut conn = Conn::new(FullBuffer {
        budget: 400,
        accepted: 0,
        out: Vec::new(),
    });
    conn.enqueue(&payload);
    assert!(
        !conn.flush().expect("a full buffer is not an error"),
        "the send buffer filled mid-payload"
    );
    assert_eq!(conn.queued(), 600, "the unsent tail stays queued");
    assert_eq!(
        conn.stream.out,
        payload[..400],
        "the bytes the buffer took are the payload prefix"
    );
    // The peer reads: the buffer accepts everything the queue holds.
    conn.stream.budget = usize::MAX;
    assert!(conn.flush().expect("the resumed flush drains"));
    assert_eq!(conn.queued(), 0);
    assert_eq!(
        conn.stream.out, payload,
        "the peer's byte stream is exactly the engine's output"
    );
}

/// A zero-byte write on a non-blocking socket is a stall, not progress:
/// the queue stays parked instead of spinning the pump.
#[test]
fn flush_parks_on_a_zero_byte_write() {
    let mut conn = Conn::new(Stalled);
    conn.enqueue(b"a PDU");
    assert!(!conn.flush().expect("a zero-byte write is not an error"));
    assert_eq!(conn.queued(), 5);
}

/// A hard write error surfaces so the pump can drop the connection and
/// tell the engine, instead of the pre-fix `let _ =` swallowing it.
#[test]
fn flush_surfaces_a_hard_error() {
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut conn = Conn::new(Broken);
    conn.enqueue(b"a PDU");
    assert!(
        conn.flush().is_err(),
        "the transport failure is reported to the caller"
    );
}

/// `enqueue` compacts the already-written prefix, so a long sequence of
/// partial flushes cannot grow the buffer without bound.
#[test]
fn enqueue_compacts_the_drained_prefix() {
    let mut conn = Conn::new(FullBuffer {
        budget: 0,
        accepted: 0,
        out: Vec::new(),
    });
    conn.pending = stream_bytes(64);
    conn.off = 48;
    conn.enqueue(&stream_bytes(8));
    assert_eq!(conn.off, 0, "offset reset by compaction");
    assert_eq!(conn.pending.len(), 16 + 8);
    assert_eq!(conn.queued(), 16 + 8);
}

/// A real socket: every queued byte reaches a reading peer through the
/// blocking drain the shutdown path uses after switching the socket
/// back to blocking with a bounded write timeout.
#[test]
fn flush_blocking_delivers_the_parked_queue() {
    let (peer, mut conn) = loopback_pair();
    let payload = stream_bytes(256 * 1024);
    conn.enqueue(&payload);
    let reader = read_exactly(peer, payload.len());
    conn.stream
        .set_nonblocking(false)
        .expect("switch to blocking");
    conn.stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("write timeout");
    conn.flush_blocking().expect("the blocking flush drained");
    assert_eq!(conn.queued(), 0);
    assert_eq!(reader.join().expect("reader thread"), payload);
}

/// The drainer's final flush: a poll-registered `Conn<MioTcpStream>`
/// with parked bytes, handed to [`final_flush_blocking`] (the free
/// function the drainer thread runs), delivers every queued byte to a
/// reading peer - the same delivery contract the inline flush kept,
/// on the thread the event loop no longer waits on.
#[test]
fn final_flush_blocking_delivers_the_parked_queue() {
    let (peer, conn) = loopback_pair();
    let Conn {
        stream,
        pending,
        off,
    } = conn;
    let mut conn = Conn {
        stream: MioTcpStream::from_std(stream),
        pending,
        off,
    };
    let payload = stream_bytes(256 * 1024);
    conn.enqueue(&payload);
    let reader = read_exactly(peer, payload.len());
    final_flush_blocking(conn);
    assert_eq!(reader.join().expect("reader thread"), payload);
}

/// A hard write error is observable rather than folded into a silent
/// `let _`, so the pump can drop the connection and tell the engine.
#[test]
fn flush_blocking_reports_a_closed_peer() {
    let (peer, mut conn) = loopback_pair();
    drop(peer);
    conn.enqueue(b"final Notification bytes");
    conn.stream
        .set_nonblocking(false)
        .expect("switch to blocking");
    conn.stream
        .set_write_timeout(Some(Duration::from_millis(200)))
        .expect("write timeout");
    // The first write after the peer's close may still be accepted by
    // the kernel, so the loop writes until the failure surfaces.
    let mut failed = false;
    for _ in 0..8 {
        if conn.flush_blocking().is_err() {
            failed = true;
            break;
        }
        conn.enqueue(&stream_bytes(64 * 1024));
    }
    assert!(failed, "the closed peer surfaces as a write error");
}

/// Graceful shutdown must delete transit swaps, not only the head and
/// tail halves of the mirror: a swap left behind survives a restart and
/// keeps forwarding labelled traffic toward a stale next hop.
#[cfg(target_os = "linux")]
#[test]
fn mirror_teardown_covers_swaps_heads_and_tails() {
    let mut swaps = HashMap::new();
    swaps.insert(p([192, 0, 2, 0], 24), (lbl(17), IpAddr::V4([10, 99, 2, 3])));
    let mut heads = HashMap::new();
    heads.insert(
        p([198, 51, 100, 0], 24),
        (lbl(20000), IpAddr::V4([10, 99, 1, 2])),
    );
    let mut tails = HashMap::new();
    tails.insert(p([203, 0, 113, 0], 24), lbl(24000));

    let (s, h, t) = mirror_teardown_order(&swaps, &heads, &tails);
    assert_eq!(s, vec![p([192, 0, 2, 0], 24)]);
    assert_eq!(h, vec![p([198, 51, 100, 0], 24)]);
    assert_eq!(t, vec![p([203, 0, 113, 0], 24)]);
}

/// RFC 7552 section 5.1: "LDP Link Hello packets MUST have their IPv6 Hop
/// Limit set to 255" - the GTSM posture of RFC 5082 section 3, and the same
/// rule the receive path enforces on incoming link Hellos (a
/// link-local source with a hop limit other than 255 is dropped). A
/// transmit socket that defaulted to 1 therefore made lr's own IPv6
/// link discovery unable to interoperate with itself, and with every
/// RFC 7552 receiver (FRR ldpd included).
#[test]
fn ldp_v6_multicast_hop_limit_is_255() {
    use lr_osroute::ospf_transport::InterfaceV6Addr;
    let iface = LdpInterface {
        name: "test0".to_string(),
        addrs: Vec::new(),
        last_hello_ms: 0,
        // ifindex 0 skips the multicast membership join: the socket
        // options under test do not depend on a real interface.
        ifindex: 0,
        v6_addrs: vec![InterfaceV6Addr {
            addr: std::net::Ipv6Addr::LOCALHOST,
            prefix_len: 128,
            scope_id: 0,
        }],
        last_v6_hello_ms: 0,
    };
    let (tx, rx) = bind_ldp_udp_v6(0, std::slice::from_ref(&iface)).expect("v6 bind runs");
    let Some(tx) = tx else {
        // No IPv6 on this host - the RFC 7552 transmit surface cannot
        // be exercised here.
        return;
    };
    assert_eq!(
        tx.multicast_hops_v6().expect("the hop limit is readable"),
        255,
        "RFC 7552 section 5.1: a link Hello leaves with hop limit 255"
    );
    drop(rx);
}

/// A targeted Hello to an IPv6 peer egresses the IPv6 discovery socket
/// (RFC 7552 section 5.2) and actually arrives: the datagram travels
/// loopback from the picked socket to the bound receiver, so the
/// family selection is exercised end to end, not just the pick.
#[test]
fn ldp_targeted_hello_reaches_a_v6_peer() {
    use lr_osroute::ospf_transport::InterfaceV6Addr;
    let iface = LdpInterface {
        name: "test0".to_string(),
        addrs: Vec::new(),
        last_hello_ms: 0,
        // ifindex 0 skips the multicast membership join; a targeted
        // Hello is unicast and needs no interface membership.
        ifindex: 0,
        v6_addrs: vec![InterfaceV6Addr {
            addr: std::net::Ipv6Addr::LOCALHOST,
            prefix_len: 128,
            scope_id: 0,
        }],
        last_v6_hello_ms: 0,
    };
    let (v4_tx, v4_rx) = bind_ldp_udp(0, &[]).expect("v4 bind runs");
    let (v6_tx, v6_rx) = bind_ldp_udp_v6(0, std::slice::from_ref(&iface)).expect("v6 bind runs");
    let (Some(v6_tx), Some(v6_rx)) = (v6_tx, v6_rx) else {
        // No IPv6 on this host - the targeted transmit surface cannot
        // be exercised here.
        return;
    };
    let dest = std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    // The v4 socket must not be picked for a v6 destination: it would
    // answer EAFNOSUPPORT (the defect the helper closes).
    let picked = targeted_discovery_socket(&v4_tx, Some(&v6_tx), dest)
        .expect("the v6 socket is picked for a v6 destination");
    picked
        .send_to(
            b"targeted-hello",
            &std::net::SocketAddr::from((dest, v6_rx.local_addr().unwrap().port())).into(),
        )
        .expect("the targeted Hello leaves on the v6 socket");
    let mut buf = [0u8; 64];
    let (n, _) = recv_with_deadline(&v6_rx, &mut buf);
    assert_eq!(&buf[..n], b"targeted-hello");
    // A v4 destination still picks the v4 socket.
    let v4_dest = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let picked = targeted_discovery_socket(&v4_tx, Some(&v6_tx), v4_dest)
        .expect("the v4 socket is picked for a v4 destination");
    picked
        .send_to(
            b"targeted-hello-v4",
            &std::net::SocketAddr::from((v4_dest, v4_rx.local_addr().unwrap().port())).into(),
        )
        .expect("the targeted Hello leaves on the v4 socket");
    let mut buf = [0u8; 64];
    let (n, _) = recv_with_deadline(&v4_rx, &mut buf);
    assert_eq!(&buf[..n], b"targeted-hello-v4");
    // A host with no IPv6 discovery socket refuses a v6 destination
    // instead of silently dropping the datagram.
    let err = targeted_discovery_socket(&v4_tx, None, dest)
        .expect_err("a v6 destination without a v6 socket is an error");
    assert_eq!(err.kind(), std::io::ErrorKind::AddrNotAvailable);
}

/// Receive one datagram on a non-blocking socket, retrying against the
/// deadline so the test never flakes on scheduler jitter.
fn recv_with_deadline(rx: &std::net::UdpSocket, buf: &mut [u8]) -> (usize, std::net::SocketAddr) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match rx.recv_from(buf) {
            Ok(pair) => return pair,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    panic!("no datagram arrived within the deadline");
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => panic!("unexpected receive error: {e}"),
        }
    }
}

/// A quiet daemon (no engine timers, no interfaces) sleeps the full
/// cap - the event loop's wall-clock guard.
#[test]
fn ldp_poll_timeout_caps_at_one_second() {
    let t = ldp_poll_timeout(None, 5000, &[], false, 10_000);
    assert_eq!(t, Duration::from_millis(1000));
}

/// The engine's earliest timer clips the cap: the loop wakes for the
/// deadline, not for the guard.
#[test]
fn ldp_poll_timeout_wakes_for_the_engine_deadline() {
    let t = ldp_poll_timeout(Some(300), 5000, &[], false, 10_000);
    assert_eq!(t, Duration::from_millis(300));
    // A deadline that already elapsed polls again immediately.
    assert_eq!(
        ldp_poll_timeout(Some(0), 5000, &[], false, 10_000),
        Duration::from_millis(0)
    );
}

/// The per-interface link-Hello cadence is part of the deadline set:
/// whichever arm is due soonest - the v4 stamp, the v6 stamp or the
/// cap - wins, and an elapsed deadline polls again immediately.
#[test]
fn ldp_poll_timeout_tracks_the_link_hello_cadence() {
    use lr_osroute::ospf_transport::InterfaceV6Addr;
    let iface = LdpInterface {
        name: "test0".to_string(),
        addrs: Vec::new(),
        last_hello_ms: 4000,
        // A real interface index: the v6 arm only runs on interfaces
        // the daemon can originate v6 Hellos from.
        ifindex: 5,
        v6_addrs: vec![InterfaceV6Addr {
            addr: std::net::Ipv6Addr::LOCALHOST,
            prefix_len: 128,
            scope_id: 0,
        }],
        last_v6_hello_ms: 1500,
    };
    // v4-only: the next v4 Hello is due at 9000, so the one-second
    // cap (7000) wins.
    let t = ldp_poll_timeout(None, 5000, std::slice::from_ref(&iface), false, 6000);
    assert_eq!(t, Duration::from_millis(1000));
    // With v6 Hellos active, the earlier v6 stamp (1500 + 5000 = 6500)
    // wins over both.
    let t = ldp_poll_timeout(None, 5000, std::slice::from_ref(&iface), true, 6000);
    assert_eq!(t, Duration::from_millis(500));
    // A v4 cadence inside the cap clips it.
    let early = LdpInterface {
        name: "test0".to_string(),
        addrs: Vec::new(),
        last_hello_ms: 1000,
        ifindex: 0,
        v6_addrs: Vec::new(),
        last_v6_hello_ms: 0,
    };
    let t = ldp_poll_timeout(None, 1500, std::slice::from_ref(&early), false, 2000);
    assert_eq!(t, Duration::from_millis(500));
    // Every arm elapsed: due now.
    assert_eq!(
        ldp_poll_timeout(None, 5000, std::slice::from_ref(&iface), true, 12_000),
        Duration::from_millis(0)
    );
}
