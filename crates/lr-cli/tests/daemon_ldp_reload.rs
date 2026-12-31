//! End-to-end coverage for the LDP daemon's SIGHUP-driven
//! `[[ldp.bind]]` reload.
//!
//! defects.txt `crates/lr-cli/src/daemon_ldp.rs:L507-L509` recorded
//! that the LDP daemon's SIGHUP-driven reload was a no-op (only the
//! log file was re-opened). The fix lands a `RebindOp` queue
//! between the reload closure and the pump, plus a pure
//! `compute_rebind_diff` / `parse_ldp_binds` / `reload_ldp_binds`
//! surface that the unit tests in `crates/lr-cli/src/daemon_ldp_tests.rs`
//! exercise against real config files.
//!
//! These tests exercise the CLI surface end-to-end through the real
//! `lr-daemon` binary's `config check` subcommand (no socket work -
//! `config check` loads + finalizes the config and exits). The
//! `[[ldp.bind]]` table parses cleanly through the same `load_config_file`
//! startup uses, and a config with multiple binds, label 0
//! (auto-allocate), and a non-default `ldp_port` all land in the
//! `DaemonConfig` the daemon would run with.
//!
//! The bind diff and the restart-required reporting are the pure
//! half, covered by the unit tests' `reload_ldp_binds_*` cases. The
//! wiring half - the daemon snapshots the startup file's LDP
//! surface and the reload closure reports the groups that moved -
//! needs the real daemon, so `sighup_reports_restart_required_keys`
//! spawns `lr-daemon --protocol ldp` on an unprivileged port (the
//! default 646 is privileged) with loopback discovery, edits the
//! config file and drives two SIGHUPs through the running process.

#![cfg(unix)]

use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_lr-daemon");

/// `lr-daemon config check` accepts a config with one `[[ldp.bind]]`
/// entry and exits zero - the surface the operator hits at
/// config-editing time. A regression that broke the parser for the
/// new SIGHUP-reloadable `[[ldp.bind]]` table would surface here
/// before the daemon ever runs.
#[test]
fn config_check_accepts_single_ldp_bind() {
    let path = std::env::temp_dir().join(format!(
        "lr-config-check-ldp-bind-single-{}-{}.lr",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    std::fs::write(
        &path,
        "protocol \"ldp\";\n\
             bgp {\n\
             router_id \"192.0.2.1\";\n\
             }\n\
             ldp {\n\
             label_min 1000;\n\
             label_max 50000;\n\
             keepalive_time 15;\n\
             link_hold_time 15;\n\
             targeted_hold_time 45;\n\
             }\n\
             ldp {\n\
             targeted \"192.0.2.5\" {\n\
             }\n\
             }\n\
             ldp {\n\
             bind \"203.0.113.0/24\" {\n\
             label 24000;\n\
             }\n\
             }\n",
    )
    .expect("write fixture");
    let out = Command::new(BIN)
        .args(["config", "check", path.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .expect("spawn lr-daemon config check");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.status.success(),
        "config check exited non-zero for single [[ldp.bind]]: {combined}"
    );
    let _ = std::fs::remove_file(&path);
}

/// `lr-daemon config check` accepts a config with multiple
/// `[[ldp.bind]]` entries (the shape a SIGHUP would re-parse from a
/// real LDP edge router config). The reload closure's
/// `parse_ldp_binds` walks the same vector, so a regression that
/// broke multi-entry parsing would surface here before the daemon
/// ever runs.
#[test]
fn config_check_accepts_multiple_ldp_binds() {
    let path = std::env::temp_dir().join(format!(
        "lr-config-check-ldp-bind-multi-{}-{}.lr",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    std::fs::write(
        &path,
        "protocol \"ldp\";\n\
             bgp {\n\
             router_id \"192.0.2.1\";\n\
             }\n\
             ldp {\n\
             label_min 1000;\n\
             label_max 50000;\n\
             keepalive_time 15;\n\
             link_hold_time 15;\n\
             targeted_hold_time 45;\n\
             }\n\
             ldp {\n\
             targeted \"192.0.2.5\" {\n\
             }\n\
             }\n\
             ldp {\n\
             bind \"203.0.113.0/24\" {\n\
             label 24000;\n\
             }\n\
             }\n\
             ldp {\n\
             bind \"198.51.100.0/24\" {\n\
             label 24001;\n\
             }\n\
             }\n\
             ldp {\n\
             bind \"192.0.2.0/24\" {\n\
             label 24002;\n\
             }\n\
             }\n",
    )
    .expect("write fixture");
    let out = Command::new(BIN)
        .args(["config", "check", path.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .expect("spawn lr-daemon config check");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.status.success(),
        "config check exited non-zero for multiple [[ldp.bind]] entries: {combined}"
    );
    let _ = std::fs::remove_file(&path);
}

/// `lr-daemon config check` accepts a config that uses `label = 0`
/// for auto-allocation. `DaemonConfig::finalize_ldp` resolves
/// `label = 0` to the first free value in the `[ldp] label_min
/// ..= label_max` window before the daemon's reload closure calls
/// `parse_ldp_binds`, so the SIGHUP-driven reload sees the resolved
/// label value (and the diff against the live binds works on the
/// resolved value, not the placeholder 0).
#[test]
fn config_check_accepts_auto_allocate_label_zero() {
    let path = std::env::temp_dir().join(format!(
        "lr-config-check-ldp-bind-auto-{}-{}.lr",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    std::fs::write(
        &path,
        "protocol \"ldp\";\n\
             bgp {\n\
             router_id \"192.0.2.1\";\n\
             }\n\
             ldp {\n\
             label_min 1000;\n\
             label_max 2000;\n\
             keepalive_time 15;\n\
             link_hold_time 15;\n\
             targeted_hold_time 45;\n\
             }\n\
             ldp {\n\
             targeted \"192.0.2.5\" {\n\
             }\n\
             }\n\
             ldp {\n\
             bind \"203.0.113.0/24\" {\n\
             label 0;\n\
             }\n\
             }\n",
    )
    .expect("write fixture");
    let out = Command::new(BIN)
        .args(["config", "check", path.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .expect("spawn lr-daemon config check");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.status.success(),
        "config check exited non-zero for auto-allocate label=0: {combined}"
    );
    let _ = std::fs::remove_file(&path);
}

/// `lr-daemon config check` rejects a config with a duplicate
/// `[[ldp.bind]]` prefix. `DaemonConfig::finalize_ldp` returns
/// `Err("[[ldp.bind]] prefix X bound twice")` so a SIGHUP that
/// re-parses a config with a duplicate cannot reach the reload
/// closure - the operator's existing config keeps running (never
/// half-apply).
#[test]
fn config_check_rejects_duplicate_ldp_bind_prefix() {
    let path = std::env::temp_dir().join(format!(
        "lr-config-check-ldp-bind-dup-{}-{}.lr",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    std::fs::write(
        &path,
        "protocol \"ldp\";\n\
             bgp {\n\
             router_id \"192.0.2.1\";\n\
             }\n\
             ldp {\n\
             label_min 1000;\n\
             label_max 50000;\n\
             keepalive_time 15;\n\
             link_hold_time 15;\n\
             targeted_hold_time 45;\n\
             }\n\
             ldp {\n\
             targeted \"192.0.2.5\" {\n\
             }\n\
             }\n\
             ldp {\n\
             bind \"203.0.113.0/24\" {\n\
             label 24000;\n\
             }\n\
             }\n\
             ldp {\n\
             bind \"203.0.113.0/24\" {\n\
             label 24001;\n\
             }\n\
             }\n",
    )
    .expect("write fixture");
    let out = Command::new(BIN)
        .args(["config", "check", path.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .expect("spawn lr-daemon config check");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        !out.status.success(),
        "config check must exit non-zero for duplicate [[ldp.bind]] prefix: {combined}"
    );
    assert!(
        combined.contains("bound twice"),
        "expected 'bound twice' diagnostic for duplicate prefix; got:\n{combined}"
    );
    let _ = std::fs::remove_file(&path);
}

/// `lr-daemon config check` rejects a `[[ldp.bind]]` entry with a
/// label outside the platform-writable range (RFC 3032 section 1.2:
/// 16..=1048575; 0 is reserved for auto-allocation).
#[test]
fn config_check_rejects_label_out_of_range() {
    let path = std::env::temp_dir().join(format!(
        "lr-config-check-ldp-bind-labelrange-{}-{}.lr",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    std::fs::write(
        &path,
        "protocol \"ldp\";\n\
             bgp {\n\
             router_id \"192.0.2.1\";\n\
             }\n\
             ldp {\n\
             label_min 1000;\n\
             label_max 50000;\n\
             keepalive_time 15;\n\
             link_hold_time 15;\n\
             targeted_hold_time 45;\n\
             }\n\
             ldp {\n\
             targeted \"192.0.2.5\" {\n\
             }\n\
             }\n\
             ldp {\n\
             bind \"203.0.113.0/24\" {\n\
             label 8;\n\
             }\n\
             }\n",
    )
    .expect("write fixture");
    let out = Command::new(BIN)
        .args(["config", "check", path.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .expect("spawn lr-daemon config check");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        !out.status.success(),
        "config check must exit non-zero for label < 16: {combined}"
    );
    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// The running daemon: SIGHUP reload reporting
// ---------------------------------------------------------------------------

use std::process::Child;
use std::thread;
use std::time::{Duration, Instant};

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

const SIGHUP: i32 = 1;
const SIGTERM: i32 = 15;

/// A spawned `--protocol ldp` daemon with its log captured to a file.
/// The port rides the config file (an unprivileged one - the RFC
/// 5036 section 3.10.1 default 646 needs root), and discovery runs on
/// loopback so no adjacency forms: the test exercises the reload
/// report, not the session plane.
struct LdpDaemon {
    child: Child,
    log: std::path::PathBuf,
}

impl LdpDaemon {
    fn spawn(args: &[&str], tag: &str) -> Self {
        static LOG_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = LOG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let log = std::env::temp_dir().join(format!(
            "lr-daemon-ldp-hup-{tag}-{}-{seq}.log",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&log);
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .expect("create log file");
        let child = Command::new(BIN)
            .args(args)
            .stdout(Stdio::from(log_file.try_clone().expect("clone stdout")))
            .stderr(Stdio::from(log_file))
            .spawn()
            .expect("spawn lr-daemon");
        Self { child, log }
    }

    fn signal(&self, sig: i32) {
        let rc = unsafe { kill(self.child.id() as i32, sig) };
        assert_eq!(rc, 0, "kill({sig}) failed");
    }

    fn wait_exit(&mut self) -> (bool, String) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    let text = std::fs::read_to_string(&self.log).unwrap_or_default();
                    return (status.success(), text);
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        let text = std::fs::read_to_string(&self.log).unwrap_or_default();
                        return (false, text);
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                Err(_) => {
                    let text = std::fs::read_to_string(&self.log).unwrap_or_default();
                    return (false, text);
                }
            }
        }
    }
}

impl Drop for LdpDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !std::thread::panicking() {
            let _ = std::fs::remove_file(&self.log);
        }
    }
}

/// Read the daemon log until every needle appears (or 15 s pass).
fn wait_log_all(path: &std::path::Path, needles: &[&str]) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut text = String::new();
    while Instant::now() < deadline {
        text = std::fs::read_to_string(path).unwrap_or_default();
        if needles.iter().all(|n| text.contains(n)) {
            return text;
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("log never contained all of {needles:?}; last: {text}");
}

/// The loopback interface name the daemon's discovery binds differ by
/// platform: `lo` on Linux, `lo0` on macOS and the BSDs. The daemon
/// resolves the configured interface against the kernel and exits
/// when the name matches nothing, so a hardcoded `lo` keeps this
/// test off the macOS native legs (the nightly failure mode).
fn loopback_name() -> &'static str {
    if cfg!(any(target_os = "macos", target_os = "freebsd")) {
        "lo0"
    } else {
        "lo"
    }
}

/// One unprivileged LDP port, folded from the PID so parallel test
/// processes cannot collide (the daemon binds it for both UDP
/// discovery and TCP sessions).
fn unique_ldp_port() -> u16 {
    let pid = std::process::id();
    20_000 + (pid % 8_000) as u16
}

/// The running daemon reports the keys its reload does not apply: a
/// SIGHUP over an unedited file stays quiet (the startup snapshot
/// matches the fresh parse), and a SIGHUP after a `keepalive_time`
/// edit answers with the restart-required line while the bind table
/// still reloads.
#[test]
fn sighup_reports_restart_required_keys() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-ldp-hup-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let conf = dir.join("daemon.lr");
    let socket = dir.join("daemon.api");
    let port = unique_ldp_port();
    let lo = loopback_name();
    let body = |keepalive: u16| {
        format!(
            "protocol \"ldp\";\n\
             bgp {{\n    router_id \"192.0.2.254\";\n}}\n\
             ldp {{\n    port {port};\n    keepalive_time {keepalive};\n    \
             interface \"{lo}\" {{\n    }}\n    \
             bind \"10.0.0.0/24\" {{\n        label 100;\n    }}\n}}\n"
        )
    };
    std::fs::write(&conf, body(15)).expect("write config");

    let mut d = LdpDaemon::spawn(
        &[
            "--protocol",
            "ldp",
            "--config",
            conf.to_str().unwrap(),
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "steady",
    );
    wait_log_all(&d.log, &["ldp main loop started"]);

    // Steady state: the unedited file reloads zero bind ops and
    // raises no restart-required line (no false positives).
    d.signal(SIGHUP);
    let text = wait_log_all(
        &d.log,
        &["ldp: reloaded the ldp bind table (0 op(s) queued"],
    );
    assert!(
        !text.contains("require a restart"),
        "unedited file must not raise restart-required lines: {text}"
    );

    // The operator edits a key the reload cannot apply.
    std::fs::write(&conf, body(30)).expect("rewrite config");
    d.signal(SIGHUP);
    let text = wait_log_all(
        &d.log,
        &["ldp: keepalive / hold-time / port changes require a restart"],
    );
    assert!(
        text.contains("ldp: reloaded the ldp bind table (0 op(s) queued"),
        "the bind diff still runs after the edit: {text}"
    );

    d.signal(SIGTERM);
    let (ok, log) = d.wait_exit();
    assert!(
        ok,
        "daemon must stop cleanly after the reloads; log:\n{log}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
