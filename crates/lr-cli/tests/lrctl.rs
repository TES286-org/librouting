//! End-to-end tests for the `lrctl` operational CLI.
//!
//! Each test spawns the real `lr-daemon` binary (`CARGO_BIN_EXE_lr-daemon`)
//! on a loopback port with `--api-socket`, then runs the real `lrctl`
//! binary (`CARGO_BIN_EXE_lrctl`) as a subprocess and asserts the
//! stdout. This is the same shape `daemon_runtime.rs` uses for the
//! API-socket round-trip tests; the difference is the client side is
//! the `lrctl` binary, not a hand-rolled `UnixStream` write.
//!
//! `filter compile` is a client-side command (no daemon), so its
//! tests live in the same file but do not spawn a daemon.

#![cfg(unix)]

use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const DAEMON: &str = env!("CARGO_BIN_EXE_lr-daemon");
const LRCTL: &str = env!("CARGO_BIN_EXE_lrctl");

/// A spawned `lr-daemon` with its log file path so the test can wait
/// for the "runtime API on" marker before issuing `lrctl` commands.
struct Daemon {
    child: std::process::Child,
    log: std::path::PathBuf,
}

impl Daemon {
    fn spawn(args: &[&str], tag: &str) -> Self {
        static LOG_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = LOG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let log = std::env::temp_dir().join(format!(
            "lrctl-daemon-test-{tag}-{}-{seq}.log",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&log);
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .expect("create log file");
        let child = Command::new(DAEMON)
            .args(args)
            .stdout(Stdio::from(log_file.try_clone().expect("clone stdout")))
            .stderr(Stdio::from(log_file))
            .spawn()
            .expect("spawn lr-daemon");
        Self { child, log }
    }

    /// Block until the daemon's log contains `needle`. The deadline
    /// is generous (60 s) to tolerate tarpaulin's per-process
    /// instrumentation overhead, which can slow daemon startup
    /// well past the 15 s that was enough under plain `cargo test`.
    /// A real failure still surfaces - the deadline is bounded, and
    /// the panic message includes the full daemon log so the cause
    /// (bind failure, parse error, etc.) is visible.
    fn wait_log(&self, needle: &str, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if let Ok(text) = std::fs::read_to_string(&self.log) {
                if text.contains(needle) {
                    return;
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
        let text = std::fs::read_to_string(&self.log).unwrap_or_default();
        panic!("daemon did not report '{what}' within 60 s; log:\n{text}");
    }

    /// Block until the process exits; return (exit_ok, log_text).
    fn wait_exit(mut self) -> (bool, String) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    let log = std::fs::read_to_string(&self.log).unwrap_or_default();
                    return (status.success(), log);
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
                        panic!("daemon did not exit within 15 s; log:\n{log}");
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
        let log = std::fs::read_to_string(&self.log).unwrap_or_default();
        (false, log)
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // Belt-and-braces: a panic before `shutdown` leaves the daemon
        // running, which would hang the test harness. Kill on drop.
        let _ = self.child.kill();
        // Bounded wait: a daemon wedged in a syscall (D-state,
        // e.g. a TCP close that never returns) cannot be reaped
        // immediately even after SIGKILL - the kernel queues the
        // signal but does not deliver it until the syscall exits.
        // A blocking `wait()` here would then stall the test binary
        // indefinitely, which is the historic macOS CI hang pattern.
        // Poll `try_wait()` for up to 10 s; if the process is still
        // alive after SIGKILL + 10 s, leave the zombie for init to
        // reap when the test process exits.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        break;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
    }
}

/// Run `lrctl` with the given args; return (exit_status_ok, stdout, stderr).
fn lrctl(args: &[&str]) -> (bool, String, String) {
    let output = Command::new(LRCTL).args(args).output().expect("run lrctl");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// `lrctl status` returns the daemon's `status` reply verbatim.
#[test]
fn lrctl_status_proxies_daemon_reply() {
    let socket =
        std::env::temp_dir().join(format!("lrctl-test-status-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let d = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--listen",
            "127.0.0.1:18091",
            "--network",
            "203.0.113.0/24",
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "status",
    );
    d.wait_log("runtime API on", "api socket up");

    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "status"]);
    assert!(ok, "lrctl status failed: stderr={stderr}");
    assert!(stdout.contains("version "), "status stdout: {stdout}");
    assert!(stdout.contains("local-as 64512"), "status stdout: {stdout}");
    assert!(
        stdout.contains("router-id 10.0.0.1"),
        "status stdout: {stdout}"
    );
    // The Loc-RIB total (`rib-entries N`) is host-dependent: the
    // daemon also installs connected routes from the kernel
    // interface enumeration (`install_connected` - BIRD `protocol
    // direct` / FRR `redistribute connected` parity). A CI runner
    // with a non-loopback UP interface contributes one extra
    // `proto=direct` route. Assert the BGP-originated network is
    // present via `show routes count`'s per-protocol breakdown
    // instead of the exact total.
    let (ok_count, count_stdout, _count_stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "show",
        "routes",
        "count",
    ]);
    assert!(ok_count, "lrctl show routes count failed");
    assert!(
        count_stdout.contains("proto=bgp routes=1"),
        "show routes count must show the BGP-originated network: {count_stdout}"
    );

    // `--socket` placement after the subcommand works too.
    let (ok, stdout, _stderr) = lrctl(&["status", "--socket", socket.to_str().unwrap()]);
    assert!(ok, "lrctl status (post-flag) failed");
    assert!(stdout.contains("local-as 64512"));

    // Clean up via `lrctl shutdown` - exercises the shutdown path too.
    let (ok, stdout, _stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    assert!(ok, "lrctl shutdown failed: stderr={stderr}");
    assert!(stdout.contains("shutting down"));
    let (exit_ok, _log) = d.wait_exit();
    assert!(exit_ok, "daemon must exit 0 after lrctl shutdown");
}

/// `lrctl sessions` returns one line per configured session.
#[test]
fn lrctl_sessions_lists_configured_session() {
    let socket =
        std::env::temp_dir().join(format!("lrctl-test-sessions-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let d = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--listen",
            "127.0.0.1:18092",
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "sessions",
    );
    d.wait_log("runtime API on", "api socket up");

    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "sessions"]);
    assert!(ok, "lrctl sessions failed: stderr={stderr}");
    assert!(stdout.contains("kind=bgp"), "sessions stdout: {stdout}");
    assert!(
        stdout.contains("local-as=64512"),
        "sessions stdout: {stdout}"
    );
    assert!(
        stdout.contains("peer-as=64513"),
        "sessions stdout: {stdout}"
    );

    // `sessions list` is the alias form the D12 roadmap names.
    let (ok, stdout, _stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "sessions", "list"]);
    assert!(ok, "lrctl sessions list failed");
    assert!(stdout.contains("kind=bgp"));

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// Route queries honor the selected format with or without a prefix.
#[test]
fn lrctl_routes_show_and_filter() {
    let socket =
        std::env::temp_dir().join(format!("lrctl-test-routes-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let d = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--listen",
            "127.0.0.1:18093",
            "--network",
            "203.0.113.0/24",
            "--network",
            "203.0.113.0/25",
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "routes",
    );
    d.wait_log("runtime API on", "api socket up");

    // Full dump - both prefixes present.
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "routes", "show"]);
    assert!(ok, "lrctl routes show failed: stderr={stderr}");
    assert!(stdout.contains("203.0.113.0/24"), "routes stdout: {stdout}");
    assert!(stdout.contains("203.0.113.0/25"), "routes stdout: {stdout}");

    // Filtered - only the requested prefix.
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "routes",
        "show",
        "203.0.113.0/24",
    ]);
    assert!(ok, "lrctl routes show <prefix> failed: stderr={stderr}");
    assert!(
        stdout.contains("203.0.113.0/24"),
        "filtered stdout: {stdout}"
    );
    assert!(
        !stdout.contains("203.0.113.0/25"),
        "filtered stdout should not contain unrequested prefix: {stdout}"
    );

    // Non-existent prefix - exit 0, empty stdout, stderr note.
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "routes",
        "show",
        "10.99.99.0/24",
    ]);
    assert!(ok, "lrctl routes show <missing> should exit 0");
    assert!(stdout.is_empty(), "stdout should be empty: {stdout}");
    assert!(
        stderr.contains("no route"),
        "stderr should note absence: {stderr}"
    );

    let query = |format, command: &[&str]| {
        let mut args = vec![
            "--socket",
            socket.to_str().unwrap(),
            format,
            "--color=never",
        ];
        args.extend_from_slice(command);
        let (ok, stdout, stderr) = lrctl(&args);
        assert!(ok, "{command:?} {format}: {stderr}");
        assert!(stderr.is_empty(), "{command:?} {format}: {stderr}");
        stdout
    };

    let full = query("--format=json", &["routes", "show"]);
    assert!(full.starts_with("[{"), "{full}");
    assert!(full.contains(r#""prefix":"203.0.113.0/24""#), "{full}");
    assert!(full.contains(r#""prefix":"203.0.113.0/25""#), "{full}");

    let alias = query("--format=plain", &["show", "routes"]);
    assert!(alias.contains("203.0.113.0/24 via"), "{alias}");
    assert!(alias.contains("203.0.113.0/25 via"), "{alias}");

    let filtered = query("--format=json", &["show", "routes", "203.0.113.0/24"]);
    assert_eq!(
        filtered.trim(),
        concat!(
            r#"[{"prefix":"203.0.113.0/24","next_hop":null,"protocol":"Bgp","#,
            r#""metric":0,"path_id":0,"label":null,"origin":"igp"}]"#,
        ),
    );

    let json_pretty = query(
        "--format=json:pretty",
        &["routes", "show", "203.0.113.0/25"],
    );
    assert!(json_pretty.starts_with("[\n  {\n"), "{json_pretty}");
    assert!(
        json_pretty.contains(r#""prefix": "203.0.113.0/25""#),
        "{json_pretty}"
    );
    assert!(!json_pretty.contains("203.0.113.0/24"), "{json_pretty}");

    let pretty = query("--format=pretty", &["routes", "show", "203.0.113.0/24"]);
    assert!(pretty.contains("PREFIX"), "{pretty}");
    assert!(pretty.contains("203.0.113.0/24"), "{pretty}");
    assert!(!pretty.contains("203.0.113.0/25"), "{pretty}");

    let missing = &["show", "routes", "192.0.2.0/24"];
    assert_eq!(query("--format=json", missing).trim(), "[]");
    assert!(query("--format=pretty", missing).contains("(no routes)"));

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// The whole command may arrive as one quoted argument
/// (`lrctl "routes count"`) as well as one argument per word - the
/// shape `birdc` accepts, which scripts migrating from BIRD rely
/// on. The command argument splits on its spaces; the arguments
/// after it stay verbatim, so a hostile newline in a data argument
/// keeps its client-side rejection.
#[test]
fn lrctl_accepts_the_whole_command_as_one_argument() {
    let socket =
        std::env::temp_dir().join(format!("lrctl-test-wholecmd-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let d = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--listen",
            "127.0.0.1:18096",
            "--network",
            "203.0.113.0/24",
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "wholecmd",
    );
    d.wait_log("runtime API on", "api socket up");

    // One quoted argument, whole command with a sub-command word.
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "routes count"]);
    assert!(ok, "lrctl \"routes count\" failed: stderr={stderr}");
    assert!(stdout.contains("total "), "count stdout: {stdout}");

    // One quoted argument with a prefix argument inside it.
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "routes show 203.0.113.0/24",
    ]);
    assert!(ok, "lrctl \"routes show <prefix>\" failed: stderr={stderr}");
    assert!(stdout.contains("203.0.113.0/24"), "point stdout: {stdout}");

    // The command string may carry the verbs while a trailing
    // argument rides separately.
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "show route", "all"]);
    assert!(ok, "lrctl \"show route\" all failed: stderr={stderr}");
    assert!(stdout.contains("203.0.113.0/24"), "all stdout: {stdout}");

    // A newline inside the command string cannot ride the split into
    // a data argument: the injection attempt stays a client-side
    // rejection, never a wire command.
    let (ok, _stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "routes dump /tmp/lrctl-inject.mrt\nshutdown",
    ]);
    assert!(
        !ok,
        "a newline in the quoted command must not reach the wire"
    );
    assert!(
        stderr.contains("invalid argument"),
        "the rejection names the argument: {stderr}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl routes dump <path>` writes an MRT dump through the daemon's
/// `mrt <path>` command. Verifies the file exists and the daemon's
/// reply contains `mrt-dump`.
#[test]
fn lrctl_routes_dump_writes_mrt_file() {
    let socket = std::env::temp_dir().join(format!("lrctl-test-dump-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let dump_path =
        std::env::temp_dir().join(format!("lrctl-test-dump-{}.mrt", std::process::id()));
    let _ = std::fs::remove_file(&dump_path);

    let d = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--listen",
            "127.0.0.1:18094",
            "--network",
            "203.0.113.0/24",
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "dump",
    );
    d.wait_log("runtime API on", "api socket up");

    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "routes",
        "dump",
        dump_path.to_str().unwrap(),
    ]);
    assert!(ok, "lrctl routes dump failed: stderr={stderr}");
    assert!(stdout.contains("mrt-dump"), "dump stdout: {stdout}");
    assert!(
        dump_path.exists(),
        "MRT dump file should exist at {}",
        dump_path.display()
    );
    // The dump file should be non-empty (peer table + RIB entry).
    let meta = std::fs::metadata(&dump_path).expect("dump metadata");
    assert!(meta.len() > 0, "MRT dump file should be non-empty");

    let _ = std::fs::remove_file(&dump_path);
    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl reload` proxies the daemon's `reload` command.
#[test]
fn lrctl_reload_proxies_reload_command() {
    let socket =
        std::env::temp_dir().join(format!("lrctl-test-reload-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let d = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--listen",
            "127.0.0.1:18095",
            "--network",
            "203.0.113.0/24",
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "reload",
    );
    d.wait_log("runtime API on", "api socket up");

    let (ok, _stdout, _stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "reload"]);
    // The daemon's `reload` callback returns the apply log lines; the
    // exit code is 0 unless the transport fails. We do not assert on
    // the body because the daemon's reload output depends on whether
    // the networks list changed (here it did not, so the apply log is
    // typically empty / "no change").
    assert!(ok, "lrctl reload should succeed");

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl filter compile <body>` validates a filter DSL body
/// client-side - no daemon connection required. Positive and negative
/// cases pin the two paths.
#[test]
fn lrctl_filter_compile_validates_body() {
    // Positive: a simple accept-on-prefix filter.
    let (ok, stdout, stderr) = lrctl(&[
        "filter",
        "compile",
        "if net ~ 10.0.0.0/8 then accept; reject;",
    ]);
    assert!(ok, "valid filter should compile: stderr={stderr}");
    assert!(stdout.contains("ok"), "stdout: {stdout}");

    // Positive: a body spread across multiple args is re-joined.
    let (ok, stdout, _stderr) = lrctl(&[
        "filter",
        "compile",
        "let",
        "p",
        "=",
        "100;",
        "if",
        "bgp.local_pref",
        ">",
        "p",
        "then",
        "accept;",
        "reject;",
    ]);
    assert!(ok, "multi-arg body should compile");
    assert!(stdout.contains("ok"), "stdout: {stdout}");

    // Negative: an undeclared function call fails at parse time.
    let (ok, _stdout, stderr) = lrctl(&[
        "filter",
        "compile",
        "if typo_function(net) then accept; reject;",
    ]);
    assert!(!ok, "invalid filter should fail");
    assert!(
        stderr.contains("parse error"),
        "stderr should mention parse error: {stderr}"
    );
    // Phase 0: the diagnostic is rendered with a caret
    // snippet under the offending source line.
    assert!(
        stderr.contains("1 | if typo_function(net) then accept; reject;"),
        "stderr should show the source line: {stderr}"
    );
    assert!(stderr.contains('^'), "stderr should show a caret: {stderr}");
    assert!(
        stderr.contains("parse error at 1:4:"),
        "stderr should carry the 1-indexed position: {stderr}"
    );

    // Negative: empty body.
    let (ok, _stdout, stderr) = lrctl(&["filter", "compile", "{}"]);
    assert!(!ok, "empty body should fail");
    assert!(stderr.contains("parse error"), "stderr: {stderr}");
}

/// `lrctl help` exits 0 and lists every subcommand.
#[test]
fn lrctl_help_lists_subcommands() {
    let (ok, stdout, _stderr) = lrctl(&["help"]);
    assert!(ok);
    for needle in [
        "status",
        "sessions",
        "routes show",
        "routes dump",
        "roa list",
        "roa count",
        "reload",
        "shutdown",
        "filter compile",
        // BIRD-style `show` family.
        "show status",
        "show sessions [directions] [detail]",
        "show session <name>",
        "show routes count",
        "show memory",
        // follow-up: write-side `session` ops.
        "session <name> soft-in",
        "session <name> refresh-in",
        "sessions directions",
    ] {
        assert!(
            stdout.contains(needle),
            "help should mention {needle}: {stdout}"
        );
    }
}

/// Without `--socket`, `LRCTL_SOCKET` names the API socket - the
/// scripted-install override that keeps a long-running daemon's path
/// out of every invocation.
#[test]
fn lrctl_socket_resolves_from_the_environment() {
    let (socket, d) = spawn_show_daemon("env-socket", "18138");
    let mut cmd = Command::new(LRCTL);
    cmd.args(["status"])
        .env("LRCTL_SOCKET", socket.to_str().unwrap());
    let out = cmd.output().expect("run lrctl with LRCTL_SOCKET");
    assert!(out.status.success(), "exit: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        stdout.contains("version "),
        "status should reach the daemon through LRCTL_SOCKET: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl` with no args prints usage and exits non-zero.
#[test]
fn lrctl_no_args_prints_usage_and_fails() {
    let (ok, _stdout, _stderr) = lrctl(&[]);
    assert!(!ok, "no args should exit non-zero");
}

/// `lrctl` against a non-existent socket exits non-zero with a
/// transport error on stderr.
#[test]
fn lrctl_transport_failure_exits_nonzero() {
    let bogus = std::env::temp_dir().join(format!("lrctl-test-bogus-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&bogus);
    let (ok, _stdout, stderr) = lrctl(&["--socket", bogus.to_str().unwrap(), "status"]);
    assert!(!ok, "transport failure should exit non-zero");
    assert!(
        stderr.contains("lrctl:"),
        "stderr should mention lrctl: {stderr}"
    );
}

/// `lrctl version` prints the binary version.
#[test]
fn lrctl_version_prints_version() {
    let (ok, stdout, _stderr) = lrctl(&["version"]);
    assert!(ok);
    assert!(stdout.contains("lrctl "), "version stdout: {stdout}");
}

// ---------------------------------------------------------------------------

// BIRD-style `lrctl show ...` family.
//
// One e2e test per subcommand. Each spawns a real `lr-daemon` on a
// loopback port with `--api-socket`, then runs the real `lrctl`
// binary as a subprocess and asserts the stdout. Same shape as the
// `lrctl_status_proxies_daemon_reply` family above; kept in their own
// block so a regression in one does not mask the others.
// ---------------------------------------------------------------------------

/// Helper: spawn a daemon configured the way the `show ...` tests need
/// (one BGP session + one originated prefix). Each test passes its
/// own `port` so parallel `cargo test` execution does not collide on
/// the listen socket: two live daemons on one port mean the loser logs
/// `bind ...: Address already in use` and never reaches "runtime API
/// on", so its test burns the full 60 s wait and fails. The ranges:
///
/// - 18091..18095 - the `lrctl_status` / `routes` / `dump` / `reload`
///   family at the top of the file, with 18096 for the
///   whole-command-as-one-argument test;
/// - 18101..18118 - the `show ...` family;
/// - 18121..18124 - the ROA `list` / `count` / `bogus` / multi-write
///   family;
/// - 18131..18139 - the session soft-reconfig / refresh-in / bad-op
///   family, with 18139 for the show-sessions directions test.
///
/// Adding a test means taking an unused port from one of those ranges
/// (or starting a new one), never reusing a number a live test holds.
fn spawn_show_daemon(tag: &str, port: &str) -> (std::path::PathBuf, Daemon) {
    let socket =
        std::env::temp_dir().join(format!("lrctl-test-show-{tag}-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let listen = format!("127.0.0.1:{port}");
    let d = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--listen",
            &listen,
            "--network",
            "203.0.113.0/24",
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        tag,
    );
    d.wait_log("runtime API on", "api socket up");
    (socket, d)
}

#[test]
fn lrctl_show_status_renders_extended_summary() {
    let (socket, d) = spawn_show_daemon("status", "18101");
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "show", "status"]);
    assert!(ok, "lrctl show status failed: stderr={stderr}");
    assert!(stdout.contains("version "), "show status stdout: {stdout}");
    assert!(
        stdout.contains("local-as 64512"),
        "show status stdout: {stdout}"
    );
    assert!(
        stdout.contains("sessions 1 established 0"),
        "show status stdout: {stdout}"
    );
    // The `rib-entries N` total is host-dependent (see
    // `lrctl_status_proxies_daemon_reply`): the daemon installs
    // connected routes from the kernel interface enumeration. Assert
    // the BGP-protocol count is 1 via `show routes count` instead of
    // the exact total.
    let (ok_count, count_stdout, _count_stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "show",
        "routes",
        "count",
    ]);
    assert!(ok_count, "lrctl show routes count failed");
    assert!(
        count_stdout.contains("proto=bgp routes=1"),
        "show routes count must show the BGP-originated network: {count_stdout}"
    );
    assert!(
        stdout.contains("kind=bgp total=1 established=0"),
        "show status stdout: {stdout}"
    );
    assert!(
        stdout.contains("memory rss-bytes="),
        "show status stdout: {stdout}"
    );

    // `lrctl show` with no sub maps to `show status` (BIRD shortcut).
    let (ok, stdout, _stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "show"]);
    assert!(ok, "lrctl show (bare) failed");
    assert!(stdout.contains("sessions 1 established 0"));

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_show_sessions_extends_legacy_output() {
    let (socket, d) = spawn_show_daemon("sessions", "18102");
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "show", "sessions"]);
    assert!(ok, "lrctl show sessions failed: stderr={stderr}");
    // Legacy fields preserved.
    assert!(
        stdout.contains("kind=bgp"),
        "show sessions stdout: {stdout}"
    );
    assert!(
        stdout.contains("local-as=64512"),
        "show sessions stdout: {stdout}"
    );
    assert!(
        stdout.contains("peer-as=64513"),
        "show sessions stdout: {stdout}"
    );
    // New issue #52 fields present.
    assert!(
        stdout.contains("transitions="),
        "show sessions stdout: {stdout}"
    );
    assert!(
        stdout.contains("uptime-ms="),
        "show sessions stdout: {stdout}"
    );
    assert!(
        stdout.contains("last-error="),
        "show sessions stdout: {stdout}"
    );
    assert!(
        stdout.contains("last-keepalive-rx-ms="),
        "show sessions stdout: {stdout}"
    );

    // Detail block: multi-line, appended under the session line.
    let (ok, stdout, _stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "show",
        "sessions",
        "detail",
    ]);
    assert!(ok, "lrctl show sessions detail failed");
    assert!(
        stdout.contains("stats: established-at-ms="),
        "show sessions detail stdout: {stdout}"
    );
    assert!(
        stdout.contains("last-error: kind="),
        "show sessions detail stdout: {stdout}"
    );
    assert!(
        stdout.contains("last-keepalive-rx-ms="),
        "show sessions detail stdout: {stdout}"
    );

    // `show sessions list` is rejected - `list` belongs to the
    // legacy `sessions` command, not the new `show` family.
    let (ok, _stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "show",
        "sessions",
        "list",
    ]);
    assert!(!ok, "show sessions list should fail");
    assert!(
        stderr.contains("usage: lrctl show sessions [directions] [detail]"),
        "show sessions list stderr: {stderr}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_show_session_handle_renders_deep_dive() {
    let (socket, d) = spawn_show_daemon("session", "18103");
    let (ok, stdout, stderr) =
        lrctl(&["--socket", socket.to_str().unwrap(), "show", "session", "1"]);
    assert!(ok, "lrctl show session 1 failed: stderr={stderr}");
    assert!(stdout.contains("handle 1"), "show session stdout: {stdout}");
    assert!(stdout.contains("kind bgp"), "show session stdout: {stdout}");
    assert!(
        stdout.contains("negotiated-hold-time"),
        "show session stdout: {stdout}"
    );
    assert!(
        stdout.contains("stats: established-at-ms="),
        "show session stdout: {stdout}"
    );
    assert!(
        stdout.contains("last-keepalive-rx-ms="),
        "show session stdout: {stdout}"
    );

    // Unknown handle: the daemon returns an error line, but the
    // transport itself succeeded - `lrctl` exits 1 because the
    // daemon's reply starts with `error:`.
    let (ok, stdout, _stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "show",
        "session",
        "999",
    ]);
    assert!(!ok, "lrctl show session 999 should exit non-zero");
    assert!(
        stdout.contains("error: no session with handle 999"),
        "show session 999 stdout: {stdout}"
    );

    // The session is addressable by its name too - the spawned
    // daemon's legacy `--listen` peer carries the `(unnamed)` label,
    // and the name resolves through the same path a configured peer
    // name does.
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "show",
        "session",
        "(unnamed)",
    ]);
    assert!(ok, "lrctl show session (unnamed) failed: stderr={stderr}");
    assert!(
        stdout.contains("handle 1"),
        "show session (unnamed) stdout should resolve to handle 1: {stdout}"
    );

    // An unknown name reaches the daemon's resolver, which reports
    // the miss in the reply body.
    let (ok, stdout, _stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "show",
        "session",
        "not-a-name",
    ]);
    assert!(!ok, "unknown session name should fail");
    assert!(
        stdout.contains("error: no session with handle or name 'not-a-name'"),
        "unknown session name stdout: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `show sessions directions` - the per-direction split of the
/// neighbour view. The spawned daemon runs a single outbound-only
/// session, so the split shows the same one row, tagged with its
/// direction.
#[test]
fn lrctl_show_sessions_directions_tags_rows() {
    let (socket, d) = spawn_show_daemon("directions", "18139");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "show",
        "sessions",
        "directions",
    ]);
    assert!(ok, "lrctl show sessions directions failed: stderr={stderr}");
    // The spawned daemon's single peer is inbound-only (a listener
    // without a peer address), so the split tags it `in`.
    assert!(
        stdout.contains("direction=in"),
        "directions stdout should tag the row's side: {stdout}"
    );
    assert!(
        stdout.contains("name=(unnamed)"),
        "directions stdout should carry the name: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_show_routes_count_groups_by_protocol() {
    let (socket, d) = spawn_show_daemon("routes-count", "18104");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "show",
        "routes",
        "count",
    ]);
    assert!(ok, "lrctl show routes count failed: stderr={stderr}");
    // The `total N` line is host-dependent: the daemon also installs
    // connected routes from the kernel interface enumeration
    // (`install_connected` - BIRD `protocol direct` / FRR
    // `redistribute connected` parity). A CI runner with a non-loopback
    // UP interface contributes one extra `proto=direct` route. Assert
    // the BGP-originated network is present (`proto=bgp routes=1`) and
    // that the total is non-zero, instead of the exact total.
    assert!(
        stdout.contains("proto=bgp routes=1"),
        "show routes count must show the BGP-originated network: {stdout}"
    );
    assert!(
        stdout.contains("total ") && !stdout.contains("total 0\n"),
        "show routes count must show a non-empty total: {stdout}"
    );
    assert!(
        stdout.contains("proto="),
        "show routes count stdout: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_show_memory_renders_rss_and_vsize() {
    let (socket, d) = spawn_show_daemon("memory", "18105");
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "show", "memory"]);
    assert!(ok, "lrctl show memory failed: stderr={stderr}");
    assert!(
        stdout.contains("uptime-secs "),
        "show memory stdout: {stdout}"
    );
    assert!(
        stdout.contains("rss-bytes "),
        "show memory stdout: {stdout}"
    );
    assert!(
        stdout.contains("vsize-bytes "),
        "show memory stdout: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_show_unknown_subcommand_exits_nonzero() {
    let (socket, d) = spawn_show_daemon("unknown", "18106");
    // The client validates the sub-command locally (matches the
    // existing `routes dump`/`shutdown <bogus>` family that returns
    // exit 2 with a usage hint on stderr, without round-tripping to
    // the daemon). The daemon's own `show bogus` reply (which would
    // surface `error: unknown show sub-command 'bogus'`) is covered
    // by the api.rs unit test instead.
    let (ok, _stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "show", "bogus"]);
    assert!(!ok, "lrctl show bogus should exit non-zero");
    assert!(
        stderr.contains("error: unknown show subcommand 'bogus'"),
        "show bogus stderr: {stderr}"
    );
    assert!(
        stderr.contains("usage: lrctl show"),
        "show bogus stderr should print usage: {stderr}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl show peer-health` proxies the daemon's per-session
/// peer-health view. An unconfigured daemon (peer-health flap
/// suppression off) answers with the `rollout=off` summary line -
/// the documented client-side command used to exit 2 with "unknown
/// show subcommand" although the daemon command and the command
/// table in docs/lr-cli.md both existed.
#[test]
fn lrctl_show_peer_health_proxies_the_daemon_view() {
    let (socket, d) = spawn_show_daemon("peer-health", "18107");
    let (ok, stdout, stderr) =
        lrctl(&["--socket", socket.to_str().unwrap(), "show", "peer-health"]);
    assert!(ok, "lrctl show peer-health failed: stderr={stderr}");
    assert!(
        stdout.contains("peer-health rollout=off"),
        "show peer-health stdout: {stdout}"
    );

    // JSON still parses the key=value body.
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--json",
        "show",
        "peer-health",
    ]);
    assert!(ok, "lrctl --json show peer-health failed: stderr={stderr}");
    assert!(
        stdout.contains("\"rollout\":\"off\""),
        "show peer-health JSON carries the rollout state: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl memory` - the top-level alias of `show memory` the command
/// table documents.
#[test]
fn lrctl_memory_alias_matches_show_memory() {
    let (socket, d) = spawn_show_daemon("memory-alias", "18108");
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "memory"]);
    assert!(ok, "lrctl memory failed: stderr={stderr}");
    assert!(
        stdout.contains("rss-bytes "),
        "lrctl memory stdout: {stdout}"
    );
    assert!(
        stdout.contains("vsize-bytes "),
        "lrctl memory stdout: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// Operator tokens that reach the wire must not carry whitespace: the
/// daemon's runtime API reads commands line by line, so a newline in
/// an argument would execute a second, unsolicited command (the
/// `shutdown` here). Every rejection below must happen client-side -
/// exit 2, no round-trip - and the daemon must still answer
/// afterwards.
#[test]
fn lrctl_rejects_whitespace_tokens_before_they_reach_the_wire() {
    let (socket, d) = spawn_show_daemon("wire-token", "18109");
    let sock = socket.to_str().unwrap();

    // `routes dump $'/tmp/a\nshutdown'` used to send two commands.
    let hostile_path = "/tmp/lrctl-inject.mrt\nshutdown";
    let (ok, _stdout, stderr) = lrctl(&["--socket", sock, "routes", "dump", hostile_path]);
    assert!(!ok, "a newline in the dump path must exit non-zero");
    assert!(
        stderr.contains("invalid argument"),
        "the dump-path rejection names the argument: {stderr}"
    );

    // The session ops take the same gate.
    let hostile_target = "1\nshutdown";
    let (ok, _stdout, stderr) = lrctl(&["--socket", sock, "session", hostile_target, "soft-in"]);
    assert!(!ok, "a newline in the session target must exit non-zero");
    assert!(
        stderr.contains("invalid argument"),
        "the session-target rejection names the argument: {stderr}"
    );

    // The joined `show route` family too.
    let hostile_arg = "203.0.113.0/24\nshutdown";
    let (ok, _stdout, stderr) = lrctl(&["--socket", sock, "show", "route", hostile_arg]);
    assert!(!ok, "a newline in a show route argument must exit non-zero");
    assert!(
        stderr.contains("invalid argument"),
        "the show-route rejection names the argument: {stderr}"
    );

    // A space is rejected as well: the wire command is one
    // space-separated line, so a spaced token would split mid-argument.
    let (ok, _stdout, _stderr) = lrctl(&["--socket", sock, "routes", "dump", "/tmp/a b.mrt"]);
    assert!(!ok, "a space in the dump path must exit non-zero");

    // The daemon never received any of the smuggled commands: it
    // still answers a plain ping.
    let (ok, _stdout, stderr) = lrctl(&["--socket", sock, "ping"]);
    assert!(
        ok,
        "the daemon survived the hostile tokens: stderr={stderr}"
    );

    lrctl(&["--socket", sock, "shutdown"]);
    let _ = d.wait_exit();
}

/// A peer whose configured name carries characters that would break
/// the line-oriented reply - a newline that forges a whole reply line
/// (one starting with `error:` flips `lrctl`'s exit code) and a
/// non-ASCII glyph - reaches every output format intact:
///
/// - `plain` keeps one line per session, with the odd characters as
///   `\u{...}` escape spellings (the daemon's display escape);
/// - `pretty` shows the same spellings with no ANSI bytes (colour is
///   off under a pipe);
/// - `json` decodes the spellings back, so a JSON consumer receives
///   the raw name (the encoder applies JSON's own escaping).
#[test]
fn lrctl_sessions_survive_a_hostile_peer_name() {
    let dir = std::env::temp_dir().join(format!("lrctl-test-escape-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("daemon.lr");
    std::fs::write(
        &cfg,
        // The DSL string lexer turns `\n` into a real newline, so the
        // configured name is `edge-<newline>1-<CJK>`.
        "bgp {\nlocal_as 64512;\nrouter_id \"10.0.0.1\";\n}\n\
         peer \"edge-\\n1-\u{8fb9}\" {\nremote \"127.0.0.1:18901\";\npeer_as 64513;\n}\n",
    )
    .expect("write test config");
    let socket = dir.join("daemon.api");
    let _ = std::fs::remove_file(&socket);
    let d = Daemon::spawn(
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "escape",
    );
    d.wait_log("runtime API on", "api socket up");

    // Plain: the forged newline did not split the reply line.
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "sessions"]);
    assert!(ok, "lrctl sessions failed: stderr={stderr}");
    assert_eq!(
        stdout.lines().count(),
        1,
        "the whole reply is one line - no forged line: {stdout:?}"
    );
    assert!(
        stdout.contains("name=edge-\\u{a}1-\\u{8fb9}"),
        "the name renders as escape spellings: {stdout:?}"
    );

    // Pretty (colour off under a pipe): the spellings stay visible,
    // no ANSI bytes leak into a redirect.
    let (ok, stdout, _stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=pretty",
        "sessions",
    ]);
    assert!(ok, "lrctl --format=pretty sessions failed");
    assert!(
        stdout.contains("edge-\\u{a}1-\\u{8fb9}"),
        "the spelling stays visible in pretty: {stdout:?}"
    );
    assert!(!stdout.contains('\x1b'), "no ANSI bytes: {stdout:?}");

    // JSON: the spellings decode back to the raw string; the encoder
    // applies JSON's own escaping for the newline.
    let (ok, stdout, _stderr) =
        lrctl(&["--socket", socket.to_str().unwrap(), "--json", "sessions"]);
    assert!(ok, "lrctl --json sessions failed");
    assert!(
        stdout.contains("\"name\":\"edge-\\n1-\u{8fb9}\""),
        "the JSON value is the raw name: {stdout:?}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
    let _ = std::fs::remove_dir_all(&dir);
}

// `lrctl ping` - round-trip health check. The daemon is up; `ping`
// must exit 0 with `ok Nms` (or a JSON object under --json).
// ---------------------------------------------------------------------------
#[test]
fn lrctl_ping_returns_ok_when_daemon_is_up() {
    let (socket, d) = spawn_show_daemon("ping", "18110");
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "ping"]);
    assert!(
        ok,
        "lrctl ping should exit 0 when daemon is up: stderr={stderr}"
    );
    assert!(
        stdout.starts_with("ok "),
        "ping stdout should start with 'ok ': {stdout}"
    );
    assert!(
        stdout.ends_with("ms\n"),
        "ping stdout should end with 'ms\\n': {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_ping_json_emits_object_with_round_trip_ms() {
    let (socket, d) = spawn_show_daemon("ping-json", "18111");
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "--json", "ping"]);
    assert!(ok, "lrctl --json ping should exit 0: stderr={stderr}");
    // The JSON shape is `{"ok":true,"round_trip_ms":N}`. Parse just
    // enough to assert the keys are present.
    assert!(
        stdout.contains("\"ok\":true"),
        "ping JSON should have ok:true: {stdout}"
    );
    assert!(
        stdout.contains("\"round_trip_ms\":"),
        "ping JSON should have round_trip_ms: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_ping_fails_when_daemon_is_down() {
    // No daemon spawned - connect should fail.
    let socket =
        std::env::temp_dir().join(format!("lrctl-test-ping-down-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let (ok, stdout, _stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "ping"]);
    assert!(!ok, "lrctl ping against no daemon should exit non-zero");
    assert!(
        stdout.starts_with("fail "),
        "ping stdout against no daemon should start with 'fail ': {stdout}"
    );
}

// `lrctl neighbor` - BIRD-style alias for `sessions`/`show session`.
// ---------------------------------------------------------------------------
#[test]
fn lrctl_neighbor_lists_sessions() {
    let (socket, d) = spawn_show_daemon("neighbor", "18112");
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "neighbor"]);
    assert!(ok, "lrctl neighbor should exit 0: stderr={stderr}");
    // The alias must produce the same shape as `lrctl sessions`:
    // one line per session, starting with `#1`.
    // The spawned daemon is the legacy `--listen` shape: one
    // inbound-only peer with no name/remote/address, so the row
    // carries the `(unnamed)` label and its direction.
    assert!(
        stdout.contains("#1 name=(unnamed) direction=in kind=bgp"),
        "neighbor stdout should list session #1 with its name: {stdout}"
    );
    assert!(
        stdout.contains("local-as=64512"),
        "neighbor stdout should carry the configured local-as: {stdout}"
    );

    // `neighbor 1` is an alias for `show session 1`.
    let (ok, stdout, _stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "neighbor", "1"]);
    assert!(ok, "lrctl neighbor 1 should exit 0");
    assert!(
        stdout.contains("handle 1"),
        "neighbor 1 stdout should show handle 1: {stdout}"
    );
    assert!(
        stdout.contains("kind bgp"),
        "neighbor 1 stdout should show kind=bgp: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_neighbor_unknown_name_reports_the_resolver_error() {
    let (socket, d) = spawn_show_daemon("neighbor-bad", "18113");
    // A session target that is neither a configured name nor a live
    // handle reaches the daemon's resolver, which reports the miss in
    // the reply body - the proxy surfaces that as a non-zero exit.
    let (ok, stdout, _stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "neighbor",
        "not-a-name",
    ]);
    assert!(!ok, "lrctl neighbor <unknown name> should exit non-zero");
    assert!(
        stdout.contains("error: no session with handle or name 'not-a-name'"),
        "neighbor unknown-name stdout: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

// `lrctl routes count` - alias for `show routes count`.
// ---------------------------------------------------------------------------
#[test]
fn lrctl_routes_count_alias_matches_show_routes_count() {
    let (socket, d) = spawn_show_daemon("routes-count-alias", "18114");
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "routes", "count"]);
    assert!(ok, "lrctl routes count should exit 0: stderr={stderr}");
    // The `total N` line is host-dependent (see
    // `lrctl_show_routes_count_groups_by_protocol`): the daemon also
    // installs connected routes from the kernel interface
    // enumeration. Assert the BGP-originated network is present and
    // the total is non-zero, instead of the exact total.
    assert!(
        stdout.contains("proto=bgp routes=1"),
        "routes count must show the BGP-originated network: {stdout}"
    );
    assert!(
        stdout.contains("total ") && !stdout.contains("total 0\n"),
        "routes count must show a non-empty total: {stdout}"
    );
    assert!(
        stdout.contains("proto="),
        "routes count stdout should list per-protocol lines: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

// `lrctl --json status` / `--json sessions` / `--json show status` -
// machine-readable JSON output for the line-oriented commands.
// ---------------------------------------------------------------------------
#[test]
fn lrctl_json_status_emits_compact_object() {
    let (socket, d) = spawn_show_daemon("json-status", "18115");
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "--json", "status"]);
    assert!(ok, "lrctl --json status should exit 0: stderr={stderr}");
    // The body must be a single-line JSON object starting with `{`.
    let line = stdout.lines().next().unwrap_or("").trim();
    assert!(line.starts_with('{'), "json status stdout: {stdout}");
    assert!(line.ends_with('}'), "json status stdout: {stdout}");
    // Keys are normalised to snake_case (the daemon's `local-as`
    // becomes `local_as`).
    assert!(
        line.contains("\"local_as\":64512"),
        "json status should carry local_as as integer: {stdout}"
    );
    assert!(
        line.contains("\"peer_as\":64513"),
        "json status should carry peer_as as integer: {stdout}"
    );
    assert!(
        line.contains("\"router_id\":\"10.0.0.1\""),
        "json status should carry router_id as string: {stdout}"
    );
    assert!(
        line.contains("\"uptime_secs\":"),
        "json status should carry uptime_secs as integer: {stdout}"
    );
    assert!(
        line.contains("\"sessions\":"),
        "json status should carry sessions count: {stdout}"
    );
    assert!(
        line.contains("\"rib_entries\":"),
        "json status should carry rib_entries count: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_json_sessions_emits_array_of_objects() {
    let (socket, d) = spawn_show_daemon("json-sessions", "18116");
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "--json", "sessions"]);
    assert!(ok, "lrctl --json sessions should exit 0: stderr={stderr}");
    let line = stdout.lines().next().unwrap_or("").trim();
    assert!(
        line.starts_with('['),
        "json sessions stdout should be a JSON array: {stdout}"
    );
    assert!(line.ends_with(']'), "json sessions stdout: {stdout}");
    // The first array element is the session object with its handle.
    assert!(
        line.contains("\"handle\":\"1\""),
        "json sessions should carry the handle: {stdout}"
    );
    assert!(
        line.contains("\"kind\":\"bgp\""),
        "json sessions should carry the kind: {stdout}"
    );
    assert!(
        line.contains("\"local_as\":64512"),
        "json sessions should carry local_as as integer: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_json_show_status_includes_by_protocol_and_memory() {
    let (socket, d) = spawn_show_daemon("json-show-status", "18117");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--json",
        "show",
        "status",
    ]);
    assert!(
        ok,
        "lrctl --json show status should exit 0: stderr={stderr}"
    );
    // The JSON shape nests `by_protocol` (one entry per protocol
    // kind) and a `memory` object.
    assert!(
        stdout.contains("\"by_protocol\":["),
        "json show status should carry a by_protocol array: {stdout}"
    );
    assert!(
        stdout.contains("\"kind\":\"bgp\""),
        "json show status by_protocol should include the bgp kind: {stdout}"
    );
    assert!(
        stdout.contains("\"total\":"),
        "json show status by_protocol entry should carry a total: {stdout}"
    );
    assert!(
        stdout.contains("\"memory\":{"),
        "json show status should carry a memory object: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// The `sessions N established M` line splits into two number fields -
/// the shape `docs/bindings/lrctl-json.md` documents. The old parse
/// fell through to the `key value` arm and emitted one string
/// (`"sessions": "1 established 0"`), losing the `established` field.
#[test]
fn lrctl_json_show_status_splits_the_sessions_counters() {
    let (socket, d) = spawn_show_daemon("json-status-counters", "18119");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--json",
        "show",
        "status",
    ]);
    assert!(
        ok,
        "lrctl --json show status should exit 0: stderr={stderr}"
    );
    assert!(
        stdout.contains("\"sessions\":1"),
        "sessions must be a number field: {stdout}"
    );
    assert!(
        stdout.contains("\"established\":0"),
        "established must be its own number field: {stdout}"
    );
    assert!(
        !stdout.contains("\"sessions\":\""),
        "sessions must never degrade to a string: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// A daemon `error:` reply exits non-zero under the pretty format -
/// the same contract the plain and JSON paths keep. The default
/// format on a TTY is pretty, so without this the exit code of a
/// scripted `--format=pretty` run depended on the output format.
#[test]
fn lrctl_pretty_daemon_error_reply_exits_nonzero() {
    let (socket, d) = spawn_show_daemon("pretty-error", "18120");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=pretty",
        "show",
        "session",
        "not-a-name",
    ]);
    assert!(
        !ok,
        "pretty format must exit non-zero on a daemon error: stderr={stderr}"
    );
    assert!(
        stdout.contains("no session with handle or name 'not-a-name'"),
        "pretty error should render the daemon's reason: {stdout}"
    );
    assert!(
        !stdout.contains("handle not-a-name"),
        "the error reply must not feed the success renderer: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_json_pretty_indents_two_spaces() {
    let (socket, d) = spawn_show_daemon("json-pretty", "18118");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--json=pretty",
        "status",
    ]);
    assert!(
        ok,
        "lrctl --json=pretty status should exit 0: stderr={stderr}"
    );
    // Pretty-printed JSON contains newlines + 2-space indent; the
    // compact form does not.
    assert!(
        stdout.contains("\n  \""),
        "pretty JSON should contain newline + 2-space indent: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_json_rejects_unknown_format() {
    // `--json=bogus` should exit 2 with a usage hint - the parser
    // is strict so a typo is loud.
    let (ok, _stdout, stderr) = lrctl(&["--json=bogus", "status"]);
    assert!(!ok, "lrctl --json=bogus should exit non-zero");
    assert!(
        stderr.contains("error: --json=bogus"),
        "--json=bogus stderr should explain the bad format: {stderr}"
    );
}

// `lrctl metrics` - scrape the daemon's HTTP /metrics endpoint. The
// daemon needs to be started with `--metrics-addr ADDR` for the test
// (the default `spawn_show_daemon` helper does not configure it).
// ---------------------------------------------------------------------------
#[test]
fn lrctl_metrics_proxies_prometheus_exposition() {
    // Pick a free TCP port for the metrics endpoint.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind :0");
    let metrics_port = listener.local_addr().unwrap().port();
    drop(listener);
    std::thread::sleep(Duration::from_millis(10));

    let socket = std::env::temp_dir().join(format!(
        "lrctl-test-metrics-{}-{}.sock",
        std::process::id(),
        metrics_port,
    ));
    let _ = std::fs::remove_file(&socket);
    let listen_port = 18200u16 + (metrics_port & 0xff);
    let d = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--listen",
            &format!("127.0.0.1:{listen_port}"),
            "--network",
            "203.0.113.0/24",
            "--api-socket",
            socket.to_str().unwrap(),
            "--metrics-addr",
            &format!("127.0.0.1:{metrics_port}"),
        ],
        "metrics-cmd",
    );
    d.wait_log("metrics endpoint on", "metrics endpoint up");

    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "metrics",
        "--metrics-addr",
        &format!("127.0.0.1:{metrics_port}"),
    ]);
    assert!(ok, "lrctl metrics should exit 0: stderr={stderr}");
    // The body is the Prometheus exposition format - at minimum,
    // the lr_info gauge and the lr_uptime_seconds gauge must be
    // present.
    assert!(
        stdout.contains("# TYPE lr_info gauge"),
        "metrics stdout should carry lr_info: {stdout}"
    );
    assert!(
        stdout.contains("lr_info{"),
        "metrics stdout should carry lr_info value: {stdout}"
    );
    assert!(
        stdout.contains("# TYPE lr_uptime_seconds gauge"),
        "metrics stdout should carry lr_uptime_seconds: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

// `lrctl roa list` / `lrctl roa count` - ROADMAP "lrctl roa list"
// follow-up. The e2e tests load a `.lr` config with two `roa` blocks
// so the daemon's ROA store is populated at startup, then exercise the
// client sub-commands against the running daemon.
// ---------------------------------------------------------------------------

/// Build a minimal `.lr` config with two `roa` blocks: one
/// IPv4 exact-match and one IPv4 with `max_length`. Returns the path
/// the daemon can be pointed at with `--config`.
fn write_roa_config(dir: &std::path::Path) -> std::path::PathBuf {
    let cfg = dir.join("daemon.lr");
    std::fs::write(
        &cfg,
        r#"
        # Minimal test config: two [[roa]] entries, no peers.
# The daemon does not need a BGP listener to populate the ROA store -
# `build_roa_table` runs unconditionally at startup (so the filter DSL's
# `roa.state` accessor works even when `roa_validate = false`).
bgp {
local_as 64512;
peer_as  64513;
router_id "10.0.0.1";
}
roa {
prefix "203.0.113.0/24";
asn 64512;
}
# max_length defaults to 24 (exact match).
roa {
prefix "198.51.100.0/24";
asn 64513;
max_length 26;
}"#,
    )
    .expect("write test config");
    cfg
}

#[test]
fn lrctl_roa_list_dumps_entries() {
    // Use a short, unique-enough dir name: macOS caps a Unix domain
    // socket path at SUN_LEN (104 bytes), and the OS temp dir on the
    // macOS runner is itself ~50 chars, so a long suffix trips the
    // limit (the existing tests above use the same `process::id()`
    // only). Each test gets its own port so parallel runs do not
    // collide on the listener socket.
    let dir = std::env::temp_dir().join(format!("lrctl-test-roa-list-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = write_roa_config(&dir);
    let socket = dir.join("daemon.api");
    let _ = std::fs::remove_file(&socket);
    let d = Daemon::spawn(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--listen",
            "127.0.0.1:18121",
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "roa-list",
    );
    d.wait_log("runtime API on", "api socket up");

    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "roa", "list"]);
    assert!(ok, "lrctl roa list failed: stderr={stderr}");
    // Summary line: 2 entries, all static, no RTR.
    assert!(
        stdout.contains("roa-total 2 static 2 rtr 0"),
        "roa list stdout: {stdout}"
    );
    // Per-entry lines, sorted (198.x before 203.x - the store's
    // canonical order, not the config file's order).
    let lines: Vec<&str> = stdout
        .lines()
        .filter(|l| l.contains("max-length"))
        .collect();
    assert_eq!(lines.len(), 2, "roa list stdout: {stdout}");
    assert!(
        lines[0].starts_with("198.51.100.0/24 max-length 26 as 64513 source static"),
        "roa list lines: {lines:?}"
    );
    assert!(
        lines[1].starts_with("203.0.113.0/24 max-length 24 as 64512 source static"),
        "roa list lines: {lines:?}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `show roa` reply larger than the socket's send buffer arrives in
/// several `write` calls. The client's read ends at EOF (the pipelined
/// `quit`), so every entry arrives - the old first-silence read
/// returned the first slice silently, under a zero exit code.
#[test]
fn lrctl_roa_list_receives_the_whole_multi_write_reply() {
    // 6000 entries ~ 290 KB - past the default 212992-byte Unix-socket
    // send buffer, so the daemon's reply spans at least two writes.
    const ENTRIES: u32 = 6000;
    let dir = std::env::temp_dir().join(format!("lrctl-test-roa-multi-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut text =
        String::from("bgp {\nlocal_as 64512;\npeer_as 64513;\nrouter_id \"10.0.0.1\";\n}\n");
    use std::fmt::Write as _;
    for i in 0..ENTRIES {
        // 10.a.b.0/24 with b < 250 keeps the prefix valid and unique.
        let (a, b) = (i / 250, i % 250);
        let _ = writeln!(text, "roa {{\nprefix \"10.{a}.{b}.0/24\";\nasn 64512;\n}}");
    }
    let cfg_path = dir.join("daemon.lr");
    std::fs::write(&cfg_path, text).expect("write test config");
    let socket = dir.join("daemon.api");
    let _ = std::fs::remove_file(&socket);
    let d = Daemon::spawn(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--listen",
            // 18124: the ROA family's range (see the ladder above);
            // daemon_collision.rs's listeners own 18321+ and nextest
            // runs both binaries in parallel - the shared 18321 was a
            // random-red collision.
            "127.0.0.1:18124",
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "roa-multi",
    );
    d.wait_log("runtime API on", "api socket up");

    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "roa", "list"]);
    assert!(
        ok,
        "lrctl roa list over a multi-write reply failed: stderr={stderr}"
    );
    assert!(
        stdout.contains("roa-total 6000 static 6000 rtr 0"),
        "roa list summary line: {stdout}"
    );
    let entry_lines = stdout.lines().filter(|l| l.contains("max-length")).count();
    assert_eq!(
        entry_lines, ENTRIES as usize,
        "every entry must arrive - a truncated read returns a prefix slice"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lrctl_roa_count_prints_summary_only() {
    let dir = std::env::temp_dir().join(format!("lrctl-test-roa-count-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = write_roa_config(&dir);
    let socket = dir.join("daemon.api");
    let _ = std::fs::remove_file(&socket);
    let d = Daemon::spawn(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--listen",
            "127.0.0.1:18122",
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "roa-count",
    );
    d.wait_log("runtime API on", "api socket up");

    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "roa", "count"]);
    assert!(ok, "lrctl roa count failed: stderr={stderr}");
    // `roa count` strips per-entry lines: stdout is exactly the
    // summary line.
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "roa count should print one line: {stdout}");
    assert!(
        lines[0].starts_with("roa-total 2 static 2 rtr 0"),
        "roa count line: {lines:?}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lrctl_roa_unknown_subcommand_exits_nonzero() {
    let dir = std::env::temp_dir().join(format!("lrctl-test-roa-bogus-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = write_roa_config(&dir);
    let socket = dir.join("daemon.api");
    let _ = std::fs::remove_file(&socket);
    let d = Daemon::spawn(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "--listen",
            "127.0.0.1:18123",
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "roa-bogus",
    );
    d.wait_log("runtime API on", "api socket up");

    // `lrctl roa bogus` - client-side rejection, exit 2.
    let (ok, _stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "roa", "bogus"]);
    assert!(!ok, "lrctl roa bogus should exit non-zero");
    assert!(
        stderr.contains("error: unknown roa subcommand 'bogus'"),
        "roa bogus stderr: {stderr}"
    );

    // `lrctl roa` (no sub) - same rejection.
    let (ok, _stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "roa"]);
    assert!(!ok, "lrctl roa (no sub) should exit non-zero");
    assert!(
        stderr.contains("usage: lrctl roa <list | count>"),
        "roa (no sub) stderr: {stderr}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
    let _ = std::fs::remove_dir_all(&dir);
}

// `lrctl session <handle> soft-in` / `refresh-in` - issue #52 follow-up:
// write-side fine-grained operations on the running daemon. The e2e
// tests exercise the client surface against a real `lr-daemon` with one
// Idle BGP session - the session never connects, so `soft-in` reports
// `re-evaluated=0` and `refresh-in` reports an error (RFC 2918 needs
// an Established session).
// ---------------------------------------------------------------------------

#[test]
fn lrctl_session_soft_in_reports_zero_for_idle_session() {
    let (socket, d) = spawn_show_daemon("soft-in", "18131");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "session",
        "1",
        "soft-in",
    ]);
    assert!(ok, "lrctl session 1 soft-in failed: stderr={stderr}");
    assert!(
        stdout.contains("session 1 soft-in ok re-evaluated=0"),
        "session 1 soft-in stdout: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_session_refresh_in_fails_for_idle_session() {
    let (socket, d) = spawn_show_daemon("refresh-in", "18132");
    let (ok, stdout, _stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "session",
        "1",
        "refresh-in",
    ]);
    // The daemon returns an error line; `lrctl` exits 1 because the
    // reply starts with `error:`.
    assert!(
        !ok,
        "lrctl session 1 refresh-in should exit non-zero (idle session)"
    );
    assert!(
        stdout.contains("error: session 1 refresh-in failed"),
        "session 1 refresh-in stdout: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_session_refresh_in_with_explicit_family() {
    let (socket, d) = spawn_show_daemon("refresh-in-v6", "18133");
    // Explicit family - still fails because the session is Idle,
    // but the family parse succeeds (the daemon does not report
    // "unknown family").
    let (ok, stdout, _stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "session",
        "1",
        "refresh-in",
        "ipv6-unicast",
    ]);
    assert!(
        !ok,
        "lrctl session 1 refresh-in ipv6-unicast should exit non-zero"
    );
    assert!(
        stdout.contains("error: session 1 refresh-in failed"),
        "session 1 refresh-in ipv6-unicast stdout: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_session_refresh_in_unknown_family_exits_nonzero() {
    let (socket, d) = spawn_show_daemon("refresh-in-bad", "18134");
    // Unknown family - the daemon bounces it. `lrctl` exits 1
    // because the reply starts with `error:`.
    let (ok, stdout, _stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "session",
        "1",
        "refresh-in",
        "bogus",
    ]);
    assert!(!ok, "lrctl session 1 refresh-in bogus should exit non-zero");
    assert!(
        stdout.contains("error: session 1 refresh-in: unknown family 'bogus'"),
        "session 1 refresh-in bogus stdout: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_session_unknown_op_exits_nonzero() {
    let (socket, d) = spawn_show_daemon("bad-op", "18135");
    // Unknown op - client-side rejection, exit 2.
    let (ok, _stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "session",
        "1",
        "bogus",
    ]);
    assert!(!ok, "lrctl session 1 bogus should exit non-zero");
    assert!(
        stderr.contains("error: unknown session op 'bogus'"),
        "session 1 bogus stderr: {stderr}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_session_non_numeric_handle_exits_nonzero() {
    let (socket, d) = spawn_show_daemon("bad-handle", "18136");
    // An unknown name target reaches the daemon's resolver, which
    // reports the miss in the reply body (the proxy exits non-zero).
    let (ok, stdout, _stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "session",
        "not-a-name",
        "soft-in",
    ]);
    assert!(!ok, "lrctl session not-a-name soft-in should exit non-zero");
    assert!(
        stdout.contains("error: no session with handle or name 'not-a-name'"),
        "unknown session name stdout: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

#[test]
fn lrctl_session_missing_op_exits_nonzero() {
    let (socket, d) = spawn_show_daemon("no-op", "18137");
    // `lrctl session 1` (no op) - client-side rejection, exit 2.
    let (ok, _stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "session", "1"]);
    assert!(!ok, "lrctl session 1 (no op) should exit non-zero");
    assert!(
        stderr.contains("error: session 1 requires an op"),
        "session no op stderr: {stderr}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

// ---------------------------------------------------------------------------
// `lrctl --format=plain|pretty|json` and `--color=never|always` - the
// issue #101 "Enhancing and Enriching Status Output in `lrctl`"
// surface. The integration tests verify each format end-to-end through
// the real `lrctl` binary against a running `lr-daemon`. The default
// (no `--format` flag) is `plain` under a piped stdout (the test
// harness uses `Command::output()`), so the existing assertions stay
// green; these tests pin the explicit `--format=pretty` and
// `--format=plain` shapes.
// ---------------------------------------------------------------------------

/// `lrctl --format=plain status` reproduces the daemon's verbatim
/// `key value\n` wire body - the legacy shape scripts parse. This is
/// the regression guard for the new default: a redirect must keep
/// seeing the plain form even after the pretty renderer lands.
#[test]
fn lrctl_format_plain_status_is_verbatim_wire_body() {
    let (socket, d) = spawn_show_daemon("fmt-plain-status", "18140");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=plain",
        "status",
    ]);
    assert!(ok, "lrctl --format=plain status: stderr={stderr}");
    // The plain wire shape is `key value` per line - `local-as 64512`
    // with a single space, no alignment padding, no section headings.
    assert!(stdout.contains("version "), "plain status: {stdout}");
    assert!(stdout.contains("local-as 64512"), "plain status: {stdout}");
    assert!(
        stdout.contains("router-id 10.0.0.1"),
        "plain status: {stdout}"
    );
    assert!(stdout.contains("uptime-secs "), "plain status: {stdout}");
    // The pretty banner `librouting lr-daemon` must NOT appear in the
    // plain form - that is the pretty-only header.
    assert!(
        !stdout.contains("librouting lr-daemon"),
        "plain status must not have the pretty banner: {stdout}"
    );
    // No ANSI escape bytes in the plain path.
    assert!(
        !stdout.contains('\x1b'),
        "plain status must not contain ANSI escapes: {stdout:?}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl --format=pretty status` renders the banner + aligned rows.
/// This is the shape a human at a TTY sees by default; the explicit
/// flag forces it on even under the test harness's piped stdout.
#[test]
fn lrctl_format_pretty_status_renders_banner_and_aligned_rows() {
    let (socket, d) = spawn_show_daemon("fmt-pretty-status", "18141");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=pretty",
        "--color=never",
        "status",
    ]);
    assert!(ok, "lrctl --format=pretty status: stderr={stderr}");
    assert!(
        stdout.contains("librouting lr-daemon"),
        "pretty status banner: {stdout}"
    );
    assert!(
        stdout.contains("AS 64512 -> AS 64513"),
        "pretty status AS pair: {stdout}"
    );
    assert!(
        stdout.contains("Router-id   10.0.0.1"),
        "pretty status aligned router-id: {stdout}"
    );
    // No ANSI escapes under --color=never, even in pretty mode.
    assert!(
        !stdout.contains('\x1b'),
        "pretty status with --color=never must not emit ANSI: {stdout:?}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl --format=pretty --color=always status` emits ANSI bold on
/// the banner so a `less -R` filter or a forced-colour CI log sees
/// the colour bytes the operator at a TTY would see.
#[test]
fn lrctl_format_pretty_color_always_emits_ansi_bold() {
    let (socket, d) = spawn_show_daemon("fmt-pretty-color", "18142");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=pretty",
        "--color=always",
        "status",
    ]);
    assert!(
        ok,
        "lrctl --format=pretty --color=always status: stderr={stderr}"
    );
    assert!(
        stdout.contains("\x1b[1m"),
        "pretty status --color=always should emit bold: {stdout:?}"
    );
    assert!(
        stdout.contains("\x1b[36m"),
        "pretty status --color=always should emit cyan: {stdout:?}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl --format=pretty show status` renders the Sessions + Memory
/// sections with their bold headings.
#[test]
fn lrctl_format_pretty_show_status_renders_sections() {
    let (socket, d) = spawn_show_daemon("fmt-pretty-show-status", "18143");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=pretty",
        "--color=never",
        "show",
        "status",
    ]);
    assert!(ok, "lrctl --format=pretty show status: stderr={stderr}");
    assert!(stdout.contains("librouting lr-daemon"), "banner: {stdout}");
    assert!(stdout.contains("Sessions"), "Sessions section: {stdout}");
    // Per-protocol breakdown is surfaced under the Sessions heading.
    assert!(
        stdout.contains("total=") && stdout.contains("established="),
        "per-protocol line: {stdout}"
    );
    assert!(stdout.contains("Memory"), "Memory section: {stdout}");

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl --format=pretty sessions` renders the table header row.
#[test]
fn lrctl_format_pretty_sessions_renders_table_header() {
    let (socket, d) = spawn_show_daemon("fmt-pretty-sessions", "18144");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=pretty",
        "--color=never",
        "sessions",
    ]);
    assert!(ok, "lrctl --format=pretty sessions: stderr={stderr}");
    assert!(stdout.contains("HANDLE"), "header: {stdout}");
    assert!(stdout.contains("KIND"), "header: {stdout}");
    assert!(stdout.contains("STATE"), "header: {stdout}");
    assert!(stdout.contains("#1"), "row: {stdout}");
    assert!(stdout.contains("bgp"), "row: {stdout}");

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl --format=pretty show routes count` renders the Total line
/// and the per-protocol table.
#[test]
fn lrctl_format_pretty_show_routes_count_renders_table() {
    let (socket, d) = spawn_show_daemon("fmt-pretty-routes-count", "18145");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=pretty",
        "--color=never",
        "show",
        "routes",
        "count",
    ]);
    assert!(
        ok,
        "lrctl --format=pretty show routes count: stderr={stderr}"
    );
    assert!(stdout.contains("Total"), "Total heading: {stdout}");
    assert!(stdout.contains("routes"), "routes word: {stdout}");
    assert!(stdout.contains("PROTOCOL"), "header: {stdout}");
    assert!(stdout.contains("bgp"), "bgp row: {stdout}");

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl --format=pretty routes show` renders the table header and
/// the route rows.
#[test]
fn lrctl_format_pretty_routes_show_renders_table() {
    let (socket, d) = spawn_show_daemon("fmt-pretty-routes-show", "18146");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=pretty",
        "--color=never",
        "routes",
        "show",
    ]);
    assert!(ok, "lrctl --format=pretty routes show: stderr={stderr}");
    assert!(stdout.contains("PREFIX"), "header: {stdout}");
    assert!(stdout.contains("NEXT-HOP"), "header: {stdout}");
    assert!(stdout.contains("PROTO"), "header: {stdout}");
    assert!(stdout.contains("203.0.113.0/24"), "row prefix: {stdout}");
    // The daemon-origined network has `proto=Bgp` in the wire shape;
    // the pretty view renders it as `Bgp` (the proto column value).
    assert!(stdout.contains("Bgp"), "row proto: {stdout}");

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl --format=pretty ping` renders the + symbol and colour.
/// Under `--color=never` no ANSI escapes appear.
#[test]
fn lrctl_format_pretty_ping_renders_check_mark() {
    let (socket, d) = spawn_show_daemon("fmt-pretty-ping", "18147");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=pretty",
        "--color=never",
        "ping",
    ]);
    assert!(ok, "lrctl --format=pretty ping: stderr={stderr}");
    assert!(stdout.contains('+'), "check mark: {stdout}");
    assert!(stdout.contains("ok"), "ok word: {stdout}");
    assert!(stdout.contains("ms"), "ms unit: {stdout}");
    assert!(
        !stdout.contains('\x1b'),
        "pretty ping with --color=never must not emit ANSI: {stdout:?}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl --format=json status` matches `--json status` byte-for-byte
/// (the new flag is an alias for the legacy one).
#[test]
fn lrctl_format_json_matches_legacy_json_flag() {
    let (socket, d) = spawn_show_daemon("fmt-json-alias", "18148");
    let (ok_a, stdout_a, _) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=json",
        "status",
    ]);
    let (ok_b, stdout_b, _) = lrctl(&["--socket", socket.to_str().unwrap(), "--json", "status"]);
    assert!(ok_a && ok_b, "both forms should exit 0");
    assert_eq!(
        stdout_a.trim(),
        stdout_b.trim(),
        "--format=json and --json should produce identical output"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl --format=json:pretty` produces 2-space-indented JSON.
#[test]
fn lrctl_format_json_pretty_indents_two_spaces() {
    let (socket, d) = spawn_show_daemon("fmt-json-pretty", "18149");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=json:pretty",
        "status",
    ]);
    assert!(ok, "lrctl --format=json:pretty status: stderr={stderr}");
    let line = stdout.lines().next().unwrap_or("").trim();
    assert!(
        line.starts_with('{'),
        "json:pretty status should start with '{{': {stdout}"
    );
    // The 2-space indent appears on the second line.
    let second = stdout.lines().nth(1).unwrap_or("");
    assert!(
        second.starts_with("  "),
        "json:pretty status should indent 2 spaces on line 2: {stdout:?}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl --format=bogus` exits 2 with a clear error.
#[test]
fn lrctl_format_unknown_exits_nonzero() {
    let (socket, d) = spawn_show_daemon("fmt-bogus", "18150");
    let (ok, _stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=bogus",
        "status",
    ]);
    assert!(!ok, "lrctl --format=bogus should exit non-zero");
    assert!(
        stderr.contains("--format=bogus"),
        "error names the bad value: {stderr}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl --color=bogus` exits 2 with a clear error.
#[test]
fn lrctl_color_unknown_exits_nonzero() {
    let (socket, d) = spawn_show_daemon("color-bogus", "18151");
    let (ok, _stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--color=bogus",
        "status",
    ]);
    assert!(!ok, "lrctl --color=bogus should exit non-zero");
    assert!(
        stderr.contains("--color=bogus"),
        "error names the bad value: {stderr}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl --format=plain --json` honours `--format=plain` (the more
/// specific request wins). The body must be the verbatim wire shape,
/// not a JSON object.
#[test]
fn lrctl_format_plain_overrides_json_flag() {
    let (socket, d) = spawn_show_daemon("fmt-plain-overrides-json", "18152");
    let (ok, stdout, stderr) = lrctl(&[
        "--socket",
        socket.to_str().unwrap(),
        "--format=plain",
        "--json",
        "status",
    ]);
    assert!(ok, "lrctl --format=plain --json status: stderr={stderr}");
    // The plain wire form has `local-as 64512` (with a space); the
    // JSON form would have `"local_as":64512`. The plain form wins.
    assert!(stdout.contains("local-as 64512"), "plain shape: {stdout}");
    assert!(
        !stdout.starts_with('{'),
        "JSON shape must not appear when --format=plain is given: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}

/// `lrctl status` with no `--format` flag defaults to the plain wire
/// form when stdout is not a TTY (the test harness pipes stdout). This
/// is the regression guard for the default behaviour: scripts that
/// pipe `lrctl status` keep seeing the wire shape, not the pretty
/// view.
#[test]
fn lrctl_default_format_under_pipe_is_plain() {
    let (socket, d) = spawn_show_daemon("fmt-default-pipe", "18153");
    let (ok, stdout, stderr) = lrctl(&["--socket", socket.to_str().unwrap(), "status"]);
    assert!(ok, "lrctl status: stderr={stderr}");
    // The plain wire form has `local-as 64512` with a single space.
    assert!(stdout.contains("local-as 64512"), "plain default: {stdout}");
    // The pretty banner must NOT appear - the default under a pipe is
    // plain, not pretty.
    assert!(
        !stdout.contains("librouting lr-daemon"),
        "default under pipe must not be pretty: {stdout}"
    );

    lrctl(&["--socket", socket.to_str().unwrap(), "shutdown"]);
    let _ = d.wait_exit();
}
