//! End-to-end coverage for the standalone Babel daemon privilege drop.
//!
//! The `--protocol babel` engine never invoked `do_privdrop`, so a
//! daemon started as root with `--user` silently kept running as root
//! -- while `docs/lr-daemon.md` "Dropping privileges" makes the
//! unqualified promise that "a failed drop is fatal - the process
//! never keeps running as root by accident". Every other standalone
//! engine (BGP, OSPF v2/v3, LDP) and the multi-protocol supervisor
//! drop after their privileged socket work; the Babel arm is now the
//! same shape: the UDP unicast/multicast sockets bind during interface
//! resolution (root scope), then the standalone arm drops before the
//! API socket and the event loop.
//!
//! These tests spawn the real `lr-daemon` binary on `--protocol babel`
//! with a `--user` that cannot resolve, and assert the daemon exits
//! non-zero on its own (the pre-fix shape kept running, which a plain
//! `output()` wait would hang on - hence the bounded poll). Unix only:
//! the privilege-drop path does not exist elsewhere.

#![cfg(unix)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_lr-daemon");

/// A user name that cannot exist on any test image (invalid characters
/// for `getpwnam`, but valid as a `CString`).
const NO_SUCH_USER: &str = "lr-no-such-user-xyz";

/// Wait for the child to exit on its own for at most `secs`. Returns
/// the exit status and the captured stderr, or `None` when the child
/// kept running (the caller kills it and fails the assertion).
fn wait_exit(
    mut child: std::process::Child,
    secs: u64,
) -> Option<(std::process::ExitStatus, String)> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        match child.try_wait().expect("poll child") {
            Some(status) => {
                let mut stderr = String::new();
                if let Some(mut pipe) = child.stderr.take() {
                    use std::io::Read;
                    let _ = pipe.read_to_string(&mut stderr);
                }
                return Some((status, stderr));
            }
            None => {
                if Instant::now() > deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Spawn the standalone Babel daemon on the loopback address with a
/// private UDP port. `127.0.0.1` is the only loopback address that
/// exists on every platform (macOS does not assign the rest of
/// 127/8), and the port is offset by the test's slot so the two
/// tests in this binary - which cargo runs in parallel - never fight
/// over one socket pair.
fn spawn_babel_daemon(slot: u16, extra: &[&str]) -> std::process::Child {
    let port = 21600 + (std::process::id() % 400) as u16 + slot;
    Command::new(BIN)
        .args([
            "--protocol",
            "babel",
            "--local-address",
            "127.0.0.1",
            "--babel-port",
            &port.to_string(),
        ])
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lr-daemon")
}

/// `--user` on `--protocol babel` is honoured: a name that cannot
/// resolve makes the drop fail, and the failed drop is fatal - the
/// daemon exits non-zero on its own instead of silently continuing as
/// the invoking user (the pre-fix behaviour, which ran forever).
#[test]
fn babel_user_drop_failure_is_fatal() {
    let child = spawn_babel_daemon(0, &["--user", NO_SUCH_USER]);
    let Some((status, stderr)) = wait_exit(child, 10) else {
        panic!(
            "the standalone babel daemon kept running with --user {NO_SUCH_USER} \
             - the privilege drop is missing again"
        );
    };
    assert!(
        !status.success(),
        "the daemon must exit non-zero when --user names a non-existent user; \
         status: {status}, stderr: {stderr}"
    );
}

/// Without `--user` the drop is a no-op and the standalone Babel
/// daemon must still reach its event loop (it binds its UDP sockets
/// and runs) - guarding the insertion point against a refactor that
/// makes the drop unconditional or mis-ordered.
#[test]
fn babel_without_user_still_runs() {
    let mut child = spawn_babel_daemon(1, &[]);
    // Give the daemon a moment to get through startup; it must not
    // have exited on its own (an unconditional or broken drop would
    // have failed here the same way as the test above).
    std::thread::sleep(Duration::from_secs(1));
    match child.try_wait().expect("poll child") {
        Some(status) => {
            let mut stderr = String::new();
            if let Some(mut pipe) = child.stderr.take() {
                use std::io::Read;
                let _ = pipe.read_to_string(&mut stderr);
            }
            panic!(
                "the standalone babel daemon exited at startup without --user \
                 (status {status}); stderr: {stderr}"
            );
        }
        None => {
            // Still running: startup succeeded. Clean up.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
