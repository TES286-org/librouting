//! End-to-end test for the self-connect guard's loopback-alias
//! exception on the real `lr-daemon` binary.
//!
//! The standard multi-daemon lab topology on one host binds each
//! daemon to its own loopback alias (BIRD's `bgp_test` harness and
//! every `tests/interop` two-daemon lab do this): the peer listens on
//! 127.0.0.2, the dialer connects there, and Linux sources the dial
//! from 127.0.0.1 - the loopback interface's primary address. The
//! self-connect guard exists for the opposite shape (a non-loopback
//! destination whose SYN the kernel delivered to the daemon's own
//! listener via loopback), but its destination test used to demand
//! exactly 127.0.0.1, so every alias peer was refused as a
//! self-connect with a doubling backoff - the session could never
//! establish. This test pins the fixed rule: a loopback destination is
//! a peer, whatever address inside 127/8 (or ::1) the kernel picked as
//! the source.
//!
//! The pure decision table lives in
//! `crates/lr-cli/src/daemon_bgp.rs` (`self_connect_guard_tests`).

#![cfg(unix)]

use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_lr-daemon");

struct Daemon {
    child: Child,
    log: std::path::PathBuf,
}

impl Daemon {
    fn spawn(args: &[&str], tag: &str) -> Self {
        static LOG_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = LOG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let log = std::env::temp_dir().join(format!(
            "lr-daemon-lo-{tag}-{}-{seq}.log",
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

    fn pid(&self) -> i32 {
        self.child.id() as i32
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        unsafe {
            kill(self.pid(), 15);
        }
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
        let _ = std::fs::remove_file(&self.log);
    }
}

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

fn wait_log_all(path: &std::path::Path, needles: &[&str]) -> String {
    let deadline = Instant::now() + Duration::from_secs(30);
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

/// A peer listening on the loopback alias 127.0.0.2 is a real peer:
/// the dialer (whose kernel-chosen source is 127.0.0.1) must run the
/// BGP OPEN exchange, not the self-connect abort. The dialer sets no
/// `--local-address`, so the source is whatever the kernel picks -
/// exactly the shape the guard used to refuse.
#[test]
fn loopback_alias_peer_session_establishes() {
    // Linux treats the whole 127/8 as local: a bind inside it needs
    // no privileges and no address assignment. macOS and the BSDs
    // only bind addresses assigned to the loopback interface - a
    // 127.0.0.2 bind fails with EADDRNOTAVAIL until an operator adds
    // the alias (`ifconfig lo0 alias 127.0.0.2`). The lab topology
    // this test pins is exactly the aliased shape, so the test runs
    // wherever the kernel allows the alias bind and reports the
    // platform posture where it does not.
    const LISTENER_ADDR: &str = "127.0.0.2";
    let probe = match std::net::TcpListener::bind(format!("{LISTENER_ADDR}:0")) {
        Ok(listener) => listener,
        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
            eprintln!(
                "skipped (kernel): no loopback alias assigned ({e}); \
                       this platform binds only loopback addresses it holds"
            );
            return;
        }
        Err(e) => panic!("probing the loopback-alias bind failed: {e}"),
    };
    drop(probe);
    let listener = std::net::TcpListener::bind(format!("{LISTENER_ADDR}:0"))
        .expect("the kernel accepts a bind inside 127/8");
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    thread::sleep(Duration::from_millis(10));

    let b = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.2",
            "--listen",
            &format!("{LISTENER_ADDR}:{port}"),
        ],
        "listener",
    );
    let a = Daemon::spawn(
        &[
            "--local-as",
            "64513",
            "--peer-as",
            "64512",
            "--router-id",
            "10.0.0.1",
            "--peer",
            &format!("{LISTENER_ADDR}:{port}"),
        ],
        "dialer",
    );

    // The session must come up on both sides.
    let a_log = wait_log_all(&a.log, &["session #1 -> Established"]);
    wait_log_all(&b.log, &["session #1 -> Established"]);

    // And the guard must never have fired: the dialer's log shows the
    // outbound TCP line and no self-connect abort.
    assert!(
        !a_log.contains("ABORTED self-connect"),
        "a loopback-alias peer is not a self-connect; dialer log: {a_log}"
    );
    assert!(
        a_log.contains("outbound TCP established"),
        "the dialer must log the established outbound TCP; log: {a_log}"
    );
}
