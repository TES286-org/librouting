//! End-to-end tests for the daemon's default log volume: the
//! per-route records (route installed / route withdrawn, the kernel
//! mirror's per-route lines) sit at Debug severity, so the default
//! Info level carries session-level events only. A full-table peer
//! sync pushes one event per route - at Info severity that is one
//! log line per route, burying every session-level message a
//! operator actually reads.
//!
//! The reference daemons keep the same split: FRR logs per-route
//! install behind `debug bgp updates`, BIRD behind the protocol's
//! `debug all`. `--log-target rib=debug` (or the `[logging].targets`
//! equivalent) lifts the records back per route.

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
            "lr-daemon-logvol-{tag}-{}-{seq}.log",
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

fn free_port() -> u16 {
    for _ in 0..5 {
        if let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") {
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            std::thread::sleep(Duration::from_millis(10));
            return port;
        }
    }
    panic!("could not bind a free port after 5 attempts");
}

fn wait_log_all(path: &std::path::Path, needles: &[&str]) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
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

/// One speaker pair: A originates `203.0.113.0/24` and listens, B
/// dials. Returns both daemons once B's session is Established and
/// its End-of-RIB has arrived - the point at which the initial table
/// dump is fully imported, so any per-route record the daemon emits
/// has had its chance to land in the log.
fn converged_pair(b_extra: &[&str], tag: &str) -> (Daemon, Daemon) {
    let port_a = free_port();
    let a = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--listen",
            &format!("127.0.0.1:{port_a}"),
            "--local-address",
            "192.0.2.1",
            "--network",
            "203.0.113.0/24",
            "--ebgp-policy",
            "accept-all",
        ],
        &format!("{tag}-a"),
    );
    let mut b_args: Vec<String> = vec![
        "--local-as".into(),
        "64513".into(),
        "--peer-as".into(),
        "64512".into(),
        "--router-id".into(),
        "10.0.0.2".into(),
        "--peer".into(),
        format!("127.0.0.1:{port_a}"),
        "--local-address".into(),
        "192.0.2.2".into(),
        "--ebgp-policy".into(),
        "accept-all".into(),
    ];
    for extra in b_extra {
        b_args.push((*extra).to_string());
    }
    let b_args: Vec<&str> = b_args.iter().map(String::as_str).collect();
    let b = Daemon::spawn(&b_args, &format!("{tag}-b"));
    wait_log_all(&b.log, &["session #1 -> Established"]);
    wait_log_all(&b.log, &["received End-of-RIB"]);
    // Let any would-be per-route record land before reading the log.
    thread::sleep(Duration::from_millis(1500));
    (a, b)
}

/// At the default level, a full peer sync (initial dump included)
/// produces session-level lines only: the route propagates (B answers
/// the session, the EoR arrives) yet no per-route record appears in
/// B's log, and the whole log stays bounded.
#[test]
fn default_level_carries_session_events_only() {
    let (_a, b) = converged_pair(&[], "default");
    let text = std::fs::read_to_string(&b.log).unwrap_or_default();
    assert!(
        !text.contains("route installed 203.0.113.0/24"),
        "a per-route install record must not appear at the default level: {text}"
    );
    assert!(
        !text.contains("route withdrawn"),
        "a per-route withdrawal record must not appear at the default level"
    );
    assert!(
        text.contains("session #1 -> Established"),
        "the session-level line is the default level's content"
    );
    let info_lines = text.lines().filter(|l| l.contains(" INFO ")).count();
    assert!(
        info_lines < 50,
        "the default log volume is bounded ({info_lines} info records): {text}"
    );
}

/// `--log-target rib=debug` lifts the per-route records back per
/// route - the opt-in an operator tracing one prefix uses.
#[test]
fn debug_target_lifts_per_route_records() {
    let (_a, b) = converged_pair(&["--log-target", "rib=debug"], "optin");
    let text = std::fs::read_to_string(&b.log).unwrap_or_default();
    assert!(
        text.contains("route installed 203.0.113.0/24"),
        "the per-route record appears under rib=debug: {text}"
    );
}
