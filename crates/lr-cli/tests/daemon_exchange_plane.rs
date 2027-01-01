//! End-to-end tests for the Exchange plane on the real
//! `lr-daemon` binary (feature `exchange-plane`).
//!
//! These tests exercise the design's exit criteria that need a live
//! pair of lr speakers (`docs/research/EXCHANGE-PLANE.md` section 10):
//!
//!   1. Both daemons opt in with a shared key: the session
//!      establishes, IPv4 routes flow, and the receiving daemon
//!      surfaces the verified record set carrying all three record
//!      classes (hint + policy intent + provenance).
//!   2. Key mismatch: the key *id* still negotiates (the wire carries
//!      ids, never secrets), but every record set fails the tag check
//!      -- records are dropped with a log line while the route's
//!      standard content survives (design section 8: fail-open for route
//!      data, fail-closed for trust assertions).
//!   3. One-sided opt-in: a plane-configured daemon peers with a
//!      plain daemon - the capability stays inert (RFC 5492 section 3), the
//!      session and routing behave exactly as without the feature,
//!      and no records surface anywhere.
//!
//! The opposite side of the feature gate - what the daemon does when
//! `exchange_plane = true` is configured but the binary was built
//! WITHOUT the `exchange-plane` feature - is covered by the companion
//! file `daemon_exchange_plane_off.rs` (gated `#![cfg(all(unix,
//! not(feature = "exchange-plane")))]`). Together the two files
//! exercise both branches of the gate under `cargo test` (default
//! features runs the `_off` file and skips this one; `cargo test
//! --features exchange-plane` runs the converse).

#![cfg(all(unix, feature = "exchange-plane"))]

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
            "lr-daemon-exchange-plane-{tag}-{}-{seq}.log",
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
            // The per-route records these tests wait on as
            // convergence markers sit at Debug severity by
            // default; the daemons opt in.
            .args(["--log-target", "rib=debug"])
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
            std::thread::sleep(std::time::Duration::from_millis(10));
            return port;
        }
    }
    panic!("could not bind a free port after 5 attempts");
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

/// The TOML config for one exchange-plane daemon: the plane on with a
/// key block, an import/export route-map bound to the peer (so the
/// section 5.2 policy-intent record has content), and the routing essentials.
/// `outbound` daemons connect to the listener and originate the test
/// prefix; `inbound` daemons listen and expect the peer's address.
fn write_xp_config(path: &std::path::Path, outbound: bool, port: u16, key: &str) {
    let bgp = if outbound {
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             local_address \"192.0.2.1\";\n\
             ebgp_policy \"accept-all\";\n\
             networks [\"203.0.113.0/24\"];\n\
             exchange_plane true;\n\
             exchange_plane_keys [\"1:{key}\"];\n\
             }}\n"
        )
    } else {
        format!(
            "bgp {{\n\
             local_as 64513;\n\
             peer_as 64512;\n\
             router_id \"10.0.0.2\";\n\
             listen_addr \"127.0.0.1:{port}\";\n\
             local_address \"192.0.2.2\";\n\
             ebgp_policy \"accept-all\";\n\
             exchange_plane true;\n\
             exchange_plane_keys [\"1:{key}\"];\n\
             }}\n"
        )
    };
    let policy = "prefix-list \"all-v4\" {\n\
          prefix \"0.0.0.0/0\";\n\
          ge 0;\n\
          le 32;\n\
          permit true;\n\
        }\n\
        \x20\n\
        route-map \"pol\" {\n\
          entry 10;\n\
          match_prefix \"all-v4\";\n\
          permit true;\n\
        }\n\
        ";
    let peer = if outbound {
        format!(
            "peer {{\n\
             remote \"127.0.0.1:{port}\";\n\
             import \"pol\";\n\
             export \"pol\";\n\
             }}\n"
        )
    } else {
        // The TCP source of the outbound peer on loopback is 127.0.0.1 -
        // the inbound matcher is fail-closed on the configured address.
        "peer {\n\
          address \"127.0.0.1\";\n\
          import \"pol\";\n\
          export \"pol\";\n\
        }\n\
        "
        .to_string()
    };
    std::fs::write(path, format!("{bgp}{policy}{peer}")).unwrap();
}

/// Both sides opt in with a shared key AND bind import/export
/// route-maps: the session establishes, IPv4 routes flow, and the
/// receiving daemon surfaces the verified record set with all three
/// record classes - hint + policy intent (scope 1) + origin
/// attestation + segment signature (provenance).
#[test]
fn exchange_plane_negotiates_and_records_flow() {
    let port_b = free_port();
    let dir = std::env::temp_dir().join(format!("lr-exchange-plane-flow-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_a = dir.join("daemon.lr");
    let cfg_b = dir.join("daemon-b.lr");
    write_xp_config(&cfg_a, true, port_b, "alpha");
    write_xp_config(&cfg_b, false, port_b, "alpha");

    let a = Daemon::spawn(&["--config", cfg_a.to_str().unwrap()], "flow-a");
    let b = Daemon::spawn(&["--config", cfg_b.to_str().unwrap()], "flow-b");

    wait_log_all(&a.log, &["session #1 -> Established"]);
    wait_log_all(&b.log, &["session #1 -> Established"]);
    // The route's standard content survives (the plane is additive).
    wait_log_all(&b.log, &["route installed 203.0.113.0/24"]);
    // The verified record set is surfaced with all three classes:
    // hint + policy intent (scope 1) + origin attestation + segment
    // signature (provenance).
    wait_log_all(
        &b.log,
        &["exchange-plane: session 1 4 records for 203.0.113.0/24 [hint+policy+origin+segment]"],
    );
}

/// The key id negotiates but the secrets differ: every record set fails
/// the authentication tag check and is dropped with a log line, while
/// the route itself still installs (design section 8).
#[test]
fn exchange_plane_key_mismatch_drops_records_keeps_routes() {
    let port_b = free_port();
    let a = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--peer",
            &format!("127.0.0.1:{port_b}"),
            "--local-address",
            "192.0.2.1",
            "--network",
            "203.0.113.0/24",
            "--ebgp-policy",
            "accept-all",
            "--exchange-plane",
            "--exchange-plane-key",
            "1:alpha",
        ],
        "mismatch-a",
    );
    let b = Daemon::spawn(
        &[
            "--local-as",
            "64513",
            "--peer-as",
            "64512",
            "--router-id",
            "10.0.0.2",
            "--listen",
            &format!("127.0.0.1:{port_b}"),
            "--local-address",
            "192.0.2.2",
            "--ebgp-policy",
            "accept-all",
            "--exchange-plane",
            "--exchange-plane-key",
            "1:omega",
        ],
        "mismatch-b",
    );

    wait_log_all(&a.log, &["session #1 -> Established"]);
    wait_log_all(&b.log, &["session #1 -> Established"]);
    wait_log_all(&b.log, &["route installed 203.0.113.0/24"]);
    wait_log_all(&b.log, &["authentication tag mismatch"]);
    let log = wait_log_all(&b.log, &["route installed 203.0.113.0/24"]);
    assert!(
        !log.contains("exchange-plane: session 1"),
        "no record set may surface under a wrong key; log: {log}"
    );
}

/// One-sided opt-in: the capability is advertised but never echoed, so
/// the plane stays off and nothing about the session changes - the
/// RFC 5492 section 3 transparent fallback, end to end.
#[test]
fn exchange_plane_one_sided_is_inert() {
    let port_b = free_port();
    let a = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--peer",
            &format!("127.0.0.1:{port_b}"),
            "--local-address",
            "192.0.2.1",
            "--network",
            "203.0.113.0/24",
            "--ebgp-policy",
            "accept-all",
            "--exchange-plane",
            "--exchange-plane-key",
            "1:alpha",
        ],
        "one-sided-a",
    );
    let b = Daemon::spawn(
        &[
            "--local-as",
            "64513",
            "--peer-as",
            "64512",
            "--router-id",
            "10.0.0.2",
            "--listen",
            &format!("127.0.0.1:{port_b}"),
            "--local-address",
            "192.0.2.2",
            "--ebgp-policy",
            "accept-all",
        ],
        "one-sided-b",
    );

    wait_log_all(&a.log, &["session #1 -> Established"]);
    wait_log_all(&b.log, &["session #1 -> Established"]);
    wait_log_all(&b.log, &["route installed 203.0.113.0/24"]);
    let log = wait_log_all(&b.log, &["route installed 203.0.113.0/24"]);
    assert!(
        !log.contains("exchange-plane: session"),
        "an inert plane must not surface records; log: {log}"
    );
}
