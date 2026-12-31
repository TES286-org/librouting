//! End-to-end tests for the multi-peer `lr-daemon`: `[[peer]]` TOML
//! configuration, concurrent sessions with independent connectors,
//! inbound source-address matching and fan-out between peers.
//!
//! Each test spawns the real binary (`CARGO_BIN_EXE_lr-daemon`) on
//! distinct loopback ports so they can run concurrently.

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
            "lr-daemon-mp-{tag}-{}-{seq}.log",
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

/// Read a log file until it contains every needle (bounded wait).
fn wait_log_all(path: &std::path::Path, needles: &[&str]) -> String {
    // 60 s: the 30 s this used to allow is a wall-clock budget, and
    // the slow RISC-V CI runner under nextest parallel load has
    // expired it with the daemon otherwise healthy (observed on
    // main's CI history: unmatched_inbound_connection_is_rejected
    // finished at 30.06 s).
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

/// Three-daemon topology over real TCP on loopback:
///
/// ```text
///   B (AS64513, listens :PB, originates 198.51.100.0/24)
///        ^          A (AS64512, two outbound [[peer]]s,
///        |              originates 203.0.113.0/24)
///   C (AS64514, listens :PC) <--+
/// ```
///
/// A's multi-peer fan-out must deliver its own prefix to both B and C,
/// and B's prefix must reach C through A (transit).
#[test]
fn multi_peer_fanout_and_transit() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-mp-fanout-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18411/18412: this binary's own ladder, disjoint from the ranges
    // the other e2e binaries own (lrctl.rs's show family runs on
    // 18101+ under nextest's parallel binaries - the shared range was
    // a random-red collision: both tests bind fail-closed listeners).
    let port_b = 18411u16;
    let port_c = 18412u16;

    // B and C first: A's connectors dial them. The subject here is
    // A's multi-peer fan-out, so all three run the RFC 8212
    // accept-all deviation instead of attaching route-maps.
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
            "--network",
            "198.51.100.0/24",
            "--ebgp-policy",
            "accept-all",
        ],
        "fanout-b",
    );
    wait_log_all(&b.log, &["listening on"]);
    let c = Daemon::spawn(
        &[
            "--local-as",
            "64514",
            "--peer-as",
            "64512",
            "--router-id",
            "10.0.0.3",
            "--listen",
            &format!("127.0.0.1:{port_c}"),
            "--ebgp-policy",
            "accept-all",
        ],
        "fanout-c",
    );
    wait_log_all(&c.log, &["listening on"]);

    // A: two [[peer]] entries with distinct ASNs - impossible to express
    // with the legacy single-peer flags. `networks` must precede the
    // [[peer]] tables (TOML: keys after an array-of-tables header belong
    // to that table).
    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             local_address \"192.0.2.1\";\n\
             networks [\"203.0.113.0/24\"];\n\
             }}\n\
             peer \"b\" {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             peer_as 64513;\n\
             }}\n\
             peer \"c\" {{\n\
             remote \"127.0.0.1:{port_c}\";\n\
             peer_as 64514;\n\
             }}\n"
        ),
    )
    .unwrap();
    let a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "fanout-a");

    // Both of A's sessions establish and both peers see A's prefix.
    wait_log_all(
        &a.log,
        &["session #1 -> Established", "session #2 -> Established"],
    );
    wait_log_all(&b.log, &["route installed 203.0.113.0/24"]);
    wait_log_all(&c.log, &["route installed 203.0.113.0/24"]);

    // Transit: B's prefix reaches A and is re-advertised to C.
    wait_log_all(&a.log, &["route installed 198.51.100.0/24"]);
    wait_log_all(&c.log, &["route installed 198.51.100.0/24"]);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Inbound source-address matching: the listener runs in explicit-peer
/// mode (`[[peer]]` with `address`), and an inbound connection from the
/// configured address is bound to that peer's session.
#[test]
fn inbound_peer_matching_by_source_address() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-mp-inbound-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port_a = 18201u16;

    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             listen_addr \"127.0.0.1:{port_a}\";\n\
             local_address \"192.0.2.1\";\n\
             networks [\"203.0.113.0/24\"];\n\
             }}\n\
             peer \"b\" {{\n\
             address \"127.0.0.1\";\n\
             }}\n"
        ),
    )
    .unwrap();
    let a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "inbound-a");
    wait_log_all(&a.log, &["listening on"]);

    let b = Daemon::spawn(
        &[
            "--local-as",
            "64513",
            "--peer-as",
            "64512",
            "--router-id",
            "10.0.0.2",
            "--peer",
            &format!("127.0.0.1:{port_a}"),
            "--local-address",
            "192.0.2.2",
            "--ebgp-policy",
            "accept-all",
        ],
        "inbound-b",
    );

    // A accepts B's connection on the matched peer session and B sees
    // A's originated prefix.
    wait_log_all(&a.log, &["session #1 -> Established"]);
    wait_log_all(&b.log, &["route installed 203.0.113.0/24"]);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Fail-closed matching: with explicit `[[peer]]` entries, an inbound
/// connection whose source address matches no peer is rejected and the
/// session never establishes.
#[test]
fn unmatched_inbound_connection_is_rejected() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-mp-reject-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18601: this test's own port. It previously shared 18301 with the
    // `bidirectional_collision_converges_to_one_session` daemon in
    // daemon_collision.rs - nextest runs the two test binaries in
    // parallel, and on a slow runner (the native RISC-V CI job) the
    // collision test's daemons still held the listener when this
    // test's daemon spawned, so the bind failed with EADDRINUSE and
    // the "listening on" line never appeared.
    let port_a = 18601u16;

    // The configured peer expects connections from 127.0.0.99 - the
    // connector below dials from 127.0.0.1 and must be rejected.
    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{port_a}\";\n\
             }}\n\
             peer \"b\" {{\n\
             address \"127.0.0.99\";\n\
             }}\n"
        ),
    )
    .unwrap();
    let a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "reject-a");
    wait_log_all(&a.log, &["listening on"]);

    let b = Daemon::spawn(
        &[
            "--local-as",
            "64513",
            "--peer-as",
            "64512",
            "--router-id",
            "10.0.0.2",
            "--peer",
            &format!("127.0.0.1:{port_a}"),
        ],
        "reject-b",
    );

    // A logs the rejection; neither side ever reaches Established.
    wait_log_all(&a.log, &["rejected: no configured peer matches"]);
    thread::sleep(Duration::from_secs(1));
    let a_text = std::fs::read_to_string(&a.log).unwrap_or_default();
    let b_text = std::fs::read_to_string(&b.log).unwrap_or_default();
    assert!(
        !a_text.contains("Established"),
        "A must not establish with an unmatched peer; log:\n{a_text}"
    );
    assert!(
        !b_text.contains("Established"),
        "B must not establish when rejected; log:\n{b_text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The legacy single-peer form is gated by source address too once the
/// peer's address is a known IP literal: a daemon configured with one
/// `--peer <ip>` plus `--listen` must refuse a connection from any
/// other source - pre-fix the historical accept-any bound the
/// arbitrary connection to the peer's session (resetting a live one)
/// before the OPEN's AS and router-id checks could run.
#[test]
fn legacy_single_peer_rejects_unmatched_source() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-legacy-reject-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18602: this test's own port (see the allocation note on the
    // explicit-mode test above).
    let port_a = 18602u16;

    // Legacy flags only - no [[peer]] table: the single peer's remote
    // names 127.0.0.99 as the expected source, and the connector below
    // dials from 127.0.0.1.
    let a = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--peer",
            &format!("127.0.0.99:{port_a}"),
            "--listen",
            &format!("127.0.0.1:{port_a}"),
        ],
        "legacy-reject-a",
    );
    wait_log_all(&a.log, &["listening on"]);

    let b = Daemon::spawn(
        &[
            "--local-as",
            "64513",
            "--peer-as",
            "64512",
            "--router-id",
            "10.0.0.2",
            "--peer",
            &format!("127.0.0.1:{port_a}"),
        ],
        "legacy-reject-b",
    );

    // A logs the rejection; neither side ever reaches Established.
    wait_log_all(&a.log, &["rejected: no configured peer matches"]);
    thread::sleep(Duration::from_secs(1));
    let a_text = std::fs::read_to_string(&a.log).unwrap_or_default();
    let b_text = std::fs::read_to_string(&b.log).unwrap_or_default();
    assert!(
        !a_text.contains("Established"),
        "A must not establish with an unmatched source; log:\n{a_text}"
    );
    assert!(
        !b_text.contains("Established"),
        "B must not establish when rejected; log:\n{b_text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Per-peer settings must actually reach the session: peer B inherits
/// the global hold time (90) while peer C overrides it (30). Both
/// sessions establish against real listeners, so the negotiated hold
/// time is visible through the runtime API `sessions` output.
#[test]
fn per_peer_hold_time_reaches_the_session() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-mp-hold-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("a.api");
    let port_b = 18401u16;
    let port_c = 18402u16;

    // B and C: plain listeners (legacy accept-any mode).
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
        ],
        "hold-b",
    );
    wait_log_all(&b.log, &["listening on"]);
    let c = Daemon::spawn(
        &[
            "--local-as",
            "64514",
            "--peer-as",
            "64512",
            "--router-id",
            "10.0.0.3",
            "--listen",
            &format!("127.0.0.1:{port_c}"),
            "--local-address",
            "192.0.2.3",
            "--hold-time",
            "30",
        ],
        "hold-c",
    );
    wait_log_all(&c.log, &["listening on"]);

    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             router_id \"10.0.0.1\";\n\
             hold_time 90;\n\
             local_address \"192.0.2.1\";\n\
             }}\n\
             peer \"b\" {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             peer_as 64513;\n\
             }}\n\
             peer \"c\" {{\n\
             remote \"127.0.0.1:{port_c}\";\n\
             peer_as 64514;\n\
             hold_time 30;\n\
             }}\n"
        ),
    )
    .unwrap();
    let a = Daemon::spawn(
        &[
            "--config",
            conf.to_str().unwrap(),
            "--api-socket",
            socket.to_str().unwrap(),
        ],
        "hold-a",
    );
    wait_log_all(
        &a.log,
        &["session #1 -> Established", "session #2 -> Established"],
    );

    let mut conn = std::os::unix::net::UnixStream::connect(&socket).expect("connect api");
    use std::io::{Read, Write};
    conn.write_all(b"sessions\n").unwrap();
    conn.flush().unwrap();
    thread::sleep(Duration::from_millis(300));
    let mut buf = Vec::new();
    conn.set_nonblocking(true).unwrap();
    let _ = conn.read_to_end(&mut buf);
    let sessions = String::from_utf8_lossy(&buf).into_owned();
    // Negotiated hold time: min of the two sides' offers - 90 with B,
    // 30 with C (C offers 30 via its own --hold-time flag).
    assert!(sessions.contains("hold-time=90"), "sessions: {sessions}");
    assert!(sessions.contains("hold-time=30"), "sessions: {sessions}");
    assert!(sessions.contains("peer-as=64513"), "sessions: {sessions}");
    assert!(sessions.contains("peer-as=64514"), "sessions: {sessions}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// A per-peer `import_filter` must not affect routes learned from any
/// other neighbor (BIRD/FRR scope import policy per neighbor). The
/// regression this guards against: one receive-only peer (a
/// FlapAlerted-style collector with `reject;`) used to install its
/// filter on the router-wide import chain, so every other peer's
/// routes were silently discarded - the Loc-RIB stayed empty and
/// nothing was re-advertised.
#[test]
fn per_peer_import_filter_does_not_affect_other_peers() {
    let dir =
        std::env::temp_dir().join(format!("lr-daemon-mp-filter-scope-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port_b = 18511u16;
    let port_c = 18512u16;

    // B originates a prefix; C is a plain listener and never sends
    // anything. A's C peer carries the receive-only filter.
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
            "--network",
            "198.51.100.0/24",
            "--ebgp-policy",
            "accept-all",
        ],
        "filter-scope-b",
    );
    wait_log_all(&b.log, &["listening on"]);
    let c = Daemon::spawn(
        &[
            "--local-as",
            "64514",
            "--peer-as",
            "64512",
            "--router-id",
            "10.0.0.3",
            "--listen",
            &format!("127.0.0.1:{port_c}"),
            "--ebgp-policy",
            "accept-all",
        ],
        "filter-scope-c",
    );
    wait_log_all(&c.log, &["listening on"]);

    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             local_address \"192.0.2.1\";\n\
             }}\n\
             filter \"receive-only\" {{\n\
             reject;\n\
             }}\n\
             peer \"b\" {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             peer_as 64513;\n\
             }}\n\
             peer \"c\" {{\n\
             remote \"127.0.0.1:{port_c}\";\n\
             peer_as 64514;\n\
             import_filter \"receive-only\";\n\
             }}\n"
        ),
    )
    .unwrap();
    let a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "filter-scope-a");
    wait_log_all(
        &a.log,
        &["session #1 -> Established", "session #2 -> Established"],
    );

    // B's route enters A's Loc-RIB despite C's reject-all filter, and
    // A re-advertises it to C (which accepts it).
    wait_log_all(&a.log, &["route installed 198.51.100.0/24"]);
    wait_log_all(&c.log, &["route installed 198.51.100.0/24"]);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A peer spelled in the IPv4-mapped form (`::ffff:127.0.0.1`) is the
/// same peer as the plain spelling: the config layer stores the
/// canonical form, so an inbound IPv4 connection from 127.0.0.1 must
/// be claimed and reach Established. Pre-fix the mapped spelling
/// expected an IPv6 source and every IPv4 connection was rejected
/// with "no configured peer matches".
#[test]
fn mapped_peer_spelling_matches_ipv4_inbound() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-mp-mapped-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18801: this test's own port (see the isolation note on
    // `unmatched_inbound_connection_is_rejected`).
    let port_a = 18801u16;

    // The peer address is spelled in the IPv4-mapped form; the
    // inbound gate must canonicalize it onto the plain IPv4 source.
    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{port_a}\";\n\
             }}\n\
             peer \"b\" {{\n\
             address \"::ffff:127.0.0.1\";\n\
             }}\n"
        ),
    )
    .unwrap();
    let a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "mapped-a");
    wait_log_all(&a.log, &["listening on"]);

    // B dials over plain IPv4 loopback.
    let b = Daemon::spawn(
        &[
            "--local-as",
            "64513",
            "--peer-as",
            "64512",
            "--router-id",
            "10.0.0.2",
            "--peer",
            &format!("127.0.0.1:{port_a}"),
        ],
        "mapped-b",
    );

    wait_log_all(&a.log, &["Established"]);
    wait_log_all(&b.log, &["Established"]);
    let a_text = std::fs::read_to_string(&a.log).unwrap_or_default();
    assert!(
        !a_text.contains("no configured peer matches"),
        "the mapped spelling must claim the plain IPv4 source; log:\n{a_text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A dual-stack wildcard listener (`[::]:port`) reports IPv4 peers in
/// the IPv4-mapped form; the inbound gate must canonicalize the
/// kernel-reported source onto the plain-IPv4 configured peer.
/// Pre-fix a v4-configured peer never matched a connection accepted
/// through the IPv6 listener.
#[test]
fn dual_stack_listener_matches_ipv4_inbound() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-mp-dualstack-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18802: this test's own port (see the isolation note on
    // `unmatched_inbound_connection_is_rejected`).
    let port_a = 18802u16;

    // A listens on the dual-stack wildcard: the kernel accepts the
    // IPv4 handshake and reports the source as ::ffff:127.0.0.1.
    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"[::]:{port_a}\";\n\
             }}\n\
             peer \"b\" {{\n\
             address \"127.0.0.1\";\n\
             }}\n"
        ),
    )
    .unwrap();
    let a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "dual-a");
    wait_log_all(&a.log, &["listening on"]);

    let b = Daemon::spawn(
        &[
            "--local-as",
            "64513",
            "--peer-as",
            "64512",
            "--router-id",
            "10.0.0.2",
            "--peer",
            &format!("127.0.0.1:{port_a}"),
        ],
        "dual-b",
    );

    wait_log_all(&a.log, &["Established"]);
    wait_log_all(&b.log, &["Established"]);
    let a_text = std::fs::read_to_string(&a.log).unwrap_or_default();
    assert!(
        !a_text.contains("no configured peer matches"),
        "the mapped source the dual-stack listener reports must claim the \
         plain-IPv4 peer; log:\n{a_text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
