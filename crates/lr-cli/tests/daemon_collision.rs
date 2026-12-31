//! End-to-end tests for RFC 4271 section 6.8 connection collision detection:
//! two `lr-daemon` processes configured as BIDIRECTIONAL peers of each
//! other (`remote` + `address` on one `[[peer]]`), both connectors
//! dialing simultaneously, so a genuine connection collision occurs.
//!
//! Two section 6.8-legal outcomes exist, and the test asserts the invariants
//! they share instead of picking a winner:
//!
//! - **Truly simultaneous dials** - both sides hold two half-open
//!   connections and compare BGP Identifiers: the connection initiated
//!   by the higher identifier survives (B, 10.0.0.2 > 10.0.0.1), so
//!   B's outbound session (#1) and A's inbound challenger (#2)
//!   establish while the other two transports close with a
//!   Cease / Connection Collision Resolution NOTIFICATION. The
//!   selection rule itself is pinned by the `collision_tests` unit
//!   tests in `lr-router`.
//! - **Desynchronized dials** (skewed or heavily instrumented
//!   scheduling, e.g. tarpaulin): the first connection to complete its
//!   handshake reaches Established, and the late arrival is closed by
//!   the "an Established connection wins" rule - whichever transport
//!   happened to finish first survives.
//!
//! Either way each daemon must converge to exactly one Established
//! session for the peer, the collision must be resolved by the router
//! (not by accident of transport failure), and both prefixes must
//! propagate across the surviving connection.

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
            "lr-daemon-collide-{tag}-{}-{seq}.log",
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
            .args(["--log-target", "rib=debug", "--log-target", "osroute=debug"])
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

/// Read a log file until it contains any one of the needles (bounded
/// wait); returns the needle that matched.
fn wait_log_any(path: &std::path::Path, needles: &[&str]) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut text = String::new();
    while Instant::now() < deadline {
        text = std::fs::read_to_string(path).unwrap_or_default();
        if let Some(hit) = needles.iter().find(|n| text.contains(*n)) {
            return (*hit).to_string();
        }
        thread::sleep(Duration::from_millis(100));
    }
    panic!("log never contained any of {needles:?}; last: {text}");
}

/// The section 6.8 evidence the convergence asserts rely on - one of THREE
/// legal shapes:
///
/// 1. a wire-level collision occurred and the router resolved it
///    ("connection collision" logged on either side);
/// 2. the dials were desynchronized enough that only one transport
///    ever existed - the loser's first dial failed (ECONNREFUSED
///    before the other listener was up, or a timeout under load) and
///    the churn guard legitimately keeps the connector passive while
///    the winning session is Established (BIRD parity: one session
///    per peer);
/// 3. the winner's dial completed before the loser's connector even
///    attempted its first dial - the churn guard then holds the
///    connector without any dial failure to log ("holding the
///    outbound connector" logged on the losing side). This is the
///    shape slow runners surface: on the RISC-V CI hardware the
///    winning session Established before the loser's connector ran
///    its first loop iteration, so no "connect failed" ever appears
///    and - before the daemon logged the guard's engagement - the
///    convergence was silent.
///
/// All three shapes converge to exactly one Established session,
/// which the asserts below pin.
fn wait_collision_or_desync(logs: [&std::path::Path; 2]) {
    // 60 s, matching the file's other bounded waits: this is a
    // wall-clock budget and the slow RISC-V CI runner under nextest
    // parallel load needs more than the 30 s it used to allow.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let texts: Vec<String> = logs
            .iter()
            .map(|l| std::fs::read_to_string(l).unwrap_or_default())
            .collect();
        let collided = texts.iter().any(|t| t.contains("connection collision"));
        let desynced = texts.iter().any(|t| t.contains("connect failed"));
        let held_off = texts
            .iter()
            .any(|t| t.contains("holding the outbound connector"));
        if collided || desynced || held_off {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "none of the three section 6.8-legal shapes (collision resolution, \
             benign desync, churn-guard hold-off); a:\n{}\nb:\n{}",
            texts[0],
            texts[1]
        );
        thread::sleep(Duration::from_millis(100));
    }
}

/// The per-session LAST FSM state each daemon logged, keyed by session
/// number, in log order.
///
/// The collision loser legitimately passes through Established before
/// the resolver closes it when both handshakes completed inside one
/// poll batch: both sessions' final advances reach Established before
/// either resolver run sees them, and the resolver then closes the
/// loser ("connection collision between sessions #N and #M resolved").
/// The RFC 4271 section 6.8 invariant the tests pin is that exactly one
/// session is STILL Established once the churn settles - not that the
/// loser never logged the transition. Reading the last transition per
/// session keeps the assertion on convergence rather than arrival
/// order, which is what the CI failure on the SRH-wire-order PR run
/// tripped: "got #1=true #2=true" from a loser whose teardown had not
/// been waited for.
fn still_established_sessions(text: &str) -> Vec<u64> {
    let mut last: std::collections::BTreeMap<u64, &str> = std::collections::BTreeMap::new();
    for line in text.lines() {
        let Some(idx) = line.find("session #") else {
            continue;
        };
        let rest = &line[idx + "session #".len()..];
        let n_len = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        if n_len == 0 {
            continue;
        }
        let Ok(n) = rest[..n_len].parse::<u64>() else {
            continue;
        };
        // The daemon logs the transition with the ASCII arrow
        // (`session #2 -> Established`, daemon.rs `PeerStateChange`);
        // the parser still matched the typographic arrow that the
        // ASCII sweep replaced, so no line ever matched and every
        // collision test timed out waiting for a session state it
        // had just read.
        let Some(arrow) = rest[n_len..].find("->") else {
            continue;
        };
        let state = rest[n_len + arrow + "->".len()..].trim();
        last.insert(n, state);
    }
    last.into_iter()
        .filter(|(_, state)| *state == "Established")
        .map(|(session, _)| session)
        .collect()
}

/// Bounded wait for the section 6.8 convergence invariant: exactly one session
/// per daemon whose LAST logged state is Established. The collision
/// loser's teardown (Cease / Connection Collision Resolution
/// NOTIFICATION, then Idle) trails its Established line by one event
/// dispatch, so the caller waits for the settled view instead of
/// reading the log at an arbitrary instant.
fn wait_exactly_one_established(logs: [&std::path::Path; 2]) {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let surviving: Vec<Vec<u64>> = logs
            .iter()
            .map(|l| {
                let text = std::fs::read_to_string(l).unwrap_or_default();
                still_established_sessions(&text)
            })
            .collect();
        if surviving.iter().all(|v| v.len() == 1) {
            return;
        }
        let dump: Vec<String> = logs
            .iter()
            .map(|l| std::fs::read_to_string(l).unwrap_or_default())
            .collect();
        assert!(
            Instant::now() < deadline,
            "expected exactly one still-Established session per daemon, \
             got a={:?} b={:?}; logs:\n--- a ---\n{}\n--- b ---\n{}",
            surviving[0],
            surviving[1],
            dump[0],
            dump[1]
        );
        thread::sleep(Duration::from_millis(100));
    }
}

/// Bidirectional peers: both daemons dial and listen at the same time.
/// The higher BGP Identifier (B) initiates the surviving connection, so
/// exactly one session per side reaches Established and both prefixes
/// propagate across it.
#[test]
fn bidirectional_collision_converges_to_one_session() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-collide-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port_a = 18301u16;
    let port_b = 18302u16;

    let conf_a = dir.join("daemon.lr");
    std::fs::write(
        &conf_a,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             local_address \"192.0.2.1\";\n\
             listen_addr \"127.0.0.1:{port_a}\";\n\
             networks [\"203.0.113.0/24\"];\n\
             }}\n\
             peer \"b\" {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             address \"127.0.0.1\";\n\
             peer_as 64513;\n\
             }}\n"
        ),
    )
    .unwrap();
    let conf_b = dir.join("daemon-b.lr");
    std::fs::write(
        &conf_b,
        format!(
            "bgp {{\n\
             local_as 64513;\n\
             router_id \"10.0.0.2\";\n\
             ebgp_policy \"accept-all\";\n\
             local_address \"192.0.2.2\";\n\
             listen_addr \"127.0.0.1:{port_b}\";\n\
             networks [\"198.51.100.0/24\"];\n\
             }}\n\
             peer \"a\" {{\n\
             remote \"127.0.0.1:{port_a}\";\n\
             address \"127.0.0.1\";\n\
             peer_as 64512;\n\
             }}\n"
        ),
    )
    .unwrap();

    let a = Daemon::spawn(&["--config", conf_a.to_str().unwrap()], "a");
    let b = Daemon::spawn(&["--config", conf_b.to_str().unwrap()], "b");

    // Convergence: exactly one session per daemon reaches Established -
    // either transport may legally win (see the module docs). Wait for
    // whichever appears, then verify the other never establishes.
    wait_log_any(
        &a.log,
        &["session #1 -> Established", "session #2 -> Established"],
    );
    wait_log_any(
        &b.log,
        &["session #1 -> Established", "session #2 -> Established"],
    );

    // Both prefixes propagate across the surviving connection.
    wait_log_all(&a.log, &["route installed 198.51.100.0/24"]);
    wait_log_all(&b.log, &["route installed 203.0.113.0/24"]);

    // The collision was detected and resolved by the router (RFC 4271
    // section 6.8) on at least one side - or the dials never overlapped at all
    // and the churn guard kept the loser passive (see
    // wait_collision_or_desync for the two section 6.8-legal shapes).
    wait_collision_or_desync([&a.log, &b.log]);

    // Exactly one Established session per daemon once the churn
    // settles: the losing transport - whichever it was - is closed by
    // the collision resolver (or never existed, on the desync shapes).
    // Two sessions whose LAST logged state is Established for one peer
    // would mean the collision resolution failed to converge, not just
    // a different winner.
    wait_exactly_one_established([&a.log, &b.log]);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Outbound-only peers (no `address` field) with the listener up.
///
/// Reproduces the Windows RR-loop regression: before the fix the daemon
/// dispatched an inbound connection from the remote onto the SAME
/// `SessionHandle` as the outbound connector (`handle_in` was `None`
/// because the peer was not flagged bidirectional), so
/// `start_session`'s `peer.reset()` clobbered the outbound FSM
/// mid-handshake and the remote's `Cease / Connection Collision
/// Resolution` notifications looped forever. With the fix the daemon
/// treats any outbound peer as bidirectional for collision purposes
/// whenever the listener is up, so a challenger session exists and
/// the router resolves the collision in-house.
#[test]
fn outbound_only_with_listener_converges_to_one_session() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-collide-out-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port_a = 18311u16;
    let port_b = 18312u16;

    // No `address` field on either side: the listener still matches
    // the inbound to the right peer via `expected_peer_ip`'s fallback
    // to the host of `remote`.
    let conf_a = dir.join("daemon.lr");
    std::fs::write(
        &conf_a,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             listen_addr \"127.0.0.1:{port_a}\";\n\
             networks [\"203.0.113.0/24\"];\n\
             }}\n\
             peer \"b\" {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             peer_as 64513;\n\
             }}\n"
        ),
    )
    .unwrap();
    let conf_b = dir.join("daemon-b.lr");
    std::fs::write(
        &conf_b,
        format!(
            "bgp {{\n\
             local_as 64513;\n\
             router_id \"10.0.0.2\";\n\
             ebgp_policy \"accept-all\";\n\
             listen_addr \"127.0.0.1:{port_b}\";\n\
             networks [\"198.51.100.0/24\"];\n\
             }}\n\
             peer \"a\" {{\n\
             remote \"127.0.0.1:{port_a}\";\n\
             peer_as 64512;\n\
             }}\n"
        ),
    )
    .unwrap();

    let a = Daemon::spawn(&["--config", conf_a.to_str().unwrap()], "a-out");
    let b = Daemon::spawn(&["--config", conf_b.to_str().unwrap()], "b-out");

    // Each side converges to exactly one Established session. The
    // challenger session exists (handle_in is Some), so either the
    // outbound (#1) or the inbound (#2) wins - but never both.
    wait_log_any(
        &a.log,
        &["session #1 -> Established", "session #2 -> Established"],
    );
    wait_log_any(
        &b.log,
        &["session #1 -> Established", "session #2 -> Established"],
    );

    // Both prefixes propagate across the surviving connection.
    wait_log_all(&a.log, &["route installed 198.51.100.0/24"]);
    wait_log_all(&b.log, &["route installed 203.0.113.0/24"]);

    // The router resolved the collision in-house (the fix's whole
    // point: the daemon dispatched the inbound to a challenger
    // session, not onto the outbound's FSM) - or the dials never
    // overlapped and the churn guard kept the loser passive (see
    // wait_collision_or_desync).
    wait_collision_or_desync([&a.log, &b.log]);

    // Exactly one Established session per daemon once the churn
    // settles (the collision loser may have logged its own Established
    // line before the resolver closed it - see
    // wait_exactly_one_established).
    wait_exactly_one_established([&a.log, &b.log]);

    // Stability: no second Established cycle on either side for a
    // full hold-time window after convergence. The pre-fix bug
    // re-dialed every 1 s, so a 5 s quiet window is more than enough
    // to detect a regression.
    let a_text = std::fs::read_to_string(&a.log).unwrap();
    let a_established_count = a_text.matches("-> Established").count();
    let b_text = std::fs::read_to_string(&b.log).unwrap();
    let b_established_count = b_text.matches("-> Established").count();
    thread::sleep(Duration::from_secs(5));
    let a_text2 = std::fs::read_to_string(&a.log).unwrap();
    let b_text2 = std::fs::read_to_string(&b.log).unwrap();
    assert_eq!(
        a_text2.matches("-> Established").count(),
        a_established_count,
        "lr-A dialed a second time after convergence - collision churn; log:\n{a_text2}"
    );
    assert_eq!(
        b_text2.matches("-> Established").count(),
        b_established_count,
        "lr-B dialed a second time after convergence - collision churn; log:\n{b_text2}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The outbound-dial log line must show BOTH endpoints (`local -> remote`),
/// not just the local source. The previous wording "connected from
/// <local>" was ambiguous and was read by the production operator as
/// "the peer connected from <local>" - i.e. a self-connect - when
/// `<local>` is the daemon's own interface address. The new wording
/// "outbound TCP established <local> -> <remote>" is unambiguous.
#[test]
fn outbound_dial_log_shows_both_endpoints() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-collide-log-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port_a = 18321u16;
    let port_b = 18322u16;

    let conf_a = dir.join("daemon.lr");
    std::fs::write(
        &conf_a,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             listen_addr \"127.0.0.1:{port_a}\";\n\
             networks [\"203.0.113.0/24\"];\n\
             }}\n\
             peer \"b\" {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             peer_as 64513;\n\
             }}\n"
        ),
    )
    .unwrap();
    let conf_b = dir.join("daemon-b.lr");
    std::fs::write(
        &conf_b,
        format!(
            "bgp {{\n\
             local_as 64513;\n\
             router_id \"10.0.0.2\";\n\
             ebgp_policy \"accept-all\";\n\
             listen_addr \"127.0.0.1:{port_b}\";\n\
             networks [\"198.51.100.0/24\"];\n\
             }}\n\
             peer \"a\" {{\n\
             remote \"127.0.0.1:{port_a}\";\n\
             peer_as 64512;\n\
             }}\n"
        ),
    )
    .unwrap();

    let a = Daemon::spawn(&["--config", conf_a.to_str().unwrap()], "a-log");
    let b = Daemon::spawn(&["--config", conf_b.to_str().unwrap()], "b-log");

    // Wait for at least one side to log the outbound dial. Either side
    // may instead be the section 6.8-passive one (see B's comment below), so
    // both waits accept the established-inbound shape too.
    wait_log_any(
        &a.log,
        &[
            "outbound TCP established",
            "connect failed",
            "session #2 -> Established",
        ],
    );
    // B's side may never dial: when A's outbound reaches B first and
    // B's inbound challenger session (session #2 - the bidirectional
    // peer's `handle_in`) goes Established before B's connector gets
    // its first pass, the RFC 4271 section 6.8 churn guard keeps B's connector
    // passive while the winning session lives - the same either/or
    // convergence shape the tests above accept (collision resolved OR
    // one transport only). The wording assertions below only apply to
    // a side that actually dialed.
    wait_log_any(
        &b.log,
        &[
            "outbound TCP established",
            "connect failed",
            "session #2 -> Established",
        ],
    );

    // The old "connected from" wording must NOT appear - it was
    // ambiguous and caused the production "self-connect" misdiagnosis.
    for log in [&a.log, &b.log] {
        let text = std::fs::read_to_string(log).unwrap_or_default();
        assert!(
            !text.contains("connected from"),
            "old ambiguous 'connected from' log line still present; log:\n{text}"
        );
        // When the outbound dial succeeds, the new wording must show
        // the remote endpoint (the peer's port), not just the local
        // source.
        if text.contains("outbound TCP established") {
            assert!(
                text.contains("-> 127.0.0.1:"),
                "outbound log line missing the remote endpoint; log:\n{text}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// A static blackhole for the daemon's own listener address must NOT
/// prevent the listener from accepting inbound connections.
///
/// Reproduces the Windows production issue: the operator's
/// `static { route <own-ip>/32 next_hop "blackhole" }` idiom (used to
/// keep the /32 in BGP's Loc-RIB across interface flaps) was being
/// installed as a parallel NetMgmt on-link row, shadowing the kernel's
/// local-delivery route. Inbound SYNs to the daemon's own BGP listener
/// died as the blackhole's ARP-fail discard, the peer's outbound
/// connection never reached the listener, and the bidirectional peer
/// churned forever (every retry ended with a Cease / Connection
/// Collision Resolution notification from the peer, because the
/// inbound side never established to compete in the section 6.8 resolution).
///
/// The daemon's mirror logic now detects that the prefix is a kernel
/// connected route (own interface address) and skips the kernel
/// blackhole install - the static route still enters the Loc-RIB for
/// BGP export, but no parallel kernel blackhole row is created.
#[test]
fn static_blackhole_for_own_listener_ip_skips_kernel_install() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-collide-bh-own-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port_a = 18331u16;
    let port_b = 18332u16;

    // Daemon A listens on 127.0.0.1 (an address assigned to the
    // loopback interface - the kernel holds it as a local-delivery
    // route) and configures a static blackhole for 127.0.0.1/32. The
    // operator's intent is to keep the /32 in BGP's Loc-RIB for
    // export; without the fix the mirror would install a parallel
    // kernel blackhole row that, on Windows, shadows local delivery
    // and the listener goes dark. `local_address` stays a
    // documentation IP so the EBGP NEXT_HOP for A's advertisements
    // is not 127.0.0.1 (which A's safety check would reject).
    // `hold_time = 9` keeps the section 6.8 collision-loss backoff at its
    // 10 s clamp floor so a collision storm (both sides' resolvers
    // firing during the OPEN exchange) retries within the 60 s
    // wait_log_any budget instead of waiting out the default 90 s
    // hold window.
    let conf_a = dir.join("daemon.lr");
    std::fs::write(
        &conf_a,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             listen_addr \"127.0.0.1:{port_a}\";\n\
             local_address \"192.0.2.1\";\n\
             hold_time 9;\n\
             install_kernel true;\n\
             networks [\"203.0.113.0/24\"];\n\
             }}\n\
             static {{\n\
             route \"127.0.0.1/32\" {{\n\
             next_hop \"blackhole\";\n\
             }}\n\
             }}\n\
             peer \"b\" {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             peer_as 64513;\n\
             }}\n"
        ),
    )
    .unwrap();
    let conf_b = dir.join("daemon-b.lr");
    std::fs::write(
        &conf_b,
        format!(
            "bgp {{\n\
             local_as 64513;\n\
             router_id \"10.0.0.2\";\n\
             ebgp_policy \"accept-all\";\n\
             listen_addr \"127.0.0.1:{port_b}\";\n\
             local_address \"192.0.2.2\";\n\
             hold_time 9;\n\
             install_kernel true;\n\
             networks [\"198.51.100.0/24\"];\n\
             }}\n\
             peer \"a\" {{\n\
             remote \"127.0.0.1:{port_a}\";\n\
             peer_as 64512;\n\
             }}\n"
        ),
    )
    .unwrap();

    let a = Daemon::spawn(&["--config", conf_a.to_str().unwrap()], "a-bh");
    let b = Daemon::spawn(&["--config", conf_b.to_str().unwrap()], "b-bh");

    // Daemon A MUST log the skip - the static blackhole for its own
    // listener IP is detected as redundant with the kernel's connected
    // (local) route, and no parallel blackhole row is installed.
    wait_log_all(&a.log, &["skipping blackhole install for 127.0.0.1/32"]);
    // The static route still enters the Loc-RIB (BGP export works).
    wait_log_all(&a.log, &["static:      127.0.0.1/32 blackhole"]);

    // Both daemons converge to exactly one Established session - the
    // listener on A is still reachable despite the static blackhole.
    wait_log_any(
        &a.log,
        &["session #1 -> Established", "session #2 -> Established"],
    );
    wait_log_any(
        &b.log,
        &["session #1 -> Established", "session #2 -> Established"],
    );

    // Routes propagate across the surviving connection.
    wait_log_all(&a.log, &["route installed 198.51.100.0/24"]);
    wait_log_all(&b.log, &["route installed 203.0.113.0/24"]);

    let _ = std::fs::remove_dir_all(&dir);
}
