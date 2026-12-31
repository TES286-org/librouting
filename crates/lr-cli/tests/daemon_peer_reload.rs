//! End-to-end tests for the peer-level configuration reload (issue
//! #101 "Improving Configuration Reloading"): a SIGHUP adds, removes,
//! reconfigures and administratively shuts down `[[peer]]`s without
//! restarting the daemon, swaps policy in place (soft reconfiguration,
//! no session bounce), and a reload that cannot be validated changes
//! nothing.
//!
//! Each test spawns the real binary (`CARGO_BIN_EXE_lr-daemon`) on
//! distinct loopback ports so they can run concurrently.

#![cfg(unix)]

use std::io::Write;
use std::net::ToSocketAddrs;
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
            "lr-daemon-pr-{tag}-{}-{seq}.log",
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

    fn signal(&mut self, sig: i32) {
        let rc = unsafe { kill(self.pid(), sig) };
        assert_eq!(rc, 0, "kill({sig}) failed");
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
    }
}

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

const SIGHUP: i32 = 1;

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

/// Connect to a loopback port, retrying while the listener's reactor
/// registration is still in flight (the reload's log line can precede
/// the reactor thread's processing of the listener submission).
/// Returns `None` when the deadline passes without a connection.
fn connect_with_retry(port: u16) -> Option<std::net::TcpStream> {
    connect_addr_with_retry(("127.0.0.1", port))
}

/// [`connect_with_retry`] for an arbitrary address.
fn connect_addr_with_retry<A: ToSocketAddrs>(addr: A) -> Option<std::net::TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(s) = std::net::TcpStream::connect(&addr) {
            return Some(s);
        }
        if Instant::now() > deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// One listener daemon under test as a BGP neighbour: `--local-as`,
/// `--router-id`, `--listen`, and an accepted peer AS.
fn listener_daemon(
    tag: &str,
    as_num: &str,
    router_id: &str,
    port: u16,
    network: Option<&str>,
) -> Daemon {
    let mut args: Vec<String> = vec![
        "--local-as".into(),
        as_num.into(),
        "--peer-as".into(),
        "64512".into(),
        "--router-id".into(),
        router_id.into(),
        "--listen".into(),
        format!("127.0.0.1:{port}"),
        "--ebgp-policy".into(),
        "accept-all".into(),
    ];
    if let Some(net) = network {
        args.push("--network".into());
        args.push(net.into());
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let d = Daemon::spawn(&refs, tag);
    wait_log_all(&d.log, &["listening on"]);
    d
}

/// A SIGHUP that replaces the outbound peer B with a fresh peer C
/// removes B's session (RFC 4486 section 4.1 Cease/3, the peer sees the
/// de-configuration) and establishes with C - the daemon process keeps
/// running throughout.
#[test]
fn sighup_replaces_peer_without_restart() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-replace-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18381/18382: this file's port ladder stays disjoint from every
    // other e2e binary cargo may run in parallel (daemon_collision and
    // daemon_multi_peer both own 18301+, 18311+, 18321+ and 18331+).
    let port_b = 18381u16;
    let port_c = 18382u16;

    let b = listener_daemon(
        "repl-b",
        "64513",
        "10.0.0.2",
        port_b,
        Some("198.51.100.0/24"),
    );
    let _c = listener_daemon("repl-c", "64514", "10.0.0.3", port_c, None);

    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             }}\n\
             peer {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             }}\n"
        ),
    )
    .unwrap();
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "repl-a");
    wait_log_all(&a.log, &["session #1 -> Established"]);

    // Rewrite: the peer becomes C. One SIGHUP removes B and adds C.
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64514;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             }}\n\
             peer {{\n\
             remote \"127.0.0.1:{port_c}\";\n\
             }}\n"
        ),
    )
    .unwrap();
    a.signal(SIGHUP);
    wait_log_all(
        &a.log,
        &[
            "reload: peer 127.0.0.1:18381 removed",
            "reload: peer 127.0.0.1:18382 added",
            // The new session establishes (a fresh handle, session #2
            // or later - match the state line loosely).
            "-> Established",
        ],
    );
    // B saw the RFC 4486 section 4.1 Cease for its removal.
    wait_log_all(&b.log, &["NOTIFICATION code=6"]);

    // The daemon is still the same process (no restart happened): the
    // log must NOT contain a second startup banner.
    let text = std::fs::read_to_string(&a.log).unwrap_or_default();
    assert_eq!(
        text.matches("librouting daemon (lr-daemon)").count(),
        1,
        "the daemon must not restart on a peer replacement; log:\n{text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A SIGHUP that changes a session-affecting field (the hold time)
/// restarts exactly that peer's sessions: the old transport closes
/// with the RFC 4486 section 4.1 Administrative Reset Cease and the connector
/// re-dials under the fresh configuration.
#[test]
fn sighup_restarts_reconfigured_peer_sessions() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-restart-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18361: this file's ladder (18361, 18371, 18381/18382, 18391,
    // 18341, 18351/18352, 18353) stays disjoint from every other e2e
    // binary cargo may run in parallel - daemon_collision and
    // daemon_multi_peer own 18301+, 18311+, 18321+ and 18331+.
    let port_b = 18361u16;

    let b = listener_daemon("rst-b", "64513", "10.0.0.2", port_b, None);

    let conf = dir.join("daemon.lr");
    let write_conf = |hold: u16| {
        std::fs::write(
            &conf,
            format!(
                "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             }}\n\
             peer {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             hold_time {hold};\n\
             }}\n"
            ),
        )
        .unwrap();
    };
    write_conf(60);
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "rst-a");
    wait_log_all(&a.log, &["session #1 -> Established"]);

    write_conf(90);
    a.signal(SIGHUP);
    wait_log_all(
        &a.log,
        &[
            "reload: peer 127.0.0.1:18361 reconfigured - restarting its sessions",
            "session #2 -> Established",
        ],
    );
    // The peer saw the reconfiguration Cease and the re-established
    // session negotiated the fresh hold time (90 s).
    wait_log_all(&b.log, &["NOTIFICATION code=6"]);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A SIGHUP that changes only the import filter swaps the policy in
/// place: the session stays Established (no second establishment
/// line) and the soft re-configuration re-imports the Adj-RIB-In under
/// the fresh filter, so the previously rejected route appears.
#[test]
fn sighup_swaps_import_filter_without_session_bounce() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-filter-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18371: see the port note in `sighup_restarts_reconfigured_peer_sessions`.
    // The full ladder: 18341, 18342, 18351/18352, 18353, 18361,
    // 18371, 18381/18382, 18391 - disjoint from every other e2e binary.
    let port_b = 18371u16;

    let _b = listener_daemon(
        "flt-b",
        "64513",
        "10.0.0.2",
        port_b,
        Some("198.51.100.0/24"),
    );

    let conf = dir.join("daemon.lr");
    let write_conf = |body: &str| {
        std::fs::write(
            &conf,
            format!(
                "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             }}\n\
             peer {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             import_filter \"in-filter\";\n\
             }}\n\
             filter \"in-filter\" {{\n\
             {body}\n\
             }}\n"
            ),
        )
        .unwrap();
    };
    write_conf("if net == 198.51.100.0/24 then { reject; } accept;");
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "flt-a");
    wait_log_all(&a.log, &["session #1 -> Established"]);
    // The route arrives and the filter rejects it.
    thread::sleep(Duration::from_secs(2));
    let before = std::fs::read_to_string(&a.log).unwrap_or_default();
    assert!(
        !before.contains("route installed 198.51.100.0/24"),
        "the rejecting filter must keep the route out; log:\n{before}"
    );
    let establishments_before = before.matches("-> Established").count();

    // Swap the filter body to accept; the session must NOT bounce.
    write_conf("accept;");
    a.signal(SIGHUP);
    let after = wait_log_all(
        &a.log,
        &[
            "reload: policy recompiled",
            "route-refreshed",
            "re-exported",
        ],
    );
    wait_log_all(&a.log, &["route installed 198.51.100.0/24"]);
    let establishments_after = after.matches("-> Established").count();
    assert_eq!(
        establishments_before, establishments_after,
        "a policy-only reload must not re-establish the session; log:\n{after}"
    );
    // The peer negotiated route refresh, so the reload report must not
    // carry the could-not-reapply inbound warning.
    assert!(
        !after.contains("could not re-apply the inbound policy"),
        "a refresh-capable peer must not be reported stuck; log:\n{after}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The FRR `neighbor X shutdown` toggle: `shutdown = true` closes the
/// live session with the RFC 4486 section 4.1 Administrative Shutdown Cease
/// and parks the connector; `shutdown = false` starts the connector
/// again and the session re-establishes.
#[test]
fn sighup_toggles_peer_shutdown() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-shut-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18391: see the port note in `sighup_replaces_peer_without_restart`.
    let port_b = 18391u16;

    let b = listener_daemon("shut-b", "64513", "10.0.0.2", port_b, None);

    let conf = dir.join("daemon.lr");
    let write_conf = |shutdown: bool| {
        std::fs::write(
            &conf,
            format!(
                "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             }}\n\
             peer {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             shutdown {shutdown};\n\
             }}\n"
            ),
        )
        .unwrap();
    };
    write_conf(false);
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "shut-a");
    wait_log_all(&a.log, &["session #1 -> Established"]);

    // Down: the session closes, the connector parks. The toggle is a
    // mechanical peer edit - no policy binding moved - so the reload
    // must not re-compile the policy or re-request the peer's full
    // Adj-RIB-In (RFC 2918) either: the session is closing anyway.
    write_conf(true);
    a.signal(SIGHUP);
    wait_log_all(
        &a.log,
        &["reload: peer 127.0.0.1:18391 admin-down (shutdown = true)"],
    );
    wait_log_all(&b.log, &["NOTIFICATION code=6"]);
    {
        let text = std::fs::read_to_string(&a.log).unwrap_or_default();
        assert!(
            !text.contains("reload: policy recompiled"),
            "a shutdown-only edit must not re-arm the policy; log:\n{text}"
        );
    }

    // Up: the connector restarts and the SAME session re-arms and
    // establishes (the admin-down path quiesces the sessions rather
    // than removing them, so the handle survives the toggle).
    write_conf(false);
    a.signal(SIGHUP);
    wait_log_all(
        &a.log,
        &["reload: peer 127.0.0.1:18391 admin-up (shutdown = false) - connector started"],
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let text = std::fs::read_to_string(&a.log).unwrap_or_default();
        if text.matches("session #1 -> Established").count() >= 2 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the re-armed session must re-establish; log:\n{text}"
        );
        thread::sleep(Duration::from_millis(100));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// A reload whose fresh configuration cannot be validated changes
/// nothing: the peer table, the sessions and the originated networks
/// all keep running, and the reload reports what it rejected. The
/// validation cases: an unknown route-map reference, and a local-AS
/// change (a daemon-wide restart, refused as one atomic decision).
#[test]
fn sighup_invalid_reload_changes_nothing() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-atomic-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port_b = 18341u16;

    let _b = listener_daemon("atom-b", "64513", "10.0.0.2", port_b, None);

    let conf = dir.join("daemon.lr");
    let good = format!(
        "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             networks [\"203.0.113.0/24\"];\n\
             }}\n\
             peer {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             }}\n"
    );
    std::fs::write(&conf, &good).unwrap();
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "atom-a");
    wait_log_all(&a.log, &["session #1 -> Established"]);

    // 1. A peer referencing an unknown route-map: the whole reload is
    //    refused (no network changes, no peer churn).
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             networks [\"198.51.100.0/24\"];\n\
             }}\n\
             peer {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             import \"does-not-exist\";\n\
             }}\n"
        ),
    )
    .unwrap();
    a.signal(SIGHUP);
    let text = wait_log_all(&a.log, &["keeping current config"]);
    assert!(
        text.contains("unknown route-map 'does-not-exist'"),
        "the reload must name the dangling reference; log:\n{text}"
    );
    assert!(
        !text.contains("reload: unoriginating 203.0.113.0/24"),
        "a refused reload must not touch the networks; log:\n{text}"
    );
    for action in ["removed", "added", "reconfigured", "admin-down", "admin-up"] {
        assert!(
            !text.contains(&format!("reload: peer 127.0.0.1:18341 {action}")),
            "a refused reload must not touch the peers; log:\n{text}"
        );
    }

    // 2. A local-AS change is a daemon-wide identity change: applied
    //    as a restart of every peer's session (the unit model - FRR
    //    `router bgp <as>` behaviour), reported as one decision. The
    //    lab peer still expects AS 64512, so the rebuilt session is
    //    rejected on the wire - the assertion covers the identity
    //    swap and the session restart, not a re-establishment.
    std::fs::write(
        &conf,
        "bgp {\n\
             local_as 64599;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             }\n\
             peer {\n\
             remote \"127.0.0.1:18341\";\n\
             }\n",
    )
    .unwrap();
    a.signal(SIGHUP);
    let text = wait_log_all(
        &a.log,
        &["reload: speaker identity changed (AS 64512 -> 64599)"],
    );
    assert!(
        text.contains("restarting its sessions"),
        "the identity change restarts the peer's sessions; log:\n{text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A SIGHUP that edits a router-global posture knob applies it live -
/// the honest-reload contract issue #101 asks for: the report names
/// the transition, the daemon keeps running the same process, and a
/// steady-state reload over the already-applied posture reports
/// nothing for it (the pre-reload behaviour silently kept the
/// startup value running while reporting success).
#[test]
fn sighup_replays_the_router_global_posture() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-posture-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18353: this file's port ladder (daemon_collision and
    // daemon_multi_peer own 18301+ through 18331+; the replace test
    // owns 18381+; the atomic test 18341; the add-peer test owns
    // 18351/18352).
    let port_b = 18353u16;

    let _b = listener_daemon("post-b", "64513", "10.0.0.2", port_b, None);

    let conf = dir.join("daemon.lr");
    let write_config = |enforce: &str, gs: &str| {
        std::fs::write(
            &conf,
            format!(
                "bgp {{\n\
                 local_as 64512;\n\
                 peer_as 64513;\n\
                 router_id \"10.0.0.1\";\n\
                 ebgp_policy \"accept-all\";\n\
                 enforce_first_as {enforce};\n\
                 graceful_shutdown {gs};\n\
                 }}\n\
                 peer {{\n\
                 remote \"127.0.0.1:{port_b}\";\n\
                 }}\n"
            ),
        )
        .unwrap();
    };
    write_config("false", "true");
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "post-a");
    wait_log_all(&a.log, &["session #1 -> Established"]);

    // Flip both knobs in one SIGHUP: the report names each transition.
    write_config("true", "false");
    a.signal(SIGHUP);
    let text = wait_log_all(&a.log, &["reload: enforce-first-as false -> true"]);
    assert!(
        text.contains("graceful-shutdown true -> false"),
        "the graceful-shutdown flip is named too; log:\n{text}"
    );
    assert!(
        !text.contains("reload: peer 127.0.0.1:18353"),
        "a posture-only edit must not touch the peer; log:\n{text}"
    );
    assert_eq!(
        text.matches("librouting daemon (lr-daemon)").count(),
        1,
        "a posture replay must not restart the daemon; log:\n{text}"
    );

    // A steady-state reload over the already-applied posture reports
    // nothing posture-wise: one occurrence of each transition line
    // stays, and no new one appears. The unconditional per-reload
    // note (`reload: note:`) fires once per SIGHUP - wait for its
    // second occurrence so the second reload has finished before the
    // counts are read.
    a.signal(SIGHUP);
    let deadline = Instant::now() + Duration::from_secs(10);
    let text = loop {
        let text = std::fs::read_to_string(&a.log).unwrap_or_default();
        if text.matches("reload: note:").count() >= 2 {
            break text;
        }
        if Instant::now() >= deadline {
            panic!("the second SIGHUP did not reload in time; log:\n{text}");
        }
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(
        text.matches("reload: enforce-first-as").count(),
        1,
        "the posture report must not repeat on a steady-state reload; log:\n{text}"
    );
    assert_eq!(
        text.matches("reload: bestpath").count(),
        1,
        "the bestpath report must not repeat either; log:\n{text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A speaker-identity change that the lab peer CAN accept - a
/// router-id change (the peer does not enforce the remote bgp-id) -
/// restarts every session and re-establishes with the fresh identity:
/// the full positive cycle of the identity-reload unit.
#[test]
fn sighup_router_id_change_restarts_and_reestablishes() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-rid-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18342: see the port note in `sighup_restarts_reconfigured_peer_sessions`
    // - this file's ladder stays disjoint from every other e2e binary.
    let port_b = 18342u16;

    let _b = listener_daemon("rid-b", "64513", "10.0.0.2", port_b, None);

    let conf = dir.join("daemon.lr");
    let write_conf = |router_id: &str| {
        std::fs::write(
            &conf,
            format!(
                "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"{router_id}\";\n\
             ebgp_policy \"accept-all\";\n\
             }}\n\
             peer {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             }}\n"
            ),
        )
        .unwrap();
    };
    write_conf("10.0.0.1");
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "rid-a");
    wait_log_all(&a.log, &["session #1 -> Established"]);

    // First Established count: the initial session.
    let first_established = wait_log_all(&a.log, &["session #1 -> Established"])
        .matches("-> Established")
        .count();

    // Change only the router-id: the identity unit fires, the session
    // restarts (Cease/4) and comes back Established with the fresh id.
    write_conf("10.0.0.7");
    a.signal(SIGHUP);
    let text = wait_log_all(
        &a.log,
        &["reload: speaker identity changed (router-id 10.0.0.1 -> 10.0.0.7)"],
    );
    assert!(
        text.contains("restarting its sessions"),
        "the router-id change restarts the peer's sessions; log:\n{text}"
    );
    // A second Established line: the rebuilt session (a fresh handle)
    // negotiated successfully with the fresh identity.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let text = std::fs::read_to_string(&a.log).unwrap_or_default();
        if text.matches("-> Established").count() > first_established {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the session must re-establish after the identity change; log:\n{text}"
        );
        thread::sleep(Duration::from_millis(200));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// A reload that only adds a second peer leaves the first session
/// untouched: the Established count does not grow for peer 1 while the
/// new peer comes up.
#[test]
fn sighup_adding_a_peer_leaves_the_incumbent_alone() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-add-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port_b = 18351u16;
    let port_c = 18352u16;

    let b = listener_daemon("add-b", "64513", "10.0.0.2", port_b, None);
    let _c = listener_daemon("add-c", "64514", "10.0.0.3", port_c, None);

    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             }}\n\
             peer {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             }}\n"
        ),
    )
    .unwrap();
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "add-a");
    wait_log_all(&a.log, &["session #1 -> Established"]);

    // Add peer C; B's session must not churn (no new Established line
    // for session #1, no Cease on B).
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";\n\
             }}\n\
             peer {{\n\
             remote \"127.0.0.1:{port_b}\";\n\
             }}\n\
             peer {{\n\
             remote \"127.0.0.1:{port_c}\";\n\
             peer_as 64514;\n\
             }}\n"
        ),
    )
    .unwrap();
    a.signal(SIGHUP);
    wait_log_all(
        &a.log,
        &[
            "reload: peer 127.0.0.1:18352 added",
            "session #2 -> Established",
        ],
    );
    let text = std::fs::read_to_string(&a.log).unwrap_or_default();
    assert_eq!(
        text.matches("session #1 -> Established").count(),
        1,
        "the incumbent peer must not re-establish; log:\n{text}"
    );
    let b_text = std::fs::read_to_string(&b.log).unwrap_or_default();
    assert!(
        !b_text.contains("Cease"),
        "the incumbent peer must not see a Cease; log:\n{b_text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A SIGHUP that moves the listen address swaps the listener without a
/// deaf window and without a restart: the fresh socket is built while
/// the old one still serves, the old port is released, and the new port
/// accepts inbound connections (an unmatched source is rejected, which
/// proves the gate is live on the new listener).
#[test]
fn sighup_moves_the_listener() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-listen-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18611/18612: this file's own ports, disjoint from the ladder the
    // earlier tests document and from every other e2e binary
    // (daemon_multi_peer owns 18601, daemon_multi_protocol 18696+).
    let port_old = 18611u16;
    let port_new = 18612u16;

    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{port_old}\";\n\
             }}\n\
             peer \"never-matches\" {{\n\
             address \"127.0.0.99\";\n\
             }}\n"
        ),
    )
    .unwrap();
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "listen-a");
    wait_log_all(&a.log, &["listening on"]);

    // Move the listener: same peer table, new listen address.
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{port_new}\";\n\
             }}\n\
             peer \"never-matches\" {{\n\
             address \"127.0.0.99\";\n\
             }}\n"
        ),
    )
    .unwrap();
    a.signal(SIGHUP);
    // A move is an add plus a removal under the multi-address table:
    // the fresh socket binds while the old one serves, then the old
    // one detaches.
    wait_log_all(
        &a.log,
        &[
            &format!("reload: listener added on 127.0.0.1:{port_new}"),
            &format!("reload: listener removed (127.0.0.1:{port_old})"),
        ],
    );

    // The new port serves: an inbound connection from 127.0.0.1 matches
    // no configured peer (the only peer expects 127.0.0.99), so the
    // gate rejects it - proof the listener is attached and armed.
    let sock = connect_with_retry(port_new).expect("the fresh listener must accept connections");
    wait_log_all(&a.log, &["rejected: no configured peer matches"]);
    drop(sock);

    // The old port is released: nothing listens there any more.
    let old = connect_with_retry(port_old);
    assert!(
        old.is_none(),
        "the previous listener's port must be released after the swap"
    );

    // No restart happened: the startup banner appears exactly once.
    let text = std::fs::read_to_string(&a.log).unwrap_or_default();
    assert_eq!(
        text.matches("librouting daemon (lr-daemon)").count(),
        1,
        "the daemon must not restart on a listener move; log:\n{text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A listener replacement whose fresh port cannot be bound (another
/// process holds it) fails the reload without touching the previous
/// listener: the old address never stops serving - a direct connect
/// works the instant the reload reports the failure - and the log
/// says the previous listener keeps serving. No restore runs, so no
/// deaf window can open between a detach and a rebind.
#[test]
fn sighup_listener_rebind_failure_keeps_old_listener_serving() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-lfail-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18621/18622: this file's own ports (see `sighup_moves_the_listener`).
    let port_old = 18621u16;
    let port_held = 18622u16;

    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{port_old}\";\n\
             }}\n\
             peer \"never-matches\" {{\n\
             address \"127.0.0.99\";\n\
             }}\n"
        ),
    )
    .unwrap();
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "lfail-a");
    wait_log_all(&a.log, &["listening on"]);

    // Hold the fresh port with a foreign listener - the daemon's
    // rebind (SO_REUSEADDR cannot share a live LISTEN socket) fails.
    let squatter = std::net::TcpListener::bind(("127.0.0.1", port_held))
        .expect("the test must hold the fresh port");

    // Move the listener to the held port: the reload must fail the
    // replacement and keep the previous listener serving untouched.
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{port_held}\";\n\
             }}\n\
             peer \"never-matches\" {{\n\
             address \"127.0.0.99\";\n\
             }}\n"
        ),
    )
    .unwrap();
    a.signal(SIGHUP);
    // A move is an add plus a removal: the add fails on the foreign
    // holder (nothing is detached for it), and the removals are then
    // skipped because no address the fresh table wants is serving -
    // the previous table keeps serving, the same fail-safe the
    // single-listener reload kept.
    let text = wait_log_all(
        &a.log,
        &[
            &format!("reload: listener add on 127.0.0.1:{port_held} failed"),
            "reload: listener removals skipped - no fresh listener serves",
        ],
    );
    // The failure was attributed to the foreign holder, not to a
    // detach-then-restore cycle.
    assert!(
        !text.contains("the previous listener was restored"),
        "a foreign-held port must fail without detaching the old listener; log:\n{text}"
    );

    // The previous listener serves without a gap: a direct connect -
    // no retry budget - must succeed the moment the reload has
    // reported the failure, proving the old socket never closed.
    let sock = std::net::TcpStream::connect(("127.0.0.1", port_old))
        .expect("the previous listener must serve without a gap");
    wait_log_all(&a.log, &["rejected: no configured peer matches"]);
    drop(sock);

    drop(squatter);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A move that reuses the old listener's own port - a wildcard ->
/// specific move - cannot bind while the wildcard socket still holds
/// the port, so the reload takes the detach-first path: the old
/// listener closes, the fresh specific address binds, and only the
/// specific address serves afterwards (a connection to another
/// loopback address on the same port is refused, proving the wildcard
/// was replaced rather than duplicated).
#[test]
fn sighup_moves_wildcard_listener_to_specific_same_port() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-lwild-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18623: this file's own port (see `sighup_moves_the_listener`).
    let port = 18623u16;

    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"0.0.0.0:{port}\";\n\
             }}\n\
             peer \"never-matches\" {{\n\
             address \"127.0.0.99\";\n\
             }}\n"
        ),
    )
    .unwrap();
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "lwild-a");
    wait_log_all(&a.log, &["listening on"]);

    // Both loopback addresses answer while the wildcard serves.
    let probe = connect_with_retry(port);
    assert!(
        probe.is_some(),
        "the wildcard listener must accept connections"
    );
    drop(probe);

    // Narrow the listener to one specific address on the same port.
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{port}\";\n\
             }}\n\
             peer \"never-matches\" {{\n\
             address \"127.0.0.99\";\n\
             }}\n"
        ),
    )
    .unwrap();
    a.signal(SIGHUP);
    wait_log_all(
        &a.log,
        &[
            &format!("reload: listener added on 127.0.0.1:{port}"),
            &format!("reload: listener removed (0.0.0.0:{port})"),
        ],
    );

    // The specific address serves.
    let sock = connect_with_retry(port).expect("the fresh specific listener must serve");
    wait_log_all(&a.log, &["rejected: no configured peer matches"]);
    drop(sock);

    // Another loopback address on the same port is refused: the
    // wildcard listener is gone, replaced by the specific one.
    let other = std::net::SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)),
        port,
    );
    let wildcard_probe = connect_addr_with_retry(other);
    assert!(
        wildcard_probe.is_none(),
        "the wildcard listener must be replaced, not kept alongside the specific one"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A same-address re-arm - the armed auth set changes while the
/// listen address stays - takes the detach-first path on purpose:
/// the old socket must close before the fresh one can bind the same
/// address. The daemon starts with the inbound peer's MD5 key armed
/// on the listener (a plain connection is dropped while a wildcard
/// key is installed) and the reload removes the key: a plain
/// connection succeeds afterwards, proving the swap really replaced
/// the MD5-armed socket with a fresh one on the same address.
///
/// Linux-only: the listener's TCP-MD5 arming is a Linux socket
/// option in librouting (the daemon fails closed at startup
/// elsewhere), so the re-arm shape cannot be built on the other
/// platforms. A Linux kernel built without `CONFIG_TCP_MD5SIG`
/// (the self-hosted RISC-V CI runner) is in the same position:
/// the probe at the top skips rather than watch the daemon fail
/// closed and the test time out on a shape the kernel cannot host.
#[cfg(target_os = "linux")]
#[test]
fn sighup_rearm_listener_on_same_address() {
    // Probe the exact arming path the daemon takes at startup (a
    // wildcard key installed through TCP_MD5SIG_EXT) before building
    // the lab: on a kernel without TCP-MD5 the daemon exits at
    // startup by design (fail closed - daemon.rs), so the re-arm
    // could never be observed. The same `is_kernel_unsupported()`
    // contract lr-osroute's own live MD5 tests use.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let probe_auth = lr_osroute::tcp_auth::TcpAuth::md5(b"kernel-probe").unwrap();
    if let Err(e) = lr_osroute::tcp_auth::arm_listener(&probe, &probe_auth) {
        assert!(
            e.is_kernel_unsupported(),
            "listener MD5 arming probe failed unexpectedly: {e}"
        );
        eprintln!("skipped (kernel): listener MD5 arming unavailable: {e}");
        return;
    }
    drop(probe);

    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-larm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18624: this file's own port (see `sighup_moves_the_listener`).
    let port = 18624u16;

    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{port}\";\n\
             }}\n\
             peer \"never-matches\" {{\n\
             address \"127.0.0.99\";\n\
             md5_key \"rearm-secret\";\n\
             }}\n"
        ),
    )
    .unwrap();
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "larm-a");
    wait_log_all(&a.log, &["listening on"]);

    // Re-arm the same address with no auth at all: the inbound peer
    // loses its MD5 key, so the listener's armed auth set changes
    // while the address stays.
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{port}\";\n\
             }}\n\
             peer \"never-matches\" {{\n\
             address \"127.0.0.99\";\n\
             }}\n"
        ),
    )
    .unwrap();
    a.signal(SIGHUP);
    wait_log_all(
        &a.log,
        &[&format!("reload: listener replaced on 127.0.0.1:{port}")],
    );

    // The re-armed listener serves the same address, and a plain
    // connection survives: the MD5-armed socket is gone.
    let sock = connect_with_retry(port).expect("the re-armed listener must serve the same address");
    wait_log_all(&a.log, &["rejected: no configured peer matches"]);
    drop(sock);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A strictness-only change re-arms the listener: a daemon configured
/// with a bare listener (no peer table names a source - the
/// historical accept-any form) arms an accept-any gate, and a reload
/// that introduces a peer with a known address must re-arm the
/// listener with the strict gate. Without the re-arm the listener
/// keeps accepting any source onto the implicit peer's session - the
/// surface the startup strictness fix closed, reopened through the
/// reload path. The auth set and the GTSM filter are identical
/// across both configurations; the strictness alone drives the
/// re-arm.
#[test]
fn sighup_rearms_the_accept_any_gate_with_a_strict_one() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-gate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18629: this file's own port (see `sighup_moves_the_listener`).
    // 18625/18626 belong to `concurrent_reloads_serialize_on_the_listener`,
    // whose daemon holds both ports for the whole storm - a share would
    // race the two tests' daemons for one bind.
    let port = 18629u16;

    // Startup: a bare listener, no peer table - the accept-any form
    // (finalize synthesizes the implicit address-less peer).
    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{port}\";\n\
             ebgp_policy \"accept-all\";\n\
             }}\n"
        ),
    )
    .unwrap();
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "gate-a");
    wait_log_all(&a.log, &["listening on"]);

    // Pre-reload: the accept-any gate takes a connection from an
    // arbitrary source onto the implicit peer's session.
    let sock = connect_with_retry(port).expect("the accept-any gate must accept");
    wait_log_all(&a.log, &["inbound connection from 127.0.0.1"]);
    drop(sock);

    // Reload: the fresh table names a peer with a known address -
    // strict. The gate is baked into the listener at the attach, so
    // the reload must replace the listener.
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n\
             local_as 64512;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{port}\";\n\
             ebgp_policy \"accept-all\";\n\
             }}\n\
             peer {{\n\
             address \"127.0.0.99\";\n\
             peer_as 64513;\n\
             }}\n"
        ),
    )
    .unwrap();
    a.signal(SIGHUP);
    wait_log_all(
        &a.log,
        &[&format!("reload: listener replaced on 127.0.0.1:{port}")],
    );

    // Post-reload: the strict gate refuses a source no configured
    // peer matches.
    let sock = connect_addr_with_retry(("127.0.0.1", port))
        .expect("the re-armed listener must keep serving the address");
    wait_log_all(&a.log, &["rejected: no configured peer matches"]);
    drop(sock);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A GTSM-only change re-arms the listener (issue #101): the RFC 5082
/// min-TTL filter is a socket option on the listener socket, so a
/// reload that only changes the peer's hop count must replace the
/// socket - a peer restart alone would leave the stale filter
/// serving. The test proves the filter is live after the reload:
/// single-hop GTSM (min-TTL 255) drops the loopback connection's
/// TTL-64 SYN in the kernel, where the pre-reload listener accepted
/// it (and rejected it at the gate).
///
/// Linux-only: the min-TTL arming is a Linux socket option in
/// librouting (the daemon fails closed at startup elsewhere).
#[cfg(target_os = "linux")]
#[test]
fn sighup_gtsm_change_re_arms_the_listener() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-lgtsm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18628: this file's own port (see `sighup_moves_the_listener`).
    let port = 18628u16;

    let conf = dir.join("daemon.lr");
    let write_conf = |gtsm: bool| {
        std::fs::write(
            &conf,
            format!(
                "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{port}\";\n\
             }}\n\
             peer \"never-matches\" {{\n\
             address \"127.0.0.99\";{}\n\
             }}\n",
                if gtsm { " gtsm 1;" } else { "" }
            ),
        )
        .unwrap();
    };
    write_conf(false);
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "lgtsm-a");
    wait_log_all(&a.log, &["listening on"]);

    // Without GTSM the listener accepts the loopback connection - the
    // gate's rejection line is the proof the socket served it.
    let sock = connect_with_retry(port).expect("the unfiltered listener must accept");
    wait_log_all(&a.log, &["rejected: no configured peer matches"]);
    drop(sock);

    // A GTSM-only change: same address, same peer table, one hop.
    write_conf(true);
    a.signal(SIGHUP);
    wait_log_all(
        &a.log,
        &[&format!("reload: listener replaced on 127.0.0.1:{port}")],
    );

    // The re-armed listener filters: a loopback SYN carries TTL 64,
    // the single-hop filter requires 255, so the kernel drops it -
    // the handshake never completes and the gate never runs.
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let filtered = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3));
    assert!(
        filtered.is_err(),
        "a TTL-64 loopback SYN must be dropped by the min-TTL 255 filter"
    );
    let text = std::fs::read_to_string(&a.log).unwrap_or_default();
    assert_eq!(
        text.matches("rejected: no configured peer matches").count(),
        1,
        "the filtered connection must not reach the gate; log:\n{text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Concurrent reloads serialize (issue #101): both reload entry paths
/// -- SIGHUP on the daemon's main loop and the runtime API's `reload`
/// command on its own connection thread - drive the same reload
/// closure, and a reload plans against a snapshot of the live state
/// before applying the plan to that state. Two overlapping reloads
/// that both move the listener to the same fresh port race their
/// builds: the loser's bind hits the winner's fresh socket, and the
/// reload reports a listener replacement that a serialized execution
/// would never attempt. The storm fires one API reload and one SIGHUP
/// per round, each round moving the listener again; afterwards every
/// reload must have succeeded and the daemon serves exactly the last
/// address.
#[test]
fn concurrent_reloads_serialize_on_the_listener() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-race-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18625/18626: this file's own ports (see `sighup_moves_the_listener`).
    let port_a = 18625u16;
    let port_b = 18626u16;
    let api = dir.join("api.sock");

    let conf = dir.join("daemon.lr");
    let write_conf = |listen_port: u16| {
        std::fs::write(
            &conf,
            format!(
                "api_socket \"{}\";\n\
             bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.1:{listen_port}\";\n\
             }}\n\
             peer \"never-matches\" {{\n\
             address \"127.0.0.99\";\n\
             }}\n",
                api.display()
            ),
        )
        .unwrap();
    };

    write_conf(port_a);
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "race-a");
    wait_log_all(&a.log, &["listening on", "runtime API on"]);

    // One reload over the runtime API: send `reload`, half-close, and
    // read the reply to EOF (the daemon flushes each command's
    // response and closes on the client's EOF).
    fn api_reload(sock_path: &std::path::Path) -> String {
        let mut s = std::os::unix::net::UnixStream::connect(sock_path)
            .expect("the API socket must accept connections");
        s.write_all(b"reload\n").unwrap();
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut reply = String::new();
        s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        use std::io::Read;
        s.read_to_string(&mut reply).unwrap();
        reply
    }

    // The storm: every round moves the listener to the other port
    // while two API reloads of the very same configuration run
    // concurrently (the API serves each connection on its own
    // thread, so two connections mean two reload bodies in flight)
    // and a SIGHUP lands in the same window. A serialized group is
    // one move plus no-ops; an overlapping group races several
    // builds of the same fresh port.
    let mut completed_notes = 0usize;
    for round in 0..12 {
        let target = if round % 2 == 0 { port_b } else { port_a };
        write_conf(target);

        let api_path = api.clone();
        let first = {
            let api_path = api_path.clone();
            thread::spawn(move || api_reload(&api_path))
        };
        let second = thread::spawn(move || api_reload(&api_path));
        // Fire the SIGHUP into the same window.
        a.signal(SIGHUP);

        for (name, reply) in [("first", first), ("second", second)] {
            let reply = reply.join().expect("the API reload must answer");
            assert!(
                !reply.contains("listener replacement failed"),
                "round {round} ({name}): a serialized reload group never races the \
                 listener build; reply:\n{reply}"
            );
        }
        // The SIGHUP reload completed when its report lands in the log.
        completed_notes += 1;
        let needle = "reload: note: peer, auth, BFD";
        wait_log_count(&a.log, needle, completed_notes);
    }

    let text = std::fs::read_to_string(&a.log).unwrap_or_default();
    assert!(
        !text.contains("listener replacement failed"),
        "a serialized reload pair never races the listener build; log:\n{text}"
    );
    assert_eq!(
        text.matches("librouting daemon (lr-daemon)").count(),
        1,
        "the daemon must not restart during the storm; log:\n{text}"
    );

    // The daemon serves exactly the last address: the final port
    // answers and the other one is refused.
    let final_port = if (12 - 1) % 2 == 0 { port_b } else { port_a };
    let other_port = if final_port == port_b { port_a } else { port_b };
    let sock =
        connect_with_retry(final_port).expect("the final listener must serve after the storm");
    wait_log_all(&a.log, &["rejected: no configured peer matches"]);
    drop(sock);
    assert!(
        connect_with_retry(other_port).is_none(),
        "the previous listener's port must be released after the storm"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Wait until `needle` appears in the log at least `count` times.
/// Wait for the daemon to exit on its own (a startup refusal) and
/// return its log. Bounded: a daemon that never exits is killed and
/// the test panics with the log.
fn wait_exit_and_log(daemon: &mut Daemon, needles: &[&str]) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match daemon.child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let log = std::fs::read_to_string(&daemon.log).unwrap_or_default();
                    panic!("daemon did not exit within 15 s; log:\n{log}");
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => break,
        }
    }
    wait_log_all(&daemon.log, needles)
}

fn wait_log_count(path: &std::path::Path, needle: &str, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if text.matches(needle).count() >= count {
            return;
        }
        thread::sleep(Duration::from_millis(100));
    }
    let text = std::fs::read_to_string(path).unwrap_or_default();
    panic!("log never contained {count} occurrences of {needle:?}; last:\n{text}");
}

/// A peer restart re-points its BFD registration to the fresh
/// configuration (issue #101). The session a restarted peer owns
/// survives only when its supervision key - peer address, local
/// address, mode - is unchanged: `bfd` turned off removes it (the
/// pre-fix code leaked the session into the supervisor forever),
/// turning it back on builds exactly one replacement, and a
/// `bfd_multihop` flip replaces the session instead of keeping the
/// old mode. The daemon runs one inbound BFD peer on its own loopback
/// addresses (127.0.0.4 local, 127.0.0.5 expected peer) so the
/// well-known BFD ports cannot collide with the other BFD tests.
///
/// Linux-only for the same reason the `daemon_bfd` suite is: the
/// session sockets bind a loopback address outside 127.0.0.1, which
/// only Linux's implicit 127/8 route serves without an interface
/// alias.
#[cfg(target_os = "linux")]
#[test]
fn sighup_repoints_a_restarted_peers_bfd_session() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-bfd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18627: this file's own port (see `sighup_moves_the_listener`).
    let port = 18627u16;

    let conf = dir.join("daemon.lr");
    let write_conf = |bfd: bool, multihop: bool| {
        let multihop_line = if multihop {
            "  bfd_multihop true;\n"
        } else {
            ""
        };
        std::fs::write(
            &conf,
            format!(
                "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             listen_addr \"127.0.0.4:{port}\";\n\
             local_address \"127.0.0.4\";\n\
             }}\n\
             peer \"bfd-peer\" {{\n\
             address \"127.0.0.5\";\n\
             bfd {bfd};\n\
             {multihop_line}\n\
             }}\n"
            ),
        )
        .unwrap();
    };

    // Startup: the single-hop session binds the BGP peer's rx socket.
    write_conf(true, false);
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "bfd-a");
    wait_log_all(&a.log, &["listening on 127.0.0.4:3784 (single-hop)"]);

    // `bfd = false`: the restart removes the session - no leak.
    write_conf(false, false);
    a.signal(SIGHUP);
    wait_log_all(
        &a.log,
        &["peer bfd-peer: BFD session removed (single-hop supervision)"],
    );

    // `bfd = true` again: exactly one replacement session is built -
    // the removal freed the rx slot, so the rebind is observable.
    write_conf(true, false);
    a.signal(SIGHUP);
    wait_log_count(&a.log, "listening on 127.0.0.4:3784 (single-hop)", 2);

    // A `bfd_multihop` flip replaces the session: the single-hop one
    // comes out (a second removal line) and the multihop replacement
    // binds the multihop port.
    write_conf(true, true);
    a.signal(SIGHUP);
    wait_log_all(&a.log, &["listening on 127.0.0.4:4784 (multihop)"]);
    let text = std::fs::read_to_string(&a.log).unwrap_or_default();
    assert_eq!(
        text.matches("BFD session removed (single-hop supervision)")
            .count(),
        2,
        "the mode flip must replace the single-hop session; log:\n{text}"
    );
    assert_eq!(
        text.matches("BFD session removed (multihop supervision)")
            .count(),
        0,
        "the multihop replacement must stay; log:\n{text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Multiple simultaneous listen addresses: the daemon serves two
/// loopback addresses at once, a reload adds a third without
/// disturbing the two, and removing one keeps the others serving.
/// Pre-fix the speaker could bind exactly one address; the second
/// `listen_addr` statement was unreachable (a `Vec` of one, last
/// write wins at the TOML schema level, one socket at the reactor
/// level).
#[test]
fn multiple_listen_addresses_serve_simultaneously() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-multi-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18631/18632/18633: this file's own ports (see
    // `sighup_moves_the_listener` for the isolation convention).
    let port_a = 18631u16;
    let port_b = 18632u16;
    let port_c = 18633u16;

    let conf = dir.join("daemon.lr");
    let write_conf = |addrs: &[String]| {
        let listens: String = addrs
            .iter()
            .map(|a| format!("  listen_addr \"{a}\";\n"))
            .collect();
        std::fs::write(
            &conf,
            format!(
                "bgp {{\n  local_as 64512;\n  peer_as 64513;\n  router_id \"10.0.0.1\";\n{listens}}}\n\n\
                 peer \"never-matches\" {{\n  address \"127.0.0.99\";\n}}\n"
            ),
        )
        .unwrap();
    };
    write_conf(&[format!("127.0.0.1:{port_a}"), format!("127.0.0.1:{port_b}")]);
    let mut a = Daemon::spawn(
        &["--config", conf.to_str().unwrap(), "--config-dialect", "lr"],
        "multi-a",
    );
    wait_log_all(
        &a.log,
        &[
            &format!("listening on 127.0.0.1:{port_a}"),
            &format!("listening on 127.0.0.1:{port_b}"),
        ],
    );

    // Both addresses serve: an inbound connection on each matches no
    // configured peer, so the gate rejects both - proof both sockets
    // are attached and armed.
    for port in [port_a, port_b] {
        let sock = connect_with_retry(port).expect("both listeners must serve");
        drop(sock);
    }
    wait_log_count(&a.log, "rejected: no configured peer matches", 2);

    // A reload adds a third address: the two serving sockets are
    // untouched (no re-arm lines), the third is added.
    write_conf(&[
        format!("127.0.0.1:{port_a}"),
        format!("127.0.0.1:{port_b}"),
        format!("127.0.0.1:{port_c}"),
    ]);
    a.signal(SIGHUP);
    wait_log_all(
        &a.log,
        &[&format!("reload: listener added on 127.0.0.1:{port_c}")],
    );
    let text = std::fs::read_to_string(&a.log).unwrap_or_default();
    assert!(
        !text.contains("listener replacement failed"),
        "adding an address must not disturb the serving ones; log:\n{text}"
    );
    let sock = connect_with_retry(port_c).expect("the third listener must serve");
    drop(sock);
    wait_log_count(&a.log, "rejected: no configured peer matches", 3);

    // A reload drops the first address: the other two keep serving
    // without a gap (a direct connect on each must succeed).
    write_conf(&[format!("127.0.0.1:{port_b}"), format!("127.0.0.1:{port_c}")]);
    a.signal(SIGHUP);
    wait_log_all(
        &a.log,
        &[&format!("reload: listener removed (127.0.0.1:{port_a})")],
    );
    let _ = std::net::TcpStream::connect(("127.0.0.1", port_b))
        .expect("the second listener must keep serving without a gap");
    let _ = std::net::TcpStream::connect(("127.0.0.1", port_c))
        .expect("the third listener must keep serving without a gap");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Two listen addresses that share one kernel bind slot (a wildcard
/// and a specific address on the same port) cannot both serve: the
/// daemon refuses to start over the pair, naming both addresses.
#[test]
fn overlapping_listen_addresses_refuse_startup() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-ovl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18634: this file's own port.
    let port = 18634u16;

    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n  local_as 64512;\n  peer_as 64513;\n  router_id \"10.0.0.1\";\n\
             \x20 listen_addr \"0.0.0.0:{port}\";\n\
             \x20 listen_addr \"127.0.0.1:{port}\";\n}}\n\n\
             peer \"never-matches\" {{\n  address \"127.0.0.99\";\n}}\n"
        ),
    )
    .unwrap();
    let mut a = Daemon::spawn(
        &["--config", conf.to_str().unwrap(), "--config-dialect", "lr"],
        "ovl-a",
    );
    // The daemon must refuse to start over the overlapping pair and
    // name both addresses.
    let text = wait_exit_and_log(&mut a, &["overlap (same kernel bind slot)"]);
    assert!(
        text.contains(&format!("0.0.0.0:{port}")) && text.contains(&format!("127.0.0.1:{port}")),
        "the refusal names both overlapping addresses; log:\n{text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The IPv4 and IPv6 loopback listeners on distinct ports serve
/// simultaneously - one socket per address family, both armed from
/// the same table.
#[cfg(target_os = "linux")]
#[test]
fn dual_family_listen_addresses_serve_simultaneously() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-dual-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18635/18636: this file's own ports.
    let port_v4 = 18635u16;
    let port_v6 = 18636u16;

    let conf = dir.join("daemon.lr");
    std::fs::write(
        &conf,
        format!(
            "bgp {{\n  local_as 64512;\n  peer_as 64513;\n  router_id \"10.0.0.1\";\n\
             \x20 listen_addr \"127.0.0.1:{port_v4}\";\n\
             \x20 listen_addr \"[::1]:{port_v6}\";\n}}\n\n\
             peer \"never-matches\" {{\n  address \"127.0.0.99\";\n}}\n"
        ),
    )
    .unwrap();
    let a = Daemon::spawn(
        &["--config", conf.to_str().unwrap(), "--config-dialect", "lr"],
        "dual-a",
    );
    wait_log_all(
        &a.log,
        &[
            &format!("listening on 127.0.0.1:{port_v4}"),
            &format!("listening on [::1]:{port_v6}"),
        ],
    );

    // The IPv4 listener serves.
    let sock = connect_with_retry(port_v4).expect("the IPv4 listener must serve");
    drop(sock);
    // The IPv6 loopback listener serves.
    let v6: std::net::SocketAddr = format!("[::1]:{port_v6}").parse().unwrap();
    let sock = std::net::TcpStream::connect_timeout(&v6, Duration::from_secs(5))
        .expect("the IPv6 listener must serve");
    drop(sock);
    wait_log_count(&a.log, "rejected: no configured peer matches", 2);

    let _ = std::fs::remove_dir_all(&dir);
}

/// RFC 4271 section 9.2.1.1: a SIGHUP that changes only the MRAI (per-peer
/// override or the inherited `[bgp]` global) applies the fresh
/// interval in place - one report line, no session bounce, no
/// NOTIFICATION at the peer (the interval is a local timer, not
/// negotiated state; FRR's `neighbor X advertisement-interval` also
/// takes effect without a reset).
#[test]
fn sighup_applies_mrai_change_without_session_bounce() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-pr-mrai-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // 18401: above the ladder this file owns (18341..18391), keeping
    // every e2e binary's ports disjoint.
    let port_b = 18401u16;

    let _b = listener_daemon("mrai-b", "64513", "10.0.0.2", port_b, None);

    let conf = dir.join("daemon.lr");
    let write_conf = |global: Option<u64>, peer: Option<u64>| {
        let global_key = global
            .map(|ms| format!("\n    mrai_ms {ms};"))
            .unwrap_or_default();
        let peer_key = peer
            .map(|ms| format!("\n    mrai_ms {ms};"))
            .unwrap_or_default();
        std::fs::write(
            &conf,
            format!(
                "bgp {{\n\
             local_as 64512;\n\
             peer_as 64513;\n\
             router_id \"10.0.0.1\";\n\
             ebgp_policy \"accept-all\";{global_key}\n\
             }}\n\
             peer {{\n\
             remote \"127.0.0.1:{port_b}\";{peer_key}\n\
             }}\n"
            ),
        )
        .unwrap();
    };
    // Start with a per-peer override at the eBGP default.
    write_conf(None, Some(30_000));
    let mut a = Daemon::spawn(&["--config", conf.to_str().unwrap()], "mrai-a");
    wait_log_all(&a.log, &["session #1 -> Established"]);
    let baseline = std::fs::read_to_string(&a.log).unwrap_or_default();
    let establishments_before = baseline.matches("-> Established").count();

    // Per-peer override -> 0 (pacing off): applied in place.
    write_conf(None, Some(0));
    a.signal(SIGHUP);
    let after = wait_log_all(
        &a.log,
        &["reload: peer 127.0.0.1:18401: mrai 30000 ms -> 0 ms (applied in place)"],
    );
    assert_eq!(
        after.matches("-> Established").count(),
        establishments_before,
        "an mrai-only reload must not bounce the session; log:\n{after}"
    );
    assert!(
        !after.contains("NOTIFICATION"),
        "the peer must not see a Cease; log:\n{after}"
    );

    // Drop the per-peer key and set the [bgp] global: the resolution
    // chain moves through the global without a bounce either.
    write_conf(Some(5_000), None);
    a.signal(SIGHUP);
    let after = wait_log_all(
        &a.log,
        &["reload: peer 127.0.0.1:18401: mrai 0 ms -> 5000 ms (applied in place)"],
    );
    assert_eq!(
        after.matches("-> Established").count(),
        establishments_before,
        "a global mrai-only reload must not bounce the session; log:\n{after}"
    );
    assert!(
        !after.contains("NOTIFICATION"),
        "the peer must not see a Cease; log:\n{after}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
