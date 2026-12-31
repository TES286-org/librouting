//! End-to-end tests for the Prometheus `/metrics` HTTP endpoint
//!.
//!
//! Each test spawns the real `lr-daemon` binary
//! (`CARGO_BIN_EXE_lr-daemon`) on a loopback port with
//! `--metrics-addr`, then scrapes `GET /metrics` over HTTP and asserts
//! the Prometheus text exposition format. The same shape
//! `daemon_runtime.rs` uses for the API-socket round-trip tests;
//! the difference is the client side is plain `std::net::TcpStream`
//! (no Unix domain socket), since Prometheus scrapes over TCP.
//!
//! The metrics module binds a plain TCP listener, so the
//! suite is gated on the daemon binary being available - Unix and
//! Windows. The kernel-gated tests in `crates/lr-osroute/tests/`
//! stay Linux-only at the file level; this suite has no such
//! platform dependency.

#![cfg(any(unix, windows))]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const DAEMON: &str = env!("CARGO_BIN_EXE_lr-daemon");

/// `DETACHED_PROCESS` - Windows-only. See the comment on the same
/// constant in `lrctl_windows.rs` for the full rationale: the daemon
/// is created without a console so no console events (`CTRL_C`,
/// `CTRL_BREAK`, `CTRL_CLOSE`, `CTRL_LOGOFF`, `CTRL_SHUTDOWN`) reach
/// it. `CREATE_NEW_PROCESS_GROUP` is kept as a belt-and-braces
/// complement. Applied on Windows only; the Unix path relies on the
/// process group the test runner already sets up.
#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x00000008;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x00000200;

/// A spawned `lr-daemon` with its log file path so the test can wait
/// for the "metrics endpoint on" marker before scraping.
struct Daemon {
    child: std::process::Child,
    log: std::path::PathBuf,
}

impl Daemon {
    fn spawn(args: &[&str], tag: &str) -> Self {
        static LOG_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = LOG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let log = std::env::temp_dir().join(format!(
            "lr-metrics-test-{tag}-{}-{seq}.log",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&log);
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .expect("create log file");
        let mut cmd = Command::new(DAEMON);
        // The per-route records these tests wait on as convergence
        // markers sit at Debug severity by default; the daemons opt in.
        cmd.args(args)
            .args(["--log-target", "rib=debug"])
            .stdout(Stdio::from(log_file.try_clone().expect("clone stdout")))
            .stderr(Stdio::from(log_file));
        #[cfg(windows)]
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
        let child = cmd.spawn().expect("spawn lr-daemon");
        Self { child, log }
    }

    /// Block until the daemon's log contains `needle` (15 s deadline).
    fn wait_log(&self, needle: &str, what: &str) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Ok(text) = std::fs::read_to_string(&self.log) {
                if text.contains(needle) {
                    return;
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
        let text = std::fs::read_to_string(&self.log).unwrap_or_default();
        panic!("daemon did not report '{what}' within 15 s; log:\n{text}");
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        // Belt-and-braces: a panic before shutdown leaves the daemon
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

/// Pick a free TCP port on loopback by binding to port 0 (the kernel
/// assigns an ephemeral port), reading the assigned port, then dropping
/// the listener. The daemon's metrics listener rebinds it; the brief
/// window between this bind and the daemon's bind is racy, but the
/// daemon sets `SO_REUSEADDR` (the macOS fix `1862a91`) so a stale
/// TIME_WAIT does not block the rebind.
///
/// Using port 0 avoids collisions with other CI jobs that might pick
/// the same fixed port range - the kernel's ephemeral port allocator
/// is the single source of truth.
fn free_port() -> u16 {
    // Bind to :0, let the kernel pick, read the port, drop the listener.
    // Retry a few times in case the port is grabbed between drop and the
    // daemon's bind (extremely rare, but seen on macOS CI runners under
    // load).
    for _ in 0..5 {
        if let Ok(listener) = std::net::TcpListener::bind("127.0.0.1:0") {
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            // Brief sleep to let the kernel release the port before
            // the daemon rebinds it. Without this, macOS can return
            // EADDRINUSE on the immediate rebind even with SO_REUSEADDR.
            std::thread::sleep(std::time::Duration::from_millis(10));
            return port;
        }
    }
    panic!("could not bind a free port after 5 attempts");
}

/// Outcome of waiting for the daemon's "metrics endpoint on" marker:
/// the endpoint came up, or the daemon died because a port probed by
/// [`free_port`] was stolen by a concurrently-running test before the
/// daemon could bind it.
enum EndpointWait {
    Up,
    PortStolen,
}

/// Wait (15 s deadline, the same budget [`Daemon::wait_log`] uses)
/// for the daemon's "metrics endpoint on" marker. A daemon exit whose
/// log carries `Address already in use` is classified as
/// [`EndpointWait::PortStolen`] so the caller can re-probe and
/// respawn: the probe -> drop -> rebind hand-off in [`free_port`] is
/// racy under nextest's one-test-per-process parallelism, where every
/// daemon-spawning suite in the workspace is probing the same
/// ephemeral range (seen on the shared RISC-V CI runner, where daemon
/// startup takes seconds - a wide window for a thief). The daemon is
/// right to exit (the operator asked for that exact port); the test
/// is what must retry. Any other exit or the deadline passing panics
/// with the log, exactly like `wait_log`.
fn wait_endpoint_up(d: &mut Daemon) -> EndpointWait {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let text = std::fs::read_to_string(&d.log).unwrap_or_default();
        if text.contains("metrics endpoint on") {
            return EndpointWait::Up;
        }
        if text.contains("Address already in use") {
            return EndpointWait::PortStolen;
        }
        if let Ok(Some(_)) = d.child.try_wait() {
            // The process is dead, so its output is complete - re-read
            // once before deciding: the bind-error line may have landed
            // after the poll above read the file.
            let text = std::fs::read_to_string(&d.log).unwrap_or_default();
            if text.contains("Address already in use") {
                return EndpointWait::PortStolen;
            }
            panic!("daemon exited before the metrics endpoint came up; log:\n{text}");
        }
        if Instant::now() > deadline {
            panic!("daemon did not report 'metrics endpoint up' within 15 s; log:\n{text}");
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Spawn a daemon with this suite's common base flags (`--local-as
/// 64512 --peer-as 64513 --router-id 10.0.0.1`) plus `extra`, on two
/// freshly probed loopback ports (`--listen` and `--metrics-addr`),
/// and block until the metrics endpoint reports up. Returns the
/// daemon and its metrics address. Both ports are re-probed and the
/// spawn retried (bounded) when a probed port is stolen - see
/// [`EndpointWait::PortStolen`].
fn spawn_metrics_daemon(extra: &[&str], tag: &str) -> (Daemon, String) {
    let mut last_log = String::new();
    for _ in 0..3 {
        let port = free_port();
        let metrics_addr = format!("127.0.0.1:{port}");
        let listen = format!("127.0.0.1:{}", free_port());
        let mut args: Vec<&str> = vec![
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--listen",
            &listen,
            "--metrics-addr",
            &metrics_addr,
        ];
        args.extend_from_slice(extra);
        let mut d = Daemon::spawn(&args, tag);
        match wait_endpoint_up(&mut d) {
            EndpointWait::Up => return (d, metrics_addr),
            EndpointWait::PortStolen => {
                // The daemon exited on the stolen bind; `d`'s Drop
                // reaps it. Remember the log for the final diagnostic.
                last_log = std::fs::read_to_string(&d.log).unwrap_or_default();
            }
        }
    }
    panic!("a probed port was stolen by a concurrent test 3 times; last log:\n{last_log}");
}

/// One HTTP round trip: send `GET <path> HTTP/1.0`, return the raw
/// response bytes (status line + headers + body). A 5 s deadline
/// mirrors `daemon_runtime.rs::api_ask`. Retries on
/// `ConnectionReset` / `ConnectionAborted` (up to 3 attempts with a
/// 250 ms gap) - the metrics server's hand-rolled HTTP/1.0 listener
/// runs on a per-connection thread, and on a loaded macOS CI runner
/// the kernel occasionally resets the connection while the client is
/// mid-read. The retry absorbs the transient reset without losing
/// the test's diagnostic on a real failure (the last attempt's
/// panic message surfaces).
fn http_get(addr: &str, path: &str) -> String {
    for attempt in 0..3 {
        match http_get_once(addr, path) {
            Ok(body) => return body,
            Err(e) if is_transient_reset(&e) && attempt < 2 => {
                thread::sleep(Duration::from_millis(250));
                continue;
            }
            Err(e) => panic!("read response: {e}"),
        }
    }
    unreachable!("retry loop exits via return or panic")
}

/// One attempt at the HTTP round-trip, factored out of [`http_get`]
/// so the retry loop can call it cleanly.
fn http_get_once(addr: &str, path: &str) -> std::io::Result<String> {
    let mut conn = TcpStream::connect(addr)?;
    conn.set_read_timeout(Some(Duration::from_secs(5)))?;
    conn.set_write_timeout(Some(Duration::from_secs(5)))?;
    write!(
        conn,
        "GET {path} HTTP/1.0\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    conn.flush()?;
    let mut buf = Vec::new();
    conn.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// `ConnectionReset` (errno 54 on macOS, 104 on Linux) and
/// `ConnectionAborted` (errno 53 on macOS, 103 on Linux) are the
/// transient TCP errors the hand-rolled HTTP listener can surface
/// when the per-connection thread closes the socket while the client
/// is still reading. `UnexpectedEof` covers the case where the
/// server closed after a partial write (the client got the headers
/// but not the full body).
fn is_transient_reset(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::UnexpectedEof
    )
}

/// Split an HTTP response into (status_line, headers, body).
fn split_response(resp: &str) -> (&str, Vec<&str>, &str) {
    // Find the blank line that separates headers from body.
    let split = resp.find("\r\n\r\n").unwrap_or(resp.len());
    let head = &resp[..split];
    let body = if split < resp.len() {
        &resp[split + 4..]
    } else {
        ""
    };
    let mut lines = head.lines();
    let status = lines.next().unwrap_or("");
    let headers: Vec<&str> = lines.collect();
    (status, headers, body)
}

/// `GET /metrics` returns the full Prometheus exposition with the
/// daemon's identity, uptime, session/RIB/ROA counters.
#[test]
fn metrics_endpoint_serves_prometheus_exposition() {
    let (_d, metrics_addr) = spawn_metrics_daemon(&["--network", "203.0.113.0/24"], "metrics");

    let resp = http_get(&metrics_addr, "/metrics");
    let (status, headers, body) = split_response(&resp);
    assert!(
        status.starts_with("HTTP/1.0 200"),
        "status line: {status}; full response:\n{resp}"
    );
    assert!(
        headers
            .iter()
            .any(|h| h.starts_with("Content-Type:") && h.contains("text/plain")),
        "Content-Type header missing or wrong: {headers:?}"
    );
    // Prometheus exposition format requires the version=0.0.4 marker.
    assert!(
        headers.iter().any(|h| h.contains("version=0.0.4")),
        "Content-Type should declare version=0.0.4: {headers:?}"
    );

    // Every metric we expose must carry HELP + TYPE.
    for metric in [
        "lr_info",
        "lr_uptime_seconds",
        "lr_sessions_total",
        "lr_established_sessions",
        "lr_rib_entries",
        "lr_adj_rib_in_entries",
    ] {
        assert!(
            body.contains(&format!("# HELP {metric} ")),
            "body missing HELP for {metric}; body:\n{body}"
        );
        assert!(
            body.contains(&format!("# TYPE {metric} gauge")),
            "body missing TYPE for {metric}; body:\n{body}"
        );
    }

    // Identity gauge carries the daemon's local_as, peer_as,
    // router_id, config_path and config_dialect. The version string
    // tracks the workspace version in Cargo.toml. The peer_as and
    // config_path labels were added in 1.3.0; the config_dialect
    // label landed in the issue #101 deprecation-cleanup pass - pin
    // them so a future rename breaks loudly. A daemon started without
    // a config file stamps an empty dialect.
    assert!(
        body.contains(&format!(
            "lr_info{{version=\"{}\",local_as=\"64512\",peer_as=\"64513\",router_id=\"10.0.0.1\",config_path=\"(none)\",config_dialect=\"\"}} 1",
            env!("CARGO_PKG_VERSION")
        )),
        "lr_info line missing or wrong; body:\n{body}"
    );
    // The deprecation gauge left with the TOML dialect it tracked.
    assert!(
        !body.contains("lr_config_dialect_deprecated"),
        "the deprecation gauge is gone with its dialect; body:\n{body}"
    );

    // One BGP session, Idle (no peer connecting).
    assert!(
        body.contains("lr_sessions_total{kind=\"bgp\",state=\"Idle\"} 1"),
        "sessions_total line missing or wrong; body:\n{body}"
    );
    assert!(
        body.contains("lr_established_sessions{kind=\"bgp\"} 0"),
        "established_sessions line missing or wrong; body:\n{body}"
    );

    // The Loc-RIB carries the originated network. The total may be
    // higher because the daemon also installs connected routes from
    // the kernel interface enumeration (`install_connected` - BIRD
    // `protocol direct` / FRR `redistribute connected` parity) -
    // every non-loopback UP interface the host has contributes one
    // entry per address. The BGP-protocol counter still pins to
    // exactly 1 (the `--network 203.0.113.0/24` originated route); a
    // CI runner with an extra interface would otherwise break this
    // test on the total.
    assert!(
        body.contains("lr_rib_entries_by_protocol{protocol=\"bgp\"} 1"),
        "rib_entries_by_protocol {{ protocol=bgp }} line missing or wrong; body:\n{body}"
    );
    assert!(
        body.contains("lr_rib_entries ") && !body.contains("lr_rib_entries 0\n"),
        "rib_entries line missing or zero; body:\n{body}"
    );

    // The ROA store is present (the BGP daemon always builds a
    // `RoaStore`, even when empty), so lr_roa_entries appears.
    assert!(
        body.contains("# TYPE lr_roa_entries gauge"),
        "lr_roa_entries TYPE line missing; body:\n{body}"
    );
    assert!(
        body.contains("lr_roa_entries 0"),
        "lr_roa_entries value missing or wrong; body:\n{body}"
    );
}

/// `GET /` returns a one-line pointer to `/metrics` so an operator
/// pointing a browser at the endpoint sees something useful.
#[test]
fn metrics_root_returns_pointer() {
    let (_d, metrics_addr) = spawn_metrics_daemon(&[], "root");

    let resp = http_get(&metrics_addr, "/");
    let (status, _headers, body) = split_response(&resp);
    assert!(
        status.starts_with("HTTP/1.0 200"),
        "status line: {status}; full response:\n{resp}"
    );
    assert!(
        body.contains("/metrics"),
        "root body should point to /metrics; body:\n{body}"
    );
}

/// `GET /nonexistent` returns `404 Not Found`.
#[test]
fn metrics_unknown_path_returns_404() {
    let (_d, metrics_addr) = spawn_metrics_daemon(&[], "404");

    let resp = http_get(&metrics_addr, "/nonexistent");
    let (status, _headers, body) = split_response(&resp);
    assert!(
        status.starts_with("HTTP/1.0 404"),
        "status line: {status}; full response:\n{resp}"
    );
    assert!(
        body.contains("not found"),
        "404 body should say 'not found'; body:\n{body}"
    );
}

/// A `POST` (or any non-GET method) returns `404` - the endpoint
/// serves only `GET`.
#[test]
fn metrics_rejects_non_get_methods() {
    let (_d, metrics_addr) = spawn_metrics_daemon(&[], "post");

    let mut conn = TcpStream::connect(&metrics_addr).expect("connect");
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    conn.set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(conn, "POST /metrics HTTP/1.0\r\nHost: x\r\n\r\n").unwrap();
    conn.flush().unwrap();
    let mut buf = Vec::new();
    conn.read_to_end(&mut buf).unwrap();
    let resp = String::from_utf8_lossy(&buf).into_owned();
    let (status, _headers, _body) = split_response(&resp);
    assert!(
        status.starts_with("HTTP/1.0 404"),
        "non-GET should 404; status: {status}"
    );
}

/// The metrics endpoint is **opt-in** - without `--metrics-addr` the
/// daemon does not start one. Verify by checking the daemon's log
/// for the absence of the "metrics endpoint on" marker.
#[test]
fn metrics_disabled_by_default() {
    let d = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--listen",
            &format!("127.0.0.1:{}", free_port()),
        ],
        "disabled",
    );
    // Wait for the daemon to come up (it prints the banner early).
    d.wait_log("librouting daemon (lr-daemon)", "daemon up");
    // Give the daemon a moment to potentially start a metrics thread
    // (it should not). 500 ms is well past the metrics thread spawn
    // point in the daemon's startup sequence.
    thread::sleep(Duration::from_millis(500));
    let log = std::fs::read_to_string(&d.log).unwrap_or_default();
    assert!(
        !log.contains("metrics endpoint on"),
        "metrics endpoint should not start without --metrics-addr; log:\n{log}"
    );
}

/// The metrics exposition is **stable across scrapes** - the same
/// daemon scraped twice within a short window produces the same
/// metric ordering (BTreeMap-sorted) so a Prometheus federation
/// query does not see label churn.
#[test]
fn metrics_exposition_is_stable_across_scrapes() {
    let (_d, metrics_addr) = spawn_metrics_daemon(&["--network", "203.0.113.0/24"], "stable");

    let resp1 = http_get(&metrics_addr, "/metrics");
    // Brief pause - the uptime value may tick by one second between
    // scrapes; we strip the uptime line before comparing.
    thread::sleep(Duration::from_millis(300));
    let resp2 = http_get(&metrics_addr, "/metrics");

    let strip_uptime = |resp: &str| -> String {
        resp.lines()
            .filter(|l| {
                // Strip the daemon uptime (ticks by the second)
                // and the process-memory gauges (RSS in particular
                // fluctuates as the allocator mmap-sbrk-munmaps
                // between scrapes - the values are not stable, and
                // the stability test is about the exposition shape,
                // not the instantaneous memory footprint). The
                // `Content-Length:` HTTP header is stripped too
                // because it depends on the body length, which in
                // turn depends on the (volatile) byte count of the
                // RSS / VmSize values.
                !l.starts_with("lr_uptime_seconds")
                    && !l.contains("lr_uptime_seconds")
                    && !l.starts_with("lr_process_resident_bytes")
                    && !l.starts_with("lr_process_virtual_bytes")
                    && !l.starts_with("Content-Length:")
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(
        strip_uptime(&resp1),
        strip_uptime(&resp2),
        "exposition should be stable across scrapes (modulo uptime)"
    );
}

/// A bind failure (port already in use) is fatal: the daemon exits
/// non-zero with a "metrics endpoint" error on stderr.
#[test]
fn metrics_bind_failure_is_fatal() {
    // Occupy a port with a listener the daemon cannot have (it holds
    // the bind for the test's lifetime).
    let squatter = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = squatter.local_addr().unwrap();
    let port = addr.port();
    // Drop the listener's address into the daemon's path - the daemon
    // will try to bind and fail with EADDRINUSE.
    let metrics_addr = format!("127.0.0.1:{port}");
    let mut d = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--listen",
            &format!("127.0.0.1:{}", free_port()),
            "--metrics-addr",
            &metrics_addr,
        ],
        "bindfail",
    );
    // Wait for the daemon to exit (failure is synchronous - the
    // spawn_metrics call returns Err before the daemon enters its
    // main loop).
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut exit_ok = false;
    let mut log_text = String::new();
    while Instant::now() < deadline {
        match d.child.try_wait() {
            Ok(Some(status)) => {
                exit_ok = status.code() != Some(0);
                log_text = std::fs::read_to_string(&d.log).unwrap_or_default();
                break;
            }
            Ok(None) => thread::sleep(Duration::from_millis(100)),
            Err(_) => break,
        }
    }
    // Drop the squatter so the daemon could have bound - but the
    // daemon should have already exited.
    drop(squatter);
    assert!(
        exit_ok,
        "daemon should exit non-zero on metrics bind failure"
    );
    assert!(
        log_text.contains("metrics endpoint") && log_text.contains("bind"),
        "log should mention the bind failure; log:\n{log_text}"
    );
}

/// Use `BufRead::read_line` somewhere so the `BufRead` import is not
/// flagged as unused. The metrics tests above use `read_to_end`
/// instead; this is a compile-time guard for the import.
#[allow(dead_code)]
fn _bufread_used(reader: &mut BufReader<&[u8]>) -> String {
    let mut line = String::new();
    reader.read_line(&mut line).ok();
    line
}

/// Two daemons exchange real UPDATEs over TCP with DSL filter bindings
/// on the subject daemon; a scrape then shows the D12.4 observability:
/// per-session UPDATE counters that moved in both directions and
/// filter-eval histograms that recorded the import/export evaluations
///.
#[test]
fn metrics_updates_and_filter_histograms() {
    let dir = std::env::temp_dir().join(format!("lr-metrics-d124-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bgp_port = 18410u16;

    // A: AS64512, listens for B, originates 203.0.113.0/24, runs an
    // import + export DSL filter on the B peer, exports metrics.
    // The filter bindings double as the peer's RFC 8212 explicit
    // policy (both directions bound - no default-deny warning).
    // The metrics address rides inside the config file, so the
    // flag-based `spawn_metrics_daemon` helper cannot be reused; the
    // same stolen-probed-port retry applies (see
    // [`EndpointWait::PortStolen`]).
    let conf = dir.join("daemon.lr");
    let write_conf = |conf: &std::path::Path, metrics_addr: &str| {
        std::fs::write(
            conf,
            format!(
                "metrics_addr \"{metrics_addr}\";\n\n\
                 bgp {{\n\
                 local_as 64512;\n\
                 peer_as 64513;\n\
                 router_id \"10.0.0.1\";\n\
                 listen_addr \"127.0.0.1:{bgp_port}\";\n\
                 local_address \"192.0.2.1\";\n\
                 networks [\"203.0.113.0/24\"];\n\
                 }}\n\n\
                 filter \"from-b\" {{\n\
                 accept;\n\
                 }}\n\n\
                 filter \"to-b\" {{\n\
                 accept;\n\
                 }}\n\n\
                 peer \"b\" {{\n\
                 address \"127.0.0.1\";\n\
                 import_filter \"from-b\";\n\
                 export_filter \"to-b\";\n\
                 }}\n"
            ),
        )
        .unwrap();
    };
    let mut a = None;
    let mut metrics_addr = String::new();
    for _ in 0..3 {
        let port = free_port();
        metrics_addr = format!("127.0.0.1:{port}");
        write_conf(&conf, &metrics_addr);
        let mut d = Daemon::spawn(&["--config", conf.to_str().unwrap()], "d124-a");
        if matches!(wait_endpoint_up(&mut d), EndpointWait::Up) {
            a = Some(d);
            break;
        }
        // A probed port was stolen - re-probe, rewrite the config
        // with the fresh metrics address and respawn.
    }
    let a = a.unwrap_or_else(|| panic!("a probed port was stolen by a concurrent test 3 times"));
    a.wait_log("listening on", "BGP listener up");

    // B: AS64513, dials A, originates 198.51.100.0/24. Plain peer
    // (the accept-all deviation) - A's filters are the subject.
    let b = Daemon::spawn(
        &[
            "--local-as",
            "64513",
            "--peer-as",
            "64512",
            "--router-id",
            "10.0.0.2",
            "--peer",
            &format!("127.0.0.1:{bgp_port}"),
            "--local-address",
            "192.0.2.2",
            "--network",
            "198.51.100.0/24",
            "--ebgp-policy",
            "accept-all",
        ],
        "d124-b",
    );

    // Both directions carry a real prefix.
    a.wait_log("route installed 198.51.100.0/24", "A learned B's prefix");
    b.wait_log("route installed 203.0.113.0/24", "B learned A's prefix");

    let resp = http_get(&metrics_addr, "/metrics");
    let (status, _headers, body) = split_response(&resp);
    assert!(status.starts_with("HTTP/1.0 200"), "status: {status}");

    // Per-session UPDATE counters: the series exists with A's peer
    // label and both directions have moved (each side's initial dump
    // EoR + the real advertisement => >= 2 in each direction).
    assert!(
        body.contains("# TYPE lr_bgp_updates_total counter"),
        "UPDATE counter TYPE line missing; body:\n{body}"
    );
    let rx = body
        .lines()
        .find(|l| l.starts_with("lr_bgp_updates_total{") && l.contains("direction=\"received\""))
        .unwrap_or_else(|| panic!("no received-direction series; body:\n{body}"));
    let tx = body
        .lines()
        .find(|l| l.starts_with("lr_bgp_updates_total{") && l.contains("direction=\"sent\""))
        .unwrap_or_else(|| panic!("no sent-direction series; body:\n{body}"));
    assert!(
        rx.contains("peer=\"b\""),
        "series should carry the configured peer label; line: {rx}"
    );
    let rx_n: u64 = rx.rsplit(' ').next().unwrap().parse().unwrap();
    let tx_n: u64 = tx.rsplit(' ').next().unwrap().parse().unwrap();
    assert!(rx_n >= 2, "received UPDATEs (EoR + advertisement): {rx_n}");
    assert!(tx_n >= 2, "sent UPDATEs (EoR + advertisement): {tx_n}");

    // Filter histograms: both bound filters recorded evaluations.
    assert!(
        body.contains("# TYPE lr_filter_eval_duration_seconds histogram"),
        "histogram TYPE line missing; body:\n{body}"
    );
    let import_count = body
        .lines()
        .find(|l| {
            l.starts_with("lr_filter_eval_duration_seconds_count{")
                && l.contains("direction=\"import\"")
                && l.contains("filter=\"from-b\"")
        })
        .unwrap_or_else(|| panic!("no import filter series; body:\n{body}"));
    let export_count = body
        .lines()
        .find(|l| {
            l.starts_with("lr_filter_eval_duration_seconds_count{")
                && l.contains("direction=\"export\"")
                && l.contains("filter=\"to-b\"")
        })
        .unwrap_or_else(|| panic!("no export filter series; body:\n{body}"));
    let in_n: u64 = import_count.rsplit(' ').next().unwrap().parse().unwrap();
    let out_n: u64 = export_count.rsplit(' ').next().unwrap().parse().unwrap();
    assert!(in_n >= 1, "import filter evaluated at least once: {in_n}");
    assert!(out_n >= 1, "export filter evaluated at least once: {out_n}");
    // Bucket lines are present and cumulative (the +Inf bucket equals
    // the count - checked via the largest le bucket line).
    let import_inf = body
        .lines()
        .find(|l| {
            l.starts_with("lr_filter_eval_duration_seconds_bucket{")
                && l.contains("direction=\"import\"")
                && l.contains("le=\"0.010000000\"")
        })
        .unwrap_or_else(|| panic!("no top-bucket line; body:\n{body}"));
    let inf_n: u64 = import_inf.rsplit(' ').next().unwrap().parse().unwrap();
    assert_eq!(inf_n, in_n, "top bucket must equal the series count");

    // Counters move between scrapes: trigger another UPDATE (B flaps
    // nothing - just re-scrape after the periodic MRAI-less steady
    // state; instead verify monotonicity by scraping again: the same
    // or higher values, never lower).
    let resp2 = http_get(&metrics_addr, "/metrics");
    let (_, _, body2) = split_response(&resp2);
    let rx2_n: u64 = body2
        .lines()
        .find(|l| l.starts_with("lr_bgp_updates_total{") && l.contains("direction=\"received\""))
        .map(|l| l.rsplit(' ').next().unwrap().parse().unwrap())
        .unwrap_or(rx_n);
    assert!(rx2_n >= rx_n, "counters are monotonic: {rx2_n} >= {rx_n}");

    let _ = std::fs::remove_dir_all(&dir);
}
