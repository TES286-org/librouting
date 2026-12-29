//! End-to-end coverage for the six best-path selection knobs on the
//! real `lr-daemon` binary: `always-compare-med`,
//! `med-missing-as-worst`, `as-path-confed`, `ebgp-over-ibgp`,
//! `igp-metric` and `next-hop-self`.
//!
//! The selection effect of each knob is the `BestPath::compare` step
//! it drives, and those steps carry their own comparison tests in
//! `lr-bgp::best_path`. This suite verifies the surfaces around that:
//! each flag parses and the daemon starts, the DSL key reaches the
//! same place the flag does, and the startup posture names every knob
//! so an operator can audit at a glance. The status needle is the
//! wiring proof — a knob that never reached the router would print
//! its default.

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
            "lr-daemon-bpk-{tag}-{}-{seq}.log",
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
    }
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

/// The daemon defaults: every FRR-spelled opt-in off, both RFC 4271
/// §9.1.2.2 steps on, lr's NEXT_HOP tiebreak on. The startup posture
/// names all six so an operator can audit at a glance.
#[test]
fn defaults_show_up_in_status_printout() {
    let port_b = free_port();
    let _a = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--peer",
            &format!("127.0.0.1:{port_b}"),
            "--ebgp-policy",
            "accept-all",
        ],
        "defaults",
    );
    wait_log_all(
        &_a.log,
        &[
            "  best-path:   always-compare-med=false med-missing-as-worst=false as-path-confed=false",
            "               ebgp-over-ibgp=true igp-metric=true next-hop-self=true",
        ],
    );
}

/// Every flag pair parses and the startup posture carries the moved
/// values — the flipped flags reach the router (the status line reads
/// the configuration the router was built from).
#[test]
fn flags_move_the_posture() {
    let port_b = free_port();
    let _a = Daemon::spawn(
        &[
            "--local-as",
            "64512",
            "--peer-as",
            "64513",
            "--router-id",
            "10.0.0.1",
            "--peer",
            &format!("127.0.0.1:{port_b}"),
            "--ebgp-policy",
            "accept-all",
            "--always-compare-med",
            "--missing-med-as-infinity",
            "--count-confed-in-path-len",
            "--no-prefer-externals",
            "--no-compare-igp-metric",
            "--no-prefer-next-hop-self",
        ],
        "flags",
    );
    wait_log_all(
        &_a.log,
        &[
            "  best-path:   always-compare-med=true med-missing-as-worst=true as-path-confed=true",
            "               ebgp-over-ibgp=false igp-metric=false next-hop-self=false",
        ],
    );
}

/// The `.lr` DSL keys reach the same posture the flags do — a
/// file-driven deployment gets the identical surface.
#[test]
fn dsl_keys_move_the_posture() {
    let dir = std::env::temp_dir().join(format!("lr-daemon-bpk-cfg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create config dir");
    let config = dir.join("bestpath-keys.lr");
    std::fs::write(
        &config,
        "bgp {\n\
         local_as 64512;\n\
         peer_as 64513;\n\
         router_id 10.0.0.1;\n\
         ebgp_policy \"accept-all\";\n\
         always_compare_med true;\n\
         missing_med_as_infinity true;\n\
         count_confed_in_path_len true;\n\
         prefer_externals false;\n\
         compare_igp_metric false;\n\
         prefer_next_hop_self false;\n\
         }\n",
    )
    .expect("write config");
    let _a = Daemon::spawn(
        &["--config", config.to_str().expect("utf-8 path")],
        "dsl",
    );
    wait_log_all(
        &_a.log,
        &[
            "  best-path:   always-compare-med=true med-missing-as-worst=true as-path-confed=true",
            "               ebgp-over-ibgp=false igp-metric=false next-hop-self=false",
        ],
    );
}

/// Bind a free TCP port: the daemons here never establish a session
/// (no peer listens), so the port only needs to hold the outbound
/// dial the connector starts.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("local addr")
        .port()
}

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}
