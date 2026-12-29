//! The BMP surface of `lr-daemon`.
//!
//! Two directions share this module. `--protocol bmp` runs
//! [`run_bmp_collector`], the BMP collector mode: the daemon accepts
//! BMP sessions from routers and keeps an operational view of the
//! monitored peers. The opposite direction, [`spawn_bmp_sender`],
//! connects `--bmp-target` to a monitoring station and forwards every
//! BMP message the router emits (RFC 7854 Route Monitoring and the
//! Peer Up/Down events).

use std::collections::HashMap;
use std::io::Read;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant as WallClock};

use lr_core::addr::RouterId;
use lr_router::{DefaultRouter, RouterInstance};

use super::{
    bind_tcp_reuse, dispatch_signals, publish_and_log, resolve, spawn_api, spawn_metrics, Runtime,
};
use crate::daemon_config::DaemonConfig;
use crate::{signal, Component};

/// BMP collector mode (`--protocol bmp --listen ADDR:PORT`): the
/// monitoring-station side of RFC 7854 — accept BMP sessions from
/// routers (BIRD's `protocol bmp`, FRR's bmpbgpd), decode Peer Up/Down
/// and Route Monitoring, and mirror the observed prefixes into the
/// Loc-RIB so the runtime API (`routes`, `mrt <path>`) serves them like
/// any other source. One thread per BMP connection; BGP UPDATEs are
/// decoded with the `lr-bgp` codec (the 19-byte header included) and
/// withdrawals retract the corresponding entries.
///
/// Scope note: the Loc-RIB keys routes by prefix, so a prefix monitored
/// through several peers keeps the last-received path — the collector
/// is an operational view, not a full Adj-RIB-In replay (W5.3's
/// wire-parity harness will build that).
pub(crate) fn run_bmp_collector(cfg: &DaemonConfig, rid: RouterId) -> ExitCode {
    let Some(listen) = cfg.listen_addr() else {
        log_error!(Component::Bmp, "--protocol bmp requires --listen ADDR:PORT");
        return ExitCode::from(2);
    };
    let addr = match resolve(listen) {
        Some(a) => a,
        None => {
            log_error!(Component::Bmp, "invalid --listen address: {}", listen);
            return ExitCode::from(2);
        }
    };
    let listener = match bind_tcp_reuse(addr) {
        Ok(l) => l,
        Err(e) => {
            log_error!(Component::Bmp, "bind {} failed: {}", addr, e);
            return ExitCode::from(1);
        }
    };
    log_info!(Component::Bmp, "collector listening on {}", addr);
    if let Err(sig) = signal::init() {
        log_error!(
            Component::Daemon,
            "cannot install signal handlers (signal {})",
            sig
        );
        return ExitCode::from(1);
    }
    // Privileged work is done (the listener is bound): drop root
    // before the accept loop parses fully untrusted TCP input — the
    // same order every other engine runs (bind, drop, then the
    // management sockets). Without this, a `--protocol bmp` daemon
    // parsed the routers' BMP feeds as root and ignored `--user`.
    if let Err(e) = super::do_privdrop(cfg) {
        log_error!(Component::Daemon, "{e}");
        return ExitCode::from(1);
    }
    let running = Arc::new(AtomicBool::new(true));
    let router = Arc::new(RwLock::new(DefaultRouter::new()));
    let runtime = Arc::new(Runtime {
        event_bus: lr_router::event_bus::EventBus::new(),
        kernel_mirror: std::sync::OnceLock::new(),
        reload_gate: Arc::new(Mutex::new(())),
        reload_in_flight: Arc::new(AtomicBool::new(false)),
        reload: Arc::new({
            let config_path = cfg.config_path.clone();
            let config_dialect = cfg.config_dialect.clone();
            let identity = crate::daemon_config::ReloadIdentity::from_config(cfg);
            let surface_engines =
                crate::daemon_static_surface::SurfaceEngines::from_protocols(&cfg.protocol_set());
            let static_surface = cfg.config_path.as_deref().and_then(|path| {
                crate::daemon_static_surface::DaemonStaticSurface::of_file(
                    path,
                    cfg.config_dialect.as_deref(),
                    &identity,
                    surface_engines,
                )
            });
            move || {
                // BMP collector reload is not supported (the collector
                // is a passive listener that accepts BMP sessions from
                // routers; re-binding the listener would drop live
                // sessions). The log destination is still re-opened
                // and the fresh `[logging]` block replayed when the
                // file parses, and the daemon-owned surfaces are
                // diffed so an edit that needs a restart is reported
                // rather than silently ignored.
                let mut lines = vec!["bmp: configuration reload is not supported".to_string()];
                let Some(path) = config_path.as_deref() else {
                    lines.extend(crate::reopen_logging("bmp"));
                    return lines;
                };
                let forced = match config_dialect.as_deref() {
                    Some(name) => match crate::compat::Dialect::from_flag(name) {
                        Ok(d) => Some(d),
                        Err(e) => {
                            lines.push(format!("bmp: {e} (keeping current config)"));
                            lines.extend(crate::reopen_logging("bmp"));
                            return lines;
                        }
                    },
                    None => None,
                };
                let mut fresh = DaemonConfig::with_defaults();
                identity.seed(&mut fresh);
                if let Err(e) = crate::daemon_config::load_config_file(
                    path,
                    forced,
                    &mut fresh,
                    crate::compat::TomlLoad::Reject,
                ) {
                    lines.push(format!("bmp: {e} (keeping current config)"));
                    lines.extend(crate::reopen_logging("bmp"));
                    return lines;
                }
                if let Err(e) = fresh.finalize() {
                    lines.push(format!("bmp: {e} (keeping current config)"));
                    lines.extend(crate::reopen_logging("bmp"));
                    return lines;
                }
                for w in &fresh.warnings {
                    lines.push(format!("bmp: config warning: {w}"));
                }
                lines.extend(crate::replay_logging("bmp", &fresh));
                if let Some(base) = static_surface.as_ref() {
                    let fresh_surface = crate::daemon_static_surface::DaemonStaticSurface::of(
                        &fresh,
                        surface_engines,
                    );
                    lines.extend(crate::daemon_static_surface::static_surface_lines(
                        &fresh_surface,
                        base,
                    ));
                }
                lines
            }
        }),
        router: Arc::clone(&router),
        running: Arc::clone(&running),
        status_lines: Arc::new(Vec::new),
        roa_len: None,
        roa_store: None,
        peer_health_table: None,
        filter_metrics: Mutex::new(None),
        session_idents: Arc::new(Mutex::new(HashMap::new())),
        engine_reloads: Arc::new(Mutex::new(Vec::new())),
        protocol_views: Arc::new(crate::proto_views::ProtoViews::new()),
        // BMP is a passive receiver; the drain posture does not apply
        // (no Loc-RIB to walk, no sessions to tear down beyond the
        // listener). `None` keeps the API's `shutdown drain` honest
        // ("drain not configured") instead of pretending to drain.
        shutdown: None,
        speaker_identity: RwLock::new((cfg.local_as, cfg.router_id.clone())),
    });
    if let Err(e) = spawn_api(cfg, &runtime) {
        log_error!(Component::Api, "{e}");
        return ExitCode::from(1);
    }
    if let Err(e) = spawn_metrics(cfg, &runtime) {
        log_error!(Component::Metrics, "{e}");
        return ExitCode::from(1);
    }
    let _ = rid;
    // Ticker: drains the events the originate/unoriginate calls emit,
    // logging and publishing them to the bus. The collector has no
    // kernel mirror (a passive receiver installs nothing in the
    // FIB); publishing keeps every daemon mode's event surface the
    // same shape, and the bus counters the metrics endpoint reports
    // reflect the collector's event stream.
    {
        let rt = Arc::clone(&runtime);
        thread::Builder::new()
            .name("lr-ticker".into())
            .spawn(move || {
                let start = WallClock::now();
                loop {
                    if !rt.running.load(Ordering::Relaxed) {
                        break;
                    }
                    let now_ms = start.elapsed().as_millis() as u64;
                    let events = {
                        let mut r = rt.router.write().unwrap();
                        r.tick(lr_core::time::Instant(now_ms));
                        r.poll_events()
                    };
                    publish_and_log(&rt.event_bus, events);
                    thread::sleep(Duration::from_millis(50));
                }
            })
            .expect("spawn ticker thread");
    }
    // The accept loop: the same mio-driven reactor the metrics
    // endpoint runs (`accept_reactor::tcp_accept_loop`) — a readable
    // event drains the accept queue, the shutdown waker ends the
    // loop. It runs on its own thread because this main thread keeps
    // the signal dispatch cadence every engine loop owns
    // (`dispatch_signals`), which a reactor loop cannot host.
    let accept_running = Arc::clone(&running);
    let accept_router = Arc::clone(&router);
    // The per-connection half of `running`, moved into the handler
    // (the accept loop itself keeps the original by reference).
    let conn_running = Arc::clone(&running);
    let accept = thread::Builder::new()
        .name("lr-bmp-accept".into())
        .spawn(move || {
            crate::accept_reactor::tcp_accept_loop(listener, &accept_running, move |stream| {
                let peer = stream
                    .peer_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|_| "unknown".to_string());
                log_info!(Component::Bmp, "station connected from {peer}");
                let router = Arc::clone(&accept_router);
                let running = Arc::clone(&conn_running);
                thread::Builder::new()
                    .name("lr-bmp-station".into())
                    .spawn(move || serve_bmp_station(stream, &router, &running))
                    .expect("spawn bmp station thread");
            });
        })
        .expect("spawn bmp accept thread");
    while running.load(Ordering::Relaxed) {
        dispatch_signals(&runtime);
        thread::sleep(Duration::from_millis(100));
    }
    let _ = accept.join();
    log_info!(Component::Bmp, "collector shutdown complete");
    // No kernel mirror runs in collector mode; the close still lets a
    // bus subscriber (a metrics scraper tailing the counters) see the
    // stream ended instead of waiting on a live channel forever.
    runtime.shutdown_event_bus();
    ExitCode::SUCCESS
}

/// Serve one connected BMP station until it disconnects or the daemon
/// stops. Decoded Route Monitoring messages install routes into the
/// shared router; Peer Up/Down are logged.
fn serve_bmp_station(
    mut stream: std::net::TcpStream,
    router: &Arc<RwLock<DefaultRouter>>,
    running: &Arc<AtomicBool>,
) {
    use lr_bmp::BmpCodec;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let mut bmp = BmpCodec::new();
    let mut bgp = lr_bgp::BgpCodec::new();
    let mut buf = [0u8; 65535];
    // Locally originated keys per prefix, so withdrawals can retract.
    let mut installed: std::collections::BTreeMap<lr_core::addr::Prefix, lr_core::rib::RouteKey> =
        std::collections::BTreeMap::new();
    while running.load(Ordering::Relaxed) {
        let n = match stream.read(&mut buf) {
            Ok(0) => break, // station disconnected
            Ok(n) => n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => {
                log_error!(Component::Bmp, "station read: {e}");
                break;
            }
        };
        // One read can carry several BMP messages: feed the bytes
        // once, then drain every complete buffered message.
        bmp.feed(&buf[..n]);
        loop {
            let message = match bmp.next_message() {
                Ok(Some(m)) => m,
                Ok(None) => break,
                Err(e) => {
                    log_error!(Component::Bmp, "decode: {e}");
                    break;
                }
            };
            handle_bmp_message(&message, &mut bgp, router, &mut installed);
        }
    }
    log_info!(Component::Bmp, "station disconnected");
}

/// Apply one decoded BMP message.
fn handle_bmp_message(
    message: &lr_bmp::BmpMessage,
    bgp: &mut lr_bgp::BgpCodec,
    router: &Arc<RwLock<DefaultRouter>>,
    installed: &mut std::collections::BTreeMap<lr_core::addr::Prefix, lr_core::rib::RouteKey>,
) {
    use lr_bmp::BmpMsgType;
    use lr_core::codec::Decoder;
    let peer_desc = message
        .peer
        .as_ref()
        .map(|p| {
            // The per-peer header's address: the V flag names the
            // family — 16 bytes of IPv6, or the low 4 bytes of IPv4
            // (RFC 7854 §3.3). Surfacing it makes the monitoring
            // attributable to a transport endpoint, which the AS and
            // BGP-ID alone are not.
            let addr = if p.peer_flags.is_ipv6() {
                let mut b = [0u8; 16];
                b.copy_from_slice(&p.peer_address);
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(b))
            } else {
                let mut b = [0u8; 4];
                b.copy_from_slice(&p.peer_address[12..16]);
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(b))
            };
            format!(
                "peer as={} bgp-id={} addr={}",
                p.peer_as,
                fmt_bgp_id(p.peer_bgp_id),
                addr
            )
        })
        .unwrap_or_else(|| "station".to_string());
    match message.header.msg_type {
        BmpMsgType::RouteMonitoring => {
            // Payload: a complete BGP UPDATE (marker included).
            let mut r = lr_core::buf::ReadBuf::new(&message.payload);
            let update = match bgp.decode(&mut r) {
                Ok(Some(lr_bgp::message::BgpMessage::Update(u))) => u,
                Ok(Some(other)) => {
                    // KEEPALIVE / OPEN echoes inside monitoring are legal
                    // but carry no routes.
                    let _ = other;
                    return;
                }
                Ok(None) => return,
                Err(e) => {
                    log_error!(Component::Bmp, "monitored update decode: {e}");
                    return;
                }
            };
            let mut r = router.write().unwrap();
            for w in &update.withdrawn {
                if let Some(key) = installed.remove(&w.prefix) {
                    r.unoriginate(&key);
                }
            }
            for n in &update.nlri {
                let next_hop = update.attributes.next_hop().map(|nh| nh.to_ip());
                let key = r.originate_with_attributes(
                    n.prefix,
                    lr_core::nlri::NlriFamily::IPV4_UNICAST,
                    next_hop,
                    update.attributes.clone().into(),
                );
                installed.insert(n.prefix, key);
                log_info!(
                    Component::Bmp,
                    "route {} via {} ({})",
                    n.prefix,
                    next_hop
                        .map(|nh| nh.to_string())
                        .unwrap_or_else(|| "(none)".into()),
                    peer_desc
                );
            }
        }
        BmpMsgType::PeerUp => {
            log_info!(Component::Bmp, "peer up ({peer_desc})");
        }
        BmpMsgType::PeerDown => {
            log_info!(Component::Bmp, "peer down ({peer_desc})");
        }
        BmpMsgType::Initiation => {
            log_info!(Component::Bmp, "station initiated ({peer_desc})");
        }
        BmpMsgType::Termination => {
            log_info!(Component::Bmp, "station terminating ({peer_desc})");
        }
        _ => {}
    }
}

/// Format a BGP identifier as a dotted quad (shared log helper).
fn fmt_bgp_id(id: u32) -> String {
    std::net::Ipv4Addr::from(id).to_string()
}

/// Messages the BMP sender keeps queued between the router's sink
/// callback and the writer thread. The bound caps the memory a
/// disconnected or stalled monitoring station can pin: BMP
/// monitoring tolerates gaps on the exporter side (RFC 7854 §9 has
/// the station correlate and resolve what arrives), so overflow drops
/// the newest message instead of growing the queue without limit — a
/// full-table feed is roughly a million messages, which the pre-bound
/// queue accumulated in RAM for as long as the station stayed
/// unreachable.
const BMP_SINK_QUEUE_CAPACITY: usize = 4096;

/// The bounded sink queue the router's BMP callback feeds and the
/// writer thread drains. [`BmpSinkQueue::deliver`] never blocks, so
/// the router write lock the callback runs under is never held on
/// the writer thread; a full queue drops the message and counts it
/// (the counter logs at a log2-spaced cadence — the first drop, then
/// every doubling — so a sustained overflow stays observable without
/// flooding the log).
struct BmpSinkQueue {
    tx: std::sync::mpsc::SyncSender<Vec<u8>>,
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl BmpSinkQueue {
    fn new() -> (Self, std::sync::mpsc::Receiver<Vec<u8>>) {
        let (tx, rx) = std::sync::mpsc::sync_channel(BMP_SINK_QUEUE_CAPACITY);
        (
            Self {
                tx,
                dropped: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            },
            rx,
        )
    }

    /// Overflow count since the sender was spawned (test
    /// observation; the running daemon surfaces drops through the
    /// log2-spaced warn line).
    #[cfg(test)]
    fn dropped_count(&self) -> u64 {
        self.dropped.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn deliver(&self, bytes: &[u8]) {
        if self.tx.try_send(bytes.to_vec()).is_ok() {
            return;
        }
        let n = self
            .dropped
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        if n.is_power_of_two() {
            log_warn!(
                Component::Bmp,
                "bmp sink queue full ({} messages in flight): message \
                 dropped ({} so far)",
                BMP_SINK_QUEUE_CAPACITY,
                n,
            );
        }
    }
}

/// Spawn the BMP sender thread: connects to `target` (host:port) and
/// forwards every BMP message the router emits. Reconnects with
/// backoff. A bounded queue carries the messages to the writer
/// thread: while the station is unreachable (or too slow to drain
/// its socket), the queue fills and further messages are dropped and
/// counted — the log line reports the running total. What fitted in
/// the queue is delivered after the reconnect, in order.
pub(crate) fn spawn_bmp_sender(
    target: &str,
    router: &Arc<RwLock<DefaultRouter>>,
) -> Result<(), String> {
    let addr = resolve(target).ok_or_else(|| format!("invalid address: {target}"))?;
    let (queue, rx) = BmpSinkQueue::new();
    {
        let mut r = router.write().unwrap();
        r.set_bmp_sink(move |bytes| queue.deliver(bytes));
    }
    thread::Builder::new()
        .name("lr-bmp-sender".into())
        .spawn(move || {
            let mut backoff_ms = 500u64;
            loop {
                match std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                    Ok(mut stream) => {
                        log_info!(Component::Bmp, "bmp station {} connected", addr);
                        backoff_ms = 500; // a good connect resets the timer
                        let mut station_alive = true;
                        while let Ok(bytes) = rx.recv() {
                            use std::io::Write;
                            if stream.write_all(&bytes).is_err() {
                                station_alive = false;
                                break;
                            }
                        }
                        if !station_alive {
                            continue; // station dropped — reconnect
                        }
                        // recv() only fails when the sink is dropped,
                        // i.e. the router is gone: exit.
                        return;
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(10_000);
                    }
                }
            }
        })
        .map_err(|e| format!("spawn bmp sender: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod sink_queue_tests {
    use super::BmpSinkQueue;

    /// The queue holds exactly the capacity, drops what arrives while
    /// full, keeps FIFO order for what fitted, and counts every drop
    /// — the pre-bound channel grew without limit instead and its
    /// comment claimed the opposite.
    #[test]
    fn full_queue_drops_and_counts_instead_of_growing() {
        let cap = super::BMP_SINK_QUEUE_CAPACITY as u32;
        let (queue, rx) = BmpSinkQueue::new();
        for i in 0..cap {
            queue.deliver(&i.to_be_bytes());
        }
        assert_eq!(queue.dropped_count(), 0);
        for _ in 0..3 {
            queue.deliver(b"overflow");
        }
        assert_eq!(queue.dropped_count(), 3, "drops are counted, not queued");
        // FIFO order: everything that fitted, in delivery order.
        for i in 0..cap {
            assert_eq!(rx.recv().unwrap(), i.to_be_bytes().to_vec());
        }
        // The queue drained: room again, still no drops.
        queue.deliver(b"after-drain");
        assert_eq!(queue.dropped_count(), 3);
        assert_eq!(rx.recv().unwrap(), b"after-drain".to_vec());
    }
}
