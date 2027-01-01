//! The BMP surface of `lr-daemon`.
//!
//! Two directions share this module. `--protocol bmp` runs
//! [`run_bmp_collector`], the BMP collector mode: the daemon accepts
//! BMP sessions from routers and keeps an operational view of the
//! monitored peers. The opposite direction, [`spawn_bmp_sender`],
//! connects `--bmp-target` to a monitoring station and forwards every
//! BMP message the router emits (RFC 7854 Route Monitoring and the
//! Peer Up/Down events), opening each connection with the section 4.3
//! Initiation message and closing it with the section 4.5 Termination
//! message.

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
/// monitoring-station side of RFC 7854 - accept BMP sessions from
/// routers (BIRD's `protocol bmp`, FRR's bmpbgpd), decode Peer Up/Down
/// and Route Monitoring, and mirror the observed prefixes into the
/// Loc-RIB so the runtime API (`routes`, `mrt <path>`) serves them like
/// any other source. One thread per BMP connection; BGP UPDATEs are
/// decoded with the `lr-bgp` codec (the 19-byte header included) -
/// both the legacy IPv4 NLRI section and the MP_REACH_NLRI /
/// MP_UNREACH_NLRI forms (RFC 4760), so a v6 monitoring stream
/// installs and retracts like a v4 one - and a station's whole
/// monitored view is retracted when its connection ends, so no
/// prefix outlives the stream that reported it.
///
/// Scope note: the Loc-RIB keys routes by prefix, so a prefix monitored
/// through several peers keeps the last-received path - the collector
/// is an operational view, not a full Adj-RIB-In replay.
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
    // before the accept loop parses fully untrusted TCP input - the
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
    // endpoint runs (`accept_reactor::tcp_accept_loop`) - a readable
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
    // The station's monitored view leaves with the station: every
    // prefix this stream originated is retracted, or the prefixes
    // outlive the connection as phantoms - a reconnect builds a
    // fresh `installed` table whose withdrawal lookups can never
    // match the stranded keys, so the stale view would sit in the
    // Loc-RIB and every `routes` / MRT dump forever.
    retract_installed(router, &installed);
}

/// Retract every prefix one station's `installed` table holds - the
/// disconnect path above and the test harness share this.
fn retract_installed(
    router: &Arc<RwLock<DefaultRouter>>,
    installed: &std::collections::BTreeMap<lr_core::addr::Prefix, lr_core::rib::RouteKey>,
) {
    if installed.is_empty() {
        return;
    }
    let mut r = router.write().unwrap();
    for key in installed.values() {
        r.unoriginate(key);
    }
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
            // family - 16 bytes of IPv6, or the low 4 bytes of IPv4
            // (RFC 7854 section 3.3). Surfacing it makes the monitoring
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
            // MP_UNREACH_NLRI (RFC 4760 section 4) carries the withdrawals of
            // the family the UPDATE names - a v6 Route Monitoring
            // stream withdrawals exclusively through this attribute,
            // so ignoring it stranded every retracted prefix.
            if let Some(mp) = update.attributes.mp_unreach() {
                for w in &mp.nlri {
                    if let Some(key) = installed.remove(&w.prefix) {
                        r.unoriginate(&key);
                    }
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
            // MP_REACH_NLRI (RFC 4760 section 3) carries the routes of the
            // family the UPDATE names - a v6 stream speaks only this
            // form, so ignoring it dropped the entire family from
            // the monitored view with no log line. Only the unicast
            // families map onto Loc-RIB origination; other families
            // (labelled unicast, BGP-LS) have no Loc-RIB spelling.
            if let Some(mp) = update.attributes.mp_reach() {
                match mp.family {
                    lr_core::nlri::NlriFamily::IPV4_UNICAST
                    | lr_core::nlri::NlriFamily::IPV6_UNICAST => {
                        let next_hop = Some(mp.next_hop.primary());
                        for n in &mp.nlri {
                            let key = r.originate_with_attributes(
                                n.prefix,
                                mp.family,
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
                    other => {
                        log_debug!(
                            Component::Bmp,
                            "mp_reach family {other:?} has no Loc-RIB origination - skipped"
                        );
                    }
                }
            }
        }
        BmpMsgType::PeerUp => {
            // RFC 7854 section 4.10: the body opens with the local
            // address (16 bytes, the family the per-peer header's V
            // flag names), the local port and the remote port. Log
            // them when the body carries the full fixed part; a
            // shorter feed still logs the peer line.
            let endpoints = if message.payload.len() >= 20 {
                let addr = if message
                    .peer
                    .as_ref()
                    .is_some_and(|p| p.peer_flags.is_ipv6())
                {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(&message.payload[..16]);
                    std::net::IpAddr::V6(std::net::Ipv6Addr::from(b))
                } else {
                    let mut b = [0u8; 4];
                    b.copy_from_slice(&message.payload[12..16]);
                    std::net::IpAddr::V4(std::net::Ipv4Addr::from(b))
                };
                let local_port = u16::from_be_bytes([message.payload[16], message.payload[17]]);
                let remote_port = u16::from_be_bytes([message.payload[18], message.payload[19]]);
                format!(" local={addr}:{local_port} remote_port={remote_port}")
            } else {
                String::new()
            };
            log_info!(Component::Bmp, "peer up ({peer_desc}){endpoints}");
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
/// monitoring tolerates gaps on the exporter side (RFC 7854 section 9 has
/// the station correlate and resolve what arrives), so overflow drops
/// the newest message instead of growing the queue without limit - a
/// full-table feed is roughly a million messages, which the pre-bound
/// queue accumulated in RAM for as long as the station stayed
/// unreachable.
const BMP_SINK_QUEUE_CAPACITY: usize = 4096;

/// The bounded sink queue the router's BMP callback feeds and the
/// writer thread drains. [`BmpSinkQueue::deliver`] never blocks, so
/// the router write lock the callback runs under is never held on
/// the writer thread; a full queue drops the message and counts it
/// (the counter logs at a log2-spaced cadence - the first drop, then
/// every doubling - so a sustained overflow stays observable without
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

/// How long the sender thread waits between shutdown-flag checks
/// while the queue is idle. Bounds the Termination message's latency
/// behind [`BmpSenderHandle::close`] without busy-spinning an idle
/// connection.
const SENDER_POLL: Duration = Duration::from_millis(100);

/// Cap for the Initiation message's sysDescr / sysName values. RFC
/// 7854 section 4.4 defers to the MIB-II objects, whose DisplayString
/// is SIZE(0..255) (RFC 1213) - FRR clamps the same way.
const SYS_STRING_MAX: usize = 255;

/// Cap an Initiation string value at the DisplayString bound.
fn capped_sys_string(s: &str) -> &[u8] {
    &s.as_bytes()[..s.len().min(SYS_STRING_MAX)]
}

/// The running BMP sender: the handle the daemon holds so the exit
/// path can stop the thread cleanly. [`Self::close`] flips the
/// shutdown flag and waits a bounded time for the thread to drain the
/// queue and send the RFC 7854 section 4.5 Termination message.
pub(crate) struct BmpSenderHandle {
    shutdown: Arc<AtomicBool>,
    done: std::sync::mpsc::Receiver<()>,
}

impl BmpSenderHandle {
    /// Stop the sender once the router is quiescent: the drain
    /// controller has finished and the session teardowns have
    /// flushed. The thread delivers whatever the queue still holds,
    /// sends the Termination message, and exits. The wait is bounded:
    /// a station that stopped reading its socket must not hold the
    /// daemon's exit hostage. After the deadline the sender thread is
    /// left to finish on its own while the process tears down
    /// everything else.
    pub(crate) fn close(self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = self.done.recv_timeout(Duration::from_secs(2));
    }
}

/// Spawn the BMP sender thread: connects to `target` (host:port) and
/// forwards every BMP message the router emits. Each connection opens
/// with the Initiation message RFC 7854 section 4.3 makes mandatory
/// ("an initiation message MUST be sent as the first message after
/// the TCP session comes up"), carrying sysDescr, the daemon name and
/// version, and sysName, the host's own name; the handle's
/// [`BmpSenderHandle::close`] and, if the router is dropped first,
/// the queue disconnect end the connection with the section 4.5
/// Termination message (reason 0, session administratively closed).
/// Between those two, a station that drops the connection is
/// reconnected with backoff. A bounded queue carries the messages to
/// the writer thread: while the station is unreachable or too slow to
/// drain its socket, the queue fills, further messages are dropped
/// and counted, and the log line reports the running total. What
/// fitted in the queue is delivered after the reconnect, in order.
pub(crate) fn spawn_bmp_sender(
    target: &str,
    router: &Arc<RwLock<DefaultRouter>>,
) -> Result<BmpSenderHandle, String> {
    let addr = resolve(target).ok_or_else(|| format!("invalid address: {target}"))?;
    // The Initiation and Termination PDUs are connection-lifecycle
    // constants: build them once, before the thread exists, so a
    // reconnect replays the same Initiation bytes. RFC 7854 section
    // 4.3 applies to every TCP session, not just the first.
    let initiation_bytes = {
        // RFC 7854 section 4.4: type 1 is sysDescr, type 2 sysName.
        // The strings are administratively assigned; the values FRR
        // sends when its operator configured none are the model - the
        // software's own name and version for sysDescr, the host's
        // name for sysName.
        let descr = format!("lr-daemon {}", env!("CARGO_PKG_VERSION"));
        let name = crate::sysinfo::os_hostname();
        let info: [(u16, &[u8]); 2] = [
            (1, capped_sys_string(&descr)),
            (2, capped_sys_string(&name)),
        ];
        match lr_bmp::BmpMessage::initiation(&info)
            .and_then(|m| lr_bmp::BmpCodec::new().encode_vec(&m))
        {
            Ok(bytes) => bytes,
            Err(e) => return Err(format!("build bmp initiation: {e}")),
        }
    };
    let termination_bytes = {
        // RFC 7854 section 4.5: the Reason TLV (type 1) is REQUIRED.
        // Reason 0: "Session administratively closed. The session
        // might be re-initiated" - the daemon is exiting on purpose.
        let info: [(u16, &[u8]); 1] = [(1, &0u16.to_be_bytes())];
        match lr_bmp::BmpMessage::termination(&info)
            .and_then(|m| lr_bmp::BmpCodec::new().encode_vec(&m))
        {
            Ok(bytes) => bytes,
            Err(e) => return Err(format!("build bmp termination: {e}")),
        }
    };
    let (queue, rx) = BmpSinkQueue::new();
    {
        let mut r = router.write().unwrap();
        r.set_bmp_sink(move |bytes| queue.deliver(bytes));
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_for_thread = Arc::clone(&shutdown);
    let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let body = move || {
        use std::io::Write;
        use std::sync::mpsc::RecvTimeoutError;
        let shutdown = shutdown_for_thread;
        let mut backoff_ms = 500u64;
        loop {
            if shutdown.load(Ordering::Relaxed) {
                return;
            }
            match std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                Ok(mut stream) => {
                    log_info!(Component::Bmp, "bmp station {} connected", addr);
                    // RFC 7854 section 4.3: the Initiation message is
                    // the first message on the session - written here,
                    // before the queue's first delivery can follow it.
                    if stream.write_all(&initiation_bytes).is_err() {
                        // The station dropped during the handshake;
                        // back off before retrying so a refusing
                        // station cannot spin the thread.
                        if shutdown.load(Ordering::Relaxed) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(10_000);
                        continue;
                    }
                    backoff_ms = 500; // a good handshake resets the timer
                    let mut station_alive = true;
                    loop {
                        match rx.recv_timeout(SENDER_POLL) {
                            Ok(bytes) => {
                                if stream.write_all(&bytes).is_err() {
                                    station_alive = false;
                                    break;
                                }
                            }
                            Err(RecvTimeoutError::Timeout) => {
                                if !shutdown.load(Ordering::Relaxed) {
                                    continue;
                                }
                                // The daemon is exiting and the router
                                // is quiescent: deliver what the queue
                                // still holds, then say goodbye.
                                while let Ok(bytes) = rx.try_recv() {
                                    if stream.write_all(&bytes).is_err() {
                                        station_alive = false;
                                        break;
                                    }
                                }
                                break;
                            }
                            Err(RecvTimeoutError::Disconnected) => {
                                // The router is gone; the channel
                                // reports Disconnected only once every
                                // queued message was delivered. The
                                // station still gets its goodbye.
                                break;
                            }
                        }
                    }
                    if station_alive {
                        // RFC 7854 section 4.5: after the Termination
                        // the sender closes the TCP session and sends
                        // nothing further - `return` drops the stream.
                        let _ = stream.write_all(&termination_bytes);
                        log_info!(Component::Bmp, "bmp station {}: termination sent", addr);
                        return;
                    }
                    // The station dropped mid-stream: reconnect unless
                    // the daemon is exiting. A goodbye cannot reach a
                    // station that just went away, and the next
                    // connection opens with a fresh Initiation.
                    if shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                }
                Err(_) => {
                    if shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(backoff_ms));
                    backoff_ms = (backoff_ms * 2).min(10_000);
                }
            }
        }
    };
    thread::Builder::new()
        .name("lr-bmp-sender".into())
        .spawn(move || {
            body();
            let _ = done_tx.send(());
        })
        .map_err(|e| format!("spawn bmp sender: {e}"))?;
    Ok(BmpSenderHandle {
        shutdown,
        done: done_rx,
    })
}

#[cfg(test)]
mod sink_queue_tests {
    use super::BmpSinkQueue;

    /// The queue holds exactly the capacity, drops what arrives while
    /// full, keeps FIFO order for what fitted, and counts every drop
    /// -- the pre-bound channel grew without limit instead and its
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

#[cfg(test)]
mod route_monitoring_tests {
    use super::*;
    use lr_bgp::message::update::{Nlri, Update};
    use lr_bgp::message::BgpMessage;
    use lr_bgp::path::mp_nlri::{MpNextHop, MpReach, MpUnreach};
    use lr_bgp::path::{AttrType, PathAttrFlags, PathAttribute, PathAttributes};
    use lr_core::nlri::NlriFamily;

    fn sample_router() -> Arc<RwLock<DefaultRouter>> {
        Arc::new(RwLock::new(DefaultRouter::new()))
    }

    fn sample_peer() -> lr_bmp::PeerHeader {
        let mut addr = [0u8; 16];
        addr[12..16].copy_from_slice(&[10, 0, 0, 1]);
        lr_bmp::PeerHeader {
            peer_type: lr_bmp::PeerType::Global,
            peer_flags: lr_bmp::PeerFlags::ipv4(),
            peer_distinguisher: 0,
            peer_address: addr,
            peer_as: 64512,
            peer_bgp_id: 0x0a000001,
            timestamp_secs: 1000,
            timestamp_fraction: 0,
        }
    }

    fn encode_update(u: Update) -> Vec<u8> {
        lr_bgp::BgpCodec::new()
            .encode_vec(&BgpMessage::Update(u))
            .unwrap()
    }

    fn v6_update(attrs: PathAttributes) -> Update {
        let mut u = Update::new();
        u.attributes = attrs;
        u
    }

    fn mp_reach(prefix: lr_core::addr::Prefix) -> PathAttributes {
        let mut nh = [0u8; 16];
        nh[0] = 0x20;
        nh[1] = 0x01;
        nh[15] = 9;
        let mp = MpReach::new(
            NlriFamily::IPV6_UNICAST,
            MpNextHop::V6Global(nh),
            vec![Nlri::new(0, prefix)],
        );
        let mut attrs = PathAttributes::new();
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::MpReachNlri,
            mp.encode(),
        ));
        attrs
    }

    fn feed(
        router: &Arc<RwLock<DefaultRouter>>,
        installed: &mut std::collections::BTreeMap<lr_core::addr::Prefix, lr_core::rib::RouteKey>,
        bgp: &mut lr_bgp::BgpCodec,
        u: Update,
    ) {
        let msg = lr_bmp::BmpMessage::route_monitoring(sample_peer(), &encode_update(u));
        handle_bmp_message(&msg, bgp, router, installed);
    }

    /// A v6 Route Monitoring stream speaks only MP_REACH_NLRI /
    /// MP_UNREACH_NLRI (RFC 4760): the legacy IPv4 NLRI section the
    /// collector read is empty. The MP attributes were never
    /// extracted, so the whole v6 family was silently dropped from
    /// the monitored view - and an MP_UNREACH withdrawal retracted
    /// nothing.
    #[test]
    fn mp_reach_v6_monitors_and_mp_unreach_retracts() {
        let router = sample_router();
        let mut installed = std::collections::BTreeMap::new();
        let mut bgp = lr_bgp::BgpCodec::new();

        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[2] = 0x0d;
        addr[3] = 0xb8;
        let prefix = lr_core::addr::Prefix::new_v6(addr, 64);
        feed(
            &router,
            &mut installed,
            &mut bgp,
            v6_update(mp_reach(prefix)),
        );

        let snap = router.read().unwrap().rib_snapshot();
        let route = snap
            .iter()
            .find(|rt| rt.key.prefix == prefix)
            .expect("the MP_REACH route is installed");
        assert_eq!(route.key.family, NlriFamily::IPV6_UNICAST);
        let mut nh = [0u8; 16];
        nh[0] = 0x20;
        nh[1] = 0x01;
        nh[15] = 9;
        assert_eq!(route.next_hop, Some(lr_core::addr::IpAddr::V6(nh)));

        let mp = MpUnreach::new(NlriFamily::IPV6_UNICAST, vec![Nlri::new(0, prefix)]);
        let mut attrs = PathAttributes::new();
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::MpUnreachNlri,
            mp.encode(),
        ));
        feed(&router, &mut installed, &mut bgp, v6_update(attrs));

        let snap = router.read().unwrap().rib_snapshot();
        assert!(
            !snap.iter().any(|rt| rt.key.prefix == prefix),
            "the MP_UNREACH withdrawal retracted the route"
        );
        assert!(installed.is_empty());
    }

    /// The monitored view leaves with the station: every prefix one
    /// stream originated is retracted on disconnect, or the prefixes
    /// sit in the Loc-RIB as phantoms a reconnect can never retract
    /// (its fresh `installed` table knows none of the stranded keys).
    #[test]
    fn station_disconnect_retracts_the_installed_view() {
        let router = sample_router();
        let mut installed = std::collections::BTreeMap::new();
        let mut bgp = lr_bgp::BgpCodec::new();

        let mut v6 = [0u8; 16];
        v6[0] = 0x20;
        v6[1] = 0x01;
        feed(
            &router,
            &mut installed,
            &mut bgp,
            v6_update(mp_reach(lr_core::addr::Prefix::new_v6(v6, 64))),
        );
        let mut u = Update::new();
        u.nlri.push(Nlri::new(
            0,
            lr_core::addr::Prefix::new_v4([192, 0, 2, 0], 24),
        ));
        feed(&router, &mut installed, &mut bgp, u);
        assert_eq!(router.read().unwrap().rib_snapshot().len(), 2);

        retract_installed(&router, &installed);
        assert!(
            router.read().unwrap().rib_snapshot().is_empty(),
            "the disconnect retracts every monitored prefix"
        );
    }

    /// Families without a Loc-RIB spelling (BGP-LS) are skipped, not
    /// mis-originated: the MP_REACH decoder still runs, the install
    /// does not.
    #[test]
    fn mp_reach_non_unicast_family_is_skipped() {
        let router = sample_router();
        let mut installed = std::collections::BTreeMap::new();
        let mut bgp = lr_bgp::BgpCodec::new();

        let mut attrs = PathAttributes::new();
        let mp = MpReach::new(
            NlriFamily::BGP_LS,
            MpNextHop::V4([10, 0, 0, 1]),
            vec![Nlri::new(
                0,
                lr_core::addr::Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    128,
                ),
            )],
        );
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::MpReachNlri,
            mp.encode(),
        ));
        feed(&router, &mut installed, &mut bgp, v6_update(attrs));

        assert!(installed.is_empty(), "no BGP-LS origination happened");
        assert!(router.read().unwrap().rib_snapshot().is_empty());
    }
}

#[cfg(test)]
mod sender_tests {
    use super::*;

    /// Read one complete BMP message off `stream`, feeding the codec
    /// until a full frame decodes. A read timeout bounds the wait so a
    /// broken sender fails the test instead of hanging it.
    fn read_one_message(stream: &mut std::net::TcpStream) -> lr_bmp::BmpMessage {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut codec = lr_bmp::BmpCodec::new();
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(msg) = codec.next_message().unwrap() {
                return msg;
            }
            let n = stream.read(&mut chunk).expect("read bytes off the station");
            assert!(n > 0, "the sender closed before a full message arrived");
            codec.feed(&chunk[..n]);
        }
    }

    /// The sender's connection lifecycle follows RFC 7854: the first
    /// message on the TCP session is the Initiation (section 4.3)
    /// carrying sysDescr and sysName, and the sender's close is
    /// preceded by the Termination (section 4.5) with the required
    /// Reason TLV.
    #[test]
    fn sender_opens_with_initiation_and_closes_with_termination() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let target = format!("127.0.0.1:{}", addr.port());
        let router: Arc<RwLock<DefaultRouter>> = Arc::new(RwLock::new(DefaultRouter::new()));
        let handle = spawn_bmp_sender(&target, &router).unwrap();

        let (mut station, _) = listener.accept().expect("the sender connects");

        // RFC 7854 section 4.3: "an initiation message MUST be sent as
        // the first message after the TCP session comes up."
        let initiation = read_one_message(&mut station);
        assert_eq!(initiation.header.msg_type, lr_bmp::BmpMsgType::Initiation);
        assert!(
            initiation.peer.is_none(),
            "Initiation carries no peer header"
        );
        // Two Information TLVs: sysDescr (type 1) naming the daemon,
        // sysName (type 2) non-empty.
        let mut descr = None;
        let mut name = None;
        let mut tlv = &initiation.payload[..];
        while !tlv.is_empty() {
            let ty = u16::from_be_bytes([tlv[0], tlv[1]]);
            let len = u16::from_be_bytes([tlv[2], tlv[3]]) as usize;
            let value = tlv[4..4 + len].to_vec();
            match ty {
                1 => descr = Some(value),
                2 => name = Some(value),
                _ => {}
            }
            tlv = &tlv[4 + len..];
        }
        let descr = String::from_utf8(descr.expect("a sysDescr TLV")).unwrap();
        assert!(
            descr.starts_with("lr-daemon"),
            "sysDescr names the software: {descr}"
        );
        let name = String::from_utf8(name.expect("a sysName TLV")).unwrap();
        assert!(!name.is_empty(), "sysName is non-empty");

        // The graceful close sends the Termination per RFC 7854
        // section 4.5 with the REQUIRED Reason TLV: type 1, reason 0
        // (administratively closed). The sender then closes the TCP
        // session.
        handle.close();
        let termination = read_one_message(&mut station);
        assert_eq!(termination.header.msg_type, lr_bmp::BmpMsgType::Termination);
        assert!(termination.peer.is_none());
        let ty = u16::from_be_bytes([termination.payload[0], termination.payload[1]]);
        let len = u16::from_be_bytes([termination.payload[2], termination.payload[3]]) as usize;
        assert_eq!(ty, 1, "the Reason TLV");
        assert_eq!(len, 2);
        assert_eq!(termination.payload[4..6], [0, 0], "reason 0");

        // The sender closes the TCP session after the Termination.
        station
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut chunk = [0u8; 16];
        let n = station.read(&mut chunk).expect("EOF after the Termination");
        assert_eq!(
            n, 0,
            "nothing follows the Termination (RFC 7854 section 4.5)"
        );
    }

    /// A station that never appears does not fail the spawn: the
    /// sender retries with backoff, and the close handshake still
    /// terminates the thread promptly instead of sitting out the
    /// reconnect backoff.
    #[test]
    fn close_unreaches_a_station_without_hanging() {
        // Bind and drop a listener to find a free port with nothing
        // listening on it.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let target = format!("127.0.0.1:{port}");
        let router: Arc<RwLock<DefaultRouter>> = Arc::new(RwLock::new(DefaultRouter::new()));
        let started = std::time::Instant::now();
        let handle = spawn_bmp_sender(&target, &router).unwrap();
        // Give the sender a moment to be mid-backoff.
        thread::sleep(Duration::from_millis(150));
        handle.close();
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "close returns promptly while the station is unreachable"
        );
    }
}
