//! `lr-daemon --protocol bgp,ospf,babel` — the rc.3 multi-protocol
//! supervisor.
//!
//! One process runs a *combination* of routing protocols: the BGP,
//! OSPF (v2 or v3) and Babel engines each keep their own transport and
//! I/O loop on a dedicated thread, but they share the process-wide
//! plumbing exactly once:
//!
//! - **one [`DefaultRouter`]** — the shared Loc-RIB. Every engine adds
//!   its sessions to the same router instance, so routes learned by
//!   any protocol are visible to all of them (per preference) and to
//!   the runtime API. Cross-protocol *advertisement* stays opt-in via
//!   the router's redistribution pipes — sharing the RIB does not leak
//!   OSPF internals into BGP (FRR `redistribute` / BIRD `pipe`
//!   semantics).
//! - **one running flag** — SIGTERM/SIGINT stop every engine at once.
//! - **one ticker** — a single `tick()` clock drives BGP FSM timers,
//!   OSPF LSA refresh/aging and Babel expiry for the whole router.
//! - **one runtime API socket** — status/sessions/routes/reload cover
//!   every engine's sessions; protocol-specific status lines are
//!   contributed through the [`MultiStatus`] registry.
//!
//! ```text
//!   ┌──────────────────────────────────────────────────────────────┐
//!   │ lr-daemon --protocol bgp,ospf,babel                            │
//!   │                                                                │
//!   │  supervisor thread                                             │
//!   │  ┌─────────── signals ── dispatch ──┐  ┌────────────────────┐ │
//!   │  │  spawn engines → wait Started    │  │ ticker (shared)    │ │
//!   │  │  privdrop → API socket → release │  │ tick + poll events │ │
//!   │  │  supervise → join all            │  └─────────▲──────────┘ │
//!   │  └──────────────────────────────────┘            │            │
//!   │     ┌──────────────┬───────────────┬─────────────┴──────────┐ │
//!   │     │ engine: bgp  │ engine: ospf  │ engine: babel          │ │
//!   │     │ TCP :179     │ raw :89       │ UDP :6696              │ │
//!   │     │ connectors + │ per-(area,rid)│ hello/announce + recv  │ │
//!   │     │ accept loop  │ sessions      │ loop                   │ │
//!   │     └──────┬───────┴───────┬───────┴────────────┬───────────┘ │
//!   │            └───────────────┴────────────────────┘             │
//!   │                        one shared DefaultRouter               │
//!   └──────────────────────────────────────────────────────────────┘
//! ```
//!
//! Startup is gated: every engine binds its sockets *first* (OSPF raw
//! sockets and the BGP :179 listener need privileges), reports
//! [`EngineReport::Started`], then blocks on its [`StartGate`]. Once
//! every engine has started, the supervisor drops privileges, creates
//! the management socket as the reduced user, releases the gates and
//! enters its supervision loop. A startup failure in any engine aborts
//! the whole combination (the supervisor aborts the gates, stops the
//! running flag and returns the failing engine's exit code) — a
//! half-configured daemon never serves traffic.

use crate::Component;
use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use lr_core::addr::RouterId;
use lr_router::DefaultRouter;

use crate::daemon_config::DaemonConfig;

/// Shared state one embedded engine receives from the supervisor.
///
/// Engines are the *same* code paths as the standalone daemons —
/// `run_bgp_daemon` and friends take `Option<EngineHost>`; `None` is
/// the classic single-protocol daemon (own router, own running flag,
/// own ticker/API/signals), `Some(host)` plugs the engine into this
/// supervisor's shared plumbing.
pub(crate) struct EngineHost {
    /// The supervisor's runtime: shared router, shared running flag,
    /// shared reload closure. The engine skips constructing its own.
    pub(crate) runtime: Arc<crate::Runtime>,
    /// Session-thread liveness the shared ticker waits on at shutdown
    /// (the BGP engine counts its live peer sessions here).
    pub(crate) live_sessions: Arc<AtomicUsize>,
    /// The supervisor ticker's BGP-LS driver slot. Shared with the
    /// BGP engine's reload context so a speaker-identity reload can
    /// swap the driver (the projected node descriptors follow the
    /// fresh AS). Empty when `[bgp_ls]` is off.
    pub(crate) bgp_ls_slot: Arc<Mutex<Option<crate::BgplsDriver>>>,
    /// Startup report channel to the supervisor: send
    /// [`EngineReport::Started`] once every socket is bound.
    pub(crate) report: SyncSender<EngineReport>,
    /// Release gate: after reporting Started, block here until the
    /// supervisor releases (privilege drop + API socket happen first).
    pub(crate) gate: Arc<StartGate>,
    /// Registry for protocol-specific `status` lines served through
    /// the shared runtime API socket.
    pub(crate) status: Arc<MultiStatus>,
}

/// Startup report an engine sends to the supervisor. Failure needs no
/// message here: an engine that cannot start simply returns its exit
/// code from the run function (printing diagnostics on the way), and
/// the supervisor notices the thread finishing before the report.
pub(crate) enum EngineReport {
    /// All sockets bound; the engine is waiting on its `StartGate`.
    Started,
}

/// One-shot startup gate between the supervisor and one engine.
///
/// Engines block in [`StartGate::wait`] after binding their sockets;
/// the supervisor either [`releases`](StartGate::release) them (normal
/// startup) or [`aborts`](StartGate::abort) them (a sibling engine
/// failed). A `Condvar` (not a plain `Barrier`) so a failing engine
/// that never reaches the gate cannot wedge the others.
pub(crate) struct StartGate {
    state: Mutex<GateState>,
    cv: Condvar,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GateState {
    Waiting,
    Released,
    Aborted,
}

impl StartGate {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(GateState::Waiting),
            cv: Condvar::new(),
        })
    }

    /// Engine side: block until the supervisor releases (`Ok`) or
    /// aborts (`Err`) the startup.
    pub(crate) fn wait(&self) -> Result<(), ()> {
        let mut state = self.state.lock().unwrap();
        loop {
            match *state {
                GateState::Released => return Ok(()),
                GateState::Aborted => return Err(()),
                GateState::Waiting => state = self.cv.wait(state).unwrap(),
            }
        }
    }

    /// Supervisor side: engines may enter their main loops.
    pub(crate) fn release(&self) {
        let mut state = self.state.lock().unwrap();
        *state = GateState::Released;
        drop(state);
        self.cv.notify_all();
    }

    /// Supervisor side: startup failed elsewhere; engines should
    /// unwind and exit without running.
    pub(crate) fn abort(&self) {
        let mut state = self.state.lock().unwrap();
        *state = GateState::Aborted;
        drop(state);
        self.cv.notify_all();
    }
}

/// One engine's status section for the shared runtime API.
pub(crate) type StatusSection = Arc<dyn Fn() -> Vec<String> + Send + Sync>;

/// Protocol-specific status lines contributed by the engines for the
/// shared runtime API `status` command. Engines register a closure at
/// startup (e.g. OSPF registers its graceful-restart + SR view); the
/// supervisor's `status_lines` flattens every section in registration
/// order.
pub(crate) struct MultiStatus {
    sections: Mutex<Vec<StatusSection>>,
}

impl MultiStatus {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            sections: Mutex::new(Vec::new()),
        })
    }

    /// Add one engine's status section.
    pub(crate) fn register(&self, section: StatusSection) {
        self.sections.lock().unwrap().push(section);
    }

    /// Flatten every section into the lines the API serves.
    fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for section in self.sections.lock().unwrap().iter() {
            out.extend(section());
        }
        out
    }
}

/// One supervised protocol engine.
struct Engine {
    /// Engine name for logs ("bgp", "ospf", "ospf3", "babel").
    name: &'static str,
    handle: JoinHandle<ExitCode>,
    gate: Arc<StartGate>,
    report: Receiver<EngineReport>,
    /// Whether the engine's `Started` report has been received.
    started: bool,
}

/// The kind of routing protocol a spawned engine runs. `lr-daemon
/// --protocol bgp,ospf,babel` resolves each entry from the
/// comma-separated list into one [`EngineKind`]; the supervisor thread
/// then matches exhaustively on the enum both for the thread name
/// (via [`EngineKind::name`]) and for the daemon entry point
/// (`run_bgp_daemon` / `run_ospf_daemon` / `run_ospf3_daemon` /
/// `run_babel_daemon`). Keeping both matches exhaustive on the same
/// enum replaces the previous two-stage `&'static str` match — the
/// second stage was `_ => unreachable!()` and the first stage was
/// `other => unreachable!("multi-protocol dispatcher let '{}' through",
/// other)`, and the two had to be kept in sync by hand. The upstream
/// `[[protocols]]` parser validates the set, so the
/// `unreachable!()` arms are still defensive — but a future
/// variant added to [`EngineKind`] now surfaces as a compile error
/// on both call sites instead of silently slipping through the `_`
/// arm of the second match.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EngineKind {
    Bgp,
    Ospf,
    Ospf3,
    Babel,
}

impl EngineKind {
    /// The log/socket-friendly name. Matches the historical
    /// `&'static str` constants so `Engine::name` and the
    /// thread name keep the same shape (`"bgp"`, `"ospf"`, `"ospf3"`,
    /// `"babel"`).
    const fn name(self) -> &'static str {
        match self {
            Self::Bgp => "bgp",
            Self::Ospf => "ospf",
            Self::Ospf3 => "ospf3",
            Self::Babel => "babel",
        }
    }
}

/// Run the multi-protocol daemon: one shared router, one running
/// flag, one ticker and one API socket, one thread per engine.
///
/// `set` holds two or more of `bgp`, `ospf`, `babel` (the dispatcher
/// rejects anything else before calling this). `ospf` resolves to the
/// v2 or v3 engine per the config's `[ospf] version`.
pub(crate) fn run_multi_daemon(cfg: &DaemonConfig, rid: RouterId, set: &[String]) -> ExitCode {
    // The supervisor is the *sole* signal consumer: engine-side
    // dispatch becomes a no-op (see dispatch_signals), so connector
    // threads and session pumps can never steal the shutdown signal.
    if let Err(sig) = crate::signal::init() {
        log_error!(
            Component::Daemon,
            "cannot install signal handlers (signal {})",
            sig
        );
        return ExitCode::from(1);
    }
    crate::signal::set_supervised(true);

    // Shared plumbing.
    let router = Arc::new(RwLock::new(DefaultRouter::new()));
    // ---- [[redistribute]] / [[aggregate]]. ----
    // Applied once, here, before any engine spawns: pipes scan the
    // (still empty) Loc-RIB and fire on every later selection; the
    // embedded engines must not re-apply on the shared router.
    // `babel` in the protocol set makes the connected-route import
    // opt-in ([`crate::import_connected_routes_enabled`]) — without
    // `[babel] import_kernel_routes` the Babel engine must not
    // re-announce the system's routes.
    let import_connected =
        crate::import_connected_routes_enabled(cfg, set.iter().any(|e| e == "babel"));
    if let Err(e) =
        crate::apply_cross_protocol_config(cfg, &mut router.write().unwrap(), import_connected)
    {
        log_error!(Component::Daemon, "error: {e}");
        return ExitCode::from(2);
    }
    let running = Arc::new(AtomicBool::new(true));
    let live_sessions = Arc::new(AtomicUsize::new(0));
    let status = MultiStatus::new();
    let current_networks = Arc::new(Mutex::new(crate::network_reload_state(cfg)));
    // The ROA table is router-wide: the BGP engine's loaders populate
    // it asynchronously and the Babel filters read the same snapshot.
    // Creating it here (instead of each engine making a private store)
    // also lets the runtime API's `show roa` and the `lr_roa_entries`
    // metric see the live table.
    let roa_store = Arc::new(lr_bgp::RoaStore::new());
    // Engine-level reload closures (issue #101): the engines register
    // here as they start (the BGP engine's peer-set reload); the
    // daemon-wide reload drains the registry after the fresh
    // configuration validates.
    let runtime_engine_reloads: Arc<Mutex<Vec<crate::EngineReloadFn>>> =
        Arc::new(Mutex::new(Vec::new()));
    let runtime = Arc::new(crate::Runtime {
        event_bus: lr_router::event_bus::EventBus::new(),
        kernel_mirror: std::sync::OnceLock::new(),
        reload_gate: Arc::new(Mutex::new(())),
        reload_in_flight: Arc::new(AtomicBool::new(false)),
        reload: Arc::new({
            let router = Arc::clone(&router);
            let current_networks = Arc::clone(&current_networks);
            let config_path = cfg.config_path.clone();
            let config_dialect = cfg.config_dialect.clone();
            // The running identity the fresh parse seeds (the same
            // values the snapshot parse used).
            let identity = crate::daemon_config::ReloadIdentity::from_config(cfg);
            let surface_engines = crate::daemon_static_surface::SurfaceEngines::from_protocols(set);
            // The daemon-owned surfaces no reload re-applies (the API
            // socket, the metrics endpoint, the kernel mirror, the
            // privilege drop, startup-only protocol config; the BMP
            // sender only where a BGP engine runs — it is the engine
            // that spawns it): the startup file's own snapshot, so a
            // SIGHUP that edits one of those keys answers with a
            // restart-required line instead of applying nothing in
            // silence.
            let static_surface = cfg.config_path.as_deref().and_then(|path| {
                crate::daemon_static_surface::DaemonStaticSurface::of_file(
                    path,
                    cfg.config_dialect.as_deref(),
                    &identity,
                    surface_engines,
                )
            });
            let engine_reloads = Arc::clone(&runtime_engine_reloads);
            // Multi-protocol supervisor: the damping controller, the
            // ROA layer registry, the `[[bgp.roa_source]]` loader
            // handles, the RTR client handle and the peer-health
            // table are owned by the embedded BGP engine — they live
            // in `run_bgp_daemon` and are never surfaced to this
            // closure. When the BGP engine is in the protocol set its
            // registered reload closure applies those surfaces to the
            // fresh configuration itself (the same re-syncs the
            // standalone BGP daemon gets from `reload_config`'s
            // arguments), so the supervisor passes `None` for them:
            // the daemon-level sections must not apply what the
            // engine already applied. Peer-health ownership follows
            // the same line — `EngineOwned` when a BGP engine is
            // registered (its closure re-syncs the table and reports),
            // the inert `Table(None)` otherwise (`[bgp.peer_health]`
            // without a BGP engine can never run).
            let peer_health_owned_by_engine = set.iter().any(|e| e == "bgp");
            move || {
                // The engines registered their reload closures on the
                // shared runtime (the BGP engine's peer-set reload:
                // peer add/remove/replace, policy swap, BFD
                // membership, listener replacement, and the
                // daemon-level damping / ROA / RTR / peer-health
                // re-syncs; the OSPF, LDP and Babel engines: their
                // interface sets per unit).
                let engines = engine_reloads.lock().unwrap().clone();
                let mut lines = crate::reload_config(
                    config_path.as_deref(),
                    config_dialect.as_deref(),
                    &identity,
                    &router,
                    &current_networks,
                    None,
                    None,
                    None,
                    &[],
                    None,
                    if peer_health_owned_by_engine {
                        crate::PeerHealthReload::EngineOwned
                    } else {
                        crate::PeerHealthReload::Table(None)
                    },
                    &engines,
                );
                // The daemon-owned surfaces the reload does not
                // re-apply (the API socket, the metrics endpoint, the
                // kernel mirror, the BMP sender where a BGP engine
                // runs, the privilege drop, startup-only protocol
                // config): one restart-required line per changed
                // group. A steady-state reload over an unedited file
                // stays quiet.
                if let (Some(base), Some(path)) = (static_surface.as_ref(), config_path.as_deref())
                {
                    if let Some(fresh_surface) =
                        crate::daemon_static_surface::DaemonStaticSurface::of_file(
                            path,
                            config_dialect.as_deref(),
                            &identity,
                            surface_engines,
                        )
                    {
                        lines.extend(crate::daemon_static_surface::static_surface_lines(
                            &fresh_surface,
                            base,
                        ));
                    }
                }
                // The supervisor's engine-level posture: every
                // registered engine reloads its own unit surface; the
                // daemon-level sections above report their diffs.
                lines.push(
                    "reload: note: engine reloads apply peer and interface-set changes \
                     per unit; a daemon-wide identity change restarts the affected \
                     sessions with the fresh identity"
                        .into(),
                );
                lines
            }
        }),
        router: Arc::clone(&router),
        running: Arc::clone(&running),
        status_lines: Arc::new({
            let status = Arc::clone(&status);
            move || status.lines()
        }),
        roa_len: Some(Arc::new({
            let roa_store = Arc::clone(&roa_store);
            move || roa_store.len()
        })),
        roa_store: Some(Arc::clone(&roa_store)),
        peer_health_table: None,
        filter_metrics: Mutex::new(None),
        session_idents: Arc::new(Mutex::new(HashMap::new())),
        engine_reloads: Arc::clone(&runtime_engine_reloads),
        protocol_views: Arc::new(crate::proto_views::ProtoViews::new()),
        shutdown: crate::build_shutdown(cfg, &router),
        speaker_identity: std::sync::RwLock::new((cfg.local_as, cfg.router_id.clone())),
    });

    println!("librouting daemon (lr-daemon)");
    println!("  protocols:   {} (one shared Loc-RIB)", set.join(","));
    println!("  router-id:   {}", rid);
    println!("  install:     {}", cfg.install_kernel);
    println!("  platform:    {}", lr_osroute::PLATFORM_NAME);

    // One shared ticker drives every session's timers (BGP keepalive,
    // OSPF refresh/aging, Babel expiry) from one clock. The BGP-LS
    // driver lives behind a shared slot so the BGP engine's reload
    // path can swap it on a speaker-identity change (the descriptors
    // follow the fresh AS).
    let bgp_ls_slot: Arc<Mutex<Option<crate::BgplsDriver>>> = Arc::new(Mutex::new(
        cfg.bgp_ls
            .enabled
            .then(|| crate::BgplsDriver::new(&cfg.bgp_ls, cfg.local_as)),
    ));
    let ticker = match crate::spawn_ticker(
        &runtime,
        cfg,
        Arc::clone(&live_sessions),
        Arc::clone(&bgp_ls_slot),
    ) {
        Ok(handle) => handle,
        Err(e) => return crate::daemon_policy::policy_error(e),
    };

    // ---- Spawn one thread per engine. ----
    let mut engines: Vec<Engine> = Vec::new();
    for name in set {
        let (report_tx, report_rx) = sync_channel::<EngineReport>(1);
        let gate = StartGate::new();
        let host = EngineHost {
            runtime: Arc::clone(&runtime),
            live_sessions: Arc::clone(&live_sessions),
            bgp_ls_slot: Arc::clone(&bgp_ls_slot),
            report: report_tx,
            gate: Arc::clone(&gate),
            status: Arc::clone(&status),
        };
        let cfg = cfg.clone();
        let engine_kind: EngineKind = match name.as_str() {
            "bgp" => EngineKind::Bgp,
            "ospf" => {
                if cfg.ospf_version == "v3" {
                    EngineKind::Ospf3
                } else {
                    EngineKind::Ospf
                }
            }
            "babel" => EngineKind::Babel,
            // The dispatcher validated the set; anything else is a bug.
            other => unreachable!("multi-protocol dispatcher let '{}' through", other),
        };
        let engine_name = engine_kind.name();
        let spawn = thread::Builder::new()
            .name(format!("lr-engine-{engine_name}"))
            .spawn(move || match engine_kind {
                EngineKind::Bgp => crate::run_bgp_daemon(&cfg, rid, Some(host)),
                EngineKind::Ospf => crate::daemon_ospf::run_ospf_daemon(&cfg, rid, Some(host)),
                EngineKind::Ospf3 => crate::daemon_ospf3::run_ospf3_daemon(&cfg, rid, Some(host)),
                EngineKind::Babel => crate::run_babel_daemon(&cfg, Some(host)),
            });
        match spawn {
            Ok(handle) => engines.push(Engine {
                name: engine_name,
                handle,
                gate,
                report: report_rx,
                started: false,
            }),
            Err(e) => {
                log_error!(Component::Daemon, "cannot spawn the {} engine: {}", name, e);
                shutdown_after_failure(&runtime, engines, ticker);
                return ExitCode::from(1);
            }
        }
    }

    // ---- Wait for every engine to finish binding its sockets. ----
    // An engine that fails startup never reports Started; its thread
    // finishes instead, so a report channel going away (or a finished
    // handle) is the failure signal — with the engine's exit code.
    let mut failure: Option<ExitCode> = None;
    loop {
        let mut all_started = true;
        let mut index = 0;
        while index < engines.len() {
            let engine = &mut engines[index];
            if engine.started {
                index += 1;
                continue;
            }
            let failed = match engine.report.try_recv() {
                Ok(EngineReport::Started) => {
                    engine.started = true;
                    index += 1;
                    continue;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    // Still running and not reporting yet — unless the
                    // thread finished, which means startup failed.
                    engine.handle.is_finished()
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    // Dropped the report without sending: startup
                    // failure (the thread is on its way out).
                    true
                }
            };
            if !failed {
                all_started = false;
                index += 1;
                continue;
            }
            // Startup failure: take the engine out and read its code.
            let engine = engines.swap_remove(index);
            let code = join_engine(engine.handle);
            log_error!(
                Component::Daemon,
                "{} engine failed during startup",
                engine.name
            );
            failure = Some(code);
            break;
        }
        if failure.is_some() || all_started {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    if let Some(code) = failure {
        // Abort the combination: engines waiting on their gates exit,
        // engines still starting see the clear running flag.
        running.store(false, Ordering::Relaxed);
        for engine in &engines {
            engine.gate.abort();
        }
        for engine in engines {
            let _ = join_engine(engine.handle);
        }
        join_ticker(&runtime, ticker);
        log_error!(Component::Daemon, "multi-protocol startup aborted");
        return code;
    }

    // Every engine is bound. Privileged work is done: drop root before
    // touching any network input, then create the management socket as
    // the reduced user, then let the engines run.
    if let Err(e) = crate::do_privdrop(cfg) {
        log_warn!(Component::Daemon, "{}", e);
        abort_all(&runtime, engines, ticker);
        return ExitCode::from(1);
    }
    if let Err(e) = crate::spawn_api(cfg, &runtime) {
        log_warn!(Component::Daemon, "{}", e);
        abort_all(&runtime, engines, ticker);
        return ExitCode::from(1);
    }
    if let Err(e) = crate::spawn_metrics(cfg, &runtime) {
        log_warn!(Component::Daemon, "{}", e);
        abort_all(&runtime, engines, ticker);
        return ExitCode::from(1);
    }
    for engine in &engines {
        engine.gate.release();
    }
    log_info!(Component::Daemon, "{} engine(s) running", engines.len());

    // ---- Supervise: dispatch signals, watch for engine deaths. ----
    // Any engine exiting while the daemon should be running is fatal —
    // a combination that silently lost one protocol is not a running
    // combination. The supervisor stops the others gracefully and
    // returns the dead engine's code.
    let mut engine_failure: Option<ExitCode> = None;
    while running.load(Ordering::Relaxed) {
        crate::dispatch_pending_signals(&runtime);
        let mut index = 0;
        while index < engines.len() {
            if engines[index].handle.is_finished() {
                let engine = engines.swap_remove(index);
                let code = join_engine(engine.handle);
                log_error!(
                    Component::Daemon,
                    "{} engine exited — stopping the remaining engines",
                    engine.name
                );
                engine_failure = Some(if code == ExitCode::SUCCESS {
                    // An engine returning SUCCESS mid-run is still a
                    // surprise; surface it as an error exit.
                    ExitCode::from(1)
                } else {
                    code
                });
                running.store(false, Ordering::Relaxed);
            } else {
                index += 1;
            }
        }
        if engine_failure.is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    // Graceful shutdown: the engines' loops watch the same running
    // flag; SIGTERM/INT cleared it above.
    if engine_failure.is_none() {
        // Final signal sweep so a SIGHUP delivered during the shutdown
        // handshake does not vanish (best-effort, like the engines).
        crate::dispatch_pending_signals(&runtime);
    }
    for engine in engines {
        let _ = join_engine(engine.handle);
    }
    join_ticker(&runtime, ticker);
    log_info!(Component::Daemon, "multi-protocol shutdown complete");
    engine_failure.unwrap_or(ExitCode::SUCCESS)
}

/// Abort a fully-started combination after the supervisor itself hit
/// a fatal error (privilege drop or API socket failure): abort the
/// gates, clear the running flag, join everything.
fn abort_all(runtime: &crate::Runtime, engines: Vec<Engine>, ticker: JoinHandle<()>) {
    runtime.running.store(false, Ordering::Relaxed);
    for engine in &engines {
        engine.gate.abort();
    }
    for engine in engines {
        let _ = join_engine(engine.handle);
    }
    join_ticker(runtime, ticker);
}

/// Stop the world after an engine spawn failure (used before the
/// engines vector is complete): clear the running flag and join
/// whatever already spawned. The gates are still unreleased, so the
/// joined engines abort themselves once they reach the gate — or
/// return early because the flag is already clear.
fn shutdown_after_failure(runtime: &crate::Runtime, engines: Vec<Engine>, ticker: JoinHandle<()>) {
    runtime.running.store(false, Ordering::Relaxed);
    for engine in &engines {
        engine.gate.abort();
    }
    for engine in engines {
        let _ = join_engine(engine.handle);
    }
    join_ticker(runtime, ticker);
}

/// Join one engine thread, mapping a panic into an error exit code.
fn join_engine(handle: JoinHandle<ExitCode>) -> ExitCode {
    match handle.join() {
        Ok(code) => code,
        Err(_) => {
            log_warn!(Component::Daemon, "engine thread panicked");
            ExitCode::from(1)
        }
    }
}

/// Join the shared ticker thread, then run the event-bus shutdown
/// handshake (unit payload; a panic is logged). The joined ticker
/// guarantees its final drain (the shutdown withdrawals) was
/// published; the handshake closes the bus and waits for the
/// kernel-mirror thread to apply every accepted event before the
/// supervisor returns — the last engine's exit publishes happen
/// before this call (engines join first).
fn join_ticker(runtime: &crate::Runtime, handle: JoinHandle<()>) {
    if handle.join().is_err() {
        log_warn!(Component::Daemon, "ticker thread panicked");
    }
    runtime.shutdown_event_bus();
}
