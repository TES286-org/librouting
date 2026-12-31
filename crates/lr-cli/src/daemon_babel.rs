//! The Babel engine of `lr-daemon` (RFC 8966 over UDP).
//!
//! [`run_babel_daemon`] owns the per-interface multicast/unicast
//! sockets, the hello/update announcement loop, the RFC 8967 MAC
//! challenge handshake and the interface retune plan a reload applies
//! without restarting the engine. `host = None` is the classic
//! standalone daemon; `Some(host)` plugs it into the multi-protocol
//! supervisor - see `crate::daemon_bgp::run_bgp_daemon` for the split.

use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant as WallClock};

use crate::daemon_multi::{EngineHost, EngineReport};
use core::str::FromStr;
use lr_core::addr::{IpAddr, Prefix};
use lr_router::{DefaultRouter, RouterInstance, SessionConfig, SessionHandle};

use super::{
    apply_cross_protocol_config, build_shutdown, dispatch_signals, do_privdrop,
    import_connected_routes_enabled, lr_ip, network_reload_state, originate_family_for,
    originate_next_hop, register_nexthop_oif, reload_config, spawn_api, spawn_metrics,
    spawn_ticker, PeerHealthReload, Runtime,
};
use crate::daemon_config::DaemonConfig;
use crate::{daemon_policy, signal, Component};

/// Babel daemon mode: run the Babel protocol over UDP (RFC 8966 section 4).
///
/// Two shapes share one loop:
///
/// * **Manual** - no `[[babel.interface]]` blocks: one session bound to
///   `--local-address` (IPv6 link-local with `%scope`, or IPv4). The
///   historical single-socket path, bit-for-bit.
/// * **Per-interface** - every `[[babel.interface]]` glob pattern is
///   resolved against the system's interfaces (first matching pattern
///   wins, BIRD semantics) and *each* match gets its own socket pair,
///   Babel session, router-id, RFC 8966 section A.2 parameters and key set.
///   Routes learned on one interface are re-advertised on the others
///   with the origin's (router-id, seqno) preserved (RFC 8966 section 3.7.5),
///   split-horizoned per session.
///
/// Per-interface parameters (`hello_interval_ms`, `update_interval_ms`,
/// `rxcost`, the section A.2.4 RTT set, `next_hop_ipv4`/`next_hop_ipv6`,
/// `extended_next_hop`, `port`, `group`, `check_link`) all apply; the
/// BABEL-RTT delay measurement (RFC 8966 section A.2.4) runs when
/// `rtt_cost > 0` - timestamped Hellos, IHU echoes, and the section A.2.4
/// penalty added to every advertised metric. `check link` polls the
/// interface state once a second and withdraws a dead segment's routes
/// (`babel_flush_session`), re-learning them when the link returns.
///
/// Without keys this is the unsigned transport. With `[[babel.key]]` /
/// `--babel-key`, every datagram carries one MAC TLV per configured key
/// and inbound datagrams go through the full RFC 8967 section 4.3 state
/// machine (MAC test, PC verification, Challenge Request/Reply
/// resynchronization, RFC 9467 section 3.1 unicast/multicast PC split). Keys
/// with an `interface` pattern apply only to matching sessions.
///
/// Authenticated transport uses two sockets per interface so the
/// destination class of each datagram is exact (RFC 9467 section 3.1 picks
/// PCm vs PCu by destination): a unicast socket bound to the local
/// address and a multicast socket bound to the group address.
/// Challenge traffic is unicast to the peer, per
/// RFC 8967 section 4.3.1.1/section 4.3.1.2.
///
/// Run the Babel engine. `host = None` is the classic standalone
/// daemon; `Some(host)` plugs it into the multi-protocol supervisor
/// (rc.3) - see [`run_bgp_daemon`] for the split.
pub(crate) fn run_babel_daemon(cfg: &DaemonConfig, host: Option<EngineHost>) -> ExitCode {
    // ---- resolve the interface set ----
    let ifaces: Vec<BabelIface> = match resolve_babel_interfaces(cfg) {
        Ok(v) => v,
        Err(e) => {
            log_warn!(Component::Babel, "babel {e}");
            return ExitCode::from(2);
        }
    };
    if ifaces.is_empty() {
        log_error!(
            Component::Babel,
            "--protocol babel requires --local-address (IPv6 link-local or IPv4) or a babel interface block matching a system interface"
        );
        return ExitCode::from(2);
    }
    // The manual single-socket path keeps its exact historical log line.
    // The `manual` marker (set by `babel_iface_manual`) distinguishes it
    // from the per-interface spec path even when the device resolved and
    // `name` is populated.
    let manual = ifaces.len() == 1 && ifaces[0].manual;
    if manual {
        let t = &ifaces[0].transports[0];
        let uc_bind = match t.local {
            std::net::IpAddr::V4(v4) => std::net::SocketAddr::from((v4, t.port)),
            std::net::IpAddr::V6(v6) => {
                std::net::SocketAddr::V6(std::net::SocketAddrV6::new(v6, t.port, 0, t.scope_id))
            }
        };
        log_info!(
            Component::Babel,
            "babel listening on {} (group {})",
            uc_bind,
            t.group
        );
    }

    // Set up the router. Embedded: the supervisor's shared router
    // (every engine's sessions live in one instance).
    let router = match &host {
        Some(h) => Arc::clone(&h.runtime.router),
        None => Arc::new(RwLock::new(DefaultRouter::new())),
    };
    // Standalone: apply the cross-protocol config ([[static]],
    // [[aggregate]], [[redistribute]]) exactly like the BGP engine and
    // the multi-protocol supervisor do. Without this a
    // `--protocol babel` daemon silently ignored its [[static]] table -
    // the Loc-RIB stayed empty, nothing was ever announced, and the
    // blackhole/kernel checks only passed because the *test* pre-added
    // the routes by hand.
    if host.is_none() {
        let mut r = router.write().unwrap();
        if let Err(e) = apply_cross_protocol_config(
            cfg,
            &mut r,
            // The standalone Babel engine does not import the
            // kernel's connected routes unless the operator opted in
            // with `[babel] import_kernel_routes` - see
            // [`import_connected_routes_enabled`].
            import_connected_routes_enabled(cfg, true),
        ) {
            log_error!(Component::Bgp, "error: {e}");
            return ExitCode::from(2);
        }
    }
    let mut ifaces = ifaces;
    for iface in &mut ifaces {
        let sc = SessionConfig::babel(lr_ip(iface.transports[0].local));
        let h = {
            let mut r = router.write().unwrap();
            match r.add_session(sc) {
                Ok(h) => {
                    r.start_session(h).unwrap();
                    h
                }
                Err(e) => {
                    log_error!(Component::Babel, "babel add_session failed: {}", e);
                    return ExitCode::from(1);
                }
            }
        };
        iface.session = h;
        // RFC 8966 section 3.3 + babeld parity: pin the announced router-id so
        // updates echoing our own claims back (a no-split-horizon peer
        // re-advertising them) are ignored instead of being learned as
        // Babel routes that displace the statics we originate them from.
        router
            .write()
            .unwrap()
            .set_babel_own_router_id(h, iface.router_id);
        // Reception-side link-cost parameters (section A.2.4 + section A.2.1):
        // the RTT bounds and maximum penalty applied on top of the txcost
        // learned from the peer's IHU when an Update's advertised metric is
        // folded into the local route metric, plus the interface's `rxcost` -
        // the nominal receive cost C the session's own neighbours report while
        // their Hello history passes k-out-of-j. Without this the runtime keeps
        // the babeld defaults (rtt_cost 0
        // - feature off; nominal cost 96) regardless of the interface's
        // `rtt_cost` / `rxcost` configuration.
        router.write().unwrap().set_babel_link_cost_params(
            h,
            iface.rtt_min_us,
            iface.rtt_max_us,
            iface.rtt_cost,
            iface.rxcost,
        );
        // Every address this interface bound for Babel (the v6
        // transport's address and the dual-stack v4 one). An IHU that
        // names a different destination (RFC 8966 section 4.6.6 - a multicast
        // sender aggregates IHUs for several neighbours into one
        // packet) is then ignored instead of re-pointing our txcost.
        let locals: Vec<lr_core::addr::IpAddr> =
            iface.transports.iter().map(|t| lr_ip(t.local)).collect();
        router
            .write()
            .unwrap()
            .set_babel_local_addresses(h, &locals);
        if !iface.auth_debug_line.is_empty() {
            log_info!(Component::Daemon, "{}", iface.auth_debug_line);
        }
        if !manual {
            log_info!(
                Component::Babel,
                "interface {} session {} - {} hello {}ms update {}ms rxcost {} router-id {}{}{}{}",
                iface.name,
                h.0,
                match iface.transports[0].local {
                    std::net::IpAddr::V4(_) => "v4",
                    std::net::IpAddr::V6(_) => "v6",
                },
                iface.hello_interval_ms,
                iface.update_interval_ms,
                iface.rxcost,
                format_router_id(iface.router_id),
                if iface.rtt_cost > 0 {
                    format!(" rtt-cost {}", iface.rtt_cost)
                } else {
                    String::new()
                },
                if iface.rtt_send { " rtt-send" } else { "" },
                if iface.check_link { " check-link" } else { "" },
            );
            // Diagnostic: list every transport bound to this interface
            // so operators can verify whether a v4 transport was created
            // alongside the v6 one. The 'v6 hello 1000ms ...' line above
            // only prints transports[0]; this addendum prints the full
            // picture, including the absence of a v4 transport (which
            // triggers the extended_next_hop auto-enable warning above).
            let summary = iface
                .transports
                .iter()
                .map(|t| match t.local {
                    std::net::IpAddr::V4(a) => format!("v4({})", a),
                    std::net::IpAddr::V6(a) => format!("v6({})", a),
                })
                .collect::<Vec<_>>()
                .join(", ");
            log_info!(
                Component::Babel,
                "interface {} transports: {}{}",
                iface.name,
                summary,
                if iface.extended_next_hop {
                    " [extended_next_hop on]"
                } else {
                    ""
                },
            );
        }
    }
    // Locally originated networks enter the Loc-RIB and are announced as
    // Babel Updates (RFC 8966 section 3.7) on the periodic announcement tick.
    {
        let mut r = router.write().unwrap();
        for net in &cfg.networks {
            match Prefix::from_str(net) {
                Ok(p) => {
                    let (p, family) = originate_family_for(p);
                    let nh = originate_next_hop(cfg, family)
                        .or(Some(lr_ip(ifaces[0].transports[0].local)));
                    let _key = r.originate_family(p, family, nh);
                    log_info!(Component::Daemon, "originating {}", p);
                }
                Err(_) => log_error!(Component::Bgp, "invalid network '{}'", net),
            }
        }
        // MRT feed (issue #101 bench feed path) - the BGP daemon's
        // startup path carries the canonical install site; the Babel
        // daemon shares the same `--mrt-feed` flag through
        // `crate::mrt_feed` but installs here when running in
        // standalone Babel mode. A feed that fails to load is fatal
        // at startup - the operator asked for the dump by name, so a
        // daemon that keeps running without it silently voids the
        // benchmark the same way the BGP daemon's failed feed does.
        if let Some(mrt_path) = cfg.mrt_feed.as_deref() {
            let feed_rib = r.rib_handle();
            let outcome =
                crate::mrt_feed::load(mrt_path, cfg.mrt_feed_cap, 1, &feed_rib).map(|feed| {
                    let installed = crate::mrt_feed::install(&feed_rib, &feed);
                    (feed.sets.len(), installed, feed.dump_paths)
                });
            match outcome {
                Ok((prefixes, installed, dump_paths)) => {
                    log_info!(
                        Component::Daemon,
                        "mrt-feed: {} prefix(es), {} path(s) installed from {} \
                         ({} entries in dump)",
                        prefixes,
                        installed,
                        mrt_path,
                        dump_paths
                    );
                }
                Err(e) => {
                    log_error!(
                        Component::Daemon,
                        "mrt-feed: failed to load {}: {}",
                        mrt_path,
                        e
                    );
                    return ExitCode::from(1);
                }
            }
            // The feed (its ranked sets) dropped with the closure
            // above: whatever the load churned stays resident in the
            // allocator's arena unless it is returned - a fed dump
            // would otherwise pin its load-time peak as the daemon's
            // permanent floor.
            crate::mrt_feed::release_load_transient();
        }
    }

    // ---- Babel import/export filters (RFC 8966 section 3.7 / BIRD `protocol
    // babel { import filter ...; export filter ...; }`). The import
    // filter attaches to the router's import hook chain and only
    // evaluates against Babel-learned routes (the hook gates on
    // `Protocol::Babel`); the export filter is consulted directly in
    // `build_babel_announcement` against every Loc-RIB route the
    // daemon is about to advertise. Both fail closed - a typo'd
    // filter name stops the daemon at startup, not silently at first
    // UPDATE.
    //
    // The Babel daemon has no RPKI cache of its own, but the filter
    // DSL exposes `roa.state`; the daemon-side `RoaStore` is the
    // router-wide one a BGP+Babel multi-protocol daemon would share.
    // In standalone Babel mode the store is empty - `roa.state`
    // returns `NotFound` for every prefix, which is the RFC 6811
    // section 2-correct answer when no ROAs are configured.
    // Embedded mode shares the supervisor's router-wide store (the BGP
    // engine's loaders populate it); standalone Babel has no RPKI
    // source, so its store stays empty and `roa.state` answers
    // `NotFound` per RFC 6811 section 2.
    let roa_store = match &host {
        Some(h) => h
            .runtime
            .roa_store
            .clone()
            .unwrap_or_else(|| std::sync::Arc::new(lr_bgp::RoaStore::new())),
        None => std::sync::Arc::new(lr_bgp::RoaStore::new()),
    };
    let babel_export_filter =
        match daemon_policy::build_babel_filter(cfg, &cfg.babel_export_filter, &roa_store) {
            Ok(f) => f,
            Err(e) => {
                log_warn!(Component::Babel, "babel export filter: {e}");
                return ExitCode::from(2);
            }
        };
    let babel_import_filter =
        match daemon_policy::build_babel_filter(cfg, &cfg.babel_import_filter, &roa_store) {
            Ok(f) => f,
            Err(e) => {
                log_warn!(Component::Babel, "babel import filter: {e}");
                return ExitCode::from(2);
            }
        };
    if let Some(f) = &babel_import_filter {
        let hook = daemon_policy::BabelFilterImportHook {
            inner: daemon_policy::BabelFilter {
                name: f.name.clone(),
                compiled: f.compiled.clone(),
                ctx: std::sync::Arc::clone(&f.ctx),
            },
            stats: None,
        };
        router
            .write()
            .unwrap()
            .hooks_mut()
            .import
            .push(Box::new(hook));
        log_info!(
            Component::Babel,
            "babel import filter '{}' attached",
            f.name
        );
    }
    if let Some(f) = &babel_export_filter {
        log_info!(
            Component::Babel,
            "babel export filter '{}' attached",
            f.name
        );
    }

    // Signal handling (idempotent - the multi-protocol supervisor
    // already installed the handlers; re-registering the same static
    // handler is harmless).
    if let Err(sig) = signal::init() {
        log_error!(
            Component::Daemon,
            "cannot install signal handlers (signal {})",
            sig
        );
        return ExitCode::from(1);
    }

    // The reload coordination (issue #101): built from the startup
    // config's interface table and the LIVE unit set (a unit skipped
    // at startup - a bind failure - stays out, so a later SIGHUP
    // retries it); shared between the reload closure (standalone:
    // `runtime.reload`; embedded: the supervisor's engine-reload
    // registry) and the engine loop's drain.
    let babel_reload_coord = Arc::new(BabelReloadCoord::new(cfg, &ifaces));
    // The engine-reload closure (issue #101): validates the fresh
    // configuration, enumerates the system interfaces, builds every
    // new unit (the UDP binds) and queues the plan the loop applies.
    let babel_engine_reload: crate::EngineReloadFn = {
        let coord = Arc::clone(&babel_reload_coord);
        Arc::new(move |fresh: &DaemonConfig| plan_babel_reload(fresh, &coord))
    };
    // Standalone: own running flag, own runtime, own API socket and
    // ticker. Embedded: the supervisor's shared runtime (one running
    // flag, one reload closure, one status registry, one ticker), and
    // a startup gate between the UDP binds above and the main loop.
    let runtime = match &host {
        Some(h) => {
            // Embedded: register the engine reload onto the
            // supervisor's registry - the supervisor loads and
            // finalizes the fresh configuration itself and hands every
            // engine its slice.
            h.runtime
                .engine_reloads
                .lock()
                .unwrap()
                .push(Arc::clone(&babel_engine_reload));
            Arc::clone(&h.runtime)
        }
        None => Arc::new(Runtime {
            event_bus: lr_router::event_bus::EventBus::new(),
            kernel_mirror: std::sync::OnceLock::new(),
            reload_gate: Arc::new(Mutex::new(())),
            reload_in_flight: Arc::new(AtomicBool::new(false)),
            reload: Arc::new({
                let router = Arc::clone(&router);
                let config_path = cfg.config_path.clone();
                let config_dialect = cfg.config_dialect.clone();
                // The running identity the fresh parse seeds (the
                // same values the snapshot parse used).
                let identity = crate::daemon_config::ReloadIdentity::from_config(cfg);
                let surface_engines = crate::daemon_static_surface::SurfaceEngines::from_protocols(
                    &cfg.protocol_set(),
                );
                // The daemon-owned surfaces no reload re-applies (the
                // API socket, the metrics endpoint, the kernel
                // mirror, the privilege drop, startup-only protocol
                // config): the startup file's own snapshot, so a
                // SIGHUP that edits one of those keys answers with a
                // restart-required line instead of applying nothing
                // in silence. The BMP sender is a BGP engine
                // construct - never on a babel daemon.
                let static_surface = cfg.config_path.as_deref().and_then(|path| {
                    crate::daemon_static_surface::DaemonStaticSurface::of_file(
                        path,
                        cfg.config_dialect.as_deref(),
                        &identity,
                        surface_engines,
                    )
                });
                let current_networks = Arc::new(Mutex::new(network_reload_state(cfg)));
                let engine_reload = Arc::clone(&babel_engine_reload);
                // Babel does not install a damping hook (the `[damping]`
                // block is a BGP-only construct). Pass `None` so
                // `reload_config`'s damping toggle is skipped entirely
                // - the Babel daemon never has a `DampingController`
                // to flip. The engine-reload slice carries the babel
                // interface-set closure (issue #101): it runs before
                // the daemon-level sections and an `Err` from it
                // aborts the whole reload (nothing half-applied).
                move || {
                    let mut lines = reload_config(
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
                        // `[bgp.peer_health]` is a BGP-only construct;
                        // the Babel daemon installs no table to flip.
                        PeerHealthReload::Table(None),
                        std::slice::from_ref(&engine_reload),
                    );
                    // The daemon-owned surfaces the reload does not
                    // re-apply (the API socket, the metrics endpoint,
                    // the kernel mirror, the privilege drop,
                    // startup-only protocol config): one
                    // restart-required line per changed group. A
                    // steady-state reload over an unedited file stays
                    // quiet.
                    if let (Some(base), Some(path)) =
                        (static_surface.as_ref(), config_path.as_deref())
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
                    // The babel engine reloads the interface set per
                    // unit (add / remove / re-tune; port or group
                    // changes restart the unit), the RFC 8967 auth
                    // surface swaps in place; the manual single-socket
                    // path, its transport surface and the configured
                    // router-id require a restart (reported honestly -
                    // see `plan_babel_reload`).
                    lines.push(
                        "reload: note: interface-set changes applied per unit; \
                         auth key changes swap in place; mode, manual-path and \
                         router-id changes require a restart"
                            .into(),
                    );
                    lines
                }
            }),
            router: Arc::clone(&router),
            running: Arc::new(AtomicBool::new(true)),
            status_lines: Arc::new(Vec::new),
            roa_len: None,
            roa_store: None,
            peer_health_table: None,
            filter_metrics: Mutex::new(None),
            session_idents: Arc::new(Mutex::new(HashMap::new())),
            engine_reloads: Arc::new(Mutex::new(Vec::new())),
            protocol_views: Arc::new(crate::proto_views::ProtoViews::new()),
            shutdown: build_shutdown(cfg, &router),
            speaker_identity: RwLock::new((cfg.local_as, cfg.router_id.clone())),
        }),
    };
    let running = Arc::clone(&runtime.running);
    let ticker = match &host {
        None => {
            // Privileged work is done: every interface's UDP unicast
            // and multicast sockets were bound (and the groups joined)
            // in `resolve_babel_interfaces` above. Standalone: drop
            // root, then create the management socket as the reduced
            // user - the same shape as the BGP, OSPF and LDP
            // standalone arms. Embedded: the supervisor does the drop
            // before releasing this engine's startup gate. The drop is
            // a no-op when `--user` is unset.
            if let Err(e) = do_privdrop(cfg) {
                log_error!(Component::Daemon, "{e}");
                return ExitCode::from(1);
            }
            if let Err(e) = spawn_api(cfg, &runtime) {
                log_warn!(Component::Daemon, "{}", e);
                return ExitCode::from(1);
            }
            if let Err(e) = spawn_metrics(cfg, &runtime) {
                log_warn!(Component::Daemon, "{}", e);
                return ExitCode::from(1);
            }

            // Use the same event consumer as BGP, OSPF, and supervised
            // multi-protocol mode. In particular, this is what connects
            // Babel Loc-RIB changes to --install-kernel-routes.
            Some(
                match spawn_ticker(
                    &runtime,
                    cfg,
                    Arc::new(AtomicUsize::new(0)),
                    Arc::new(Mutex::new(None)),
                ) {
                    Ok(handle) => handle,
                    Err(e) => return daemon_policy::policy_error(e),
                },
            )
        }
        Some(h) => {
            // Embedded: report the binds, wait for the supervisor's
            // release (privilege drop + API socket happen in between).
            let _ = h.report.send(EngineReport::Started);
            if h.gate.wait().is_err() {
                log_error!(Component::Babel, "babel engine startup aborted");
                return ExitCode::SUCCESS;
            }
            None
        }
    };

    // ---- the event loop. ----
    // One `mio::Poll` drives every Babel datagram socket. A readable
    // event drains that socket's receive queue; the poll timeout is
    // the earliest periodic deadline (the next announcement, the route
    // expiry sweep, the link poll, the auth garbage collection), so an
    // idle daemon sleeps in one `poll` until a datagram or a timer is
    // due instead of waking a hundred times a second on the old 10 ms
    // busy-idle cadence - and a datagram burst never spins the pass
    // loop hot.
    // Our own addresses: a datagram from any of them is ours (multicast
    // loop is on, and same-host veth pairs deliver our own multicasts to
    // our other interfaces' sockets).
    let mut locals: std::collections::HashSet<std::net::IpAddr> = ifaces
        .iter()
        .flat_map(|i| i.transports().map(|t| t.local).collect::<Vec<_>>())
        .collect();
    let mut buf = [0u8; 65535];
    let mut last_link_poll_ms: u64 = 0;
    let mut last_babel_gc_ms: u64 = 0;
    let mut dropped: u64 = 0;
    let start = WallClock::now();
    // The BABEL-RTT clock: one 32-bit microsecond counter shared by the
    // outgoing Hello timestamps and the receive bookkeeping (RFC 8966
    // section A.2.4 differences must stay single-clock; it wraps every ~71.6
    // minutes, which the wrapping arithmetic absorbs).
    let babel_clock = move || (start.elapsed().as_micros() & 0xffff_ffff) as u32;

    // Readiness registration: one *clone* of every datagram socket.
    // `try_clone` shares the kernel socket, so an event on the clone is
    // an event on the original this loop drains - and the send paths
    // keep their `std::net::UdpSocket`s untouched. Token = index into
    // `sock_table`; the reserved top token is the waker's.
    const WAKER_TOKEN: usize = usize::MAX;
    let mut poll = match mio::Poll::new() {
        Ok(p) => p,
        Err(e) => {
            log_error!(Component::Babel, "mio::Poll::new: {e}");
            return ExitCode::from(1);
        }
    };
    let registry = match poll.registry().try_clone() {
        Ok(r) => r,
        Err(e) => {
            log_error!(Component::Babel, "mio registry clone: {e}");
            return ExitCode::from(1);
        }
    };
    let waker = match mio::Waker::new(&registry, mio::Token(WAKER_TOKEN)) {
        Ok(w) => Arc::new(w),
        Err(e) => {
            log_error!(Component::Babel, "mio::Waker::new: {e}");
            return ExitCode::from(1);
        }
    };
    // (iface index, transport index, multicast?) - the token demux.
    // The reload (issue #101) rewrites this table in place: a removed
    // unit's slots die ([`BABEL_SOCK_TABLE_DEAD`], their registered
    // clones dropped) and added units append at the tail, so every
    // token's registration stays valid. `registered` mirrors the
    // table slot-for-slot; the `Option` carries the clone a removal
    // drops.
    let mut sock_table: Vec<(usize, usize, bool)> = Vec::new();
    let mut registered: Vec<Option<mio::net::UdpSocket>> = Vec::new();
    for (ii, iface) in ifaces.iter().enumerate() {
        for (ti, t) in iface.transports.iter().enumerate() {
            for (sock, is_mc) in
                std::iter::once((&t.uc, false)).chain(t.mc.as_ref().map(|s| (s, true)))
            {
                let Ok(dup) = sock.try_clone() else {
                    continue;
                };
                let mut mio_sock = mio::net::UdpSocket::from_std(dup);
                let token = mio::Token(sock_table.len());
                if let Err(e) = registry.register(&mut mio_sock, token, mio::Interest::READABLE) {
                    log_error!(Component::Babel, "mio register: {e}");
                    continue;
                }
                registered.push(Some(mio_sock));
                sock_table.push((ii, ti, is_mc));
            }
        }
    }
    // Signal and shutdown latency: the old loop dispatched signals on
    // every pass at its 10 ms cadence. This watcher thread keeps the
    // same latency class (100 ms - the cadence every other daemon
    // surface offers) by *peeking*, never taking (`dispatch_signals`
    // owns the consume), and waking the poll, which dispatches and
    // acts at its head.
    {
        let running = Arc::clone(&running);
        let waker = Arc::clone(&waker);
        let _ = thread::Builder::new()
            .name("lr-babel-waker".into())
            .spawn(move || {
                while running.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(100));
                    if !running.load(Ordering::Relaxed) || signal::peek_pending() {
                        let _ = waker.wake();
                    }
                }
            });
    }
    let mut events = mio::Events::with_capacity(256);

    while running.load(Ordering::Relaxed) {
        dispatch_signals(&runtime);
        if !running.load(Ordering::Relaxed) {
            break;
        }
        // Reload plans (issue #101): the closure validated the fresh
        // configuration and queued the unit ops; apply them before the
        // receive sweep so a newly added interface joins the same pass.
        // See [`drain_babel_reload`] for the socket-table contract.
        drain_babel_reload(
            &babel_reload_coord,
            &mut ifaces,
            &registry,
            &mut sock_table,
            &mut registered,
            &mut locals,
            &router,
        );
        let now_ms = start.elapsed().as_millis() as u64;
        // Sleep until the earliest periodic deadline (or a datagram).
        let timeout = babel_poll_timeout(&ifaces, last_link_poll_ms, last_babel_gc_ms, now_ms);
        events.clear();
        let _ = poll.poll(&mut events, Some(timeout));
        if !running.load(Ordering::Relaxed) {
            break;
        }
        // A readable event drains exactly that socket's queue; the
        // level-triggered registration re-reports anything that lands
        // between the drain and the next poll.
        let now_ms = start.elapsed().as_millis() as u64;
        let now_us = babel_clock();
        for event in events.iter() {
            if event.token() == mio::Token(WAKER_TOKEN) {
                // Signals or a spurious wake; the head dispatches.
                continue;
            }
            let Some(&(ii, ti, is_multicast)) = sock_table.get(event.token().0) else {
                continue;
            };
            if ii == BABEL_SOCK_TABLE_DEAD {
                // A removed unit's dead slot: its registered clone is
                // dropped, the fd closed - an in-flight event at most.
                continue;
            }
            if !event.is_readable() {
                continue;
            }
            let iface = &mut ifaces[ii];
            let transport = &mut iface.transports[ti];
            let sock = if is_multicast {
                transport.mc.as_ref().unwrap()
            } else {
                &transport.uc
            };
            // A down interface was flushed and must stay quiescent -
            // but its queue still drains, discarded: an undrained
            // readable socket would re-fire every poll (the loop would
            // spin), and draining into a scratch buffer re-learns
            // nothing. Babel's periodic re-announcement covers the loss
            // once the link returns.
            if !iface.link_up {
                let mut sink = [0u8; 4096];
                while sock.recv_from(&mut sink).is_ok() {}
                continue;
            }
            loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        if n == 0 {
                            continue;
                        }
                        // RFC 8966 section 4.1: the source port MUST be
                        // the Babel port; our own datagrams are
                        // skipped.
                        if peer.port() != iface.port || locals.contains(&peer.ip()) {
                            continue;
                        }
                        // Register the neighbour's addresses
                        // against this transport's interface
                        // index: Babel next hops are the
                        // announcer's own addresses (RFC 8966
                        // section 3.5.3) or the addresses it advertises
                        // in NextHop TLVs, and the kernel mirror
                        // needs the egress interface for either
                        // (Linux netlink refuses a link-local
                        // gateway without RTA_OIF; Windows'
                        // GetBestRoute2 cannot resolve an
                        // unscoped link-local at all, and its
                        // longest-prefix resolution of a v4
                        // over-v6 next hop can land on an
                        // unrelated adapter that happens to own
                        // a covering connected route).
                        match peer.ip() {
                            std::net::IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80 => {
                                // The v6 scope id is the Ipv6IfIndex
                                // on Windows (may differ from IfIndex);
                                // for v6 link-local gateways it is the
                                // valid egress index in both worlds.
                                if transport.scope_id != 0 {
                                    register_nexthop_oif(lr_ip(peer.ip()), transport.scope_id);
                                }
                            }
                            std::net::IpAddr::V4(_) if iface.if_index != 0 => {
                                register_nexthop_oif(lr_ip(peer.ip()), iface.if_index);
                            }
                            _ => {}
                        }
                        let dest = if is_multicast {
                            transport.group
                        } else {
                            transport.local
                        };
                        let ph = lr_babel::BabelPseudoHeader {
                            source: lr_ip(peer.ip()),
                            source_port: peer.port(),
                            destination: lr_ip(dest),
                            destination_port: iface.port,
                        };
                        let mut r = router.write().unwrap();
                        // RFC 8966 section 3.5.3: the peer's source
                        // address is the next hop of last resort
                        // for Updates without a preceding
                        // NextHop TLV - BIRD's v6 announcements
                        // rely on exactly this rule.
                        r.babel_note_peer(iface.session, lr_ip(peer.ip()));
                        match &mut iface.auth {
                            Some(auth) => {
                                let out = auth.verify(&buf[..n], ph, now_ms);
                                for action in out.actions {
                                    if let Some(pkt) = build_challenge_packet(
                                        auth,
                                        &action,
                                        transport.local,
                                        peer.ip(),
                                        iface.port,
                                    ) {
                                        let dst = match peer {
                                            std::net::SocketAddr::V6(v6) => {
                                                std::net::SocketAddr::V6(
                                                    std::net::SocketAddrV6::new(
                                                        *v6.ip(),
                                                        iface.port,
                                                        0,
                                                        v6.scope_id(),
                                                    ),
                                                )
                                            }
                                            std::net::SocketAddr::V4(v4) => {
                                                std::net::SocketAddr::from((*v4.ip(), iface.port))
                                            }
                                        };
                                        let _ = transport.uc.send_to(&pkt, dst);
                                    }
                                }
                                match out.accepted {
                                    Some(plain) => {
                                        let _ =
                                            r.feed_input_at(iface.session, &plain, now_ms, now_us);
                                    }
                                    None => dropped += 1,
                                }
                            }
                            None => {
                                let _ = r.feed_input_at(iface.session, &buf[..n], now_ms, now_us);
                            }
                        }
                        // Egress pinning for the NextHop TLV
                        // values the peer's Updates carry (RFC
                        // 8966 section 4.6.4): whatever v4/v6 address
                        // the peer advertises as next hop lives
                        // on *this* link (babeld installs
                        // through `neigh->ifp`, BIRD resolves
                        // through the neighbour's iface - the
                        // kernel's own next-hop resolution must
                        // not second-guess that). Refreshed on
                        // every datagram; the poll is a BTreeMap
                        // read away from the lock we already
                        // hold. Link-local v6 keeps the
                        // scope-id registration above (the
                        // Windows Ipv6IfIndex domain).
                        if iface.if_index != 0 {
                            if let Some((tlv_v4, tlv_v6)) = r.babel_egress_nexthops(iface.session) {
                                if let Some(nh) = tlv_v4 {
                                    register_nexthop_oif(nh, iface.if_index);
                                }
                                if let Some(nh) = tlv_v6 {
                                    let is_ll =
                                        matches!(nh, IpAddr::V6(a) if a[..2] == [0xfe, 0x80]);
                                    if !is_ll {
                                        register_nexthop_oif(nh, iface.if_index);
                                    }
                                }
                            }
                        }
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        break;
                    }
                    Err(e) => {
                        // Unexpected receive error: log it, rate
                        // limited. A silent `break` here hid real
                        // Windows receive failures (e.g. the
                        // WSAECONNRESET an earlier sendto to an
                        // unreachable destination queues on this
                        // socket) behind an empty routing table.
                        static RECV_ERRORS: std::sync::atomic::AtomicU64 =
                            std::sync::atomic::AtomicU64::new(0);
                        let n = RECV_ERRORS.fetch_add(1, Ordering::Relaxed);
                        if n.is_multiple_of(100) {
                            log_error!(
                                Component::Babel,
                                "recv on {} ({}): {}",
                                iface.name,
                                if is_multicast { "mc" } else { "uc" },
                                e
                            );
                        }
                        break;
                    }
                }
            }
        }
        // Fresh clock for the periodic work below - the receive sweep
        // above may have taken time.
        let now_ms = start.elapsed().as_millis() as u64;
        let now_us = babel_clock();
        // ---- check link (RFC 8966 section A.2 / BIRD `check link yes`) ----
        // Poll the interface state once a second; a segment that went
        // down loses its routes (withdrawn from Loc-RIB and from the
        // other interfaces' re-advertisements) and stops announcing
        // until it returns.
        if now_ms >= last_link_poll_ms + 1_000 && ifaces.iter().any(|i| i.check_link) {
            last_link_poll_ms = now_ms;
            if let Ok(sys) = lr_osroute::ospf_transport::list_interfaces() {
                for iface in &mut ifaces {
                    if !iface.check_link {
                        continue;
                    }
                    let up = sys
                        .iter()
                        .any(|i| i.name == iface.name && i.up && i.running);
                    if up != iface.link_up {
                        iface.link_up = up;
                        if up {
                            log_info!(
                                Component::Babel,
                                "interface {} link up - resuming announcements",
                                iface.name
                            );
                        } else {
                            log_warn!(
                                Component::Babel,
                                "interface {} link down - withdrawing its routes (check link)",
                                iface.name
                            );
                            let mut r = router.write().unwrap();
                            r.babel_flush_session(iface.session);
                        }
                    }
                }
            }
        }

        // ---- Babel route expiry (RFC 8966 section 3.2.5) ----
        // Once a second: routes whose re-announcement hold time lapsed
        // and a dead neighbour's lessons leave the Loc-RIB (and with it
        // the other interfaces' re-advertisements).
        if now_ms >= last_babel_gc_ms + 1_000 {
            last_babel_gc_ms = now_ms;
            router.write().unwrap().babel_gc(now_ms);
        }

        // ---- periodic announcements (one per interface x family) ---- RFC
        // 8966 section 3.4 Hellos keep the adjacency alive; section 3.7 Updates
        // advertise the Loc-RIB (originated networks and non-Babel routes) plus
        // the re-advertised routes learned on the *other* interfaces - split
        // horizon keeps this session's own lessons from echoing back. A
        // dual-stack interface announces on both transports (section 4.1: the
        // IPv6 one and, for IPv4-only peers, the IPv4 one).
        for iface in &mut ifaces {
            if !iface.link_up {
                continue;
            }
            // BIRD's catch-up Hello timer: instead of resetting
            // `last_announce_ms = now_ms` (which drifts forward every
            // time the loop runs late), advance it by a multiple of
            // `hello_interval_ms` so the schedule stays aligned to
            // the original epoch. BIRD:
            //   next_hello += period * (1 + (now - next_hello) / period)
            // This prevents drift that causes BIRD's receiver-side
            // Hello expiry (1.5x interval) to fire at the wrong time,
            // prematurely clearing bits from the 16-slot history -
            // the production symptom where BIRD with `limit 2` saw at
            // most 2 of lr's Hellos in its window and declared lr
            // unreachable whenever one Hello was slightly delayed.
            let next_hello = iface.last_announce_ms + iface.hello_interval_ms;
            if now_ms < next_hello {
                continue;
            }
            // section 3.4.1: the Hello seqno advances by one with every
            // Hello on the wire - receivers count losses from its
            // gaps. Bumped before the sends so the Hello TLV carries
            // the new value, and rolled back below when no transport
            // accepted the packet, so a failed attempt followed by a
            // retry does not read as a lost Hello on the peer's
            // history.
            iface.hello_seqno = iface.hello_seqno.wrapping_add(1);
            let rtt_echo = if iface.rtt_send {
                router.read().unwrap().babel_rtt_echo(iface.session, now_ms)
            } else {
                None
            };
            // RFC 8966 section 3.7.1: the *Update* seqno tracks route changes,
            // not the refresh cadence - bump it only when the advertised
            // set (or any route's metric) moved since the last
            // announcement. A metric change without a seqno bump leaves
            // peers holding an infeasible higher-metric update they
            // cannot accept (same seqno, worse metric).
            {
                let r = router.read().unwrap();
                let sig = babel_announcement_signature(&r, iface);
                if sig != iface.last_sig {
                    iface.seqno = iface.seqno.wrapping_add(1);
                    iface.last_sig = sig;
                }
            }
            // Track whether at least one transport accepted the
            // announcement. `last_announce_ms` is committed only on
            // success - a fully failed send (ENETUNREACH on every
            // transport) leaves the deadline untouched so the next
            // loop iteration retries within the 1 s poll cap instead
            // of waiting out a full Hello interval with no Hello on
            // the wire (the production symptom where BIRD saw a Hello
            // seqno gap of 2+ after a transient send failure).
            let mut any_sent = false;
            for ti in 0..iface.transports.len() {
                let transport_local = iface.transports[ti].local;
                // `build_babel_announcement` now returns one or more
                // packet-sized encoded payloads (RFC 8966 section 4 caps a
                // datagram body at 1496 octets; the Loc-RIB plus
                // re-advertised routes routinely exceed that on a
                // multi-NIC router). Each payload is sent in its own
                // UDP datagram; the Hello and IHU ride the first.
                let packets = {
                    let r = router.read().unwrap();
                    build_babel_announcement(
                        &r,
                        iface,
                        transport_local,
                        now_us,
                        rtt_echo,
                        babel_export_filter.as_ref(),
                    )
                };
                if packets.is_empty() {
                    continue;
                }
                let transport = &mut iface.transports[ti];
                let mut sent_here = false;
                for announce in packets {
                    let payload = match &mut iface.auth {
                        Some(auth) => {
                            let ph = lr_babel::BabelPseudoHeader {
                                source: lr_ip(transport.local),
                                source_port: iface.port,
                                destination: lr_ip(transport.group),
                                destination_port: iface.port,
                            };
                            match auth.authenticate_packet(&announce, ph) {
                                Ok(signed) => signed,
                                Err(e) => {
                                    log_error!(
                                        Component::Babel,
                                        "babel authenticate failed: {}",
                                        e
                                    );
                                    break;
                                }
                            }
                        }
                        None => announce,
                    };
                    match transport.uc.send_to(&payload, babel_mcast_dest(transport)) {
                        Ok(_) => sent_here = true,
                        Err(e) => {
                            // Routine during a link flap (ENETUNREACH
                            // until the 1 s check-link poll gates the
                            // interface): one line per failed
                            // announcement at most.
                            log_error!(
                                Component::Babel,
                                "babel send on {} failed: {}",
                                iface.name,
                                e
                            );
                            break;
                        }
                    }
                }
                if sent_here {
                    any_sent = true;
                }
            }
            if any_sent {
                // Advance by the number of missed periods (at least
                // 1) - the epoch-aligned deadline from the comment
                // above, committed only now that a Hello is on the
                // wire. Resetting to `now_ms` here would reintroduce
                // the very drift the catch-up computation exists to
                // prevent.
                let periods_missed = babel_missed_hello_periods(
                    iface.last_announce_ms,
                    iface.hello_interval_ms,
                    now_ms,
                );
                iface.last_announce_ms += periods_missed * iface.hello_interval_ms;
            } else {
                // No transport accepted the packet (ENETUNREACH on
                // every one, a down interface whose check-link poll
                // has not caught up yet): leave `last_announce_ms`
                // where it is - in the past - so the next loop
                // iteration retries within the 1 s poll cap instead
                // of waiting out a full Hello interval with no Hello
                // on the wire, and take the seqno back so the retry
                // is not read as a gap.
                iface.hello_seqno = iface.hello_seqno.wrapping_sub(1);
            }
        }

        // ---- periodic neighbour-state expiry (RFC 8967 section 4.4) ----
        for iface in &mut ifaces {
            if iface.auth.is_some() && now_ms >= iface.last_gc_ms + 5_000 {
                iface.last_gc_ms = now_ms;
                if let Some(auth) = &mut iface.auth {
                    let _ = auth.gc(now_ms);
                }
            }
        }

        // ---- answer Route/Seqno Requests (RFC 8966 section 3.2.6) ----
        // BIRD sends a wildcard Route Request at adjacency start; a
        // peer that remembers a higher seqno than our boot seed sends a
        // Seqno Request naming our router-id. Both are answered by an
        // immediate announcement instead of waiting out the periodic
        // tick. The seqno request advances the announcement seqno by
        // exactly one per request: RFC 8966 section 3.8.1.2 - "A node MUST NOT
        // increase its sequence number by more than 1 in reaction to a
        // single seqno request" (babeld's `update_myseqno`, BIRD's
        // `update_seqno_inc`). A peer far ahead keeps re-requesting;
        // each round advances us by one until its feasibility check
        // accepts the claim again.
        for iface in &mut ifaces {
            if !iface.link_up {
                continue;
            }
            let (route_req, seqno_req) = {
                let mut r = router.write().unwrap();
                (
                    r.babel_take_route_request(iface.session),
                    r.babel_take_own_seqno_request(iface.session),
                )
            };
            if seqno_req.is_some() {
                let cur = iface.seqno;
                iface.seqno = cur.wrapping_add(1);
                iface.last_sig = String::new(); // the announcement changes
                iface.last_announce_ms = 0;
                log_info!(
                    Component::Babel,
                    "seqno request on {} - seqno {} -> {}",
                    iface.name,
                    cur,
                    iface.seqno
                );
            } else if route_req {
                iface.last_announce_ms = 0;
                log_info!(
                    Component::Babel,
                    "route request on {} - announcing now",
                    iface.name
                );
            }
        }

        // ---- answer Acknowledgment Requests, forward Seqno Requests (RFC 8966
        // section 3.3 / section 3.8.1.2) ---- Each AckReq is answered with an
        // unicast Acknowledgment TLV echoing its opaque value (section 4.6.3:
        // "The receiver MUST send an Acknowledgment TLV before this time has
        // elapsed" - BIRD's babel_send_ack); one datagram per peer. A Seqno
        // Request the router decided to forward goes out unicast to the target
        // neighbour with its hop count already decremented (section 4.6.11:
        // "MUST NOT be forwarded to a multicast address"), and a Seqno Request
        // the router generated on an infeasible update goes out unicast to the
        // neighbour that delivered it (section 3.8.2.2 - babeld's
        // send_unfeasible_request, one datagram per request).
        for iface in &mut ifaces {
            if !iface.link_up {
                continue;
            }
            let (acks, forwards, generated) = {
                let mut r = router.write().unwrap();
                (
                    r.babel_take_ack_requests(iface.session, usize::MAX),
                    r.babel_take_seqno_forwards(iface.session, usize::MAX),
                    r.babel_take_generated_seqno_requests(iface.session, usize::MAX),
                )
            };
            let mut ack_frames: std::collections::BTreeMap<
                lr_core::addr::IpAddr,
                lr_babel::BabelFrame,
            > = std::collections::BTreeMap::new();
            for (peer, opaque) in &acks {
                ack_frames
                    .entry(*peer)
                    .or_default()
                    .body
                    .push(lr_babel::tlv::Tlv::new(
                        lr_babel::tlv::TlvType::Ack,
                        lr_babel::message::Ack { opaque: *opaque }.encode().to_vec(),
                    ));
            }
            for (peer, frame) in ack_frames {
                if !send_babel_unicast_frame(iface, peer, &frame) {
                    log_debug!(
                        Component::Babel,
                        "ack to {} on {} could not be sent",
                        peer,
                        iface.name
                    );
                }
            }
            for (target, request) in forwards {
                let mut frame = lr_babel::BabelFrame::empty();
                frame.body.push(lr_babel::tlv::Tlv::new(
                    lr_babel::tlv::TlvType::SeqnoRequest,
                    request.encode(),
                ));
                if !send_babel_unicast_frame(iface, target, &frame) {
                    log_debug!(
                        Component::Babel,
                        "seqno request forward to {} on {} could not be sent",
                        target,
                        iface.name
                    );
                }
            }
            for (target, request) in generated {
                let mut frame = lr_babel::BabelFrame::empty();
                frame.body.push(lr_babel::tlv::Tlv::new(
                    lr_babel::tlv::TlvType::SeqnoRequest,
                    request.encode(),
                ));
                if !send_babel_unicast_frame(iface, target, &frame) {
                    log_debug!(
                        Component::Babel,
                        "seqno request to {} on {} could not be sent",
                        target,
                        iface.name
                    );
                }
            }
        }

        // ---- drain outbound ----
        for iface in &mut ifaces {
            let out = {
                let mut r = router.write().unwrap();
                r.drain_output(iface.session)
            };
            if out.is_empty() {
                continue;
            }
            for ti in 0..iface.transports.len() {
                let transport = &mut iface.transports[ti];
                let payload = match &mut iface.auth {
                    Some(auth) => {
                        let ph = lr_babel::BabelPseudoHeader {
                            source: lr_ip(transport.local),
                            source_port: iface.port,
                            destination: lr_ip(transport.group),
                            destination_port: iface.port,
                        };
                        match auth.authenticate_packet(&out, ph) {
                            Ok(signed) => signed,
                            Err(e) => {
                                log_error!(Component::Babel, "babel authenticate failed: {}", e);
                                continue;
                            }
                        }
                    }
                    None => out.clone(),
                };
                let _ = transport.uc.send_to(&payload, babel_mcast_dest(transport));
            }
        }
        publish_babel_views(&runtime, &ifaces, now_ms);
    }
    if dropped > 0 {
        log_warn!(
            Component::Babel,
            "dropped {} unauthenticated/replayed datagrams",
            dropped
        );
    }
    if let Some(ticker) = ticker {
        let _ = ticker.join();
        // The bus handshake: the ticker's final drain (the babel route
        // withdrawals) was published; wait for the kernel-mirror thread
        // to apply them before the process exits. Standalone only - an
        // embedded engine leaves the shared bus to the supervisor.
        runtime.shutdown_event_bus();
    }
    log_info!(Component::Babel, "babel shutdown complete");
    ExitCode::SUCCESS
}

/// The Babel event loop's poll timeout: the earliest periodic deadline
/// minus `now` - the next announcement (per interface, at its Hello
/// interval), the route-expiry sweep and the link poll (both 1 s), the
/// auth garbage collection (5 s) - capped so a lost wake cannot pin
/// the loop. An idle daemon with the default 1 s Hello interval sleeps
/// one `poll` per second instead of waking a hundred times a second.
fn babel_poll_timeout(
    ifaces: &[BabelIface],
    last_link_poll_ms: u64,
    last_babel_gc_ms: u64,
    now_ms: u64,
) -> Duration {
    /// Cap on a single sleep.
    const CAP_MS: u64 = 1_000;
    let mut next = now_ms.saturating_add(CAP_MS);
    if ifaces.iter().any(|i| i.check_link) {
        next = next.min(last_link_poll_ms + 1_000);
    }
    next = next.min(last_babel_gc_ms + 1_000);
    for i in ifaces {
        if !i.link_up {
            continue;
        }
        next = next.min(i.last_announce_ms + i.hello_interval_ms);
        if i.auth.is_some() {
            next = next.min(i.last_gc_ms + 5_000);
        }
    }
    Duration::from_millis(next.saturating_sub(now_ms))
}

/// One resolved Babel interface runtime: transports,
/// session, authentication state and the per-interface RFC 8966 section A.2
/// parameters.
///
/// A dual-stack interface carries one transport per family (RFC 8966
/// section 4.1: the IPv6 link-local transport on ff02::1:6, and the IPv4
/// transport on 224.0.0.111 for IPv4-only peers); both feed the same
/// Babel session, share one router-id and one authentication state.
pub(crate) struct BabelIface {
    /// Kernel interface name; empty for the manual single-socket path
    /// when the device did not resolve from the local address.
    pub(crate) name: String,
    /// True when built by `babel_iface_manual` (the single-socket path
    /// without a `[[babel.interface]]` block). The startup logger uses
    /// this instead of `name.is_empty()` to keep the manual-path log
    /// line even when the device resolved and `name` is populated
    /// (issue #39: the manual path now polls the link state when the
    /// device resolves, matching BIRD `check link` parity).
    pub(crate) manual: bool,
    /// The per-family transports (v6 first, then v4).
    pub(crate) transports: Vec<BabelTransport>,
    /// Per-interface port override (`[[babel.interface]] port`).
    pub(crate) port: u16,
    /// RFC 8966 section 3.1: Hellos keep the adjacency alive. Default 1000 ms
    /// (the daemon's historical cadence; BIRD uses 4000 ms wired).
    pub(crate) hello_interval_ms: u64,
    /// RFC 8966 section 3.1: the Update TLV's advertised interval. Defaults to
    /// three times the Hello interval.
    pub(crate) update_interval_ms: u64,
    /// RFC 8966 section A.2: the receive cost advertised in IHUs and used as
    /// the base of every advertised metric. Default 96 (babeld wired).
    pub(crate) rxcost: u16,
    /// RFC 8966 section A.2.4: the maximum RTT penalty (0 disables the
    /// metric penalty; tunnels default to 96, babeld parity). Does
    /// NOT control whether the interface sends BABEL-RTT timestamp
    /// sub-TLVs - see [`rtt_send`](Self::rtt_send).
    pub(crate) rtt_cost: u16,
    /// RFC 8966 section A.2.4 / BIRD `rtt send yes` / FRR `babel
    /// enable-timestamps`: send BABEL-RTT timestamp sub-TLVs in
    /// Hellos and echo them in IHUs so the peer can measure
    /// round-trip time. Defaults to off, matching both reference
    /// implementations. Implicitly enabled when `rtt_cost > 0`.
    pub(crate) rtt_send: bool,
    pub(crate) rtt_min_us: u32,
    pub(crate) rtt_max_us: u32,
    /// BIRD `check link yes` (default on): poll the interface state and
    /// withdraw a dead segment's routes.
    pub(crate) check_link: bool,
    /// Advertised next hops (section 3.5.3): explicit `next_hop_ipv4` /
    /// `next_hop_ipv6` overrides, falling back to the interface's own
    /// addresses.
    pub(crate) next_hop_v4: Option<std::net::IpAddr>,
    pub(crate) next_hop_v6: Option<std::net::IpAddr>,
    /// RFC 8966 section 3.5.3 extended next hop: IPv4 prefixes over an IPv6
    /// next hop.
    pub(crate) extended_next_hop: bool,
    /// The Babel session riding this interface.
    pub(crate) session: SessionHandle,
    /// The interface's kernel index (`if_nametoindex` semantics - the
    /// Windows IfIndex). 0 when unresolvable; the egress-pinning
    /// registry then simply stays unseeded for this interface and the
    /// kernel resolves next hops itself.
    pub(crate) if_index: u32,
    /// RFC 8967 authentication state, when keys apply to this interface.
    pub(crate) auth: Option<lr_babel::BabelAuthInterface>,
    /// Pre-rendered startup log line for the key set.
    pub(crate) auth_debug_line: String,
    /// The interface's source identity (RFC 8966 section 3.3: unique within
    /// the routing domain; derived from the address + per-boot random).
    pub(crate) router_id: [u8; 8],
    /// Hello sequence number - advances by one with every Hello
    /// (RFC 8966 section 3.4.1; babeld's `ifp->hello_seqno`). Seeded per boot.
    pub(crate) hello_seqno: u16,
    /// Announcement sequence number under `router_id`.
    pub(crate) seqno: u16,
    /// Signature of the last announcement's content: the seqno only
    /// advances when what this interface advertises changes (RFC 8966
    /// section 3.7.1 - the seqno tracks route changes, not the refresh
    /// cadence; a per-refresh bump would churn every peer's table).
    pub(crate) last_sig: String,
    /// The foreign claims this interface last re-advertised, with the
    /// origin's seqno (RFC 8966 section 3.7.5): a claim that is no longer
    /// reachable gets an explicit infinity-metric retraction on the
    /// next announcement instead of leaving peers to time it out.
    pub(crate) advertised: std::collections::BTreeMap<lr_babel::RouteKey, u16>,
    pub(crate) last_announce_ms: u64,
    pub(crate) last_gc_ms: u64,
    /// `check link` state - initialized from the enumerated state.
    pub(crate) link_up: bool,
}

/// One family's socket pair on one Babel interface.
pub(crate) struct BabelTransport {
    /// Bind address (the IPv6 link-local, or the interface's IPv4).
    pub(crate) local: std::net::IpAddr,
    /// Interface index - the IPv6 scope for binds, joins and sends.
    pub(crate) scope_id: u32,
    /// The Babel UDP port of the owning interface.
    pub(crate) port: u16,
    /// The multicast group of this transport's family.
    pub(crate) group: std::net::IpAddr,
    /// Unicast socket bound to the local address.
    pub(crate) uc: std::net::UdpSocket,
    /// Multicast socket bound to the group address (None when the bind
    /// failed - unicast traffic still works).
    pub(crate) mc: Option<std::net::UdpSocket>,
}

impl BabelIface {
    fn transports(&self) -> impl Iterator<Item = &BabelTransport> {
        self.transports.iter()
    }
}

/// Publish the daemon-owned Babel interface slice for `show babel`.
/// Neighbours and routes come from the router's public inspection
/// API; this snapshot carries names, timers and kernel link state.
fn publish_babel_views(runtime: &Runtime, ifaces: &[BabelIface], now_ms: u64) {
    let interfaces = ifaces
        .iter()
        .map(|iface| crate::proto_views::BabelIfaceView {
            name: iface.name.clone(),
            session: iface.session.0,
            hello_interval_ms: iface.hello_interval_ms,
            update_interval_ms: iface.update_interval_ms,
            rxcost: iface.rxcost,
            rtt_cost: iface.rtt_cost,
            link_up: iface.link_up,
            if_index: iface.if_index,
            local_addresses: iface.transports().map(|t| t.local.to_string()).collect(),
            next_hop_v4: iface.next_hop_v4.map(|a| a.to_string()),
            next_hop_v6: iface.next_hop_v6.map(|a| a.to_string()),
        })
        .collect();
    runtime
        .protocol_views
        .publish_babel(crate::proto_views::BabelViews {
            present: true,
            now_ms,
            interfaces,
        });
}

/// The multicast destination of one transport.
fn babel_mcast_dest(t: &BabelTransport) -> std::net::SocketAddr {
    match t.group {
        std::net::IpAddr::V4(g) => std::net::SocketAddr::from((g, t.port)),
        std::net::IpAddr::V6(g) => {
            std::net::SocketAddr::V6(std::net::SocketAddrV6::new(g, t.port, 0, t.scope_id))
        }
    }
}

/// Resolve the Babel interface set from the config.
///
/// `[[babel.interface]]` blocks: every system interface is matched
/// against the patterns in file order and takes the first match's
/// parameters (BIRD `interface` directive semantics); each match gets
/// one socket pair and one session. Without blocks this is the manual
/// single-socket path on `--local-address`, parameters defaulted.
pub(crate) fn resolve_babel_interfaces(cfg: &DaemonConfig) -> Result<Vec<BabelIface>, String> {
    // Per-boot random octets: every daemon instance is a fresh Babel
    // source identity (RFC 8966 section 3.3).
    let mut boot_nonce = lr_babel::SystemNonceSource::new();
    use lr_babel::NonceSource;
    let mut boot_bytes = [0u8; 8];
    boot_nonce.fill(&mut boot_bytes);

    if cfg.babel_interfaces.is_empty() {
        // ---- manual path ----
        let local_str = cfg
            .local_address
            .as_deref()
            .or_else(|| cfg.listen_addr())
            .ok_or_else(|| {
                "requires --local-address (IPv6 link-local or IPv4) or a babel interface block"
                    .to_string()
            })?
            .to_string();
        let iface = babel_iface_manual(cfg, &local_str, boot_bytes)?;
        return Ok(vec![iface]);
    }

    // ---- per-interface path ----
    let sys = match lr_osroute::ospf_transport::list_interfaces() {
        Ok(s) => s,
        Err(e) => {
            return Err(format!(
                "interface enumeration unavailable ({e}); cannot resolve babel interface blocks"
            ));
        }
    };
    log_info!(
        Component::Babel,
        "{} interface pattern(s) configured; enumerating {} system interface(s)",
        cfg.babel_interfaces.len(),
        sys.len()
    );
    // Log every pattern's match count first (compat: the multi-NIC e2e
    // greps these lines), in file order.
    for spec in &cfg.babel_interfaces {
        let pat = spec.name.as_deref().unwrap_or("");
        let matched: Vec<&str> = sys
            .iter()
            .filter(|i| crate::daemon_config::glob_match(pat, &i.name))
            .map(|i| i.name.as_str())
            .collect();
        if matched.is_empty() {
            log_info!(
                Component::Babel,
                "babel interface pattern '{pat}' matched 0 interfaces"
            );
        } else {
            log_info!(
                Component::Babel,
                "interface pattern '{pat}' matched {} interface(s): {}",
                matched.len(),
                matched.join(", ")
            );
        }
    }
    // Then resolve one BabelIface per system interface - the first
    // matching spec in file order wins (BIRD semantics). An interface
    // whose sockets cannot bind is skipped with a warning (a partially
    // running daemon beats a dead one); zero usable interfaces is the
    // hard error.
    let mut out: Vec<BabelIface> = Vec::new();
    for entry in &sys {
        let spec = cfg.babel_interfaces.iter().find(|s| {
            crate::daemon_config::glob_match(s.name.as_deref().unwrap_or(""), &entry.name)
        });
        let Some(spec) = spec else {
            continue;
        };
        match babel_iface_from_spec(cfg, spec, entry, boot_bytes) {
            Ok(iface) => out.push(iface),
            Err(e) => log_warn!(Component::Babel, "interface {} skipped: {e}", entry.name),
        }
    }
    if out.is_empty() {
        return Err("no system interface matched any babel interface pattern".to_string());
    }
    Ok(out)
}

/// Resolve the link-state polling parameters for the manual
/// single-socket path from the local address (issue #39: BIRD
/// `check link` parity).
///
/// The manual path has no `[[babel.interface]]` block to name a
/// device, but the device *is* resolvable out of the local address
/// -- the constructor already resolves it to pin the transport
/// socket (`babel_transport_new`). When it resolves, the per-second
/// check-link poll in `run_babel_daemon` matches by `iface.name`
/// and fires; the egress-pinning registry is seeded with the real
/// `if_index` so multi-adapter hosts do not let the kernel pick
/// egress. When it does not resolve (a loopback test, an address
/// that left the system), the historical fallback applies: empty
/// name, no poll, `if_index` 0 - the daemon keeps running but
/// learns about carrier loss only through the RFC 8966 section 3.2.5
/// route hold timer (30 s).
///
/// Returns `(name, check_link, if_index)`:
/// - `(name, true, if_index)` when the device resolved and its
///   kernel index is available.
/// - `(name, true, 0)` when the device resolved but `ifindex_of`
///   returned `None` - the poll still fires (the name matches), only
///   the egress-pinning registry stays unseeded.
/// - `("", false, 0)` when the device did not resolve (the safe
///   fallback that preserves the pre-#39 behaviour).
///
/// BIRD defaults `check link` to on (BIRD docs, Babel protocol
/// section); babeld watches interface state. `babel_iface_from_spec`
/// (the spec path) defaults `check_link: true` too - this helper
/// brings the manual path in line with both.
pub(crate) fn manual_iface_link_state(local: std::net::IpAddr) -> (String, bool, u32) {
    let Some(sys) = lr_osroute::ospf_transport::list_interfaces().ok() else {
        return (String::new(), false, 0);
    };
    let Some(entry) = sys.iter().find(|i| {
        (local.is_ipv4() && i.v4.iter().any(|a| a == &local))
            || (local.is_ipv6() && i.v6.iter().any(|a| std::net::IpAddr::V6(*a) == local))
    }) else {
        return (String::new(), false, 0);
    };
    let name = entry.name.clone();
    let if_index = lr_osroute::ospf_transport::ifindex_of(&name).unwrap_or(0);
    (name, true, if_index)
}

/// Build the manual-path interface: one transport on the given local
/// address, global parameters, unscoped keys. Keeps the historical
/// single-session daemon bit-for-bit, except the link-state poll now
/// fires when the device resolves from the local address.
pub(crate) fn babel_iface_manual(
    cfg: &DaemonConfig,
    local_str: &str,
    boot: [u8; 8],
) -> Result<BabelIface, String> {
    // Accept `fe80::1%eth0`, `[fe80::1%eth0]:6696`, and bare IPv4.
    let bare = local_str
        .trim_start_matches('[')
        .split(']')
        .next()
        .unwrap_or(local_str);
    let (addr_part, scope_part) = bare.split_once('%').unwrap_or((bare, ""));
    let mut scope_id: u32 = scope_part.parse().unwrap_or(0);
    let local: std::net::IpAddr = addr_part
        .parse()
        .map_err(|_| format!("invalid babel local address: {local_str}"))?;
    if local.is_unspecified() {
        return Err("babel local address must be a real interface address".to_string());
    }
    // A v6 link-local needs its interface: resolve the scope from the
    // %suffix, then from the kernel when the address is on link.
    if local.is_ipv6() && scope_id == 0 {
        if let Ok(sys) = lr_osroute::ospf_transport::list_interfaces() {
            if let Some(e) = sys.iter().find(|i| i.v6.iter().any(|a| a == &local)) {
                scope_id = lr_osroute::ospf_transport::ifindex_of(&e.name).unwrap_or(0);
            }
        }
    }
    // The manual path's advertised next hop is the local address of
    // its own family - the historical behaviour.
    let (nh_v4, nh_v6) = match local {
        std::net::IpAddr::V4(_) => (Some(local), None),
        std::net::IpAddr::V6(_) => (None, Some(local)),
    };
    // Resolve the device for transport pinning and link-state polling.
    // When the device resolves, `name` lets the per-second check-link
    // poll match this interface and `if_index` seeds the egress-pinning
    // registry; when it does not, the historical fallback (empty name,
    // no poll, if_index 0) keeps the daemon running.
    let (name, check_link, if_index) = manual_iface_link_state(local);
    let device: Option<&str> = if name.is_empty() { None } else { Some(&name) };
    // The daemon-global `--babel-group` / `[babel] group` knob: the
    // manual path used to hardcode the family default, so a configured
    // custom group silently never applied (and a SIGHUP that changed
    // it reported a restart requirement for a setting that had never
    // taken effect).
    let group: Option<std::net::IpAddr> = match cfg.babel_group.as_deref() {
        Some(g) => Some(
            g.parse()
                .map_err(|_| format!("invalid babel group address: {g}"))?,
        ),
        None => None,
    };
    let transport = babel_transport_new(local, scope_id, cfg.babel_port, group, "", device)?;
    let (auth, auth_debug_line) =
        build_babel_auth_interface_for(cfg, &cfg.babel_keys.iter().collect::<Vec<_>>(), "");
    Ok(BabelIface {
        name,
        manual: true,
        transports: vec![transport],
        port: cfg.babel_port,
        hello_interval_ms: 1_000,  // the historical cadence
        update_interval_ms: 3_000, // 3 x hello
        rxcost: 96,                // babeld wired default
        rtt_cost: 0,               // off on manual interfaces
        rtt_send: false,           // off on manual interfaces (BIRD `rtt send no`)
        rtt_min_us: 10_000,        // section A.2.4 defaults
        rtt_max_us: 120_000,
        check_link,
        next_hop_v4: nh_v4,
        next_hop_v6: nh_v6,
        extended_next_hop: false,
        session: SessionHandle(0), // assigned right after add_session
        if_index,
        auth,
        auth_debug_line,
        router_id: babel_router_id_for(local, boot, babel_router_id_from_config(cfg)),
        hello_seqno: u16::from_be_bytes([boot[0], boot[1]]),
        // RFC 8966 section 3.1 + babeld parity: seed the announcement seqno
        // randomly. A fresh 0/1 with a *stable* configured router-id
        // makes every previously-announced route stale at the peers
        // after a restart (their remembered seqno is higher), and the
        // recovery path is the Seqno-Request handshake (section 3.2.6.2).
        seqno: u16::from_be_bytes([boot[2], boot[3]]),
        last_sig: String::new(),
        advertised: std::collections::BTreeMap::new(),
        last_announce_ms: 0,
        last_gc_ms: 0,
        link_up: true,
    })
}

/// RFC 8966 section A.2: an interface without a spelled update interval runs
/// its periodic Update at three times the hello interval. Both come
/// in as u32 milliseconds, but the product belongs to the u64 the
/// engine keeps - the previous `3 * hello` computed in u32 panicked
/// in debug builds for a hello above ~24 days' worth of milliseconds
/// (1_431_655_766) and wrapped to ~0 in release, collapsing the
/// announce loop into a continuous stream.
pub(crate) fn babel_update_interval_ms(hello_ms: u32, update_ms: Option<u32>) -> u64 {
    match update_ms {
        Some(update) => u64::from(update),
        None => 3 * u64::from(hello_ms),
    }
}

/// The number of Hello periods missed at `now_ms` against the deadline
/// that follows `last_announce_ms` - BIRD's catch-up Hello timer
/// advance: `next_hello += period * (1 + (now - next_hello) / period)`.
/// Zero while the current period still has time; otherwise at least
/// one, so a caller that adds the result times the interval to its
/// `last_announce_ms` keeps the schedule aligned to the original epoch
/// instead of drifting to `now_ms` every time the poll loop runs late.
pub(crate) fn babel_missed_hello_periods(
    last_announce_ms: u64,
    hello_interval_ms: u64,
    now_ms: u64,
) -> u64 {
    if hello_interval_ms == 0 {
        return 0;
    }
    let next_hello = last_announce_ms.saturating_add(hello_interval_ms);
    if now_ms < next_hello {
        return 0;
    }
    1 + (now_ms - next_hello) / hello_interval_ms
}

/// Build one interface runtime from a `[[babel.interface]]` spec and the
/// enumerated system interface.
pub(crate) fn babel_iface_from_spec(
    cfg: &DaemonConfig,
    spec: &crate::daemon_config::BabelInterfaceSpec,
    entry: &lr_osroute::ospf_transport::InterfaceEntry,
    boot: [u8; 8],
) -> Result<BabelIface, String> {
    // section A.2 parameters with the babeld/BIRD defaults.
    let hello = u64::from(spec.hello_interval_ms.unwrap_or(1_000));
    let update = babel_update_interval_ms(
        spec.hello_interval_ms.unwrap_or(1_000),
        spec.update_interval_ms,
    );
    let rxcost = spec.rxcost.unwrap_or(96);
    let is_tunnel = spec.kind.as_deref() == Some("tunnel");
    let rtt_cost = spec.rtt_cost.unwrap_or(if is_tunnel { 96 } else { 0 });
    // BIRD `rtt send yes` / FRR `babel enable-timestamps`: the
    // operator opts into BABEL-RTT timestamp sub-TLVs explicitly,
    // matching both reference implementations' default-off stance.
    // `rtt_cost > 0` implies `rtt_send` - a config that only sets
    // the penalty must not also need to set the send flag to get
    // measurements.
    let rtt_send = spec.rtt_send.unwrap_or(rtt_cost > 0);
    let rtt_min = spec.rtt_min_us.unwrap_or(10_000);
    let rtt_max = spec.rtt_max_us.unwrap_or(120_000);
    let check_link = spec.check_link.unwrap_or(true);
    // extended_next_hop will be reconciled with the transport list
    // below - the spec default is false (matches BIRD), but a v6-only
    // tunnel cannot carry IPv4 routes without it, so auto-enable and
    // log a warning when that condition is detected.
    let extended_next_hop_requested = spec.extended_next_hop.unwrap_or(false);
    let port = spec.port.unwrap_or(cfg.babel_port);
    // The daemon-global `[babel] group` / `--babel-group` is the
    // default each interface overrides - the same hierarchy `port`
    // uses (`spec.port.unwrap_or(cfg.babel_port)` above).
    let group: Option<std::net::IpAddr> = match spec.group.as_deref().or(cfg.babel_group.as_deref())
    {
        Some(g) => Some(
            g.parse()
                .map_err(|_| format!("interface {}: invalid babel group address", entry.name))?,
        ),
        None => None,
    };

    // The per-family bind candidates (RFC 8966 section 4.1): the IPv6
    // link-local first, then the other IPv6 addresses, then the IPv4
    // addresses. A candidate is skipped when its sockets cannot bind -
    // most commonly the link-local still being DAD-tentative.
    let is_ll = |a: &std::net::Ipv6Addr| (a.segments()[0] & 0xffc0) == 0xfe80;
    // The IPv6 scope id: on Windows the adapter's Ipv6IfIndex (which can
    // diverge from IfIndex - a membership joined on the wrong one is a
    // socket that never receives); elsewhere the plain kernel index.
    let scope_id = lr_osroute::ospf_transport::ipv6_ifindex_of(&entry.name).unwrap_or(0);
    let mut transports: Vec<BabelTransport> = Vec::new();
    let mut bind_errors: Vec<String> = Vec::new();
    for cand in entry
        .v6
        .iter()
        .filter(|a| is_ll(a))
        .chain(entry.v6.iter().filter(|a| !is_ll(a)))
        .map(|a| std::net::IpAddr::V6(*a))
    {
        match babel_transport_new(cand, scope_id, port, group, &entry.name, Some(&entry.name)) {
            Ok(t) => transports.push(t),
            Err(e) => bind_errors.push(format!("{cand}: {e}")),
        }
        // One v6 transport: the link-local when it binds, else the
        // next v6 candidate.
        if !transports.is_empty() {
            break;
        }
    }
    // Dual-stack: an IPv4 transport rides alongside (RFC 8966 section 4.1 -
    // IPv4-only peers listen on 224.0.0.111, never on ff02::1:6).
    for a in &entry.v4 {
        match babel_transport_new(
            std::net::IpAddr::V4(*a),
            0,
            port,
            group,
            &entry.name,
            Some(&entry.name),
        ) {
            Ok(t) => transports.push(t),
            Err(e) => bind_errors.push(format!("{}: {e}", a)),
        }
        // One v4 transport: the first address that binds.
        if transports.last().is_some_and(|t| t.local.is_ipv4()) {
            break;
        }
    }
    if transports.is_empty() {
        return Err(format!(
            "interface {}: no address could be bound ({})",
            entry.name,
            bind_errors.join("; ")
        ));
    }
    let has_v4_transport = transports.iter().any(|t| t.local.is_ipv4());
    let has_v6_transport = transports.iter().any(|t| t.local.is_ipv6());
    // Reconcile extended_next_hop with the actual transport list. A
    // v6-only tunnel cannot carry IPv4 routes unless RFC 5549
    // extended-next-hop is enabled - the IPv4 prefix would have no
    // usable next hop. When the operator has not opted in but the
    // topology requires it (v6 transport, no v4 transport, tunnel
    // kind), auto-enable and log a one-shot warning so the operator
    // can either confirm the inference by setting the option
    // explicitly or disable it intentionally.
    let extended_next_hop = if extended_next_hop_requested {
        if !has_v4_transport {
            log_info!(
                Component::Babel,
                "interface {} extended_next_hop on (v4-over-v6)",
                entry.name
            );
        }
        true
    } else if has_v6_transport && !has_v4_transport && is_tunnel {
        log_warn!(
            Component::Babel,
            "interface {} no IPv4 transport - auto-enabling extended_next_hop \
             (RFC 5549) so IPv4 routes can ride the v6 next hop. Set 'extended_next_hop true' \
             explicitly to silence this, or 'extended_next_hop false' to disable the \
             auto-inference.",
            entry.name
        );
        true
    } else if has_v6_transport && !has_v4_transport {
        // Non-tunnel v6-only interface: keep the operator's choice but
        // make the consequence visible. Without extended_next_hop the
        // IPv4 routes in the RIB will be silently dropped at announce
        // time.
        log_warn!(
            Component::Babel,
            "interface {} no IPv4 transport and extended_next_hop is off - \
             IPv4 routes will not be announced on this interface. Set 'extended_next_hop true' \
             to enable RFC 5549 v4-over-v6 next hops.",
            entry.name
        );
        false
    } else {
        false
    };
    let _ = has_v4_transport;

    // Advertised next hops (section 3.5.3): the explicit overrides, else the
    // bound addresses of the matching family.
    let next_hop_v4 = match spec.next_hop_ipv4.as_deref() {
        Some(s) => Some(
            s.parse::<std::net::IpAddr>()
                .map_err(|_| format!("interface {}: bad next_hop_ipv4 '{s}'", entry.name))?,
        ),
        None => entry.v4.first().map(|a| std::net::IpAddr::V4(*a)),
    };
    let next_hop_v6 = match spec.next_hop_ipv6.as_deref() {
        Some(s) => Some(
            s.parse::<std::net::IpAddr>()
                .map_err(|_| format!("interface {}: bad next_hop_ipv6 '{s}'", entry.name))?,
        ),
        None => entry
            .v6
            .iter()
            .find(|a| is_ll(a))
            .or_else(|| entry.v6.first())
            .map(|a| std::net::IpAddr::V6(*a)),
    };

    // Keys scoped to this interface: unscoped ones plus those whose
    // pattern matches the resolved name.
    let keys: Vec<&crate::daemon_config::BabelKeySpec> = cfg
        .babel_keys
        .iter()
        .filter(|k| match k.interface.as_deref() {
            None => true,
            Some(pat) => crate::daemon_config::glob_match(pat, &entry.name),
        })
        .collect();
    if !cfg.babel_keys.is_empty() && keys.is_empty() {
        log_warn!(
            Component::Babel,
            "interface {} runs unauthenticated (no key matches)",
            entry.name
        );
    }
    let (auth, auth_debug_line) = build_babel_auth_interface_for(cfg, &keys, &entry.name);

    let local = transports[0].local;
    // The interface's kernel index for egress pinning (routes learned on
    // this interface must egress it - see NEXTHOP_OIFS). Windows carries
    // a separate Ipv6IfIndex that can diverge; for route-row egress the
    // plain IfIndex is the row's InterfaceIndex domain.
    let if_index = lr_osroute::ospf_transport::ifindex_of(&entry.name).unwrap_or(0);
    Ok(BabelIface {
        name: entry.name.clone(),
        manual: false,
        transports,
        port,
        hello_interval_ms: hello,
        update_interval_ms: update,
        rxcost,
        rtt_cost,
        rtt_send,
        rtt_min_us: rtt_min,
        rtt_max_us: rtt_max,
        check_link,
        next_hop_v4,
        next_hop_v6,
        extended_next_hop,
        session: SessionHandle(0), // assigned right after add_session
        if_index,
        auth,
        auth_debug_line,
        router_id: babel_router_id_for(local, boot, babel_router_id_from_config(cfg)),
        hello_seqno: u16::from_be_bytes([boot[0], boot[1]]),
        // Random per-boot seed - see `babel_iface_manual` for the RFC
        // 8966 section 3.1 rationale (restart staleness with a stable
        // router-id).
        seqno: u16::from_be_bytes([boot[2], boot[3]]),
        last_sig: String::new(),
        advertised: std::collections::BTreeMap::new(),
        last_announce_ms: 0,
        last_gc_ms: 0,
        link_up: entry.up && entry.running,
    })
}

// ---------------------------------------------------------------------
// Configuration reload - the interface set as units (issue #101).
//
// The unit model mirrors the OSPF daemons' interface reload:
//
// - **One resolved interface is one unit.** An interface added,
//   removed or re-tuned costs exactly that interface: a removal
//   flushes its session (`babel_flush_session` - the learned routes
//   leave the Loc-RIB and the other interfaces' re-advertisements)
//   and closes it; an add resolves against the kernel and starts
//   announcing from a fresh source identity (RFC 8966 section 3.3 - a new
//   unit is a new speaker, the same semantics a restart carries); a
//   re-tune updates the section A.2 wire parameters in place with the
//   session, its neighbour state and its route cache kept. Every
//   other interface keeps running.
// - **Identity fields (port, multicast group) change = unit restart**
//   - a Remove + Add pair: they reshape the transports, and nothing
//   about the adjacency is worth preserving across a transport move.
// - **The interface-scoped auth surface (`[[babel.key]]` sets plus
//   the `[babel]` auth globals) swaps in place** - the fresh
//   `BabelAuthInterface` carries a fresh outbound Index (RFC 8967
//   section 3.1), exactly what a restart would produce; peers must be
//   reconfigured in lockstep either way.
// - **Not reloadable (reported as requiring a restart, honestly)**:
//   the interface *mode* (manual single-socket <-> `[[babel.interface]]`
//   blocks) and the configured router-id (it seeds every session's
//   source identity).
//
// Threading matches the OSPF shape: the reload closure (signal / API
// thread) validates the fresh configuration, enumerates the system
// interfaces, builds every new unit (the kernel work: address
// enumeration + UDP binds - a bind failure skips the unit and is
// retried on the next SIGHUP, the startup skip-with-warning
// semantics) and queues the plan; the engine loop drains it at the
// top of its next pass. The loop owns the poll registry: removals
// rewrite the socket table in place (tokens stay stable - the dead
// slots keep their mio registrations harmless, their clones dropped)
// and adds append their transports at the table's tail.
// ---------------------------------------------------------------------

/// The effective (resolved) parameters of one Babel interface unit -
/// the diff surface of the interface-set reload. The pure half of
/// [`babel_iface_from_spec`]: the first matching `[[babel.interface]]`
/// spec for one enumerated system interface (BIRD semantics) with the
/// section A.2 defaults filled. No kernel work beyond the enumeration the
/// caller already did - the same resolution the live interface was
/// built from, so an unchanged configuration diffs to an empty plan.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct BabelIfEffective {
    pub(crate) name: String,
    pub(crate) port: u16,
    pub(crate) group: Option<std::net::IpAddr>,
    pub(crate) hello_interval_ms: u64,
    pub(crate) update_interval_ms: u64,
    pub(crate) rxcost: u16,
    pub(crate) rtt_cost: u16,
    pub(crate) rtt_send: bool,
    pub(crate) rtt_min_us: u32,
    pub(crate) rtt_max_us: u32,
    pub(crate) check_link: bool,
    pub(crate) extended_next_hop: bool,
    pub(crate) next_hop_v4: Option<std::net::IpAddr>,
    pub(crate) next_hop_v6: Option<std::net::IpAddr>,
    /// The interface-scoped auth surface: the key specs whose
    /// `interface` pattern matches (unscoped included) plus the
    /// `[babel]` auth globals - all of it feeds
    /// `BabelAuthConfig` at build time, so any part changing is an
    /// auth retune. `None` = the unit runs unauthenticated (no key
    /// matches - the startup warn's shape).
    pub(crate) auth: Option<BabelAuthEffective>,
}

/// The auth diff surface (see [`BabelIfEffective::auth`]).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct BabelAuthEffective {
    keys: Vec<crate::daemon_config::BabelKeySpec>,
    accept_unauthenticated: bool,
    split_unicast_multicast: bool,
    pc_window: usize,
}

impl BabelIfEffective {
    /// Resolve one enumerated system interface against the config's
    /// `[[babel.interface]]` table (the caller has matched the pattern).
    pub(crate) fn resolve(
        cfg: &DaemonConfig,
        entry: &lr_osroute::ospf_transport::InterfaceEntry,
    ) -> Self {
        let spec = cfg
            .babel_interfaces
            .iter()
            .find(|s| {
                crate::daemon_config::glob_match(s.name.as_deref().unwrap_or(""), &entry.name)
            })
            .expect("caller matched the pattern");
        let hello = u64::from(spec.hello_interval_ms.unwrap_or(1_000));
        let update = babel_update_interval_ms(
            spec.hello_interval_ms.unwrap_or(1_000),
            spec.update_interval_ms,
        );
        let is_tunnel = spec.kind.as_deref() == Some("tunnel");
        let rtt_cost = spec.rtt_cost.unwrap_or(if is_tunnel { 96 } else { 0 });
        let is_ll = |a: &std::net::Ipv6Addr| (a.segments()[0] & 0xffc0) == 0xfe80;
        // The extended_next_hop reconciliation mirrors
        // `babel_iface_from_spec` (the topology inputs are the
        // enumerated address families; the transport-bind outcomes can
        // only narrow them at build time).
        let extended_next_hop = match spec.extended_next_hop {
            Some(true) => true,
            _ => entry.v6.len() > entry.v4.len() && entry.v4.is_empty() && is_tunnel,
        };
        let next_hop_v4 = match spec.next_hop_ipv4.as_deref() {
            Some(s) => s.parse::<std::net::IpAddr>().ok(),
            None => entry.v4.first().map(|a| std::net::IpAddr::V4(*a)),
        };
        let next_hop_v6 = match spec.next_hop_ipv6.as_deref() {
            Some(s) => s.parse::<std::net::IpAddr>().ok(),
            None => entry
                .v6
                .iter()
                .find(|a| is_ll(a))
                .or_else(|| entry.v6.first())
                .map(|a| std::net::IpAddr::V6(*a)),
        };
        let keys: Vec<crate::daemon_config::BabelKeySpec> = cfg
            .babel_keys
            .iter()
            .filter(|k| match k.interface.as_deref() {
                None => true,
                Some(pat) => crate::daemon_config::glob_match(pat, &entry.name),
            })
            .cloned()
            .collect();
        let auth = if keys.is_empty() {
            None
        } else {
            Some(BabelAuthEffective {
                keys,
                accept_unauthenticated: cfg.babel_accept_unauthenticated,
                split_unicast_multicast: cfg.babel_split_unicast_multicast,
                pc_window: cfg.babel_pc_window,
            })
        };
        Self {
            name: entry.name.clone(),
            port: spec.port.unwrap_or(cfg.babel_port),
            // The same per-interface-over-global hierarchy
            // `babel_iface_from_spec` applies, so the reload diff
            // sees the group the live transport actually joined.
            group: spec
                .group
                .as_deref()
                .or(cfg.babel_group.as_deref())
                .and_then(|g| g.parse().ok()),
            hello_interval_ms: hello,
            update_interval_ms: update,
            rxcost: spec.rxcost.unwrap_or(96),
            rtt_cost,
            rtt_send: spec.rtt_send.unwrap_or(rtt_cost > 0),
            rtt_min_us: spec.rtt_min_us.unwrap_or(10_000),
            rtt_max_us: spec.rtt_max_us.unwrap_or(120_000),
            check_link: spec.check_link.unwrap_or(true),
            extended_next_hop,
            next_hop_v4,
            next_hop_v6,
            auth,
        }
    }
}

/// In-place parameter deltas for one kept interface (identity - name,
/// port, group - unchanged): `None` fields keep the live value.
///
/// Not `Clone`/`PartialEq`: the auth delta carries the prebuilt
/// [`lr_babel::BabelAuthInterface`] (a nonce-seeded state machine -
/// neither clonable nor comparable). Equality matters only for
/// [`BabelIfRetune::is_empty`], which is field-wise.
#[derive(Debug, Default)]
pub(crate) struct BabelIfRetune {
    pub(crate) hello_interval_ms: Option<u64>,
    pub(crate) update_interval_ms: Option<u64>,
    pub(crate) rxcost: Option<u16>,
    pub(crate) rtt_cost: Option<u16>,
    pub(crate) rtt_send: Option<bool>,
    pub(crate) rtt_min_us: Option<u32>,
    pub(crate) rtt_max_us: Option<u32>,
    pub(crate) check_link: Option<bool>,
    pub(crate) extended_next_hop: Option<bool>,
    pub(crate) next_hop_v4: Option<Option<std::net::IpAddr>>,
    pub(crate) next_hop_v6: Option<Option<std::net::IpAddr>>,
    /// The freshly built auth interface (`None` inside = drop auth -
    /// the fresh key set no longer matches). Built by the planner, so
    /// the apply pass stays infallible.
    pub(crate) auth: Option<(Option<lr_babel::BabelAuthInterface>, String)>,
}

impl BabelIfRetune {
    fn is_empty(&self) -> bool {
        self.hello_interval_ms.is_none()
            && self.update_interval_ms.is_none()
            && self.rxcost.is_none()
            && self.rtt_cost.is_none()
            && self.rtt_send.is_none()
            && self.rtt_min_us.is_none()
            && self.rtt_max_us.is_none()
            && self.check_link.is_none()
            && self.extended_next_hop.is_none()
            && self.next_hop_v4.is_none()
            && self.next_hop_v6.is_none()
            && self.auth.is_none()
    }

    /// Whether the retune touches the session-side link-cost parameters
    /// (they ride `set_babel_link_cost_params`, not the iface struct):
    /// the RTT bounds and the nominal receive cost.
    fn link_cost_params_changed(&self) -> bool {
        self.rtt_cost.is_some()
            || self.rtt_min_us.is_some()
            || self.rtt_max_us.is_some()
            || self.rxcost.is_some()
    }

    /// One operator-facing summary of the changed fields.
    fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(v) = self.hello_interval_ms {
            parts.push(format!("hello -> {v}ms"));
        }
        if let Some(v) = self.update_interval_ms {
            parts.push(format!("update -> {v}ms"));
        }
        if let Some(v) = self.rxcost {
            parts.push(format!("rxcost -> {v}"));
        }
        if let Some(v) = self.rtt_cost {
            parts.push(format!("rtt-cost -> {v}"));
        }
        if let Some(v) = self.rtt_send {
            parts.push(format!("rtt-send -> {v}"));
        }
        if let Some(v) = self.rtt_min_us {
            parts.push(format!("rtt-min -> {v}us"));
        }
        if let Some(v) = self.rtt_max_us {
            parts.push(format!("rtt-max -> {v}us"));
        }
        if let Some(v) = self.check_link {
            parts.push(format!("check-link -> {v}"));
        }
        if let Some(v) = self.extended_next_hop {
            parts.push(format!("extended-next-hop -> {v}"));
        }
        if self.next_hop_v4.is_some() {
            parts.push("next-hop-v4 -> fresh".into());
        }
        if self.next_hop_v6.is_some() {
            parts.push("next-hop-v6 -> fresh".into());
        }
        if self.auth.is_some() {
            parts.push("auth -> fresh keys".into());
        }
        parts.join(", ")
    }
}

/// One planned interface-set operation, in apply order (removals and
/// replace-teardowns first, retunes next, installs last).
pub(crate) enum BabelIfOp {
    /// Install a newly built interface. The transports are already
    /// bound (the planner's fallible half); the apply pass creates the
    /// session, seeds the source identity and registers the sockets
    /// with the poll loop.
    Add(Box<BabelIface>),
    /// Tear one interface down by name: its session is flushed (the
    /// learned routes leave the Loc-RIB and the other interfaces'
    /// re-advertisements) and closed, its sockets dropped from the
    /// poll table.
    Remove(String),
    /// Update a kept interface's section A.2 parameters in place. The retune
    /// record is boxed: it is by far the largest variant (a dozen
    /// Option fields plus the freshly built auth interface), and the
    /// ops vector allocates anyway.
    Retune(String, Box<BabelIfRetune>),
}

/// One validated reload plan: everything the engine loop's apply pass
/// needs, with the fallible work already done. Queued by the planner,
/// drained in order by [`drain_babel_reload`].
pub(crate) struct BabelReloadPlan {
    pub(crate) ops: Vec<BabelIfOp>,
}

/// The reload coordination state shared between the reload closure
/// (signal / API thread) and the engine loop: the closure validates
/// the fresh configuration, enumerates the system interfaces, builds
/// every new unit and queues the plan; the loop applies it on its next
/// pass.
///
/// The target table is the diff base for the NEXT reload and is
/// updated at queue time, so consecutive SIGHUPs chain correctly even
/// when the loop has not drained the earlier plan yet (the same
/// contract the LDP daemon's `current_binds` and the OSPF daemons'
/// target tables carry).
pub(crate) struct BabelReloadCoord {
    /// Interface table the last queued reload targeted (name -> effective).
    pub(crate) target: Mutex<std::collections::BTreeMap<String, BabelIfEffective>>,
    /// Whether the last targeted configuration was the manual
    /// single-socket path (`[[babel.interface]]` blocks absent).
    pub(crate) target_manual: Mutex<bool>,
    /// The startup manual-path surface, for the restart-required diff
    /// lines (see [`BabelManualIdentity`]).
    pub(crate) manual_identity: BabelManualIdentity,
    /// The startup configured router-id (the BIRD-derived IPv4) - its
    /// change re-seeds every session's source identity: restart.
    pub(crate) configured_router_id: Option<std::net::Ipv4Addr>,
    /// Queued plans, drained by the engine loop in order.
    pub(crate) queue: Mutex<Vec<BabelReloadPlan>>,
}

impl BabelReloadCoord {
    /// Snapshot the startup configuration's reload surface, keyed off
    /// the LIVE interface set (a unit skipped at startup - a bind
    /// failure - is not in the table, so the next reload retries it).
    /// The values resolve from the startup config so the planner's
    /// diff derives both sides through the same path.
    fn new(cfg: &DaemonConfig, ifaces: &[BabelIface]) -> Self {
        let manual = ifaces.len() == 1 && ifaces[0].manual;
        let mut target = std::collections::BTreeMap::new();
        if !manual {
            if let Ok(sys) = lr_osroute::ospf_transport::list_interfaces() {
                for iface in ifaces {
                    if let Some(entry) = sys.iter().find(|e| e.name == iface.name) {
                        target.insert(iface.name.clone(), BabelIfEffective::resolve(cfg, entry));
                    }
                }
            }
        }
        Self {
            target: Mutex::new(target),
            target_manual: Mutex::new(manual),
            manual_identity: BabelManualIdentity::of(cfg),
            configured_router_id: babel_router_id_from_config(cfg),
            queue: Mutex::new(Vec::new()),
        }
    }

    /// Take every queued plan (the loop's drain side).
    pub(crate) fn take_plans(&self) -> Vec<BabelReloadPlan> {
        std::mem::take(&mut *self.queue.lock().unwrap())
    }
}

/// The manual single-socket path's startup surface: local address,
/// port, group, key set, and the three auth globals the manual
/// transport builds its auth state from
/// (`accept_unauthenticated`, `split_unicast_multicast`, `pc_window`
/// -- the interface path re-tunes them per unit, the manual path
/// builds them once). A SIGHUP that edits a field reports the
/// restart-required receipt.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct BabelManualIdentity {
    pub(crate) local_address: Option<String>,
    pub(crate) port: u16,
    pub(crate) group: Option<String>,
    pub(crate) keys: Vec<crate::daemon_config::BabelKeySpec>,
    pub(crate) auth: (bool, bool, usize),
}

impl BabelManualIdentity {
    /// Capture the manual surface off the startup configuration.
    pub(crate) fn of(cfg: &DaemonConfig) -> Self {
        Self {
            local_address: cfg.local_address.clone(),
            port: cfg.babel_port,
            group: cfg.babel_group.clone(),
            keys: cfg.babel_keys.clone(),
            auth: (
                cfg.babel_accept_unauthenticated,
                cfg.babel_split_unicast_multicast,
                cfg.babel_pc_window,
            ),
        }
    }
}

/// Build one reload-time interface unit (the planner's fallible half):
/// a fresh per-boot nonce seeds the new unit's source identity and
/// sequence numbers (RFC 8966 section 3.3 - a new unit is a new speaker),
/// then the same construction the startup path uses.
fn build_babel_iface_unit(
    cfg: &DaemonConfig,
    entry: &lr_osroute::ospf_transport::InterfaceEntry,
) -> Result<BabelIface, String> {
    let spec = cfg
        .babel_interfaces
        .iter()
        .find(|s| crate::daemon_config::glob_match(s.name.as_deref().unwrap_or(""), &entry.name))
        .ok_or_else(|| {
            format!(
                "interface {}: no babel interface pattern matches",
                entry.name
            )
        })?;
    let mut nonce = lr_babel::SystemNonceSource::new();
    use lr_babel::NonceSource;
    let mut boot = [0u8; 8];
    nonce.fill(&mut boot);
    babel_iface_from_spec(cfg, spec, entry, boot)
}

/// Validate the fresh configuration against the live target and queue
/// the plan. Everything fallible happens here (enumeration, the new
/// units' UDP binds); an `Err` aborts the whole reload with nothing
/// queued (the running configuration keeps running). A unit whose
/// build fails is skipped with a report line and stays out of the
/// target table - the next SIGHUP retries it (the startup
/// skip-with-warning semantics). Returns the operator-facing lines.
pub(crate) fn plan_babel_reload(
    fresh: &DaemonConfig,
    coord: &BabelReloadCoord,
) -> Result<Vec<String>, String> {
    let mut lines: Vec<String> = Vec::new();
    let mut ops: Vec<BabelIfOp> = Vec::new();

    // The configured router-id seeds every unit's source identity; its
    // change is a daemon-wide restart in both modes.
    if babel_router_id_from_config(fresh) != coord.configured_router_id {
        lines.push(
            "babel: router-id change requires a restart (every session's \
             RFC 8966 section 3.3 source identity re-seeds)"
                .into(),
        );
    }

    let target_manual = *coord.target_manual.lock().unwrap();
    if fresh.babel_interfaces.is_empty() || target_manual {
        // The manual single-socket path (or a mode switch): no unit
        // ops. A mode switch and a manual-surface change are reported
        // as requiring a restart, honestly.
        if fresh.babel_interfaces.is_empty() != target_manual {
            lines.push(
                "babel: interface mode change (manual single-socket <-> \
                 babel interface blocks) requires a restart"
                    .into(),
            );
        } else {
            let old = &coord.manual_identity;
            if old.local_address != fresh.local_address {
                lines.push(
                    "babel: local-address change requires a restart (the manual \
                     path's transport binds it)"
                        .into(),
                );
            }
            if old.port != fresh.babel_port {
                lines.push(
                    "babel: the babel port change requires a restart (the manual \
                     path's transport binds it)"
                        .into(),
                );
            }
            if old.group != fresh.babel_group {
                lines.push(
                    "babel: the babel group change requires a restart (the \
                     transports join it)"
                        .into(),
                );
            }
            if old.keys != fresh.babel_keys {
                lines.push(
                    "babel: key-set change requires a restart (the manual path \
                     builds its auth state once)"
                        .into(),
                );
            }
            // The auth globals beside the keys: the interface path
            // re-tunes them per unit (BabelAuthEffective), but the
            // manual transport builds its auth state from them once,
            // at startup - a SIGHUP that edits one keeps the old
            // posture, so the receipt names the group.
            if old.auth
                != (
                    fresh.babel_accept_unauthenticated,
                    fresh.babel_split_unicast_multicast,
                    fresh.babel_pc_window,
                )
            {
                lines.push(
                    "babel: auth-global changes require a restart on the manual \
                     path (accept_unauthenticated, split_unicast_multicast, \
                     pc_window)"
                        .into(),
                );
            }
            // The targets advance so a repeat SIGHUP stays a no-op.
            *coord.target_manual.lock().unwrap() = true;
        }
        return Ok(lines);
    }

    // ---- per-interface path ----
    let sys = lr_osroute::ospf_transport::list_interfaces().map_err(|e| {
        format!(
            "babel: interface enumeration unavailable ({e}); \
             cannot reload the interface set"
        )
    })?;
    let mut fresh_eff: Vec<BabelIfEffective> = Vec::new();
    for entry in &sys {
        if fresh
            .babel_interfaces
            .iter()
            .any(|s| crate::daemon_config::glob_match(s.name.as_deref().unwrap_or(""), &entry.name))
        {
            fresh_eff.push(BabelIfEffective::resolve(fresh, entry));
        }
    }

    let target = coord.target.lock().unwrap().clone();
    // Removals (and the teardown half of a replace) first, so a unit
    // restarted under the same name lands in a clean slot.
    for name in target.keys() {
        if !fresh_eff.iter().any(|f| f.name == *name) {
            ops.push(BabelIfOp::Remove(name.clone()));
            lines.push(format!(
                "babel: interface {name} removed (session flushed, routes withdrawn)"
            ));
        }
    }

    // Adds, identity restarts and retunes. `accepted` names the units
    // the plan will actually carry - a skipped build stays out of the
    // target so the next reload retries it.
    let mut accepted: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for eff in &fresh_eff {
        let entry = sys
            .iter()
            .find(|e| e.name == eff.name)
            .expect("fresh_eff was built from this enumeration");
        let Some(old) = target.get(&eff.name) else {
            match build_babel_iface_unit(fresh, entry) {
                Ok(iface) => {
                    ops.push(BabelIfOp::Add(Box::new(iface)));
                    accepted.insert(eff.name.clone());
                    lines.push(format!(
                        "babel: interface {} added (hello {}ms rxcost {})",
                        eff.name, eff.hello_interval_ms, eff.rxcost,
                    ));
                }
                Err(e) => {
                    lines.push(format!(
                        "babel: interface {} skipped ({e}) - retried on the next reload",
                        eff.name
                    ));
                }
            }
            continue;
        };
        if old.port != eff.port || old.group != eff.group {
            // Identity change: restart the unit. The teardown half
            // rides the same Remove op shape (a replace under one
            // name is a Remove followed by an Add).
            let teardown = matches!(
                ops.last(),
                Some(BabelIfOp::Remove(n)) if n == &eff.name
            );
            if !teardown {
                ops.push(BabelIfOp::Remove(eff.name.clone()));
            }
            match build_babel_iface_unit(fresh, entry) {
                Ok(iface) => {
                    ops.push(BabelIfOp::Add(Box::new(iface)));
                    accepted.insert(eff.name.clone());
                    lines.push(format!(
                        "babel: interface {} restarted (transport identity change \
                         - port/group)",
                        eff.name
                    ));
                }
                Err(e) => {
                    lines.push(format!(
                        "babel: interface {} skipped ({e}) - retried on the next reload",
                        eff.name
                    ));
                }
            }
            continue;
        }
        // Same unit identity: diff the parameters.
        let mut retune = BabelIfRetune {
            hello_interval_ms: (old.hello_interval_ms != eff.hello_interval_ms)
                .then_some(eff.hello_interval_ms),
            update_interval_ms: (old.update_interval_ms != eff.update_interval_ms)
                .then_some(eff.update_interval_ms),
            rxcost: (old.rxcost != eff.rxcost).then_some(eff.rxcost),
            rtt_cost: (old.rtt_cost != eff.rtt_cost).then_some(eff.rtt_cost),
            rtt_send: (old.rtt_send != eff.rtt_send).then_some(eff.rtt_send),
            rtt_min_us: (old.rtt_min_us != eff.rtt_min_us).then_some(eff.rtt_min_us),
            rtt_max_us: (old.rtt_max_us != eff.rtt_max_us).then_some(eff.rtt_max_us),
            check_link: (old.check_link != eff.check_link).then_some(eff.check_link),
            extended_next_hop: (old.extended_next_hop != eff.extended_next_hop)
                .then_some(eff.extended_next_hop),
            next_hop_v4: (old.next_hop_v4 != eff.next_hop_v4).then_some(eff.next_hop_v4),
            next_hop_v6: (old.next_hop_v6 != eff.next_hop_v6).then_some(eff.next_hop_v6),
            auth: None,
        };
        if old.auth != eff.auth {
            // The fresh auth surface: rebuild the interface's auth
            // state the same way the startup path did. A fresh
            // `BabelAuthInterface` carries a fresh outbound Index
            // (RFC 8967 section 3.1) - the same surface a restart produces.
            let keys: Vec<&crate::daemon_config::BabelKeySpec> = fresh
                .babel_keys
                .iter()
                .filter(|k| match k.interface.as_deref() {
                    None => true,
                    Some(pat) => crate::daemon_config::glob_match(pat, &eff.name),
                })
                .collect();
            let (auth, debug) = build_babel_auth_interface_for(fresh, &keys, &eff.name);
            retune.auth = Some((auth, debug));
        }
        if !retune.is_empty() {
            let summary = retune.summary();
            ops.push(BabelIfOp::Retune(eff.name.clone(), Box::new(retune)));
            lines.push(format!(
                "babel: interface {} re-tuned ({})",
                eff.name, summary
            ));
        }
        accepted.insert(eff.name.clone());
    }

    // Queue the plan and advance the target tables: accepted units to
    // their fresh effective values, so the next reload diffs against
    // what this one will produce (chaining - see the struct doc). A
    // unit whose build was skipped stays on the old (absent) slot and
    // is retried.
    if !ops.is_empty() {
        coord.queue.lock().unwrap().push(BabelReloadPlan { ops });
        lines.push(format!(
            "babel: interface-set reload queued ({} unit(s) - applied on the next loop pass)",
            // Count from the last plan's ops.
            match coord.queue.lock().unwrap().last() {
                Some(p) => p.ops.len(),
                None => 0,
            }
        ));
    }
    let mut new_target = target;
    for eff in &fresh_eff {
        if accepted.contains(&eff.name) {
            new_target.insert(eff.name.clone(), eff.clone());
        } else {
            new_target.remove(&eff.name);
        }
    }
    *coord.target.lock().unwrap() = new_target;
    *coord.target_manual.lock().unwrap() = false;
    Ok(lines)
}

/// Apply every reload plan the reload closure queued since the last
/// pass, in order (issue #101). The plans were fully validated and
/// built by [`plan_babel_reload`]; this pass is infallible by
/// construction.
///
/// Runs on the engine loop's thread (the loop owns `ifaces`, the poll
/// registry clones and the socket table). The withdrawal deltas a
/// teardown flushes are NOT drained here - the ticker thread owns
/// `poll_events` in this daemon (the OSPFv3 inbound path's rationale:
/// a racing drain would steal `RouteInstalled` events before the
/// kernel mirror sees them); the ticker's next pass publishes them
/// within its one-second cadence.
fn drain_babel_reload(
    coord: &BabelReloadCoord,
    ifaces: &mut Vec<BabelIface>,
    registry: &mio::Registry,
    sock_table: &mut Vec<(usize, usize, bool)>,
    registered: &mut Vec<Option<mio::net::UdpSocket>>,
    locals: &mut std::collections::HashSet<std::net::IpAddr>,
    router: &Arc<RwLock<DefaultRouter>>,
) {
    for plan in coord.take_plans() {
        for op in plan.ops {
            match op {
                BabelIfOp::Remove(name) => {
                    let Some(pos) = ifaces.iter().position(|i| i.name == name) else {
                        continue;
                    };
                    let iface = ifaces.remove(pos);
                    log_info!(
                        Component::Babel,
                        "babel interface {} removed - flushing its session",
                        name
                    );
                    {
                        let mut r = router.write().unwrap();
                        r.babel_flush_session(iface.session);
                        if let Err(e) = r.remove_session(iface.session) {
                            log_warn!(Component::Babel, "babel remove_session: {e}");
                        }
                    }
                    // Rewrite the socket table in place: the removed
                    // unit's slots die (their registered clones drop,
                    // closing the fds), later units' indices shift
                    // down. Tokens index the table, not the units -
                    // the mio registrations stay valid.
                    for (idx, entry) in sock_table.iter_mut().enumerate() {
                        if entry.0 == pos {
                            *entry = (BABEL_SOCK_TABLE_DEAD, usize::MAX, false);
                            registered[idx] = None;
                        } else if entry.0 != BABEL_SOCK_TABLE_DEAD && entry.0 > pos {
                            entry.0 -= 1;
                        }
                    }
                }
                BabelIfOp::Add(mut iface) => {
                    // Session + source identity + link-cost params +
                    // local addresses - the same sequence the startup
                    // path runs.
                    let sc = SessionConfig::babel(lr_ip(iface.transports[0].local));
                    let h = {
                        let mut r = router.write().unwrap();
                        match r.add_session(sc) {
                            Ok(h) => {
                                if let Err(e) = r.start_session(h) {
                                    log_error!(Component::Babel, "babel reload start_session: {e}");
                                    continue;
                                }
                                h
                            }
                            Err(e) => {
                                log_error!(Component::Babel, "babel add_session failed: {e}");
                                continue;
                            }
                        }
                    };
                    iface.session = h;
                    router
                        .write()
                        .unwrap()
                        .set_babel_own_router_id(h, iface.router_id);
                    router.write().unwrap().set_babel_link_cost_params(
                        h,
                        iface.rtt_min_us,
                        iface.rtt_max_us,
                        iface.rtt_cost,
                        iface.rxcost,
                    );
                    // The startup sequence's last step: every address
                    // this interface bound for Babel (the v6 transport's
                    // address and the dual-stack v4 one). An IHU naming a
                    // different destination (RFC 8966 section 4.6.6 - a
                    // multicast sender aggregates IHUs for several
                    // neighbours into one packet) is then ignored instead
                    // of re-pointing our txcost. A reload-added session
                    // without it kept the embedder default (empty) and
                    // accepted every IHU.
                    let locals: Vec<lr_core::addr::IpAddr> =
                        iface.transports.iter().map(|t| lr_ip(t.local)).collect();
                    router
                        .write()
                        .unwrap()
                        .set_babel_local_addresses(h, &locals);
                    if !iface.auth_debug_line.is_empty() {
                        log_info!(Component::Daemon, "{}", iface.auth_debug_line);
                    }
                    log_info!(
                        Component::Babel,
                        "babel interface {} session {} - {} hello {}ms update {}ms rxcost {} \
                         router-id {} (reload)",
                        iface.name,
                        h.0,
                        match iface.transports[0].local {
                            std::net::IpAddr::V4(_) => "v4",
                            std::net::IpAddr::V6(_) => "v6",
                        },
                        iface.hello_interval_ms,
                        iface.update_interval_ms,
                        iface.rxcost,
                        format_router_id(iface.router_id),
                    );
                    // Register the new unit's transports at the
                    // socket table's tail: tokens are append-only, so
                    // the existing registrations keep their demux.
                    let ii = ifaces.len();
                    for (ti, t) in iface.transports.iter().enumerate() {
                        for (sock, is_mc) in
                            std::iter::once((&t.uc, false)).chain(t.mc.as_ref().map(|s| (s, true)))
                        {
                            let Ok(dup) = sock.try_clone() else {
                                continue;
                            };
                            let mut mio_sock = mio::net::UdpSocket::from_std(dup);
                            let token = mio::Token(sock_table.len());
                            if let Err(e) =
                                registry.register(&mut mio_sock, token, mio::Interest::READABLE)
                            {
                                log_error!(Component::Babel, "babel reload register: {e}");
                                continue;
                            }
                            registered.push(Some(mio_sock));
                            sock_table.push((ii, ti, is_mc));
                        }
                    }
                    ifaces.push(*iface);
                }
                BabelIfOp::Retune(name, retune) => {
                    let retune = *retune;
                    let Some(iface) = ifaces.iter_mut().find(|i| i.name == name) else {
                        continue;
                    };
                    if let Some(v) = retune.hello_interval_ms {
                        iface.hello_interval_ms = v;
                    }
                    if let Some(v) = retune.update_interval_ms {
                        iface.update_interval_ms = v;
                    }
                    if let Some(v) = retune.rxcost {
                        iface.rxcost = v;
                    }
                    if let Some(v) = retune.rtt_cost {
                        iface.rtt_cost = v;
                    }
                    if let Some(v) = retune.rtt_send {
                        iface.rtt_send = v;
                    }
                    if let Some(v) = retune.rtt_min_us {
                        iface.rtt_min_us = v;
                    }
                    if let Some(v) = retune.rtt_max_us {
                        iface.rtt_max_us = v;
                    }
                    if let Some(v) = retune.check_link {
                        iface.check_link = v;
                    }
                    if let Some(v) = retune.extended_next_hop {
                        iface.extended_next_hop = v;
                    }
                    if let Some(v) = retune.next_hop_v4 {
                        iface.next_hop_v4 = v;
                    }
                    if let Some(v) = retune.next_hop_v6 {
                        iface.next_hop_v6 = v;
                    }
                    if retune.link_cost_params_changed() {
                        router.write().unwrap().set_babel_link_cost_params(
                            iface.session,
                            iface.rtt_min_us,
                            iface.rtt_max_us,
                            iface.rtt_cost,
                            iface.rxcost,
                        );
                    }
                    // Announce the fresh parameters promptly: the next
                    // pass re-renders the announcement content (the
                    // signature covers the interface's parameters) and
                    // bumps the seqno.
                    iface.last_sig = String::new();
                    iface.last_announce_ms = 0;
                    let summary = retune.summary();
                    if let Some((auth, debug)) = retune.auth {
                        iface.auth = auth;
                        if !debug.is_empty() {
                            log_info!(Component::Daemon, "{debug}");
                        }
                    }
                    log_info!(
                        Component::Babel,
                        "babel interface {} re-tuned ({})",
                        name,
                        summary
                    );
                }
            }
        }
        // Recompute the own-address set: a removed unit's addresses
        // must stop filtering its peers' datagrams once another unit
        // could legitimately receive from them, and an added unit's
        // must start.
        *locals = ifaces
            .iter()
            .flat_map(|i| i.transports.iter().map(|t| t.local))
            .collect();
    }
}

/// The socket-table slot of a removed unit (the demux skips it).
pub(crate) const BABEL_SOCK_TABLE_DEAD: usize = usize::MAX;

/// Bind one transport's socket pair: the unicast socket on the local
/// address (TTL 255, multicast loopback on) and the multicast socket on
/// the group address, joining the group on this interface.
///
/// `group` overrides the family default (`ff02::1:6` / `224.0.0.111`,
/// RFC 8966 section 4.1); a family mismatch with `local` is an error.
pub(crate) fn babel_transport_new(
    local: std::net::IpAddr,
    scope_id: u32,
    port: u16,
    group: Option<std::net::IpAddr>,
    label: &str,
    device: Option<&str>,
) -> Result<BabelTransport, String> {
    let default_group = if local.is_ipv4() {
        "224.0.0.111"
    } else {
        "ff02::1:6"
    };
    let group = group.unwrap_or_else(|| {
        default_group
            .parse()
            .expect("literal group address is valid")
    });
    if group.is_ipv4() != local.is_ipv4() {
        return Err(format!(
            "babel group and local address families differ ({group} vs {local})"
        ));
    }
    let uc_bind = match local {
        std::net::IpAddr::V4(v4) => std::net::SocketAddr::from((v4, port)),
        std::net::IpAddr::V6(v6) => {
            std::net::SocketAddr::V6(std::net::SocketAddrV6::new(v6, port, 0, scope_id))
        }
    };
    let uc = bind_babel_socket(uc_bind, true)
        .map_err(|e| format!("babel bind {uc_bind} on {label} failed: {e}"))?;
    let _ = uc.set_ttl(255);
    if local.is_ipv6() {
        let _ = uc.set_multicast_loop_v6(true);
        // Also join the group on the unicast socket itself. On Linux a
        // socket bound to a unicast address never receives multicast, so
        // the join is inert there (delivery still comes through the
        // wildcard mc socket below). On Windows delivery *requires* the
        // membership on the receiving socket - relying on the separate
        // wildcard mc socket left the daemon deaf on wintun-style
        // adapters: hellos went out (peers saw the adjacency) while
        // nothing that came back was ever read.
        if let std::net::IpAddr::V6(g) = group {
            let _ = uc.join_multicast_v6(&g, scope_id);
        }
    } else if let std::net::IpAddr::V4(v4) = local {
        // Keep multicast egress on this interface when several v4
        // interfaces carry Babel (the bound source address usually
        // suffices; the explicit interface is belt-and-braces).
        if let Ok(sock) = uc.try_clone() {
            let _ = socket2::Socket::from(sock).set_multicast_if_v4(&v4);
        }
    }
    // Pin the unicast socket to the interface when it is known: on a
    // same-host multi-segment setup (veth labs, VMs with several
    // bridged NICs) the explicit device keeps egress and unicast
    // reception on its own segment. SO_BINDTODEVICE is Linux-only in
    // socket2; other platforms rely on the bound address.
    #[cfg(target_os = "linux")]
    if let Some(dev) = device {
        if let Ok(sock) = uc.try_clone() {
            if let Err(e) = socket2::Socket::from(sock).bind_device(Some(dev.as_bytes())) {
                log_error!(Component::Babel, "babel {label} cannot bind to device: {e}");
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = device;
    // Multicast socket: bound to the wildcard address (a socket bound to
    // a unicast address does not receive multicast on Linux, and one
    // bound to the *group* address cannot share the port across
    // interfaces). The wildcard bind's isolation is NOT the bind - it is
    // the per-interface membership join, and two Linux safeguards keep
    // it exact: a wildcard socket with IP_MULTICAST_ALL (default 1)
    // receives every datagram for any group joined by ANY socket of the
    // namespace, so it is switched off, and SO_BINDTODEVICE pins the
    // socket to its own segment as belt-and-braces. Together: a
    // datagram arriving on a segment this transport did not join is
    // not delivered to it, and the daemon knows which socket saw the
    // datagram, so the RFC 9467 section 3.1 destination class stays exact.
    // The interface is mandatory for the membership join: v6 uses the
    // %scope ifindex, v4 the local address as the membership interface.
    let mc_bind = match local {
        std::net::IpAddr::V4(_) => std::net::SocketAddr::from(([0, 0, 0, 0], port)),
        std::net::IpAddr::V6(_) => std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::UNSPECIFIED,
            port,
            0,
            0,
        )),
    };
    let mc = match bind_babel_socket(mc_bind, true) {
        Ok(s) => {
            let sock = socket2::Socket::from(
                s.try_clone()
                    .map_err(|e| format!("babel multicast socket clone on {label} failed: {e}"))?,
            );
            // The mc_all wildcard would otherwise feed this socket
            // every other transport's group traffic (Linux
            // IP_MULTICAST_ALL; babeld/BIRD set 0 too).
            #[cfg(target_os = "linux")]
            if local.is_ipv4() {
                let _ = sock.set_multicast_all_v4(false);
            }
            #[cfg(target_os = "linux")]
            if let Some(dev) = device {
                if let Err(e) = sock.bind_device(Some(dev.as_bytes())) {
                    log_error!(Component::Babel, "babel {label} cannot bind to device: {e}");
                }
            }
            let s = std::net::UdpSocket::from(sock);
            let joined = match (group, local) {
                (std::net::IpAddr::V4(g), std::net::IpAddr::V4(l)) => {
                    s.join_multicast_v4(&g, &l).is_ok()
                }
                (std::net::IpAddr::V6(g), _) => s.join_multicast_v6(&g, scope_id).is_ok(),
                _ => false,
            };
            if !joined {
                log_error!(
                    Component::Babel,
                    "babel multicast join failed on {label} (group {group})"
                );
                // Non-fatal: unicast traffic still works.
            }
            Some(s)
        }
        Err(e) => {
            return Err(format!(
                "babel multicast bind {mc_bind} on {label} failed: {e}"
            ));
        }
    };
    Ok(BabelTransport {
        local,
        scope_id,
        port,
        group,
        uc,
        mc,
    })
}

/// Build the RFC 8967 authentication interface from the keys applying to
/// one interface. Returns the interface and
/// the startup log line (empty when unsigned).
fn build_babel_auth_interface_for(
    cfg: &DaemonConfig,
    keys: &[&crate::daemon_config::BabelKeySpec],
    label: &str,
) -> (Option<lr_babel::BabelAuthInterface>, String) {
    if keys.is_empty() {
        return (None, String::new());
    }
    let mut mac_keys: Vec<lr_babel::BabelMacKey> = Vec::new();
    for spec in keys {
        let Some(secret) = &spec.secret else {
            log_error!(
                Component::Babel,
                "babel key without 'secret' on {label} (fail closed)"
            );
            return (None, String::new());
        };
        let algorithm = spec
            .algorithm
            .as_deref()
            .and_then(lr_babel::BabelMacAlgorithm::from_name)
            .unwrap_or(lr_babel::BabelMacAlgorithm::HmacSha256);
        mac_keys.push(lr_babel::BabelMacKey {
            algorithm,
            secret: secret.clone().into_bytes(),
        });
    }
    let algorithms: Vec<&str> = mac_keys.iter().map(|k| k.algorithm.as_str()).collect();
    // The manual path keeps the historical prefix verbatim; interface
    // mode names the interface.
    let label_part = if label.is_empty() {
        String::new()
    } else {
        format!(" {label}")
    };
    let debug = format!(
        "babel{label_part} MAC auth enabled ({} key(s): {}), RFC 9467 split {}, window {}",
        algorithms.len(),
        algorithms.join(","),
        if cfg.babel_split_unicast_multicast {
            "on"
        } else {
            "off"
        },
        cfg.babel_pc_window,
    );
    let first = mac_keys.remove(0);
    let mut acfg = lr_babel::BabelAuthConfig::new(first);
    acfg.keys.extend(mac_keys);
    acfg.accept_unauthenticated = cfg.babel_accept_unauthenticated;
    acfg.split_unicast_multicast = cfg.babel_split_unicast_multicast;
    acfg.pc_window = if cfg.babel_pc_window > 0 {
        Some(cfg.babel_pc_window)
    } else {
        None
    };
    let mut nonce = lr_babel::SystemNonceSource::new();
    // The outbound Index must be fresh (RFC 8967 section 3.1): draw it from the
    // OS-entropy nonce source.
    use lr_babel::NonceSource;
    let mut index = [0u8; 8];
    nonce.fill(&mut index);
    match lr_babel::BabelAuthInterface::new(acfg, index.to_vec(), 0, Box::new(nonce)) {
        Ok(iface) => (Some(iface), debug),
        Err(e) => {
            log_error!(
                Component::Babel,
                "babel auth config rejected on {label}: {e} (fail closed)"
            );
            (None, String::new())
        }
    }
}

/// Bind one Babel UDP socket. `reuse` sets SO_REUSEADDR, which several
/// Babel speakers on one host need to share the multicast group address
/// and port (RFC 8966 section 4: every speaker binds the same port).
fn bind_babel_socket(
    addr: std::net::SocketAddr,
    reuse: bool,
) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = match addr {
        std::net::SocketAddr::V4(_) => Domain::IPV4,
        std::net::SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if reuse {
        sock.set_reuse_address(true)?;
    }
    // Non-blocking from birth: every consumer of these sockets is the
    // mio event loop (or a drain loop whose terminator is WouldBlock),
    // whether the socket arrives there at startup or through a
    // reload-added interface unit. A blocking socket parks the whole
    // Babel loop inside `recv_from` on its first readable event -
    // starving every other interface and every timer until another
    // datagram lands on that one socket.
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

/// Router-Id for the babel transport.
///
/// The precedence matches BIRD's Babel implementation (and the
/// daemon's documented `router-id` semantics): when the operator
/// configures `--router-id A.B.C.D` (the universal case - BIRD's
/// `router id` directive, FRR's `bgp router-id`, etc.), the 8-octet
/// Babel router-id is the IPv4 in network-byte order zero-padded to
/// 8 bytes (`00:00:00:00:ac:17:0a:66` for `172.23.10.102`). Peers
/// observing the Router-Id TLV then see the same value BIRD would
/// advertise for the same configured router-id, which makes the
/// `show babel routes` output and feasibility comparisons line up
/// across implementations.
///
/// When the operator did not configure a router-id the function
/// derives a per-boot value from the bound local address plus a
/// random nonce (the historical behaviour, RFC 8966 section 3.3 only
/// requires uniqueness inside the routing domain). IPv4 transports
/// mix the IPv4 with the last four random octets; IPv6 transports
/// fall back to a fully random 8-byte value (an EUI-64 with the
/// universal/local bit cleared). The mix keeps the value unique
/// across daemon restarts while never colliding with a configured
/// router-id on the same link.
pub(crate) fn babel_router_id_for(
    local: std::net::IpAddr,
    boot: [u8; 8],
    configured: Option<std::net::Ipv4Addr>,
) -> [u8; 8] {
    if let Some(v4) = configured {
        // BIRD parity: the configured IPv4 router-id zero-padded to
        // 8 bytes goes on the wire as the Router-Id TLV value.
        let mut id = [0u8; 8];
        id[4..].copy_from_slice(&v4.octets());
        return id;
    }
    let mut id = [0u8; 8];
    match local {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            id[..4].copy_from_slice(&o);
            id[4..].copy_from_slice(&boot[4..8]);
        }
        std::net::IpAddr::V6(_) => {
            id.copy_from_slice(&boot);
        }
    }
    id
}

/// Parse the daemon's configured `router-id` (`--router-id` /
/// `bgp.router_id`) into the IPv4 BIRD-derives its Babel router-id
/// from. Returns `None` when no router-id is configured or the
/// string is not a literal IPv4 (the daemon requires an IPv4 for
/// the BGP BGP-IDENTIFIER, so the parse should only fail when the
/// operator left the field empty).
pub(crate) fn babel_router_id_from_config(cfg: &DaemonConfig) -> Option<std::net::Ipv4Addr> {
    cfg.router_id.split(':').next().unwrap_or("").parse().ok()
}

/// Format an 8-octet Babel router-id for the daemon's startup banner
/// -- `xx:xx:xx:xx:xx:xx:xx:xx`, matching BIRD's `show babel routes`
/// second column so the operator can correlate the daemon's advertised
/// source against the peer's view without doing the hex dance in their
/// head. The BIRD-derived form for a configured IPv4 (e.g.
/// `172.23.10.102` => `00:00:00:00:ac:17:0a:66`) is the common case.
fn format_router_id(id: [u8; 8]) -> String {
    id.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// The content signature of one interface's next announcement: the
/// originated Loc-RIB contributions plus the re-advertised source
/// claims, each with the metric this interface would advertise. Equal
/// signatures => equal announcements => the seqno must not advance
/// (RFC 8966 section 3.7.1).
fn babel_announcement_signature(router: &DefaultRouter, iface: &BabelIface) -> String {
    let mut parts: Vec<String> = Vec::new();
    for r in router.rib_snapshot() {
        if r.protocol != lr_core::rib::Protocol::Babel {
            // Originated routes announce metric 0 (babeld's redistribute
            // default / BIRD's `ea_babel_metric` default), so the route's
            // own metric no longer influences the announcement - only
            // the prefix set belongs in the signature.
            parts.push(format!("o{}", r.key.prefix));
        }
    }
    for r in router.babel_reachable(iface.session) {
        parts.push(format!(
            "r{}:{:02x?}{}",
            r.key.destination, r.key.router_id, r.metric
        ));
    }
    parts.sort();
    parts.join("|")
}

/// The Babel body budget that keeps every datagram under the IPv6
/// minimum MTU (RFC 8200 section 5: 1280 octets). A Babel datagram is 4
/// (Babel header) + body; the UDP and IPv6 headers add 48, so a
/// 1228-octet body yields a 1280-octet packet. RFC 8966 section 4 permits up
/// to 1496, but tunnel interfaces commonly run a 1420-octet MTU, and
/// fragmenting the first frame loses the Hello/IHU and the
/// router-originated Updates on peers that do not reassemble tunnel
/// fragments - the production churn where BIRD sent Route Requests
/// for lr's own prefixes and its Hello history expired. Staying under
/// the IPv6 minimum MTU avoids fragmentation on every conforming
/// link.
const BABEL_SAFE_BODY_LENGTH: usize = 1228;

/// Build one periodic announcement datagram for one interface:
/// Hello + IHU + Router-Id + Next-Hop + Updates.
///
/// * Hello (section 3.4) carries the interface's interval and, when the
///   interface measures delay, its BABEL-RTT timestamp (section A.2.4).
/// * IHU (section 3.5) tells the peers the receive cost we assign to them,
///   echoing the BABEL-RTT pair from their last timestamped Hello.
/// * Updates advertise the Loc-RIB routes this speaker originates with
///   metric 0 - babeld's redistribute default and BIRD's
///   `ea_babel_metric` default; the operator's static `metric` stays a
///   kernel/RIB property exactly as in BIRD, where it never flows into
///   the Babel metric either - and re-advertise the routes learned on
///   the speaker's *other* Babel interfaces with the origin's
///   (router-id, seqno) preserved (section 3.7.5) and the route's full local
///   metric (which already includes the upstream link cost) unchanged,
///   grouped per source claim so each Router-Id TLV (section 4.6.7) applies to
///   exactly its Updates. Per-session split horizon comes from
///   `babel_reachable(exclude)`.
///
/// Neither kind of Update adds this interface's own cost: the RECEIVER
/// folds the link cost into its route metric (babeld
/// `route_metric + neighbour_cost`, BIRD `babel_compute_metric`) from
/// the txcost our IHU announces plus its measured RTT. Adding our
/// rxcost to the advertised metric made every hop double-count the
/// link - the production symptom where BIRD showed metric 394 for
/// lr-originated routes (192 in the announcement + 192 re-added on
/// reception) while every BIRD peer's route showed just its link cost.
///
/// The packets are returned WITHOUT the MAC trailer; the caller
/// authenticates each one when keys are configured.
pub(crate) fn build_babel_announcement(
    router: &DefaultRouter,
    iface: &mut BabelIface,
    transport_local: std::net::IpAddr,
    now_us: u32,
    rtt_echo: Option<(u32, u32)>,
    export_filter: Option<&daemon_policy::BabelFilter>,
) -> Vec<Vec<u8>> {
    use lr_babel::message::{Hello, Ihu, NextHop, RouterId as RouterIdTlv, Update};
    use lr_babel::tlv::{Tlv, TlvType};

    let mut frame = lr_babel::BabelFrame::empty();

    // section 3.4 Hello with the advertised interval in centiseconds; the
    // BABEL-RTT timestamp rides as a sub-TLV when the interface
    // measures delay (RFC 8966 section A.2.4 / BIRD `rtt send yes`).
    let hello_cs = u16::try_from(iface.hello_interval_ms / 10).unwrap_or(u16::MAX);
    let mut hello = Hello::new(iface.hello_seqno, hello_cs);
    if iface.rtt_send {
        hello = hello.with_timestamp(now_us);
    }
    frame.body.push(Tlv::new(TlvType::Hello, hello.encode()));

    // section 3.5 IHU: our receive cost toward the peers on this interface.
    // The *advertised* interval is three times the Hello interval
    // (babeld's `ihu_interval`); we send an IHU with every announcement,
    // which is more often than promised and keeps the RTT echo inside
    // its freshness window (section A.2.4) - sending earlier than the
    // advertised interval is always legal.
    let ihu_cs = u16::try_from((iface.hello_interval_ms * 3) / 10).unwrap_or(u16::MAX);
    let mut ihu = Ihu::new(iface.rxcost, ihu_cs);
    if iface.rtt_send {
        if let Some((send, recv)) = rtt_echo {
            ihu = ihu.with_timestamp_echo(send, recv);
        }
    }
    frame.body.push(Tlv::new(TlvType::Ihu, ihu.encode()));

    let update_cs = u16::try_from(iface.update_interval_ms / 10).unwrap_or(u16::MAX);

    // What to advertise: our Loc-RIB contributions (anything not
    // learned over Babel) plus the other interfaces' lessons. The
    // operator's export filter (BIRD `protocol babel { export filter
    // ...; }`) scopes the Loc-RIB half - a route the filter rejects
    // is held back from this announcement and the section 3.7 seqno does not
    // bump for it. The babel_reachable set already passed the import
    // filter when it was learned on another interface, so re-running
    // the export filter on those would double-apply (the operator's
    // intent for "export filter" is "what routes from elsewhere in
    // the Loc-RIB should Babel advertise", matching BIRD semantics).
    let snapshot: Vec<Prefix> = router
        .rib_snapshot()
        .into_iter()
        .filter(|r| r.protocol != lr_core::rib::Protocol::Babel)
        .filter(|r| export_filter.is_none_or(|f| f.accepts(r)))
        .map(|r| r.key.prefix)
        .collect();
    let reachable = router.babel_reachable(iface.session);

    // Next hops per family (section 4.6.8 precedes the Updates using it),
    // gated by what *this transport* can carry. The v6 transport carries
    // BOTH families - that is how BIRD and babeld listen (they never
    // join 224.0.0.111): IPv4 Updates ride it with an AE 1 NextHop TLV
    // when this interface has an IPv4 address (babeld's dual-stack
    // shape), or as AE 4 IPv4-via-IPv6 Updates over the v6 next hop
    // when `extended_next_hop` is on (RFC 9229 section 2.4). The v4 transport
    // carries IPv4 destinations only (an IPv6 next hop is useless over
    // an IPv4-only link) and exists for IPv4-only peers.
    let on_v4_transport = transport_local.is_ipv4();
    let want_v4 = snapshot.iter().any(|p| p.addr.is_ipv4())
        || reachable.iter().any(|r| r.key.destination.addr.is_ipv4());
    let want_v6 = snapshot.iter().any(|p| p.addr.is_ipv6())
        || reachable.iter().any(|r| r.key.destination.addr.is_ipv6());
    // v4 routes are carried on the v6 transport either through an AE 1
    // NextHop TLV (dual-stack interface) or via AE 4 (extended next hop).
    let v4_on_v6 =
        iface.next_hop_v4.is_some() || (iface.extended_next_hop && iface.next_hop_v6.is_some());
    let (v4_ok, v6_ok) = if on_v4_transport {
        (want_v4 && iface.next_hop_v4.is_some(), false)
    } else {
        (want_v4 && v4_on_v6, want_v6 && iface.next_hop_v6.is_some())
    };
    // The AE a v4 destination uses on THIS transport: 1 (plain IPv4)
    // when we advertise a v4 next hop alongside, 4 (IPv4-via-IPv6,
    // RFC 9229) when only a v6 next hop carries it. Emitting an AE 1
    // Update with only an AE 2 NextHop before it makes BIRD abort the
    // whole datagram ("Update must have next hop") - one malformed TLV
    // poisons every Update behind it in the same packet.
    let v4_ae = if iface.next_hop_v4.is_some() { 1 } else { 4 };
    // What THIS transport can carry for *retractions* - a transport
    // capability (does it have a usable next hop for the family?), not
    // gated by `want_v4`/`want_v6`. Those flags track what we have to
    // ANNOUNCE right now; the moment the last route of a family
    // vanishes (link-down flush, origin retraction) they collapse to
    // false - exactly when the section 3.5.5 retraction must go out. Gating
    // the retraction on them deferred it to a transport that never
    // carried it, leaving peers to hold the stale route until its hold
    // time lapsed (the outage window the retraction exists to cut).
    let (v4_retract_ok, v6_retract_ok) = if on_v4_transport {
        (iface.next_hop_v4.is_some(), false)
    } else {
        (v4_on_v6, iface.next_hop_v6.is_some())
    };
    // Detect the retracted claims up front so the Next Hop TLVs below also
    // cover the retraction families (section 4.6.7/section 4.6.8: a Next Hop or
    // Router-Id TLV precedes the Updates using it).
    let current: std::collections::BTreeMap<lr_babel::RouteKey, u16> =
        reachable.iter().map(|r| (r.key.clone(), r.seqno)).collect();
    let previous = std::mem::take(&mut iface.advertised);
    let mut new_advertised = current.clone();
    let mut retracted: Vec<(lr_babel::RouteKey, u16)> = Vec::new();
    for (k, seqno) in previous {
        if current.contains_key(&k) {
            continue; // still reachable - refreshed below
        }
        let v4 = k.destination.addr.is_ipv4();
        let carried = if v4 { v4_retract_ok } else { v6_retract_ok };
        if carried {
            retracted.push((k, seqno));
        } else {
            new_advertised.insert(k, seqno); // retry on the other transport
        }
    }
    iface.advertised = new_advertised;
    let any_v4_retract = retracted.iter().any(|(k, _)| k.destination.addr.is_ipv4());
    let any_v6_retract = retracted.iter().any(|(k, _)| !k.destination.addr.is_ipv4());
    // A v6 NextHop is required by v6 Updates and by AE 4 Updates
    // (IPv4-via-IPv6, RFC 9229 section 2.4) - including when the only
    // destinations are v4 and `v6_ok` is false. This is the production
    // shape on a v6-only tunnel with `extended_next_hop`: `v4_ok` is
    // true, `v4_ae` is 4, and without this clause the frame carried an
    // AE 4 Update with no NextHop, which BIRD rejects ("Update must
    // have next hop") and every Update behind it is lost.
    let need_v6_nh = v6_ok
        || (v4_ok && v4_ae == 4)
        || (any_v6_retract && v6_retract_ok)
        // An AE 4 (IPv4-via-IPv6) retraction rides the v6 next hop.
        || (any_v4_retract && v4_retract_ok && v4_ae == 4);
    // A v4 NextHop is only useful to AE 1 Updates; when v4 rides the
    // v6 next hop (v4_ae == 4) emitting it would be dead weight.
    let need_v4_nh = (v4_ok && v4_ae == 1) || (any_v4_retract && v4_retract_ok && v4_ae == 1);
    if need_v6_nh {
        let nh = iface.next_hop_v6.expect("need_v6_nh implies a v6 next hop");
        frame.body.push(Tlv::new(
            TlvType::NextHop,
            NextHop {
                ae: 2,
                address: lr_ip(nh),
            }
            .encode(),
        ));
    }
    if need_v4_nh {
        if let Some(nh) = iface.next_hop_v4 {
            frame.body.push(Tlv::new(
                TlvType::NextHop,
                NextHop {
                    ae: 1,
                    address: lr_ip(nh),
                }
                .encode(),
            ));
        }
    }

    // Our own claim group (section 4.6.7 Router-Id precedes the Updates using
    // it): originated prefixes under this interface's router-id and
    // announcement seqno.
    frame.body.push(Tlv::new(
        TlvType::RouterId,
        RouterIdTlv {
            id: iface.router_id,
        }
        .encode()
        .to_vec(),
    ));
    for prefix in &snapshot {
        let v4 = prefix.addr.is_ipv4();
        if !(if v4 { v4_ok } else { v6_ok }) {
            continue; // no usable next hop for this family
        }
        // The advertised metric of an originated (redistributed) route
        // is 0 - babeld's redistribute-filter default (`add_metric` 0)
        // and BIRD's `ea_babel_metric` default; the static protocol's
        // `metric` stays a kernel/RIB property, exactly the split BIRD
        // makes between the generic `metric` attribute and
        // `babel_metric`. The receiver adds the link cost itself from
        // the txcost our IHU announces (babeld
        // `route_metric + neighbour_cost`, BIRD `babel_compute_metric`);
        // folding our own rxcost in here double-counts the link on
        // every hop.
        let metric = 0u16;
        frame.body.push(Tlv::new(
            TlvType::Update,
            Update {
                ae: if v4 { v4_ae } else { 2 },
                flags: 0,
                prefix_len: prefix.prefix_len,
                omitted: 0,
                interval_cs: update_cs,
                seqno: iface.seqno,
                metric,
                prefix: prefix_octets(prefix),
                src_prefix_len: 0,
                src_prefix: Vec::new(),
            }
            .encode(),
        ));
    }

    // Foreign claim groups - RFC 8966 section 3.7.5: a re-advertised Update
    // carries the *source's* router-id and seqno (never ours) and the
    // route's full local metric - which already includes the cost of
    // the link it was learned over (folded in at reception, babeld
    // `route_metric(route)`, BIRD `e->metric`) - unchanged, so the
    // receivers' feasibility conditions keep working, loops stay
    // impossible and the metric keeps accumulating the true path cost.
    // The receiver adds the cost of ITS link toward us; adding our own
    // interface cost here would double-count a hop the receiver never
    // traverses.
    let mut groups: std::collections::BTreeMap<[u8; 8], Vec<&lr_babel::BabelRoute>> =
        std::collections::BTreeMap::new();
    for r in &reachable {
        groups.entry(r.key.router_id).or_default().push(r);
    }
    for (router_id, routes) in groups {
        frame.body.push(Tlv::new(
            TlvType::RouterId,
            RouterIdTlv { id: router_id }.encode().to_vec(),
        ));
        for r in routes {
            let dest = &r.key.destination;
            let v4 = dest.addr.is_ipv4();
            if !(if v4 { v4_ok } else { v6_ok }) {
                continue;
            }
            let metric = r.metric.min(0xfffe) as u16;
            let (src_prefix_len, src_prefix) = match &r.key.source {
                Some(src) => {
                    let p = &src.prefix;
                    (p.prefix_len, prefix_octets(p))
                }
                None => (0, Vec::new()),
            };
            frame.body.push(Tlv::new(
                TlvType::Update,
                Update {
                    ae: if v4 { v4_ae } else { 2 },
                    flags: 0,
                    prefix_len: dest.prefix_len,
                    omitted: 0,
                    interval_cs: update_cs,
                    seqno: r.seqno,
                    metric,
                    prefix: prefix_octets(dest),
                    src_prefix_len,
                    src_prefix,
                }
                .encode(),
            ));
        }
    }

    // Retractions (RFC 8966 section 3.5.5): a claim this interface previously
    // re-advertised that is no longer reachable - the origin retracted
    // it, or the session it was learned on went down - is announced as
    // withdrawn with an infinity-metric Update under the origin's
    // Router-Id, so the peers drop it immediately instead of timing it
    // out (babeld's `route_changed` -> `send_update`). The retracted set
    // was detected before the header TLVs above (so the Next Hop TLVs
    // cover the retraction families); carrying is a transport-capability
    // decision, deliberately NOT gated by `want_v4`/`want_v6` - those
    // collapse to false the moment the family's last route vanishes,
    // which is precisely when the retraction must go out.
    let mut rgroups: std::collections::BTreeMap<[u8; 8], Vec<(lr_babel::RouteKey, u16)>> =
        std::collections::BTreeMap::new();
    for (k, seqno) in retracted {
        rgroups.entry(k.router_id).or_default().push((k, seqno));
    }
    for (router_id, claims) in rgroups {
        frame.body.push(Tlv::new(
            TlvType::RouterId,
            RouterIdTlv { id: router_id }.encode().to_vec(),
        ));
        for (k, seqno) in claims {
            let v4 = k.destination.addr.is_ipv4();
            let (src_prefix_len, src_prefix) = match &k.source {
                Some(src) => {
                    let p = &src.prefix;
                    (p.prefix_len, prefix_octets(p))
                }
                None => (0, Vec::new()),
            };
            frame.body.push(Tlv::new(
                TlvType::Update,
                Update {
                    ae: if v4 { v4_ae } else { 2 },
                    flags: 0,
                    prefix_len: k.destination.prefix_len,
                    omitted: 0,
                    interval_cs: update_cs,
                    seqno,
                    metric: 0xFFFF, // infinity - the retraction (section 3.5.5)
                    prefix: prefix_octets(&k.destination),
                    src_prefix_len,
                    src_prefix,
                }
                .encode(),
            ));
        }
    }
    // RFC 8966 section 4: a Babel datagram body MUST NOT exceed 1500 octets.
    // The Loc-RIB plus re-advertised routes can easily exceed a single
    // packet on a multi-NIC router whose peers flood hundreds of
    // Updates per cycle. `pack_frames` splits the announcement into
    // packet-sized frames, re-emitting Router-Id and NextHop TLVs at
    // the start of each trailing frame so the receiver applies every
    // Update with the right source and next hop. The Hello and IHU
    // stay in the first frame.
    //
    // RFC 8966 section 4 allows a 1496-octet body, but the datagram must also
    // fit the path MTU. `BABEL_SAFE_BODY_LENGTH` keeps the total IPv6
    // packet at the 1280-octet minimum, so no first frame is
    // fragmented behind the Hello/IHU on a 1420-MTU tunnel. Encode each
    // packed frame into its own exactly-sized buffer so a single
    // oversized TLV (which should not exist - Babel TLV values are
    // capped at 255 octets) surfaces as an error instead of a silent
    // empty-payload send.
    let codec = lr_babel::BabelCodec::new();
    codec
        .pack_frames(&frame, BABEL_SAFE_BODY_LENGTH)
        .into_iter()
        .map(|f| codec.encode_vec_sized(&f))
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_default()
}

/// The in-band octets of a prefix: `ceil(plen/8)` bytes, big-endian
/// (RFC 8966 section 4.5.2 - the omitted-octet compression is not used).
fn prefix_octets(prefix: &Prefix) -> Vec<u8> {
    let used = (prefix.prefix_len as usize).div_ceil(8);
    match prefix.addr {
        IpAddr::V4(o) => o[..used].to_vec(),
        IpAddr::V6(o) => o[..used].to_vec(),
    }
}

/// Build one authenticated unicast control datagram (Challenge Request or
/// Challenge Reply) to `peer` - RFC 8967 section 4.3.1.1/section 4.3.1.2
/// require these to be sent promptly to the peer's unicast address,
/// MAC-protected like any other packet. The pseudo-header source is the local
/// (bound) address.
fn build_challenge_packet(
    iface: &mut lr_babel::BabelAuthInterface,
    action: &lr_babel::BabelAuthAction,
    local: std::net::IpAddr,
    peer: std::net::IpAddr,
    port: u16,
) -> Option<Vec<u8>> {
    let mut frame = lr_babel::BabelFrame::empty();
    match action {
        lr_babel::BabelAuthAction::SendChallengeRequest(n) => {
            frame.body.push(lr_babel::challenge_request_tlv(n));
        }
        lr_babel::BabelAuthAction::SendChallengeReply(n) => {
            frame.body.push(lr_babel::challenge_reply_tlv(n));
        }
    }
    let raw = lr_babel::BabelCodec::new().encode_vec(&frame).ok()?;
    let ph = lr_babel::BabelPseudoHeader {
        source: lr_ip(local),
        source_port: port,
        destination: lr_ip(peer),
        destination_port: port,
    };
    iface.authenticate_packet(&raw, ph).ok()
}

/// Send one Babel frame unicast to `peer` on the interface's
/// matching-family transport (RFC 8966 section 4.6.4: acknowledgments go to a
/// unicast destination; section 3.8.1.2: a forwarded Seqno Request is unicast
/// to the selected neighbour). MAC-signed with the interface's keys
/// when authentication is on, like every other datagram the daemon
/// sends. Returns `false` when no transport carries the peer's family
/// or the send failed.
fn send_babel_unicast_frame(
    iface: &mut BabelIface,
    peer: lr_core::addr::IpAddr,
    frame: &lr_babel::BabelFrame,
) -> bool {
    let peer = match peer {
        lr_core::addr::IpAddr::V4(o) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(o)),
        lr_core::addr::IpAddr::V6(o) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(o)),
    };
    let raw = match lr_babel::BabelCodec::new().encode_vec(frame) {
        Ok(raw) => raw,
        Err(_) => return false,
    };
    for ti in 0..iface.transports.len() {
        let transport = &mut iface.transports[ti];
        if transport.local.is_ipv4() != peer.is_ipv4() {
            continue; // the other family's socket cannot reach `peer`
        }
        let payload = match &mut iface.auth {
            Some(auth) => {
                let ph = lr_babel::BabelPseudoHeader {
                    source: lr_ip(transport.local),
                    source_port: iface.port,
                    destination: lr_ip(peer),
                    destination_port: iface.port,
                };
                match auth.authenticate_packet(&raw, ph) {
                    Ok(signed) => signed,
                    Err(_) => return false,
                }
            }
            None => raw.clone(),
        };
        let dst = match peer {
            std::net::IpAddr::V6(v6) => std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                v6,
                iface.port,
                0,
                transport.scope_id,
            )),
            std::net::IpAddr::V4(v4) => std::net::SocketAddr::from((v4, iface.port)),
        };
        return transport.uc.send_to(&payload, dst).is_ok();
    }
    false
}
