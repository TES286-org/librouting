//! The BGP engine of `lr-daemon`: the standalone and multi-protocol
//! supervised session fleet.
//!
//! [`run_bgp_daemon`] owns the outbound connector threads (one per
//! `[[peer]]`), the shared `:179` listener whose accept loop matches
//! inbound connections to configured peers by source address, and the
//! session-configuration builders the reload path reuses
//! ([`build_session_config`], [`build_peer_tcp_auth`],
//! [`build_inbound_gate`], [`spawn_connector`]). [`PeerEntry`] is the
//! peer-set record the registry, the reload path and the status view
//! share. The reactor pump itself lives in `crate::bgp_reactor`; this
//! module owns everything around it.

use std::net::TcpStream;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant as WallClock};

use crate::daemon_multi::{EngineHost, EngineReport};
use core::str::FromStr;
use lr_core::addr::{Asn, IpAddr, Prefix, RouterId};
use lr_core::nlri::NlriFamily;
use lr_osroute::gtsm::Gtsm;
use lr_osroute::tcp_auth::{TcpAoAlgorithm, TcpAoKey, TcpAuth};
use lr_router::{DefaultRouter, PeerHealthLookup, RouterInstance, SessionConfig, SessionHandle};
use std::collections::HashMap;

use super::{
    apply_cross_protocol_config, bind_tcp_reuse, build_shutdown, dispatch_signals, do_privdrop,
    import_connected_routes_enabled, network_reload_state, originate_family_for,
    originate_next_hop, parse_labeled_network, reload_config, resolve, resync_damping_reload,
    resync_peer_health_reload, resync_roa_reload, sleep_interruptible_peer, spawn_api,
    spawn_bmp_sender, spawn_damping_decay_thread, spawn_metrics, spawn_ticker, to_std_ip,
    transport_ip, wait_for_shutdown, BgplsDriver, BmpSenderHandle, DampingController,
    EngineReloadFn, PeerHealthReload, Runtime,
};
use crate::daemon_bfd::BfdFlags;
use crate::daemon_config::{mp_family_from_name, DaemonConfig, PeerSpec};
use crate::daemon_peer_reload::listeners_overlap;
use crate::{
    bgp_reactor, daemon_bfd, daemon_peer_reload, daemon_policy, daemon_roa_loader, daemon_rpki,
    metrics, peer_health_view, Component,
};

/// One configured BGP peer: its router session(s), transport security
/// and the busy flag serialising inbound connections on the session.
#[derive(Clone)]
pub(crate) struct PeerEntry {
    pub(crate) spec: PeerSpec,
    /// Primary session. For bidirectional peers (both `remote` and
    /// `address`) this carries the OUTBOUND transport (locally
    /// initiated); unidirectional peers use it for their single
    /// direction.
    pub(crate) handle: SessionHandle,
    /// RFC 4271 section 6.8 challenger session for bidirectional peers: the
    /// session the accept loop binds inbound transports to, so an
    /// inbound connection can coexist with the outbound one while the
    /// router resolves the collision. `None` = single-transport peer.
    pub(crate) handle_in: Option<SessionHandle>,
    pub(crate) auth: TcpAuth,
    pub(crate) gtsm: Gtsm,
    /// BFD liveness flags when the peer runs `bfd = true`.
    pub(crate) bfd: Option<BfdFlags>,
    /// True while a transport thread owns this session - prevents two
    /// concurrent connections racing one FSM.
    pub(crate) busy: Arc<AtomicBool>,
    /// Connector stop flag: a configuration reload that removes or
    /// replaces this peer sets it, and the connector thread exits at
    /// its next poll (every sleep slices at 100 ms, every backoff
    /// pass re-checks) instead of dialing again.
    pub(crate) stop: Arc<AtomicBool>,
    /// Connector generation bookkeeping: `connector_gen` counts the
    /// spawned connectors (incremented at each spawn), and
    /// `connector_exited` latches the generation whose thread has
    /// fully returned. A reload that stops a peer waits for
    /// `exited >= gen` (bounded) so the replacement connector can
    /// never overlap a lagging predecessor still holding a dial or a
    /// session submission.
    pub(crate) connector_gen: Arc<AtomicU64>,
    pub(crate) connector_exited: Arc<AtomicU64>,
    /// Set once the outbound transport has LOST a section 6.8 collision (the
    /// connector's session was closed by the router's resolver). Until
    /// this latches, the connector always dials: the section 6.8 convention
    /// needs the higher-BGP-Identifier speaker's first dial to happen -
    /// suppressing it would turn "higher ID wins" into "first dial
    /// wins". After a loss, holding off while the sibling (the
    /// surviving pair) is Established prevents endless
    /// dial-into-Established-winner churn (every retry would only earn
    /// another Cease/7).
    pub(crate) outbound_lost_collision: Arc<AtomicBool>,
    /// FRR `neighbor X shutdown` / BIRD `disabled`: the peer is
    /// administratively down. Resolved from `spec.shutdown.unwrap_or(false)`
    /// so the connector and listener do not re-evaluate the
    /// Option on every iteration. The outbound connector is not spawned
    /// when this is `true`; the listener refuses inbound SYNs from this
    /// peer's address with a `peer X admin-down` log line. A
    /// configuration reload flips it live: turning it on closes the
    /// peer's live sessions (RFC 4486 section 4.1 Cease/2) and stops its
    /// connector; turning it off clears the gate and spawns the
    /// connector again.
    pub(crate) admin_down: bool,
    /// draft-ietf-idr-bgp-bfd-strict-mode-19: when `true` and the peer
    /// has `bfd` enabled, the connector blocks session establishment
    /// until BFD reports Up - not just re-establishment after a BFD
    /// Down-to-Up-to-Down cycle. Resolved from
    /// `spec.bfd_strict_mode.unwrap_or(cfg.bfd_strict_mode)`.
    pub(crate) bfd_strict_mode: bool,
}

/// The daemon's live peer set, shared between the inbound gate (read
/// per accepted connection), the reload path (writes: add, remove,
/// replace) and status rendering. The gate never holds the lock while
/// calling into the reactor or the router, and the reload path never
/// holds it while waiting on the reactor's close handshake - the
/// reactor thread runs the gate, so a write lock held across a close
/// would deadlock.
pub(crate) type PeerRegistry = Arc<RwLock<Vec<PeerEntry>>>;

impl PeerEntry {
    pub(crate) fn label(&self) -> &str {
        self.spec.label()
    }
}

/// Run the BGP engine. `host = None` is the classic standalone
/// daemon (own router, own running flag, own ticker, own API socket,
/// own privilege drop); `Some(host)` plugs it into the multi-protocol
/// supervisor (rc.3) - the supervisor supplies the shared router,
/// running flag, ticker and API socket, and the engine waits on the
/// startup gate between its binds and its main loop.
pub(crate) fn run_bgp_daemon(
    cfg: &DaemonConfig,
    rid: RouterId,
    host: Option<EngineHost>,
) -> ExitCode {
    // The shared router when embedded (the supervisor created it and
    // the other engines add their sessions to the same instance).
    let router = match &host {
        Some(h) => Arc::clone(&h.runtime.router),
        None => Arc::new(RwLock::new(DefaultRouter::new())),
    };

    // Apply the operator's `safety { ... }` overrides before
    // any session is added. The supervisor-created router (multi-
    // protocol mode) gets the same application through
    // `daemon_multi::run_multi_daemon`, so both paths share the
    // safety posture. The local-AS for the safety net is the BGP
    // local AS - the value the AS_PATH loop check counts against -
    // and the local addresses ride the net for the NEXT_HOP check.
    // `daemon_peer_reload::safety_net_of` is the one construction -
    // the reload's re-arm builds the identical net.
    match daemon_peer_reload::safety_net_of(cfg) {
        Ok(Some(net)) => {
            router.write().unwrap().set_safety_net(net);
        }
        Ok(None) => {}
        Err(e) => {
            log_error!(Component::Bgp, "error: {e}");
            return ExitCode::from(2);
        }
    }

    // ---- [[redistribute]] / [[aggregate]]. ----
    // Cross-protocol pipes and BGP aggregates attach to the shared
    // router. The supervisor applies them once on the shared router
    // when it created it; the embedded engines must not re-apply
    // (duplicate pipes would double-re-originate every route).
    if host.is_none() {
        let mut r = router.write().unwrap();
        if let Err(e) =
            apply_cross_protocol_config(cfg, &mut r, import_connected_routes_enabled(cfg, false))
        {
            log_error!(Component::Bgp, "error: {e}");
            return ExitCode::from(2);
        }
    }

    // Optional BMP egress (RFC 7854): mirror Peer Up/Down + Route
    // Monitoring to a monitoring station. The sink is called from
    // inside the router lock, so bytes travel over a channel to a
    // dedicated sender thread (connect + reconnect + backoff). The
    // handle lives until the exit tail so the daemon's shutdown can
    // drain the queue and send the section 4.5 Termination message.
    let mut bmp_sender: Option<BmpSenderHandle> = None;
    if let Some(target) = cfg.bmp_target.as_deref() {
        match spawn_bmp_sender(target, &router) {
            Ok(handle) => {
                bmp_sender = Some(handle);
                log_info!(Component::Bmp, "mirroring to {target}")
            }
            Err(e) => {
                log_error!(Component::Bmp, "target {target}: {e}");
                return ExitCode::from(1);
            }
        }
    }

    // ---- Build one router session per configured peer. ----
    let mut entries: Vec<PeerEntry> = Vec::new();
    // RFC 8326 per-peer override: sessions of neighbors configured with
    // `graceful_shutdown = false` are exempt from the section 3.1 sender-side
    // LOCAL_PREF zeroing. Collected while the handles exist (the
    // installation below consumes the set).
    let gs_exempt_sessions: Arc<RwLock<std::collections::BTreeSet<u64>>> =
        Arc::new(RwLock::new(std::collections::BTreeSet::new()));
    {
        let mut r = router.write().unwrap();
        // RFC 7911 Add-Path: cap how many paths per prefix survive the
        // decision process (and reach Add-Path peers). Router-global.
        r.set_add_path_max_paths(cfg.add_path_max_paths.max(1) as usize);
        // RFC 8212 default eBGP route behaviors: deny-in/deny-out for
        // external peers without explicit policy ("rfc8212", the
        // default) or the RFC 4271 accept-all deviation the RFC
        // permits (section 3 / Appendix A "insecure-mode").
        let rfc8212 = cfg.ebgp_policy != "accept-all";
        r.set_ebgp_requires_policy(rfc8212);
        // FRR `bgp enforce-first-as`: drop eBGP UPDATEs whose
        // leftmost AS_PATH sequence segment's first AS is not the
        // peer's AS. Off by default (FRR `no bgp enforce-first-as`).
        r.set_enforce_first_as(cfg.enforce_first_as);
        // FRR `bgp bestpath compare-routerid`: the best-path
        // tiebreaker is the lowest BGP IDENTIFIER (RFC 5004
        // deterministic) when on, or oldest-route-wins when off.
        r.best_path_config_mut().deterministic_router_id = cfg.bestpath_compare_routerid;
        // The remaining best-path selection knobs, one setter per
        // step of `BestPath::compare` (RFC 4271 section 9.1.2.2 plus the
        // documented lr extensions). The library defaults equal the
        // daemon defaults, so each assignment is idempotent at the
        // default - the point of writing them all is the same as for
        // the two knobs above: an explicit value, default or not,
        // lands on the router a reload can later diff against.
        {
            let bp = r.best_path_config_mut();
            // FRR `bgp always-compare-med`: compare MED across AS
            // boundaries (RFC 4271 section 9.1.2.2 (c) restricts it to
            // same-neighbor-AS paths by default).
            bp.always_compare_med = cfg.always_compare_med;
            // FRR `bgp bestpath med missing-as-worst`: a missing MED
            // counts as `u32::MAX`, not the best possible 0.
            bp.missing_med_as_infinity = cfg.missing_med_as_infinity;
            // FRR `bgp bestpath as-path confed` (RFC 5065 section 5.3(3)
            // SHOULD NOT): count confederation members in the AS_PATH
            // length.
            bp.count_confed_in_path_len = cfg.count_confed_in_path_len;
            // RFC 4271 section 9.1.2.2 step (e): eBGP over iBGP.
            bp.prefer_externals = cfg.prefer_externals;
            // RFC 4271 section 9.1.2.2 step (f): interior cost to NEXT_HOP
            // (the private `LrIgpMetric` tag; absent = `u32::MAX`).
            bp.compare_igp_metric = cfg.compare_igp_metric;
            // lr's own tiebreak past the RFC 4271 (a)-(g) list (see
            // `docs/PARITY.md`): the path whose NEXT_HOP equals the
            // peer's own transport source wins.
            bp.prefer_next_hop_self = cfg.prefer_next_hop_self;
        }
        // RFC 8326 section 4: routes carrying the GRACEFUL_SHUTDOWN community
        // are the least preferred for their prefix. Gated by the global knob
        // together with the section 3.1/section 4.1 hooks installed below (the
        // library default is already true; setting it explicitly makes the off
        // switch take effect).
        r.best_path_config_mut().graceful_shutdown_least_preferred = cfg.graceful_shutdown;
        // The shared per-peer gates (see
        // `DaemonConfig::validate_peer_startup_gates`): startup, the
        // reload validation pass and `config check` report the
        // identical messages.
        if let Err(e) = cfg.validate_peer_startup_gates() {
            log_error!(Component::Bgp, "error: {e}");
            return ExitCode::from(2);
        }
        for spec in &cfg.peers {
            let auth = match build_peer_tcp_auth(cfg, spec) {
                Ok(a) => a,
                Err(e) => {
                    log_error!(Component::Bgp, "error: peer {}: {}", spec.label(), e);
                    return ExitCode::from(2);
                }
            };
            let gtsm = build_peer_gtsm(cfg, spec);
            let sc = build_session_config(cfg, spec, rid);
            // RFC 4271 section 6.8: a peer that can end up with two parallel
            // transports to the same neighbour - its own outbound dial
            // plus an inbound accepted from that neighbour - needs TWO
            // sessions sharing one collision_group, so the router can
            // resolve the collision when both OPENs land. Without the
            // challenger session the inbound would be dispatched onto
            // the SAME SessionHandle as the outbound connector, and
            // `start_session`'s `peer.reset()` would clobber the
            // outbound FSM mid-handshake - the router would never
            // detect the collision and the remote (which correctly
            // resolves it on its side) would loop closing our outbound
            // with Cease / Connection Collision Resolution.
            //
            // The original gate (`is_outbound() && is_inbound()`)
            // missed the common case where the operator writes only
            // `remote` (no `address`) but the daemon is also
            // listening: the listener still matches the inbound to
            // this peer via `expected_peer_ip` (which falls back to
            // the host of `remote`), so the inbound does arrive -
            // without a collision_group to land on. Treat any
            // outbound peer as bidirectional for collision purposes
            // whenever the listener is up. The explicit `address`
            // field remains an optional override of the expected
            // source IP; it does not change the collision semantics.
            let bidirectional =
                spec.is_outbound() && (spec.is_inbound() || !cfg.listen_addrs.is_empty());
            let group = (entries.len() + 1) as u64;
            let mut sc_out = sc.clone();
            let mut sc_in: Option<SessionConfig> = None;
            if bidirectional {
                sc_out.collision_group = Some(group);
                sc_out.locally_initiated = true;
                let mut c = sc.clone();
                c.collision_group = Some(group);
                c.locally_initiated = false;
                sc_in = Some(c);
            }
            // eBGP without a source address: egress keeps the received
            // NEXT_HOP, which peers usually reject - warn loudly.
            if cfg.effective_peer_as(spec) != cfg.local_as
                && sc.local_address.is_none()
                && spec.is_outbound()
            {
                log_warn!(
                    Component::Bgp,
                    "peer {}: no local_address; eBGP egress will keep the \
                     received NEXT_HOP (peers often reject these UPDATEs)",
                    spec.label()
                );
            }
            // next-hop-self without a source address: the policy asks
            // the daemon to rewrite the NEXT_HOP to the local address,
            // but no local address was resolved for the session - the
            // advertisement keeps the received NEXT_HOP instead. The
            // preserve policy never rewrites, so it is exempt.
            if sc_out.next_hop_policy != lr_bgp::NextHopPolicy::Role
                && sc_out.next_hop_policy != lr_bgp::NextHopPolicy::Preserve
                && sc_out.local_address.is_none()
            {
                log_warn!(
                    Component::Bgp,
                    "peer {}: next_hop_self with no local_address; egress will keep \
                     the received NEXT_HOP (--local-address / local_address; \
                     local_address_v6 for an IPv6 session)",
                    spec.label()
                );
            }
            match r.add_session(sc_out) {
                Ok(h) => {
                    // RFC 4271 section 6.8 challenger for bidirectional peers.
                    let handle_in = match sc_in {
                        Some(c) => match r.add_session(c) {
                            Ok(h2) => Some(h2),
                            Err(e) => {
                                log_error!(
                                    Component::Bgp,
                                    "peer {}: add_session (collision challenger) failed: {}",
                                    spec.label(),
                                    e
                                );
                                return ExitCode::from(1);
                            }
                        },
                        None => None,
                    };
                    let handles = core::iter::once(h).chain(handle_in);
                    // RFC 8326 per-peer override: this neighbor opted out
                    // of the section 3.1 sender-side rewrite, so exports to its
                    // sessions keep their LOCAL_PREF.
                    if spec.graceful_shutdown == Some(false) {
                        gs_exempt_sessions.write().unwrap().insert(h.0);
                        if let Some(h2) = handle_in {
                            gs_exempt_sessions.write().unwrap().insert(h2.0);
                        }
                    }
                    // RFC 8212 section 3: declare the policy presence of this
                    // peer so the router knows which directions carry
                    // an explicit policy. Both route-maps and DSL
                    // filter bindings count - section 3 speaks of "policy"
                    // broadly, and FRR treats a distribute-list /
                    // route-map alike for the neighbor's policy
                    // state. External peers missing a direction get
                    // the default deny (with an Appendix-A-style
                    // warning so the incomplete configuration is
                    // visible at startup).
                    let has_import = spec.import.is_some() || spec.import_filter.is_some();
                    let has_export = spec.export.is_some() || spec.export_filter.is_some();
                    for hh in handles {
                        if let Err(e) = r.set_session_policy(hh, has_import, has_export) {
                            log_error!(Component::Bgp, "peer {}: {}", spec.label(), e);
                            return ExitCode::from(1);
                        }
                        // Exchange plane (feature `exchange-plane`):
                        // activate the record plane for peers that opted
                        // in. Fail closed on a feature-less binary, on a
                        // missing key block, or on a bad key - never run
                        // half-configured.
                        #[cfg(feature = "exchange-plane")]
                        if spec.exchange_plane.unwrap_or(cfg.exchange_plane) {
                            if let Err(e) = wire_exchange_plane(&mut r, hh, cfg, spec) {
                                log_error!(Component::Bgp, "peer {}: {}", spec.label(), e);
                                return ExitCode::from(2);
                            }
                        }
                    }
                    #[cfg(not(feature = "exchange-plane"))]
                    {
                        let xp_requested = spec.exchange_plane.unwrap_or(cfg.exchange_plane)
                            || !cfg.exchange_plane_keys.is_empty();
                        if xp_requested {
                            log_error!(
                                Component::Bgp,
                                "peer {}: exchange_plane requested but this binary \
                                 was built without the exchange-plane feature",
                                spec.label()
                            );
                            return ExitCode::from(2);
                        }
                    }
                    if rfc8212 && cfg.effective_peer_as(spec) != cfg.local_as {
                        if !has_import {
                            log_warn!(
                                Component::Bgp,
                                "peer {}: no import route-map or filter; \
                                 discarding received routes (RFC 8212)",
                                spec.label()
                            );
                        }
                        if !has_export {
                            log_warn!(
                                Component::Bgp,
                                "peer {}: no export route-map or filter; \
                                 announcing nothing (RFC 8212)",
                                spec.label()
                            );
                        }
                    }
                    if let Some(h2) = handle_in {
                        log_info!(
                            Component::Bgp,
                            "peer {}: bidirectional (remote{}); \
                             collision resolution per RFC 4271 section 6.8 on sessions \
                             #{} / #{}",
                            spec.label(),
                            if spec.address.is_some() {
                                " + address"
                            } else if !cfg.listen_addrs.is_empty() {
                                " + listener"
                            } else {
                                ""
                            },
                            h.0,
                            h2.0
                        );
                    }
                    entries.push(PeerEntry {
                        spec: spec.clone(),
                        handle: h,
                        handle_in,
                        auth,
                        gtsm,
                        bfd: None,
                        busy: Arc::new(AtomicBool::new(false)),
                        stop: Arc::new(AtomicBool::new(false)),
                        connector_gen: Arc::new(AtomicU64::new(0)),
                        connector_exited: Arc::new(AtomicU64::new(0)),
                        outbound_lost_collision: Arc::new(AtomicBool::new(false)),
                        admin_down: spec.shutdown.unwrap_or(false),
                        bfd_strict_mode: spec.bfd_strict_mode.unwrap_or(cfg.bfd_strict_mode),
                    })
                }
                Err(e) => {
                    log_error!(
                        Component::Bgp,
                        "peer {}: add_session failed: {}",
                        spec.label(),
                        e
                    );
                    return ExitCode::from(1);
                }
            }
        }
    }

    // The registry is the daemon's live peer set: the inbound gate
    // reads it per accepted connection and the configuration reload
    // rewrites it (add / remove / replace) - see
    // `daemon_peer_reload::BgpReloadContext`.
    let registry: PeerRegistry = Arc::new(RwLock::new(entries));

    // ---- D12.4 observability: filter histograms + session labels. ----
    // The registry exists only when the metrics endpoint is
    // configured - the filter hooks then record per-route evaluation
    // latency into it; without `--metrics-addr` the hooks carry no
    // histogram and the hot path stays free of timing cost.
    let filter_registry: Option<Arc<metrics::FilterMetricsRegistry>> = cfg
        .metrics_addr
        .as_ref()
        .map(|_| Arc::new(metrics::FilterMetricsRegistry::new()));
    // Handle -> configured peer identity. Bidirectional peers carry
    // two sessions per neighbour (RFC 4271 section 6.8 collision resolution):
    // the outbound session the connector owns, and the challenger
    // slot an accepted connection binds to. Both directions share the
    // configured name and a pair key (the outbound handle), so the
    // session views merge them into one neighbour row while the
    // metrics `peer=` label keeps the challenger disambiguated
    // (`<name> (inbound)`) and `session=` keeps the series unique.
    let mut session_ident_map: HashMap<u64, crate::show::SessionIdent> = HashMap::new();
    for e in registry.read().unwrap().iter() {
        use crate::show::{SessionDirection, SessionIdent};
        let inbound_only = !e.spec.is_outbound();
        session_ident_map.insert(
            e.handle.0,
            SessionIdent {
                name: e.spec.label().to_string(),
                direction: if inbound_only {
                    SessionDirection::Inbound
                } else {
                    SessionDirection::Outbound
                },
                pair: e.handle.0,
            },
        );
        if let Some(h2) = e.handle_in {
            session_ident_map.insert(
                h2.0,
                SessionIdent {
                    name: e.spec.label().to_string(),
                    direction: SessionDirection::Inbound,
                    pair: e.handle.0,
                },
            );
        }
    }

    // ---- Live policy state (route-maps, lists, per-session
    // filters) ----
    // One swap boundary behind two dispatch hooks: the daemon
    // installs the hooks once here, and a configuration reload
    // re-compiles the state and swaps it (see
    // `daemon_peer_reload::BgpReloadContext::reload_peers`) -
    // route-map and filter changes apply without restarting a single
    // session.
    let live_policy: daemon_policy::SharedPolicyState = Arc::new(RwLock::new(Arc::new(
        match daemon_policy::build_live_policy_state(cfg, filter_registry.as_ref(), None, |idx| {
            registry
                .read()
                .unwrap()
                .get(idx)
                .map(|e| (e.handle.0, e.handle_in.map(|h| h.0)))
        }) {
            Ok(state) => state,
            Err(e) => return daemon_policy::policy_error(e),
        },
    )));
    let route_dispatch = daemon_policy::LiveRouteMapDispatch::new(Arc::clone(&live_policy));
    {
        let mut r = router.write().unwrap();
        // The route-map dispatch comes first - the same chain order
        // the static shape had: route-maps, then the router-wide ROA
        // validation hook, then the per-session filter DSL.
        r.hooks_mut().import.push(Box::new(route_dispatch.clone()));
        r.hooks_mut().export.push(Box::new(route_dispatch.clone()));
    }
    if !cfg.route_maps.is_empty() {
        let bound_imports = cfg.peers.iter().filter(|p| p.import.is_some()).count();
        let bound_exports = cfg.peers.iter().filter(|p| p.export.is_some()).count();
        log_info!(
            Component::Policy,
            "policy:      {} route-maps, {} import / {} export bindings",
            cfg.route_maps.len(),
            bound_imports,
            bound_exports
        );
    }

    // ---- ROA / RFC 6811 prefix-origin validation ----
    // Build the table even when `roa_validate` is off so the filter
    // DSL's `roa.state` accessor still works. The table lives in a
    // shared `RoaStore`: the static [[roa]] entries
    // seed the store's config layer and the RTR client thread (below,
    // D2.4) applies cache syncs on top - the filter contexts see both
    // through one snapshot handle.
    let roa_table = match daemon_policy::build_roa_table(cfg) {
        Ok(t) => t,
        Err(e) => return daemon_policy::policy_error(e),
    };
    // Embedded (multi-protocol) mode shares the supervisor's router-wide
    // store so `show roa` / `lr_roa_entries` see the loader-populated
    // table and the Babel filters validate against the same snapshot.
    // Standalone BGP keeps its own store.
    let roa_store = match &host {
        Some(h) => h
            .runtime
            .roa_store
            .clone()
            .unwrap_or_else(|| std::sync::Arc::new(lr_bgp::RoaStore::new())),
        None => std::sync::Arc::new(lr_bgp::RoaStore::new()),
    };
    // Advanced ROA loading: the inline `[[roa]]` tables
    // and the per-source loader threads share one `RoaLayerRegistry`.
    // The registry recomputes the union (deduplicated, sorted) and
    // swaps it into the live `RoaStore` on every change - both at
    // startup (here) and on every SIGHUP-driven reload (below).
    let roa_layer_registry = std::sync::Arc::new(std::sync::Mutex::new(
        daemon_roa_loader::RoaLayerRegistry::new(),
    ));
    {
        let inline = roa_table.entries().to_vec();
        let count = inline.len();
        roa_layer_registry
            .lock()
            .unwrap()
            .replace_inline(inline, &roa_store);
        if count > 0 {
            log_info!(
                Component::Rpki,
                "roa:         {} inline entries, validate={} (action: {})",
                count,
                cfg.roa_validate,
                cfg.roa_invalid_action
            );
        }
    }
    if let Some(cache) = &cfg.rpki.cache {
        log_info!(
            Component::Rpki,
            "rpki:        cache {} (refresh {}s, retry {}s, expire {}s)",
            cache,
            cfg.rpki
                .refresh_interval
                .unwrap_or(lr_bgp::rtr::client::DEFAULT_REFRESH_INTERVAL),
            cfg.rpki
                .retry_interval
                .unwrap_or(lr_bgp::rtr::client::DEFAULT_RETRY_INTERVAL),
            cfg.rpki
                .expire_interval
                .unwrap_or(lr_bgp::rtr::client::DEFAULT_EXPIRE_INTERVAL)
        );
    }
    // Install the import hook whenever `roa_validate` is on AND
    // any source of ROA data exists: inline `[[roa]]` tables, a
    // `[[bgp.roa_source]]` loader, or a `[bgp.rpki]` RTR cache
    // (issue #100 - the loader sources will populate the store
    // asynchronously after startup, so we install the hook before
    // the first load lands).
    let has_roa_data =
        !roa_store.is_empty() || !cfg.roa_sources.is_empty() || cfg.rpki.cache.is_some();
    if cfg.roa_validate && has_roa_data {
        // Install the built-in import hook (RFC 6811 validation is
        // router-wide: it must run for every BGP session, not just one
        // peer) - the one construction the reload's in-place
        // replacement shares (daemon_policy::build_roa_import_hook).
        let mut r = router.write().unwrap();
        match daemon_policy::build_roa_import_hook(
            &cfg.roa_invalid_action,
            &roa_store,
            filter_registry.as_ref(),
        ) {
            Ok(hook) => r.hooks_mut().import.push(hook),
            Err(e) => log_error!(Component::Rpki, "{e}"),
        }
    }

    // ---- BIRD-like filter DSL ([[filter]] tables). ----
    // The per-session dispatch through the live policy state: bound
    // sessions evaluate their `import_filter` / `export_filter`
    // bodies, everyone else passes through. A reload re-binds by
    // swapping the state.
    {
        let filter_ctx = std::sync::Arc::new(daemon_policy::DaemonFilterContext::new(
            std::sync::Arc::clone(&roa_store),
        ));
        let dispatch = daemon_policy::LiveFilterDispatch::new(
            Arc::clone(&live_policy),
            std::sync::Arc::clone(&filter_ctx),
        );
        let mut r = router.write().unwrap();
        r.hooks_mut().import.push(Box::new(dispatch.clone()));
        r.hooks_mut().export.push(Box::new(dispatch));
        let bound = cfg
            .peers
            .iter()
            .any(|p| p.import_filter.is_some() || p.export_filter.is_some());
        if bound || !cfg.filters.is_empty() {
            // Keep the historical `N compiled, X import / Y export
            // bindings` shape - the interop lab greps it and
            // docs/examples/filter_dsl_roa.md documents it; the
            // per-session dispatch note rides along after the counts.
            let bound_imports = cfg
                .peers
                .iter()
                .filter(|p| p.import_filter.is_some())
                .count();
            let bound_exports = cfg
                .peers
                .iter()
                .filter(|p| p.export_filter.is_some())
                .count();
            log_info!(
                Component::Policy,
                "filters:     {} compiled, {} import / {} export bindings \
                 (per-session dispatch)",
                cfg.filters.len(),
                bound_imports,
                bound_exports
            );
        }
    }

    // ---- RFC 8326 Graceful Session Shutdown (default-on for BGP). ----
    // The community (`GRACEFUL_SHUTDOWN` / `0xFFFF:0000`) is honoured on
    // three surfaces, all gated by the global `bgp graceful_shutdown`
    // knob (default on - RFC 8326 section 4 frames the receiver procedure as a
    // SHOULD and FRR ships `bgp graceful-shutdown` opt-in; we follow the
    // same split between "honour the signal" (on by default) and
    // "enter maintenance mode" (an operator action, out of scope here)):
    //
    //   section 3.1 sender side (export hook) - any route that carries the
    //     community has its LOCAL_PREF set to zero before advertisement,
    //     so receivers prefer alternatives before the session actually
    //     goes down. Per-peer `graceful_shutdown = false` exempts that
    //     neighbor's sessions from the rewrite.
    //   section 4.1 receiver side (import hook) - an imported route carrying
    //     the community has its LOCAL_PREF lowered to the RECOMMENDED 0,
    //     which also propagates to downstream iBGP speakers.
    //   section 4 best path - a tagged route is the least preferred for its
    //     prefix (set alongside the other global knobs above).
    //
    // All three are idempotent and free for routes without the
    // community. The hooks install unconditionally for BGP and carry
    // the shared `gs_enabled` flag (the damping hook's pattern):
    // `graceful_shutdown = false` leaves them inert - the plain
    // RFC 4271 decision process with the community inert for selection
    // - and a configuration reload flips the flag in place instead of
    // rebuilding the chain. Embedders that want a different policy can
    // still replace the hook chain.
    let gs_enabled = Arc::new(AtomicBool::new(false));
    if cfg.runs_protocol("bgp") {
        gs_enabled.store(cfg.graceful_shutdown, Ordering::Relaxed);
        let exempt_count = gs_exempt_sessions.read().unwrap().len();
        {
            let mut r = router.write().unwrap();
            r.hooks_mut().export.push(Box::new(
                lr_policy::hooks::GracefulShutdownExportHook::with_shared_exempt_sessions(
                    Arc::clone(&gs_exempt_sessions),
                )
                .with_shared_enabled(Arc::clone(&gs_enabled)),
            ));
            r.hooks_mut().import.push(Box::new(
                lr_policy::hooks::GracefulShutdownImportHook::new()
                    .with_shared_enabled(Arc::clone(&gs_enabled)),
            ));
        }
        if cfg.graceful_shutdown {
            if exempt_count > 0 {
                log_info!(
                    Component::Bgp,
                    "rfc8326:      graceful-shutdown hooks installed (export + import; \
                     {exempt_count} exempt session(s))"
                );
            } else {
                log_info!(
                    Component::Bgp,
                    "rfc8326:      graceful-shutdown hooks installed (export + import)"
                );
            }
        } else {
            log_info!(
                Component::Bgp,
                "rfc8326:      graceful-shutdown disabled (bgp graceful_shutdown = false); \
                 the hooks stay installed but inert - a reload arms them in place"
            );
        }
    }

    // ---- RFC 2439 Route Flap Damping (opt-in via [damping]). ----
    // The damping crate shipped in rc.3 as dead code - wiring it into
    // the daemon import chain is. Off by default:
    // RFC 7196 section 3 documents that RFC 2439 defaults are harmful on
    // Internet-facing eBGP, so the operator must explicitly opt in
    // with `[damping] enabled = true`. When enabled, the daemon
    // installs a `DampingImportHook` on the import chain and spawns
    // a decay ticker thread that periodically calls
    // `DampingTable::decay_all` so suppressed prefixes re-emerge
    // as the figure-of-merit decays below the reuse threshold.
    //
    // SIGHUP-driven toggle: the hook
    // carries a shared `enabled` flag the reload path flips, so a
    // SIGHUP can turn damping *off* mid-run (the hook pass-throughs
    // and the decay thread exits) and *back on* later (the hook
    // resumes gating and a fresh decay thread is spawned). The
    // shared `Arc<Mutex<Option<DampingController>>>` below is
    // cloned into the reload closure so `reload_config` can
    // transition between `Some` (damping on) and `None` (damping
    // off) without the daemon's I/O paths ever taking the lock.
    let damping_state: Arc<Mutex<Option<DampingController>>> = Arc::new(Mutex::new(None));
    if cfg.damping.enabled {
        let table = match lr_damping::DampingTable::new(cfg.damping.config.clone()) {
            Ok(t) => Arc::new(Mutex::new(t)),
            Err(e) => {
                log_error!(Component::Policy, "rfc2439: refusing [damping] config: {e}");
                return ExitCode::FAILURE;
            }
        };
        let enabled = Arc::new(AtomicBool::new(true));
        let decay_stop = Arc::new(AtomicBool::new(false));
        let hook = lr_policy::hooks::DampingImportHook::with_enabled(
            Arc::clone(&table),
            Arc::clone(&enabled),
        );
        let held = hook.held_routes();
        {
            let mut r = router.write().unwrap();
            r.hooks_mut().import.push(Box::new(hook));
        }
        spawn_damping_decay_thread(
            Arc::clone(&table),
            Arc::clone(&held),
            Arc::clone(&decay_stop),
            cfg.damping.config.decay_interval_s,
            Arc::clone(&router),
        );
        *damping_state.lock().unwrap() = Some(DampingController {
            enabled,
            decay_stop,
            table,
            held,
        });
        log_info!(
            Component::Policy,
            "rfc2439:      route flap damping enabled (suppress={}, reuse={}, decay={}s)",
            cfg.damping.config.suppress_threshold,
            cfg.damping.config.reuse_threshold,
            cfg.damping.config.decay_interval_s,
        );
    }

    // ---- Peer-level flap suppression. ----
    // Opt-in via [bgp.peer_health] rollout = "observe" | "shadow" |
    // "shadow-best-path" | "limited" | "full". Installs a
    // PeerHealthImportHook on the import chain and spawns a ticker
    // thread that calls PeerHealthTable::tick every tick_interval_s.
    //
    // In `shadow-best-path` mode, also installs a
    // PeerHealthShadowSelectionHook on the selection chain - it
    // records the divergence between the standard and tiered
    // orderings without affecting routing (issue #99 section Rollout
    // phase 3). The divergence counter is surfaced by
    // `lrctl show peer-health`.
    //
    // A `PeerHealthTableLookup` adapter is installed on the router
    // via `set_peer_health_lookup` so `reselect` can query the
    // **current** per-(peer, AFI/SAFI) tier dynamically (not a
    // stamp frozen at import time) and exclude stale paths from
    // ECMP / add-path.
    //
    // The table Arc is captured into `peer_health_table` so the
    // Runtime (and thus the runtime API's `show peer-health`) can
    // read it.
    let mut peer_health_table: Option<Arc<Mutex<lr_peer_health::PeerHealthTable>>> = None;
    if cfg.peer_health.is_enabled() {
        let mode = cfg.peer_health.rollout_mode();
        let mut ph_cfg = cfg.peer_health.config.clone();
        ph_cfg.rollout = mode;
        let table = Arc::new(Mutex::new(lr_peer_health::PeerHealthTable::new(ph_cfg)));
        let import_hook = lr_policy::hooks::PeerHealthImportHook::new(Arc::clone(&table));
        {
            let mut r = router.write().unwrap();
            r.hooks_mut().import.push(Box::new(import_hook));
            // Install the dynamic peer-health lookup so `reselect`
            // queries the live table for each candidate's current
            // tier and stale state.
            // Shadow modes return L0 from `tier()` so routing is
            // unaffected; the lookup is still installed so
            // `lrctl show peer-health` and the shadow selection hook
            // can observe the internal state.
            let lookup: Arc<dyn PeerHealthLookup> =
                Arc::new(peer_health_view::PeerHealthTableLookup {
                    table: Arc::clone(&table),
                });
            r.set_peer_health_lookup(Some(lookup));
            // In shadow-best-path mode, also install the shadow
            // selection hook that records would-be-best-path
            // divergences. The hook always returns None so the
            // default comparator runs unchanged - routing is
            // unaffected.
            if mode == lr_peer_health::RolloutMode::ShadowBestPath {
                let shadow_hook =
                    lr_policy::hooks::PeerHealthShadowSelectionHook::new(Arc::clone(&table));
                r.hooks_mut().selection.push(Box::new(shadow_hook));
            }
        }
        let tick_interval = cfg.peer_health.config.tick_interval_s;
        let tick_table = Arc::clone(&table);
        std::thread::Builder::new()
            .name("lr-peer-health-tick".into())
            .spawn(move || {
                // TIME BASE: the import hook derives `now_ms` from
                // `route.age_ms` - the router's monotonic
                // milliseconds-since-daemon-start. The ticker must
                // share that base (mirroring the damping decay
                // thread's pattern).
                let base = WallClock::now();
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(tick_interval.max(1)));
                    if let Ok(mut t) = tick_table.lock() {
                        let now_ms = base.elapsed().as_millis() as u64;
                        t.tick(now_ms);
                    }
                }
            })
            .expect("spawn peer-health tick thread");
        log_info!(
            Component::Policy,
            "issue-99:     peer-health flap suppression enabled (rollout={})",
            mode.name(),
        );
        // Hand the table Arc to the Runtime so the API's
        // `show peer-health` can read it. The hook (installed on
        // the router's import chain) holds another clone; the
        // ticker thread holds a third. The local `table` binding
        // is consumed by this move.
        peer_health_table = Some(table);
    }

    // ---- Banner. ----
    // The multi-protocol supervisor already printed the process banner
    // (protocol set, router-id, install, platform); the engine banner
    // then carries only the BGP-specific lines.
    if host.is_none() {
        println!("librouting daemon (lr-daemon)");
    }
    println!("  bgp engine: local AS AS{}", cfg.local_as);
    println!("  router-id:   {}", rid);
    println!(
        "  ebgp policy: {}",
        if cfg.ebgp_policy == "accept-all" {
            "accept-all (RFC 8212 insecure-mode)"
        } else {
            "rfc8212 (default deny-in/deny-out)"
        }
    );
    println!("  peers:       {}", registry.read().unwrap().len());
    for e in registry.read().unwrap().iter() {
        // The collision-group label surfaces whether RFC 4271 section 6.8
        // resolution is in play for this peer: a bidirectional peer
        // (handle_in is Some) carries the challenger session that
        // lets two simultaneous dials converge to one Established.
        let direction = if e.handle_in.is_some() {
            "bidirectional"
        } else if e.spec.is_outbound() {
            "outbound"
        } else if e.spec.is_inbound() {
            "inbound"
        } else {
            "any"
        };
        println!(
            "    #{} {} AS{} ({})",
            e.handle.0,
            e.label(),
            cfg.effective_peer_as(&e.spec),
            direction,
        );
    }
    println!("  networks:    {:?}", cfg.networks);
    println!("  install:     {}", cfg.install_kernel);
    println!(
        "  ebgp:        policy={} enforce_first_as={} compare_routerid={}",
        cfg.ebgp_policy, cfg.enforce_first_as, cfg.bestpath_compare_routerid
    );
    // The full best-path selection posture, split across two lines an
    // operator can audit at a glance; each short name is the label
    // the reload report uses for the same knob. `graceful_shutdown`
    // prints under the RFC 8326 line above; `compare_routerid` prints
    // on the ebgp line.
    println!(
        "  best-path:   always-compare-med={} med-missing-as-worst={} as-path-confed={}",
        cfg.always_compare_med, cfg.missing_med_as_infinity, cfg.count_confed_in_path_len
    );
    println!(
        "               ebgp-over-ibgp={} igp-metric={} next-hop-self={}",
        cfg.prefer_externals, cfg.compare_igp_metric, cfg.prefer_next_hop_self
    );
    println!("  ipv4-unicast: default={}", cfg.default_ipv4_unicast);
    let allowas_label = if cfg.allow_local_as == u32::MAX {
        "any".to_string()
    } else {
        cfg.allow_local_as.to_string()
    };
    println!("  allow-local-as: {}", allowas_label);
    println!("  soft-reconfig-in: {}", cfg.soft_reconfig_inbound);
    {
        // Exchange plane posture at startup (feature `exchange-plane`
        // builds only; a feature-less binary fails earlier on the flag).
        let xp = cfg.exchange_plane || cfg.peers.iter().any(|p| p.exchange_plane == Some(true));
        println!(
            "  exchange-plane: {}{}",
            if xp { "on" } else { "off" },
            if cfg.exchange_plane_keys.is_empty() {
                String::new()
            } else {
                format!(" ({} key(s))", cfg.exchange_plane_keys.len())
            }
        );
    }
    {
        // RFC 7752 BGP-LS posture. The
        // banner mirrors the exchange-plane line: shows the master
        // toggle, the speaker identity (AS, BGP-LS ID) and the area
        // subset (or "(all)" when the operator left `areas` empty).
        if cfg.bgp_ls.enabled {
            let as_n = cfg.bgp_ls.effective_as_number(cfg.local_as);
            let areas = if cfg.bgp_ls.areas.is_empty() {
                "(all)".to_string()
            } else {
                cfg.bgp_ls
                    .areas
                    .iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            // The Instance-ID surfaces in the banner only when the
            // operator pinned a non-zero value (RFC 9552 section 3.2's
            // single-instance default of 0 is the no-news case and
            // stays out of the banner so the default `--bgp-ls`
            // output stays byte-identical to the previous form).
            if cfg.bgp_ls.bgp_ls_instance_id != 0 {
                println!(
                    "  bgp-ls:       on (AS={} BGP-LS-ID={} Instance-ID={} areas={})",
                    as_n, cfg.bgp_ls.bgp_ls_id, cfg.bgp_ls.bgp_ls_instance_id, areas
                );
            } else {
                println!(
                    "  bgp-ls:       on (AS={} BGP-LS-ID={} areas={})",
                    as_n, cfg.bgp_ls.bgp_ls_id, areas
                );
            }
        } else {
            println!("  bgp-ls:       off");
        }
    }
    println!("  platform:    {}", lr_osroute::PLATFORM_NAME);

    // Locally originated networks. The string list is kept around so
    // reloads can diff old vs new (SIGHUP / runtime API `reload`).
    let current_networks = Arc::new(Mutex::new(network_reload_state(cfg)));
    {
        let mut r = router.write().unwrap();
        for net in &cfg.networks {
            match Prefix::from_str(net) {
                Ok(p) => {
                    let (p, family) = originate_family_for(p);
                    let nh = originate_next_hop(cfg, family);
                    // (defects.txt L75): FRR `network PREFIX
                    // route-map NAME` qualifier. Look up the per-network
                    // route-map in `[[bgp.network_route_map]]` and apply
                    // it at origination (RFC 4271 section 9.1.2.1 - set
                    // actions rewrite the route before it enters the
                    // Loc-RIB; deny verdict suppresses origination).
                    // When no route-map is configured for this prefix,
                    // `originate_family` keeps the historical
                    // behaviour (route installed with default
                    // attributes). The finalize step already
                    // guaranteed that a referenced route-map name
                    // exists, so a missing lookup here is a daemon bug.
                    let route_map_name = cfg
                        .network_route_maps
                        .iter()
                        .find(|nr| nr.prefix.as_deref() == Some(net))
                        .and_then(|nr| nr.route_map.as_deref());
                    if let Some(name) = route_map_name {
                        let rm = live_policy.read().unwrap().route_map(name);
                        if let Some(rm) = rm {
                            match r.originate_family_with_route_map(
                                p,
                                family,
                                nh,
                                &rm,
                                &route_dispatch as &dyn lr_policy::action::MatchResolver,
                            ) {
                                Some(_) => log_info!(
                                    Component::Bgp,
                                    "originating {} (route-map {})",
                                    p,
                                    name
                                ),
                                None => log_info!(
                                    Component::Bgp,
                                    "network {} suppressed by route-map {} (deny verdict)",
                                    p,
                                    name
                                ),
                            }
                        } else {
                            // finalize_network_route_maps rejects unknown
                            // route-map names at startup; this branch is
                            // a daemon bug - fall back to plain
                            // origination so the route still lands.
                            r.originate_family(p, family, nh);
                            log_error!(
                                Component::Bgp,
                                "network {}: route-map '{}' not found in PolicySet \
                                 (originate unchanged; finalize should have caught this)",
                                p,
                                name
                            );
                        }
                    } else {
                        r.originate_family(p, family, nh);
                        log_info!(Component::Bgp, "originating {}", p);
                    }
                }
                Err(_) => log_error!(
                    Component::Bgp,
                    "invalid network '{}' (finalize should have caught this)",
                    net
                ),
            }
        }
        // RFC 8277 labelled networks: each entry is "<prefix> <labels>"
        // where labels is a comma-separated list of 20-bit values. The
        // family is derived from the prefix (v4 -> IPV4_LABELED_UNICAST,
        // v6 -> IPV6_LABELED_UNICAST). Requires `mp-family
        // ipv4-labeled-unicast` (or v6) on the peer to be advertised.
        for entry in &cfg.labeled_networks {
            match parse_labeled_network(entry) {
                Ok((p, labels)) => {
                    let family = match p.addr {
                        IpAddr::V4(_) => NlriFamily::IPV4_LABELED_UNICAST,
                        IpAddr::V6(_) => NlriFamily::IPV6_LABELED_UNICAST,
                    };
                    let nh = originate_next_hop(cfg, family);
                    r.originate_labeled(p, family, labels, nh);
                    log_info!(Component::Bgp, "originating labelled {}", p);
                }
                Err(msg) => log_error!(
                    Component::Bgp,
                    "invalid labeled_network '{}' (finalize should have \
                     caught this): {}",
                    entry,
                    msg
                ),
            }
        }
        // MRT feed (issue #101 "Benchmark Based on Real Data" feed
        // path): install every route from a TABLE_DUMP_V2 RIB dump
        // into the Loc-RIB, preserving the dump's path attributes.
        // The daemon's existing BGP export path advertises them to
        // peers as if learned from a session; the harness in
        // `tests/bench/real_data.sh` uses this to feed a real
        // public routing table to a reference implementation for
        // cross-implementation comparison. A feed that fails to
        // load is fatal at startup - the operator asked for the
        // dump by name, so a daemon that keeps running without it
        // silently voids the comparison the same way a failed API
        // or metrics bind does (both return their own exit code 1).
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

    let running = match &host {
        Some(h) => Arc::clone(&h.runtime.running),
        None => Arc::new(AtomicBool::new(true)),
    };
    // The supervisor's shared ticker waits on this counter at shutdown
    // when the BGP engine is embedded; standalone owns both sides.
    let live_sessions = match &host {
        Some(h) => Arc::clone(&h.live_sessions),
        None => Arc::new(AtomicUsize::new(0)),
    };

    // ---- BFD fast-fail supervisor (RFC 5880/5881/5883, W1.3). ----
    // One session per `bfd = true` peer; a BFD Down tears the BGP
    // session immediately instead of waiting out the hold timer.
    // Fails closed: configured BFD that cannot bind is fatal. The
    // supervisor handle stays alive for the configuration reload
    // (peer membership and timer re-pointing ride its command
    // channel).
    let bfd_supervisor = Arc::new(Mutex::new(daemon_bfd::BfdSupervisor::new(
        cfg.bfd_min_tx_ms,
        cfg.bfd_min_rx_ms,
        cfg.bfd_multiplier,
        Arc::clone(&running),
    )));
    {
        // Validation first (fail closed before any bind), then the
        // adds - the same two-phase shape the reload runs.
        for entry in registry.read().unwrap().iter() {
            if !cfg.effective_bfd(&entry.spec) {
                continue;
            }
            let Some(peer_ip) = expected_peer_ip(&entry.spec) else {
                log_error!(
                    Component::Bfd,
                    "peer {}: bfd requires a resolvable peer address \
                     ('remote' host or 'address')",
                    entry.label()
                );
                return ExitCode::from(2);
            };
            if dial_local_address(cfg, &entry.spec, peer_ip.is_ipv6()).is_none() {
                log_error!(
                    Component::Bfd,
                    "peer {}: bfd requires a local address of the peer's \
                     family (--local-address / local_address; \
                     local_address_v6 for an IPv6 peer)",
                    entry.label()
                );
                return ExitCode::from(2);
            }
        }
        // The snapshot breaks the lock chain: the write-back below
        // must not run under the read guard (the registry RwLock is
        // not re-entrant - a write under a live read guard on the
        // same thread deadlocks the startup).
        let snapshot: Vec<PeerEntry> = registry.read().unwrap().clone();
        let bfd_count = snapshot
            .iter()
            .filter(|e| cfg.effective_bfd(&e.spec))
            .count();
        if bfd_count > 0 {
            log_info!(
                Component::Bfd,
                "{} session(s), min tx {} ms, min rx {} ms, multiplier {}",
                bfd_count,
                cfg.bfd_min_tx_ms,
                cfg.bfd_min_rx_ms,
                cfg.bfd_multiplier
            );
            let mut assigned: Vec<(String, daemon_bfd::BfdFlags)> = Vec::new();
            {
                let mut supervisor = bfd_supervisor.lock().unwrap();
                for entry in &snapshot {
                    if !cfg.effective_bfd(&entry.spec) {
                        continue;
                    }
                    let peer_ip = expected_peer_ip(&entry.spec).expect("validated above");
                    let local_ip = dial_local_address(cfg, &entry.spec, peer_ip.is_ipv6())
                        .expect("validated above");
                    let spec = daemon_bfd::BfdPeerSpec {
                        label: entry.label().to_string(),
                        peer_ip: to_std_ip(peer_ip),
                        local_ip: to_std_ip(local_ip),
                        mode: if cfg.effective_bfd_multihop(&entry.spec) {
                            lr_osroute::bfd_transport::BfdMode::Multihop
                        } else {
                            lr_osroute::bfd_transport::BfdMode::SingleHop
                        },
                    };
                    match supervisor.add_peer(spec) {
                        Ok(flags) => assigned.push((entry.label().to_string(), flags)),
                        Err(e) => {
                            log_error!(Component::Bfd, "{e}");
                            return ExitCode::from(1);
                        }
                    }
                }
            }
            for (label, flags) in assigned {
                registry
                    .write()
                    .unwrap()
                    .iter_mut()
                    .find(|e| e.label() == label)
                    .expect("the entry exists")
                    .bfd = Some(flags);
            }
        }
    }

    // Whether this engine is embedded in the multi-protocol
    // supervisor (computed before the `match host` below moves fields
    // out of it).
    let embedded = host.is_some();

    // The reactor spawns before the Runtime so the reload context can
    // carry it (the session pump, the close handshake and the listener
    // detach/attach all ride its submission channel).
    let reactor = bgp_reactor::BgpReactor::spawn(Arc::clone(&router), Arc::clone(&running));

    // The session-label map moves into whichever Runtime this engine
    // uses; the Arc is created here so the reload context can share
    // it.
    let session_idents_arc = Arc::new(Mutex::new(session_ident_map));

    // Engine-level reload closures. The BGP engine registers its
    // peer-set reload below (after the reload context exists); the
    // standalone daemon's reload closure and the multi-protocol
    // supervisor's shared one both drain this registry after the
    // fresh configuration validates.
    let engine_reloads_cell: Arc<Mutex<Vec<EngineReloadFn>>> = Arc::new(Mutex::new(Vec::new()));

    // ---- Runtime: standalone builds its own (reload over its own
    // router, empty status lines); an embedded engine shares the
    // supervisor's runtime - one running flag, one reload closure, one
    // status registry for the whole combination.
    // RPKI-RTR cache client ([bgp.rpki], RFC 8210 -):
    // one thread per configured cache, syncing ROA deltas into the
    // shared store. The handle is created before the runtime so the
    // API `status` command can render the live state; the thread uses
    // the same running flag as the rest of the daemon.
    let rpki = cfg.rpki.cache.as_ref().map(|cache| {
        daemon_rpki::spawn_rpki(
            std::sync::Arc::clone(&roa_store),
            cache.clone(),
            cfg.rpki
                .refresh_interval
                .unwrap_or(lr_bgp::rtr::client::DEFAULT_REFRESH_INTERVAL),
            cfg.rpki
                .retry_interval
                .unwrap_or(lr_bgp::rtr::client::DEFAULT_RETRY_INTERVAL),
            cfg.rpki
                .expire_interval
                .unwrap_or(lr_bgp::rtr::client::DEFAULT_EXPIRE_INTERVAL),
            Arc::clone(&running),
        )
    });
    // Advanced ROA loading: one thread per configured
    // `[[bgp.roa_source]]` entry. Each thread reads / fetches its
    // source on the configured cadence, parses the body with the
    // source's format, and feeds the entries to the shared
    // `RoaLayerRegistry`. The registry recomputes the union and
    // atomically swaps the merged table into the live `RoaStore`
    // (the same snapshot discipline the RTR client upholds per
    // sync). The handles stay alive across SIGHUP reloads (the
    // operator may reconfigure the source list); the reload path
    // sends `Repoint` / `Shutdown` commands through the control
    // channels.
    let mut roa_loader_handles: Vec<daemon_roa_loader::RoaLoaderHandle> = Vec::new();
    for spec in cfg.roa_sources.iter().cloned() {
        match daemon_roa_loader::spawn_roa_loader(
            spec,
            std::sync::Arc::clone(&roa_store),
            std::sync::Arc::clone(&roa_layer_registry),
            Arc::clone(&running),
        ) {
            Ok(handle) => roa_loader_handles.push(handle),
            Err(e) => {
                log_error!(Component::Rpki, "error: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if !roa_loader_handles.is_empty() {
        log_info!(
            Component::Rpki,
            "roa-source:  {} source{} configured",
            roa_loader_handles.len(),
            if roa_loader_handles.len() == 1 {
                ""
            } else {
                "s"
            }
        );
    }
    // Captures for the engine's embedded reload closure below: the
    // router and the peer-health table move into the standalone
    // Runtime's fields here, so the clones must happen before the
    // move (the embedded closure applies the same daemon-level
    // re-syncs the standalone daemon passes to `reload_config`).
    let engine_router = Arc::clone(&router);
    let engine_peer_health = peer_health_table.clone();
    let runtime = match &host {
        Some(h) => {
            // Embedded (multi-protocol supervisor): hand the D12.4
            // observability state to the supervisor's runtime before
            // reporting Started - it spawns the metrics endpoint only
            // after every engine is up, so the registry and labels are
            // in place by the first scrape.
            *h.runtime.filter_metrics.lock().unwrap() = filter_registry.clone();
            *h.runtime.session_idents.lock().unwrap() = session_idents_arc.lock().unwrap().clone();
            Arc::clone(&h.runtime)
        }
        None => {
            // daemon-wide drain: install the drain gate on the
            // router's import chain BEFORE the Runtime takes ownership
            // of the Arc. Returns None in immediate mode.
            let shutdown = build_shutdown(cfg, &router);
            Arc::new(Runtime {
                event_bus: lr_router::event_bus::EventBus::new(),
                kernel_mirror: std::sync::OnceLock::new(),
                reload_gate: Arc::new(Mutex::new(())),
                reload_in_flight: Arc::new(AtomicBool::new(false)),
                reload: Arc::new({
                    let router = Arc::clone(&router);
                    let current_networks = Arc::clone(&current_networks);
                    let config_path = cfg.config_path.clone();
                    let config_dialect = cfg.config_dialect.clone();
                    // The running identity the fresh parse seeds (the
                    // same values the snapshot parse used, so both
                    // sides of every diff parse the file through one
                    // shape).
                    let identity = crate::daemon_config::ReloadIdentity::from_config(cfg);
                    let surface_engines =
                        crate::daemon_static_surface::SurfaceEngines::from_protocols(
                            &cfg.protocol_set(),
                        );
                    // The daemon-owned surfaces no reload re-applies
                    // (the API socket, the metrics endpoint, the
                    // kernel mirror, the BMP sender, the privilege
                    // drop, startup-only protocol config): the
                    // startup file's own snapshot, so a SIGHUP that
                    // edits one of those keys answers with a
                    // restart-required line instead of applying
                    // nothing in silence. A flag-only key never
                    // enters the comparison (a file-only parse - see
                    // `daemon_static_surface`).
                    let static_surface = cfg.config_path.as_deref().and_then(|path| {
                        crate::daemon_static_surface::DaemonStaticSurface::of_file(
                            path,
                            cfg.config_dialect.as_deref(),
                            &identity,
                            surface_engines,
                        )
                    });
                    let roa_store = Arc::clone(&roa_store);
                    let rpki = rpki.clone();
                    let roa_layer_registry = Arc::clone(&roa_layer_registry);
                    let roa_loader_handles = roa_loader_handles.clone();
                    let damping_state = Arc::clone(&damping_state);
                    let peer_health_table_reload = peer_health_table.clone();
                    let engine_reloads = Arc::clone(&engine_reloads_cell);
                    move || {
                        let engines = engine_reloads.lock().unwrap().clone();
                        let mut lines = reload_config(
                            config_path.as_deref(),
                            config_dialect.as_deref(),
                            &identity,
                            &router,
                            &current_networks,
                            Some(&roa_store),
                            rpki.as_ref(),
                            Some(&roa_layer_registry),
                            &roa_loader_handles,
                            Some(&damping_state),
                            PeerHealthReload::Table(peer_health_table_reload.as_ref()),
                            &engines,
                        );
                        // The daemon-owned surfaces the reload does not
                        // re-apply (the API socket, the metrics
                        // endpoint, the kernel mirror, the BMP sender,
                        // the privilege drop, startup-only protocol
                        // config): one restart-required line per
                        // changed group, the same honesty contract the
                        // protocol surfaces keep. A steady-state reload
                        // over an unedited file stays quiet.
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
                        // The BGP engine reloads the peer set per unit
                        // (add / remove / replace with an RFC 4486 section 4.1
                        // Cease; policy swaps in place), and a
                        // speaker-identity change (local AS / router-id)
                        // is applied as one daemon-wide unit: every
                        // session restarts with the fresh identity, the
                        // safety net re-points and the BGP-LS driver
                        // follows - the daemon process keeps running.
                        lines.push(
                            "reload: note: peer, auth, BFD and policy changes applied per unit; \
                             the router-global posture (RFC 8212, enforce-first-as, bestpath \
                             knobs, graceful shutdown, the safety net, the ROA validation) \
                             applies live and re-evaluates as routes change; a local AS or \
                             router-id change restarts every session with the fresh identity"
                                .into(),
                        );
                        lines
                    }
                }),
                router,
                running: Arc::clone(&running),
                status_lines: Arc::new({
                    let rpki = rpki.clone();
                    let roa_loader_handles = roa_loader_handles.clone();
                    move || {
                        let mut lines = match &rpki {
                            Some(h) => vec![h.status_line()],
                            None => Vec::new(),
                        };
                        for handle in &roa_loader_handles {
                            lines.push(handle.status_line());
                        }
                        lines
                    }
                }),
                roa_len: Some(Arc::new({
                    let roa_store = Arc::clone(&roa_store);
                    move || roa_store.len()
                })),
                roa_store: Some(Arc::clone(&roa_store)),
                peer_health_table,
                filter_metrics: Mutex::new(filter_registry.clone()),
                session_idents: Arc::clone(&session_idents_arc),
                engine_reloads: Arc::new(Mutex::new(Vec::new())),
                protocol_views: Arc::new(crate::proto_views::ProtoViews::new()),
                shutdown,
                speaker_identity: RwLock::new((cfg.local_as, cfg.router_id.clone())),
            })
        }
    };

    // --- Ticker thread: pump the router clock every 50 ms. It is the
    // daemon's sole event publisher - it drains `poll_events`, logs
    // and publishes to the event bus, and the kernel-mirror thread
    // (subscribed to that bus) does the kernel route I/O off the
    // router lock - so the Loc-RIB event order cannot be shuffled
    // across sessions. ---
    // Embedded: the supervisor already spawned one shared ticker (and
    // fed it our live-session counter via the host).
    //
    // The BGP-LS driver lives behind a shared slot (standalone:
    // created here; embedded: the supervisor's slot arrives through
    // the host) so the reload context below can swap it on a
    // speaker-identity change without restarting the ticker.
    let bgp_ls_slot: Arc<Mutex<Option<BgplsDriver>>> = match &host {
        Some(h) => Arc::clone(&h.bgp_ls_slot),
        None => Arc::new(Mutex::new(
            cfg.bgp_ls
                .enabled
                .then(|| BgplsDriver::new(&cfg.bgp_ls, cfg.local_as)),
        )),
    };
    let mut ticker: Option<thread::JoinHandle<()>> = None;
    if host.is_none() {
        ticker = Some(
            match spawn_ticker(
                &runtime,
                cfg,
                Arc::clone(&live_sessions),
                Arc::clone(&bgp_ls_slot),
            ) {
                Ok(handle) => handle,
                Err(e) => return daemon_policy::policy_error(e),
            },
        );
    }

    // ---- Listeners (inbound), if configured. ----
    // Legacy mode (no [[peer]] tables, a single peer): the gate is
    // strict once the single peer's address is known (see
    // [`strict_inbound`]) - only the bare `--listen` form without a
    // peer address keeps the historical accept-any, and `--listen`
    // wins over `--peer` exactly as the historical daemon did.
    // Explicit mode: inbound connections are matched to peers by
    // source address.
    // Each `listen_addr` entry gets its own bound, armed socket - one
    // speaker can serve several addresses at once.
    let mut listeners: Vec<(std::net::TcpListener, String)> = Vec::new();
    // The serving listeners' armed identity - recorded once here and
    // handed to the reload context below, so the reload's diff and
    // restore work from exactly what startup armed, never a
    // re-derivation that could drift from it. Entry `i` pairs with
    // `listeners[i]`; the reactor slot id is filled in when the
    // listener is attached (the attach confirms the registration).
    let mut armed_listeners: Vec<daemon_peer_reload::ArmedListener> = Vec::new();
    // The inbound gate's source-matching strictness for this
    // configuration, derived once at function scope: the armed
    // identity each listener records and the gate closure the
    // reload-context attach builds both read this one value, so the
    // record and the gate cannot disagree (see
    // `ArmedListener::strict`).
    let strict_gate = strict_inbound(cfg);
    if !cfg.listen_addrs.is_empty() {
        // Fail closed: if session authentication is configured but cannot
        // be armed on a listener (missing kernel support, bad key), stop
        // instead of accepting unauthenticated connections. All inbound
        // peers must share one auth configuration - heterogeneous
        // listener keys are future work. One derivation arms every
        // listener socket, exactly like the reload's re-arm.
        let inbound_auth = match listener_auth(cfg, &registry.read().unwrap()) {
            Ok(a) => a,
            Err(e) => {
                log_error!(Component::Daemon, "session auth arming failed: {e}");
                return ExitCode::from(1);
            }
        };
        // RFC 5082 GTSM: arm each listener with the min-TTL filter. Fail
        // closed when the kernel does not support IP_MINTTL - running
        // without the filter would defeat the purpose of configuring
        // GTSM - and when the inbound peers configure different hop
        // counts, the same fail-closed rule the auth set above applies
        // (the filter is one socket option; heterogeneous per-peer hop
        // counts are future work). Like auth, the filter is
        // listener-wide.
        let inbound_gtsm = match listener_gtsm(cfg, &registry.read().unwrap()) {
            Ok(g) => g,
            Err(e) => {
                log_error!(Component::Daemon, "GTSM arming failed: {e}");
                return ExitCode::from(1);
            }
        };
        // Two listen addresses that share one kernel bind slot cannot
        // both serve (a wildcard and a specific address on the same
        // port, a wildcard IPv6 pair with the IPv4 port): refuse the
        // whole table before any socket is bound, naming the pair.
        let resolved: Vec<(String, std::net::SocketAddr)> = cfg
            .listen_addrs
            .iter()
            .filter_map(|a| resolve(a).map(|sa| (a.clone(), sa)))
            .collect();
        for (i, (addr, sockaddr)) in resolved.iter().enumerate() {
            if let Some((other, _)) = resolved[i + 1..]
                .iter()
                .find(|(_, other_sa)| listeners_overlap(*sockaddr, *other_sa))
            {
                log_error!(
                    Component::Daemon,
                    "listen addresses {addr} and {other} overlap (same kernel bind slot); \
                     configure non-overlapping addresses"
                );
                return ExitCode::from(1);
            }
        }
        for listen_addr in cfg.listen_addrs.clone() {
            let sockaddr = match resolve(&listen_addr) {
                Some(a) => a,
                None => {
                    log_error!(Component::Daemon, "cannot resolve {listen_addr}");
                    return ExitCode::from(1);
                }
            };
            let l = match bind_tcp_reuse(sockaddr) {
                Ok(l) => l,
                Err(e) => {
                    log_error!(Component::Daemon, "bind {listen_addr} failed: {e}");
                    return ExitCode::from(1);
                }
            };
            log_info!(Component::Daemon, "listening on {listen_addr}");
            if let Err(e) = lr_osroute::tcp_auth::arm_listener(&l, &inbound_auth) {
                log_error!(Component::Daemon, "session auth arming failed: {e}");
                return ExitCode::from(1);
            }
            if !inbound_gtsm.is_disabled() {
                if let Err(e) = lr_osroute::gtsm::arm_listener_gtsm(&l, &inbound_gtsm) {
                    log_error!(Component::Daemon, "GTSM arming failed: {e}");
                    return ExitCode::from(1);
                }
            }
            if let Err(e) = l.set_nonblocking(true) {
                log_error!(Component::Daemon, "cannot set listener non-blocking: {e}");
                return ExitCode::from(1);
            }
            listeners.push((l, listen_addr));
        }
        if !inbound_auth.is_none() {
            log_info!(
                Component::Daemon,
                "session auth armed ({})",
                inbound_auth.describe()
            );
        }
        if !inbound_gtsm.is_disabled() {
            log_info!(Component::Daemon, "GTSM armed ({inbound_gtsm})");
        }
        armed_listeners = listeners
            .iter()
            .map(|(_, addr)| daemon_peer_reload::ArmedListener {
                addr: addr.clone(),
                auth: inbound_auth.clone(),
                gtsm: inbound_gtsm,
                strict: strict_gate,
                id: usize::MAX, // filled in at the attach below
            })
            .collect();
    }

    // Privileged work is done (the listeners, BFD raw sockets and any
    // TCP-MD5/GTSM arming happened above). Standalone: drop root, then
    // create the management socket as the reduced user. Embedded: the
    // same two steps happen in the supervisor - report readiness and
    // block on the startup gate so every engine binds before the drop
    // and no connector dials before the API socket exists.
    let has_listeners = !listeners.is_empty();
    let standalone = host.is_none();
    match host {
        None => {
            if let Err(e) = do_privdrop(cfg) {
                log_error!(Component::Daemon, "{e}");
                return ExitCode::from(1);
            }
            if let Err(e) = spawn_api(cfg, &runtime) {
                log_error!(Component::Api, "{e}");
                return ExitCode::from(1);
            }
            if let Err(e) = spawn_metrics(cfg, &runtime) {
                log_error!(Component::Metrics, "{e}");
                return ExitCode::from(1);
            }
        }
        Some(h) => {
            let _ = h.report.send(EngineReport::Started);
            if h.gate.wait().is_err() {
                // A sibling engine failed startup; the supervisor
                // already reported it and returns that engine's code.
                log_error!(Component::Bgp, "bgp engine startup aborted");
                return ExitCode::SUCCESS;
            }
        }
    }

    // ---- BGP session reactor. ----
    // One event loop drives every established BGP session: the
    // listener and the connectors submit their connected sockets and
    // the reactor pumps them with readiness events, replacing the
    // thread-per-socket model whose 200 ms read timeout was the poll
    // cadence. See `bgp_reactor.rs` for the design. (The reactor
    // spawns before the Runtime - the reload context carries it.)

    // ---- Configuration reload context (issue #101). ----
    // Everything the peer-level reload drives: the live registry, the
    // reactor, the BFD supervisor handle, the policy swap boundary,
    // the RFC 8326 exemption set, the session labels and the listener
    // state. Built once here; the engine reload closure below and (in
    // multi-protocol mode) the supervisor's daemon-wide reload both
    // reach it through the engine registry.
    {
        // Attach the startup listeners first: the attach confirms
        // each registration (the reactor's own acknowledgement) and
        // returns the slot id the armed identity records, so the
        // reload context is handed exactly what serves - the same
        // record-what-was-armed rule the bind path follows.
        for (i, (listener, _addr)) in listeners.into_iter().enumerate() {
            let gate = build_inbound_gate(
                Arc::clone(&registry),
                strict_gate,
                Arc::clone(&live_sessions),
            );
            match reactor.attach_listener(listener, gate) {
                Ok(id) => armed_listeners[i].id = id,
                Err(e) => {
                    // The reactor thread is gone - the daemon is
                    // exiting anyway (the connectors' completions see
                    // the same).
                    log_error!(Component::Bgp, "listener attach: {e}");
                }
            }
        }
        let router_for_reload = Arc::clone(&runtime.router);
        let reload_ctx: Arc<daemon_peer_reload::BgpReloadContext> =
            Arc::new(daemon_peer_reload::BgpReloadContext {
                rid: Mutex::new(rid),
                bgp_ls_slot: Arc::clone(&bgp_ls_slot),
                router: router_for_reload,
                runtime: Arc::clone(&runtime),
                registry: Arc::clone(&registry),
                reactor: reactor.clone(),
                bfd: Arc::clone(&bfd_supervisor),
                policy: Arc::clone(&live_policy),
                gs_exempt: Arc::clone(&gs_exempt_sessions),
                // The graceful-shutdown flag and the ROA store the
                // posture replay drives: both created earlier in this
                // function (the hooks hold clones of the same Arcs).
                gs_enabled: Arc::clone(&gs_enabled),
                roa_store: Arc::clone(&roa_store),
                session_idents: Arc::clone(&session_idents_arc),
                live_sessions: Arc::clone(&live_sessions),
                listeners: Mutex::new(armed_listeners),
                current_config: Arc::new(Mutex::new(cfg.clone())),
                // Startup handed out collision groups `1..=N`; the
                // reload allocator continues from there and never
                // reuses a value (see `BgpReloadContext`'s field doc).
                next_collision_group: std::sync::atomic::AtomicU64::new(cfg.peers.len() as u64),
            });
        let ctx = Arc::clone(&reload_ctx);
        // Embedded, this engine owns the daemon-level surfaces the
        // standalone daemon passes to `reload_config` as arguments:
        // the damping controller, the ROA layer registry with its
        // loader handles, the RTR client handle and the peer-health
        // table all live in this function and are never surfaced to
        // the supervisor. The engine's reload closure applies the
        // same re-syncs here - without them, a multi-protocol
        // daemon's SIGHUP silently ignored an edited `[damping]`,
        // `[[roa]]`, `[[bgp.roa_source]]`, `[bgp.rpki]` or
        // `[bgp.peer_health]` block (the supervisor passes `None`
        // for all of them, and the wrong restart-required note was
        // the only trace). Standalone, the daemon's own reload
        // closure passes the handles to `reload_config` directly, so
        // the engine closure must stay out or the sections would
        // apply twice.
        let engine_is_embedded = embedded;
        let engine_damping = Arc::clone(&damping_state);
        let engine_roa_store = Arc::clone(&roa_store);
        let engine_roa_registry = Arc::clone(&roa_layer_registry);
        let engine_roa_handles = roa_loader_handles.clone();
        let engine_rpki = rpki.clone();
        let engine_reload: EngineReloadFn =
            Arc::new(move |fresh: &DaemonConfig| -> Result<Vec<String>, String> {
                // The router-global posture validates first (the
                // safety block's finalisation, the ROA hook's compile)
                // and applies last - inside the same reload, after the
                // peer table settles. A validation failure keeps the
                // running configuration entirely, the same atomic
                // contract the peer reload holds; the apply phase is
                // infallible by construction.
                let posture = ctx.posture_plan(fresh)?;
                let lines = ctx.reload_peers(fresh)?;
                let mut out = lines;
                out.extend(ctx.posture_apply(posture));
                if engine_is_embedded {
                    out.extend(resync_damping_reload(
                        &engine_damping,
                        fresh,
                        &engine_router,
                    ));
                    out.extend(resync_roa_reload(
                        fresh,
                        &engine_roa_store,
                        Some(&engine_roa_registry),
                        &engine_roa_handles,
                        engine_rpki.as_ref(),
                    ));
                    out.extend(resync_peer_health_reload(
                        engine_peer_health.as_ref(),
                        fresh,
                    ));
                }
                // The config as last applied becomes the next diff
                // base. `reload_peers` validated the fresh table; the
                // daemon-level sections (networks, statics, ROA...)
                // validated before it ran.
                *ctx.current_config.lock().unwrap() = fresh.clone();
                Ok(out)
            });
        // Standalone: the daemon's own reload closure reads the local
        // cell. Embedded: the supervisor's daemon-wide reload drains
        // the shared runtime's registry.
        engine_reloads_cell
            .lock()
            .unwrap()
            .push(engine_reload.clone());
        if embedded {
            runtime.engine_reloads.lock().unwrap().push(engine_reload);
        }
    }

    // ---- Outbound connectors: one thread per remote peer. ----
    // Legacy listen precedence: with a single peer and --listen, the
    // historical daemon ignored --peer entirely (listen mode wins).
    // This is the config-shape rule (explicit peers and multi-peer
    // sets always dial), independent of the inbound gate's strictness
    // above - a single known-address peer is strict at the gate while
    // its connector still stays suppressed in listen mode.
    let legacy_listen_only = !(cfg.explicit_peers || cfg.peers.len() > 1) && has_listeners;
    if !legacy_listen_only {
        // Source-address compatibility diagnostic: ask the kernel what
        // source IP it would use to reach each outbound peer, and warn
        // at startup when the configured `local_address` is not on the
        // kernel's chosen egress interface. On Windows this is the
        // Strong Host Model symptom - the kernel silently overrides the
        // configured source, the peer sees a TCP from an address it
        // does not expect, and the session bounces with Cease /
        // Connection Collision Resolution (RFC 4486 subcode 7) forever.
        // The diagnostic is a hint, not a gate; the daemon still dials.
        for entry in registry.read().unwrap().iter() {
            if !entry.spec.is_outbound() {
                continue;
            }
            diagnose_source_address(cfg, entry);
        }
        let snapshot: Vec<PeerEntry> = registry.read().unwrap().clone();
        for entry in &snapshot {
            if !entry.spec.is_outbound() {
                continue;
            }
            // FRR `neighbor X shutdown` / BIRD `disabled`: the peer is
            // administratively down. Do NOT spawn the connector - the
            // peer neither dials out nor accepts inbound (the listener
            // gate below). The connector's own loop reads the spec
            // again on every iteration, but never starting the thread
            // keeps the OS resource cost at zero and avoids a busy
            // connect-fail loop. The startup banner prints one line so
            // the operator sees the admin-down state in `lrctl status`
            // output.
            if entry.admin_down {
                log_info!(
                    Component::Bgp,
                    "peer {}: admin-down (shutdown = true); connector stays passive",
                    entry.label()
                );
                continue;
            }
            spawn_connector(&runtime, &reactor, entry, cfg, Arc::clone(&live_sessions));
        }
    }

    // ---- Main thread: supervise; the reactor owns every session
    // and, when configured, the listeners (attached above, inside the
    // reload-context block, so their slot ids are recorded on the
    // armed identities the reload diffs against). ----
    if !has_listeners
        && !registry
            .read()
            .unwrap()
            .iter()
            .any(|e| e.spec.is_outbound())
    {
        log_info!(
            Component::Daemon,
            "no --peer/--listen given; idling (tick loop only)"
        );
    }
    wait_for_shutdown(&runtime);

    // Give live session threads a bounded grace period to flush their
    // close NOTIFICATIONs (RFC 4271 section 6.4) before the process exits.
    let deadline = WallClock::now() + Duration::from_secs(3);
    while live_sessions.load(Ordering::Relaxed) > 0 && WallClock::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    // Stop the BMP sender with the router quiescent: the drain
    // controller closed every session (each close's Peer Down is
    // already queued), so the sender drains its queue and sends the
    // RFC 7854 section 4.5 Termination message before the process
    // exits. Runs in the embedded engine too - an engine's exit tail
    // is the one place its own sender handle lives; a sibling engine
    // still running can only add messages the bounded queue drops,
    // counted as overflow, never a panic.
    if let Some(sender) = bmp_sender.take() {
        sender.close();
    }
    // Join the ticker before the process exits (the pre-wiring shape
    // dropped its handle, so the final drain's kernel cleanup raced
    // the exit). A joined ticker guarantees the flush_rib_for_shutdown
    // withdrawals were published; the bus handshake then waits for
    // the kernel-mirror thread to apply them before returning -
    // bgp_shutdown_cleanup asserts exactly that.
    // Embedded engines never do either: the supervisor owns the shared
    // ticker and closes the shared bus after every engine joined.
    if let Some(t) = ticker.take() {
        let _ = t.join();
        runtime.shutdown_event_bus();
    } else if standalone {
        // A standalone daemon whose ticker was never spawned (startup
        // failed after the runtime existed): close the bus anyway so
        // any subscriber exits rather than waiting on a dead daemon.
        runtime.shutdown_event_bus();
    }
    log_info!(Component::Daemon, "shutdown complete");
    ExitCode::SUCCESS
}

/// The MP-BGP families one peer's session carries, resolving every
/// per-peer override against the `[bgp]` globals - the exact list
/// `build_session_config` advertises in the OPEN. Shared by the
/// session builder and the reload's RFC 2918 refresh fan-out so the
/// two can never drift apart.
pub(crate) fn peer_effective_families(g: &DaemonConfig, p: &PeerSpec) -> Vec<NlriFamily> {
    // RFC 4760 MP-BGP: build the family list from the effective config.
    // The name table lives in `mp_family_from_name`
    // (`DaemonConfig::finalize_mp_families` rejects an unknown name on
    // every load path, so the warn branch below is defence in depth -
    // a finalised configuration cannot reach it).
    //
    // FRR `bgp default ipv4-unicast`: when on (the default -
    // matches FRR and BIRD's MP-BGP capability requirement), ensure
    // IPV4_UNICAST is in the family list so the MP-BGP capability
    // advertises it (BIRD 2 refuses the session without a matching
    // capability). When off, IPV4_UNICAST must be added explicitly to
    // the peer's `mp_families` to be advertised and processed - the
    // FRR `no bgp default ipv4-unicast` posture. The router's FSM
    // additionally gates legacy-section IPv4 NLRI on the same flag
    // (see `PeerConfig::ipv4_unicast_active`).
    let effective_default_ipv4 = p.default_ipv4_unicast.unwrap_or(g.default_ipv4_unicast);
    let families_cfg = p.mp_families.as_ref().unwrap_or(&g.mp_families);
    let mut families = Vec::new();
    for name in families_cfg {
        // RFC 7752 BGP-LS Link-State family.
        // When the operator opts in via `--bgp-ls` / `[bgp_ls]` /
        // `--mp-family bgp-ls`, advertise the AFI=16388 / SAFI=71
        // family on this session. The projection driver (running in
        // the ticker thread) sends incremental UPDATEs as the OSPF
        // LSDB moves; the family advertisement alone is what makes
        // the session a BGP-LS speaker.
        match mp_family_from_name(name) {
            Some(family) => families.push(family),
            None => log_warn!(
                Component::Bgp,
                "peer {}: unknown mp_family '{}' (skipped)",
                p.label(),
                name
            ),
        }
    }
    if effective_default_ipv4 && !families.contains(&NlriFamily::IPV4_UNICAST) {
        // Implicit IPv4 unicast (RFC 4271 default + BIRD capability
        // requirement). Insert at the front so explicit families
        // listed by the operator stay in their original order.
        families.insert(0, NlriFamily::IPV4_UNICAST);
    }
    // RFC 7752 BGP-LS. When the daemon's
    // `[bgp_ls] enabled = true` flag is set, every BGP session
    // additionally advertises the BGP-LS family in OPEN - the
    // projection driver (running in the ticker thread) then pushes
    // incremental UPDATEs to each session that negotiated the
    // family. A peer can opt out per-peer via `--mp-family bgp-ls`
    // only when the global is off; an explicit family list
    // (peer.mp_families = Some(...)) does NOT inherit the global
    // BGP-LS toggle, mirroring how `default_ipv4_unicast` interacts
    // with the explicit list - the operator who set an explicit
    // peer family list is declaring the entire set.
    if g.bgp_ls.enabled && p.mp_families.is_none() && !families.contains(&NlriFamily::BGP_LS) {
        families.push(NlriFamily::BGP_LS);
    }
    families
}

/// The RFC 4271 section 9.2.1.1 interval one session paces its UPDATEs at:
/// the per-peer `mrai_ms` override, else the `[bgp]` global, else the
/// library default `SessionConfig::bgp` picks - 0, the posture FRR
/// ships and BIRD's only option (it has no MRAI). Shared by the
/// session build and the reload apply pass so the two can never
/// disagree about what a configuration resolves to.
pub(crate) fn effective_mrai_ms(g: &DaemonConfig, p: &PeerSpec) -> u64 {
    p.mrai_ms.or(g.mrai_ms).unwrap_or(0)
}

/// Build the `SessionConfig` for one peer, resolving all per-peer
/// overrides against the `[bgp]` globals.
pub(crate) fn build_session_config(g: &DaemonConfig, p: &PeerSpec, rid: RouterId) -> SessionConfig {
    let mut sc = SessionConfig::bgp(Asn(g.local_as), Asn(g.effective_peer_as(p)), rid);
    sc.hold_time = p.hold_time.unwrap_or(g.hold_time);
    sc.mrai_ms = effective_mrai_ms(g, p);
    if p.add_path.unwrap_or(g.add_path) {
        sc = sc.with_add_path();
    }
    let families = peer_effective_families(g, p);
    // Always override - even when families is empty, this clears the
    // SessionConfig::bgp() default `[IPV4_UNICAST]` so a
    // `default_ipv4_unicast = false` peer with no configured families
    // does not advertise IPv4 unicast (matches FRR).
    sc = sc.with_mp_families(families);
    // Stash the effective default_ipv4_unicast on the SessionConfig
    // so add_session propagates it to PeerConfig - the FSM gates
    // IPv4 NLRI processing on this flag.
    sc.default_ipv4_unicast = p.default_ipv4_unicast.unwrap_or(g.default_ipv4_unicast);
    // FRR `neighbor X allowas-in N` / BIRD `allow local as`:
    // per-peer override of the router-wide default. add_session
    // propagates it to PeerConfig so the router's per-peer AS-loop
    // tolerance check sees it.
    sc.local_as_tolerance = p.allow_local_as.unwrap_or(g.allow_local_as);
    // FRR `neighbor X soft-reconfiguration inbound`: per-peer
    // override of the router-wide default. add_session propagates it
    // to PeerConfig so import_route knows to retain the raw received
    // route in the pre-policy RIB.
    sc.soft_reconfig_inbound = p.soft_reconfig_inbound.unwrap_or(g.soft_reconfig_inbound);
    // RFC 5549 Extended Next-Hop. Advertise the canonical (1,1,2) tuple
    // so an IPv6 transport can carry IPv4 NLRI without an IPv4 next-hop.
    if p.extended_next_hop.unwrap_or(g.extended_next_hop) {
        sc = sc.with_extended_next_hop();
    }
    // 2.x capability block (issue #101): propagate each new
    // capability field to SessionConfig. The per-peer override
    // inherits the router-wide default when unset, mirroring the
    // `add_path` / `extended_next_hop` pattern above.
    sc.extended_message = p.extended_message.unwrap_or(g.extended_message);
    if let Some((role_str, strict)) = p.bgp_role.as_ref().or(g.bgp_role.as_ref()) {
        if let Ok(role) = role_str.parse::<lr_bgp::role::OtcRole>() {
            sc.bgp_role = Some((role, *strict));
            // Reconcile with the OTC attribute path: when the
            // capability advertises a role, the OTC attribute path
            // uses the same role. An explicit `peer.otc_role`
            // (currently FFI-only) still takes precedence - the
            // daemon does not expose a config key for `otc_role`
            // yet.
            sc.otc_role = Some(role);
        } else {
            log_warn!(
                Component::Bgp,
                "peer {}: ignoring malformed bgp_role '{}' (expected one of: \
                 provider | customer | rs | rs-client | peer)",
                p.label(),
                role_str
            );
        }
    }
    // FQDN: per-peer override falls back to the router-wide
    // hostname/domain_name pair. Either side may be unset.
    let hostname = p
        .fqdn
        .as_ref()
        .map(|(h, _)| h.clone())
        .or_else(|| g.hostname.clone());
    let domain = p
        .fqdn
        .as_ref()
        .map(|(_, d)| d.clone())
        .or_else(|| g.domain_name.clone());
    if hostname.is_some() || domain.is_some() {
        sc.fqdn = Some((hostname.unwrap_or_default(), domain.unwrap_or_default()));
    }
    // draft-ietf-idr-bgp-bfd-strict-mode-19 section 3: `BfdStrictEnabled`
    // has no impact unless `BfdEnabled` is true, so strict-mode only
    // advertises and gates when BFD is actually configured for this
    // peer.
    sc.bfd_enabled = g.effective_bfd(p);
    sc.bfd_strict_mode = p.bfd_strict_mode.unwrap_or(g.bfd_strict_mode);
    sc.software_version = p
        .software_version
        .clone()
        .or_else(|| g.software_version.clone());
    sc.software_version_encoding = p
        .software_version_encoding
        .unwrap_or(g.software_version_encoding);
    sc.paths_limit = p
        .paths_limit
        .clone()
        .unwrap_or_else(|| g.paths_limit.clone());
    sc.paths_limit_action = p.paths_limit_action.unwrap_or(g.paths_limit_action);
    sc.paths_limit_cease_subcode = p.paths_limit_cease_subcode.or(g.paths_limit_cease_subcode);
    sc.link_local_next_hop = p.link_local_next_hop.unwrap_or(g.link_local_next_hop);
    // ORF: resolve each OrfEntrySpec to its wire form. A malformed
    // mode string is dropped with a warning rather than refusing the
    // session - the capability is opt-in and a single bad entry does
    // not invalidate the rest.
    let orf_spec = p.orf.clone().unwrap_or_else(|| g.orf.clone());
    let mut orf_resolved: Vec<lr_bgp::capabilities_extra::OrfEntry> = Vec::new();
    for entry in &orf_spec {
        match entry.mode_value() {
            Some(mode) => {
                let family_entry = orf_resolved
                    .iter_mut()
                    .find(|(a, s, _)| *a == entry.afi && *s == entry.safi);
                if let Some((_, _, types)) = family_entry {
                    if !types.contains(&(entry.orf_type, mode)) {
                        types.push((entry.orf_type, mode));
                    }
                } else {
                    orf_resolved.push((entry.afi, entry.safi, vec![(entry.orf_type, mode)]));
                }
            }
            None => log_warn!(
                Component::Bgp,
                "peer {}: ignoring orf entry with bad mode '{}'",
                p.label(),
                entry.mode
            ),
        }
    }
    sc.orf = orf_resolved;
    // RFC 5291 section 6: the Address Prefix ORF entries to send once the
    // session establishes. The router only puts them on the wire when
    // both sides advertised compatible SEND/RECEIVE modes.
    let orf_prefixes = p
        .orf_entries
        .clone()
        .unwrap_or_else(|| g.orf_entries.clone());
    for (afi, safi, entries) in orf_prefixes {
        sc = sc.with_orf_entries(lr_core::nlri::NlriFamily { afi, safi }, entries);
    }
    // Per-peer maximum-prefix (BIRD `maximum prefix`, FRR
    // `maximum-prefix`).
    if let Some(limit) = p.max_prefixes.or(g.max_prefixes) {
        let action = match p
            .max_prefix_action
            .as_deref()
            .unwrap_or(g.max_prefix_action.as_str())
        {
            "teardown" => lr_bgp::MaxPrefixAction::Teardown,
            "restart" => lr_bgp::MaxPrefixAction::Restart,
            _ => lr_bgp::MaxPrefixAction::Warn,
        };
        sc = sc
            .with_maximum_prefix(limit, action)
            .with_maximum_prefix_threshold(p.max_prefix_threshold.unwrap_or(g.max_prefix_threshold))
            .with_maximum_prefix_restart_time(
                p.max_prefix_restart_time
                    .unwrap_or(g.max_prefix_restart_time),
            );
    }
    // RFC 4724 graceful restart + RFC 9494 long-lived graceful restart.
    // LLGR requires GR (RFC 9494 section 4.1): with_long_lived_gr is therefore
    // only applied when the restart time is nonzero.
    sc = sc.with_graceful_restart(p.gr_restart_time.unwrap_or(g.gr_restart_time));
    // RFC 4724 section 4.1: the speaker-wide restart posture (the daemon
    // resumed with the FIB intact). The OPEN carries the R bit while
    // the recovery runs; the per-family End-of-RIB re-advertisement
    // closes it.
    sc = sc.with_graceful_restart_state(g.gr_restart_state);
    let llgr = p.llgr_stale_time.unwrap_or(g.llgr_stale_time);
    if llgr != 0 {
        sc = sc.with_long_lived_gr(llgr);
    }
    let llgr_cap = p.llgr_max_stale_time.unwrap_or(g.llgr_max_stale_time);
    if llgr_cap != 0 {
        sc = sc.with_llgr_max_stale_time(llgr_cap);
    }
    // Local address for next-hop-self egress. The IPv4 source derives
    // from the peer's local_address / the global --local-address / the
    // listener's IP. Without a relevant source we leave the session's
    // local_address unset and rely on the route's existing NEXT_HOP
    // (correct for iBGP; eBGP without a source skips rewrite).
    if let Some(ip) = peer_local_address(g, p) {
        sc = sc.with_local_address(ip);
    }
    // FRR `neighbor X next-hop-self [force]` / BIRD `next hop self` /
    // `next hop keep`: resolve the per-peer bits over the router-wide
    // defaults into the single policy enum the advertise path reads.
    // `finalize` has already rejected the contradictory combinations.
    let nh_self = p.next_hop_self.unwrap_or(g.next_hop_self);
    let nh_force = p.next_hop_self_force.unwrap_or(g.next_hop_self_force);
    let nh_preserve = p.next_hop_preserve.unwrap_or(g.next_hop_preserve);
    sc = sc.with_next_hop_policy(if nh_preserve {
        lr_bgp::NextHopPolicy::Preserve
    } else if nh_force {
        lr_bgp::NextHopPolicy::Force
    } else if nh_self {
        lr_bgp::NextHopPolicy::SelfAddress
    } else {
        lr_bgp::NextHopPolicy::Role
    });
    // When the IPv6 source differs from the IPv4 one (the common case
    // for dual-stack hosts), prefer it for IPv6 / ENH egress: when the
    // transport is IPv6 it is the right next-hop-self for any family
    // this session speaks; with ENH the peer resolves IPv4 NLRI over
    // the v6 next-hop even on a v4 transport.
    let v6_source = p.local_address_v6.as_ref().or(g.local_address_v6.as_ref());
    if let Some(v6) = v6_source {
        // The same forms the dial path (`dial_local_address`) reads:
        // a bare literal, a bracketed one, an optional `%zone` or
        // `:port`. `finalize_local_addresses` refuses anything else
        // at load time; the parse here keeps a non-finalized caller
        // (a test-built spec) honest instead of silently dropping
        // the key.
        let parsed = IpAddr::from_str(v6).ok().or_else(|| transport_ip(v6));
        if let Some(ip) = parsed {
            if matches!(ip, IpAddr::V6(_)) {
                // The session transport: the remote address for outbound
                // peers, the listeners for inbound/legacy ones (any
                // IPv6 listener makes an IPv6 transport possible - the
                // inbound session lands on whichever address the peer
                // dialed).
                let transport_is_v6 = match p.remote.as_deref() {
                    Some(remote) => transport_ip(remote).is_some_and(|ip| ip.is_ipv6()),
                    None => g
                        .listen_addrs
                        .iter()
                        .any(|a| transport_ip(a).is_some_and(|ip| ip.is_ipv6())),
                };
                if transport_is_v6 || p.extended_next_hop.unwrap_or(g.extended_next_hop) {
                    sc = sc.with_local_address(ip);
                }
            }
        } else {
            log_error!(
                Component::Bgp,
                "peer {}: invalid local_address_v6 '{}'",
                p.label(),
                v6
            );
        }
    }
    // The peer's transport source address feeds the best-path
    // comparator's step 8 - lr's tiebreak past the RFC 4271 section 9.1.2.2
    // (a)-(g) list (prefer paths whose
    // NEXT_HOP equals the peer source). `expected_peer_ip` already
    // resolves the configured `address`, else the host part of the
    // configured `remote` - both are the address the peer's BGP
    // transport originates from. The router instance stamps the value
    // on every route the session learns under the private
    // `LrPeerSourceAddress` attribute tag at InstallRoute time.
    if let Some(peer_ip) = expected_peer_ip(p) {
        sc = sc.with_peer_address(peer_ip);
    }
    // RFC 4456 section 3 + section 10: route-reflector wiring. The local
    // speaker is a route reflector when either (a) the operator pinned the
    // cluster id globally (`[bgp] route_reflector_cluster_id`) or (b) at least
    // one peer is flagged as an RR client - the latter makes us a reflector by
    // implication, with the cluster id falling back to the local BGP identifier
    // (the RFC's default). Per-peer `route_reflector_client = true` then marks
    // this session's peer as a client. The two flags are independent per RFC
    // 4456 section 3, mirroring `SessionConfig::with_route_reflector` /
    // `with_route_reflector_client`.
    if let Some(cidr) = g.route_reflector_cluster_id.as_deref() {
        if let Ok(cluster_id) = lr_bgp::role::ClusterId::from_str(cidr) {
            sc = sc.with_route_reflector(Some(cluster_id));
        } else {
            log_warn!(
                Component::Bgp,
                "peer {}: ignoring malformed global route_reflector_cluster_id '{}'",
                p.label(),
                cidr
            );
        }
    } else if p.route_reflector_client.unwrap_or(false) {
        // No explicit cluster id: enable reflection with the BGP
        // identifier as the cluster id (the RFC 4456 section 10 default).
        sc = sc.with_route_reflector(None);
    }
    if p.route_reflector_client.unwrap_or(false) {
        sc = sc.with_route_reflector_client();
    }
    // FRR `neighbor X shutdown` / BIRD `disabled`: the peer is
    // administratively down. Propagated to PeerConfig::admin_down by
    // `add_session`; the daemon's connector and listener consult the
    // flag (see `spawn_connector` and the inbound dispatch loop) so an
    // admin-down peer neither dials out nor accepts inbound SYNs. The
    // `Some(false)` shape carries the FRR `no neighbor X shutdown` /
    // BIRD `disabled no` semantics - an explicit un-shutdown after a
    // previously-set shutdown.
    if let Some(down) = p.shutdown {
        sc = sc.with_admin_down(down);
    }
    sc
}

/// Exchange plane (feature `exchange-plane`): parse one
/// `"id:secret"` key pair. HMAC-SHA256 is the prototype's only
/// algorithm (design section 8); ids share the TCP-AO range (1..=65535).
#[cfg(feature = "exchange-plane")]
fn parse_exchange_key(
    spec_str: &str,
) -> Result<lr_bgp::extensions::exchange_plane::ExchangeKey, String> {
    use lr_bgp::extensions::exchange_plane::ExchangeKey;
    // The error never echoes `spec_str`: the value carries the key's
    // secret, and the message reaches the startup log and the reload
    // validation receipt.
    let (id_str, secret) = spec_str
        .split_once(':')
        .ok_or_else(|| "expected 'id:secret'".to_string())?;
    let id: u16 = id_str
        .parse()
        .map_err(|_| format!("bad key id '{}' (expected 0..=65535)", id_str))?;
    if secret.is_empty() {
        return Err("empty key secret".to_string());
    }
    Ok(ExchangeKey::hmac_sha256(id, secret.as_bytes().to_vec()))
}

/// Exchange plane (feature `exchange-plane`): the canonical
/// description of one route-map's effective filter/action set - the
/// map's entries plus the definitions of the lists they reference.
/// The SipHash-2-4 digest over the sorted lines is the policy-intent
/// record's fingerprint (design section 5.2): two sessions reporting the same
/// digest announce the same effective filter, and a digest change
/// between one sender's consecutive records signals a policy edit.
#[cfg(feature = "exchange-plane")]
fn canonical_policy_lines(cfg: &DaemonConfig, map_name: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut entries: Vec<&crate::daemon_policy::RouteMapSpec> = cfg
        .route_maps
        .iter()
        .filter(|r| r.name == map_name)
        .collect();
    entries.sort_by_key(|r| r.entry);
    for e in entries {
        lines.push(format!(
            "map {} entry {} {}",
            e.name,
            e.entry,
            if e.permit.unwrap_or(true) {
                "permit"
            } else {
                "deny"
            }
        ));
        if let Some(m) = &e.match_prefix {
            lines.push(format!("match-prefix {}", m));
            for pl in &cfg.prefix_lists {
                if &pl.name == m {
                    lines.push(format!(
                        "prefix-list {} {} ge={} le={} {}",
                        pl.name,
                        pl.prefix,
                        pl.ge.unwrap_or(0),
                        pl.le.unwrap_or(0),
                        if pl.permit.unwrap_or(true) {
                            "permit"
                        } else {
                            "deny"
                        }
                    ));
                }
            }
        }
        if let Some(m) = &e.match_as_path {
            lines.push(format!("match-as-path {}", m));
            for l in &cfg.as_path_lists {
                if &l.name == m {
                    lines.push(format!(
                        "as-path-list {} {} {}",
                        l.name,
                        l.pattern,
                        if l.permit.unwrap_or(true) {
                            "permit"
                        } else {
                            "deny"
                        }
                    ));
                }
            }
        }
        if let Some(m) = &e.match_community {
            lines.push(format!("match-community {}", m));
            for l in &cfg.community_lists {
                if &l.name == m {
                    lines.push(format!(
                        "community-list {} {:?} {}",
                        l.name,
                        {
                            let mut c = l.communities.clone();
                            c.sort();
                            c
                        },
                        if l.permit.unwrap_or(true) {
                            "permit"
                        } else {
                            "deny"
                        }
                    ));
                }
            }
        }
        if let Some(v) = e.set_local_pref {
            lines.push(format!("set local-pref {}", v));
        }
        if let Some(v) = e.set_med {
            lines.push(format!("set med {}", v));
        }
        if let Some(v) = e.set_metric {
            lines.push(format!("set metric {}", v));
        }
        if let Some(v) = e.set_tag {
            lines.push(format!("set tag {}", v));
        }
        if let Some(v) = &e.set_next_hop {
            lines.push(format!("set next-hop {}", v));
        }
        if let Some(v) = &e.prepend {
            lines.push(format!("set as-path prepend {}", v));
        }
        if let Some(v) = &e.add_community {
            lines.push(format!("set community {}", v));
        }
    }
    lines.sort();
    lines
}

/// Exchange plane (feature `exchange-plane`): SipHash-2-4 over the
/// canonical policy description, keyed with the per-boot nonce (the
/// design's "keyed per session from the capability nonce" - the nonce
/// is per boot + per OPEN instance in this prototype, which is enough
/// for the digest's actual use: change detection between one sender's
/// consecutive records).
#[cfg(feature = "exchange-plane")]
fn exchange_plane_policy_digest(
    cfg: &DaemonConfig,
    spec: &PeerSpec,
    import: bool,
    nonce: &[u8; 8],
) -> Option<[u8; 8]> {
    use siphasher::sip::SipHasher;
    use std::hash::Hasher;

    let map_name = if import {
        spec.import.as_deref()?
    } else {
        spec.export.as_deref()?
    };
    let lines = canonical_policy_lines(cfg, map_name);
    let k0 = u64::from_be_bytes(*nonce);
    let mut hasher = SipHasher::new_with_keys(k0, !k0);
    for line in &lines {
        hasher.write(line.as_bytes());
        hasher.write(&[0]);
    }
    let h = hasher.finish();
    Some(h.to_be_bytes())
}

/// Exchange plane (feature `exchange-plane`): build the per-session
/// plane configuration and attach it to the router session. The local
/// OPEN nonce mixes the per-boot nonce with the FSM's per-instance OPEN
/// counter (the nonce is a session-instance tag, not a secret).
#[cfg(feature = "exchange-plane")]
pub(crate) fn wire_exchange_plane(
    r: &mut lr_router::DefaultRouter,
    h: lr_router::SessionHandle,
    g: &DaemonConfig,
    p: &PeerSpec,
) -> Result<(), String> {
    use lr_bgp::extensions::exchange_plane::{
        ExchangePlaneConfig, ROLE_CUSTOMER, ROLE_PEER, ROLE_PROVIDER, ROLE_RS, ROLE_RS_CLIENT,
        ROLE_UNSET,
    };

    if g.exchange_plane_keys.is_empty() {
        return Err(
            "exchange_plane needs at least one key (--exchange-plane-key id:secret \
             or the bgp exchange_plane_keys)"
                .to_string(),
        );
    }
    let mut keys = Vec::new();
    for k in &g.exchange_plane_keys {
        keys.push(parse_exchange_key(k)?);
    }
    // Per-boot random nonce (uniqueness across daemon restarts comes
    // from here; uniqueness across session instances from the FSM's
    // OPEN counter mixed in at each OPEN).
    let mut nonce = [0u8; 8];
    {
        use lr_babel::NonceSource;
        lr_babel::SystemNonceSource::new().fill(&mut nonce);
    }
    let mut xp = ExchangePlaneConfig::new(nonce);
    xp.keys = keys;
    // Policy intent (design section 5.2): the RFC 9234 section 3.1 role the
    // local speaker claims for this session. The per-peer override
    // (`[[peer]] exchange_plane_policy_role`) wins; the router-wide
    // `[bgp] exchange_plane_policy_role` (or `--exchange-plane-policy-role` CLI
    // flag) is the fallback. The string is canonicalised at parse time and
    // re-validated in `finalize_exchange_plane`, so the match here is
    // exhaustive on the accepted vocabulary - a stray value would have already
    // failed closed.
    let role_byte = match g.effective_exchange_plane_policy_role(p) {
        "provider" => ROLE_PROVIDER,
        "customer" => ROLE_CUSTOMER,
        "rs" => ROLE_RS,
        "rs-client" => ROLE_RS_CLIENT,
        "peer" => ROLE_PEER,
        // The empty-string arm covers a DaemonConfig constructed via
        // Default::default() that has not yet been finalized; finalize
        // rewrites it to "unset", but a direct-construction caller
        // (tests, the .lr emitter) hits this branch first. Treat it
        // the same as the explicit "unset" the operator writes.
        "unset" | "" => ROLE_UNSET,
        // Unreachable in normal operation:
        // parse_exchange_plane_policy_role / finalize reject any other
        // value before this function runs. The catch-all keeps the
        // function total without silently defaulting to a wrong role
        // if a future code path forgets to validate.
        other => {
            return Err(format!(
                "internal: exchange_plane_policy_role '{other}' passed validation \
                 but has no RFC 9234 role byte mapping"
            ));
        }
    };
    xp.policy_role = Some(role_byte);
    xp.policy_import_digest = exchange_plane_policy_digest(g, p, true, &nonce);
    xp.policy_export_digest = exchange_plane_policy_digest(g, p, false, &nonce);
    r.set_session_exchange_plane(h, xp)
}

/// Per-peer transport authentication (RFC 2385 / RFC 5925). MD5 and
/// TCP-AO are mutually exclusive (the kernel forbids mixing them on one
/// socket anyway).
pub(crate) fn build_peer_tcp_auth(g: &DaemonConfig, p: &PeerSpec) -> Result<TcpAuth, String> {
    let md5 = p.md5_key.as_ref().or(g.md5_key.as_ref());
    let ao_keys = p
        .tcp_ao_keys
        .clone()
        .unwrap_or_else(|| g.tcp_ao_keys.clone());
    if let Some(md5) = md5 {
        if !ao_keys.is_empty() {
            return Err("--md5-key and --tcp-ao-key are mutually exclusive".to_string());
        }
        return TcpAuth::md5(md5.as_bytes().to_vec()).map_err(|e| format!("bad md5 key: {e}"));
    }
    if ao_keys.is_empty() {
        return Ok(TcpAuth::None);
    }
    let algorithm_name = p
        .tcp_ao_algorithm
        .clone()
        .unwrap_or_else(|| g.tcp_ao_algorithm.clone());
    let algorithm = TcpAoAlgorithm::parse(&algorithm_name).ok_or_else(|| {
        format!("unknown tcp-ao-alg '{algorithm_name}' (use hmac-sha1 or cmac-aes)")
    })?;
    let maclen = p.tcp_ao_maclen.unwrap_or(g.tcp_ao_maclen);
    let mut keys = Vec::with_capacity(ao_keys.len());
    for raw in &ao_keys {
        // Format: "id:secret" - the id is used as both SendID and RecvID.
        // The error messages never echo `raw` (it carries the secret,
        // and the messages reach the startup log and the reload
        // receipt); the parsed id is not secret.
        let (id, secret) = raw
            .split_once(':')
            .ok_or_else(|| "bad tcp-ao-key: expected ID:SECRET (e.g. 1:alpha)".to_string())?;
        let id: u8 = id
            .trim()
            .parse()
            .map_err(|_| format!("bad tcp-ao-key id '{id}': must be 0-255"))?;
        keys.push(
            TcpAoKey::symmetric(id, secret.as_bytes().to_vec())
                .map_err(|e| format!("bad tcp-ao-key id '{id}': {e}"))?,
        );
    }
    TcpAuth::tcp_ao(keys, algorithm, maclen).map_err(|e| format!("bad tcp-ao configuration: {e}"))
}

/// Per-peer RFC 5082 GTSM configuration.
pub(crate) fn build_peer_gtsm(g: &DaemonConfig, p: &PeerSpec) -> Gtsm {
    match p.gtsm_hops.or(g.gtsm_hops) {
        None => Gtsm::default(),
        Some(1) => Gtsm::single_hop(),
        Some(hops) => Gtsm::multihop(hops),
    }
}

/// The auth configuration a shared listener must be armed with: every
/// inbound-capable peer's auth, which must all be identical (hetero-
/// geneous listener keys are future work). Legacy mode arms the single
/// peer's configuration exactly as the historical daemon did.
///
/// "Inbound-capable" follows the same definition as the bidirectional
/// gate above: any outbound peer is inbound-capable when the listener
/// is up (`expected_peer_ip` matches by `remote` host when `address`
/// is absent). Otherwise an outbound-only peer with TCP-MD5/AO keyed
/// sessions would never see its inbound accepted - the listener would
/// be armed with no key, and the kernel would drop the SYN.
fn listener_auth(g: &DaemonConfig, entries: &[PeerEntry]) -> Result<TcpAuth, String> {
    let strict = strict_inbound(g);
    let inbound: Vec<&PeerEntry> = if strict {
        entries
            .iter()
            .filter(|e| e.spec.is_inbound() || (e.spec.is_outbound() && !g.listen_addrs.is_empty()))
            .collect()
    } else {
        entries.iter().take(1).collect() // legacy: the single peer
    };
    if inbound.is_empty() {
        return Ok(TcpAuth::None);
    }
    let first = inbound[0].auth.clone();
    for e in &inbound[1..] {
        if e.auth != first {
            return Err(format!(
                "peers {} and {} configure different session auth; a \
                 shared listener supports one key set (configure identical \
                 auth for all inbound peers)",
                inbound[0].label(),
                e.label()
            ));
        }
    }
    Ok(first)
}

/// The GTSM filter for the shared listener (same rules as
/// [`listener_auth`]): every inbound-capable peer must configure the
/// same GTSM posture - the filter is one socket option on the
/// listener, so a heterogeneous combination is refused instead of
/// silently arming the first peer's hop count (a peer that configured
/// `gtsm_hops` behind a first inbound peer without GTSM would get no
/// filter and no log, the fail-open shape auth already rejects).
/// Legacy mode arms the single peer's configuration exactly as the
/// historical daemon did.
fn listener_gtsm(g: &DaemonConfig, entries: &[PeerEntry]) -> Result<Gtsm, String> {
    let strict = strict_inbound(g);
    let inbound: Vec<&PeerEntry> = if strict {
        entries
            .iter()
            .filter(|e| e.spec.is_inbound() || (e.spec.is_outbound() && !g.listen_addrs.is_empty()))
            .collect()
    } else {
        entries.iter().take(1).collect()
    };
    let first = inbound.first().map(|e| e.gtsm).unwrap_or_default();
    for e in &inbound[1..] {
        if e.gtsm != first {
            return Err(format!(
                "peers {} and {} configure different GTSM hop counts; a \
                 shared listener supports one filter (configure identical \
                 gtsm for all inbound peers)",
                inbound[0].label(),
                e.label()
            ));
        }
    }
    Ok(first)
}

/// Resolve the effective source address for next-hop-self egress of
/// `peer`. Explicit peers derive from the listener only (deriving from
/// the *peer's* address would advertise the peer's IP as next-hop);
/// the legacy single peer keeps the historical derivation order.
///
/// Precedence (first match wins):
/// 1. Per-peer `local_address` / per-protocol `bgp.local_address` (the
///    operator's explicit override).
/// 2. The configured `--router-id` when it parses as a literal IPv4.
///    This is the production default: the router-id is the BGP
///    IDENTIFIER and almost always a real IPv4 on the host; sourcing
///    the outbound TCP connection from it makes the peer's source-IP
///    match (`neighbor <ip>` style configs) succeed without forcing
///    the operator to repeat the address as `--local-address`. On
///    multihomed Windows hosts the kernel's default source-IP choice
///    can pick a different interface, which makes BIRD close the TCP
///    without a NOTIFICATION (the `peer closed connection` loop).
/// 3. `listen_addr` (the historical default - `0.0.0.0:179` -> the
///    kernel picks the source IP, the same path that produced the
///    Windows closed-connection loop).
pub(crate) fn peer_local_address(g: &DaemonConfig, p: &PeerSpec) -> Option<IpAddr> {
    let configured = p.local_address.as_ref().or(g.local_address.as_ref());
    if let Some(s) = configured {
        if let Ok(ip) = IpAddr::from_str(s) {
            return Some(ip);
        }
        // The configured string might be a `host:port` form (legacy).
        if let Some(ip) = transport_ip(s) {
            return Some(ip);
        }
        return None;
    }
    // The router-id is the operator's declared identity for this
    // speaker. When it is a literal IPv4 the daemon owns (BGP requires
    // it as the BGP-IDENTIFIER) and the operator did not pick a
    // distinct `local_address`, source the connection from it so the
    // peer's source-IP match succeeds on multihomed hosts.
    if let Ok(v4) = g
        .router_id
        .split(':')
        .next()
        .unwrap_or("")
        .parse::<std::net::Ipv4Addr>()
    {
        return Some(IpAddr::V4(v4.octets()));
    }
    if g.explicit_peers {
        g.listen_addrs.iter().find_map(|a| transport_ip(a))
    } else {
        g.peer_addr
            .as_deref()
            .and_then(transport_ip)
            .or_else(|| g.listen_addrs.iter().find_map(|a| transport_ip(a)))
    }
}

/// Resolve the source address for an **outbound transport** to a peer.
///
/// The transport family decides which configured source applies: an
/// IPv6 dial uses `local_address_v6` (per-peer, then global), an IPv4
/// dial uses `local_address`. A configured value of the wrong family
/// is ignored rather than handed to `bind()` - an IPv4 source on an
/// IPv6 socket (or the reverse) fails with `EINVAL`, which the
/// `connect_bound` guard reports as "local and peer address families
/// differ" and the session never comes up. A dual-stack peer (an
/// IPv6 transport alongside an IPv4 `local_address`) is exactly the
/// case this split exists for; next-hop-self egress keeps using
/// [`peer_local_address`] and its historical v4-first order.
///
/// The IPv4 path keeps the historical fallback chain: per-peer
/// `local_address`, global `local_address`, `--router-id` when it
/// parses as a literal IPv4, then the listener. The IPv6 path stops
/// after the configured v6 sources: a router-id is an IPv4 BGP
/// IDENTIFIER and a `0.0.0.0:179` listener is not a v6 source, so
/// leaving the choice to the kernel is the right default.
pub(crate) fn dial_local_address(
    g: &DaemonConfig,
    p: &PeerSpec,
    peer_is_v6: bool,
) -> Option<IpAddr> {
    // Accept both the bare-address and the legacy `host:port` forms,
    // then keep only the value whose family matches the transport.
    let parse =
        |s: &str| -> Option<IpAddr> { IpAddr::from_str(s).ok().or_else(|| transport_ip(s)) };
    let matches_family = |ip: &IpAddr| ip.is_ipv6() == peer_is_v6;

    let preferred = if peer_is_v6 {
        p.local_address_v6.as_deref()
    } else {
        p.local_address.as_deref()
    };
    let global = if peer_is_v6 {
        g.local_address_v6.as_deref()
    } else {
        g.local_address.as_deref()
    };
    if let Some(ip) = preferred.and_then(parse).filter(matches_family) {
        return Some(ip);
    }
    if let Some(ip) = global.and_then(parse).filter(matches_family) {
        return Some(ip);
    }
    if peer_is_v6 {
        // Legacy single-field configs that put an IPv6 address in
        // `local_address` keep working: the explicit family check
        // above rejects it for a v4 transport but accepts it here.
        if let Some(ip) = p
            .local_address
            .as_deref()
            .and_then(parse)
            .filter(matches_family)
        {
            return Some(ip);
        }
        if let Some(ip) = g
            .local_address
            .as_deref()
            .and_then(parse)
            .filter(matches_family)
        {
            return Some(ip);
        }
        return None;
    }
    // IPv4 fallbacks (historical order): the router-id is the
    // operator's declared identity and usually a real v4 address;
    // the listener is the last resort.
    if let Ok(v4) = g
        .router_id
        .split(':')
        .next()
        .unwrap_or("")
        .parse::<std::net::Ipv4Addr>()
    {
        return Some(IpAddr::V4(v4.octets()));
    }
    let from_peer_addr = if g.explicit_peers {
        None
    } else {
        g.peer_addr.as_deref().and_then(transport_ip)
    };
    from_peer_addr.filter(matches_family).or_else(|| {
        g.listen_addrs
            .iter()
            .find_map(|a| transport_ip(a).filter(matches_family))
    })
}

/// Match an inbound connection's source address to a configured peer
/// (explicit mode). Exactly one peer must claim the address.
///
/// Matching is address-only: the caller passes `peer_sockaddr.ip()`, so
/// an IPv6 zone (for example `%eth0`) is not part of `src`. A zone in
/// the configured `address`/`remote` is stripped by
/// [`transport_ip`]. Two peers that share one link-local address on
/// different interfaces therefore cannot be told apart and fail the
/// exactly-one rule.
///
/// The kernel-reported source is canonicalized before the comparison:
/// a dual-stack IPv6 listener reports IPv4 endpoints in the
/// IPv4-mapped form (`::ffff:a.b.c.d`), which must match a peer
/// configured as plain `a.b.c.d` - one address, one spelling, on
/// both sides of the comparison.
pub(crate) fn match_inbound_peer(
    entries: &[PeerEntry],
    src: std::net::IpAddr,
) -> Result<&PeerEntry, String> {
    let src = match src {
        std::net::IpAddr::V4(v4) => IpAddr::V4(v4.octets()),
        std::net::IpAddr::V6(v6) => IpAddr::V6(v6.octets()),
    }
    .canonical();
    let mut found: Option<&PeerEntry> = None;
    for e in entries {
        let Some(expected) = expected_peer_ip(&e.spec) else {
            continue;
        };
        if expected == src {
            if found.is_some() {
                return Err(format!("address {} is claimed by more than one peer", src));
            }
            found = Some(e);
        }
    }
    found.ok_or_else(|| format!("no configured peer matches {}", src))
}

/// Build the inbound gate the BGP reactor runs per accepted
/// connection (`BgpReactor::attach_listener`): the accept policy the
/// main thread's accept loop used to run - source-address peer match,
/// admin-down refusal, the busy guard, the RFC 4271 section 6.8 challenger
/// rules - ending in the session the reactor registers. The reactor
/// owns the transport (the accept queue, TCP_NODELAY); the gate owns
/// the policy, so the decisions and their logs are unchanged from the
/// main-thread loop.
///
/// The gate reads the live [`PeerRegistry`] per connection, so a
/// reload that adds, removes or replaces a peer is visible to the
/// next inbound connection without re-attaching the listener. The
/// lock is held only for the match and the field clones - never
/// across a reactor or router call.
pub(crate) fn build_inbound_gate(
    registry: PeerRegistry,
    strict_inbound: bool,
    live_sessions: Arc<AtomicUsize>,
) -> bgp_reactor::InboundGate {
    Box::new(move |peer_sockaddr: &std::net::SocketAddr| {
        let peer = peer_sockaddr.to_string();
        log_info!(Component::Bgp, "inbound connection from {peer}");
        // The per-connection decision data, cloned out under the
        // registry read lock. The lock is released before the session
        // registers - the reactor thread must never block on the
        // registry while the reload path holds it for a write.
        let decision = {
            let entries = registry.read().unwrap();
            let entry = if strict_inbound {
                match match_inbound_peer(&entries, peer_sockaddr.ip()) {
                    Ok(e) => e.clone(),
                    Err(reason) => {
                        log_warn!(
                            Component::Bgp,
                            "inbound connection from {peer} rejected: {reason}"
                        );
                        return bgp_reactor::Inbound::Rejected;
                    }
                }
            } else {
                // Historical accept-any: session #1.
                match entries.first() {
                    Some(e) => e.clone(),
                    None => {
                        // An empty registry cannot happen while the
                        // listener is attached (the daemon holds at
                        // least one entry), but a reload mid-flight
                        // can observe a transient empty set - refuse
                        // rather than panic.
                        log_warn!(
                            Component::Bgp,
                            "inbound connection from {peer} rejected: no configured peers"
                        );
                        return bgp_reactor::Inbound::Rejected;
                    }
                }
            };
            // FRR `neighbor X shutdown` / BIRD `disabled`:
            // `match_inbound_peer` already proved this peer is
            // configured for inbound (its `address`/`remote`
            // matches the source IP). When the peer is admin-
            // down the listener drops the inbound TCP without
            // a NOTIFICATION - the operator has explicitly
            // asked the daemon not to talk to this peer, so
            // half-opening a session only to send a Cease/2
            // would defeat the purpose. RFC 4486 section 3 says the
            // shutdown NOTIFICATION is for an Established
            // session being torn down, not for an inbound SYN
            // arriving while the peer is already configured
            // down.
            if entry.admin_down {
                log_warn!(
                    Component::Bgp,
                    "inbound connection from {peer} rejected: \
                     peer {} admin-down (shutdown = true)",
                    entry.label()
                );
                return bgp_reactor::Inbound::Rejected;
            }
            // RFC 4271 section 6.8: a bidirectional peer's inbound
            // connections run on the challenger session so they
            // can coexist with the outbound transport while the
            // router resolves the collision. For bidirectional
            // peers (those with a `handle_in`), the `busy` flag
            // MUST NOT block the inbound challenger: the previous
            // inbound may still be tearing down (collision loser
            // dispatch, TCP RST, hold-time sweep) when the remote
            // retries, and dropping the new SYN prevents the
            // collision resolution from ever converging - both
            // sessions die and the outbound connector hammers the
            // peer in a 90-second reconnect loop (the production
            // "BGP self-connect" symptom). The router's
            // `resolve_connection_collision` handles duplicate
            // inbounds: an Established sibling closes the new
            // challenger immediately per section 6.8.
            let is_bidirectional = entry.handle_in.is_some();
            if !is_bidirectional && entry.busy.swap(true, Ordering::Relaxed) {
                log_warn!(
                    Component::Bgp,
                    "peer {} already has an active session; \
                     dropping inbound connection from {}",
                    entry.label(),
                    peer
                );
                return bgp_reactor::Inbound::Rejected;
            }
            (entry, is_bidirectional)
        };
        let (entry, is_bidirectional) = decision;
        let handle = entry.handle_in.unwrap_or(entry.handle);
        let bfd = entry.bfd.clone();
        let busy = Arc::clone(&entry.busy);
        let live = Arc::clone(&live_sessions);
        live.fetch_add(1, Ordering::Relaxed);
        // The session runs on the reactor (the event loop owns the
        // pump from here). The completion callback runs exactly once
        // when the session ends and owns the bookkeeping the accept
        // loop did: the error log, the inbound busy guard for
        // non-bidirectional peers, the live-session counter the
        // shutdown grace window waits on.
        bgp_reactor::Inbound::Session {
            handle,
            bfd,
            on_end: Box::new(move |end| {
                if end.is_err_path() {
                    log_error!(
                        Component::Bgp,
                        "session #{} ended: {}",
                        handle.0,
                        end.message()
                    );
                }
                if !is_bidirectional {
                    busy.store(false, Ordering::Relaxed);
                }
                live.fetch_sub(1, Ordering::Relaxed);
            }),
        }
    })
}

/// The IP an inbound connection from this peer is expected to carry:
/// the explicit `address`, else the host part of `remote`.
pub(crate) fn expected_peer_ip(spec: &PeerSpec) -> Option<IpAddr> {
    spec.address
        .as_deref()
        .or(spec.remote.as_deref())
        .and_then(transport_ip)
}

/// Whether the listeners' inbound gate matches connections by source
/// address (fail closed) rather than accepting any connection onto
/// the first peer's session (the historical listen-any form).
///
/// Explicit `[[peer]]` tables and multi-peer configurations have
/// always been strict. The legacy single-peer form is strict too once
/// the peer's transport address is a known IP literal: a daemon
/// configured with one `--peer <ip>` has no reason to accept a
/// connection from any other source - the accepted connection would
/// be bound to that peer's session before the OPEN's AS and
/// router-id are checked, so an arbitrary source could reset the
/// peer's live session (or hold the challenger slot) without ever
/// speaking valid BGP. A hostname `remote` cannot be matched without
/// resolving it, so it keeps the accept-any posture (the session's
/// OPEN checks still apply). The only fully accept-any form left is
/// the bare `--listen` with no peer address at all, where the
/// operator asked for a listener without naming who may connect.
pub(crate) fn strict_inbound(cfg: &DaemonConfig) -> bool {
    if cfg.explicit_peers || cfg.peers.len() > 1 {
        return true;
    }
    cfg.peers
        .first()
        .is_some_and(|spec| expected_peer_ip(spec).is_some())
}

/// Ask the kernel what source IP it would use to reach `entry`'s peer,
/// and warn at startup when the configured `local_address` is not on
/// the kernel's chosen egress interface. On Windows this is the
/// Strong Host Model symptom - the kernel silently overrides the
/// configured source, the peer sees a TCP from an address it does
/// not expect, and the session bounces with Cease / Connection
/// Collision Resolution (RFC 4486 subcode 7) forever.
///
/// The diagnostic is a hint, not a gate; the daemon still dials. It
/// runs once per outbound peer at startup, before the first dial, so
/// the operator sees the warning before the NOTIFICATION storm rather
/// than after.
pub(crate) fn diagnose_source_address(cfg: &DaemonConfig, entry: &PeerEntry) {
    let Some(remote) = entry.spec.remote.as_deref() else {
        return;
    };
    let Some(peer_ip) = transport_ip(remote) else {
        return;
    };
    // The diagnostic is informational - never block the daemon on a
    // kernel query that might fail (a peer hostname that does not
    // resolve yet, a route that appears later via Babel, etc.).
    let Some(local) = dial_local_address(cfg, &entry.spec, peer_ip.is_ipv6()) else {
        return;
    };
    match lr_osroute::source_check::check_source_compatibility(local, peer_ip) {
        lr_osroute::source_check::SourceCheck::Ok => {
            // The bind test passed (Windows), the kernel's preferred
            // source for the peer matches the configured `local`
            // (Linux `RTM_GETROUTE` `RTA_PREFSRC`), or the platform
            // does not implement the diagnostic (macOS). Either way,
            // no warning - the daemon's `connect_bound` will use the
            // configured `local` as the source.
        }
        lr_osroute::source_check::SourceCheck::NoRoute => {
            log_warn!(
                Component::Bgp,
                "peer {}: no kernel route to {} - the \
                 outbound TCP will fail with ENETUNREACH unless a route \
                 appears (e.g. via Babel) before the first dial",
                entry.label(),
                remote
            );
        }
        lr_osroute::source_check::SourceCheck::Mismatch {
            configured,
            kernel_choice,
        } => {
            // Linux `RTM_GETROUTE` reports the kernel's preferred
            // source for the peer; macOS does not implement the
            // diagnostic and never enters this arm. The kernel's
            // default differs from the configured `local`, but the
            // daemon binds (which overrides the default on Linux).
            // This is informational - no warning needed unless the
            // bind also fails (which the Linux diagnostic does not
            // test; only the Windows diagnostic does a real `bind()`).
            log_info!(
                Component::Bgp,
                "peer {}: kernel default source for {} is \
                 {} (if {}) - the daemon binds to {} which overrides this; \
                 verify the actual source once the dial completes by inspecting \
                 the peer-side session log",
                entry.label(),
                remote,
                kernel_choice.source,
                kernel_choice.if_index,
                configured
            );
        }
        lr_osroute::source_check::SourceCheck::BindFails {
            configured,
            kernel_default,
        } => {
            // Windows: the bind() to `configured` fails. The daemon's
            // fallback uses `kernel_default.source` - the peer will see
            // a different source and reject the session. THIS is the
            // real problem the operator must fix.
            log_warn!(
                Component::Bgp,
                "peer {}: bind() to local_address {} \
                 fails on Windows - the daemon will fall back to the \
                 kernel's default source {} (if {}) for {}. The peer's \
                 neighbor match will fail. Either assign {} to the \
                 egress interface (if {} or the Babel-learned route's \
                 interface), or verify the address is actually \
                 configured on a local adapter (Get-NetIPAddress).",
                entry.label(),
                configured,
                kernel_default.source,
                kernel_default.if_index,
                remote,
                configured,
                kernel_default.if_index
            );
        }
    }
}

/// Give a zone-less link-local source sockaddr the session link's
/// zone: when the peer is a link-local address with a scope id, the
/// source is on the same link (RFC 4291 section 2.5.6 - a link-local
/// destination is on-link by definition), so the peer's scope names
/// the interface the source must bind on. Anything else - a scoped
/// source, a non-link-local source, a non-link-local or zone-less
/// peer - is returned unchanged: a zone is only ever added, never
/// guessed, and never overwritten when the operator spelled one.
pub(crate) fn zone_link_local_source(
    local: std::net::SocketAddr,
    peer: std::net::SocketAddr,
) -> std::net::SocketAddr {
    match (local, peer) {
        (std::net::SocketAddr::V6(mut src), std::net::SocketAddr::V6(dst))
            if src.scope_id() == 0
                && dst.scope_id() != 0
                && src.ip().is_unicast_link_local()
                && dst.ip().is_unicast_link_local() =>
        {
            src.set_scope_id(dst.scope_id());
            std::net::SocketAddr::V6(src)
        }
        (local, _) => local,
    }
}

/// Connect with the appropriate transport security:
/// - TCP auth (MD5/AO) + GTSM: `connect_auth` creates the socket,
///   signs the SYN and arms the fd's TTL *and receive-side min-TTL
///   filter* before `connect(2)` - the SYN itself carries the GTSM
///   TTL (RFC 5082 section 3.1), and every inbound segment of the session,
///   SYN-ACK included, passes the hop-budget threshold (section 2 - the
///   filter FRR's `bgp_set_socket_ttl` arms on its connect sockets
///   too; a peer answering at a kernel-default TTL fails the
///   handshake instead of coming up unprotected).
/// - GTSM only: `connect_gtsm` creates the socket with the same
///   two-direction arming.
/// - Neither: plain connect - bound to `local` when configured so the
///   peer sees the configured source address.
///
/// `local` is honoured in every branch: the auth and GTSM paths
/// `bind(2)` the raw socket to it before `connect(2)` so the SYN
/// carries the operator's chosen source IP (the same combined posture
/// BIRD/FRR offer via `local <ip>` + `password` / `ttl security`).
///
/// Lab-config tolerance: when `local` names an address this host does
/// not own (the `192.0.2.x` next-hop-self-as-hint case), every branch
/// retries without the bind so the session still comes up - the peer
/// without GTSM/auth still accepts the kernel-chosen source, and the
/// peer with auth/GTSM will fail the SYN's MAC/TTL check anyway, so
/// the retry never makes things worse.
///
/// The Err payload marks kernel-unsupported auth as fatal for this peer
/// (fail closed: the key was configured, running without it is worse
/// than not running the session).
fn connect_secure(
    sockaddr: std::net::SocketAddr,
    local: Option<std::net::SocketAddr>,
    auth: &TcpAuth,
    gtsm: &Gtsm,
) -> Result<TcpStream, (String, bool)> {
    // A link-local source needs its zone to bind: `IpAddr`-configured
    // sources carry none, and `bind(2)` refuses a zone-less link-local
    // (EINVAL) - the session would never dial. The session link's zone
    // comes from the peer sockaddr: a link-local destination is
    // on-link per RFC 4291 section 2.5.6, so the egress interface the peer's
    // scope names is also the interface the source lives on - the
    // zone of the one is the zone of the other.
    let local = local.map(|l| zone_link_local_source(l, sockaddr));
    if !auth.is_none() {
        // RFC 5082 section 3.1 + section 2: the outbound TTL and the
        // receive-side min-TTL filter both ride the fd arming below, before
        // connect(2), so the SYN carries the TTL and the session's inbound
        // segments pass the threshold. GTSM's send TTL is 255 whenever the
        // feature is on (single-hop and multihop alike - a GTSM transmitter
        // never lowers it).
        let gtsm_arg = (!gtsm.is_disabled()).then_some(gtsm);
        match lr_osroute::tcp_auth::connect_auth(
            sockaddr,
            auth,
            Duration::from_secs(5),
            local,
            gtsm_arg,
        ) {
            Ok(s) => Ok(s),
            Err(e) => {
                if e.is_kernel_unsupported() {
                    Err((format!("session auth not supported by kernel: {e}"), true))
                } else if e.is_addr_not_available() && local.is_some() {
                    // Lab-config tolerance: the local address is not
                    // assigned to any interface. Fall back to the
                    // kernel-chosen source by retrying without the
                    // bind - mirrors the `connect_bound` arm below.
                    log_warn!(
                        Component::Bgp,
                        "local address {} not assigned to any interface; \
                         falling back to kernel-chosen source (auth path)",
                        local.unwrap().ip()
                    );
                    match lr_osroute::tcp_auth::connect_auth(
                        sockaddr,
                        auth,
                        Duration::from_secs(5),
                        None,
                        gtsm_arg,
                    ) {
                        Ok(s) => Ok(s),
                        Err(e2) => {
                            if e2.is_kernel_unsupported() {
                                Err((format!("session auth not supported by kernel: {e2}"), true))
                            } else {
                                Err((format!("{e2}"), false))
                            }
                        }
                    }
                } else {
                    Err((format!("{e}"), false))
                }
            }
        }
    } else if !gtsm.is_disabled() {
        match lr_osroute::gtsm::connect_gtsm(sockaddr, gtsm, Duration::from_secs(5), local) {
            Ok(s) => Ok(s),
            Err(e) => {
                if e.is_kernel_unsupported() {
                    Err((format!("GTSM not supported by kernel: {e}"), true))
                } else if e.is_addr_not_available() && local.is_some() {
                    log_warn!(
                        Component::Bgp,
                        "local address {} not assigned to any interface; \
                         falling back to kernel-chosen source (GTSM path)",
                        local.unwrap().ip()
                    );
                    match lr_osroute::gtsm::connect_gtsm(
                        sockaddr,
                        gtsm,
                        Duration::from_secs(5),
                        None,
                    ) {
                        Ok(s) => Ok(s),
                        Err(e2) => {
                            if e2.is_kernel_unsupported() {
                                Err((format!("GTSM not supported by kernel: {e2}"), true))
                            } else {
                                Err((format!("{e2}"), false))
                            }
                        }
                    }
                } else {
                    Err((format!("{e}"), false))
                }
            }
        }
    } else if let Some(local) = local {
        match lr_osroute::tcp_bind::connect_bound(local, sockaddr, Duration::from_secs(5)) {
            Ok(s) => Ok(s),
            // `local_address` is primarily a next-hop-self value and
            // may name an address the host does not own (192.0.2.x in
            // lab configs); fall back to the kernel's source choice
            // exactly as before the bind existed.
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                log_warn!(
                    Component::Bgp,
                    "local address {} not assigned to any interface; \
                     falling back to kernel-chosen source",
                    local.ip()
                );
                TcpStream::connect_timeout(&sockaddr, Duration::from_secs(5))
                    .map_err(|e2| (format!("{e2}"), false))
            }
            Err(e) => Err((format!("{e}"), false)),
        }
    } else {
        TcpStream::connect_timeout(&sockaddr, Duration::from_secs(5))
            .map_err(|e| (format!("{e}"), false))
    }
}

/// True when an established outbound connection shows the self-connect
/// symptom: the kernel sourced the dial from a loopback address while
/// the destination is not loopback at all.
///
/// The source test covers the whole loopback range, not just
/// 127.0.0.1/::1: a daemon with `local_address 127.0.0.2` dialling a
/// blackholed destination is the same self-delivery as the
/// kernel-chosen 127.0.0.1 case. The destination test is the mirror
/// image - it must NOT fire for any loopback destination, because
/// loopback aliases (127.0.0.2, 127.10.0.1, ... - the standard lab
/// topology for multi-daemon BGP tests on one host) are legitimate
/// peers: Linux sources a dial to any 127/8 address from 127.0.0.1,
/// and the peer daemon listening on the alias receives it. Only a
/// non-loopback destination that resolves to a loopback source is
/// the symptom: the SYN was delivered to this daemon's own listener
/// via the loopback adapter (a blackhole route the daemon installed
/// covering the peer), not to the peer.
fn is_self_connect_symptom(local: &std::net::IpAddr, remote: &std::net::IpAddr) -> bool {
    local.is_loopback() && !remote.is_loopback()
}

/// Ask the kernel whether a USABLE route exists to `peer` - a route
/// that would actually deliver the SYN to the peer, not a blackhole.
///
/// On Windows: `GetBestRoute2` returns the best route; if the route's
/// `NextHop` is the on-link form (all zeros) AND the interface is the
/// loopback or a blackhole discard interface, the route is NOT usable.
/// Simpler heuristic that works in practice: if the resolved source
/// address is `127.0.0.1`/`::1`, the kernel would route via loopback
/// (blackhole delivery), so return `false`.
///
/// On Linux: `ip route get` is the authoritative check - a blackhole
/// route returns "blackhole" in the output. This module doesn't shell
/// out (the daemon is platform-independent); instead it relies on the
/// daemon's own `route_reaches` check after connect (the self-connect
/// guard). On Linux the self-connect scenario doesn't arise because
/// Linux's blackhole route discards the SYN (no loopback delivery).
///
/// Returns `true` when a usable route is believed to exist (or the
/// platform can't tell), `false` only when we KNOW the route is
/// blackhole/loopback. The conservative `true` default keeps the
/// daemon running on platforms without the diagnostic.
fn route_reaches(peer: &std::net::SocketAddr) -> bool {
    imp::route_reaches(peer)
}

#[cfg(all(feature = "std", target_os = "windows"))]
mod route_check {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
    use windows_sys::Win32::Networking::WinSock::SOCKADDR_INET;

    /// Ask the kernel whether a USABLE route exists to `peer`.
    ///
    /// Windows has no blackhole route type - lr's "blackhole" installs
    /// are on-link rows on a real interface (the stack ARP-resolves the
    /// covered destination, resolution fails, traffic dies as
    /// host-unreachable). `GetBestRoute2` returns the on-link row's
    /// interface and its address as the source - NOT loopback. So
    /// checking the source for 127.0.0.1 (the previous approach) never
    /// fires: the blackhole looks like a normal on-link route to
    /// `GetBestRoute2`.
    ///
    /// The reliable signal: the route's **protocol tag + next hop**.
    /// lr's blackhole installs use `RouteProtocolNetMgmt` with an
    /// on-link next hop (0.0.0.0 / ::). A Babel-learned route uses
    /// `RouteProtocolRip` with a real gateway (e.g. 169.254.1.6).
    /// A connected route uses `RouteProtocolLocal` with on-link next
    /// hop - that IS usable (the peer is on-link). So: only treat the
    /// route as unreachable when it's an lr-installed blackhole
    /// (NetMgmt + on-link next hop). Everything else (Rip with a
    /// gateway, Local on-link, Bgp) is usable.
    pub fn route_reaches(peer: &std::net::SocketAddr) -> bool {
        let destination = sockaddr_for(peer);
        let mut best_route: MIB_IPFORWARD_ROW2 = unsafe { core::mem::zeroed() };
        let mut best_source: SOCKADDR_INET = unsafe { core::mem::zeroed() };
        let rc = unsafe {
            GetBestRoute2(
                core::ptr::null(),
                0,
                core::ptr::null(),
                &destination,
                0,
                &mut best_route,
                &mut best_source,
            )
        };
        if rc != NO_ERROR || best_route.InterfaceIndex == 0 {
            return false;
        }
        // lr's blackhole: Protocol == RouteProtocolNetMgmt AND next hop
        // is the on-link form (0.0.0.0 / ::). Everything else is usable.
        use windows_sys::Win32::Networking::WinSock::RouteProtocolNetMgmt;
        if best_route.Protocol == RouteProtocolNetMgmt {
            let nh = unsafe { inet_addr_of(&best_route.NextHop) };
            if is_zero_addr(&nh) {
                // lr's blackhole on-link row - don't dial.
                return false;
            }
        }
        true
    }

    /// True for 0.0.0.0 / :: (the on-link next-hop form).
    fn is_zero_addr(ip: &std::net::IpAddr) -> bool {
        match ip {
            std::net::IpAddr::V4(v4) => v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => v6.is_unspecified(),
        }
    }

    fn sockaddr_for(addr: &std::net::SocketAddr) -> SOCKADDR_INET {
        use windows_sys::Win32::Networking::WinSock::{
            AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
        };
        let mut sa: SOCKADDR_INET = unsafe { core::mem::zeroed() };
        match addr {
            std::net::SocketAddr::V4(a) => {
                let v4 = unsafe { &mut *core::ptr::addr_of_mut!(sa).cast::<SOCKADDR_IN>() };
                v4.sin_family = AF_INET;
                v4.sin_port = a.port().to_be();
                v4.sin_addr.S_un.S_un_b.s_b1 = a.ip().octets()[0];
                v4.sin_addr.S_un.S_un_b.s_b2 = a.ip().octets()[1];
                v4.sin_addr.S_un.S_un_b.s_b3 = a.ip().octets()[2];
                v4.sin_addr.S_un.S_un_b.s_b4 = a.ip().octets()[3];
            }
            std::net::SocketAddr::V6(a) => {
                let v6 = unsafe { &mut *core::ptr::addr_of_mut!(sa).cast::<SOCKADDR_IN6>() };
                v6.sin6_family = AF_INET6;
                v6.sin6_port = a.port().to_be();
                v6.sin6_addr.u.Byte = a.ip().octets();
                v6.Anonymous.sin6_scope_id = a.scope_id();
            }
        }
        sa
    }

    unsafe fn inet_addr_of(sa: &SOCKADDR_INET) -> std::net::IpAddr {
        use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};
        let family = unsafe { sa.si_family };
        if family == AF_INET6 {
            let v6 = unsafe { &*core::ptr::addr_of!(*sa).cast::<SOCKADDR_IN6>() };
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(v6.sin6_addr.u.Byte))
        } else {
            let v4 = unsafe { &*core::ptr::addr_of!(*sa).cast::<SOCKADDR_IN>() };
            let s = &v4.sin_addr.S_un.S_un_b;
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(s.s_b1, s.s_b2, s.s_b3, s.s_b4))
        }
    }
}

#[cfg(all(feature = "std", target_os = "windows"))]
use route_check as imp;
#[cfg(all(feature = "std", not(target_os = "windows")))]
mod imp {
    pub fn route_reaches(_peer: &std::net::SocketAddr) -> bool {
        // Non-Windows: Linux's blackhole discards the SYN (no loopback
        // delivery), so the self-connect scenario doesn't arise. Always
        // dial - the self-connect guard catches the rare case.
        true
    }
}

/// Drop-guard latching one connector generation as exited (see
/// `PeerEntry::connector_gen`).
struct ConnectorExitAck {
    gen: u64,
    exited: Arc<AtomicU64>,
}

impl Drop for ConnectorExitAck {
    fn drop(&mut self) {
        self.exited.store(self.gen, Ordering::Relaxed);
    }
}

/// The section 6.8 collision-loss reconnect backoff, factored out of the
/// connector loop so the policy is unit-testable. See the backoff-
/// policy comment inside `spawn_connector` for the loop context.
///
/// `sibling_inbound_established` - the state of this peer's inbound
/// challenger session (the section 6.8 collision sibling the daemon
/// registers for a bidirectional peer), if one exists:
///
/// - `None` - no challenger session exists (the daemon has no
///   listener for this peer, or the peer is outbound-only): the
///   peer's surviving session is unobservable from here, so the
///   hold-window wait is the only protection and applies unchanged.
/// - `Some(true)` - the challenger is Established: the peer's
///   surviving transport IS our inbound; the churn guard at the loop
///   top holds the connector anyway, and the hold-window cadence
///   keeps any future dial attempts quiet.
/// - `Some(false)` - the challenger exists and is not Established:
///   the total-loss shape. The RFC 4271 section 6.8 procedure is
///   non-convergent under a delivery skew - each side legally
///   resolves against a sibling in OpenConfirm on one side and
///   Established on the other, so both transports die (BIRD and FRR
///   implement the same arms and share the hole). The "peer holds a
///   live session" premise of the hold window is false, so recovery
///   speed is the convergence tool: the ordinary doubling ladder
///   redials in seconds, and the churn guard holds the connector
///   the moment the sibling establishes (a dial that slips through
///   earlier bounces off the peer's Established-protection rule at
///   most once per ladder step).
///
/// `ladder_ms` is the connector's current ordinary-backoff value
/// (the doubling ladder state); `hold_window_ms` is the clamped
/// peer-hold-time wait (`collision_backoff_ms`).
fn collision_loss_backoff_ms(
    sibling_inbound_established: Option<bool>,
    ladder_ms: u64,
    hold_window_ms: u64,
) -> u64 {
    match sibling_inbound_established {
        None | Some(true) => hold_window_ms,
        Some(false) => (ladder_ms * 2).clamp(1_000, 30_000),
    }
}

/// One outbound peer: connect, run the session until it drops, back
/// off, repeat - for the lifetime of the daemon.
pub(crate) fn spawn_connector(
    rt: &Arc<Runtime>,
    reactor: &bgp_reactor::BgpReactor,
    entry: &PeerEntry,
    cfg: &DaemonConfig,
    live: Arc<AtomicUsize>,
) {
    let rt = Arc::clone(rt);
    let remote = entry.spec.remote.clone().expect("outbound peer has remote");
    let auth = entry.auth.clone();
    let gtsm = entry.gtsm;
    let handle = entry.handle;
    // Configuration-reload stop flag: the connector's loop and every
    // sleep check it, so a reload that removes or replaces this peer
    // retires the thread within one sleep slice (<=100 ms) or one
    // backoff pass instead of dialing the now-unconfigured address.
    let stop = Arc::clone(&entry.stop);
    // Generation bookkeeping (see `PeerEntry::connector_gen`): this
    // spawn takes the next generation and the ack latches it on every
    // exit path - plain return, stop flag, daemon shutdown, panic.
    let connector_gen = Arc::clone(&entry.connector_gen);
    let connector_exited = Arc::clone(&entry.connector_exited);
    let this_generation = connector_gen.fetch_add(1, Ordering::Relaxed) + 1;
    // Kept for the spawn-failure arm: the closure below moves
    // `connector_exited` into the thread, so the outer error path
    // needs its own Arc to latch the generation with.
    let exited_on_spawn_fail = Arc::clone(&connector_exited);
    // RFC 4271 section 6.8 churn guard: a bidirectional peer holds one
    // transport at a time once its inbound challenger session is Established -
    // the remote's resolver (or ours) has already picked a winner, so a fresh
    // outbound dial would only bounce off the peer's Established-protection
    // rule (Cease / Connection Collision Resolution) and churn both ends. Stay
    // passive until the winning session goes away.
    let sibling_in = entry.handle_in;
    // Latched on a section 6.8 collision loss (observability + future policy
    // hooks; the connector's own backoff policy drives the timing).
    let lost_once = Arc::clone(&entry.outbound_lost_collision);
    let label = entry.spec.label().to_string();
    // Collision-lost cooldown: after THIS transport loses a section 6.8
    // collision the peer holds a live session we cannot see. Wait out roughly
    // its hold-time window (clamped 10-120 s) before dialing again - BIRD/FRR
    // parity: the losing connection waits out its ConnectRetry instead of
    // hammering the peer at the base delay. The connector's end-handling
    // narrows this to the shapes where the peer's surviving session is really
    // unobservable from here (no listener) or is our own inbound challenger -
    // see the backoff-policy comment there.
    let collision_backoff_ms =
        (entry.spec.hold_time.unwrap_or(cfg.hold_time) as u64).clamp(10, 120) * 1_000;
    let bfd = entry.bfd.clone();
    // draft-ietf-idr-bgp-bfd-strict-mode-19: captured into the
    // connector's closure so the BFD hold-off check can apply the
    // strict-mode gate (block establishment whenever BFD is down,
    // not just after the first Up-to-Down transition).
    let entry_bfd_strict_mode = entry.bfd_strict_mode;
    // The reactor clone this connector's session submissions ride
    // on (see `bgp_reactor.rs`).
    let reactor = reactor.clone();
    // Source the connection from the configured local address when
    // one exists (port 0 = ephemeral). Precompute one candidate per
    // family: the remote may be a hostname that resolves to either
    // family, and binding a v4 source on a v6 socket fails with
    // EINVAL ("local and peer address families differ").
    let local_v4 = dial_local_address(cfg, &entry.spec, false)
        .map(|ip| std::net::SocketAddr::new(to_std_ip(ip), 0));
    let local_v6 = dial_local_address(cfg, &entry.spec, true)
        .map(|ip| std::net::SocketAddr::new(to_std_ip(ip), 0));
    let connector_label = label.clone();
    if let Err(e) = thread::Builder::new()
        .name(format!("lr-connect-{}", label))
        .spawn(move || {
            // Latch this connector's generation on exit - every path,
            // including a panic unwind, so a reload waiting on the
            // predecessor never waits on a thread that is already
            // gone.
            let _exit_ack = ConnectorExitAck {
                gen: this_generation,
                exited: connector_exited,
            };
            let mut backoff_ms: u64 = 1_000;
            // Logs the churn guard's engagement once per continuous
            // hold-off (the guard polls every 500 ms; without the flag
            // the log would repeat at that cadence - and without the
            // line at all, an operator watching a silent connector
            // cannot tell "held off by the inbound winner" from a
            // stuck dial).
            let mut holding_off_logged = false;
            loop {
                // A reload stopped this peer: exit without dialing.
                if stop.load(Ordering::Relaxed) {
                    log_info!(
                        Component::Bgp,
                        "peer {label}: connector stopped (configuration reload)"
                    );
                    return;
                }
                if !rt.running.load(Ordering::Relaxed) {
                    break;
                }
                dispatch_signals(&rt);
                if !rt.running.load(Ordering::Relaxed) {
                    break;
                }
                // BFD hold-off. The default `bfd = true` behaviour
                // blocks re-establishment after the session has been
                // Up at least once (the typical fast-fail gate).
                // draft-ietf-idr-bgp-bfd-strict-mode-19: when the
                // peer advertises strict-mode, the gate also blocks
                // the first establishment - the session does not come
                // up until BFD reports Up, with no hold-timer
                // fallback.
                if let Some(bfd) = &bfd {
                    let ever_up = bfd.ever_up.load(Ordering::Relaxed);
                    let up = bfd.up.load(Ordering::Relaxed);
                    let admin_down = bfd.admin_down.load(Ordering::Relaxed);
                    // The draft treats AdminDown as an acceptable
                    // non-Down state for the strict-mode gate
                    // (section 8.5.1), so only a real Down blocks.
                    let block = if entry_bfd_strict_mode {
                        !up && !admin_down
                    } else {
                        ever_up && !up
                    };
                    if block {
                        sleep_interruptible_peer(&rt, &stop, Duration::from_millis(200));
                        continue;
                    }
                }
                // RFC 4271 section 6.8 churn guard: the sibling inbound session
                // is Established - the peer already picked its transport.
                if let Some(hin) = sibling_in {
                    let hold_off = rt
                        .router
                        .read()
                        .unwrap()
                        .session_peer_state(hin)
                        .map(|s| s == "Established")
                        .unwrap_or(false);
                    if hold_off {
                        if !holding_off_logged {
                            holding_off_logged = true;
                            log_info!(
                                Component::Bgp,
                                "peer {label}: inbound session Established - \
                                 holding the outbound connector (RFC 4271 section 6.8: \
                                 the peer already picked its transport)"
                            );
                        }
                        sleep_interruptible_peer(&rt, &stop, Duration::from_millis(500));
                        continue;
                    }
                    holding_off_logged = false;
                }
                // Max-prefix Restart cooldown (FRR `bgp maximum-prefix
                // restart <secs>` / BIRD `restart time`): a peer that
                // tripped the hard limit tore the session down and armed a
                // re-establishment gate. Stay passive until the cooldown
                // elapses so the peer cannot re-learn a route that would
                // immediately re-trip the limit. A cooldown of 0 (the
                // default) makes Restart behave like Teardown and this
                // branch is a no-op.
                if let Some(remaining) = rt
                    .router
                    .read()
                    .unwrap()
                    .session_restart_cooldown_remaining(handle)
                {
                    // Poll at a sub-second cadence so shutdown and a
                    // router-clock tick both land promptly.
                    sleep_interruptible_peer(&rt, &stop, Duration::from_millis(remaining.min(500)));
                    continue;
                }
                let sockaddr = match resolve(&remote) {
                    Some(a) => a,
                    None => {
                        // A resolution failure is usually transient
                        // (the resolver restarting, a cold DNS path at
                        // boot) - the same class of failure as a
                        // refused TCP dial below. Retiring the
                        // connector here meant a single failed lookup
                        // permanently disabled the peer until a daemon
                        // restart, while a peer that resolved but
                        // refused connections retried forever. Ride
                        // the same backoff ladder a failed dial uses
                        // (FRR's bgpd retries the resolution on each
                        // ConnectRetry expiry).
                        log_warn!(
                            Component::Bgp,
                            "peer {label}: cannot resolve {remote} (retrying in {backoff_ms}ms)"
                        );
                        sleep_interruptible_peer(&rt, &stop, Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(30_000);
                        continue;
                    }
                };
                // Route-aware dial guard: before dialing, check whether
                // the kernel has a route to the peer. When the daemon's
                // own blackhole route covers the peer (the production
                // topology: static 172.23.10.96/27 blackhole covers
                // .98/.101), the blackhole is NOT a usable route - the
                // SYN would be delivered to loopback (self-connect).
                // Wait for Babel to install the /32 route that overrides
                // the blackhole BEFORE dialing.
                //
                // This avoids the "backoff expires but no route ->
                // self-connect -> backoff again" timing loop the
                // production report described. The check uses
                // GetBestRoute2 (Windows) / ip route get (Linux) to
                // ask the kernel, NOT a static config lookup - so it
                // adapts to Babel's route install/withdraw cadence in
                // real time.
                if !route_reaches(&sockaddr) {
                    log_info!(
                        Component::Bgp,
                        "peer {label}: waiting for a kernel route to {remote} (covered by blackhole or no route yet)"
                    );
                    // Short poll - don't consume the full backoff
                    // (which would be 30 s on the ladder). Poll every
                    // 1 s so Babel's /32 route lands and the next dial
                    // happens immediately.
                    sleep_interruptible_peer(&rt, &stop, Duration::from_millis(1_000));
                    continue;
                }
                log_info!(Component::Bgp, "peer {label}: connecting to {remote} ...");
                let local = if sockaddr.is_ipv6() { local_v6 } else { local_v4 };
                match connect_secure(sockaddr, local, &auth, &gtsm) {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        // Log the actual source IP the kernel assigned
                        // after the bind+connect. The message shows BOTH
                        // endpoints so the operator can distinguish an
                        // outbound dial (local -> remote) from an inbound
                        // accept (remote -> local). The previous wording
                        // "connected from <local>" was ambiguous and was
                        // read as "the peer connected from <local>" -
                        // i.e. a self-connect - when <local> is the
                        // daemon's own interface address.
                        let actual_local = stream.local_addr().ok();
                        if let Some(la) = &actual_local {
                            log_info!(
                                Component::Bgp,
                                "peer {label}: outbound TCP established {la} -> {sockaddr}"
                            );
                        }
                        // Self-connect guard: if the kernel routed the
                        // outbound SYN through loopback (a loopback
                        // source address) AND the destination is not a
                        // loopback address, the connection was accepted
                        // by THIS daemon's own listener on 0.0.0.0:179.
                        // Both ends of the TCP connection are the same
                        // process - the BGP OPEN exchange sees the same
                        // router-id on both sides, and section 6.8 collision
                        // resolution fires endlessly (Cease/7 every
                        // reconnect cycle). This happens when the
                        // destination is covered by a blackhole route
                        // the daemon itself installed (e.g. a static
                        // `172.23.10.96/27 blackhole` covering the
                        // peer `172.23.10.98`) and Windows delivers
                        // the SYN to loopback instead of discarding
                        // it.
                        //
                        // The guard fires only when the destination is
                        // not loopback at all. A dial to a loopback
                        // alias (127.0.0.2, 127.10.0.1, ... - the
                        // standard multi-daemon lab topology) also
                        // sources from 127.0.0.1 on Linux, and that
                        // peer is a different daemon listening on the
                        // alias - not a self-connect. `is_self_connect_symptom`
                        // keeps the two apart.
                        //
                        // Abort the connection immediately - do NOT
                        // proceed to BGP OPEN exchange. The connector's
                        // backoff grows the ladder, giving Babel time to
                        // install the /32 route that overrides the
                        // blackhole and lets the next dial reach the
                        // actual peer.
                        if let Some(la) = &actual_local {
                            if is_self_connect_symptom(&la.ip(), &sockaddr.ip()) {
                                log_error!(
                                    Component::Bgp,
                                    "peer {label}: ABORTED self-connect from {la} - \
                                     the outbound SYN was delivered to this daemon's own \
                                     listener via loopback (the destination is likely \
                                     covered by a blackhole route the daemon installed). \
                                     Waiting for the Babel /32 route to override the \
                                     blackhole before the next dial."
                                );
                                drop(stream);
                                // Treat as a non-collision failure: grow
                                // the backoff ladder so the next dial waits
                                // for Babel to converge.
                                backoff_ms = (backoff_ms * 2).min(30_000);
                                log_debug!(
                                    Component::Bgp,
                                    "peer {label}: reconnecting in {backoff_ms}ms"
                                );
                                sleep_interruptible_peer(&rt, &stop, Duration::from_millis(backoff_ms));
                                continue;
                            }
                        }
                        live.fetch_add(1, Ordering::Relaxed);
                        // Submit the established socket to the session
                        // reactor and block on the completion channel -
                        // the connector owns the peer lifecycle (dial,
                        // backoff ladder), the reactor owns the session
                        // pump. The old shape called `run_peer_session`
                        // inline on this thread; blocking on the
                        // completion is the same lifecycle, minus the
                        // per-session poll thread.
                        let (end_tx, end_rx) = std::sync::mpsc::channel::<bgp_reactor::SessionEnd>();
                        let submitted =
                            reactor.submit(stream, handle, bfd.clone(), Box::new(move |end| {
                                // The reactor runs this exactly once,
                                // after the socket is closed - the send
                                // cannot block (unbounded channel).
                                let _ = end_tx.send(end);
                            }));
                        let end = match (submitted, end_rx.recv()) {
                            (Err(e), _) => {
                                log_error!(
                                    Component::Bgp,
                                    "peer {label}: session submit failed: {e}"
                                );
                                bgp_reactor::SessionEnd::DaemonShutdown
                            }
                            (_, Err(_)) => {
                                // The reactor dropped its end without a
                                // completion (the daemon is exiting).
                                bgp_reactor::SessionEnd::DaemonShutdown
                            }
                            (_, Ok(end)) => end,
                        };
                        live.fetch_sub(1, Ordering::Relaxed);
                        let collision_lost =
                            end == bgp_reactor::SessionEnd::CollisionLost;
                        if collision_lost {
                            lost_once.store(true, Ordering::Relaxed);
                        }
                        if end.is_err_path() {
                            log_error!(
                                Component::Bgp,
                                "peer {label}: session ended: {}",
                                end.message()
                            );
                        }
                        if !rt.running.load(Ordering::Relaxed) {
                            break;
                        }
                        // Backoff policy: a transport that actually carried an
                        // Established session resets the ladder; a section 6.8
                        // collision loss waits out the peer's hold window (the
                        // peer holds a live session we cannot see - dialing
                        // sooner only bounces off its Established-protection
                        // rule, RFC 4271 section 6.8); every other failure
                        // grows the ladder. The old string-match on
                        // `"collision resolution"` is the enum equality above.
                        // The collision-loss arm delegates to
                        // `collision_loss_backoff_ms`, which narrows the
                        // hold-window wait to the shapes where the peer's live
                        // session is real - see that function's docs for the
                        // total-loss rationale.
                        if collision_lost {
                            let sibling_established = sibling_in.map(|hin| {
                                rt.router
                                    .read()
                                    .unwrap()
                                    .session_peer_state(hin)
                                    .map(|s| s == "Established")
                                    .unwrap_or(false)
                            });
                            backoff_ms =
                                collision_loss_backoff_ms(sibling_established, backoff_ms, collision_backoff_ms);
                        } else if !end.is_err_path()
                            || rt.router.read().unwrap().session_was_established(handle)
                        {
                            backoff_ms = 1_000;
                        } else {
                            backoff_ms = (backoff_ms * 2).min(30_000);
                        }
                        log_debug!(Component::Bgp, "peer {label}: reconnecting in {backoff_ms}ms");
                        sleep_interruptible_peer(&rt, &stop, Duration::from_millis(backoff_ms));
                    }
                    Err((e, fatal)) => {
                        if fatal {
                            log_error!(Component::Bgp, "peer {label}: {e}");
                            return;
                        }
                        log_warn!(
                            Component::Bgp,
                            "peer {label}: connect failed ({e}); retrying in {backoff_ms}ms"
                        );
                        sleep_interruptible_peer(&rt, &stop, Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(30_000);
                    }
                }
            }
        })
    {
        // The thread never left the ground (thread-limit / resource
        // exhaustion - not a dial failure): the peer stays silent
        // with nothing in the log unless this says so. Latch the
        // generation's exit so the reload path's replacement wait
        // does not wait out its window on a thread that never
        // existed - the same every-path discipline the
        // `ConnectorExitAck` guard applies to a thread that did
        // (same ordering: Relaxed pairs with the reload's load).
        exited_on_spawn_fail.store(this_generation, Ordering::Relaxed);
        log_error!(
            Component::Bgp,
            "peer {connector_label}: connector thread could not start: {e}"
        );
    }
}

/// Unit tests for the section 6.8 collision-loss backoff decision
/// (`collision_loss_backoff_ms`). The E2E shapes are covered by
/// `crates/lr-cli/tests/daemon_collision.rs` (the total-loss recovery)
/// and `tests/interop/bgp_collision_backoff.sh` (the no-listener
/// hold-window wait); these pin the pure decision table.
#[cfg(test)]
mod collision_loss_backoff_tests {
    use super::*;

    /// No inbound challenger session (the daemon has no listener for
    /// the peer): the peer's surviving session is unobservable, so
    /// the hold-window wait applies unchanged - the shape the
    /// `bgp_collision_backoff.sh` interop lab pins end-to-end.
    #[test]
    fn no_challenger_session_waits_out_the_hold_window() {
        assert_eq!(collision_loss_backoff_ms(None, 1_000, 90_000), 90_000);
        // The ladder value must not leak into the decision.
        assert_eq!(collision_loss_backoff_ms(None, 30_000, 10_000), 10_000);
    }

    /// Challenger Established: the peer's surviving transport is our
    /// own inbound; the churn guard holds the connector and the
    /// hold-window cadence keeps any future dials quiet.
    #[test]
    fn established_challenger_waits_out_the_hold_window() {
        assert_eq!(collision_loss_backoff_ms(Some(true), 1_000, 90_000), 90_000);
    }

    /// The total-loss shape (challenger exists, not Established): both
    /// transports died in the section 6.8 race, nobody holds a session, and
    /// recovery speed converges the pair - the ordinary doubling
    /// ladder, floored at the base delay and capped at the same
    /// 30 s ceiling the ordinary path uses.
    #[test]
    fn total_loss_uses_the_ordinary_ladder() {
        assert_eq!(collision_loss_backoff_ms(Some(false), 1_000, 90_000), 2_000);
        assert_eq!(collision_loss_backoff_ms(Some(false), 4_000, 90_000), 8_000);
        // Cap and floor.
        assert_eq!(
            collision_loss_backoff_ms(Some(false), 30_000, 90_000),
            30_000
        );
        assert_eq!(
            collision_loss_backoff_ms(Some(false), u64::MAX / 2, 90_000),
            30_000,
            "a saturated ladder clamps instead of overflowing"
        );
        assert_eq!(collision_loss_backoff_ms(Some(false), 0, 90_000), 1_000);
    }
}

/// Unit tests for the self-connect guard predicate
/// (`is_self_connect_symptom`). The E2E shape - a daemon dialling a
/// peer on a loopback alias establishing a session - is pinned by
/// `crates/lr-cli/tests/daemon_loopback_peer.rs`; these pin the pure
/// decision table.
#[cfg(test)]
mod self_connect_guard_tests {
    use super::is_self_connect_symptom;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("test address parses")
    }

    /// The symptom the guard exists for: the kernel sourced the dial
    /// from loopback while the destination is not loopback - the SYN
    /// was delivered to this daemon's own listener, not to the peer.
    #[test]
    fn loopback_source_to_non_loopback_destination_is_self_connect() {
        assert!(is_self_connect_symptom(
            &ip("127.0.0.1"),
            &ip("172.23.10.98")
        ));
        assert!(is_self_connect_symptom(&ip("127.0.0.5"), &ip("10.0.0.5")));
        assert!(is_self_connect_symptom(&ip("::1"), &ip("2001:db8::5")));
    }

    /// The standard multi-daemon lab topology: the peer listens on a
    /// loopback alias and the kernel sources the dial from 127.0.0.1.
    /// A loopback destination is a peer, not a self-delivery - the
    /// previous destination test (exactly 127.0.0.1) false-positived
    /// on every alias.
    #[test]
    fn loopback_destination_is_a_peer_whatever_the_source() {
        assert!(!is_self_connect_symptom(&ip("127.0.0.1"), &ip("127.0.0.2")));
        assert!(!is_self_connect_symptom(
            &ip("127.0.0.1"),
            &ip("127.10.0.1")
        ));
        assert!(!is_self_connect_symptom(&ip("127.0.0.2"), &ip("127.0.0.3")));
        assert!(!is_self_connect_symptom(&ip("127.0.0.1"), &ip("::1")));
    }

    /// A normal egress-sourced dial to a real peer never trips the
    /// guard, even when both ends sit on the same host's addresses.
    #[test]
    fn ordinary_dials_do_not_trip_the_guard() {
        assert!(!is_self_connect_symptom(&ip("192.0.2.1"), &ip("192.0.2.2")));
        assert!(!is_self_connect_symptom(&ip("192.0.2.1"), &ip("127.0.0.2")));
        assert!(!is_self_connect_symptom(
            &ip("2001:db8::1"),
            &ip("2001:db8::2")
        ));
    }
}
