//! Peer-level configuration reload for the BGP engine — issue #101
//! "Improving Configuration Reloading": atomic replacement of the
//! configuration with the automatic restart of only the minimal
//! necessary units.
//!
//! The unit model:
//!
//! - **One `[[peer]]` is one unit.** A peer added, removed or changed
//!   with session-affecting fields costs exactly that peer's
//!   sessions: the reload stops its connector, closes its live
//!   transports with the matching RFC 4486 §4.1 Cease subcode
//!   (Peer De-configured for a removal, Administrative Reset for a
//!   reconfiguration), removes and re-adds its router sessions, and
//!   respawns its connector. Every other peer's Established sessions
//!   keep running.
//! - **Policy is one unit, swapped in place.** Route-maps, named
//!   lists and per-session filter bindings live behind the
//!   [`LivePolicyState`](super::daemon_policy::LivePolicyState) swap
//!   boundary; a reload re-compiles them against the post-diff
//!   session handles and swaps. Sessions whose import policy may have
//!   changed are soft-reconfigured (`soft_reconfig_inbound`) — the
//!   BIRD `configure` behaviour — instead of restarted.
//! - **The listener is one unit.** A listen-address change, a change
//!   of the armed session-auth set or a change of the armed GTSM
//!   filter replaces the listener socket: the reload builds and arms
//!   the fresh socket first — while the old one still serves,
//!   whenever the fresh port is free — and the reactor's attach step
//!   swaps the two in one go. A fresh port another process holds
//!   fails the reload without touching the previous listener, so the
//!   old address never stops serving. A same-address re-arm (or a
//!   move that reuses the old listener's own port) closes the old
//!   socket before the bind; a failure in that window — the bind or
//!   the reactor's attach — restores the recorded listener (address,
//!   auth set, GTSM filter) rather than leaving the daemon deaf.
//! - **BFD sessions are per-peer units** driven through the
//!   supervisor's command channel; the `[bfd]` timer triple re-points
//!   every session through `BfdSession::update_timers` (RFC 5880
//!   §6.8.3). A peer restart re-points its session to the fresh
//!   configuration: a session whose supervision key (peer address,
//!   local address, mode) is unchanged survives in place, any other
//!   change — `bfd` turned off, a `bfd_multihop` flip, a re-pointed
//!   local address — tears the old session down and builds its
//!   replacement.
//! - **The speaker identity is one daemon-wide unit.** A `local_as`
//!   or `router_id` change is applied as a restart of every peer's
//!   sessions (RFC 4486 §4.1 Cease/4 Administrative Reset — the FRR
//!   `router bgp <as>` re-configuration behaviour): the reload
//!   re-points the safety net's local AS, re-reads the fresh
//!   router-id into every rebuilt session's OPEN, rebuilds the
//!   BGP-LS driver when it derives its AS from `local_as`, and
//!   updates the runtime API / metrics identity snapshot so
//!   `lrctl status` never serves a stale `local-as` line. The
//!   daemon process itself keeps running — the unit that restarts
//!   is the session set, not the process.
//!
//! Atomicity: the reload validates everything fallible first — the
//! fresh file parses and finalizes, every peer's auth builds, every
//! referenced route-map and filter name resolves — and only then
//! applies. A validation failure keeps the running configuration
//! entirely unchanged. The apply-phase steps are infallible by
//! construction for a finalized BGP config; the one OS-level
//! exception, a BFD socket bind for a newly enabled `bfd = true`
//! peer, keeps that peer untouched and reports it instead of
//! silently running without fast-fail.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::TcpListener as StdTcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use lr_bgp::error::BgpCeaseSubcode;
use lr_core::addr::RouterId;
use lr_osroute::gtsm::Gtsm;
use lr_osroute::tcp_auth::TcpAuth;
use lr_router::{DefaultRouter, RouterInstance};

#[cfg(feature = "exchange-plane")]
use super::wire_exchange_plane;
use super::{
    build_inbound_gate, build_peer_gtsm, build_peer_tcp_auth, build_session_config,
    dial_local_address, expected_peer_ip, resolve, spawn_connector, PeerEntry, PeerRegistry,
    Runtime,
};
use crate::bgp_reactor;
use crate::bind_tcp_reuse;
use crate::daemon_bfd::{self, BfdFlags};
use crate::daemon_config::{DaemonConfig, PeerSpec};
use crate::daemon_policy::{self, LivePolicyState, SharedPolicyState};

/// Upper bound on waiting for a stopped connector thread to acknowledge
/// its exit: the sleep slices are ≤100 ms, the dial timeout 5 s, the
/// final flush 500 ms — 8 s covers the worst chain with margin.
const CONNECTOR_EXIT_WAIT: Duration = Duration::from_secs(8);

/// What a reload does with one configured peer, decided by diffing
/// the resolved live spec against the resolved fresh spec. Peers are
/// identified by their transport identity — `(remote, address)` — so
/// renaming a peer or reordering the `[[peer]]` table is not a
/// restart, and changing the address a peer is reached at is a
/// remove-plus-add.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PeerAction {
    /// The resolved specs are equal — nothing to do.
    Keep,
    /// Only policy bindings and/or the `shutdown` flag changed —
    /// applied in place, no session restart.
    HotUpdate,
    /// Session-affecting fields changed — restart this peer's
    /// sessions (RFC 4486 §4.1 Cease/4 Administrative Reset).
    Restart,
    /// The peer is no longer in the fresh config — stop it (Cease/3
    /// Peer De-configured) and remove it.
    Remove,
    /// The peer is new in the fresh config — start it.
    Add,
}

/// One planned per-peer change.
struct PlannedPeer {
    /// Index into the fresh config's `peers` table (`usize::MAX` for
    /// removals, which have no fresh counterpart).
    fresh_index: usize,
    /// Index into the live registry when the peer already exists.
    live_index: Option<usize>,
    action: PeerAction,
}

/// The fresh config's peer table classified against the live set.
struct PeerReloadPlan {
    peers: Vec<PlannedPeer>,
    /// The listener must be replaced (address or armed-auth change).
    replace_listener: bool,
    /// The `[bfd]` timer triple changed and every session must
    /// re-point.
    bfd_timers_changed: bool,
    /// The speaker identity (`local_as` / `router_id`) changed: every
    /// kept peer is restarted with the fresh identity (the sessions
    /// carry both values — the local AS in the OPEN and the safety
    /// net, the router-id in every OPEN — so no session can survive
    /// an identity change).
    identity_changed: bool,
}

/// The transport identity of a peer: `(remote, address)` after
/// template resolution. Two specs with the same identity describe the
/// same neighbour; anything else is a different peer.
fn peer_identity(spec: &PeerSpec) -> (Option<&str>, Option<&str>) {
    (spec.remote.as_deref(), spec.address.as_deref())
}

/// Classify one old→new spec pair.
pub(super) fn classify_peer_change(old: &PeerSpec, new: &PeerSpec) -> PeerAction {
    if old == new {
        return PeerAction::Keep;
    }
    // `name` is a log label, the policy bindings apply in place, and
    // `shutdown` toggles the connector and the admin-down gate — all
    // hot. Everything else touches the OPEN negotiation, the
    // transport or the socket options and needs a session restart.
    let mut cold = false;
    macro_rules! differs {
        ($field:ident) => {
            if old.$field != new.$field {
                cold = true;
            }
        };
    }
    differs!(remote);
    differs!(address);
    differs!(peer_as);
    differs!(extends);
    differs!(hold_time);
    differs!(gr_restart_time);
    differs!(llgr_stale_time);
    differs!(llgr_max_stale_time);
    differs!(local_address);
    differs!(local_address_v6);
    differs!(md5_key);
    differs!(tcp_ao_keys);
    differs!(tcp_ao_algorithm);
    differs!(tcp_ao_maclen);
    differs!(add_path);
    differs!(add_path_max_paths);
    differs!(mp_families);
    differs!(default_ipv4_unicast);
    differs!(allow_local_as);
    differs!(soft_reconfig_inbound);
    differs!(extended_next_hop);
    differs!(gtsm_hops);
    differs!(max_prefixes);
    differs!(max_prefix_action);
    differs!(max_prefix_threshold);
    differs!(max_prefix_restart_time);
    differs!(bfd);
    differs!(bfd_multihop);
    differs!(exchange_plane);
    differs!(exchange_plane_policy_role);
    differs!(graceful_shutdown);
    differs!(route_reflector_client);
    differs!(extended_message);
    differs!(bgp_role);
    differs!(fqdn);
    differs!(bfd_strict_mode);
    differs!(software_version);
    differs!(software_version_encoding);
    differs!(paths_limit);
    differs!(paths_limit_action);
    differs!(paths_limit_cease_subcode);
    differs!(link_local_next_hop);
    differs!(orf);
    differs!(orf_entries);
    if cold {
        PeerAction::Restart
    } else {
        PeerAction::HotUpdate
    }
}

/// Build the reload plan: classify every fresh peer against the live
/// registry and decide the listener / BFD-timer actions. Pure — no
/// mutation, no I/O; the caller validates auth and policy references
/// next.
fn plan_peer_reload(
    live: &[PeerEntry],
    fresh: &DaemonConfig,
    live_listener: &ArmedListener,
    // The listener identity the fresh table arms, validated upstream
    // (`listener_auth_of` already rejected a heterogeneous key set).
    fresh_listener: &ArmedListener,
    live_bfd_timers: (u32, u32, u8),
    identity_changed: bool,
) -> PeerReloadPlan {
    let mut peers = Vec::with_capacity(fresh.peers.len());
    for (fresh_index, spec) in fresh.peers.iter().enumerate() {
        let live_index = live
            .iter()
            .position(|e| peer_identity(&e.spec) == peer_identity(spec));
        let action = match live_index {
            Some(idx) => {
                let classified = classify_peer_change(&live[idx].spec, spec);
                // An identity change upgrades every kept peer to a
                // restart: the local AS and the router-id ride every
                // OPEN, so a Keep or HotUpdate session would keep
                // negotiating with the OLD identity after the
                // daemon-wide swap.
                if identity_changed
                    && matches!(classified, PeerAction::Keep | PeerAction::HotUpdate)
                {
                    PeerAction::Restart
                } else {
                    classified
                }
            }
            None => PeerAction::Add,
        };
        peers.push(PlannedPeer {
            fresh_index,
            live_index,
            action,
        });
    }
    // Live peers absent from the fresh table are removed.
    for (live_index, entry) in live.iter().enumerate() {
        let identity = peer_identity(&entry.spec);
        if !fresh.peers.iter().any(|p| peer_identity(p) == identity) {
            peers.push(PlannedPeer {
                fresh_index: usize::MAX,
                live_index: Some(live_index),
                action: PeerAction::Remove,
            });
        }
    }
    // Listener replacement: a bind-address change, or a change of the
    // armed identity — the auth set or the GTSM filter the listener
    // socket carries (computed exactly like startup's
    // `listener_auth` / `listener_gtsm`, from the fresh table). A
    // GTSM-only change re-arms the same address: the min-TTL filter
    // lives on the listener socket, so the peer restart alone would
    // leave inbound connections filtered at the stale threshold.
    let replace_listener = match live_listener.addr.as_deref() {
        Some(old_addr) => match fresh_listener.addr.as_deref() {
            None => true,
            Some(new_addr) => {
                new_addr != old_addr
                    || fresh_listener.auth != live_listener.auth
                    || fresh_listener.gtsm != live_listener.gtsm
            }
        },
        // No listener today: a fresh listen address needs a new one.
        None => fresh_listener.addr.is_some(),
    };
    let bfd_timers_changed = live_bfd_timers
        != (
            fresh.bfd_min_tx_ms,
            fresh.bfd_min_rx_ms,
            fresh.bfd_multiplier,
        );
    PeerReloadPlan {
        peers,
        replace_listener,
        bfd_timers_changed,
        identity_changed,
    }
}

/// The serving listener's armed identity: the address, the session-auth
/// key set and the GTSM filter the socket was armed with. A reload
/// replaces the listener when any of the three changes, and a failed
/// replacement restores the recorded triple — so the identity is
/// recorded and compared as one value, never re-derived from a
/// configuration half of it.
#[derive(Clone)]
pub(super) struct ArmedListener {
    /// The address the socket serves (`None` when no listener is
    /// attached).
    pub(super) addr: Option<String>,
    /// The TCP-MD5 / TCP-AO key set the socket was armed with.
    pub(super) auth: TcpAuth,
    /// The RFC 5082 min-TTL filter the socket was armed with.
    pub(super) gtsm: Gtsm,
}

impl ArmedListener {
    /// No listener at all: no address, no auth, no filter.
    pub(super) fn none() -> Self {
        Self {
            addr: None,
            auth: TcpAuth::None,
            gtsm: Gtsm::default(),
        }
    }
}

/// The auth configuration a shared listener must be armed with —
/// every inbound-capable peer's auth, which must all be identical.
/// The rule is the one startup's `listener_auth` enforces: a
/// heterogeneous key set is rejected, not silently first-wins, so a
/// configuration startup refuses cannot enter through a reload
/// either. Propagates a peer's auth build error instead of dropping
/// it (the caller's validation pass reports the peer by name).
fn listener_auth_of(fresh: &DaemonConfig) -> Result<TcpAuth, String> {
    let strict = fresh.explicit_peers || fresh.peers.len() > 1;
    let inbound: Vec<&PeerSpec> = if strict {
        fresh
            .peers
            .iter()
            .filter(|p| p.is_inbound() || (p.is_outbound() && fresh.listen_addr.is_some()))
            .collect()
    } else {
        fresh.peers.iter().take(1).collect()
    };
    let Some(first_spec) = inbound.first() else {
        return Ok(TcpAuth::None);
    };
    let first = build_peer_tcp_auth(fresh, first_spec)?;
    for spec in &inbound[1..] {
        let auth = build_peer_tcp_auth(fresh, spec)?;
        if auth != first {
            return Err(format!(
                "peers {} and {} configure different session auth; a \
                 shared listener supports one key set (configure identical \
                 auth for all inbound peers)",
                first_spec.label(),
                spec.label()
            ));
        }
    }
    Ok(first)
}

/// The GTSM filter a shared listener must be armed with — the same
/// inbound set `listener_auth_of` walks. Heterogeneous per-peer hop
/// counts stay first-wins (the filter is one socket option on the
/// listener; per-peer inbound filters are future work), the rule
/// startup's `listener_gtsm` applies.
fn listener_gtsm_of(fresh: &DaemonConfig) -> Gtsm {
    let strict = fresh.explicit_peers || fresh.peers.len() > 1;
    let inbound = if strict {
        fresh
            .peers
            .iter()
            .filter(|p| p.is_inbound() || (p.is_outbound() && fresh.listen_addr.is_some()))
            .collect::<Vec<_>>()
    } else {
        fresh.peers.iter().take(1).collect::<Vec<_>>()
    };
    inbound
        .first()
        .map(|p| build_peer_gtsm(fresh, p))
        .unwrap_or_default()
}

/// Everything the peer-reload engine drives: the live peer set, the
/// reactor, the BFD supervisor handle, the policy swap boundary and
/// the observability maps. Built once by the BGP engine (standalone
/// or embedded in the multi-protocol supervisor) and shared into its
/// reload closure.
pub(super) struct BgpReloadContext {
    /// The speaker's router-id. Behind a `Mutex` because a reload that
    /// changes `router_id` re-reads the fresh value here before the
    /// rebuilt sessions are added (every OPEN the new sessions emit
    /// carries it).
    pub(super) rid: Mutex<RouterId>,
    /// The ticker's BGP-LS driver slot — a clone of the same `Arc`
    /// the ticker polls every pass. Empty when bgp_ls is off; the
    /// reload swaps the driver in place on a speaker-identity change
    /// so the projected node descriptors follow the fresh AS without
    /// a daemon restart.
    pub(super) bgp_ls_slot: Arc<Mutex<Option<crate::BgplsDriver>>>,
    pub(super) router: Arc<RwLock<DefaultRouter>>,
    pub(super) runtime: Arc<Runtime>,
    pub(super) registry: PeerRegistry,
    pub(super) reactor: bgp_reactor::BgpReactor,
    pub(super) bfd: Arc<Mutex<daemon_bfd::BfdSupervisor>>,
    pub(super) policy: SharedPolicyState,
    pub(super) gs_exempt: Arc<RwLock<BTreeSet<u64>>>,
    pub(super) session_labels: Arc<Mutex<HashMap<u64, String>>>,
    pub(super) live_sessions: Arc<AtomicUsize>,
    /// The serving listener's armed identity: the address, the
    /// session-auth key set and the GTSM filter. One value behind one
    /// lock so a reader never observes a fresh address paired with a
    /// stale key set (the pre-reload triple is also what a failed
    /// replacement restores).
    pub(super) listener: Mutex<ArmedListener>,
    pub(super) strict_inbound: bool,
    /// The daemon-wide configuration as last applied (the diff base
    /// for policy-change detection). Updated by the daemon-level
    /// reload after every successful pass.
    pub(super) current_config: Arc<Mutex<DaemonConfig>>,
    /// RFC 4271 §6.8 collision-group allocator for sessions a reload
    /// (re)creates. A collision group must be unique per peer: two
    /// *different* peers sharing one make the resolver treat each
    /// other's OpenSent/OpenConfirm sessions as collision siblings
    /// when their remote BGP Identifiers match (parallel sessions to
    /// the same physical router under two addresses). Startup hands
    /// out `1..=N`; this counter continues from there and never
    /// reuses a value, so a reload that removes peers and restarts
    /// another cannot hand the restarted peer a group a kept peer
    /// still owns — the naive `registry.len() + 1` does exactly that
    /// once removals shift the registry length.
    pub(super) next_collision_group: AtomicU64,
}

impl BgpReloadContext {
    /// The next never-yet-used collision group. Values are unique for
    /// the process lifetime (see the field doc); a restart or add
    /// takes one per peer.
    fn alloc_collision_group(&self) -> u64 {
        self.next_collision_group.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Stop one peer's connector and live sessions with the RFC 4486
    /// §4.1 Cease subcode the caller chose, wait for the connector
    /// thread to acknowledge its exit, then remove the router
    /// sessions. The registry is NOT touched — the caller owns the
    /// entry's fate.
    ///
    /// No registry lock may be held by the caller: the reactor thread
    /// runs the inbound gate, which takes the read lock per accepted
    /// connection, and this function waits on the reactor's close
    /// handshake.
    fn stop_peer_sessions(
        &self,
        entry: &PeerEntry,
        subcode: BgpCeaseSubcode,
        lines: &mut Vec<String>,
    ) {
        self.stop_peer_sessions_inner(entry, subcode, lines, true)
    }

    /// [`Self::stop_peer_sessions`] with the removal choice: `false`
    /// (the FRR `neighbor X shutdown` toggle) quiesces the peer — the
    /// live transports close with the Cease and the FSMs go Idle, but
    /// the router session objects stay so a later `shutdown = false`
    /// re-arms the same handles instead of dangling them.
    fn stop_peer_sessions_inner(
        &self,
        entry: &PeerEntry,
        subcode: BgpCeaseSubcode,
        lines: &mut Vec<String>,
        remove: bool,
    ) {
        // 1. Stop the connector: no new dials race the teardown.
        entry.stop.store(true, Ordering::Relaxed);
        // 2. Graceful slot teardown — queues the Cease NOTIFICATION,
        //    flushes it, closes the socket, then confirms. A handle
        //    with no live slot confirms immediately; a connector
        //    blocked on its session's completion channel is woken by
        //    the teardown's callback.
        for handle in [Some(entry.handle), entry.handle_in].into_iter().flatten() {
            if let Err(e) = self.reactor.close_session_admin(handle, subcode as u8) {
                lines.push(format!(
                    "reload: peer {}: session #{} close: {e}",
                    entry.label(),
                    handle.0
                ));
            }
        }
        // 3. Wait for the connector thread to acknowledge the stop so
        //    a replacement can never overlap a lagging predecessor
        //    (a dial in flight, a submission in the reactor queue).
        let spawned = entry.connector_gen.load(Ordering::Relaxed);
        let deadline = Instant::now() + CONNECTOR_EXIT_WAIT;
        while entry.connector_exited.load(Ordering::Relaxed) < spawned {
            if Instant::now() >= deadline {
                lines.push(format!(
                    "reload: peer {}: connector did not confirm its exit in time — \
                     a replacement connector is deferred to the next reload",
                    entry.label()
                ));
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // 4. Remove the router sessions: Adj-RIB-In purge, bookkeeping
        //    teardown, best-path re-selection and withdrawal
        //    propagation to the surviving peers. The quiesce path
        //    skips this — the session objects stay for the re-arm.
        if remove {
            let mut r = self.router.write().unwrap();
            for handle in [Some(entry.handle), entry.handle_in].into_iter().flatten() {
                let _ = r.remove_session(handle);
            }
        }
    }

    /// Remove one peer's BFD session (peer removed, or `bfd` turned
    /// off).
    fn bfd_remove(&self, entry: &PeerEntry) {
        if entry.bfd.is_some() {
            if let Some(peer_ip) = expected_peer_ip(&entry.spec) {
                self.bfd
                    .lock()
                    .unwrap()
                    .remove_peer(entry.label(), to_std_ip(peer_ip));
            }
        }
    }

    /// Add (or keep) one peer's BFD session — the Add path
    /// (`old` = `None`) and the restart path both come through here.
    ///
    /// The decision table for a peer the registry already carries:
    ///
    /// - the fresh config drops `bfd`: the old session, if any, is
    ///   removed and none is built;
    /// - the fresh config keeps `bfd` and the supervision key
    ///   `(peer_ip, local_ip, mode)` is unchanged: the session
    ///   survives the BGP restart in place — no BFD flap for a
    ///   BGP-only reconfiguration, the session being independent of
    ///   the BGP transport;
    /// - the fresh config keeps `bfd` and the key moved (a
    ///   `bfd_multihop` flip, a re-pointed local address): the old
    ///   session is removed and its replacement built with the fresh
    ///   key.
    fn bfd_repoint(
        &self,
        current: &DaemonConfig,
        fresh: &DaemonConfig,
        old: Option<&PeerEntry>,
        spec: &PeerSpec,
    ) -> Result<Option<BfdFlags>, String> {
        if !fresh.effective_bfd(spec) {
            if let Some(old) = old {
                self.bfd_remove(old);
            }
            return Ok(None);
        }
        let Some(peer_ip) = expected_peer_ip(spec) else {
            return Err(format!(
                "peer {}: bfd requires a resolvable peer address \
                 ('remote' host or 'address')",
                spec.label()
            ));
        };
        let Some(local_ip) = dial_local_address(fresh, spec, peer_ip.is_ipv6()) else {
            return Err(format!(
                "peer {}: bfd requires a local address of the peer's family \
                 (--local-address / local_address; local_address_v6 for an IPv6 peer)",
                spec.label()
            ));
        };
        let mode = if fresh.effective_bfd_multihop(spec) {
            lr_osroute::bfd_transport::BfdMode::Multihop
        } else {
            lr_osroute::bfd_transport::BfdMode::SingleHop
        };
        if let Some(old) = old {
            // The session the old entry owns survives only when the
            // fresh key is the key it was built with: the peer
            // address, the local address and the mode are the
            // session's identity, and a BGP-only restart must not
            // flap BFD.
            let unchanged = old.bfd.is_some()
                && expected_peer_ip(&old.spec) == Some(peer_ip)
                && dial_local_address(current, &old.spec, peer_ip.is_ipv6()) == Some(local_ip)
                && bfd_mode_of(current, &old.spec) == mode;
            if unchanged {
                return Ok(old.bfd.clone());
            }
            // The key moved, or the old entry never had a session:
            // whatever session the old entry still owns comes out
            // before the fresh one goes in.
            self.bfd_remove(old);
        }
        let flags = self.bfd.lock().unwrap().add_peer(daemon_bfd::BfdPeerSpec {
            label: spec.label().to_string(),
            peer_ip: to_std_ip(peer_ip),
            local_ip: to_std_ip(local_ip),
            mode,
        })?;
        Ok(Some(flags))
    }

    /// Build one peer's sessions on the live router and return its
    /// registry entry. The spec must be validated (peer AS, auth) —
    /// this is the apply phase.
    fn build_peer_entry(
        &self,
        cfg: &DaemonConfig,
        spec: &PeerSpec,
        collision_group: u64,
    ) -> Result<PeerEntry, String> {
        let auth = build_peer_tcp_auth(cfg, spec)?;
        let gtsm = build_peer_gtsm(cfg, spec);
        let sc = build_session_config(cfg, spec, *self.rid.lock().unwrap());
        let bidirectional = spec.is_outbound() && (spec.is_inbound() || cfg.listen_addr.is_some());
        let mut sc_out = sc.clone();
        let mut sc_in: Option<lr_router::SessionConfig> = None;
        if bidirectional {
            sc_out.collision_group = Some(collision_group);
            sc_out.locally_initiated = true;
            let mut c = sc.clone();
            c.collision_group = Some(collision_group);
            c.locally_initiated = false;
            sc_in = Some(c);
        }
        let mut r = self.router.write().unwrap();
        let handle = r.add_session(sc_out)?;
        let handle_in = match sc_in {
            Some(c) => Some(r.add_session(c)?),
            None => None,
        };
        let has_import = spec.import.is_some() || spec.import_filter.is_some();
        let has_export = spec.export.is_some() || spec.export_filter.is_some();
        for hh in [Some(handle), handle_in].into_iter().flatten() {
            r.set_session_policy(hh, has_import, has_export)?;
            // Exchange plane (feature `exchange-plane`): activate the
            // record plane for peers that opted in.
            #[cfg(feature = "exchange-plane")]
            if spec.exchange_plane.unwrap_or(cfg.exchange_plane) {
                wire_exchange_plane(&mut r, hh, cfg, spec)?;
            }
        }
        #[cfg(not(feature = "exchange-plane"))]
        {
            let xp_requested = spec.exchange_plane.unwrap_or(cfg.exchange_plane)
                || !cfg.exchange_plane_keys.is_empty();
            if xp_requested {
                return Err(format!(
                    "peer {}: exchange_plane requested but this binary was built \
                     without the exchange-plane feature",
                    spec.label()
                ));
            }
        }
        Ok(PeerEntry {
            spec: spec.clone(),
            handle,
            handle_in,
            auth,
            gtsm,
            bfd: None,
            busy: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(false)),
            connector_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            connector_exited: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            outbound_lost_collision: Arc::new(AtomicBool::new(false)),
            admin_down: spec.shutdown.unwrap_or(false),
            bfd_strict_mode: spec.bfd_strict_mode.unwrap_or(cfg.bfd_strict_mode),
        })
    }

    /// Spawn the connector for one registry entry unless it is
    /// admin-down or not outbound.
    fn spawn_connector_for(&self, entry: &PeerEntry, fresh: &DaemonConfig) {
        if entry.admin_down || !entry.spec.is_outbound() {
            return;
        }
        spawn_connector(
            &self.runtime,
            &self.reactor,
            entry,
            fresh,
            Arc::clone(&self.live_sessions),
        );
    }

    /// Validate + apply the fresh peer table. Returns the report
    /// lines; an `Err` means validation failed and *nothing* was
    /// applied (the caller keeps the running configuration).
    pub(super) fn reload_peers(&self, fresh: &DaemonConfig) -> Result<Vec<String>, String> {
        let current = self.current_config.lock().unwrap().clone();
        let live: Vec<PeerEntry> = self.registry.read().unwrap().clone();
        let live_listener = self.listener.lock().unwrap().clone();
        let live_bfd = {
            let bfd = self.bfd.lock().unwrap();
            (bfd.min_tx_ms(), bfd.min_rx_ms(), bfd.detect_multiplier())
        };
        // The speaker identity (local AS + router-id) is one
        // daemon-wide unit: both values ride every OPEN, the local AS
        // also anchors the safety net's AS_PATH loop check. A change
        // is applied as a restart of every peer's sessions — the same
        // unit model FRR's `router bgp <as>` re-configuration follows
        // — not a refusal.
        let as_changed = fresh.local_as != current.local_as;
        let rid_changed = fresh.router_id != current.router_id;
        let identity_changed = as_changed || rid_changed;
        // The listener identity the fresh table arms — the same
        // derivation startup's arming uses (one key set for every
        // inbound peer, the first inbound peer's GTSM filter). A
        // heterogeneous inbound key set refuses the reload here,
        // before anything is applied: the rule startup fails closed
        // over, so a configuration startup refuses cannot enter
        // through a reload either.
        let fresh_listener = ArmedListener {
            addr: fresh.listen_addr.clone(),
            auth: listener_auth_of(fresh)?,
            gtsm: listener_gtsm_of(fresh),
        };
        let plan = plan_peer_reload(
            &live,
            fresh,
            &live_listener,
            &fresh_listener,
            live_bfd,
            identity_changed,
        );

        // ---- Validation pass: everything fallible, no mutation. ----
        // A speaker-identity reload parses the fresh router-id here —
        // the apply phase below is infallible by contract, so an
        // invalid id must refuse the whole reload before anything is
        // touched.
        if rid_changed && fresh.router_id.parse::<lr_core::addr::RouterId>().is_err() {
            return Err(format!(
                "router-id '{}' is not a valid id (keeping current config)",
                fresh.router_id
            ));
        }
        for spec in &fresh.peers {
            if fresh.effective_peer_as(spec) == 0 {
                return Err(format!(
                    "peer {}: no peer AS configured (set peer_as or the global --peer-as)",
                    spec.label()
                ));
            }
            if spec.is_inbound() && fresh.listen_addr.is_none() {
                return Err(format!(
                    "peer {}: inbound peers require --listen",
                    spec.label()
                ));
            }
            build_peer_tcp_auth(fresh, spec)
                .map_err(|e| format!("peer {}: {}", spec.label(), e))?;
            // BFD prerequisites for the peers that will need a *new*
            // session: a first enable, a peer without one, or a
            // restart whose supervision key moved (a `bfd_multihop`
            // flip, a re-pointed local address — the surviving
            // session's key no longer covers the fresh config).
            let needs_bfd = fresh.effective_bfd(spec)
                && match live
                    .iter()
                    .find(|e| peer_identity(&e.spec) == peer_identity(spec))
                {
                    None => true,
                    Some(e) => match e.bfd.as_ref() {
                        None => true,
                        Some(_) => {
                            bfd_supervision_key(&current, &e.spec)
                                != bfd_supervision_key(fresh, spec)
                        }
                    },
                };
            if needs_bfd {
                let Some(peer_ip) = expected_peer_ip(spec) else {
                    return Err(format!(
                        "peer {}: bfd requires a resolvable peer address \
                         ('remote' host or 'address')",
                        spec.label()
                    ));
                };
                if dial_local_address(fresh, spec, peer_ip.is_ipv6()).is_none() {
                    return Err(format!(
                        "peer {}: bfd requires a local address of the peer's family",
                        spec.label()
                    ));
                }
            }
        }
        // Policy references: every bound route-map / filter name must
        // resolve in the fresh table (the full state build happens in
        // the apply phase, against the post-diff handles).
        let probe = daemon_policy::build_policy_set(fresh).map_err(|e| format!("policy: {e}"))?;
        for peer in &fresh.peers {
            for name in [&peer.import, &peer.export].into_iter().flatten() {
                if probe.route_map(name).is_none() {
                    return Err(format!("peer {}: unknown route-map '{name}'", peer.label()));
                }
            }
        }
        let filters = daemon_policy::build_filters(fresh).map_err(|e| format!("policy: {e}"))?;
        for peer in &fresh.peers {
            for name in [&peer.import_filter, &peer.export_filter]
                .into_iter()
                .flatten()
            {
                if !filters.iter().any(|(n, _)| n == name) {
                    return Err(format!("peer {}: unknown filter '{name}'", peer.label()));
                }
            }
        }
        // Listener replacement prerequisite: the fresh address must
        // resolve (the bind itself is retried in the apply phase).
        if plan.replace_listener && fresh.listen_addr.is_some() {
            let addr = fresh.listen_addr.as_deref().expect("checked is_some");
            if resolve(addr).is_none() {
                return Err(format!("cannot resolve {addr}"));
            }
        }

        // ---- Apply pass. ----
        let mut lines = Vec::new();
        let policy_sections_changed = policy_config_changed(&current, fresh);

        // Speaker identity swap first: the fresh values must be in
        // place before the rebuilt sessions are added (every OPEN
        // they emit carries the fresh AS and router-id) and before
        // any import runs through the safety net (the AS_PATH loop
        // check counts against the fresh local AS).
        if plan.identity_changed {
            let mut identity_report = Vec::new();
            if as_changed {
                // Re-point the safety net the same way startup armed
                // it: the net keeps its configured checks and local
                // addresses, only the AS the loop check counts against
                // moves. A daemon without a `[safety]` section has no
                // net installed — nothing to re-point.
                let mut r = self.router.write().unwrap();
                if let Some(net) = r.safety_net() {
                    let mut net = net.clone();
                    net.local_as = lr_core::addr::Asn(fresh.local_as);
                    r.set_safety_net(net);
                }
                // The BGP-LS driver derives its AS from `local_as`
                // unless the operator pinned `[bgp_ls] as_number`; a
                // fresh driver re-projects every node descriptor with
                // the fresh AS (the per-area caches reset, so the next
                // tick republishes the full NLRI set — correct, since
                // the descriptors all changed).
                if fresh.bgp_ls.enabled {
                    *self.bgp_ls_slot.lock().unwrap() =
                        Some(crate::BgplsDriver::new(&fresh.bgp_ls, fresh.local_as));
                }
                identity_report.push(format!("AS {} -> {}", current.local_as, fresh.local_as));
            }
            if rid_changed {
                // Validated above: an invalid id refused the reload
                // before the apply phase began.
                *self.rid.lock().unwrap() = fresh
                    .router_id
                    .parse::<lr_core::addr::RouterId>()
                    .expect("the validation pass parsed this id");
                identity_report.push(format!(
                    "router-id {} -> {}",
                    current.router_id, fresh.router_id
                ));
            }
            // The runtime API / metrics identity snapshot follows, so
            // `lrctl status` and the `lr_info` labels never serve the
            // pre-swap values after the reload completes.
            *self.runtime.speaker_identity.write().unwrap() =
                (fresh.local_as, fresh.router_id.clone());
            lines.push(format!(
                "reload: speaker identity changed ({}) — every session \
                 restarted with the fresh identity (RFC 4486 §4.1 Cease/4)",
                identity_report.join(", ")
            ));
        }

        // BFD timer re-point first: every surviving session picks the
        // fresh triple up before any peer churn (RFC 5880 §6.8.3).
        if plan.bfd_timers_changed {
            self.bfd.lock().unwrap().update_timers(
                fresh.bfd_min_tx_ms,
                fresh.bfd_min_rx_ms,
                fresh.bfd_multiplier,
            );
            lines.push(format!(
                "reload: bfd timers -> min_tx {} ms, min_rx {} ms, multiplier {}",
                fresh.bfd_min_tx_ms, fresh.bfd_min_rx_ms, fresh.bfd_multiplier
            ));
        }

        // Removals and restarts first (free the identities), then
        // additions — a peer that moved address leaves the old
        // identity before the new one binds.
        let mut restarted: Vec<PeerEntry> = Vec::new();
        for planned in plan.peers.iter().filter(|p| p.action == PeerAction::Remove) {
            let Some(idx) = planned.live_index else {
                continue;
            };
            let entry = &live[idx];
            self.stop_peer_sessions(entry, BgpCeaseSubcode::PeerDeconfigured, &mut lines);
            self.bfd_remove(entry);
            lines.push(format!("reload: peer {} removed", entry.label()));
        }
        for planned in plan
            .peers
            .iter()
            .filter(|p| p.action == PeerAction::Restart)
        {
            let Some(idx) = planned.live_index else {
                continue;
            };
            let entry = &live[idx];
            self.stop_peer_sessions(entry, BgpCeaseSubcode::AdministrativeReset, &mut lines);
            lines.push(format!(
                "reload: peer {} reconfigured — restarting its sessions \
                 (RFC 4486 §4.1 Cease/4)",
                entry.label()
            ));
            restarted.push(entry.clone());
        }

        // Registry rewrite: one write lock, one pass — drop removed
        // entries, swap hot updates' specs, drop the restarted
        // entries (their replacements are appended below).
        {
            let mut registry = self.registry.write().unwrap();
            let remove_set: BTreeSet<usize> = plan
                .peers
                .iter()
                .filter(|p| p.action == PeerAction::Remove)
                .filter_map(|p| p.live_index)
                .collect();
            let mut new_entries: Vec<PeerEntry> = Vec::with_capacity(registry.len());
            for (idx, entry) in registry.iter().enumerate() {
                if remove_set.contains(&idx) {
                    continue;
                }
                if let Some(planned) = plan
                    .peers
                    .iter()
                    .find(|p| p.live_index == Some(idx) && p.action == PeerAction::HotUpdate)
                {
                    let spec = &fresh.peers[planned.fresh_index];
                    let mut e = entry.clone();
                    e.admin_down = spec.shutdown.unwrap_or(false);
                    e.spec = spec.clone();
                    new_entries.push(e);
                } else {
                    new_entries.push(entry.clone());
                }
            }
            let restart_ids: BTreeSet<(Option<String>, Option<String>)> = restarted
                .iter()
                .map(|e| (e.spec.remote.clone(), e.spec.address.clone()))
                .collect();
            new_entries.retain(|e| {
                !restart_ids.contains(&(e.spec.remote.clone(), e.spec.address.clone()))
            });
            *registry = new_entries;
        }

        // Restarted peers: BFD first (a session whose supervision key
        // did not change survives the BGP restart), then the fresh
        // sessions.
        for old in &restarted {
            let spec = fresh
                .peers
                .iter()
                .find(|p| peer_identity(p) == peer_identity(&old.spec))
                .expect("the plan matched it");
            match self.bfd_repoint(&current, fresh, Some(old), spec) {
                Ok(bfd) => {
                    let group = self.alloc_collision_group();
                    match self.build_peer_entry(fresh, spec, group) {
                        Ok(mut entry) => {
                            entry.bfd = bfd;
                            self.registry.write().unwrap().push(entry.clone());
                            self.spawn_connector_for(&entry, fresh);
                        }
                        Err(e) => {
                            // Apply-phase failure for a finalized
                            // config is a daemon bug; report it loudly
                            // and leave the peer down rather than
                            // half-configured.
                            if let (Some(_bfd), Some(peer_ip)) = (&bfd, expected_peer_ip(spec)) {
                                self.bfd
                                    .lock()
                                    .unwrap()
                                    .remove_peer(spec.label(), to_std_ip(peer_ip));
                            }
                            lines.push(format!(
                                "reload: peer {}: {e} — the peer is DOWN; \
                                 fix the configuration and reload again",
                                spec.label()
                            ));
                        }
                    }
                }
                Err(e) => {
                    lines.push(format!(
                        "reload: peer {}: {e} — the peer is DOWN; fix the \
                         configuration and reload again",
                        spec.label()
                    ));
                }
            }
        }

        // Additions.
        for planned in plan.peers.iter().filter(|p| p.action == PeerAction::Add) {
            let spec = &fresh.peers[planned.fresh_index];
            match self.bfd_repoint(&current, fresh, None, spec) {
                Ok(bfd) => {
                    let group = self.alloc_collision_group();
                    match self.build_peer_entry(fresh, spec, group) {
                        Ok(mut entry) => {
                            entry.bfd = bfd;
                            self.registry.write().unwrap().push(entry.clone());
                            self.spawn_connector_for(&entry, fresh);
                            lines.push(format!("reload: peer {} added", spec.label()));
                        }
                        Err(e) => {
                            if let (Some(_bfd), Some(peer_ip)) = (&bfd, expected_peer_ip(spec)) {
                                self.bfd
                                    .lock()
                                    .unwrap()
                                    .remove_peer(spec.label(), to_std_ip(peer_ip));
                            }
                            lines.push(format!("reload: peer {}: {e} — not added", spec.label()));
                        }
                    }
                }
                Err(e) => {
                    lines.push(format!("reload: peer {}: {e} — not added", spec.label()));
                }
            }
        }

        // `shutdown` toggles on hot-updated peers: Cease/2 close +
        // connector stop when turning down; connector spawn when
        // turning up (the stop handshake above guarantees the old
        // connector is gone before a new one spawns).
        for planned in plan
            .peers
            .iter()
            .filter(|p| p.action == PeerAction::HotUpdate)
        {
            let Some(idx) = planned.live_index else {
                continue;
            };
            let old = &live[idx];
            let spec = &fresh.peers[planned.fresh_index];
            let was_down = old.admin_down;
            let now_down = spec.shutdown.unwrap_or(false);
            let entry_now = self
                .registry
                .read()
                .unwrap()
                .iter()
                .find(|e| peer_identity(&e.spec) == peer_identity(spec))
                .cloned();
            match (was_down, now_down) {
                (false, true) => {
                    // FRR `neighbor X shutdown`: close the live
                    // sessions with the shutdown Cease and stop the
                    // connector; the entry and its router sessions
                    // stay (quiesced) so a later `shutdown = false`
                    // re-arms the same handles.
                    if let Some(entry) = &entry_now {
                        self.stop_peer_sessions_inner(
                            entry,
                            BgpCeaseSubcode::AdministrativeShutdown,
                            &mut lines,
                            false,
                        );
                    }
                    lines.push(format!(
                        "reload: peer {} admin-down (shutdown = true)",
                        spec.label()
                    ));
                }
                (true, false) => {
                    if let Some(entry) = &entry_now {
                        entry.stop.store(false, Ordering::Relaxed);
                        self.spawn_connector_for(entry, fresh);
                    }
                    lines.push(format!(
                        "reload: peer {} admin-up (shutdown = false) — connector started",
                        spec.label()
                    ));
                }
                _ => {}
            }
            // RFC 8212 §3 policy-presence changes on a hot update:
            // re-declare the directions.
            if let Some(entry) = &entry_now {
                let has_import = spec.import.is_some() || spec.import_filter.is_some();
                let has_export = spec.export.is_some() || spec.export_filter.is_some();
                let mut r = self.router.write().unwrap();
                for hh in [Some(entry.handle), entry.handle_in].into_iter().flatten() {
                    let _ = r.set_session_policy(hh, has_import, has_export);
                }
            }
        }

        // Policy rebuild + swap against the post-diff handles, then
        // soft reconfigure the sessions whose import policy may have
        // changed (BIRD `configure` semantics: re-import in place
        // instead of bouncing the session).
        {
            let metrics = self.runtime.filter_metrics.lock().unwrap().clone();
            let handles: BTreeMap<usize, Option<(u64, Option<u64>)>> = {
                // The registry is in its post-diff shape; map the
                // fresh config's peer order onto it by identity.
                let registry = self.registry.read().unwrap();
                fresh
                    .peers
                    .iter()
                    .enumerate()
                    .map(|(idx, spec)| {
                        let entry = registry
                            .iter()
                            .find(|e| peer_identity(&e.spec) == peer_identity(spec));
                        (idx, entry.map(|e| (e.handle.0, e.handle_in.map(|h| h.0))))
                    })
                    .collect()
            };
            let prior: Option<LivePolicyState> = Some((**self.policy.read().unwrap()).clone());
            let state = daemon_policy::build_live_policy_state(
                fresh,
                metrics.as_ref(),
                prior.as_ref(),
                |idx| handles.get(&idx).copied().flatten(),
            )
            .map_err(|e| format!("policy: {e}"))?;
            state.install(&self.policy);
            if policy_sections_changed {
                // Re-apply the inbound policy without bouncing a
                // single session, FRR `clear soft in` semantics: a
                // peer with `soft_reconfig_inbound` re-imports from
                // its pre-policy snapshot; every other peer gets an
                // RFC 2918 ROUTE-REFRESH so the peer re-advertises
                // through the fresh filter.
                let mut reconfigured = 0;
                let mut refreshed = 0;
                {
                    let mut r = self.router.write().unwrap();
                    let registry = self.registry.read().unwrap();
                    for entry in registry.iter() {
                        let soft = entry.spec.soft_reconfig_inbound.unwrap_or(false);
                        for hh in [Some(entry.handle), entry.handle_in].into_iter().flatten() {
                            if soft {
                                if r.soft_reconfig_inbound(hh).is_ok_and(|n| n > 0) {
                                    reconfigured += 1;
                                }
                            } else {
                                // RFC 2918 refresh, one request per
                                // family the session carries: a
                                // dual-stack peer needs both, and the
                                // requests must not short-circuit —
                                // refreshing only IPv4 would leave the
                                // IPv6 Adj-RIB-In under the stale
                                // policy. `request_route_refresh`
                                // itself refuses (false, nothing on
                                // the wire) when the peer did not
                                // negotiate the capability.
                                let mut any = false;
                                for fam in crate::peer_effective_families(fresh, &entry.spec) {
                                    any |= r.request_route_refresh(hh, fam);
                                }
                                if any {
                                    refreshed += 1;
                                }
                            }
                        }
                    }
                }
                lines.push(format!(
                    "reload: policy recompiled ({} session(s) soft-reconfigured, \
                     {} route-refreshed)",
                    reconfigured, refreshed
                ));
            }
        }

        // RFC 8326 §3.1 exemptions: recompute against the post-diff
        // handles.
        {
            let mut exempt = BTreeSet::new();
            let registry = self.registry.read().unwrap();
            for spec in fresh.peers.iter() {
                if spec.graceful_shutdown == Some(false) {
                    if let Some(entry) = registry
                        .iter()
                        .find(|e| peer_identity(&e.spec) == peer_identity(spec))
                    {
                        exempt.insert(entry.handle.0);
                        if let Some(h2) = entry.handle_in {
                            exempt.insert(h2.0);
                        }
                    }
                }
            }
            *self.gs_exempt.write().unwrap() = exempt;
        }

        // Observability: session labels follow the handles.
        {
            let registry = self.registry.read().unwrap();
            let labels: HashMap<u64, String> = registry
                .iter()
                .flat_map(|e| {
                    let base = e.spec.label().to_string();
                    let mut pairs = vec![(e.handle.0, base.clone())];
                    if let Some(h2) = e.handle_in {
                        pairs.push((h2.0, format!("{base} (inbound)")));
                    }
                    pairs
                })
                .collect();
            *self.session_labels.lock().unwrap() = labels;
        }

        // Listener replacement (bind-address change or armed-auth
        // change): the fresh socket is built and armed before the old
        // one is touched wherever possible, and the attach swaps the
        // two in one reactor step. A same-address re-arm needs the old
        // socket closed first; a failure in that window restores the
        // previous listener instead of leaving the daemon deaf.
        if plan.replace_listener {
            if let Some(addr) = fresh.listen_addr.clone() {
                match self.replace_listener(&addr, fresh) {
                    Ok(()) => lines.push(format!("reload: listener replaced on {addr} (re-armed)")),
                    Err(e) => lines.push(format!("reload: listener replacement failed ({e})")),
                }
            } else if self.reactor.detach_listener().is_ok() {
                // The fresh config dropped --listen: the listener goes.
                *self.listener.lock().unwrap() = ArmedListener::none();
                lines.push("reload: listener removed (no --listen in the fresh config)".into());
            }
        }

        Ok(lines)
    }

    /// Swap the listening socket: build and arm the fresh listener
    /// with the fresh config's auth and GTSM filters, then hand it to
    /// the reactor — the attach replaces the previous listener in one
    /// reactor step, so a moved listen address never has a window
    /// with no listener. When the fresh port cannot be bound the
    /// previous listener is never touched: the reload fails, the old
    /// address keeps serving, and the returned error says so.
    ///
    /// Two shapes cannot bind while the old socket still holds the
    /// port and detach first: a same-address replacement (an auth or
    /// GTSM re-arm) and a move that reuses the old listener's own
    /// port (a wildcard-to-specific move). A failure after the detach
    /// — the bind or the reactor's attach — restores the previous
    /// listener from its recorded identity (address, auth set, GTSM
    /// filter), so a failed reload leaves the daemon serving the
    /// previous listener instead of deaf. Only when the restore
    /// itself fails does the daemon end up with no listener, and the
    /// returned error says so.
    fn replace_listener(&self, addr: &str, fresh: &DaemonConfig) -> Result<(), String> {
        let sockaddr = resolve(addr).ok_or_else(|| format!("cannot resolve {addr}"))?;
        let old = self.listener.lock().unwrap().clone();
        if old.addr.as_deref() != Some(addr) {
            // The listen address moved (or the listener is new): build
            // the fresh listener while the old one still serves.
            match self.bind_armed_listener(sockaddr, fresh) {
                Ok((l, auth, gtsm)) => {
                    return self.attach_replacement(l, addr, auth, gtsm).map_err(|e| {
                        match old.addr.as_deref() {
                            Some(prev) => {
                                format!("{e} — the previous listener keeps serving on {prev}")
                            }
                            None => e,
                        }
                    });
                }
                // Only a conflict the daemon's own listener causes
                // can be cured by closing it: the fresh sockaddr
                // overlaps the old one (the same port, one of the two
                // addresses wildcard). Any other failure — a foreign
                // process holding the fresh port, an address that is
                // not local, an arming failure — survives the detach
                // unchanged, so the previous listener keeps serving
                // and the reload reports the error instead.
                Err(ListenerBuildError::Conflict(_))
                    if old
                        .addr
                        .as_deref()
                        .and_then(resolve)
                        .is_some_and(|prev_sa| listeners_overlap(prev_sa, sockaddr)) => {}
                Err(e) => {
                    return Err(match old.addr.as_deref() {
                        Some(prev) => {
                            format!("{e} — the previous listener keeps serving on {prev}")
                        }
                        None => e.to_string(),
                    });
                }
            }
        }
        // Same-address path (an auth or GTSM re-arm) or a move that
        // reuses the old listener's own port — the old socket must
        // close before the fresh one can bind it. A failure from here
        // on restores the previous listener from its recorded
        // identity, so the daemon keeps serving instead of going
        // deaf; only a failed restore leaves it without a listener.
        self.reactor.detach_listener()?;
        match self.bind_armed_listener(sockaddr, fresh) {
            Ok((l, auth, gtsm)) => self.attach_replacement(l, addr, auth, gtsm),
            Err(e) => {
                let restored_addr = old.addr.clone().filter(|_| self.restore_listener(&old));
                match restored_addr {
                    Some(prev) => Err(format!(
                        "{e} — the previous listener was restored on {prev}"
                    )),
                    None => Err(format!(
                        "{e} — the daemon has no listener now; inbound connections \
                         are refused until a reload binds one"
                    )),
                }
            }
        }
    }

    /// Re-bind and re-attach the listener that served before a
    /// failed replacement: its recorded identity — the address, the
    /// auth set and the GTSM filter the socket was armed with —
    /// exactly as it served before, so a failed reload leaves the
    /// previous listener serving rather than a mix of the old address
    /// and the fresh filters. Best effort — when this fails too, the
    /// caller reports the daemon as deaf (there is nothing left to
    /// serve on).
    fn restore_listener(&self, old: &ArmedListener) -> bool {
        let Some(addr) = old.addr.as_deref() else {
            // No listener served before the failed replacement (the
            // replacement was building the daemon's first one) —
            // there is nothing to restore.
            return false;
        };
        let Some(sockaddr) = resolve(addr) else {
            return false;
        };
        // A bounded retry: the failed replacement's bind window is
        // short, but another process may still have grabbed the port.
        for _ in 0..5 {
            let Ok(l) = bind_tcp_reuse(sockaddr) else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            if lr_osroute::tcp_auth::arm_listener(&l, &old.auth).is_err() {
                return false;
            }
            if !old.gtsm.is_disabled()
                && lr_osroute::gtsm::arm_listener_gtsm(&l, &old.gtsm).is_err()
            {
                return false;
            }
            if l.set_nonblocking(true).is_err() {
                return false;
            }
            let gate = build_inbound_gate(
                Arc::clone(&self.registry),
                self.strict_inbound,
                Arc::clone(&self.live_sessions),
            );
            return self.reactor.attach_listener(l, gate).is_ok();
        }
        false
    }

    /// Bind and arm one listener: the bounded bind retry (a racing
    /// process can hold the port), the fresh auth set and the GTSM
    /// filter — both derived from the fresh configuration exactly as
    /// the reload plan derived them, so the socket is armed with the
    /// identity the plan compared. Every fallible step of a listener
    /// replacement happens here, before the old listener is touched.
    /// The error carries whether the bind failed on a port conflict —
    /// the one failure class closing the daemon's own overlapping
    /// listener can cure.
    fn bind_armed_listener(
        &self,
        sockaddr: std::net::SocketAddr,
        fresh: &DaemonConfig,
    ) -> Result<(StdTcpListener, TcpAuth, Gtsm), ListenerBuildError> {
        let mut listener: Option<StdTcpListener> = None;
        let mut conflict = false;
        let mut last_err = String::new();
        for _ in 0..5 {
            match bind_tcp_reuse(sockaddr) {
                Ok(l) => {
                    listener = Some(l);
                    break;
                }
                Err(e) => {
                    conflict |= e.kind() == std::io::ErrorKind::AddrInUse;
                    last_err = e.to_string();
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        let l = listener.ok_or_else(|| {
            let message = format!("bind {sockaddr} failed: {last_err}");
            if conflict {
                ListenerBuildError::Conflict(message)
            } else {
                ListenerBuildError::Other(message)
            }
        })?;
        // Arm auth + GTSM from the fresh table, exactly like startup
        // — and exactly like the plan that decided this replacement:
        // both derive from the fresh peer specs, so what gets armed
        // is what the plan diffed against the recorded identity.
        let inbound_auth = listener_auth_of(fresh)
            .map_err(|e| ListenerBuildError::Other(format!("session auth arming: {e}")))?;
        lr_osroute::tcp_auth::arm_listener(&l, &inbound_auth)
            .map_err(|e| ListenerBuildError::Other(format!("session auth arming: {e}")))?;
        let inbound_gtsm = listener_gtsm_of(fresh);
        if !inbound_gtsm.is_disabled() {
            lr_osroute::gtsm::arm_listener_gtsm(&l, &inbound_gtsm)
                .map_err(|e| ListenerBuildError::Other(format!("GTSM arming: {e}")))?;
        }
        l.set_nonblocking(true).map_err(|e| {
            ListenerBuildError::Other(format!("cannot set listener non-blocking: {e}"))
        })?;
        Ok((l, inbound_auth, inbound_gtsm))
    }

    /// Register the freshly built listener with the reactor and
    /// record it as the serving listener — the address, the auth set
    /// and the GTSM filter it was armed with, as one value, so the
    /// next reload's diff sees exactly what this one armed (and a
    /// failure restores exactly what served before). The reactor
    /// drops the previous listener in the same step that installs
    /// this one, and the attach is confirmed: by the time this
    /// returns the reactor serves the fresh socket, or the caller
    /// hears the failure and the recorded identity never moved.
    fn attach_replacement(
        &self,
        l: StdTcpListener,
        addr: &str,
        armed_auth: TcpAuth,
        armed_gtsm: Gtsm,
    ) -> Result<(), String> {
        let gate = build_inbound_gate(
            Arc::clone(&self.registry),
            self.strict_inbound,
            Arc::clone(&self.live_sessions),
        );
        self.reactor.attach_listener(l, gate)?;
        *self.listener.lock().unwrap() = ArmedListener {
            addr: Some(addr.to_string()),
            auth: armed_auth,
            gtsm: armed_gtsm,
        };
        Ok(())
    }
}

/// The BFD mode a peer resolves to under one configuration.
fn bfd_mode_of(cfg: &DaemonConfig, spec: &PeerSpec) -> lr_osroute::bfd_transport::BfdMode {
    if cfg.effective_bfd_multihop(spec) {
        lr_osroute::bfd_transport::BfdMode::Multihop
    } else {
        lr_osroute::bfd_transport::BfdMode::SingleHop
    }
}

/// The supervision key a BFD session for `spec` carries under `cfg`:
/// `(peer_ip, local_ip, mode)`. `None` when BFD's prerequisites are
/// missing — no resolvable peer address, no local address of the
/// peer's family — the same prerequisites [`BgpReloadContext::
/// bfd_repoint`] refuses a peer over.
fn bfd_supervision_key(
    cfg: &DaemonConfig,
    spec: &PeerSpec,
) -> Option<(
    lr_core::addr::IpAddr,
    lr_core::addr::IpAddr,
    lr_osroute::bfd_transport::BfdMode,
)> {
    let peer_ip = expected_peer_ip(spec)?;
    let local_ip = dial_local_address(cfg, spec, peer_ip.is_ipv6())?;
    Some((peer_ip, local_ip, bfd_mode_of(cfg, spec)))
}

/// Why [`BgpReloadContext::bind_armed_listener`] failed.
#[derive(Debug)]
enum ListenerBuildError {
    /// The address could not be bound because the port is in use (the
    /// `EADDRINUSE` class). Only this failure class can be cured by
    /// closing the daemon's own overlapping listener; the same error
    /// from a foreign process cannot, and the caller must tell the
    /// two apart by comparing addresses, not by the error alone.
    Conflict(String),
    /// Every other failure: a bind error closing the old listener
    /// cannot fix (`EACCES`, an address that is not local) or an
    /// arming failure on a socket that did bind.
    Other(String),
}

impl std::fmt::Display for ListenerBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ListenerBuildError::Conflict(m) | ListenerBuildError::Other(m) => f.write_str(m),
        }
    }
}

/// Whether two listening addresses can hold the same port in the
/// kernel's bind table: the ports match, and the addresses are equal
/// or one of them is wildcard. A wildcard IPv6 listener also occupies
/// the IPv4 port (the kernel's default dual-stack bind), so an IPv6
/// wildcard address overlaps every address of the other family on
/// that port; a wildcard IPv4 address never blocks an IPv6 bind.
fn listeners_overlap(a: std::net::SocketAddr, b: std::net::SocketAddr) -> bool {
    use std::net::IpAddr::{V4, V6};
    if a.port() != b.port() {
        return false;
    }
    match (a.ip(), b.ip()) {
        (V4(x), V4(y)) => x == y || x.is_unspecified() || y.is_unspecified(),
        (V6(x), V6(y)) => x == y || x.is_unspecified() || y.is_unspecified(),
        (V6(x), V4(_)) | (V4(_), V6(x)) => x.is_unspecified(),
    }
}

/// Map an `lr_core` address onto the std type.
fn to_std_ip(ip: lr_core::addr::IpAddr) -> std::net::IpAddr {
    match ip {
        lr_core::addr::IpAddr::V4(o) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(o)),
        lr_core::addr::IpAddr::V6(o) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(o)),
    }
}

/// Whether any policy-carrying section of the configuration changed
/// between the running config and the fresh one — the trigger for
/// recompiling and soft-reconfiguring.
fn policy_config_changed(current: &DaemonConfig, fresh: &DaemonConfig) -> bool {
    current.route_maps != fresh.route_maps
        || current.prefix_lists != fresh.prefix_lists
        || current.as_path_lists != fresh.as_path_lists
        || current.community_lists != fresh.community_lists
        || current.filters != fresh.filters
        || current.filter_functions != fresh.filter_functions
        || current.peers != fresh.peers
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_router::SessionHandle;

    fn spec(remote: Option<&str>, address: Option<&str>) -> PeerSpec {
        PeerSpec {
            remote: remote.map(str::to_string),
            address: address.map(str::to_string),
            ..PeerSpec::default()
        }
    }

    fn entry_of(spec: PeerSpec) -> PeerEntry {
        PeerEntry {
            spec,
            handle: SessionHandle(1),
            handle_in: None,
            auth: TcpAuth::None,
            gtsm: Default::default(),
            bfd: None,
            busy: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(false)),
            connector_gen: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            connector_exited: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            outbound_lost_collision: Arc::new(AtomicBool::new(false)),
            admin_down: false,
            bfd_strict_mode: false,
        }
    }

    /// An armed listener identity for the plan tests.
    fn armed(addr: Option<&str>, auth: TcpAuth, gtsm: Gtsm) -> ArmedListener {
        ArmedListener {
            addr: addr.map(str::to_string),
            auth,
            gtsm,
        }
    }

    #[test]
    fn equal_specs_keep() {
        assert_eq!(
            classify_peer_change(
                &spec(Some("1.2.3.4:179"), None),
                &spec(Some("1.2.3.4:179"), None)
            ),
            PeerAction::Keep
        );
    }

    fn sa(s: &str) -> std::net::SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn bfd_supervision_key_tracks_mode_and_local_address() {
        let cfg = crate::daemon_config::DaemonConfig::with_defaults();
        let mut p = spec(Some("192.0.2.10:179"), None);
        p.local_address = Some("192.0.2.1".into());
        p.bfd = Some(true);

        let single = bfd_supervision_key(&cfg, &p).expect("a resolvable key for a bfd peer");
        assert_eq!(
            single.0,
            "192.0.2.10".parse::<lr_core::addr::IpAddr>().unwrap()
        );
        assert_eq!(
            single.1,
            "192.0.2.1".parse::<lr_core::addr::IpAddr>().unwrap()
        );
        assert_eq!(single.2, lr_osroute::bfd_transport::BfdMode::SingleHop);

        // A `bfd_multihop` flip moves the key — the surviving session
        // no longer covers the fresh configuration.
        p.bfd_multihop = Some(true);
        let multi = bfd_supervision_key(&cfg, &p).expect("a resolvable key");
        assert_ne!(single, multi);
        assert_eq!(multi.2, lr_osroute::bfd_transport::BfdMode::Multihop);

        // A re-pointed local address moves the key too.
        p.bfd_multihop = Some(false);
        p.local_address = Some("192.0.2.2".into());
        let moved = bfd_supervision_key(&cfg, &p).expect("a resolvable key");
        assert_ne!(single, moved);
        assert_eq!(moved.2, lr_osroute::bfd_transport::BfdMode::SingleHop);

        // An unchanged configuration yields an unchanged key.
        let again = bfd_supervision_key(&cfg, &p).expect("a resolvable key");
        assert_eq!(moved, again);

        // A peer without a resolvable address has no key — the
        // prerequisites `bfd_repoint` refuses a peer over.
        let keyless = spec(None, None);
        assert!(bfd_supervision_key(&cfg, &keyless).is_none());
    }

    #[test]
    fn overlapping_listeners_share_the_port() {
        // Same address: the same-address re-arm shape.
        assert!(listeners_overlap(sa("127.0.0.1:179"), sa("127.0.0.1:179")));
        // Wildcard on either side owns every specific address.
        assert!(listeners_overlap(sa("0.0.0.0:179"), sa("127.0.0.1:179")));
        assert!(listeners_overlap(sa("127.0.0.1:179"), sa("0.0.0.0:179")));
        assert!(listeners_overlap(sa("[::]:179"), sa("[::1]:179")));
        assert!(listeners_overlap(sa("[::1]:179"), sa("[::]:179")));
        // A wildcard IPv6 listener is dual-stack: it occupies the
        // IPv4 port too, in both argument orders.
        assert!(listeners_overlap(sa("[::]:179"), sa("127.0.0.1:179")));
        assert!(listeners_overlap(sa("127.0.0.1:179"), sa("[::]:179")));
    }

    #[test]
    fn distinct_listeners_do_not_overlap() {
        // Different ports never overlap, whatever the addresses.
        assert!(!listeners_overlap(sa("0.0.0.0:179"), sa("0.0.0.0:180")));
        // Same port, distinct specific addresses.
        assert!(!listeners_overlap(sa("127.0.0.1:179"), sa("127.0.0.2:179")));
        assert!(!listeners_overlap(sa("[::1]:179"), sa("[::2]:179")));
        // A wildcard IPv4 listener never blocks an IPv6 bind, and a
        // specific address of one family never blocks the other.
        assert!(!listeners_overlap(sa("0.0.0.0:179"), sa("[::1]:179")));
        assert!(!listeners_overlap(sa("[::1]:179"), sa("0.0.0.0:179")));
        assert!(!listeners_overlap(
            sa("127.0.0.1:179"),
            sa("[2001:db8::1]:179")
        ));
    }

    #[test]
    fn policy_binding_and_shutdown_changes_are_hot() {
        let a = spec(Some("1.2.3.4:179"), None);
        let mut b = a.clone();
        b.import = Some("rm-in".into());
        assert_eq!(classify_peer_change(&a, &b), PeerAction::HotUpdate);
        b.shutdown = Some(true);
        assert_eq!(classify_peer_change(&a, &b), PeerAction::HotUpdate);
        b.import = None;
        b.shutdown = None;
        b.name = Some("renamed".into());
        assert_eq!(classify_peer_change(&a, &b), PeerAction::HotUpdate);
        b.name = None;
        b.export_filter = Some("f-out".into());
        assert_eq!(classify_peer_change(&a, &b), PeerAction::HotUpdate);
    }

    #[test]
    fn session_affecting_changes_restart() {
        for mutate in [
            (|p: &mut PeerSpec| p.peer_as = 65010) as fn(&mut PeerSpec),
            |p: &mut PeerSpec| p.hold_time = Some(60),
            |p: &mut PeerSpec| p.md5_key = Some("k".into()),
            |p: &mut PeerSpec| p.add_path = Some(true),
            |p: &mut PeerSpec| p.bfd = Some(true),
            |p: &mut PeerSpec| p.bgp_role = Some(("rs-client".into(), true)),
            |p: &mut PeerSpec| p.orf = Some(Vec::new()),
            |p: &mut PeerSpec| p.max_prefixes = Some(1000),
            |p: &mut PeerSpec| p.gtsm_hops = Some(2),
            |p: &mut PeerSpec| p.paths_limit = Some(vec![(1, 0, 8)]),
            |p: &mut PeerSpec| p.paths_limit_action = Some(lr_bgp::PathsLimitAction::Teardown),
            |p: &mut PeerSpec| p.paths_limit_cease_subcode = Some(64),
            |p: &mut PeerSpec| {
                p.software_version_encoding =
                    Some(lr_bgp::capabilities_extra::SoftwareVersionEncoding::Draft11)
            },
        ] {
            let a = spec(Some("1.2.3.4:179"), None);
            let mut b = a.clone();
            mutate(&mut b);
            assert_eq!(
                classify_peer_change(&a, &b),
                PeerAction::Restart,
                "the mutated field must restart the peer"
            );
        }
    }

    #[test]
    fn plan_classifies_add_remove_and_listener() {
        let base = DaemonConfig::default();
        let keep_spec = PeerSpec {
            peer_as: 65001,
            ..spec(Some("10.0.0.1:179"), None)
        };
        let fresh = DaemonConfig {
            listen_addr: Some("0.0.0.0:179".into()),
            peers: vec![keep_spec.clone(), spec(None, Some("10.0.0.2"))],
            ..DaemonConfig::default()
        };
        let plan = plan_peer_reload(
            &[entry_of(keep_spec)],
            &fresh,
            &armed(None, TcpAuth::None, Gtsm::default()),
            &armed(Some("0.0.0.0:179"), TcpAuth::None, Gtsm::default()),
            (base.bfd_min_tx_ms, base.bfd_min_rx_ms, base.bfd_multiplier),
            false,
        );
        assert_eq!(plan.peers.len(), 2);
        assert_eq!(plan.peers[0].action, PeerAction::Keep);
        assert_eq!(plan.peers[1].action, PeerAction::Add);
        assert!(
            plan.replace_listener,
            "a listen address appearing needs a listener"
        );
        assert!(!plan.bfd_timers_changed);
    }

    /// A speaker-identity change (`local_as` / `router_id`) upgrades
    /// every kept peer to a restart: both values ride every OPEN, so
    /// a Keep or HotUpdate session would keep negotiating with the
    /// OLD identity after the daemon-wide swap. Removals stay
    /// removals (the peer is going away regardless); additions stay
    /// additions (they are created with the fresh identity already).
    #[test]
    fn identity_change_restarts_every_kept_peer() {
        let keep_spec = PeerSpec {
            peer_as: 65001,
            ..spec(Some("10.0.0.1:179"), None)
        };
        let hot_spec = PeerSpec {
            peer_as: 65002,
            import: Some("rm-in".into()),
            ..spec(Some("10.0.0.9:179"), None)
        };
        let fresh = DaemonConfig {
            peers: vec![keep_spec.clone(), hot_spec.clone()],
            ..DaemonConfig::default()
        };
        // The live registry carries both peers: one identical to its
        // fresh spec (Keep) and one whose fresh spec adds a policy
        // binding (HotUpdate).
        let live = vec![
            entry_of(keep_spec),
            entry_of(PeerSpec {
                peer_as: 65002,
                ..spec(Some("10.0.0.9:179"), None)
            }),
        ];
        let plan = plan_peer_reload(
            &live,
            &fresh,
            &armed(None, TcpAuth::None, Gtsm::default()),
            &armed(None, TcpAuth::None, Gtsm::default()),
            (0, 0, 0),
            false,
        );
        assert_eq!(plan.peers[0].action, PeerAction::Keep);
        assert_eq!(plan.peers[1].action, PeerAction::HotUpdate);

        // The identity change upgrades both to Restart.
        let plan = plan_peer_reload(
            &live,
            &fresh,
            &armed(None, TcpAuth::None, Gtsm::default()),
            &armed(None, TcpAuth::None, Gtsm::default()),
            (0, 0, 0),
            true,
        );
        assert_eq!(
            plan.peers[0].action,
            PeerAction::Restart,
            "a Keep peer restarts under a changed identity"
        );
        assert_eq!(
            plan.peers[1].action,
            PeerAction::Restart,
            "a HotUpdate peer restarts under a changed identity"
        );
        assert!(plan.identity_changed);
    }

    #[test]
    fn plan_marks_removals() {
        let fresh = DaemonConfig::default();
        let plan = plan_peer_reload(
            &[entry_of(spec(Some("10.0.0.1:179"), None))],
            &fresh,
            &armed(None, TcpAuth::None, Gtsm::default()),
            &armed(None, TcpAuth::None, Gtsm::default()),
            (0, 0, 0),
            false,
        );
        assert_eq!(plan.peers.len(), 1);
        assert_eq!(plan.peers[0].action, PeerAction::Remove);
        assert_eq!(plan.peers[0].fresh_index, usize::MAX);
    }

    #[test]
    fn hot_shutdown_toggle_is_not_a_restart() {
        let a = spec(Some("10.0.0.1:179"), None);
        let mut b = a.clone();
        b.shutdown = Some(true);
        assert_eq!(classify_peer_change(&a, &b), PeerAction::HotUpdate);
    }

    /// A GTSM-only change replaces the listener: the RFC 5082 min-TTL
    /// filter is a socket option on the listener, so restarting the
    /// peer alone would leave inbound connections filtered at the
    /// stale threshold (or unfiltered when the fresh config tightens
    /// it).
    #[test]
    fn gtsm_only_change_replaces_the_listener() {
        let keep_spec = PeerSpec {
            peer_as: 65001,
            ..spec(Some("10.0.0.1:179"), None)
        };
        let mut fresh = DaemonConfig {
            listen_addr: Some("0.0.0.0:179".into()),
            peers: vec![keep_spec.clone()],
            ..DaemonConfig::default()
        };
        let live = armed(Some("0.0.0.0:179"), TcpAuth::None, Gtsm::default());
        // An identical armed identity (same address, same auth, same
        // filter) plans no replacement.
        let plan = plan_peer_reload(
            &[entry_of(keep_spec)],
            &fresh,
            &live,
            &armed(Some("0.0.0.0:179"), TcpAuth::None, Gtsm::default()),
            (0, 0, 0),
            false,
        );
        assert!(
            !plan.replace_listener,
            "an identical armed identity needs no replacement"
        );

        // The fresh table turns GTSM on: the plan must replace the
        // listener, whatever the peer diff does.
        fresh.peers[0].gtsm_hops = Some(1);
        let plan = plan_peer_reload(
            &[entry_of(spec(Some("10.0.0.1:179"), None))],
            &fresh,
            &live,
            &armed(Some("0.0.0.0:179"), TcpAuth::None, Gtsm::single_hop()),
            (0, 0, 0),
            false,
        );
        assert!(
            plan.replace_listener,
            "a changed GTSM filter needs a listener re-arm"
        );
    }

    /// An auth-only change on the same address replaces the listener:
    /// the fresh key set must reach the socket for the kernel to
    /// accept the peers' handshakes.
    #[test]
    fn auth_only_change_replaces_the_listener() {
        let fresh = DaemonConfig {
            listen_addr: Some("0.0.0.0:179".into()),
            peers: vec![PeerSpec {
                peer_as: 65001,
                ..spec(Some("10.0.0.1:179"), None)
            }],
            ..DaemonConfig::default()
        };
        let md5 = TcpAuth::md5(b"shared".to_vec()).unwrap();
        let plan = plan_peer_reload(
            &[entry_of(spec(Some("10.0.0.1:179"), None))],
            &fresh,
            &armed(Some("0.0.0.0:179"), TcpAuth::None, Gtsm::default()),
            &armed(Some("0.0.0.0:179"), md5, Gtsm::default()),
            (0, 0, 0),
            false,
        );
        assert!(
            plan.replace_listener,
            "a changed auth set needs a listener re-arm"
        );
    }

    /// Heterogeneous inbound auth refuses the reload — the rule
    /// startup fails closed over, so a configuration startup refuses
    /// cannot enter through a reload. The pre-fix reload silently
    /// armed the first peer's key: the second peer's inbound
    /// handshakes were then dropped by the kernel for a wrong key,
    /// with nothing in the reload report saying why.
    #[test]
    fn heterogeneous_inbound_auth_is_refused() {
        let mut a = PeerSpec {
            peer_as: 65001,
            ..spec(None, Some("10.0.0.2"))
        };
        a.md5_key = Some("one".into());
        let mut b = PeerSpec {
            peer_as: 65001,
            ..spec(None, Some("10.0.0.3"))
        };
        b.md5_key = Some("two".into());
        let fresh = DaemonConfig {
            listen_addr: Some("0.0.0.0:179".into()),
            explicit_peers: true,
            peers: vec![a, b],
            ..DaemonConfig::default()
        };
        let err = listener_auth_of(&fresh).expect_err("a heterogeneous key set is refused");
        assert!(
            err.contains("different session auth"),
            "the refusal names the rule, got: {err}"
        );

        // The homogeneous set still arms — and equals what startup's
        // arming derives from the same table.
        let mut fresh = fresh;
        fresh.peers[1].md5_key = Some("one".into());
        assert_eq!(
            listener_auth_of(&fresh).unwrap(),
            TcpAuth::md5(b"one".to_vec()).unwrap()
        );
    }
}
