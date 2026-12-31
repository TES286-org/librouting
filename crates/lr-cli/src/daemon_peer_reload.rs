//! Peer-level configuration reload for the BGP engine - issue #101
//! "Improving Configuration Reloading": atomic replacement of the
//! configuration with the automatic restart of only the minimal
//! necessary units.
//!
//! The unit model:
//!
//! - **One `[[peer]]` is one unit.** A peer added, removed or changed
//!   with session-affecting fields costs exactly that peer's
//!   sessions: the reload stops its connector, closes its live
//!   transports with the matching RFC 4486 section 4.1 Cease subcode
//!   (Peer De-configured for a removal, Administrative Reset for a
//!   reconfiguration), removes and re-adds its router sessions, and
//!   respawns its connector. Every other peer's Established sessions
//!   keep running.
//! - **Policy is one unit, swapped in place.** Route-maps, named
//!   lists and per-session filter bindings live behind the
//!   [`LivePolicyState`](super::daemon_policy::LivePolicyState) swap
//!   boundary; a reload re-compiles them against the post-diff
//!   session handles and swaps. Sessions whose import policy may have
//!   changed are soft-reconfigured (`soft_reconfig_inbound`) - the
//!   BIRD `configure` behaviour - instead of restarted.
//! - **The listener is one unit.** A listen-address change, a change
//!   of the armed session-auth set or a change of the armed GTSM
//!   filter replaces the listener socket: the reload builds and arms
//!   the fresh socket first - while the old one still serves,
//!   whenever the fresh port is free - and the reactor's attach step
//!   swaps the two in one go. A fresh port another process holds
//!   fails the reload without touching the previous listener, so the
//!   old address never stops serving. A same-address re-arm (or a
//!   move that reuses the old listener's own port) closes the old
//!   socket before the bind; a failure in that window - the bind or
//!   the reactor's attach - restores the recorded listener (address,
//!   auth set, GTSM filter) rather than leaving the daemon deaf.
//! - **BFD sessions are per-peer units** driven through the
//!   supervisor's command channel; the `[bfd]` timer triple re-points
//!   every session through `BfdSession::update_timers` (RFC 5880
//!   section 6.8.3). A peer restart re-points its session to the fresh
//!   configuration: a session whose supervision key (peer address,
//!   local address, mode) is unchanged survives in place, any other
//!   change - `bfd` turned off, a `bfd_multihop` flip, a re-pointed
//!   local address - tears the old session down and builds its
//!   replacement.
//! - **The speaker identity is one daemon-wide unit.** A `local_as`
//!   or `router_id` change is applied as a restart of every peer's
//!   sessions (RFC 4486 section 4.1 Cease/4 Administrative Reset - the FRR
//!   `router bgp <as>` re-configuration behaviour): the reload
//!   re-points the safety net's local AS, re-reads the fresh
//!   router-id into every rebuilt session's OPEN, rebuilds the
//!   BGP-LS driver when it derives its AS from `local_as`, and
//!   updates the runtime API / metrics identity snapshot so
//!   `lrctl status` never serves a stale `local-as` line. The
//!   daemon process itself keeps running - the unit that restarts
//!   is the session set, not the process.
//! - **The router-global posture is one unit, replayed in place.**
//!   The knobs startup sets once - the RFC 8212 posture, `enforce
//!   -first-as`, the best-path tiebreakers (`bestpath_compare
//!   -routerid`, `graceful_shutdown`), the Add-Path cap, the safety
//!   net and the RFC 6811 validation hook - re-apply on every
//!   SIGHUP: the plan phase diffs them against the configuration as
//!   last applied (running every fallible step - the safety block's
//!   finalisation, the hook's compile - before anything is touched),
//!   and the apply phase replays the setters, flips the
//!   graceful-shutdown hooks' shared flag, re-arms / re-points or
//!   removes the safety net, and replaces the validation hook in
//!   place (its chain position is the startup one). The router-wide
//!   setters govern every computation after the swap; the installed
//!   best paths re-evaluate as routes change - the same mid-run
//!   semantics FRR's `bgp` subcommands hold.
//!
//! Atomicity: the reload validates everything fallible first - the
//! fresh file parses and finalizes, every peer's auth builds, every
//! referenced route-map and filter name resolves - and only then
//! applies. A validation failure keeps the running configuration
//! entirely unchanged. The apply-phase steps are infallible by
//! construction for a finalized BGP config; the one OS-level
//! exception, a BFD socket bind for a newly enabled `bfd = true`
//! peer, leaves that peer's fresh sessions unbuilt and reports it -
//! the peer is DOWN with the reason in the report, never silently
//! running without fast-fail (its pre-reload sessions were already
//! closed by the restart the `bfd` flip classified it into; retry
//! after fixing the configuration).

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
    dial_local_address, expected_peer_ip, resolve, spawn_connector,
    strict_inbound as strict_inbound_rule, PeerEntry, PeerRegistry, Runtime,
};
use crate::bgp_reactor;
use crate::bind_tcp_reuse;
use crate::daemon_bfd::{self, BfdFlags};
use crate::daemon_config::{DaemonConfig, PeerSpec};
use crate::daemon_policy::{self, LivePolicyState, SharedPolicyState};

/// Upper bound on waiting for a stopped connector thread to acknowledge
/// its exit: the sleep slices are <=100 ms, the dial timeout 5 s, the
/// final flush 500 ms - 8 s covers the worst chain with margin.
const CONNECTOR_EXIT_WAIT: Duration = Duration::from_secs(8);

/// What a reload does with one configured peer, decided by diffing
/// the resolved live spec against the resolved fresh spec. Peers are
/// identified by their transport identity - `(remote, address)` - so
/// renaming a peer or reordering the `[[peer]]` table is not a
/// restart, and changing the address a peer is reached at is a
/// remove-plus-add.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PeerAction {
    /// The resolved specs are equal - nothing to do.
    Keep,
    /// Only policy bindings and/or the `shutdown` flag changed -
    /// applied in place, no session restart.
    HotUpdate,
    /// Session-affecting fields changed - restart this peer's
    /// sessions (RFC 4486 section 4.1 Cease/4 Administrative Reset).
    Restart,
    /// The peer is no longer in the fresh config - stop it (Cease/3
    /// Peer De-configured) and remove it.
    Remove,
    /// The peer is new in the fresh config - start it.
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
    /// The listener-table plan (see [`ListenerPlan`]).
    listener: ListenerPlan,
    /// The `[bfd]` timer triple changed and every session must
    /// re-point.
    bfd_timers_changed: bool,
    /// The speaker identity (`local_as` / `router_id`) changed: every
    /// kept peer is restarted with the fresh identity (the sessions
    /// carry both values - the local AS in the OPEN and the safety
    /// net, the router-id in every OPEN - so no session can survive
    /// an identity change).
    identity_changed: bool,
}

/// What a reload does to the serving listener table, one entry per
/// address. The three sets are disjoint and their order is the apply
/// order:
///
/// - `attach` - addresses the fresh table adds. The fresh socket is
///   built and armed while every live listener keeps serving, so an
///   added address never opens a window without a listener. The one
///   exception is an address whose kernel bind slot overlaps a
///   listener the same reload removes (a wildcard-to-specific move):
///   the old socket must close first, and a failure after that
///   restores it.
/// - `rearm` - addresses both tables share whose armed identity (the
///   auth set or the GTSM filter) changed. The old socket must close
///   before the fresh one can bind the same address; a failure in
///   that window restores the recorded identity.
/// - `detach` - addresses the fresh table drops, released only after
///   every attach and rearm has been attempted, so a failed step
///   leaves the previous table serving wherever it can.
#[derive(Default, Debug, PartialEq, Eq)]
struct ListenerPlan {
    attach: Vec<String>,
    rearm: Vec<String>,
    detach: Vec<String>,
}

impl ListenerPlan {
    fn is_empty(&self) -> bool {
        self.attach.is_empty() && self.rearm.is_empty() && self.detach.is_empty()
    }
}

/// The transport identity of a peer: `(remote, address)` after
/// template resolution. Two specs with the same identity describe the
/// same neighbour; anything else is a different peer.
fn peer_identity(spec: &PeerSpec) -> (Option<&str>, Option<&str>) {
    (spec.remote.as_deref(), spec.address.as_deref())
}

/// Classify one old->new peer pair for a reload.
///
/// The raw spec diff decides the hot surfaces: `name` is a log
/// label, the policy bindings apply in place, and `shutdown` toggles
/// the connector and the admin-down gate. Every other field touches
/// the OPEN negotiation, the transport or the socket options and
/// needs a session restart.
///
/// But a spec that did not move can still resolve differently: the
/// `[bgp]` globals every per-peer override inherits at session
/// build - `hold_time`, `add_path`, `default_ipv4_unicast`, the
/// capability block, the `[bgp_ls]` family toggle, the BFD enable,
/// the session-auth keys - may have changed under it, and the raw
/// field-by-field diff cannot see a global-only edit. The
/// classification therefore also compares what each side *resolves
/// to*: the [`SessionConfig`] the session would negotiate (via
/// [`build_session_config`]) and the transport auth its socket would
/// carry (via [`build_peer_tcp_auth`]). A difference there needs the
/// same session rebuild the cold fields trigger; without it a
/// global-only edit answered "no network changes" while every live
/// session kept the values it resolved at boot.
pub(super) fn classify_peer_change(
    current: &DaemonConfig,
    old: &PeerSpec,
    fresh: &DaemonConfig,
    new: &PeerSpec,
) -> PeerAction {
    let mut cold = false;
    if old != new {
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
    }
    // The globals a spec inherits: compare what each side resolves
    // to, not only what the spec says. The router-id feeds the
    // resolved shape; an identity change restarts every peer on its
    // own, so when the fresh id fails to parse the current id keeps
    // the comparison total (the validation pass refuses the reload
    // over an unparseable id before anything is applied).
    //
    // `shutdown` is a hot surface - the apply phase toggles the
    // connector and the admin-down gate in place - and
    // `build_session_config` folds it into `admin_down`, so the
    // comparison normalizes it on both sides: a pure shutdown
    // toggle must stay a HotUpdate, not reclassify as a restart.
    // `name` and the policy bindings never enter the shape.
    let rid = fresh
        .router_id
        .parse::<RouterId>()
        .or_else(|_| current.router_id.parse::<RouterId>())
        .unwrap_or(RouterId::from_u32(0));
    let normalize = |mut p: PeerSpec| {
        p.shutdown = None;
        // The MRAI (RFC 4271 section 9.2.1.1) applies in place (see the
        // apply-phase pass): the interval must not reclassify an
        // interval-only edit as a session restart - an interval change
        // is a HotUpdate, not a cold field.
        p.mrai_ms = None;
        p
    };
    // The listen table is its own reload unit (attach / re-arm /
    // detach, replacing the listener sockets while the sessions keep
    // their transports), so the listen-derived source address must
    // not enter the shape comparison. `build_session_config` reads
    // `listen_addrs` only through the `peer_local_address` fallback
    // chain, and clearing the table on both sides neutralizes that
    // last hop without touching the explicit sources above it.
    let without_listeners = |mut g: DaemonConfig| {
        g.listen_addrs = Vec::new();
        g
    };
    // The `[bgp]` global the per-peer `mrai_ms` inherits must stay out
    // of the resolved-shape comparison for the same reason the
    // per-peer value does: a global-only interval edit classifies the
    // peers as Keep while the apply pass delivers the new value in
    // place.
    let without_mrai = |mut g: DaemonConfig| {
        g.mrai_ms = None;
        g
    };
    let old_g = without_mrai(without_listeners(current.clone()));
    let fresh_g = without_mrai(without_listeners(fresh.clone()));
    let old_shape = (
        build_session_config(&old_g, &normalize(old.clone()), rid),
        build_peer_tcp_auth(&old_g, old).unwrap_or(TcpAuth::None),
    );
    let new_shape = (
        build_session_config(&fresh_g, &normalize(new.clone()), rid),
        build_peer_tcp_auth(&fresh_g, new).unwrap_or(TcpAuth::None),
    );
    if old_shape != new_shape {
        cold = true;
    }
    // Exchange plane (feature `exchange-plane`): the key block rides
    // the OPEN (one key-block TLV per verification key), so a rotated
    // key set re-wires every opted-in session - the same cold
    // classification the per-peer enable flag gets. Outside the
    // feature the keys are inert (the validation pass refuses a
    // request that names them).
    #[cfg(feature = "exchange-plane")]
    if current.exchange_plane_keys != fresh.exchange_plane_keys
        && new.exchange_plane.unwrap_or(fresh.exchange_plane)
    {
        cold = true;
    }
    if cold {
        PeerAction::Restart
    } else if old == new {
        PeerAction::Keep
    } else {
        PeerAction::HotUpdate
    }
}

/// Build the reload plan: classify every fresh peer against the live
/// registry and decide the listener / BFD-timer actions. Pure - no
/// mutation, no I/O; the caller validates auth and policy references
/// next.
fn plan_peer_reload(
    live: &[PeerEntry],
    current: &DaemonConfig,
    fresh: &DaemonConfig,
    live_listeners: &[ArmedListener],
    // The listener identity the fresh table arms, validated upstream
    // (`listener_auth_of` already rejected a heterogeneous key set).
    // One entry per fresh listen address, all sharing the derived
    // auth set and GTSM filter.
    fresh_listeners: &[ArmedListener],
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
                let classified = classify_peer_change(current, &live[idx].spec, fresh, spec);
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
    // Listener table: one plan entry per address. Addresses the
    // fresh table adds are attached while the old sockets still
    // serve; addresses both tables share are re-armed when the armed
    // identity - the auth set, the GTSM filter or the inbound gate's
    // source-matching strictness the listener carries - changed
    // (computed exactly like startup's `listener_auth` /
    // `listener_gtsm` / `strict_inbound`, from the fresh table; a
    // GTSM-only change re-arms every address: the min-TTL filter
    // lives on the listener socket, so the peer restart alone would
    // leave inbound connections filtered at the stale threshold; a
    // strictness-only change re-arms too - the gate closure is baked
    // at the attach, so the peer restart alone would leave the
    // accept-any posture serving, which is the regression surface a
    // bare-listen daemon gaining a known-address peer opens);
    // addresses the fresh table drops are detached last.
    //
    // The auth set, GTSM filter and gate strictness are table-wide
    // (one derivation per configuration, the same rule startup arms
    // every socket with), so a change re-arms every shared address.
    let listener_identity_changed = match (live_listeners.first(), fresh_listeners.first()) {
        (Some(live), Some(fresh)) => {
            live.auth != fresh.auth || live.gtsm != fresh.gtsm || live.strict != fresh.strict
        }
        _ => false,
    };
    let listener = ListenerPlan {
        attach: fresh_listeners
            .iter()
            .filter(|f| !live_listeners.iter().any(|l| l.addr == f.addr))
            .map(|f| f.addr.clone())
            .collect(),
        rearm: fresh_listeners
            .iter()
            .filter(|f| {
                listener_identity_changed && live_listeners.iter().any(|l| l.addr == f.addr)
            })
            .map(|f| f.addr.clone())
            .collect(),
        detach: live_listeners
            .iter()
            .filter(|l| !fresh_listeners.iter().any(|f| f.addr == l.addr))
            .map(|l| l.addr.clone())
            .collect(),
    };
    let bfd_timers_changed = live_bfd_timers
        != (
            fresh.bfd_min_tx_ms,
            fresh.bfd_min_rx_ms,
            fresh.bfd_multiplier,
        );
    PeerReloadPlan {
        peers,
        listener,
        bfd_timers_changed,
        identity_changed,
    }
}

/// One serving listener's armed identity: the address, the
/// session-auth key set, the GTSM filter and the inbound gate's
/// source-matching strictness the socket was armed with, plus the
/// reactor slot id of the serving socket. A reload re-arms a
/// listener when any of the identity's four configuration parts
/// changes, and a failed re-arm restores the recorded quadruple -
/// so the identity is recorded and compared as one value, never
/// re-derived from a configuration half of it. The table holds one
/// entry per serving address; an empty table means no listener at
/// all.
#[derive(Clone)]
pub(super) struct ArmedListener {
    /// The address the socket serves.
    pub(super) addr: String,
    /// The TCP-MD5 / TCP-AO key set the socket was armed with.
    pub(super) auth: TcpAuth,
    /// The RFC 5082 min-TTL filter the socket was armed with.
    pub(super) gtsm: Gtsm,
    /// The inbound gate's source-matching strictness the attach
    /// armed the gate closure with (`strict_inbound` of the
    /// configuration the listener serves - fail-closed matching by
    /// peer address, or the historical accept-any form). Part of the
    /// armed identity: a reload that reshapes the peer set re-arms
    /// the listener when the strictness moves, so a bare-listen
    /// daemon that gains a known-address peer cannot keep serving
    /// the accept-any gate the startup configuration implied.
    pub(super) strict: bool,
    /// The reactor slot id of the serving socket - the handle a later
    /// reload detaches it by. `usize::MAX` while the socket is not
    /// attached (the attach that fills it is confirmed by the
    /// reactor).
    pub(super) id: usize,
}

/// The auth configuration a shared listener must be armed with -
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
            .filter(|p| p.is_inbound() || (p.is_outbound() && !fresh.listen_addrs.is_empty()))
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

/// The GTSM filter a shared listener must be armed with - the same
/// inbound set `listener_auth_of` walks. Heterogeneous per-peer hop
/// counts refuse the reload, the rule startup's `listener_gtsm`
/// enforces: the filter is one socket option on the listener, and a
/// configuration startup refuses cannot enter through a reload
/// either (per-peer inbound filters are future work).
fn listener_gtsm_of(fresh: &DaemonConfig) -> Result<Gtsm, String> {
    let strict = fresh.explicit_peers || fresh.peers.len() > 1;
    let inbound = if strict {
        fresh
            .peers
            .iter()
            .filter(|p| p.is_inbound() || (p.is_outbound() && !fresh.listen_addrs.is_empty()))
            .collect::<Vec<_>>()
    } else {
        fresh.peers.iter().take(1).collect::<Vec<_>>()
    };
    let Some(first_spec) = inbound.first() else {
        return Ok(Gtsm::default());
    };
    let first = build_peer_gtsm(fresh, first_spec);
    for p in &inbound[1..] {
        let gtsm = build_peer_gtsm(fresh, p);
        if gtsm != first {
            return Err(format!(
                "peers {} and {} configure different GTSM hop counts; a \
                 shared listener supports one filter (configure identical \
                 gtsm for all inbound peers)",
                first_spec.label(),
                p.label()
            ));
        }
    }
    Ok(first)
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
    /// The ticker's BGP-LS driver slot - a clone of the same `Arc`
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
    pub(super) session_idents: crate::show::SessionIdents,
    pub(super) live_sessions: Arc<AtomicUsize>,
    /// The serving listeners' armed identities: one entry per serving
    /// address, each recording the address, the session-auth key set,
    /// the GTSM filter and the reactor slot id of its socket. One
    /// lock so a reader never observes a fresh address paired with a
    /// stale key set (the pre-reload identities are also what a
    /// failed replacement restores). An empty table means no
    /// listener at all.
    pub(super) listeners: Mutex<Vec<ArmedListener>>,
    /// The daemon-wide configuration as last applied (the diff base
    /// for policy-change detection). Updated by the daemon-level
    /// reload after every successful pass. The listener gate's
    /// strictness is NOT derived from this copy - it rides the armed
    /// identity each listener records (see [`ArmedListener::strict`])
    /// and is applied from the fresh configuration at the attach.
    pub(super) current_config: Arc<Mutex<DaemonConfig>>,
    /// The graceful-shutdown hooks' shared flag: a reload that flips
    /// `graceful_shutdown` flips this in place - the hooks stay
    /// installed (the startup installs them unconditionally) and the
    /// section 3.1/section 4.1 rewrites arm or disarm around the flag.
    pub(super) gs_enabled: Arc<AtomicBool>,
    /// The ROA store the reload's RFC 6811 hook re-arm reads - the
    /// same `Arc` the startup-installed hook validates against, so
    /// the replacement and the original see one snapshot sequence.
    pub(super) roa_store: Arc<lr_bgp::RoaStore>,
    /// RFC 4271 section 6.8 collision-group allocator for sessions a reload
    /// (re)creates. A collision group must be unique per peer: two
    /// *different* peers sharing one make the resolver treat each
    /// other's OpenSent/OpenConfirm sessions as collision siblings
    /// when their remote BGP Identifiers match (parallel sessions to
    /// the same physical router under two addresses). Startup hands
    /// out `1..=N`; this counter continues from there and never
    /// reuses a value, so a reload that removes peers and restarts
    /// another cannot hand the restarted peer a group a kept peer
    /// still owns - the naive `registry.len() + 1` does exactly that
    /// once removals shift the registry length.
    pub(super) next_collision_group: AtomicU64,
}

/// What one SIGHUP does with the installed safety net.
enum SafetyNetChange {
    /// Neither the block nor the local addresses it reads moved.
    Unchanged,
    /// The fresh configuration's safety block is empty - the net
    /// comes out (the startup shape installs nothing for it).
    Remove,
    /// The block (or a local address it carries) changed - the fresh
    /// net replaces the installed one wholesale.
    Install(lr_policy::safety::SafetyNet),
}

/// What one SIGHUP does with the RFC 6811 validation hook.
enum RoaChange {
    /// Validate state and action both stand - the chain keeps its
    /// hook (or its absence).
    Unchanged,
    /// Validation turned off, or the fresh configuration has no ROA
    /// data - the hook comes off the chain.
    Remove,
    /// Validation armed (or its action moved while armed) - the fresh
    /// hook replaces the installed one in place, keeping its chain
    /// position, or first-installs after the route-map dispatch.
    Install(Box<dyn lr_policy::hooks::ImportHook>),
}

/// The router-global posture changes one SIGHUP re-applies: the
/// knobs startup sets once and the reload previously never touched
/// (the honest-reload gap - a SIGHUP that edited one of them
/// reported success and silently kept the startup value running).
/// Every field carries the (old, new) pair - `None` when the knob did
/// not move; the apply phase replays it and the report names the
/// transition.
pub(super) struct PosturePlan {
    /// The Add-Path cap on ranked paths per prefix
    /// (`add_path_max_paths`).
    add_path_max_paths: Option<(u32, u32)>,
    /// The RFC 8212 posture (`ebgp_policy`): the strings, so the
    /// report names them the way the configuration spells them; the
    /// knob derives as "not accept-all".
    ebgp_policy: Option<(String, String)>,
    enforce_first_as: Option<(bool, bool)>,
    /// `bestpath_compare_routerid` - the deterministic-router-id
    /// tiebreaker.
    deterministic_router_id: Option<(bool, bool)>,
    /// `always_compare_med` - FRR `bgp always-compare-med`: the MED
    /// comparison runs across AS boundaries.
    always_compare_med: Option<(bool, bool)>,
    /// `missing_med_as_infinity` - FRR `bgp bestpath med
    /// missing-as-worst`: a missing MED loses to a present one.
    missing_med_as_infinity: Option<(bool, bool)>,
    /// `count_confed_in_path_len` - FRR `bgp bestpath as-path confed`
    /// (RFC 5065 section 5.3(3) SHOULD NOT).
    count_confed_in_path_len: Option<(bool, bool)>,
    /// `prefer_externals` - RFC 4271 section 9.1.2.2 step (e), eBGP over
    /// iBGP.
    prefer_externals: Option<(bool, bool)>,
    /// `compare_igp_metric` - RFC 4271 section 9.1.2.2 step (f), interior
    /// cost to NEXT_HOP.
    compare_igp_metric: Option<(bool, bool)>,
    /// `prefer_next_hop_self` - lr's own tiebreak past the RFC 4271
    /// (a)-(g) list (see `docs/PARITY.md`).
    prefer_next_hop_self: Option<(bool, bool)>,
    /// `graceful_shutdown` - the section 3.1/section 4.1 hooks' shared flag and
    /// the section 4 best-path step move together.
    graceful_shutdown: Option<(bool, bool)>,
    safety_net: SafetyNetChange,
    roa: RoaChange,
    /// The fresh `roa_invalid_action`, for the report line of an
    /// armed validation.
    roa_action: String,
}

/// The safety net a configuration arms - `None` when its safety
/// block is empty (the startup shape installs nothing for it). The
/// net counts the AS_PATH loop check against the local AS and carries
/// the local addresses the NEXT_HOP check rejects routes for.
/// Fallible on the block's own finalisation (a bad ASN or prefix
/// spelling in an exception list).
pub(super) fn safety_net_of(
    cfg: &DaemonConfig,
) -> Result<Option<lr_policy::safety::SafetyNet>, String> {
    if cfg.safety.is_empty() {
        return Ok(None);
    }
    let safety_cfg = cfg.safety.finalise()?;
    let mut net = lr_policy::safety::SafetyNet::new(lr_core::addr::Asn(cfg.local_as));
    net.cfg = safety_cfg;
    if let Some(la) = &cfg.local_address {
        if let Ok(addr) = la.parse::<lr_core::addr::IpAddr>() {
            net = net.with_local_addr(addr);
        }
    }
    if let Some(la6) = &cfg.local_address_v6 {
        if let Ok(addr) = la6.parse::<lr_core::addr::IpAddr>() {
            net = net.with_local_addr(addr);
        }
    }
    Ok(Some(net))
}

/// Plan the router-global posture replay: diff the knobs against the
/// configuration as last applied and run every fallible step (the
/// safety block's finalisation, the ROA hook body's compile). Pure -
/// nothing on the router is touched; an `Err` keeps the running
/// posture entirely.
fn plan_global_posture(
    current: &DaemonConfig,
    fresh: &DaemonConfig,
    roa_store: &Arc<lr_bgp::RoaStore>,
    registry: Option<&Arc<crate::metrics::FilterMetricsRegistry>>,
) -> Result<PosturePlan, String> {
    // The plain knobs: each pair is `None` when the value did not
    // move. Plain `if` spellings - the pairs are plain values, so
    // lazy transforms buy nothing.
    let add_path_max_paths = if current.add_path_max_paths != fresh.add_path_max_paths {
        Some((current.add_path_max_paths, fresh.add_path_max_paths))
    } else {
        None
    };
    let ebgp_policy = if current.ebgp_policy != fresh.ebgp_policy {
        Some((current.ebgp_policy.clone(), fresh.ebgp_policy.clone()))
    } else {
        None
    };
    let enforce_first_as = if current.enforce_first_as != fresh.enforce_first_as {
        Some((current.enforce_first_as, fresh.enforce_first_as))
    } else {
        None
    };
    let deterministic_router_id =
        if current.bestpath_compare_routerid != fresh.bestpath_compare_routerid {
            Some((
                current.bestpath_compare_routerid,
                fresh.bestpath_compare_routerid,
            ))
        } else {
            None
        };
    // The best-path selection knobs share the plan shape of the
    // deterministic-router-id pair above: `None` when the knob did
    // not move, the (old, new) pair for the apply phase to replay.
    let always_compare_med = if current.always_compare_med != fresh.always_compare_med {
        Some((current.always_compare_med, fresh.always_compare_med))
    } else {
        None
    };
    let missing_med_as_infinity =
        if current.missing_med_as_infinity != fresh.missing_med_as_infinity {
            Some((
                current.missing_med_as_infinity,
                fresh.missing_med_as_infinity,
            ))
        } else {
            None
        };
    let count_confed_in_path_len =
        if current.count_confed_in_path_len != fresh.count_confed_in_path_len {
            Some((
                current.count_confed_in_path_len,
                fresh.count_confed_in_path_len,
            ))
        } else {
            None
        };
    let prefer_externals = if current.prefer_externals != fresh.prefer_externals {
        Some((current.prefer_externals, fresh.prefer_externals))
    } else {
        None
    };
    let compare_igp_metric = if current.compare_igp_metric != fresh.compare_igp_metric {
        Some((current.compare_igp_metric, fresh.compare_igp_metric))
    } else {
        None
    };
    let prefer_next_hop_self = if current.prefer_next_hop_self != fresh.prefer_next_hop_self {
        Some((current.prefer_next_hop_self, fresh.prefer_next_hop_self))
    } else {
        None
    };
    let graceful_shutdown = if current.graceful_shutdown != fresh.graceful_shutdown {
        Some((current.graceful_shutdown, fresh.graceful_shutdown))
    } else {
        None
    };
    // The safety net re-arms when the block or one of the local
    // addresses it carries moved. The local AS is deliberately NOT in
    // the comparison: a speaker-identity change re-points the
    // installed net's AS in the identity arm of the peer reload -
    // rebuilding it here too would re-report an unchanged block.
    let safety_net = if current.safety != fresh.safety
        || current.local_address != fresh.local_address
        || current.local_address_v6 != fresh.local_address_v6
    {
        match safety_net_of(fresh)? {
            Some(net) => SafetyNetChange::Install(net),
            None => SafetyNetChange::Remove,
        }
    } else {
        SafetyNetChange::Unchanged
    };
    // The RFC 6811 hook follows startup's presence rule on both
    // sides: validation on AND any source of ROA data (the live
    // store, a loader source, or an RTR cache).
    let roa = {
        let armed = |cfg: &DaemonConfig| {
            cfg.roa_validate
                && (!roa_store.is_empty()
                    || !cfg.roa_sources.is_empty()
                    || cfg.rpki.cache.is_some())
        };
        match (armed(current), armed(fresh)) {
            (false, false) | (true, true) => {
                if current.roa_invalid_action == fresh.roa_invalid_action {
                    RoaChange::Unchanged
                } else {
                    // The action moved while validation stays armed:
                    // the hook is replaced with the fresh arm in
                    // place.
                    RoaChange::Install(daemon_policy::build_roa_import_hook(
                        &fresh.roa_invalid_action,
                        roa_store,
                        registry,
                    )?)
                }
            }
            (true, false) => RoaChange::Remove,
            (false, true) => RoaChange::Install(daemon_policy::build_roa_import_hook(
                &fresh.roa_invalid_action,
                roa_store,
                registry,
            )?),
        }
    };
    Ok(PosturePlan {
        add_path_max_paths,
        ebgp_policy,
        enforce_first_as,
        deterministic_router_id,
        always_compare_med,
        missing_med_as_infinity,
        count_confed_in_path_len,
        prefer_externals,
        compare_igp_metric,
        prefer_next_hop_self,
        graceful_shutdown,
        safety_net,
        roa,
        roa_action: fresh.roa_invalid_action.clone(),
    })
}

/// Apply the planned posture replay, reporting one line per knob that
/// moved. The router-wide setters take effect for every computation
/// after this point (future imports, future selections, future
/// Add-Path dumps); the installed best paths re-evaluate as routes
/// change - the same mid-run semantics FRR's `bgp` subcommands hold.
fn apply_global_posture(
    router: &Arc<RwLock<DefaultRouter>>,
    gs_enabled: &Arc<AtomicBool>,
    plan: PosturePlan,
) -> Vec<String> {
    let mut lines = Vec::new();
    let PosturePlan {
        add_path_max_paths,
        ebgp_policy,
        enforce_first_as,
        deterministic_router_id,
        always_compare_med,
        missing_med_as_infinity,
        count_confed_in_path_len,
        prefer_externals,
        compare_igp_metric,
        prefer_next_hop_self,
        graceful_shutdown,
        safety_net,
        roa,
        roa_action,
    } = plan;
    {
        let mut r = router.write().unwrap();
        if let Some((old, new)) = add_path_max_paths {
            r.set_add_path_max_paths(new.max(1) as usize);
            lines.push(format!("reload: add-path max-paths {old} -> {new}"));
        }
        if let Some((old, new)) = ebgp_policy {
            // The RFC 8212 knob derives from the policy string;
            // "accept-all" is the only spelling that turns it off.
            r.set_ebgp_requires_policy(new != "accept-all");
            lines.push(format!("reload: ebgp policy {old} -> {new}"));
        }
        if let Some((old, new)) = enforce_first_as {
            r.set_enforce_first_as(new);
            lines.push(format!("reload: enforce-first-as {old} -> {new}"));
        }
        {
            let mut moved = Vec::new();
            if let Some((old, new)) = deterministic_router_id {
                r.best_path_config_mut().deterministic_router_id = new;
                moved.push(format!("compare-routerid {old} -> {new}"));
            }
            if let Some((old, new)) = always_compare_med {
                r.best_path_config_mut().always_compare_med = new;
                moved.push(format!("always-compare-med {old} -> {new}"));
            }
            if let Some((old, new)) = missing_med_as_infinity {
                r.best_path_config_mut().missing_med_as_infinity = new;
                moved.push(format!("med-missing-as-worst {old} -> {new}"));
            }
            if let Some((old, new)) = count_confed_in_path_len {
                r.best_path_config_mut().count_confed_in_path_len = new;
                moved.push(format!("as-path-confed {old} -> {new}"));
            }
            if let Some((old, new)) = prefer_externals {
                r.best_path_config_mut().prefer_externals = new;
                moved.push(format!("ebgp-over-ibgp {old} -> {new}"));
            }
            if let Some((old, new)) = compare_igp_metric {
                r.best_path_config_mut().compare_igp_metric = new;
                moved.push(format!("igp-metric {old} -> {new}"));
            }
            if let Some((old, new)) = prefer_next_hop_self {
                r.best_path_config_mut().prefer_next_hop_self = new;
                moved.push(format!("next-hop-self {old} -> {new}"));
            }
            if let Some((old, new)) = graceful_shutdown {
                r.best_path_config_mut().graceful_shutdown_least_preferred = new;
                gs_enabled.store(new, Ordering::Relaxed);
                moved.push(format!(
                    "graceful-shutdown {old} -> {new} \
                 (the section 3.1/section 4.1 hooks' flag and the best-path step follow)"
                ));
            }
            if !moved.is_empty() {
                lines.push(format!("reload: bestpath: {}", moved.join(", ")));
            }
        }
        match safety_net {
            SafetyNetChange::Unchanged => {}
            SafetyNetChange::Remove => {
                r.clear_safety_net();
                lines.push(
                    "reload: safety net removed (the fresh config has no safety block)".into(),
                );
            }
            SafetyNetChange::Install(net) => {
                r.set_safety_net(net);
                lines.push("reload: safety net re-armed from the fresh safety block".into());
            }
        }
        match roa {
            RoaChange::Unchanged => {}
            RoaChange::Remove => {
                if let Some(i) = r
                    .hooks_mut()
                    .import
                    .iter()
                    .position(|h| h.name() == daemon_policy::ROA_VALIDATE_HOOK_NAME)
                {
                    r.hooks_mut().import.remove(i);
                    lines.push("reload: roa validation disarmed (hook removed)".into());
                }
            }
            RoaChange::Install(hook) => {
                // Replace in place when a hook holds the slot - the
                // fresh arm keeps the startup position (after the
                // route-map dispatch, before the per-session filter
                // dispatch). First installation lands in that same
                // position: right after the route-map dispatch.
                let chain = r.hooks_mut();
                match chain
                    .import
                    .iter()
                    .position(|h| h.name() == daemon_policy::ROA_VALIDATE_HOOK_NAME)
                {
                    Some(i) => chain.import[i] = hook,
                    None => {
                        let after_dispatch = chain
                            .import
                            .iter()
                            .position(|h| h.name() == "live-route-maps")
                            .map(|i| i + 1)
                            .unwrap_or(0);
                        chain.import.insert(after_dispatch, hook);
                    }
                }
                lines.push(format!(
                    "reload: roa validation armed (invalid action: {roa_action})"
                ));
            }
        }
    }
    lines
}

impl BgpReloadContext {
    /// Plan the router-global posture replay against the fresh
    /// configuration: the knobs startup sets once - the RFC 8212
    /// posture, `enforce-first-as`, the best-path tiebreakers, the
    /// Add-Path cap, the graceful-shutdown flag, the safety net, the
    /// ROA validation hook - diffed against the configuration as
    /// last applied. Pure: a bad safety block or a hook build
    /// failure answers `Err` here, before anything is touched.
    pub(super) fn posture_plan(&self, fresh: &DaemonConfig) -> Result<PosturePlan, String> {
        let current = self.current_config.lock().unwrap().clone();
        let registry = self.runtime.filter_metrics.lock().unwrap().clone();
        plan_global_posture(&current, fresh, &self.roa_store, registry.as_ref())
    }

    /// Apply the planned posture replay and report it: one line per
    /// knob that moved. Infallible by construction - every fallible
    /// step ran in [`Self::posture_plan`].
    pub(super) fn posture_apply(&self, plan: PosturePlan) -> Vec<String> {
        apply_global_posture(&self.router, &self.gs_enabled, plan)
    }

    /// The next never-yet-used collision group. Values are unique for
    /// the process lifetime (see the field doc); a restart or add
    /// takes one per peer.
    fn alloc_collision_group(&self) -> u64 {
        self.next_collision_group.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Stop one peer's connector and live sessions with the RFC 4486
    /// section 4.1 Cease subcode the caller chose, wait for the connector
    /// thread to acknowledge its exit, then remove the router
    /// sessions. The registry is NOT touched - the caller owns the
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
    /// (the FRR `neighbor X shutdown` toggle) quiesces the peer - the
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
        // 2. Graceful slot teardown - queues the Cease NOTIFICATION,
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
                    "reload: peer {}: connector did not confirm its exit in time - \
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
        //    skips this - the session objects stay for the re-arm.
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

    /// Add (or keep) one peer's BFD session - the Add path
    /// (`old` = `None`) and the restart path both come through here.
    ///
    /// The decision table for a peer the registry already carries:
    ///
    /// - the fresh config drops `bfd`: the old session, if any, is
    ///   removed and none is built;
    /// - the fresh config keeps `bfd` and the supervision key
    ///   `(peer_ip, local_ip, mode)` is unchanged: the session
    ///   survives the BGP restart in place - no BFD flap for a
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
    /// registry entry. The spec must be validated (peer AS, auth) -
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
        let bidirectional =
            spec.is_outbound() && (spec.is_inbound() || !cfg.listen_addrs.is_empty());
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
        let live_listeners = self.listeners.lock().unwrap().clone();
        let live_bfd = {
            let bfd = self.bfd.lock().unwrap();
            (bfd.min_tx_ms(), bfd.min_rx_ms(), bfd.detect_multiplier())
        };
        // The speaker identity (local AS + router-id) is one
        // daemon-wide unit: both values ride every OPEN, the local AS
        // also anchors the safety net's AS_PATH loop check. A change
        // is applied as a restart of every peer's sessions - the same
        // unit model FRR's `router bgp <as>` re-configuration follows
        // - not a refusal.
        let as_changed = fresh.local_as != current.local_as;
        let rid_changed = fresh.router_id != current.router_id;
        let identity_changed = as_changed || rid_changed;
        // The listener identity the fresh table arms - the same
        // derivation startup's arming uses (one key set and one GTSM
        // filter for every inbound peer). A heterogeneous inbound key
        // set or hop-count combination refuses the reload here,
        // before anything is applied: the rule startup fails closed
        // over, so a configuration startup refuses cannot enter
        // through a reload either.
        let fresh_auth = listener_auth_of(fresh)?;
        let fresh_gtsm = listener_gtsm_of(fresh)?;
        let fresh_strict = strict_inbound_rule(fresh);
        let fresh_listeners: Vec<ArmedListener> = fresh
            .listen_addrs
            .iter()
            .map(|addr| ArmedListener {
                addr: addr.clone(),
                auth: fresh_auth.clone(),
                gtsm: fresh_gtsm,
                strict: fresh_strict,
                id: usize::MAX,
            })
            .collect();
        let plan = plan_peer_reload(
            &live,
            &current,
            fresh,
            &live_listeners,
            &fresh_listeners,
            live_bfd,
            identity_changed,
        );

        // ---- Validation pass: everything fallible, no mutation. ----
        // A speaker-identity reload parses the fresh router-id here -
        // the apply phase below is infallible by contract, so an
        // invalid id must refuse the whole reload before anything is
        // touched.
        if rid_changed && fresh.router_id.parse::<lr_core::addr::RouterId>().is_err() {
            return Err(format!(
                "router-id '{}' is not a valid id (keeping current config)",
                fresh.router_id
            ));
        }
        // The shared per-peer gates (see
        // `DaemonConfig::validate_peer_startup_gates`): startup, this
        // validation pass and `config check` report the identical
        // messages.
        fresh.validate_peer_startup_gates()?;
        for spec in &fresh.peers {
            build_peer_tcp_auth(fresh, spec)
                .map_err(|e| format!("peer {}: {}", spec.label(), e))?;
            // BFD prerequisites for the peers that will need a *new*
            // session: a first enable, a peer without one, or a
            // restart whose supervision key moved (a `bfd_multihop`
            // flip, a re-pointed local address - the surviving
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
        // Listener-table prerequisites, all fallible, all before any
        // mutation. Every address the plan attaches must resolve (the
        // bind itself is retried in the apply phase). No two fresh
        // addresses may share a kernel bind slot, and no attached
        // address may overlap an address the plan *keeps* serving -
        // the kernel refuses the second bind of either shape, and the
        // reload reports the pair instead of half-applying a table.
        // (An attached address MAY overlap an address the same reload
        // detaches - a wildcard-to-specific move reuses the port; the
        // apply phase closes the old socket first.)
        if !plan.listener.is_empty() {
            // The addresses that keep serving untouched: live entries
            // the plan neither detaches nor re-arms. A re-arm target's
            // own entry is excluded - the same-address detach-then-bind
            // shape is the point of a re-arm, not an overlap.
            let kept: Vec<&str> = live_listeners
                .iter()
                .map(|l| l.addr.as_str())
                .filter(|a| {
                    !plan.listener.detach.iter().any(|d| d == a)
                        && !plan.listener.rearm.iter().any(|d| d == a)
                })
                .collect();
            for addr in plan
                .listener
                .attach
                .iter()
                .chain(plan.listener.rearm.iter())
            {
                let Some(sockaddr) = resolve(addr) else {
                    return Err(format!("cannot resolve {addr}"));
                };
                // Two fresh addresses may not share a kernel bind slot.
                for other in fresh.listen_addrs.iter().filter(|o| *o != addr) {
                    let Some(other_sa) = resolve(other) else {
                        continue;
                    };
                    if listeners_overlap(sockaddr, other_sa) {
                        return Err(format!(
                            "listen addresses {addr} and {other} overlap \
                             (same kernel bind slot)"
                        ));
                    }
                }
                // A fresh address may not share a bind slot with an
                // address the plan keeps serving - except an address
                // the same plan detaches (a wildcard-to-specific move
                // reuses the port; the apply phase closes the old
                // socket first).
                for kept_addr in &kept {
                    let Some(kept_sa) = resolve(kept_addr) else {
                        continue;
                    };
                    if listeners_overlap(sockaddr, kept_sa) {
                        return Err(format!(
                            "listen address {addr} overlaps the serving \
                             {kept_addr}; configure non-overlapping addresses"
                        ));
                    }
                }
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
                // net installed - nothing to re-point.
                let mut r = self.router.write().unwrap();
                if let Some(net) = r.safety_net() {
                    let mut net = net.clone();
                    net.local_as = lr_core::addr::Asn(fresh.local_as);
                    r.set_safety_net(net);
                }
                // The BGP-LS driver derives its AS from `local_as`
                // unless the operator pinned `[bgp_ls] as_number`; the
                // unified block below re-projects every node
                // descriptor with the fresh AS (the per-area caches
                // reset, so the next tick republishes the full NLRI
                // set - correct, since the descriptors all changed).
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
                "reload: speaker identity changed ({}) - every session \
                 restarted with the fresh identity (RFC 4486 section 4.1 Cease/4)",
                identity_report.join(", ")
            ));
        }

        // The `[bgp_ls]` speaker block, unified: any edit to the
        // block - the master toggle, the pinned `as_number`, the
        // BGP-LS ID / Instance-ID, the area list - or a `local_as`
        // move rebuilds the projection driver in place (the decision
        // itself lives in [`bgp_ls_driver_rebuild`]). Previously only
        // the `local_as` branch rebuilt the driver, so enabling the
        // block on a daemon started without it restarted the peers
        // to advertise the family while the slot stayed empty
        // (family negotiated, no NLRI projected), and a disable left
        // a live driver behind.
        if let Some((install, report)) =
            bgp_ls_driver_rebuild(&current.bgp_ls, &fresh.bgp_ls, as_changed)
        {
            let mut slot = self.bgp_ls_slot.lock().unwrap();
            if install {
                *slot = Some(crate::BgplsDriver::new(&fresh.bgp_ls, fresh.local_as));
            } else {
                *slot = None;
            }
            lines.push(report);
        }

        // BFD timer re-point first: every surviving session picks the
        // fresh triple up before any peer churn (RFC 5880 section 6.8.3).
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
        // additions - a peer that moved address leaves the old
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
                "reload: peer {} reconfigured - restarting its sessions \
                 (RFC 4486 section 4.1 Cease/4)",
                entry.label()
            ));
            restarted.push(entry.clone());
        }

        // Registry rewrite: one write lock, one pass - drop removed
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
                                "reload: peer {}: {e} - the peer is DOWN; \
                                 fix the configuration and reload again",
                                spec.label()
                            ));
                        }
                    }
                }
                Err(e) => {
                    lines.push(format!(
                        "reload: peer {}: {e} - the peer is DOWN; fix the \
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
                            lines.push(format!("reload: peer {}: {e} - not added", spec.label()));
                        }
                    }
                }
                Err(e) => {
                    lines.push(format!("reload: peer {}: {e} - not added", spec.label()));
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
                        "reload: peer {} admin-up (shutdown = false) - connector started",
                        spec.label()
                    ));
                }
                _ => {}
            }
            // RFC 8212 section 3 policy-presence changes on a hot update:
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
                // through the fresh filter. A session that can do
                // neither (no refresh capability negotiated, no
                // pre-policy slice retained) keeps its Adj-RIB-In
                // under the old policy - named in the report rather
                // than silently absorbed.
                let mut reconfigured = 0;
                let mut refreshed = 0;
                let mut stuck = 0;
                {
                    let mut r = self.router.write().unwrap();
                    let registry = self.registry.read().unwrap();
                    for entry in registry.iter() {
                        let soft = entry.spec.soft_reconfig_inbound.unwrap_or(false);
                        let mut session_reapplied = false;
                        for hh in [Some(entry.handle), entry.handle_in].into_iter().flatten() {
                            if soft {
                                if r.soft_reconfig_inbound(hh).is_ok_and(|n| n > 0) {
                                    reconfigured += 1;
                                    session_reapplied = true;
                                }
                            } else {
                                // RFC 2918 refresh, one request per
                                // family the session carries: a
                                // dual-stack peer needs both, and the
                                // requests must not short-circuit -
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
                                    session_reapplied = true;
                                }
                            }
                        }
                        if !soft && !session_reapplied {
                            // Only the no-soft path can be genuinely
                            // stuck: with soft reconfiguration the
                            // re-import runs unconditionally, so a zero
                            // count means an empty Adj-RIB-In (nothing
                            // to re-apply - the fresh policy governs
                            // everything the peer sends next).
                            stuck += 1;
                        }
                    }
                }
                // Re-apply the egress policy too, FRR `clear soft out`
                // semantics: re-derive each online session's
                // Adj-RIB-Out from the Loc-RIB through the fresh
                // export pipeline - the prior advertisements a
                // tightened policy no longer permits are withdrawn,
                // and locally originated routes (which never sat in an
                // Adj-RIB-In, so the inbound pass above cannot reach
                // them) follow the fresh policy immediately instead of
                // riding whatever the next unrelated Loc-RIB change
                // re-runs. Needs no negotiation with the peer - the
                // sender owns its Adj-RIB-Out.
                let mut re_exported = 0;
                {
                    let mut r = self.router.write().unwrap();
                    let registry = self.registry.read().unwrap();
                    for entry in registry.iter() {
                        for hh in [Some(entry.handle), entry.handle_in].into_iter().flatten() {
                            if r.soft_reconfig_outbound(hh).is_ok_and(|n| n > 0) {
                                re_exported += 1;
                            }
                        }
                    }
                }
                lines.push(format!(
                    "reload: policy recompiled ({} session(s) soft-reconfigured, \
                     {} route-refreshed, {} re-exported)",
                    reconfigured, refreshed, re_exported
                ));
                if stuck > 0 {
                    lines.push(format!(
                        "reload: {stuck} session(s) could not re-apply the inbound policy - \
                         no RFC 2918 route-refresh negotiated and soft-reconfig-inbound not \
                         enabled; their Adj-RIB-In follows the old policy until the peer \
                         re-advertises or the session restarts"
                    ));
                }
            }
        }

        // RFC 4271 section 9.2.1.1 MRAI: the interval applies in place - it is
        // a per-session timer, not negotiated state, so neither a
        // per-peer edit (classified HotUpdate above) nor a global-only
        // edit (classified Keep; the shape comparison normalizes the
        // interval away) may bounce the session. Every surviving peer
        // whose freshly resolved interval differs from what its live
        // spec resolved to is re-timed here; restarted and added peers
        // resolved theirs at add_session. FRR's
        // `neighbor X advertisement-interval` also takes effect
        // without a reset.
        {
            let moves: Vec<(String, u64, u64)> = live
                .iter()
                .filter_map(|old| {
                    let fresh_spec = fresh
                        .peers
                        .iter()
                        .find(|p| peer_identity(p) == peer_identity(&old.spec))?;
                    let new_ms = crate::daemon_bgp::effective_mrai_ms(fresh, fresh_spec);
                    let old_ms = crate::daemon_bgp::effective_mrai_ms(&current, &old.spec);
                    (new_ms != old_ms).then(|| (old.label().to_string(), old_ms, new_ms))
                })
                .collect();
            if !moves.is_empty() {
                let mut r = self.router.write().unwrap();
                let registry = self.registry.read().unwrap();
                for entry in registry.iter() {
                    // Sessions surviving this reload keep their handles;
                    // restarted peers built fresh sessions (fresh
                    // interval included), so only identity matches with
                    // the pre-reload snapshot are re-timed.
                    if !live
                        .iter()
                        .any(|old| peer_identity(&old.spec) == peer_identity(&entry.spec))
                    {
                        continue;
                    }
                    let Some(fresh_spec) = fresh
                        .peers
                        .iter()
                        .find(|p| peer_identity(p) == peer_identity(&entry.spec))
                    else {
                        continue;
                    };
                    let new_ms = crate::daemon_bgp::effective_mrai_ms(fresh, fresh_spec);
                    for hh in [Some(entry.handle), entry.handle_in].into_iter().flatten() {
                        let _ = r.set_mrai(hh, new_ms);
                    }
                }
                for (label, old_ms, new_ms) in moves {
                    lines.push(format!(
                        "reload: peer {label}: mrai {old_ms} ms -> {new_ms} ms (applied \
                         in place)"
                    ));
                }
            }
        }

        // RFC 8326 section 3.1 exemptions: recompute against the post-diff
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

        // Observability: session identity follows the handles - the
        // configured name, the direction inside the pair, and the pair
        // key (the outbound handle) that the neighbour views merge on.
        {
            let registry = self.registry.read().unwrap();
            let idents: HashMap<u64, crate::show::SessionIdent> = registry
                .iter()
                .flat_map(|e| {
                    use crate::show::{SessionDirection, SessionIdent};
                    let inbound_only = !e.spec.is_outbound();
                    let mut pairs = vec![(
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
                    )];
                    if let Some(h2) = e.handle_in {
                        pairs.push((
                            h2.0,
                            SessionIdent {
                                name: e.spec.label().to_string(),
                                direction: SessionDirection::Inbound,
                                pair: e.handle.0,
                            },
                        ));
                    }
                    pairs
                })
                .collect();
            *self.session_idents.lock().unwrap() = idents;
        }

        // Listener table swap (added addresses, re-armed identities,
        // removed addresses): every fresh socket is built and armed
        // before the old one it replaces is touched wherever possible,
        // so an added address never opens a window without a listener.
        // A same-address re-arm needs the old socket closed first; a
        // failure in that window restores the recorded identity
        // instead of leaving that address deaf.
        if !plan.listener.is_empty() {
            lines.extend(self.apply_listener_plan(&plan.listener, fresh));
        }

        Ok(lines)
    }

    /// Apply the listener plan: attach the added addresses, re-arm
    /// the identity-changed ones, detach the removed ones - in that
    /// order, so the removals only release their ports after every
    /// fresh socket that can exist is serving. Each step reports its
    /// own outcome; a failed step never stops the others (the same
    /// per-unit reporting the peer table gets), and a failed step
    /// restores what it touched so the daemon keeps serving the
    /// previous table wherever it can.
    fn apply_listener_plan(&self, plan: &ListenerPlan, fresh: &DaemonConfig) -> Vec<String> {
        let mut lines = Vec::new();
        // The addresses the plan removes, for the attach path's
        // overlap exception: a fresh address may share a kernel bind
        // slot with one of them (a wildcard-to-specific move reuses
        // the port), and that old socket must close before the fresh
        // bind can succeed.
        let detaching: Vec<String> = plan.detach.clone();
        let mut failures = 0usize;
        for addr in &plan.attach {
            match self.add_listener(addr, fresh, &detaching) {
                Ok(()) => lines.push(format!("reload: listener added on {addr}")),
                Err(e) => {
                    failures += 1;
                    lines.push(format!("reload: listener add on {addr} failed ({e})"));
                }
            }
        }
        for addr in &plan.rearm {
            match self.rearm_listener(addr, fresh) {
                Ok(()) => lines.push(format!("reload: listener replaced on {addr} (re-armed)")),
                Err(e) => {
                    failures += 1;
                    lines.push(format!("reload: listener replacement failed ({e})"));
                }
            }
        }
        // The removals only run once at least one address the fresh
        // table wants is actually serving: a reload whose every add
        // and re-arm failed but whose removals ran anyway would leave
        // the daemon deaf - exactly the failed-replacement shape the
        // single-listener reload never allowed. When no fresh address
        // serves but the fresh table still wants listeners, the old
        // table keeps serving and the report says why (the add and
        // re-arm lines above already named every failure).
        let fresh_serves = {
            let armed = self.listeners.lock().unwrap();
            fresh.listen_addrs.is_empty()
                || fresh
                    .listen_addrs
                    .iter()
                    .any(|a| armed.iter().any(|e| e.addr == *a))
        };
        if !fresh_serves && !plan.detach.is_empty() {
            lines.push(
                "reload: listener removals skipped - no fresh listener serves; \
                 the previous table keeps serving"
                    .into(),
            );
            return lines;
        }
        for addr in &plan.detach {
            match self.remove_listener(addr) {
                Ok(()) => lines.push(format!("reload: listener removed ({addr})")),
                Err(e) => {
                    failures += 1;
                    lines.push(format!("reload: listener removal failed ({e})"));
                }
            }
        }
        if plan.attach.is_empty()
            && plan.rearm.is_empty()
            && plan.detach.is_empty()
            && self.listeners.lock().unwrap().is_empty()
        {
            // The fresh config dropped every --listen: the table is
            // empty and the report says why, the same voice the
            // single-listener reload used.
            lines.push("reload: listener removed (no --listen in the fresh config)".into());
        }
        let _ = failures;
        lines
    }

    /// Bind and attach one *added* listen address: the fresh socket
    /// is built and armed while every serving listener keeps serving,
    /// so the added address never opens a window without a listener.
    /// When the fresh port cannot be bound nothing is touched: the
    /// reload reports the error and the serving table is unchanged.
    ///
    /// The one shape that cannot bind while the old socket still
    /// holds the port is an address whose kernel bind slot overlaps a
    /// listener the same plan removes (a wildcard-to-specific move
    /// reusing the port): `detaching` carries those addresses, and
    /// the overlapping old sockets close before the retry - a failure
    /// after that restores them, so a failed add leaves the previous
    /// table serving. A conflict no detaching listener explains (a
    /// foreign process holding the port, an address that is not
    /// local) is reported without touching anything.
    fn add_listener(
        &self,
        addr: &str,
        fresh: &DaemonConfig,
        detaching: &[String],
    ) -> Result<(), String> {
        let sockaddr = resolve(addr).ok_or_else(|| format!("cannot resolve {addr}"))?;
        match self.bind_armed_listener(sockaddr, fresh) {
            Ok((l, auth, gtsm)) => {
                self.attach_listener_on(l, addr, auth, gtsm, strict_inbound_rule(fresh))
            }
            Err(ListenerBuildError::Conflict(e)) => {
                // Only a conflict one of the plan's own removals can
                // cure: the fresh sockaddr overlaps a detaching
                // listener's address (the same port, one of the two
                // wildcard). Detach exactly those sockets - the
                // detach deregisters and closes the socket, releasing
                // the bind slot - then retry. A failure from here on
                // restores each closed listener from its recorded
                // identity.
                let overlapping: Vec<ArmedListener> = self
                    .listeners
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|l| {
                        detaching.contains(&l.addr)
                            && resolve(&l.addr)
                                .is_some_and(|prev_sa| listeners_overlap(prev_sa, sockaddr))
                    })
                    .cloned()
                    .collect();
                if overlapping.is_empty() {
                    return Err(e);
                }
                let mut closed: Vec<ArmedListener> = Vec::new();
                let mut detach_err: Option<String> = None;
                for old in overlapping {
                    match self.take_armed(&old.addr) {
                        Ok(taken) => {
                            if let Err(err) = self.reactor.detach_listener(taken.id) {
                                // The socket could not be detached -
                                // put the identity back untouched.
                                self.listeners.lock().unwrap().push(taken);
                                detach_err = Some(format!("detach {}: {err}", old.addr));
                                break;
                            }
                            closed.push(taken);
                        }
                        Err(err) => {
                            detach_err = Some(format!(
                                "the serving listener on {} is gone ({})",
                                old.addr, err
                            ));
                            break;
                        }
                    }
                }
                if let Some(err) = detach_err {
                    self.restore_detached(&closed);
                    return Err(err);
                }
                match self.bind_armed_listener(sockaddr, fresh) {
                    Ok((l, auth, gtsm)) => {
                        match self.attach_listener_on(
                            l,
                            addr,
                            auth,
                            gtsm,
                            strict_inbound_rule(fresh),
                        ) {
                            Ok(()) => Ok(()),
                            Err(err) => {
                                self.restore_detached(&closed);
                                Err(err)
                            }
                        }
                    }
                    Err(err) => {
                        self.restore_detached(&closed);
                        Err(err.to_string())
                    }
                }
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Re-arm one *kept* listen address whose armed identity changed:
    /// the old socket must close before the fresh one can bind the
    /// same address, so the close is first and a failure from there
    /// on restores the recorded identity - so a failed re-arm leaves
    /// exactly the listener that served before it, and only a failed
    /// restore leaves the address deaf (the error says so).
    fn rearm_listener(&self, addr: &str, fresh: &DaemonConfig) -> Result<(), String> {
        let sockaddr = resolve(addr).ok_or_else(|| format!("cannot resolve {addr}"))?;
        let old = self
            .take_armed(addr)
            .map_err(|e| format!("the serving listener on {addr} is gone ({e})"))?;
        self.reactor
            .detach_listener(old.id)
            .map_err(|e| format!("detach {addr}: {e}"))?;
        match self.bind_armed_listener(sockaddr, fresh) {
            Ok((l, auth, gtsm)) => self
                .attach_listener_on(l, addr, auth, gtsm, strict_inbound_rule(fresh))
                .map_err(|e| {
                    if self.restore_listener(&old) {
                        format!("{e} - the previous listener was restored on {addr}")
                    } else {
                        format!(
                            "{e} - the address {addr} has no listener now; inbound \
                         connections are refused until a reload binds one"
                        )
                    }
                }),
            Err(e) => {
                if self.restore_listener(&old) {
                    Err(format!(
                        "{e} - the previous listener was restored on {addr}"
                    ))
                } else {
                    Err(format!(
                        "{e} - the address {addr} has no listener now; inbound \
                         connections are refused until a reload binds one"
                    ))
                }
            }
        }
    }

    /// Detach one *removed* listen address: the socket is
    /// deregistered, the port released, the armed identity dropped
    /// from the table. The other listeners keep serving untouched.
    /// An address with no table entry confirms - the removal may
    /// already have happened (the add path's overlap exception
    /// detaches a removed wildcard early to free the bind slot), and
    /// the caller wants the port released, which it is.
    fn remove_listener(&self, addr: &str) -> Result<(), String> {
        let Ok(old) = self.take_armed(addr) else {
            return Ok(());
        };
        self.reactor
            .detach_listener(old.id)
            .map_err(|e| format!("detach {addr}: {e}"))
    }

    /// Take one armed identity out of the table (the socket keeps
    /// serving - the caller detaches it, or restores the entry on a
    /// failure).
    fn take_armed(&self, addr: &str) -> Result<ArmedListener, String> {
        let mut listeners = self.listeners.lock().unwrap();
        let index = listeners
            .iter()
            .position(|l| l.addr == addr)
            .ok_or_else(|| "no listener serves it".to_string())?;
        Ok(listeners.remove(index))
    }

    /// Restore the listeners a failed step closed early: each is
    /// re-bound and re-attached from its recorded identity. Best
    /// effort - when one fails, its address stays deaf and the caller
    /// has already reported the failure.
    fn restore_detached(&self, closed: &[ArmedListener]) {
        for old in closed {
            self.restore_listener(old);
        }
    }

    /// Re-bind and re-attach the listener that served before a
    /// failed replacement: its recorded identity - the address, the
    /// auth set and the GTSM filter the socket was armed with -
    /// exactly as it served before, so a failed reload leaves the
    /// previous listener serving rather than a mix of the old address
    /// and the fresh filters. Best effort - when this fails too, the
    /// caller reports the address as deaf (there is nothing left to
    /// serve on).
    fn restore_listener(&self, old: &ArmedListener) -> bool {
        let Some(sockaddr) = resolve(&old.addr) else {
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
            return match self.attach_listener_on(
                l,
                &old.addr.clone(),
                old.auth.clone(),
                old.gtsm,
                old.strict,
            ) {
                Ok(()) => true,
                Err(e) => {
                    log_error!(
                        crate::Component::Bgp,
                        "listener restore on {} failed: {e}",
                        old.addr
                    );
                    false
                }
            };
        }
        false
    }

    /// Bind and arm one listener: the bounded bind retry (a racing
    /// process can hold the port), the fresh auth set and the GTSM
    /// filter - both derived from the fresh configuration exactly as
    /// the reload plan derived them, so the socket is armed with the
    /// identity the plan compared. Every fallible step of a listener
    /// replacement happens here, before the old listener is touched.
    /// The error carries whether the bind failed on a port conflict -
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
        // - and exactly like the plan that decided this replacement:
        // both derive from the fresh peer specs, so what gets armed
        // is what the plan diffed against the recorded identity.
        let inbound_auth = listener_auth_of(fresh)
            .map_err(|e| ListenerBuildError::Other(format!("session auth arming: {e}")))?;
        lr_osroute::tcp_auth::arm_listener(&l, &inbound_auth)
            .map_err(|e| ListenerBuildError::Other(format!("session auth arming: {e}")))?;
        let inbound_gtsm = listener_gtsm_of(fresh)
            .map_err(|e| ListenerBuildError::Other(format!("GTSM arming: {e}")))?;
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
    /// record it as a serving listener - the address, the auth set
    /// and the GTSM filter it was armed with, plus the reactor slot
    /// id the confirmed attach returned, as one value, so the next
    /// reload's diff sees exactly what this one armed (and a failure
    /// restores exactly what served before). The attach is confirmed:
    /// by the time this returns the reactor serves the fresh socket,
    /// or the caller hears the failure and the recorded identity
    /// never moved. Any stale entry for the same address (a re-arm
    /// whose detach failed) is replaced, keeping one entry per
    /// serving address.
    fn attach_listener_on(
        &self,
        l: StdTcpListener,
        addr: &str,
        armed_auth: TcpAuth,
        armed_gtsm: Gtsm,
        armed_strict: bool,
    ) -> Result<(), String> {
        // The gate's strictness is armed from the configuration this
        // attach applies - the same generation the auth set and GTSM
        // filter were derived from - so a reload that reshapes the
        // peer set re-arms the listener with the fresh strictness
        // (the plan fires the re-arm; see `ArmedListener::strict`).
        // A restore passes the recorded strictness, so a failed
        // reload leaves the previous gate serving, not the fresh
        // one the reload never finished applying.
        let gate = build_inbound_gate(
            Arc::clone(&self.registry),
            armed_strict,
            Arc::clone(&self.live_sessions),
        );
        let id = self.reactor.attach_listener(l, gate)?;
        let mut listeners = self.listeners.lock().unwrap();
        listeners.retain(|e| e.addr != addr);
        listeners.push(ArmedListener {
            addr: addr.to_string(),
            auth: armed_auth,
            gtsm: armed_gtsm,
            strict: armed_strict,
            id,
        });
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
/// missing - no resolvable peer address, no local address of the
/// peer's family - the same prerequisites [`BgpReloadContext::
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
/// Startup's multi-address validation and the reload's overlap
/// checks both run on this predicate.
pub(super) fn listeners_overlap(a: std::net::SocketAddr, b: std::net::SocketAddr) -> bool {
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
/// between the running config and the fresh one - the trigger for
/// recompiling and soft-reconfiguring.
///
/// The peers table counts through its policy bindings alone: the
/// per-peer `import`/`export` route-maps and `import_filter`/
/// `export_filter` names are what [`daemon_policy::build_live_policy_state`]
/// binds onto each session. A purely mechanical peer edit - a rename,
/// a `shutdown` flip, a hold-time change, an added or removed peer -
/// changes none of those bindings (an added peer's session establishes
/// under the fresh policy on its own; a removed peer's sessions are
/// torn down by the plan), so answering `true` over the whole-table
/// comparison made every such edit re-import or route-refresh every
/// surviving peer's full Adj-RIB-In for nothing, and the report's
/// "policy recompiled" line pointed the operator at a policy edit that
/// never happened. Both sides of the comparison are post-`finalize`
/// configs, so template `extends` chains have already folded into the
/// compared fields. The field split mirrors [`classify_peer_change`],
/// which treats exactly these four keys as the in-place policy
/// surface.
fn policy_config_changed(current: &DaemonConfig, fresh: &DaemonConfig) -> bool {
    current.route_maps != fresh.route_maps
        || current.prefix_lists != fresh.prefix_lists
        || current.as_path_lists != fresh.as_path_lists
        || current.community_lists != fresh.community_lists
        || current.filters != fresh.filters
        || current.filter_functions != fresh.filter_functions
        || peer_policy_bindings(&current.peers) != peer_policy_bindings(&fresh.peers)
}

/// Name the `[bgp_ls]` fields that moved between the running block
/// and the fresh one, for the projection-driver rebuild's report
/// line. The empty string (no field moved) only appears when the
/// caller rebuilds on a `local_as` move alone - the driver derives
/// its AS from `local_as` unless the block pins one.
fn bgp_ls_change_report(
    current: &crate::daemon_config::BgpLsSpec,
    fresh: &crate::daemon_config::BgpLsSpec,
) -> String {
    let mut moved = Vec::new();
    if current.enabled != fresh.enabled {
        moved.push("enabled".to_string());
    }
    if current.as_number != fresh.as_number {
        moved.push(format!(
            "as-number {} -> {}",
            current.as_number, fresh.as_number
        ));
    }
    if current.bgp_ls_id != fresh.bgp_ls_id {
        moved.push(format!("id {} -> {}", current.bgp_ls_id, fresh.bgp_ls_id));
    }
    if current.bgp_ls_instance_id != fresh.bgp_ls_instance_id {
        moved.push(format!(
            "instance-id {} -> {}",
            current.bgp_ls_instance_id, fresh.bgp_ls_instance_id
        ));
    }
    if current.areas != fresh.areas {
        moved.push(format!(
            "areas [{}] -> [{}]",
            current
                .areas
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(" "),
            fresh
                .areas
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    moved.join(", ")
}

/// What a reload does with the ticker's BGP-LS projection-driver
/// slot: `None` keeps the slot as it is; the pair answers install
/// (`true`, with the report line) or remove (`false`). Any edit to
/// the `[bgp_ls]` block - the master toggle, the pinned `as_number`,
/// the BGP-LS ID / Instance-ID, the area list - or a `local_as` move
/// rebuilds the driver (the per-area caches reset with a fresh
/// driver, so the next ticker pass republishes the full NLRI set);
/// a disable empties the slot so the ticker stops projecting onto
/// sessions that no longer advertise the family. A `local_as` move
/// alone still rebuilds an enabled driver: the driver derives its
/// AS from `local_as` unless the block pins one.
fn bgp_ls_driver_rebuild(
    current: &crate::daemon_config::BgpLsSpec,
    fresh: &crate::daemon_config::BgpLsSpec,
    as_changed: bool,
) -> Option<(bool, String)> {
    let changed = current != fresh;
    if !changed && !as_changed {
        return None;
    }
    if fresh.enabled {
        let moved = bgp_ls_change_report(current, fresh);
        let what = if moved.is_empty() {
            "as-number follows local-as".to_string()
        } else {
            format!("speaker block changed ({moved})")
        };
        Some((
            true,
            format!(
                "reload: bgp-ls {what} - projection driver rebuilt; \
                 the NLRI set republishes on the next tick"
            ),
        ))
    } else if current.enabled {
        Some((
            false,
            "reload: bgp-ls disabled - projection driver removed; \
             the family leaves the sessions at their next restart"
                .to_string(),
        ))
    } else {
        // Both sides disabled: nothing ever held the slot, and no
        // enabled driver follows the AS move.
        None
    }
}

/// The per-session policy bindings of a peers table, in file order:
/// for each peer the route-map and filter names its import and export
/// hooks resolve against. Everything else in a [`PeerSpec`] - timers,
/// transport, capability knobs, labels, admin state - reaches the
/// session through the peer plan, not through the policy re-apply.
type PeerBindings<'a> = (
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
    Option<&'a str>,
);

fn peer_policy_bindings(peers: &[PeerSpec]) -> Vec<PeerBindings<'_>> {
    peers
        .iter()
        .map(|p| {
            (
                p.import.as_deref(),
                p.export.as_deref(),
                p.import_filter.as_deref(),
                p.export_filter.as_deref(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon_policy::RouteMapSpec;
    use lr_router::SessionHandle;

    /// A config with one peer whose import/export policy bindings are
    /// spelled - the shape `policy_config_changed` discriminates on.
    fn config_with_policy(import: Option<&str>, export_filter: Option<&str>) -> DaemonConfig {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.peers.push(PeerSpec {
            remote: Some("192.0.2.2:179".to_string()),
            import: import.map(str::to_string),
            export_filter: export_filter.map(str::to_string),
            ..PeerSpec::default()
        });
        cfg
    }

    #[test]
    fn mechanical_peer_edits_do_not_rearm_the_policy() {
        // A rename, a `shutdown` flip and a hold-time change leave the
        // policy bindings untouched - none of them may trigger the
        // soft re-configure / RFC 2918 full-table re-request the gate
        // drives.
        let mut current = config_with_policy(Some("RM-IN"), Some("f-out"));
        current.peers[0].name = Some("edge-1".to_string());
        current.peers[0].hold_time = Some(90);
        let mut fresh = config_with_policy(Some("RM-IN"), Some("f-out"));
        fresh.peers[0].name = Some("edge-1-renamed".to_string());
        fresh.peers[0].shutdown = Some(true);
        fresh.peers[0].hold_time = Some(180);
        assert!(!policy_config_changed(&current, &fresh));
    }

    #[test]
    fn a_peer_policy_binding_change_rearms_the_policy() {
        let current = config_with_policy(Some("RM-IN"), None);
        let fresh = config_with_policy(Some("RM-IN-NEW"), None);
        assert!(policy_config_changed(&current, &fresh));
        let current = config_with_policy(None, None);
        let fresh = config_with_policy(None, Some("f-out"));
        assert!(policy_config_changed(&current, &fresh));
    }

    #[test]
    fn a_route_map_edit_alone_rearms_the_policy() {
        let mut current = DaemonConfig::with_defaults();
        let mut fresh = DaemonConfig::with_defaults();
        current.route_maps.push(RouteMapSpec {
            name: "RM-IN".to_string(),
            ..Default::default()
        });
        fresh.route_maps.push(RouteMapSpec {
            name: "RM-IN".to_string(),
            permit: Some(true),
            ..Default::default()
        });
        assert!(policy_config_changed(&current, &fresh));
    }

    /// The posture replay's plain knobs: the plan diffs them against
    /// the configuration as last applied, the apply sets them on the
    /// live router, and a steady-state SIGHUP reports nothing.
    #[test]
    fn posture_replays_the_router_global_knobs() {
        let mut current = DaemonConfig::with_defaults();
        current.enforce_first_as = false;
        current.bestpath_compare_routerid = true;
        current.graceful_shutdown = true;
        current.add_path_max_paths = 6;
        current.ebgp_policy = "rfc8212".to_string();
        current.always_compare_med = false;
        current.missing_med_as_infinity = false;
        current.count_confed_in_path_len = false;
        current.prefer_externals = true;
        current.compare_igp_metric = true;
        current.prefer_next_hop_self = true;
        let mut fresh = current.clone();
        fresh.enforce_first_as = true;
        fresh.bestpath_compare_routerid = false;
        fresh.graceful_shutdown = false;
        fresh.add_path_max_paths = 4;
        fresh.ebgp_policy = "accept-all".to_string();
        fresh.always_compare_med = true;
        fresh.missing_med_as_infinity = true;
        fresh.count_confed_in_path_len = true;
        fresh.prefer_externals = false;
        fresh.compare_igp_metric = false;
        fresh.prefer_next_hop_self = false;
        let roa_store = Arc::new(lr_bgp::RoaStore::new());
        let plan = plan_global_posture(&current, &fresh, &roa_store, None).expect("plan");
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let gs_enabled = Arc::new(AtomicBool::new(true));
        let lines = apply_global_posture(&router, &gs_enabled, plan);
        let joined = lines.join("\n");
        assert!(
            joined.contains("enforce-first-as false -> true"),
            "{joined}"
        );
        assert!(
            joined.contains("compare-routerid true -> false"),
            "{joined}"
        );
        assert!(
            joined.contains("graceful-shutdown true -> false"),
            "{joined}"
        );
        assert!(joined.contains("add-path max-paths 6 -> 4"), "{joined}");
        assert!(
            joined.contains("ebgp policy rfc8212 -> accept-all"),
            "{joined}"
        );
        assert!(
            joined.contains("always-compare-med false -> true"),
            "{joined}"
        );
        assert!(
            joined.contains("med-missing-as-worst false -> true"),
            "{joined}"
        );
        assert!(joined.contains("as-path-confed false -> true"), "{joined}");
        assert!(joined.contains("ebgp-over-ibgp true -> false"), "{joined}");
        assert!(joined.contains("igp-metric true -> false"), "{joined}");
        assert!(joined.contains("next-hop-self true -> false"), "{joined}");
        let r = router.read().unwrap();
        assert!(r.enforce_first_as());
        assert!(!r.best_path_config().deterministic_router_id);
        assert!(!r.best_path_config().graceful_shutdown_least_preferred);
        assert!(r.best_path_config().always_compare_med);
        assert!(r.best_path_config().missing_med_as_infinity);
        assert!(r.best_path_config().count_confed_in_path_len);
        assert!(!r.best_path_config().prefer_externals);
        assert!(!r.best_path_config().compare_igp_metric);
        assert!(!r.best_path_config().prefer_next_hop_self);
        assert_eq!(r.add_path_max_paths(), 4);
        drop(r);
        assert!(!gs_enabled.load(Ordering::Relaxed));
        // A steady-state reload over an unchanged posture plans nothing
        // and reports nothing.
        let plan = plan_global_posture(&fresh, &fresh, &roa_store, None).expect("plan");
        assert!(apply_global_posture(&router, &gs_enabled, plan).is_empty());
    }

    /// The safety net re-arms from the fresh block, and a fresh
    /// config without one removes the installed net.
    #[test]
    fn posture_rearms_or_removes_the_safety_net() {
        let mut current = DaemonConfig::with_defaults();
        current.safety.reject_as_loop = Some(true);
        current.safety.max_as_path_length = Some(40);
        let fresh_with_edits = {
            let mut fresh = current.clone();
            fresh.safety.max_as_path_length = Some(60);
            fresh
        };
        let roa_store = Arc::new(lr_bgp::RoaStore::new());
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let gs_enabled = Arc::new(AtomicBool::new(true));
        // Startup installs the current net; the re-arm replaces it.
        router
            .write()
            .unwrap()
            .set_safety_net(safety_net_of(&current).expect("net").expect("installed"));
        let plan =
            plan_global_posture(&current, &fresh_with_edits, &roa_store, None).expect("plan");
        let lines = apply_global_posture(&router, &gs_enabled, plan);
        let joined = lines.join("\n");
        assert!(joined.contains("safety net re-armed"), "{joined}");
        // The fresh block's finalised form governs the installed net.
        assert_eq!(
            router
                .read()
                .unwrap()
                .safety_net()
                .unwrap()
                .cfg
                .max_as_path_length,
            60
        );
        // A fresh config with an empty block removes it.
        let plan = plan_global_posture(
            &fresh_with_edits,
            &DaemonConfig::with_defaults(),
            &roa_store,
            None,
        )
        .expect("plan");
        let lines = apply_global_posture(&router, &gs_enabled, plan);
        assert!(lines.join("\n").contains("safety net removed"));
        assert!(router.read().unwrap().safety_net().is_none());
    }

    /// A bad exception list in the fresh safety block refuses the
    /// whole plan before anything is touched.
    #[test]
    fn posture_refuses_a_bad_safety_block() {
        let mut fresh = DaemonConfig::with_defaults();
        fresh.safety.as_loop_exceptions = vec!["not-an-as".to_string()];
        let current = DaemonConfig::with_defaults();
        let roa_store = Arc::new(lr_bgp::RoaStore::new());
        let err = match plan_global_posture(&current, &fresh, &roa_store, None) {
            Err(e) => e,
            Ok(_) => panic!("a bad exception list must refuse the plan"),
        };
        assert!(err.contains("as_loop_exceptions"), "{err}");
    }

    /// The RFC 6811 hook follows the validation knob and the data
    /// presence: armed validation installs the hook behind the
    /// route-map dispatch, a turning-off removes it, and an action
    /// change replaces the hook in place - the chain position the
    /// startup installs it at.
    #[test]
    fn posture_arms_disarms_and_replaces_the_roa_hook() {
        // An RTR cache names a source of ROA data on both sides, so
        // presence follows the knob alone.
        let roa_store = Arc::new(lr_bgp::RoaStore::new());
        let mut current = DaemonConfig::with_defaults();
        current.roa_validate = false;
        current.roa_invalid_action = "reject".to_string();
        current.rpki.cache = Some("192.0.2.1:8323".to_string());
        let mut fresh = current.clone();
        fresh.roa_validate = true;
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let gs_enabled = Arc::new(AtomicBool::new(true));
        // The startup chain shape: the route-map dispatch first.
        let state = crate::daemon_policy::build_live_policy_state(
            &DaemonConfig::with_defaults(),
            None,
            None,
            |_| None,
        )
        .expect("policy state");
        let shared: crate::daemon_policy::SharedPolicyState =
            Arc::new(RwLock::new(Arc::new(state)));
        router.write().unwrap().hooks_mut().import.push(Box::new(
            crate::daemon_policy::LiveRouteMapDispatch::new(shared),
        ));
        // on: the hook installs behind the dispatch.
        let plan = plan_global_posture(&current, &fresh, &roa_store, None).expect("plan");
        let lines = apply_global_posture(&router, &gs_enabled, plan);
        assert!(lines.join("\n").contains("roa validation armed"));
        let chain: Vec<String> = router
            .read()
            .unwrap()
            .hooks()
            .import
            .iter()
            .map(|h| h.name().to_string())
            .collect();
        assert_eq!(
            chain,
            vec!["live-route-maps".to_string(), "__roa_validate".to_string()],
            "the hook sits behind the route-map dispatch"
        );
        // The action moves while armed: replacement in place.
        let mut action_moved = fresh.clone();
        action_moved.roa_invalid_action = "warn".to_string();
        let plan = plan_global_posture(&fresh, &action_moved, &roa_store, None).expect("plan");
        let lines = apply_global_posture(&router, &gs_enabled, plan);
        assert!(lines.join("\n").contains("roa validation armed"));
        let chain: Vec<String> = router
            .read()
            .unwrap()
            .hooks()
            .import
            .iter()
            .map(|h| h.name().to_string())
            .collect();
        assert_eq!(
            chain,
            vec!["live-route-maps".to_string(), "__roa_validate".to_string()],
            "the replacement keeps the position"
        );
        // off: the hook comes off.
        let plan = plan_global_posture(&action_moved, &current, &roa_store, None).expect("plan");
        apply_global_posture(&router, &gs_enabled, plan);
        assert!(
            router
                .read()
                .unwrap()
                .hooks()
                .import
                .iter()
                .all(|h| h.name() != daemon_policy::ROA_VALIDATE_HOOK_NAME),
            "the validation hook left the chain"
        );
    }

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

    /// The serving table for the plan tests: one entry per address
    /// (`None` is the empty table - no listener at all).
    fn armed(addrs: &[&str], auth: TcpAuth, gtsm: Gtsm, strict: bool) -> Vec<ArmedListener> {
        addrs
            .iter()
            .map(|addr| ArmedListener {
                addr: (*addr).to_string(),
                auth: auth.clone(),
                gtsm,
                strict,
                id: usize::MAX,
            })
            .collect()
    }

    /// The fresh table's listener identities: one entry per fresh
    /// listen address, all sharing the armed auth set, the GTSM
    /// filter and the gate strictness (the table-wide derivation the
    /// reload builds).
    fn fresh_listeners(fresh: &DaemonConfig, auth: TcpAuth, gtsm: Gtsm) -> Vec<ArmedListener> {
        let strict = strict_inbound_rule(fresh);
        fresh
            .listen_addrs
            .iter()
            .map(|addr| ArmedListener {
                addr: addr.clone(),
                auth: auth.clone(),
                gtsm,
                strict,
                id: usize::MAX,
            })
            .collect()
    }

    #[test]
    fn equal_specs_keep() {
        let defaults = DaemonConfig::with_defaults();
        assert_eq!(
            classify_peer_change(
                &defaults,
                &spec(Some("1.2.3.4:179"), None),
                &defaults,
                &spec(Some("1.2.3.4:179"), None)
            ),
            PeerAction::Keep
        );
    }

    #[test]
    fn global_default_change_restarts_inheriting_peers() {
        // A spec that did not move resolves differently when the
        // `[bgp]` default under it moves: `hold_time` is negotiated
        // in OPEN, so a live session keeps the value it resolved at
        // boot and the peer needs a restart to renegotiate. The raw
        // spec diff cannot see a global-only edit - this used to
        // answer "no network changes" and silently keep the stale
        // hold time.
        let current = DaemonConfig::with_defaults();
        let mut fresh = DaemonConfig::with_defaults();
        fresh.hold_time = 60;
        let p = spec(Some("1.2.3.4:179"), None);
        assert_eq!(
            classify_peer_change(&current, &p, &fresh, &p),
            PeerAction::Restart
        );
    }

    #[test]
    fn global_default_change_skips_overriding_peers() {
        // A peer that pins the value itself resolves identically on
        // both sides - the restart stays reserved for the sessions
        // whose resolution actually moved.
        let current = DaemonConfig::with_defaults();
        let mut fresh = DaemonConfig::with_defaults();
        fresh.hold_time = 60;
        let mut p = spec(Some("1.2.3.4:179"), None);
        p.hold_time = Some(30);
        assert_eq!(
            classify_peer_change(&current, &p, &fresh, &p),
            PeerAction::Keep
        );
    }

    #[test]
    fn mrai_peer_edit_is_a_hot_update() {
        // RFC 4271 section 9.2.1.1: the interval is a local per-session
        // timer, not negotiated state - an mrai-only edit must apply
        // in place (the apply-phase pass), never as a session
        // restart.
        let defaults = DaemonConfig::with_defaults();
        let old = spec(Some("1.2.3.4:179"), None);
        let mut new = old.clone();
        new.mrai_ms = Some(5_000);
        assert_eq!(
            classify_peer_change(&defaults, &old, &defaults, &new),
            PeerAction::HotUpdate
        );
    }

    #[test]
    fn mrai_global_edit_keeps_the_peer() {
        // A global-only interval edit classifies every peer as Keep
        // (the shape comparison normalizes the interval away); the
        // apply-phase pass still delivers the fresh value in place.
        let current = DaemonConfig::with_defaults();
        let mut fresh = DaemonConfig::with_defaults();
        fresh.mrai_ms = Some(0);
        let p = spec(Some("1.2.3.4:179"), None);
        assert_eq!(
            classify_peer_change(&current, &p, &fresh, &p),
            PeerAction::Keep
        );
    }

    #[test]
    fn global_md5_key_change_restarts_peers() {
        // The session-auth keys resolve from the global `[bgp]`
        // table too: a global `md5_key` edit re-arms the listener
        // through the listener unit, and every peer's session needs
        // the fresh key - without the restart the established
        // sessions would keep signing with the boot-time key while
        // the listener accepts the new one.
        let current = DaemonConfig::with_defaults();
        let mut fresh = DaemonConfig::with_defaults();
        fresh.md5_key = Some("new-key".into());
        let p = spec(Some("1.2.3.4:179"), None);
        assert_eq!(
            classify_peer_change(&current, &p, &fresh, &p),
            PeerAction::Restart
        );
        // A peer that pins its own key is independent of the
        // global move.
        let mut own = p.clone();
        own.md5_key = Some("peer-key".into());
        assert_eq!(
            classify_peer_change(&current, &own, &fresh, &own),
            PeerAction::Keep
        );
    }

    #[test]
    fn global_bgp_ls_toggle_restarts_peers() {
        // The `[bgp_ls]` master switch adds the BGP-LS family to
        // every session that did not pin a family list - an OPEN
        // renegotiation, so those peers restart.
        let current = DaemonConfig::with_defaults();
        let mut fresh = DaemonConfig::with_defaults();
        fresh.bgp_ls.enabled = true;
        let p = spec(Some("1.2.3.4:179"), None);
        assert_eq!(
            classify_peer_change(&current, &p, &fresh, &p),
            PeerAction::Restart
        );
        // A peer with an explicit family list declared the entire
        // set; the global toggle does not resolve into its OPEN.
        let mut pinned = p.clone();
        pinned.mp_families = Some(Vec::new());
        assert_eq!(
            classify_peer_change(&current, &pinned, &fresh, &pinned),
            PeerAction::Keep
        );
    }

    /// Enabling `[bgp_ls]` on a daemon that started without it
    /// installs the projection driver - the gap the `local_as`-only
    /// rebuild left: the peers restarted to advertise the family
    /// while the ticker's slot stayed empty.
    #[test]
    fn enabling_bgp_ls_installs_the_projection_driver() {
        let current = DaemonConfig::with_defaults();
        let mut fresh = DaemonConfig::with_defaults();
        fresh.bgp_ls.enabled = true;
        let (install, report) =
            bgp_ls_driver_rebuild(&current.bgp_ls, &fresh.bgp_ls, false).expect("a rebuild");
        assert!(install, "the driver enters the ticker's slot");
        assert!(
            report.contains("bgp-ls speaker block changed (enabled)"),
            "the report names the toggle: {report}"
        );
        assert!(
            report.contains("projection driver rebuilt"),
            "the report names the rebuild: {report}"
        );
    }

    /// A knob edit inside an enabled block rebuilds the driver and
    /// names the moved field; an unchanged block stays quiet.
    #[test]
    fn a_bgp_ls_knob_edit_rebuilds_and_names_the_field() {
        let mut current = DaemonConfig::with_defaults();
        current.bgp_ls.enabled = true;
        let mut fresh = current.clone();
        fresh.bgp_ls.bgp_ls_instance_id = 7;
        let (install, report) =
            bgp_ls_driver_rebuild(&current.bgp_ls, &fresh.bgp_ls, false).expect("a rebuild");
        assert!(install);
        assert!(
            report.contains("instance-id 0 -> 7"),
            "the report names the field: {report}"
        );
        // An unchanged block with no AS move keeps the slot.
        assert!(bgp_ls_driver_rebuild(&current.bgp_ls, &current.bgp_ls, false).is_none());
    }

    /// A `local_as` move rebuilds an enabled driver even when the
    /// block itself did not change - the driver derives its AS from
    /// `local_as` unless the block pins one.
    #[test]
    fn an_as_move_rebuilds_an_enabled_driver() {
        let mut current = DaemonConfig::with_defaults();
        current.bgp_ls.enabled = true;
        let (install, report) =
            bgp_ls_driver_rebuild(&current.bgp_ls, &current.bgp_ls, true).expect("a rebuild");
        assert!(install);
        assert!(
            report.contains("as-number follows local-as"),
            "the report names the AS follow: {report}"
        );
        // A disabled block on both sides never held a slot - an AS
        // move alone changes nothing for it.
        let off = DaemonConfig::with_defaults();
        assert!(bgp_ls_driver_rebuild(&off.bgp_ls, &off.bgp_ls, true).is_none());
    }

    /// Disabling the block empties the slot so the ticker stops
    /// projecting onto sessions that no longer advertise the family.
    #[test]
    fn disabling_bgp_ls_removes_the_projection_driver() {
        let mut current = DaemonConfig::with_defaults();
        current.bgp_ls.enabled = true;
        let fresh = DaemonConfig::with_defaults();
        let (install, report) =
            bgp_ls_driver_rebuild(&current.bgp_ls, &fresh.bgp_ls, false).expect("a removal");
        assert!(!install, "the driver leaves the ticker's slot");
        assert!(
            report.contains("bgp-ls disabled - projection driver removed"),
            "the report names the removal: {report}"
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

        // A `bfd_multihop` flip moves the key - the surviving session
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

        // A peer without a resolvable address has no key - the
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
        let defaults = DaemonConfig::with_defaults();
        let a = spec(Some("1.2.3.4:179"), None);
        let mut b = a.clone();
        b.import = Some("rm-in".into());
        assert_eq!(
            classify_peer_change(&defaults, &a, &defaults, &b),
            PeerAction::HotUpdate
        );
        b.shutdown = Some(true);
        assert_eq!(
            classify_peer_change(&defaults, &a, &defaults, &b),
            PeerAction::HotUpdate
        );
        b.import = None;
        b.shutdown = None;
        b.name = Some("renamed".into());
        assert_eq!(
            classify_peer_change(&defaults, &a, &defaults, &b),
            PeerAction::HotUpdate
        );
        b.name = None;
        b.export_filter = Some("f-out".into());
        assert_eq!(
            classify_peer_change(&defaults, &a, &defaults, &b),
            PeerAction::HotUpdate
        );
    }

    /// A rotated exchange-plane key set re-wires every opted-in
    /// session (feature `exchange-plane`): the key block rides the
    /// OPEN, so the peers classify as Restart while the rotation
    /// lands. A peer that never opted in stays Keep.
    #[cfg(feature = "exchange-plane")]
    #[test]
    fn exchange_plane_key_rotation_restarts_opted_in_peers() {
        let mut current = DaemonConfig::with_defaults();
        current.exchange_plane_keys = vec!["1:one-secret-value".into()];
        let fresh = {
            let mut f = current.clone();
            f.exchange_plane_keys = vec!["1:rotated-secret-value".into()];
            f
        };
        let mut opted_in = spec(Some("1.2.3.4:179"), None);
        opted_in.exchange_plane = Some(true);
        assert_eq!(
            classify_peer_change(&current, &opted_in, &fresh, &opted_in),
            PeerAction::Restart,
            "a key rotation re-wires the opted-in session"
        );
        let opted_out = spec(Some("1.2.3.4:179"), None);
        assert_eq!(
            classify_peer_change(&current, &opted_out, &fresh, &opted_out),
            PeerAction::Keep,
            "a peer that never opted in keeps its session"
        );
    }

    #[test]
    fn session_affecting_changes_restart() {
        let defaults = DaemonConfig::with_defaults();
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
                classify_peer_change(&defaults, &a, &defaults, &b),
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
            listen_addrs: vec!["0.0.0.0:179".into()],
            peers: vec![keep_spec.clone(), spec(None, Some("10.0.0.2"))],
            ..DaemonConfig::default()
        };
        let plan = plan_peer_reload(
            &[entry_of(keep_spec)],
            &base,
            &fresh,
            &armed(&[], TcpAuth::None, Gtsm::default(), false),
            &fresh_listeners(&fresh, TcpAuth::None, Gtsm::default()),
            (base.bfd_min_tx_ms, base.bfd_min_rx_ms, base.bfd_multiplier),
            false,
        );
        assert_eq!(plan.peers.len(), 2);
        assert_eq!(plan.peers[0].action, PeerAction::Keep);
        assert_eq!(plan.peers[1].action, PeerAction::Add);
        assert_eq!(
            plan.listener.attach,
            vec!["0.0.0.0:179".to_string()],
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
            &DaemonConfig::default(),
            &fresh,
            &armed(&[], TcpAuth::None, Gtsm::default(), false),
            &armed(&[], TcpAuth::None, Gtsm::default(), false),
            (0, 0, 0),
            false,
        );
        assert_eq!(plan.peers[0].action, PeerAction::Keep);
        assert_eq!(plan.peers[1].action, PeerAction::HotUpdate);

        // The identity change upgrades both to Restart.
        let plan = plan_peer_reload(
            &live,
            &DaemonConfig::default(),
            &fresh,
            &armed(&[], TcpAuth::None, Gtsm::default(), false),
            &armed(&[], TcpAuth::None, Gtsm::default(), false),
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
            &fresh,
            &armed(&[], TcpAuth::None, Gtsm::default(), false),
            &armed(&[], TcpAuth::None, Gtsm::default(), false),
            (0, 0, 0),
            false,
        );
        assert_eq!(plan.peers.len(), 1);
        assert_eq!(plan.peers[0].action, PeerAction::Remove);
        assert_eq!(plan.peers[0].fresh_index, usize::MAX);
    }

    #[test]
    fn hot_shutdown_toggle_is_not_a_restart() {
        let defaults = DaemonConfig::with_defaults();
        let a = spec(Some("10.0.0.1:179"), None);
        let mut b = a.clone();
        b.shutdown = Some(true);
        assert_eq!(
            classify_peer_change(&defaults, &a, &defaults, &b),
            PeerAction::HotUpdate
        );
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
            listen_addrs: vec!["0.0.0.0:179".into()],
            peers: vec![keep_spec.clone()],
            ..DaemonConfig::default()
        };
        let live = armed(&["0.0.0.0:179"], TcpAuth::None, Gtsm::default(), true);
        // An identical armed identity (same address, same auth, same
        // filter) plans no re-arm.
        let plan = plan_peer_reload(
            &[entry_of(keep_spec)],
            &DaemonConfig::default(),
            &fresh,
            &live,
            &fresh_listeners(&fresh, TcpAuth::None, Gtsm::default()),
            (0, 0, 0),
            false,
        );
        assert!(
            plan.listener.is_empty(),
            "an identical armed identity needs no re-arm"
        );

        // The fresh table turns GTSM on: the plan must re-arm every
        // kept address, whatever the peer diff does.
        fresh.peers[0].gtsm_hops = Some(1);
        let plan = plan_peer_reload(
            &[entry_of(spec(Some("10.0.0.1:179"), None))],
            &DaemonConfig::default(),
            &fresh,
            &live,
            &fresh_listeners(&fresh, TcpAuth::None, Gtsm::single_hop()),
            (0, 0, 0),
            false,
        );
        assert_eq!(
            plan.listener.rearm,
            vec!["0.0.0.0:179".to_string()],
            "a changed GTSM filter needs a listener re-arm"
        );
    }

    /// A strictness-only change re-arms the listener: the inbound
    /// gate's closure is baked at the attach, so a bare-listen daemon
    /// (accept-any gate) that gains a known-address peer must re-arm
    /// or the listener keeps accepting any source onto the first
    /// peer's session - the surface the startup strictness fix closed,
    /// reopened through the reload path. The auth set and GTSM filter
    /// are unchanged; the strictness alone drives the re-arm.
    #[test]
    fn strictness_only_change_replaces_the_listener() {
        // The fresh table names a known-address peer: strict.
        let fresh = DaemonConfig {
            listen_addrs: vec!["0.0.0.0:179".into()],
            peers: vec![PeerSpec {
                peer_as: 65001,
                ..spec(Some("10.0.0.1:179"), None)
            }],
            ..DaemonConfig::default()
        };
        assert!(strict_inbound_rule(&fresh));
        // The live listener serves the accept-any posture a bare
        // `--listen` startup arms (strict = false).
        let live = armed(&["0.0.0.0:179"], TcpAuth::None, Gtsm::default(), false);
        let plan = plan_peer_reload(
            &[],
            &DaemonConfig::default(),
            &fresh,
            &live,
            &fresh_listeners(&fresh, TcpAuth::None, Gtsm::default()),
            (0, 0, 0),
            false,
        );
        assert_eq!(
            plan.listener.rearm,
            vec!["0.0.0.0:179".to_string()],
            "a changed gate strictness needs a listener re-arm"
        );
        // The reverse move (a strict table dropping to the
        // address-less form) re-arms too - the identity moves, either
        // direction.
        let mut addressless = fresh.clone();
        addressless.peers[0] = PeerSpec {
            peer_as: 65001,
            ..spec(None, None)
        };
        assert!(!strict_inbound_rule(&addressless));
        let plan = plan_peer_reload(
            &[],
            &DaemonConfig::default(),
            &addressless,
            &armed(&["0.0.0.0:179"], TcpAuth::None, Gtsm::default(), true),
            &fresh_listeners(&addressless, TcpAuth::None, Gtsm::default()),
            (0, 0, 0),
            false,
        );
        assert_eq!(
            plan.listener.rearm,
            vec!["0.0.0.0:179".to_string()],
            "the strict-to-accept-any move re-arms as well"
        );
    }

    /// An auth-only change on the same address replaces the listener:
    /// the fresh key set must reach the socket for the kernel to
    /// accept the peers' handshakes.
    #[test]
    fn auth_only_change_replaces_the_listener() {
        let fresh = DaemonConfig {
            listen_addrs: vec!["0.0.0.0:179".into()],
            peers: vec![PeerSpec {
                peer_as: 65001,
                ..spec(Some("10.0.0.1:179"), None)
            }],
            ..DaemonConfig::default()
        };
        let md5 = TcpAuth::md5(b"shared".to_vec()).unwrap();
        let plan = plan_peer_reload(
            &[entry_of(spec(Some("10.0.0.1:179"), None))],
            &DaemonConfig::default(),
            &fresh,
            &armed(&["0.0.0.0:179"], TcpAuth::None, Gtsm::default(), true),
            &armed(&["0.0.0.0:179"], md5, Gtsm::default(), true),
            (0, 0, 0),
            false,
        );
        assert!(
            !plan.listener.rearm.is_empty(),
            "a changed auth set needs a listener re-arm"
        );
    }

    /// Heterogeneous inbound auth refuses the reload - the rule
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
            listen_addrs: vec!["0.0.0.0:179".into()],
            explicit_peers: true,
            peers: vec![a, b],
            ..DaemonConfig::default()
        };
        let err = listener_auth_of(&fresh).expect_err("a heterogeneous key set is refused");
        assert!(
            err.contains("different session auth"),
            "the refusal names the rule, got: {err}"
        );

        // The homogeneous set still arms - and equals what startup's
        // arming derives from the same table.
        let mut fresh = fresh;
        fresh.peers[1].md5_key = Some("one".into());
        assert_eq!(
            listener_auth_of(&fresh).unwrap(),
            TcpAuth::md5(b"one".to_vec()).unwrap()
        );
    }

    /// Heterogeneous inbound GTSM hop counts refuse the reload - the
    /// rule startup fails closed over, so a configuration startup
    /// refuses cannot enter through a reload. The pre-fix reload (and
    /// startup) silently armed the first inbound peer's filter: a peer
    /// that configured `gtsm_hops` behind a first inbound peer
    /// without GTSM got no filter and no log - the fail-open shape
    /// the auth set already rejects.
    #[test]
    fn heterogeneous_inbound_gtsm_is_refused() {
        let mut a = PeerSpec {
            peer_as: 65001,
            ..spec(None, Some("10.0.0.2"))
        };
        a.gtsm_hops = Some(1);
        let mut b = PeerSpec {
            peer_as: 65001,
            ..spec(None, Some("10.0.0.3"))
        };
        b.gtsm_hops = Some(3);
        let mut fresh = DaemonConfig {
            listen_addrs: vec!["0.0.0.0:179".into()],
            explicit_peers: true,
            peers: vec![a, b],
            ..DaemonConfig::default()
        };
        let err = listener_gtsm_of(&fresh).expect_err("a heterogeneous hop-count set is refused");
        assert!(
            err.contains("different GTSM hop counts"),
            "the refusal names the rule, got: {err}"
        );

        // The homogeneous set still arms - and equals what startup's
        // arming derives from the same table.
        fresh.peers[1].gtsm_hops = Some(1);
        assert_eq!(listener_gtsm_of(&fresh).unwrap(), Gtsm::single_hop());

        // GTSM configured on one inbound peer and absent on another is
        // the same heterogeneity (a disabled filter is not "no
        // opinion" - it is the filter value the listener would arm).
        fresh.peers[1].gtsm_hops = None;
        let err = listener_gtsm_of(&fresh).expect_err("armed vs absent is a heterogeneity");
        assert!(
            err.contains("different GTSM hop counts"),
            "the refusal names the rule, got: {err}"
        );
    }
}
