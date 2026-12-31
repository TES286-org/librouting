//! `lr-daemon --protocol ldp` - LDP daemon mode (RFC 5036).
//!
//! The LDP counterpart of the BGP/Babel/OSPF daemon modes: the [`LdpEngine`]
//! owns the protocol logic (section 3.5.2 discovery, section 2.5.4 session FSM,
//! label bookkeeping), and this module owns everything the engine leaves to the
//! embedder:
//!
//! - **UDP discovery transport** - one socket per address family on
//!   the LDP port (section 3.10.1: 646), joined to the all-routers multicast
//!   group of that family (224.0.0.2 / ff02::2) on every configured
//!   interface. Link Hellos are originated per interface every
//!   hold-time third (section 3.5.2.1) with multicast TTL/hop-limit 1 and the
//!   interface's primary address as the source; targeted Hellos ride
//!   the same socket as ordinary unicast. RFC 7552 section 5.1 applies to the
//!   IPv6 side: link Hellos go to ff02::2 from a link-local source with
//!   hop limit 255, and received ones are checked for it (GTSM).
//! - **TCP session transport** - a listener on the LDP port (passive
//!   role) plus active connections driven by the engine's
//!   `EstablishTransport` events (section 2.5.2 transport-address comparison
//!   within the RFC 7552 section 6.1.1 chosen family). The listener is a
//!   dual-stack IPv6 socket (IPV6_V6ONLY = 0) when the speaker has an
//!   IPv6 transport address, so one socket serves both families.
//!   RFC 7552 section 9 GTSM is enforced on the receive side for native
//!   IPv6 sessions: the listener's `IPV6_MINHOPCOUNT = 255` filter
//!   drops any inbound native IPv6 SYN that arrives with a hop limit
//!   below 255, matching FRR ldpd's default for AF_INET6 sessions
//!   (`nbr_gtsm_enabled`). v4-mapped sessions on the dual-stack
//!   socket are routed through the v4 stack and bypass the v6
//!   filter, so they are not subject to GTSM (RFC 7552 section 9 does not
//!   mandate GTSM for LDPoIPv4). On kernels without `IPV6_MINHOPCOUNT`
//!   support the daemon logs a warning and falls back to the
//!   historical fail-open receive-side behaviour; the outbound hop
//!   limit 255 is still set on every IPv6 session socket.
//!   Outbound PDUs go through a per-session queue ([`Conn`]): a write
//!   that stops at a full send buffer keeps its unsent tail parked
//!   under WRITABLE interest, because RFC 5036 section 1.2 requires reliable,
//!   in-order delivery and the section 3.1 framing cannot resynchronise
//!   after a torn PDU.
//! - **Local bindings** - the configured `[[ldp.bind]]` FEC-label
//!   pairs are advertised downstream-unsolicited to every peer that
//!   becomes operational (and re-advertised on each new session, since
//!   the engine sends mappings only to peers that were operational at
//!   advertise time).
//!
//! ```text
//!   +-----------------------------------------------------+
//!   | lr-daemon --protocol ldp                            |
//!   |                                                     |
//!   |  UDP :646                        TCP :646           |
//!   | +-----------------------+   +--------------------+  |
//!   | | link Hellos 224.0.0.2 |   | listener (passive) |  |
//!   | | TTL 1, per interface  |   | + active connects  |  |
//!   | | targeted Hellos       |   | EstablishTransport |  |
//!   | +----------+------------+   +---------+----------+  |
//!   |            | feed_udp                 | feed_tcp    |
//!   |        +---+--------------------------+---+         |
//!   |        |            LdpEngine             |         |
//!   |        |  discovery + sessions + LIB      |         |
//!   |        +----------------------------------+         |
//!   |   events -> log (+ API status counters)             |
//!   +-----------------------------------------------------+
//! ```
//!
//! Kernel MPLS installation of learned bindings is wired under
//! `[ldp] install_kernel` (Linux only; non-Linux platforms skip the
//! mirror). The daemon owns three kernel-route shapes: a pop route per
//! local binding label (tail), an encap route per learned binding
//! (head), and a transit swap route for label-swapped traffic. The
//! plumbing lives in [`LdpDaemon::install_tail`] /
//! [`install_head`] / [`install_swap`] (and their `uninstall_*`
//! counterparts); the per-route state is keyed by prefix so
//! withdrawals and session teardown reverse the right LSP. The
//! BGP-LU dataplane mirror covers the same role for BGP-derived
//! labels; the two paths share `lr-osroute::mpls_route`.

use crate::Component;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use mio::net::TcpStream as MioTcpStream;
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use socket2::{Domain, Protocol, Socket, Type};

use lr_core::addr::{IpAddr, Prefix, RouterId};
use lr_core::time::Instant;
use lr_ldp::engine::{EngineEvent, LdpEngine, LdpEngineConfig};
use lr_ldp::session::SessionDownReason;
use lr_ldp::{GenericLabel, LdpId};
use lr_osroute::bfd_transport::{arm_ttl_rx, recv_from_with_ttl, BfdTransportError};
use lr_osroute::gtsm::{arm_listener_gtsm, Gtsm};
use lr_osroute::ospf_transport::{
    ifindex_of, interface_v4_addrs, interface_v6_addrs, InterfaceV6Addr,
};
use lr_router::DefaultRouter;

use crate::daemon_config::{DaemonConfig, LdpIfSpec, LdpTargetedSpec};

/// Cap on a single event-loop sleep. LDP timers are seconds-scale, so
/// the cap never clips a real deadline - it is the wall-clock guard
/// against a quiet daemon sleeping through a bug (and the cadence the
/// signal watcher below peeks at pending signals at).
const POLL_CAP_MS: u64 = 1_000;

/// Reserved token the `mio::Waker` fires (signals, dial completions,
/// spurious wakes). The socket tokens sit below it.
const WAKER_TOKEN: usize = usize::MAX;

/// Token of the IPv4 UDP discovery receive socket.
const UDP_V4_TOKEN: usize = 0;

/// Token of the IPv6 UDP discovery receive socket.
const UDP_V6_TOKEN: usize = 1;

/// Token of the TCP session listener (readable = accept).
const LISTENER_TOKEN: usize = 2;

/// Session-stream tokens start here; the token is the index into the
/// daemon's slot table (`LdpDaemon::conn_slots`). Freed slots keep
/// their token retired - a new connection always appends - so an
/// in-flight event for a torn-down connection can never be mistaken
/// for the new one that reused its index.
const CONN_TOKEN_BASE: usize = 3;

/// IPv4 all-routers multicast group - the link Hello destination
/// (RFC 5036 section 3.5.2).
const ALL_ROUTERS_V4: [u8; 4] = [224, 0, 0, 2];

/// IPv6 link-local all-routers multicast group - the IPv6 link Hello
/// destination (RFC 7552 section 5.1: ff02::2, hop limit 255, link-local
/// source).
const ALL_ROUTERS_V6: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];

/// Loopback interface index (pop-to-local-delivery egress).
#[cfg(target_os = "linux")]
const LO_IF_INDEX: u32 = 1;

/// Bound on the final blocking flush of a session's queued PDUs at
/// shutdown. Long enough for a LAN round trip, short enough that a
/// peer that stopped reading cannot stall daemon exit.
const FINAL_FLUSH_WRITE_TIMEOUT: Duration = Duration::from_millis(500);

/// Parse an address literal (`A.B.C.D`, `2001:db8::1`, `[::1]`). The
/// result is canonical: an IPv4-mapped IPv6 spelling yields the plain
/// IPv4 address, so configured addresses live in the same space as
/// the kernel-reported addresses [`normalize_v6`] canonicalizes -
/// a `::ffff:`-spelled transport or targeted peer matches the plain
/// IPv4 endpoint the socket layer reports for it.
fn parse_addr(s: &str) -> Option<IpAddr> {
    use std::str::FromStr;
    let trimmed = s.trim_start_matches('[').trim_end_matches(']');
    IpAddr::from_str(trimmed).ok().map(|ip| ip.canonical())
}

/// Map a v4-mapped IPv6 address (`::ffff:a.b.c.d` - what a dual-stack
/// socket reports for IPv4 endpoints) back to plain IPv4.
fn normalize_v6(v6: std::net::Ipv6Addr) -> IpAddr {
    match v6.octets() {
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d] => IpAddr::V4([a, b, c, d]),
        octets => IpAddr::V6(octets),
    }
}

/// One operation the SIGHUP-driven reload path queues for the main
/// loop to apply against the live LDP engine.
///
/// The reload closure (`Runtime::reload`) runs synchronously inside
/// the main loop's `dispatch_signals` call, but the engine is
/// exclusively borrowed by [`LdpDaemon::pump`] for the duration of
/// each iteration, so the closure cannot mutate the engine directly.
/// Instead it computes the diff between the freshly re-parsed
/// `[[ldp.bind]]` table and the live binds set, and pushes one
/// [`RebindOp`] per change onto the [`LdpDaemon::pending_rebinds`]
/// queue. [`LdpDaemon::pump`] drains the queue right after
/// `dispatch_signals` returns, before the next packet pump iteration
/// -- so a SIGHUP that lands between two iterations applies
/// atomically on the next.
///
/// RFC 5036 section 3.5.7: a label change for an existing FEC is a withdraw
/// of the old label followed by an advertise of the new one. The
/// [`compute_rebind_diff`] helper emits one [`RebindOp::Withdraw`]
/// then one [`RebindOp::Advertise`] for that case, in that order;
/// the pump's drainer walks the `Vec` in order so the engine sees
/// the withdraw before the advertise.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RebindOp {
    /// Advertise (or re-advertise with a different label) the
    /// FEC-label binding to every operational peer (RFC 5036
    /// section 3.5.7.1, downstream-unsolicited independent control).
    Advertise { prefix: Prefix, label: GenericLabel },
    /// Withdraw the FEC-label binding from every operational peer
    /// (RFC 5036 section 3.5.10). Carries the previously-advertised label so
    /// the kernel-mirror uninstall (`uninstall_tail` on Linux)
    /// matches the original install.
    Withdraw { prefix: Prefix, label: GenericLabel },
}

/// Parse the `[[ldp.bind]]` entries of a [`DaemonConfig`] into the
/// `BTreeMap<Prefix, GenericLabel>` shape the diff computation uses.
/// Reused by the startup path and the SIGHUP-driven reload path so
/// the two cannot drift apart.
///
/// `DaemonConfig::finalize_ldp` already rejects duplicate prefixes
/// and validates the prefix parses and the label sits in the
/// platform-writable range, so by the time a `DaemonConfig` reaches
/// this function the entries are well-formed. Returns `Err(String)`
/// on the first parse failure anyway so a caller that bypasses
/// `finalize` (or hits a parse drift between `Prefix::from_str` and
/// the parser the daemon used at startup) surfaces the failure
/// instead of silently dropping the entry.
fn parse_ldp_binds(cfg: &DaemonConfig) -> Result<BTreeMap<Prefix, GenericLabel>, String> {
    let mut binds = BTreeMap::new();
    for bind in &cfg.ldp_binds {
        let Some(p) = bind.prefix.as_deref() else {
            continue; // finalize_ldp already rejected this
        };
        let prefix = Prefix::from_str(p).map_err(|e| format!("ldp bind {p}: {e}"))?;
        binds.insert(prefix, GenericLabel(bind.label));
    }
    Ok(binds)
}

/// Compute the smallest set of [`RebindOp`]s that brings `current`
/// to match `target`. Pure function - the reload closure and the
/// unit tests both call it.
///
/// Ordering (RFC 5036 section 3.5.7): all withdraws come before all
/// advertises so a label change for an existing FEC reaches the
/// engine as a withdraw of the old label followed by an advertise
/// of the new one (a receiver that updates its received-bindings
/// table on the advertise alone would lose the half-of-the-table
/// keyed by the old label; the explicit withdraw signals "release
/// what you have for this FEC" first).
///
/// Within each phase the order is the `BTreeMap`'s key-ascending
/// iteration order - `Prefix` is `Ord` by `(address, prefix_len)` -
/// so the diff is deterministic for a given `(current, target)` pair.
fn compute_rebind_diff(
    current: &BTreeMap<Prefix, GenericLabel>,
    target: &BTreeMap<Prefix, GenericLabel>,
) -> Vec<RebindOp> {
    let mut ops: Vec<RebindOp> = Vec::new();
    // First pass: withdraws (prefix gone, or label changed).
    for (prefix, label) in current {
        match target.get(prefix) {
            None => ops.push(RebindOp::Withdraw {
                prefix: *prefix,
                label: *label,
            }),
            Some(new_label) if new_label != label => ops.push(RebindOp::Withdraw {
                prefix: *prefix,
                label: *label,
            }),
            _ => {}
        }
    }
    // Second pass: advertises (new prefix, or label changed).
    for (prefix, label) in target {
        match current.get(prefix) {
            None => ops.push(RebindOp::Advertise {
                prefix: *prefix,
                label: *label,
            }),
            Some(old_label) if old_label != label => ops.push(RebindOp::Advertise {
                prefix: *prefix,
                label: *label,
            }),
            _ => {}
        }
    }
    ops
}

/// SIGHUP-driven reload of the LDP daemon's `[[ldp.bind]]` table.
///
/// Re-parses the config file `path` (using the same `load_config_file`
/// startup uses, so a BIRD / FRR-loaded daemon re-parses through
/// the same dialect path), finalises it (which validates the
/// `[[ldp.bind]]` prefixes and label range), computes the diff
/// against the live `current_binds` set, pushes one [`RebindOp`] per
/// change onto `pending_rebinds`, and updates `current_binds` to the
/// new target so a second SIGHUP arriving before the pump drains
/// computes its diff against the already-targeted state.
///
/// On parse / finalize failure: the queue and `current_binds` are
/// left untouched (the operator's existing config keeps running) and
/// the failure surfaces in the returned `Vec<String>` so the daemon
/// log and the API `reload` reply both carry it.
///
/// The keys the bind reload does not apply are reported, not
/// silently ignored: `static_surface` carries the startup file's own
/// LDP surface (see [`LdpStaticSurface`]), and every group whose file
/// value moved answers with a restart-required line - the same
/// honesty contract the OSPF and BGP reload reports follow.
///
/// The closure that captures `pending_rebinds` / `current_binds`
/// (set up in [`run_ldp_daemon`]) is a thin wrapper that delegates
/// here so the unit tests can exercise the diff + queue + log-line
/// shape without spinning up a full daemon.
/// The speaker identity a reload starts from: the protocol, router-id
/// and local AS the daemon was started with (CLI flags included -
/// the file never re-applies the flags). The LDP bind reload does
/// not apply identity changes, but `finalize` validates the whole
/// config, so the fresh parse must carry the running identity
/// instead of the `with_defaults` base the bgp engine's gates would
/// otherwise reject.
pub(crate) type LdpReloadIdentity = crate::daemon_config::ReloadIdentity;

/// The LDP configuration the bind reload does not apply: every
/// `[ldp]` key outside the `[[ldp.bind]]` table. The daemon
/// snapshots this surface from the startup config file - a file-only
/// parse, so a CLI flag that set a key never enters the comparison
/// and cannot raise a false "requires a restart" against a file that
/// does not mention the key. Every reload diffs the fresh parse
/// against the snapshot and reports the groups that moved, so a
/// SIGHUP that edits one of these keys answers with a
/// restart-required line instead of applying nothing in silence.
///
/// The bind table itself is absent on purpose: the reload applies
/// it as a diff (see [`compute_rebind_diff`]), and the router-id -
/// identity, not an `[ldp]` key - is compared separately against
/// the running speaker identity.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct LdpStaticSurface {
    pub(crate) keepalive_time: u16,
    pub(crate) link_hold: u16,
    pub(crate) targeted_hold: u16,
    pub(crate) port: u16,
    pub(crate) loop_detection: bool,
    pub(crate) loop_hc_limit: u8,
    pub(crate) loop_pv_limit: u8,
    pub(crate) transit_allocation: bool,
    pub(crate) label_min: u32,
    pub(crate) label_max: u32,
    pub(crate) graceful_restart: bool,
    pub(crate) gr_reconnect_ms: u32,
    pub(crate) gr_recovery_ms: u32,
    pub(crate) transport: Option<String>,
    pub(crate) transport_v6: Option<String>,
    pub(crate) prefer_ipv6: bool,
    pub(crate) install_kernel: bool,
    pub(crate) md5_key: Option<String>,
    pub(crate) interfaces: Vec<LdpIfSpec>,
    pub(crate) targeted: Vec<LdpTargetedSpec>,
}

impl LdpStaticSurface {
    fn of(cfg: &DaemonConfig) -> Self {
        Self {
            keepalive_time: cfg.ldp_keepalive_time,
            link_hold: cfg.ldp_link_hold,
            targeted_hold: cfg.ldp_targeted_hold,
            port: cfg.ldp_port,
            loop_detection: cfg.ldp_loop_detection,
            loop_hc_limit: cfg.ldp_loop_hc_limit,
            loop_pv_limit: cfg.ldp_loop_pv_limit,
            transit_allocation: cfg.ldp_transit_allocation,
            label_min: cfg.ldp_label_min,
            label_max: cfg.ldp_label_max,
            graceful_restart: cfg.ldp_graceful_restart,
            gr_reconnect_ms: cfg.ldp_gr_reconnect_ms,
            gr_recovery_ms: cfg.ldp_gr_recovery_ms,
            transport: cfg.ldp_transport.clone(),
            transport_v6: cfg.ldp_transport_v6.clone(),
            prefer_ipv6: cfg.ldp_prefer_ipv6,
            install_kernel: cfg.ldp_install_kernel,
            md5_key: cfg.ldp_md5_key.clone(),
            interfaces: cfg.ldp_interfaces.clone(),
            targeted: cfg.ldp_targeted.clone(),
        }
    }
}

/// Snapshot the startup file's LDP surface: parse the config file
/// the daemon booted from into a defaults-only config seeded with
/// the running identity (the same parse shape [`reload_ldp_binds`]
/// uses), then read the static surface off it. `None` - reporting
/// disabled - when the daemon carries no file or the re-parse fails
/// (the file parsed at startup through the same loader, so a
/// failure here is an I/O race, not a config problem; the binds
/// reload keeps working and merely skips the restart-required
/// lines).
fn ldp_static_surface_of_file(
    path: &str,
    dialect: Option<&str>,
    identity: &LdpReloadIdentity,
) -> Option<LdpStaticSurface> {
    let forced = match dialect {
        Some(name) => match crate::compat::Dialect::from_flag(name) {
            Ok(d) => Some(d),
            Err(_) => return None,
        },
        None => None,
    };
    let mut fresh = DaemonConfig::with_defaults();
    identity.seed(&mut fresh);
    crate::daemon_config::load_config_file(
        path,
        forced,
        &mut fresh,
        crate::compat::TomlLoad::Reject,
    )
    .ok()?;
    Some(LdpStaticSurface::of(&fresh))
}

/// Restart-required lines for the LDP groups the bind reload does
/// not apply, one line per moved group. The phrasing follows the
/// OSPF daemon's reload report ("router-id change requires a
/// restart"): the line names the operator's edit and the remedy.
fn ldp_static_surface_lines(fresh: &LdpStaticSurface, base: &LdpStaticSurface) -> Vec<String> {
    let mut out = Vec::new();
    if fresh.keepalive_time != base.keepalive_time
        || fresh.link_hold != base.link_hold
        || fresh.targeted_hold != base.targeted_hold
        || fresh.port != base.port
    {
        out.push("ldp: keepalive / hold-time / port changes require a restart".into());
    }
    if fresh.loop_detection != base.loop_detection
        || fresh.loop_hc_limit != base.loop_hc_limit
        || fresh.loop_pv_limit != base.loop_pv_limit
    {
        out.push(
            "ldp: loop-detection changes require a restart \
             (detection, hop-count limit, path-vector limit)"
                .into(),
        );
    }
    if fresh.transit_allocation != base.transit_allocation
        || fresh.label_min != base.label_min
        || fresh.label_max != base.label_max
    {
        out.push(
            "ldp: label-space changes require a restart \
             (label range, transit allocation)"
                .into(),
        );
    }
    if fresh.graceful_restart != base.graceful_restart
        || fresh.gr_reconnect_ms != base.gr_reconnect_ms
        || fresh.gr_recovery_ms != base.gr_recovery_ms
    {
        out.push("ldp: graceful-restart changes require a restart".into());
    }
    if fresh.transport != base.transport
        || fresh.transport_v6 != base.transport_v6
        || fresh.prefer_ipv6 != base.prefer_ipv6
    {
        out.push(
            "ldp: transport-address changes require a restart \
             (transport, transport_v6, prefer_ipv6)"
                .into(),
        );
    }
    // The session password rides the armed listener and every dial:
    // an in-place change would leave established sessions signed with
    // the old key while new dials use the new one. FRR restarts the
    // sessions on a password edit; lr reports the restart instead of
    // half-applying.
    if fresh.md5_key != base.md5_key {
        out.push("ldp: session-auth change requires a restart (md5_key)".into());
    }
    if fresh.install_kernel != base.install_kernel {
        out.push("ldp: install_kernel change requires a restart (the kernel MPLS mirror)".into());
    }
    if fresh.interfaces != base.interfaces || fresh.targeted != base.targeted {
        out.push(
            "ldp: discovery-scope changes require a restart \
             (interfaces, targeted peers)"
                .into(),
        );
    }
    out
}

// Eight positional parameters (the same allowance `daemon.rs`'s
// `reload_config` carries): each names one capture the unit tests
// want to stub independently - the bind queue's pair and the
// daemon-level re-apply targets arrive as `None`s there.
#[allow(clippy::too_many_arguments)]
fn reload_ldp_binds(
    path: Option<&str>,
    dialect: Option<&str>,
    identity: LdpReloadIdentity,
    static_surface: Option<&LdpStaticSurface>,
    pending_rebinds: &Arc<Mutex<Vec<RebindOp>>>,
    current_binds: &Arc<Mutex<BTreeMap<Prefix, GenericLabel>>>,
    // The daemon's router - the `[[static.route]]` table re-applies
    // against it on reload. `None` in the unit-test harness, which
    // exercises the bind diff alone.
    statics_router: Option<&Arc<std::sync::RwLock<lr_router::DefaultRouter>>>,
    // The `[shutdown]` block the daemon booted with - the receipt
    // base. `None` in the unit-test harness.
    shutdown_base: Option<&crate::daemon_static_surface::ShutdownSurface>,
) -> Vec<String> {
    // The log file is re-opened on every SIGHUP so the operator's
    // `logrotate` postrotate works even when the reload cannot parse
    // or apply the fresh config; a successful parse replays the
    // fresh `[logging]` block below.
    let Some(path) = path else {
        let mut lines = crate::reopen_logging("ldp");
        lines.push(
            "ldp: no config file in use; nothing to reload (only log file re-opened)".to_string(),
        );
        return lines;
    };

    // Resolve the dialect the daemon was started with through the
    // same `Dialect::from_flag` parser the BGP daemon's reload path
    // uses, so a `--config-dialect bird` daemon re-parses through
    // the BIRD path. No stamped dialect means detection, exactly
    // like a startup without `--config-dialect` - the same contract
    // the BGP/Babel and supervisor reloads follow. (This arm once
    // forced the TOML dialect; with TOML removed it would answer
    // every unstamped reload with the migration error instead of
    // reloading.)
    let forced = match dialect {
        Some(name) => match crate::compat::Dialect::from_flag(name) {
            Ok(d) => Some(d),
            Err(e) => {
                let mut lines = crate::reopen_logging("ldp");
                lines.push(format!("ldp: {e} (keeping current config)"));
                return lines;
            }
        },
        None => None,
    };

    let mut fresh = DaemonConfig::with_defaults();
    // The running speaker identity rides the fresh parse (the config
    // file still overrides every field it carries): the reload path
    // never re-applies the startup CLI flags, so without the seed a
    // flag-started daemon would parse its own file as a
    // default-identity config and `finalize` would refuse the
    // reload for a field the file never mentions.
    identity.seed(&mut fresh);
    if let Err(e) = crate::daemon_config::load_config_file(
        path,
        forced,
        &mut fresh,
        crate::compat::TomlLoad::Reject,
    ) {
        let mut lines = crate::reopen_logging("ldp");
        lines.push(format!("ldp: {e} (keeping current config)"));
        return lines;
    }
    // Finalize exactly like startup: `finalize_ldp` validates the
    // `[[ldp.bind]]` prefixes and label range, and the auto-label
    // allocation needs the same `label_min` / `label_max` window the
    // startup path used. A validation failure keeps the current
    // configuration running (never half-apply).
    if let Err(e) = fresh.finalize() {
        let mut lines = crate::reopen_logging("ldp");
        lines.push(format!("ldp: {e} (keeping current config)"));
        return lines;
    }
    let mut lines = Vec::new();
    // Surface parse warnings so the operator sees them on every
    // SIGHUP, not just at startup.
    for w in &fresh.warnings {
        lines.push(format!("ldp: config warning: {w}"));
    }
    let target = match parse_ldp_binds(&fresh) {
        Ok(b) => b,
        Err(e) => {
            lines.extend(crate::reopen_logging("ldp"));
            lines.push(format!("ldp: {e} (keeping current config)"));
            return lines;
        }
    };
    // Replay the fresh `[logging]` block so the LDP daemon honours a
    // level/format/destination edit the same way the BGP reload does,
    // while still re-opening the destination for `logrotate`.
    lines.extend(crate::replay_logging("ldp", &fresh));

    // Diff against the live `current_binds` set, push the ops to the
    // queue, and update `current_binds` to the new target. Both
    // mutations happen under one combined lock window so a second
    // reload that arrives between the diff computation and the
    // `current_binds` update (the SIGHUP path coalesces into a
    // running reload, but the runtime API `reload` command runs the
    // same closure concurrently - the explicit lock pairing makes the
    // invariant self-documenting) sees a consistent view.
    let ops = {
        let mut live = current_binds.lock().expect("current_binds poisoned");
        let ops = compute_rebind_diff(&live, &target);
        *live = target;
        ops
    };
    let n_ops = ops.len();
    {
        let mut queue = pending_rebinds.lock().expect("pending_rebinds poisoned");
        queue.extend(ops);
    }
    lines.push(format!(
        "ldp: reloaded the ldp bind table ({} op(s) queued - apply on next pump iteration)",
        n_ops
    ));
    // Restart-required reporting: the keys the bind reload does not
    // apply must not change silently. The startup snapshot came from
    // the same file-only parse, so a diff here means the operator
    // edited the file between the startup and this SIGHUP - report
    // each moved group instead of letting the SIGHUP look like it
    // applied them.
    if let Some(base) = static_surface {
        let fresh_surface = LdpStaticSurface::of(&fresh);
        lines.extend(ldp_static_surface_lines(&fresh_surface, base));
    }
    // The `[[static.route]]` table the daemon installed at startup
    // re-applies on reload (the same diff every other daemon runs), so
    // an LDP daemon's static table is not a startup-only install the
    // SIGHUP silently ignores. `None` in the unit-test harness.
    if let Some(router) = statics_router {
        lines.extend(crate::apply_static_routes_reload(router, &fresh));
    }
    // The `[shutdown]` block: the drain controller is a startup-only
    // install, and the receipt the reload contract owes the block -
    // the same comparison the shared reload path runs. `None` in the
    // unit-test harness.
    if let Some(base) = shutdown_base {
        lines.extend(base.moved_lines(&crate::daemon_static_surface::ShutdownSurface::of(&fresh)));
    }
    // The router-id is the LDP speaker identity (RFC 5036 section 2.2.1): a
    // file that changes it re-sessions every adjacency, which the
    // reload cannot do in place. The identity seed makes an
    // unchanged file compare equal, so this line only appears when
    // the file itself changed the id.
    if fresh.router_id != identity.router_id {
        lines.push(
            "ldp: router-id change requires a restart (the LDP speaker identity)".to_string(),
        );
    }
    lines
}

/// One discovery interface, resolved against the running kernel.
struct LdpInterface {
    name: String,
    /// Addresses (primary first) used as the multicast membership and
    /// per-interface Hello source.
    addrs: Vec<std::net::Ipv4Addr>,
    /// Last IPv4 link Hello on this interface (ms since daemon start).
    last_hello_ms: u64,
    /// Kernel interface index (IPV6_MULTICAST_IF scoping).
    ifindex: u32,
    /// IPv6 addresses (RFC 7552 section 6.1 rule 5: global unicast first).
    v6_addrs: Vec<InterfaceV6Addr>,
    /// Last IPv6 link Hello on this interface (ms since daemon start).
    last_v6_hello_ms: u64,
}

/// Counters shared with the runtime API `status` view.
struct LdpCounters {
    adjacencies: AtomicUsize,
    sessions: AtomicUsize,
    mappings_learned: AtomicUsize,
    mappings_withdrawn: AtomicUsize,
    transit_labels: AtomicUsize,
}

impl LdpCounters {
    fn new() -> Self {
        Self {
            adjacencies: AtomicUsize::new(0),
            sessions: AtomicUsize::new(0),
            mappings_learned: AtomicUsize::new(0),
            mappings_withdrawn: AtomicUsize::new(0),
            transit_labels: AtomicUsize::new(0),
        }
    }
}

/// One session transport plus the bytes it has not accepted yet.
///
/// LDP runs over TCP and RFC 5036 section 1.2 requires reliable, in-order
/// delivery of every PDU; the PDU framing of section 3.1 has no
/// resynchronisation point, so a torn PDU is unrecoverable - the peer either
/// sees a bad PDU Length or misparses the next header and resets the session.
/// `write_all` on a non-blocking socket returns `WouldBlock` at the first full
/// send buffer and reports how many bytes it wrote, so writing the engine's
/// drain straight into the socket drops the tail of a PDU whenever the peer's
/// receive window closes mid-message (a large LIB announcement against a slow
/// peer).
///
/// The queue keeps the tail and [`Conn::flush`] retries it when the
/// socket reports writable, so the byte stream stays exactly the
/// concatenation of the PDUs the engine produced.
struct Conn<S = TcpStream> {
    stream: S,
    /// Bytes the socket has not taken yet: the unsent tail of a
    /// partially written PDU plus every PDU queued behind it.
    pending: Vec<u8>,
    /// Next write offset into `pending`.
    off: usize,
}

impl<S> Conn<S> {
    /// Give up the stream (the shutdown path converts it back to a
    /// blocking std socket for the final flush).
    fn into_stream(self) -> S {
        self.stream
    }
}

impl<S: Write> Conn<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            pending: Vec::new(),
            off: 0,
        }
    }

    /// Queue bytes for the peer. Compacts the drained prefix first so
    /// repeated partial flushes cannot grow the buffer without bound.
    fn enqueue(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self.off > 0 {
            self.pending.drain(..self.off);
            self.off = 0;
        }
        self.pending.extend_from_slice(bytes);
    }

    /// Push queued bytes into the socket. `Ok(true)` means the queue
    /// drained, `Ok(false)` means bytes remain parked (the send buffer
    /// is full - retry on the next pump), `Err` is a hard write error
    /// (the session is gone).
    fn flush(&mut self) -> std::io::Result<bool> {
        while self.off < self.pending.len() {
            match self.stream.write(&self.pending[self.off..]) {
                // A zero-byte write on a non-blocking socket is a
                // stall, not progress - keep the bytes parked.
                Ok(0) => return Ok(false),
                Ok(n) => self.off += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        self.pending.clear();
        self.off = 0;
        Ok(true)
    }

    /// Drain the queue through a blocking stream with a bounded write timeout.
    /// The shutdown path runs this after switching the socket back to blocking
    /// so the Shutdown Notification (RFC 5036 section 3.5.1.2.4) reaches the
    /// peer instead of being dropped with the socket.
    fn flush_blocking(&mut self) -> std::io::Result<()> {
        while self.off < self.pending.len() {
            match self.stream.write(&self.pending[self.off..]) {
                Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero)),
                Ok(n) => self.off += n,
                Err(e) => return Err(e),
            }
        }
        self.pending.clear();
        self.off = 0;
        Ok(())
    }

    /// Bytes still queued for the peer.
    fn queued(&self) -> usize {
        self.pending.len() - self.off
    }
}

/// The blocking final flush one closing connection owes its peer:
/// switch the stream back to blocking (a non-blocking write returns
/// `WouldBlock` the moment the send buffer is full and drops the
/// bytes the queue was carrying), give the write a
/// [`FINAL_FLUSH_WRITE_TIMEOUT`] cap so a peer that is not reading
/// cannot hold the socket past it, then drain and drop. Runs on the
/// drainer thread [`LdpDaemon::flush_conn_blocking`] hands it to.
fn final_flush_blocking(c: Conn<MioTcpStream>) {
    let Conn {
        stream,
        pending,
        off,
    } = c;
    let stream = std::net::TcpStream::from(stream);
    if let Err(e) = stream.set_nonblocking(false) {
        log_warn!(
            Component::Ldp,
            "ldp final flush: non-blocking switch: {}",
            e
        );
        return;
    }
    if let Err(e) = stream.set_write_timeout(Some(FINAL_FLUSH_WRITE_TIMEOUT)) {
        log_warn!(Component::Ldp, "ldp final flush: write timeout: {}", e);
    }
    // The blocking twin of the queued flush, on the std socket the
    // timeout arms - the same `Conn` code path the unit tests pin.
    let mut blocking = Conn {
        stream,
        pending,
        off,
    };
    if let Err(e) = blocking.flush_blocking() {
        log_warn!(
            Component::Ldp,
            "ldp final flush left {} byte(s) queued: {}",
            blocking.queued(),
            e
        );
    }
}

/// Daemon-wide transport state (the engine drives everything else).
struct LdpDaemon {
    engine: LdpEngine,
    /// Sending endpoint (socket2: per-send IP_MULTICAST_IF / TTL).
    udp_tx: Socket,
    /// Receiving endpoint (same UDP socket, duplicated fd).
    udp_rx: UdpSocket,
    /// IPv6 discovery endpoints (RFC 7552); `None` on a v4-only
    /// speaker or when the kernel lacks IPv6.
    udp_tx_v6: Option<Socket>,
    udp_rx_v6: Option<UdpSocket>,
    listener: TcpListener,
    interfaces: Vec<LdpInterface>,
    /// Live session transports. The stream is the mio-registered
    /// socket: reads and writes both go through it (non-blocking;
    /// a full send buffer parks the tail in the queue and adds
    /// WRITABLE interest).
    conns: HashMap<u64, Conn<MioTcpStream>>,
    /// Engine connection id -> mio token index. The reverse map is
    /// [`Self::conn_slots`] (a retired slot carries `None`).
    conn_tokens: HashMap<u64, usize>,
    /// Token index -> engine connection id; `None` for a retired
    /// slot. Indices are append-only (see [`CONN_TOKEN_BASE`]).
    conn_slots: Vec<Option<u64>>,
    next_conn: u64,
    /// The configured local bindings (the LIB half the daemon
    /// advertises downstream-unsolicited), keyed by FEC for O(log n)
    /// membership checks and label lookup. Re-advertised on every new
    /// session (the engine only sends mappings to peers that were
    /// operational when `advertise_mapping` ran).
    ///
    /// Mutated by:
    /// - startup (`run_ldp_daemon`) - initial install from the parsed
    ///   `[[ldp.bind]]` table;
    /// - [`LdpDaemon::drain_rebinds`] - applied [`RebindOp`]s from the
    ///   SIGHUP-driven reload closure keep this in sync with the
    ///   engine + kernel mirror.
    binds: BTreeMap<Prefix, GenericLabel>,
    /// SIGHUP-driven reload queue. The reload closure (set up by
    /// [`run_ldp_daemon`]) pushes [`RebindOp`]s here; the pump drains
    /// it at the top of every iteration so a SIGHUP that lands
    /// between two iterations applies atomically on the next.
    ///
    /// Shared with the closure via `Arc<Mutex<...>` because the
    /// closure runs on the `lr-reload` helper thread (SIGHUP) or an
    /// API connection thread (`reload` command) - never the engine
    /// loop - and the engine is exclusively borrowed by `pump` for
    /// the iteration's duration - the closure cannot call
    /// `engine.advertise_mapping` directly.
    pending_rebinds: Arc<Mutex<Vec<RebindOp>>>,
    /// Peers that reached Operational - iterated on graceful shutdown.
    peers_up: BTreeSet<LdpId>,
    /// Per-targeted-peer UDP/TCP port overrides (`ADDR:PORT` form);
    /// destinations absent from the map use the local LDP port.
    peer_ports: HashMap<IpAddr, u16>,
    counters: Arc<LdpCounters>,
    port: u16,
    /// RFC 5036 section 2.9.2 session authentication built from
    /// `[ldp] md5_key` at startup: `TcpAuth::Md5` when the key is
    /// set, `TcpAuth::None` otherwise. The listener is armed once
    /// (a wildcard `TCP_MD5SIG` key authenticates every inbound
    /// peer - one password serves each potential peer, the RFC
    /// section 2.9.2 model) and every dial connects through
    /// `tcp_auth::connect_auth` so the outbound SYN carries the
    /// MAC. Accepted sockets inherit the key: the kernel matched it
    /// at SYN time and signs the replies with it.
    auth: lr_osroute::tcp_auth::TcpAuth,
    /// Kernel MPLS mirror (`[ldp] install_kernel`, Linux only): a pop
    /// route per local binding label (tail) and an encap route per
    /// learned binding (head) - the LDP counterpart of the BGP-LU
    /// dataplane mirror.
    #[cfg(target_os = "linux")]
    mpls: Option<lr_osroute::mpls_route::MplsNetlink>,
    /// Installed tail in-labels, keyed by prefix (deletion needs the
    /// label when the binding goes away).
    #[cfg(target_os = "linux")]
    tails: HashMap<Prefix, GenericLabel>,
    /// Installed head encap routes, keyed by prefix: (peer label, next
    /// hop) so withdrawals and session teardown reverse the right LSP.
    #[cfg(target_os = "linux")]
    heads: HashMap<Prefix, (GenericLabel, IpAddr)>,
    /// Installed transit swap routes, keyed by prefix: (in-label, next
    /// hop) so next-hop changes replace the right route and teardown
    /// deletes it.
    #[cfg(target_os = "linux")]
    swaps: HashMap<Prefix, (GenericLabel, IpAddr)>,
    /// FIB-lookup cache for swap next hops (address -> resolved
    /// output interface + gateway; `None` = unroutable, logged once).
    #[cfg(target_os = "linux")]
    nh_resolved: HashMap<IpAddr, Option<(u32, Option<IpAddr>)>>,
    /// Peer transport addresses, for the encap-route next hop.
    peers_transport: HashMap<LdpId, IpAddr>,
    /// Peer data-plane addresses (Link adjacency Hello sources), keyed
    /// by peer id. Cached on AdjacencyUp so the session-down teardown
    /// can still resolve the address after the adjacency itself has
    /// expired - the session and adjacency hold timers fire on the
    /// same silence, and the backstop must not race them.
    peers_dataplane: HashMap<LdpId, IpAddr>,
    /// Peers with an active-open dial (RFC 5036 section 2.5.2) still in
    /// flight. The blocking `TcpStream::connect_timeout` runs on a
    /// helper thread so the engine loop keeps serving Hellos,
    /// keepalives and inbound sessions while a dial waits out its
    /// 5 s connect timeout - a synchronous dial stalled every LDP
    /// session on the speaker, not just the one it targeted. A
    /// second `EstablishTransport` for a peer already dialing is
    /// ignored: the in-flight dial's result drives the next state
    /// either way (a connected session, or `on_connect_failed` and
    /// the next Hello retries).
    dialing: BTreeSet<LdpId>,
    /// Completed dials, handed back by the helper threads and
    /// drained once per pump iteration.
    dial_results: mpsc::Receiver<(LdpId, SocketAddr, std::io::Result<TcpStream>)>,
    /// The dial-result sender the helper threads hold.
    dial_tx: mpsc::Sender<(LdpId, SocketAddr, std::io::Result<TcpStream>)>,
    /// The loop's waker. The dial threads wake the poll after handing
    /// their result over, so a completed connect is adopted at the
    /// next head instead of at the next timer deadline.
    waker: Arc<Waker>,
}

/// Entry point from `daemon.rs`.
pub(super) fn run_ldp_daemon(cfg: &DaemonConfig, rid: RouterId) -> ExitCode {
    let port = cfg.ldp_port;
    let local_id = LdpId::new(rid.to_v4_bytes(), 0);

    // ---- RFC 5036 section 2.9.2 session authentication: one RFC 2385
    // password for every session the speaker opens or accepts.
    // `finalize` already refused the empty and over-length spellings;
    // the build here fails closed anyway so a config that reached the
    // daemon without finalization (a test fixture) cannot silently
    // run unauthenticated. ----
    let auth = match &cfg.ldp_md5_key {
        Some(k) => match lr_osroute::tcp_auth::TcpAuth::md5(k.as_bytes().to_vec()) {
            Ok(a) => a,
            Err(e) => {
                log_error!(Component::Ldp, "ldp md5_key is unusable: {e}");
                return ExitCode::from(1);
            }
        },
        None => lr_osroute::tcp_auth::TcpAuth::None,
    };

    // ---- Resolve discovery interfaces against the kernel. ----
    let mut interfaces: Vec<LdpInterface> = Vec::new();
    for spec in &cfg.ldp_interfaces {
        let name = spec.label().to_string();
        let addrs = match interface_v4_addrs(&name) {
            Ok(a) => a,
            Err(e) => {
                log_warn!(Component::Daemon, "ldp interface {}: {}", name, e);
                return ExitCode::from(1);
            }
        };
        if addrs.is_empty() {
            log_warn!(Component::Daemon, "ldp interface {}: no IPv4 address", name);
            return ExitCode::from(1);
        }
        let ifindex = ifindex_of(&name).unwrap_or_default();
        let v6_addrs = interface_v6_addrs(&name).unwrap_or_default();
        let v6_globals = v6_addrs.iter().filter(|a| a.is_global_unicast()).count();
        log_info!(
            Component::Ldp,
            "ldp interface {} - discovery on {} ({} address(es), IPv6: {} global, {} link-local)",
            name,
            std::net::Ipv4Addr::from(ALL_ROUTERS_V4),
            addrs.len(),
            v6_globals,
            v6_addrs.iter().filter(|a| a.is_link_local()).count()
        );
        interfaces.push(LdpInterface {
            name,
            addrs: addrs.into_iter().map(|a| a.addr).collect(),
            last_hello_ms: 0,
            ifindex,
            v6_addrs,
            last_v6_hello_ms: 0,
        });
    }

    // ---- Transport address: explicit, else the first interface's
    // primary address (the TCP endpoint peers connect back to). ----
    let transport: IpAddr = match cfg.ldp_transport.as_deref() {
        Some(t) => match IpAddr::from_str(t) {
            Ok(a) => a,
            Err(_) => {
                log_error!(Component::Daemon, "invalid ldp transport address: {}", t);
                return ExitCode::from(2);
            }
        },
        None => {
            match interfaces.first().and_then(|i| i.addrs.first()) {
                Some(a) => IpAddr::V4(a.octets()),
                None => {
                    // Targeted-only deployments must name the transport
                    // address explicitly.
                    log_warn!(
                        Component::Daemon,
                        "--protocol ldp without interfaces needs --ldp-transport"
                    );
                    return ExitCode::from(2);
                }
            }
        }
    };

    // ---- UDP discovery sockets (one per address family). ----
    let (udp_tx, udp_rx) = match bind_ldp_udp(port, &interfaces) {
        Ok(u) => u,
        Err(e) => {
            log_error!(
                Component::Ldp,
                "ldp UDP bind :{} failed: {} (port < 1024 needs root \
                 or a user/network namespace; use --ldp-port to override)",
                port,
                e
            );
            return ExitCode::from(1);
        }
    };
    let (udp_tx_v6, udp_rx_v6) = match bind_ldp_udp_v6(port, &interfaces) {
        Ok(u) => u,
        Err(e) => {
            log_error!(
                Component::Ldp,
                "ldp IPv6 UDP bind :{} failed: {} (continuing IPv4-only)",
                port,
                e
            );
            (None, None)
        }
    };

    // ---- TCP session listener: dual-stack (IPV6_V6ONLY=0) when the
    // speaker has an IPv6 transport address, so one socket serves
    // both families; otherwise plain IPv4. ----
    let dual_stack = udp_tx_v6.is_some();
    let listener = if dual_stack {
        // Bind via socket2 so the SYN-ACKs the listener's kernel
        // generates carry the GTSM hop limit (the accepted sockets set
        // their own below). The receive-side min-TTL filter
        // (IPV6_MINHOPCOUNT) is armed after listen() via
        // `arm_listener_gtsm`; it filters only native IPv6 SYNs, so
        // IPv4-mapped sessions on the dual-stack socket (which the
        // kernel routes through the v4 stack) are not affected.
        match Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)) {
            Ok(s) => {
                set_v6_session_hops(&s);
                // Restart-friendly: rebind while old connections sit in
                // TIME_WAIT (macOS rejects that without the flag).
                let _ = s.set_reuse_address(true);
                match s.bind(
                    &std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)).into(),
                ) {
                    Ok(()) => match s.listen(128) {
                        Ok(()) => {
                            let listener = TcpListener::from(s);
                            // RFC 7552 section 9: arm the receive-side GTSM
                            // filter on the listener so inbound native
                            // IPv6 SYNs that arrive with a hop limit
                            // below 255 are dropped by the kernel
                            // (matching FRR ldpd's default
                            // `nbr_gtsm_enabled` for AF_INET6). On a
                            // dual-stack listener `IPV6_MINHOPCOUNT`
                            // filters only native v6 packets - v4-mapped
                            // sessions are routed through the v4 stack
                            // and bypass this filter. Accepted sockets
                            // inherit the policy. On kernels without
                            // `IPV6_MINHOPCOUNT` support the call
                            // returns `Unsupported`; the outbound TTL
                            // is still set, and the receive side stays
                            // fail-open (the historical behaviour).
                            if let Err(e) = arm_listener_gtsm(&listener, &Gtsm::single_hop()) {
                                log_warn!(
                                    Component::Ldp,
                                    "ldp v6 GTSM receive-side filter not \
                                     enforced: {} (outbound TTL still set; \
                                     receive side stays fail-open)",
                                    e
                                );
                            }
                            listener
                        }
                        Err(e) => {
                            log_error!(
                                Component::Daemon,
                                "ldp TCP listen [::]:{} failed: {}",
                                port,
                                e
                            );
                            return ExitCode::from(1);
                        }
                    },
                    Err(e) => {
                        log_error!(
                            Component::Daemon,
                            "ldp TCP bind [::]:{} failed: {}",
                            port,
                            e
                        );
                        return ExitCode::from(1);
                    }
                }
            }
            Err(e) => {
                log_error!(
                    Component::Daemon,
                    "ldp TCP socket [::]:{} failed: {}",
                    port,
                    e
                );
                return ExitCode::from(1);
            }
        }
    } else {
        match super::bind_tcp_reuse(std::net::SocketAddr::from((
            std::net::Ipv4Addr::UNSPECIFIED,
            port,
        ))) {
            Ok(l) => l,
            Err(e) => {
                log_error!(Component::Daemon, "ldp TCP bind :{} failed: {}", port, e);
                return ExitCode::from(1);
            }
        }
    };
    if let Err(e) = listener.set_nonblocking(true) {
        log_error!(Component::Daemon, "ldp listener nonblocking: {}", e);
        return ExitCode::from(1);
    }
    // RFC 5036 section 2.9.2 / RFC 2385: arm the wildcard TCP MD5 key so the
    // kernel authenticates inbound sessions (a SYN with no or a wrong
    // MAC is dropped with no response - the RFC section 2.9.2 behaviour) and
    // signs the SYN-ACKs. One key authenticates every peer; accepted
    // sockets inherit it. A kernel without `TCP_MD5SIG` fails the
    // startup instead of running the configured authentication
    // fail-open - the same posture the BGP listener arming takes.
    if let Err(e) = lr_osroute::tcp_auth::arm_listener(&listener, &auth) {
        log_error!(Component::Daemon, "ldp session-auth arming failed: {e}");
        return ExitCode::from(1);
    }
    if !auth.is_none() {
        log_info!(
            Component::Ldp,
            "ldp session auth armed ({})",
            auth.describe()
        );
    }

    // ---- Local bindings (parsed before the engine: their labels are
    // reserved out of the transit allocator's range). ----
    //
    // `parse_ldp_binds` is the same helper the SIGHUP-driven reload
    // closure uses, so the startup and reload paths cannot drift
    // apart on the parsing shape (a regression that changed one
    // would surface as a failing diff against the other).
    let binds: BTreeMap<Prefix, GenericLabel> = match parse_ldp_binds(cfg) {
        Ok(b) => b,
        Err(e) => {
            log_warn!(Component::Daemon, "{e}");
            return ExitCode::from(1);
        }
    };
    for (prefix, label) in &binds {
        log_info!(
            Component::Daemon,
            "ldp binding {} label {}",
            prefix,
            label.0
        );
    }

    // ---- Engine. ----
    let mut engine_cfg = LdpEngineConfig::new(local_id, transport);
    engine_cfg.keepalive_time = cfg.ldp_keepalive_time;
    engine_cfg.link_hello_hold = cfg.ldp_link_hold;
    engine_cfg.targeted_hello_hold = cfg.ldp_targeted_hold;
    // RFC 5036 section 2.8: Loop Detection is a per-domain option - the Init
    // proposes the D bit and received attributes are checked per
    // section 3.4.4.1/A.2.6 when it is on.
    engine_cfg.loop_detection = cfg.ldp_loop_detection;
    engine_cfg.hop_count_limit = cfg.ldp_loop_hc_limit;
    engine_cfg.path_vector_limit = cfg.ldp_loop_pv_limit;
    // RFC 5036 section 3.5.7.1.1 transit-LSR allocation: one local label per
    // learned FEC, re-advertised upstream; the explicitly configured
    // binding labels are reserved out of the allocation range.
    engine_cfg.transit_allocation = cfg.ldp_transit_allocation;
    engine_cfg.label_min = cfg.ldp_label_min;
    engine_cfg.label_max = cfg.ldp_label_max;
    engine_cfg.reserved_labels = binds.values().map(|l| l.0).collect();
    // RFC 3478 graceful restart: advertise the FT Session TLV and
    // retain a failed peer's bindings (section 3.3) when enabled.
    engine_cfg.graceful_restart = cfg.ldp_graceful_restart;
    engine_cfg.gr_reconnect_ms = cfg.ldp_gr_reconnect_ms;
    engine_cfg.gr_recovery_ms = cfg.ldp_gr_recovery_ms;
    // Targeted peers: `ADDR`, `ADDR:PORT` or `[V6]:PORT`. The engine
    // deals in addresses; a port override means that peer runs its LDP
    // transport on a different port (asymmetric deployments on shared
    // hosts) - Hellos and the TCP connect go there instead of the
    // local port.
    let mut targeted_addrs: Vec<IpAddr> = Vec::new();
    let mut peer_ports: HashMap<IpAddr, u16> = HashMap::new();
    for peer in &cfg.ldp_targeted {
        let Some(spec) = peer.address.as_deref() else {
            continue; // finalize() already rejected this
        };
        let bad = || format!("invalid ldp targeted peer '{spec}'");
        let Some((addr_part, port_part)) = crate::daemon_config::parse_targeted_spec(spec) else {
            log_error!(Component::Ldp, "{}", bad());
            return ExitCode::from(2);
        };
        targeted_addrs.push(addr_part);
        if let Some(port) = port_part {
            peer_ports.insert(addr_part, port);
        }
        log_info!(Component::Ldp, "ldp targeted peer {}", peer.label());
    }
    engine_cfg.targeted_peers = targeted_addrs;

    // RFC 7552 section 6.1 rule 5: the IPv6 transport address is a global
    // unicast address - explicit, else the first interface GUA.
    let v6_transport: Option<IpAddr> = match cfg.ldp_transport_v6.as_deref() {
        Some(t) => match parse_addr(t) {
            Some(a) => Some(a),
            None => {
                log_error!(Component::Daemon, "invalid ldp transport-v6 address: {}", t);
                return ExitCode::from(2);
            }
        },
        None => interfaces
            .iter()
            .flat_map(|i| i.v6_addrs.iter())
            .find(|a| a.is_global_unicast())
            .map(|a| IpAddr::V6(a.addr.octets())),
    };
    if let Some(v6) = v6_transport {
        log_info!(Component::Daemon, "ldp IPv6 transport {}", v6);
    }
    engine_cfg.transport_addr_v6 = v6_transport;
    engine_cfg.prefer_ipv6 = cfg.ldp_prefer_ipv6;

    // Address-message contents (section 3.5.5.1 + RFC 7552 section 7.1):
    // interface addresses of both families; the engine scopes per peer.
    let mut interface_ips: Vec<IpAddr> = interfaces
        .iter()
        .flat_map(|i| i.addrs.iter())
        .map(|a| IpAddr::V4(a.octets()))
        .collect();
    interface_ips.extend(
        interfaces
            .iter()
            .flat_map(|i| i.v6_addrs.iter())
            .filter(|a| a.is_global_unicast())
            .map(|a| IpAddr::V6(a.addr.octets())),
    );
    interface_ips.sort();
    interface_ips.dedup();
    interface_ips.push(transport);
    engine_cfg.interface_addresses = interface_ips;
    let mut engine = LdpEngine::new(engine_cfg);

    // Register the local bindings in the LIB before any session comes
    // up: the transit allocator consults the advertised half to keep
    // its hands off egress FECs, and section 3.5.7.1.1 #1 advertises a
    // recognized FEC once a session is operational (the SessionUp
    // handler re-pushes below).
    for (prefix, label) in &binds {
        engine.advertise_mapping(*prefix, *label);
    }

    // Privileged work is done (both sockets bound): honor the privilege
    // drop before the loop touches any network input.
    if let Err(e) = crate::do_privdrop(cfg) {
        log_warn!(Component::Daemon, "{}", e);
        return ExitCode::from(1);
    }

    // ---- Runtime API + signals. ----
    let router = Arc::new(RwLock::new(DefaultRouter::new()));
    // The `[[static.route]]` table installs into the daemon's Loc-RIB
    // at startup (BIRD `protocol static`, FRR `ip route`) - the queue
    // the drain comment names - so a static route reaches the kernel
    // mirror an `install_kernel` daemon runs, and a reload re-applies
    // the table through the same diff every other daemon runs. The
    // `[[redistribute]]` and `[[aggregate]]` tables stay with the
    // engines that serve them (the LDP daemon runs none).
    {
        let mut r = router.write().unwrap();
        for spec in &cfg.static_routes {
            let Some(text) = spec.prefix.as_deref() else {
                continue; // finalize() already rejected this
            };
            let Ok(prefix) = text.parse::<Prefix>() else {
                continue;
            };
            let family = match prefix.addr {
                lr_core::addr::IpAddr::V4(_) => lr_core::nlri::NlriFamily::IPV4_UNICAST,
                lr_core::addr::IpAddr::V6(_) => lr_core::nlri::NlriFamily::IPV6_UNICAST,
            };
            let next_hop = spec
                .next_hop
                .as_deref()
                .and_then(|s| s.parse::<lr_core::addr::IpAddr>().ok());
            r.install_static(prefix, family, next_hop, spec.metric.unwrap_or(0), spec.tag);
        }
    }
    let counters = Arc::new(LdpCounters::new());
    let running = Arc::new(AtomicBool::new(true));
    // daemon-wide drain: install the drain gate on the
    // router's import chain BEFORE the Runtime takes ownership of
    // the Arc. The LDP daemon's queue is its [[static.route]] +
    // LDP label bindings (the latter via the FEC mapping table).
    let shutdown = crate::build_shutdown(cfg, &router);

    // SIGHUP-driven reload: the LDP daemon now re-applies
    // the `[[ldp.bind]]` table at runtime instead of returning the
    // "configuration reload is not supported yet" line. The closure
    // re-parses the config file (the same `load_config_file` startup
    // uses), computes the diff between the freshly-parsed `ldp_binds`
    // and the live `current_binds` set, and pushes one `RebindOp` per
    // change onto the `pending_rebinds` queue. The pump's drainer
    // (`LdpDaemon::drain_rebinds`) applies the ops against the engine
    // and the kernel MPLS mirror on the next iteration.
    //
    // The closure captures the shared queue + current-binds set plus
    // the config path and dialect the daemon was started with
    // (mirroring the BGP daemon's `reload_config` shape) so a BIRD/
    // FRR-loaded daemon re-parses through the same dialect path
    // startup used. A parse or finalize failure aborts the reload
    // (the operator's existing config keeps running) and surfaces in
    // the daemon's log stream and the API `reload` reply.
    //
    // The session table, transit bookkeeping and interface set are
    // out of scope for this slice - those need a real diff/apply pass
    // (a session-up handler has to re-evaluate the targeted-peer list
    // against the new config, etc.) and are tracked as a separate
    // follow-up. The `[[ldp.bind]]` slice is the operator's
    // highest-frequency reload: a label change, a new FEC, or a
    // removed FEC all flow through here.
    //
    // Every key outside the bind table is therefore restart-required
    // - and the reload says so instead of ignoring the edit: the
    // daemon snapshots the file's own LDP surface at startup (see
    // [`LdpStaticSurface`]) and each SIGHUP reports the groups whose
    // file values moved, so an operator who edits `keepalive_time`
    // and SIGHUPs sees "requires a restart" rather than a silent
    // no-op.
    let pending_rebinds: Arc<Mutex<Vec<RebindOp>>> = Arc::new(Mutex::new(Vec::new()));
    let current_binds: Arc<Mutex<BTreeMap<Prefix, GenericLabel>>> =
        Arc::new(Mutex::new(binds.clone()));
    let runtime = Arc::new(crate::Runtime {
        event_bus: lr_router::event_bus::EventBus::new(),
        kernel_mirror: std::sync::OnceLock::new(),
        reload_gate: Arc::new(Mutex::new(())),
        reload_in_flight: Arc::new(AtomicBool::new(false)),
        reload: Arc::new({
            let pending_rebinds = Arc::clone(&pending_rebinds);
            let current_binds = Arc::clone(&current_binds);
            let config_path = cfg.config_path.clone();
            let config_dialect = cfg.config_dialect.clone();
            let reload_router = Arc::clone(&router);
            // The `[shutdown]` block the daemon booted with - the
            // drain controller is a startup-only install, and the
            // receipt the reload contract owes the block.
            let shutdown_surface = crate::daemon_static_surface::ShutdownSurface::of(cfg);
            // The reload seeds the fresh parse with the identity this
            // daemon booted with - protocol `ldp`, the startup
            // router-id and local AS (flags included).
            let identity = crate::daemon_config::ReloadIdentity::from_config(cfg);
            // The startup file's own LDP surface (file-only - flags
            // never enter it), captured with the same parse shape the
            // reload uses so an unedited file compares equal and never
            // raises a restart-required line.
            let static_surface = match config_path.as_deref() {
                Some(path) => {
                    match ldp_static_surface_of_file(path, config_dialect.as_deref(), &identity) {
                        Some(surface) => Some(surface),
                        None => {
                            log_warn!(
                                Component::Ldp,
                                "cannot snapshot the config file's LDP surface; \
                             reloads will not report restart-required keys"
                            );
                            None
                        }
                    }
                }
                None => None,
            };
            // The daemon-owned surfaces no reload re-applies (the API
            // socket, the metrics endpoint, the kernel mirror, the
            // privilege drop, startup-only protocol config): the
            // startup file's own snapshot, so a SIGHUP that edits one
            // of those keys answers with a restart-required line
            // instead of applying nothing in silence. The BMP sender
            // is a BGP engine construct - never on an LDP daemon.
            let surface_engines =
                crate::daemon_static_surface::SurfaceEngines::from_protocols(&["ldp"]);
            let daemon_surface_base = config_path.as_deref().and_then(|path| {
                crate::daemon_static_surface::DaemonStaticSurface::of_file(
                    path,
                    config_dialect.as_deref(),
                    &identity,
                    surface_engines,
                )
            });
            move || {
                let mut lines = reload_ldp_binds(
                    config_path.as_deref(),
                    config_dialect.as_deref(),
                    identity.clone(),
                    static_surface.as_ref(),
                    &pending_rebinds,
                    &current_binds,
                    Some(&reload_router),
                    Some(&shutdown_surface),
                );
                // The daemon-owned surfaces the reload does not
                // re-apply (the API socket, the metrics endpoint, the
                // kernel mirror, the privilege drop, startup-only
                // protocol config): one restart-required line per
                // changed group, diffed against the startup file's
                // own snapshot (a file-only parse, so a flag that set
                // a key never enters the comparison). A steady-state
                // reload over an unedited file stays quiet.
                if let (Some(base), Some(path)) =
                    (daemon_surface_base.as_ref(), config_path.as_deref())
                {
                    if let Some(fresh) = crate::daemon_static_surface::DaemonStaticSurface::of_file(
                        path,
                        config_dialect.as_deref(),
                        &identity,
                        surface_engines,
                    ) {
                        lines.extend(crate::daemon_static_surface::static_surface_lines(
                            &fresh, base,
                        ));
                    }
                }
                lines
            }
        }),
        router: Arc::clone(&router),
        running: Arc::clone(&running),
        status_lines: Arc::new({
            let counters = Arc::clone(&counters);
            move || {
                vec![
                    format!(
                        "ldp-adjacencies {}",
                        counters.adjacencies.load(Ordering::Relaxed)
                    ),
                    format!("ldp-sessions {}", counters.sessions.load(Ordering::Relaxed)),
                    format!(
                        "ldp-mappings-learned {}",
                        counters.mappings_learned.load(Ordering::Relaxed)
                    ),
                    format!(
                        "ldp-mappings-withdrawn {}",
                        counters.mappings_withdrawn.load(Ordering::Relaxed)
                    ),
                    format!(
                        "ldp-transit-labels {}",
                        counters.transit_labels.load(Ordering::Relaxed)
                    ),
                ]
            }
        }),
        roa_len: None,
        roa_store: None,
        peer_health_table: None,
        filter_metrics: Mutex::new(None),
        session_idents: Arc::new(Mutex::new(HashMap::new())),
        engine_reloads: Arc::new(Mutex::new(Vec::new())),
        protocol_views: Arc::new(crate::proto_views::ProtoViews::new()),
        shutdown,
        speaker_identity: RwLock::new((cfg.local_as, cfg.router_id.clone())),
    });
    if let Err(sig) = crate::signal::init() {
        log_error!(
            Component::Daemon,
            "cannot install signal handlers (signal {})",
            sig
        );
        return ExitCode::from(1);
    }
    if let Err(e) = crate::spawn_api(cfg, &runtime) {
        log_warn!(Component::Daemon, "{}", e);
        return ExitCode::from(1);
    }
    if let Err(e) = crate::spawn_metrics(cfg, &runtime) {
        log_warn!(Component::Daemon, "{}", e);
        return ExitCode::from(1);
    }

    #[cfg(target_os = "linux")]
    let mpls = if cfg.ldp_install_kernel {
        match lr_osroute::mpls_route::MplsNetlink::connect() {
            Ok(t) => {
                log_info!(
                    Component::Osroute,
                    "mpls route table connected - installing LDP LSPs"
                );
                Some(t)
            }
            Err(e) => {
                log_warn!(
                    Component::Osroute,
                    "mpls route table unavailable ({}); LSP install disabled",
                    e
                );
                None
            }
        }
    } else {
        None
    };

    // The dial channel: helper threads hand completed active opens
    // back to the engine loop (drained once per pump iteration).
    let (dial_tx, dial_results) = mpsc::channel();

    // ---- The event loop's poll. ----
    //
    // One `mio::Poll` drives every transport surface: both UDP
    // discovery sockets, the TCP listener and every session stream
    // registered readable (writable only while a partial write is
    // parked). The poll timeout is the earliest timer deadline - the
    // engine's own timers plus the per-interface link-Hello cadence -
    // so an idle daemon sleeps in one `poll` until a datagram, a
    // connection or a timer is due instead of waking ten times a
    // second on the old 100 ms cadence. Created here so the daemon
    // state below can hold the dial threads' waker.
    let mut poll = match Poll::new() {
        Ok(p) => p,
        Err(e) => {
            log_error!(Component::Ldp, "mio::Poll::new: {e}");
            return ExitCode::from(1);
        }
    };
    let registry = match poll.registry().try_clone() {
        Ok(r) => r,
        Err(e) => {
            log_error!(Component::Ldp, "mio registry clone: {e}");
            return ExitCode::from(1);
        }
    };
    let waker = match Waker::new(&registry, Token(WAKER_TOKEN)) {
        Ok(w) => Arc::new(w),
        Err(e) => {
            log_error!(Component::Ldp, "mio::Waker::new: {e}");
            return ExitCode::from(1);
        }
    };

    let mut daemon = LdpDaemon {
        engine,
        udp_tx,
        udp_rx,
        udp_tx_v6,
        udp_rx_v6,
        listener,
        interfaces,
        conns: HashMap::new(),
        conn_tokens: HashMap::new(),
        conn_slots: Vec::new(),
        next_conn: 1,
        binds,
        pending_rebinds,
        peers_up: BTreeSet::new(),
        peer_ports,
        counters,
        port,
        auth,
        dialing: BTreeSet::new(),
        dial_results,
        dial_tx,
        waker: Arc::clone(&waker),
        #[cfg(target_os = "linux")]
        mpls,
        #[cfg(target_os = "linux")]
        tails: HashMap::new(),
        #[cfg(target_os = "linux")]
        heads: HashMap::new(),
        #[cfg(target_os = "linux")]
        swaps: HashMap::new(),
        #[cfg(target_os = "linux")]
        nh_resolved: HashMap::new(),
        peers_transport: HashMap::new(),
        peers_dataplane: HashMap::new(),
    };

    // Tail half of the kernel mirror: local bindings deliver locally
    // (the kernel's own explicit-null shape) once MPLS is enabled.
    #[cfg(target_os = "linux")]
    {
        let binds = daemon.binds.clone();
        for (prefix, label) in &binds {
            daemon.install_tail(prefix, *label);
        }
    }

    // Readiness registration runs on clones of the receive endpoints;
    // the send paths keep their socket2 sockets untouched (the Babel
    // loop's arrangement - an event on the clone is an event on the
    // socket the loop drains).
    if let Ok(dup) = daemon.udp_rx.try_clone() {
        let mut mio_udp = mio::net::UdpSocket::from_std(dup);
        if let Err(e) = registry.register(&mut mio_udp, Token(UDP_V4_TOKEN), Interest::READABLE) {
            log_error!(Component::Ldp, "mio register (udp v4): {e}");
        }
    }
    if let Some(rx_v6) = daemon.udp_rx_v6.as_ref() {
        if let Ok(dup) = rx_v6.try_clone() {
            let mut mio_udp = mio::net::UdpSocket::from_std(dup);
            if let Err(e) = registry.register(&mut mio_udp, Token(UDP_V6_TOKEN), Interest::READABLE)
            {
                log_error!(Component::Ldp, "mio register (udp v6): {e}");
            }
        }
    }
    if let Ok(dup) = daemon.listener.try_clone() {
        let mut mio_listener = mio::net::TcpListener::from_std(dup);
        if let Err(e) =
            registry.register(&mut mio_listener, Token(LISTENER_TOKEN), Interest::READABLE)
        {
            log_error!(Component::Ldp, "mio register (listener): {e}");
        }
    }

    // ---- Main loop. ----
    //
    // Signal latency: the loop sleeps until a deadline, so the signal
    // handler's flag needs a prod. This watcher thread peeks (never
    // takes - `dispatch_signals` owns the consume) at the cadence
    // every other daemon surface offers and wakes the poll, which
    // dispatches and acts at its head.
    {
        let running = Arc::clone(&running);
        let waker = Arc::clone(&waker);
        let _ = std::thread::Builder::new()
            .name("lr-ldp-waker".into())
            .spawn(move || {
                while running.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(100));
                    if !running.load(Ordering::Relaxed) || crate::signal::peek_pending() {
                        let _ = waker.wake();
                    }
                }
            });
    }
    let start = std::time::Instant::now();
    log_info!(
        Component::Ldp,
        "ldp main loop started (transport {}, {} interface(s), {} targeted peer(s), \
         transit allocation {})",
        transport,
        daemon.interfaces.len(),
        cfg.ldp_targeted.len(),
        if cfg.ldp_transit_allocation {
            "on"
        } else {
            "off"
        }
    );
    let mut events = Events::with_capacity(256);
    while running.load(Ordering::Relaxed) {
        // Head of the loop: apply what arrived since the last pass
        // (signals, reload ops, dial completions), originate the due
        // link Hellos, service the engine's timers and push every
        // queued byte out.
        crate::dispatch_signals(&runtime);
        if !running.load(Ordering::Relaxed) {
            break;
        }
        let now_ms = start.elapsed().as_millis() as u64;
        let now = Instant::from_millis(now_ms);
        daemon.pump(now_ms, now, &registry);
        // Sleep until the earliest deadline or the next event.
        let now_ms = start.elapsed().as_millis() as u64;
        let timeout = daemon.poll_timeout(now_ms);
        events.clear();
        if let Err(e) = poll.poll(&mut events, Some(timeout)) {
            log_warn!(Component::Ldp, "mio poll: {e}");
        }
        if !running.load(Ordering::Relaxed) {
            break;
        }
        // The event burst: each readable socket is drained exactly
        // (level-triggered registration re-reports what lands between
        // the drain and the next poll); a writable event flushes the
        // parked queue of a stalled send. The loop then returns to the
        // head, which services the timers the input armed and flushes
        // the output it produced.
        let now_ms = start.elapsed().as_millis() as u64;
        let now = Instant::from_millis(now_ms);
        for event in events.iter() {
            let token = event.token().0;
            if token == WAKER_TOKEN {
                // Signals or a dial completion; the head handles both.
                continue;
            }
            if token == UDP_V4_TOKEN {
                daemon.drain_udp_v4(now);
            } else if token == UDP_V6_TOKEN {
                daemon.drain_udp_v6(now);
            } else if token == LISTENER_TOKEN {
                daemon.accept_ready(&registry);
            } else if let Some(idx) = token.checked_sub(CONN_TOKEN_BASE) {
                daemon.conn_ready(
                    idx,
                    now,
                    event.is_readable(),
                    event.is_writable(),
                    &registry,
                );
            }
        }
        if !events.is_empty() {
            let now_ms = start.elapsed().as_millis() as u64;
            let now = Instant::from_millis(now_ms);
            daemon.handle_events(now, &registry);
            daemon.flush_tcp(now, &registry);
            daemon.flush_udp();
        }
    }

    // Graceful shutdown: targeted Shutdown to every live session, then
    // deliver the queued bytes before the sockets go away.
    let now = Instant::from_millis(start.elapsed().as_millis() as u64);
    daemon.shutdown(now, &registry);
    log_info!(Component::Daemon, "ldp shutdown complete");
    ExitCode::SUCCESS
}

/// Bind the UDP discovery socket: one wildcard socket on the LDP port,
/// joined to the all-routers group on every interface. Multicast loop
/// is disabled so a speaker never feeds its own Hellos back into the
/// engine (the engine keys adjacencies by UDP source address, and a
/// looped-back Hello would masquerade as a foreign peer). Returns the
/// sending endpoint (socket2 - per-send multicast egress selection)
/// and a duplicated receiving endpoint (std I/O surface).
fn bind_ldp_udp(port: u16, interfaces: &[LdpInterface]) -> std::io::Result<(Socket, UdpSocket)> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    let bind_addr = std::net::SocketAddr::from((std::net::Ipv4Addr::UNSPECIFIED, port));
    sock.bind(&bind_addr.into())?;
    let group = std::net::Ipv4Addr::from(ALL_ROUTERS_V4);
    for iface in interfaces {
        // Join through every address: multi-addressed interfaces then
        // accept link discovery on each subnet.
        for addr in &iface.addrs {
            if let Err(e) = sock.join_multicast_v4(&group, addr) {
                log_warn!(
                    Component::Ldp,
                    "ldp multicast join {} on {}: {} (link discovery \
                     may not receive Hellos on this interface)",
                    group,
                    iface.name,
                    e
                );
            }
        }
    }
    sock.set_multicast_loop_v4(false)?;
    let rx: UdpSocket = sock.try_clone()?.into();
    rx.set_nonblocking(true)?;
    Ok((sock, rx))
}

/// RFC 7552 section 9 (with RFC 6720): GTSM on the LDPoIPv6 session transport
/// is recommended - FRR ldpd enforces it by default on IPv6 sessions
/// (`nbr_gtsm_enabled` returns true for AF_INET6), dropping session
/// TCP packets that arrive with a hop limit below 255. Every TCP
/// socket riding an IPv6 LDP session therefore sends with hop limit
/// 255: the listener (so the SYN-ACK passes the peer's check), the
/// accepted sockets (SYN-ACK options are not inherited), and active
/// connects. The peer's SYN-ACK similarly arrives at 255 only if it
/// does the same.
///
/// The receive-side min-TTL filter (`IPV6_MINHOPCOUNT = 255`) is the
/// listener's job and is armed separately by `arm_listener_gtsm`
/// after the listener is created - see the dual-stack listener
/// setup in [`run_ldp_daemon`]. Accepted sockets inherit the
/// filter; this function only re-arms the outbound hop limit on
/// accepted sockets and active connectors, which the kernel does
/// not inherit from the listener.
fn set_v6_session_hops(sock: &Socket) {
    if let Err(e) = sock.set_unicast_hops_v6(255) {
        log_error!(
            Component::Ldp,
            "ldp IPv6 session hop limit 255 failed: {} (interop with \
             GTSM-enforcing peers may need an explicit gtsm disable)",
            e
        );
    }
}

fn bind_ldp_udp_v6(
    port: u16,
    interfaces: &[LdpInterface],
) -> std::io::Result<(Option<Socket>, Option<UdpSocket>)> {
    if !interfaces.iter().any(|i| !i.v6_addrs.is_empty()) {
        return Ok((None, None));
    }
    let sock = match Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => return Ok((None, None)),
        Err(e) => return Err(e),
    };
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    // The dual-stack TCP listener relies on V6ONLY=0; keep this UDP
    // socket IPv6-only so the v4 socket stays the sole v4 endpoint.
    // IPV6_V6ONLY must be set before the bind (Linux rejects the
    // change on a bound socket with EINVAL).
    sock.set_only_v6(true)?;
    let bind_addr = std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port));
    sock.bind(&bind_addr.into())?;
    let group = std::net::Ipv6Addr::from(ALL_ROUTERS_V6);
    for iface in interfaces {
        if iface.v6_addrs.is_empty() || iface.ifindex == 0 {
            continue;
        }
        if let Err(e) = sock.join_multicast_v6(&group, iface.ifindex) {
            log_warn!(
                Component::Ldp,
                "ldp IPv6 multicast join ff02::2 on {}: {} (link discovery \
                 may not receive Hellos on this interface)",
                iface.name,
                e
            );
        }
    }
    let _ = sock.set_multicast_loop_v6(false);
    let _ = sock.set_multicast_if_v6(0);
    // RFC 7552 section 5.1: "LDP Link Hello packets MUST have their IPv6 Hop
    // Limit set to 255" - the GTSM posture of RFC 5082 section 3, the same
    // rule the receive path below enforces on incoming link Hellos.
    // The socket default covers every multicast (link) Hello this
    // socket sends; a targeted Hello rides the unicast path with the
    // host default, which section 5.2 leaves unconstrained.
    if let Err(e) = sock.set_multicast_hops_v6(255) {
        log_warn!(
            Component::Ldp,
            "ldp IPv6 multicast hop limit 255 rejected: {e} - RFC 7552 section 5.1 \
             receivers will drop our link Hellos"
        );
    }
    let rx: UdpSocket = sock.try_clone()?.into();
    rx.set_nonblocking(true)?;
    // section 5.1: check the hop limit of received link Hellos - the kernel
    // attaches it as an ancillary message (Linux; elsewhere the check
    // degrades to the source-address rules).
    let _ = arm_ttl_rx(&rx, true);
    Ok((Some(sock), Some(rx)))
}

/// Pick the discovery socket a targeted-Hello datagram egresses: an
/// IPv6 destination needs the IPv6 discovery socket (RFC 7552 section 5.2 -
/// the v4 socket answers `EAFNOSUPPORT` for it), an IPv4 destination
/// the v4 one. An IPv6 destination on a host whose IPv6 bind failed
/// is an error the caller surfaces, never a silent drop.
fn targeted_discovery_socket<'a>(
    udp_tx: &'a Socket,
    udp_tx_v6: Option<&'a Socket>,
    dest: std::net::IpAddr,
) -> std::io::Result<&'a Socket> {
    match dest {
        std::net::IpAddr::V4(_) => Ok(udp_tx),
        std::net::IpAddr::V6(_) => udp_tx_v6.ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "no IPv6 discovery socket (the host has no IPv6 transport)",
            )
        }),
    }
}

/// The pure half of [`LdpDaemon::poll_timeout`]: the earliest of the
/// one-second cap, the engine's next timer (reported as milliseconds
/// from `now_ms`) and every interface's next link-Hello due time
/// (v4 always; v6 on the interfaces the daemon originates v6 Hellos
/// on). A deadline already elapsed yields 0 - the loop polls again
/// immediately and services it at the head.
fn ldp_poll_timeout(
    engine_next_ms: Option<u64>,
    link_interval_ms: u64,
    ifaces: &[LdpInterface],
    v6_hellos: bool,
    now_ms: u64,
) -> Duration {
    let mut next = now_ms.saturating_add(POLL_CAP_MS);
    if let Some(ms) = engine_next_ms {
        next = next.min(now_ms.saturating_add(ms));
    }
    for iface in ifaces {
        next = next.min(iface.last_hello_ms.saturating_add(link_interval_ms));
        if v6_hellos && !iface.v6_addrs.is_empty() && iface.ifindex != 0 {
            next = next.min(iface.last_v6_hello_ms.saturating_add(link_interval_ms));
        }
    }
    Duration::from_millis(next.saturating_sub(now_ms))
}

impl LdpDaemon {
    /// One head-of-loop pass: apply what arrived since the last pass
    /// (reload ops, dial completions), originate the due link Hellos,
    /// service the engine's timers, surface its events and push every
    /// queued byte out. The receive side is event-driven - the loop's
    /// poll burst drains the sockets that reported readiness and then
    /// returns here, so the timers the input armed and the output it
    /// produced are serviced without a sleep in between.
    fn pump(&mut self, now_ms: u64, now: Instant, registry: &Registry) {
        // SIGHUP-driven reload: dispatch_signals already ran the
        // reload closure (which pushed [`RebindOp`]s to the queue)
        // before pump() was called. Drain the queue first so the
        // engine + kernel mirror reflect the freshly-reloaded binds
        // before any packet processing sees them - a session that
        // comes up in `handle_events` below sees the new binds, not
        // the stale ones, and a withdrawal that fires against an old
        // label matches the engine's current state.
        self.drain_rebinds();
        self.drain_dials(now, registry);
        self.pump_link_hellos(now_ms);
        self.engine.tick(now);
        self.handle_events(now, registry);
        self.flush_tcp(now, registry);
        self.flush_udp();
    }

    /// The earliest deadline the loop must wake for, from `now_ms`:
    /// the engine's own timer set plus the per-interface link-Hello
    /// cadence the daemon originates (the engine schedules only the
    /// targeted Hellos). Capped at [`POLL_CAP_MS`] so a quiet daemon
    /// still re-checks the world once a second - the wall-clock guard
    /// against a lost deadline.
    fn poll_timeout(&self, now_ms: u64) -> Duration {
        let hold_secs = match self.engine.config().link_hello_hold {
            0 => lr_ldp::DEFAULT_LINK_HELLO_HOLD,
            h => h,
        };
        let interval = (u64::from(hold_secs) * 1000 / 3).max(1);
        let has_v6 = self.udp_tx_v6.is_some() && self.engine.config().transport_addr_v6.is_some();
        ldp_poll_timeout(
            self.engine.next_timer_ms(Instant::from_millis(now_ms)),
            interval,
            &self.interfaces,
            has_v6,
            now_ms,
        )
    }

    /// Drain [`Self::pending_rebinds`] and apply each [`RebindOp`]
    /// against the engine + the kernel MPLS mirror + the live
    /// [`Self::binds`] map. Called once per pump iteration, after
    /// `dispatch_signals` ran the reload closure.
    ///
    /// The queue is drained under one short lock window (the lock
    /// is dropped before the engine calls run so a slow `advertise`
    /// flush doesn't hold the queue closed against a second SIGHUP
    /// arriving on the signal thread).
    ///
    /// Each [`RebindOp`] is applied atomically: the engine call
    /// (`advertise_mapping` / `withdraw_mapping`), the kernel-mirror
    /// install/uninstall (Linux only) and the `binds` map update all
    /// happen together - a failure in one (e.g. kernel mirror
    /// install) leaves the engine state advanced but the kernel
    /// mirror behind, which is the same shape as the startup path
    /// (the daemon's contract is "best-effort install"; the engine
    /// is the source of truth and the kernel mirror is a
    /// best-effort dataplane reflection).
    fn drain_rebinds(&mut self) {
        let ops: Vec<RebindOp> = {
            let mut guard = match self.pending_rebinds.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            std::mem::take(guard.as_mut())
        };
        if ops.is_empty() {
            return;
        }
        for op in ops {
            match op {
                RebindOp::Advertise { prefix, label } => {
                    // RFC 5036 label-space discipline: the binding's
                    // label leaves the transit allocator's pool - the
                    // reload twin of the startup seeding
                    // (`reserved_labels` in `run_ldp`). Without it a
                    // label added mid-run (explicit or auto-picked
                    // inside label_min..=label_max) could later be
                    // handed to a transit FEC: one incoming label, two
                    // FECs. A transit FEC that already holds the value
                    // is displaced onto a fresh label (or withdrawn
                    // when the range is exhausted) - the engine's
                    // event pair moves the kernel mirror with it.
                    if let Some(displaced) = self.engine.reserve_binding_label(label) {
                        log_warn!(
                            Component::Ldp,
                            "binding label {} displaced transit FEC {} onto a fresh \
                             label (the binding claims its value)",
                            label.0,
                            displaced
                        );
                    }
                    self.engine.advertise_mapping(prefix, label);
                    #[cfg(target_os = "linux")]
                    {
                        // A label change for an existing FEC reaches
                        // us as Withdraw + Advertise, so the prior
                        // tail install (under the old label) was
                        // already uninstalled by the matching
                        // RebindOp::Withdraw. A pure add (new FEC)
                        // installs a fresh tail here; a label-change
                        // (the `Occupied` arm of the entry) records
                        // the new label so a future withdraw
                        // uninstalls the right one. The kernel route
                        // is already in place under the new label
                        // (the Withdraw arm deleted the old one).
                        match self.tails.entry(prefix) {
                            std::collections::hash_map::Entry::Occupied(mut e) => {
                                e.insert(label);
                            }
                            std::collections::hash_map::Entry::Vacant(_) => {
                                self.install_tail(&prefix, label);
                            }
                        }
                    }
                    self.binds.insert(prefix, label);
                }
                RebindOp::Withdraw { prefix, label: _ } => {
                    self.engine.withdraw_mapping(prefix);
                    #[cfg(target_os = "linux")]
                    {
                        self.uninstall_tail(&prefix);
                    }
                    self.binds.remove(&prefix);
                }
            }
        }
        // `current_binds` is the closure's source of truth and is
        // updated by the closure before pushing ops; the pump's
        // `binds` field is now in sync with it. No explicit sync
        // here - the closure already wrote the target state to
        // `current_binds` and we applied the diff.
    }

    /// Feed every pending IPv4 UDP datagram into the engine. The
    /// socket reported readable; the drain loop stops at the first
    /// WouldBlock (the level-triggered registration re-reports
    /// anything that lands between the drain and the next poll).
    fn drain_udp_v4(&mut self, now: Instant) {
        let mut buf = [0u8; 65535];
        loop {
            match self.udp_rx.recv_from(&mut buf) {
                Ok((n, from)) => {
                    let from_ip = match from.ip() {
                        std::net::IpAddr::V4(v4) => IpAddr::V4(v4.octets()),
                        std::net::IpAddr::V6(v6) => normalize_v6(v6),
                    };
                    self.engine.feed_udp(now, from_ip, &buf[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    log_warn!(Component::Daemon, "ldp udp recv: {}", e);
                    break;
                }
            }
        }
    }

    /// The IPv6 twin, with the RFC 7552 section 5.1 GTSM check: a link Hello
    /// (link-local source - section 5.2 reserves link-local for link
    /// discovery) MUST carry hop limit 255 and is dropped otherwise.
    /// The hop limit is only known where the kernel exposes it
    /// (Linux); the portable fallback reports `None` and the check
    /// degrades to the source-address rules.
    fn drain_udp_v6(&mut self, now: Instant) {
        let mut buf = [0u8; 65535];
        let Some(rx_v6) = self.udp_rx_v6.as_ref() else {
            return;
        };
        loop {
            match recv_from_with_ttl(rx_v6, &mut buf) {
                Ok(Some((n, from, hop_limit))) => {
                    let from_ip = match from.ip() {
                        std::net::IpAddr::V4(v4) => IpAddr::V4(v4.octets()),
                        std::net::IpAddr::V6(v6) => normalize_v6(v6),
                    };
                    // section 5.2: link-local sources only ever carry link
                    // Hellos, and section 5.1 requires hop limit 255 on them.
                    // Only reject on a KNOWN bad hop limit - the
                    // portable fallback reports `None` and leaves the
                    // verdict to the source-address rules.
                    let link_local = match from.ip() {
                        std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
                        _ => false,
                    };
                    if link_local && hop_limit.is_some_and(|h| h != 255) {
                        log_warn!(
                            Component::Ldp,
                            "ldp dropped IPv6 Hello from {} (hop limit {:?} != 255, RFC 7552 section 5.1)",
                            from.ip(),
                            hop_limit
                        );
                        continue;
                    }
                    self.engine.feed_udp(now, from_ip, &buf[..n]);
                }
                Ok(None) => break,
                Err(BfdTransportError::Os { errno: 11, .. }) => break, // EAGAIN
                Err(e) => {
                    log_warn!(Component::Daemon, "ldp udp6 recv: {}", e);
                    break;
                }
            }
        }
    }

    /// Accept every passive connection the listener has queued. The
    /// socket reported readable; the drain loop stops at the first
    /// WouldBlock. Each accepted stream is registered readable under
    /// its own token before the engine learns of it, so the first
    /// bytes the peer sends cannot race the registration.
    fn accept_ready(&mut self, registry: &Registry) {
        while let Ok((stream, peer)) = self.listener.accept() {
            log_info!(Component::Ldp, "accepted connection from {}", peer);
            let _ = stream.set_nonblocking(true);
            // RFC 7552 section 9: session TCPs over IPv6 send with the GTSM
            // hop limit (accepted sockets do not inherit the
            // listener's hop-limit option). v4-mapped endpoints are
            // IPv4 sessions, not IPv6 ones.
            let peer_v6 = match peer.ip() {
                std::net::IpAddr::V6(v6) => v6.to_ipv4().is_none(),
                std::net::IpAddr::V4(_) => false,
            };
            if peer_v6 {
                let sock = Socket::from(stream);
                set_v6_session_hops(&sock);
                let s = TcpStream::from(sock);
                let _ = s.set_nonblocking(true);
                let local = s
                    .local_addr()
                    .map(|a| match a.ip() {
                        std::net::IpAddr::V4(v4) => IpAddr::V4(v4.octets()),
                        std::net::IpAddr::V6(v6) => normalize_v6(v6),
                    })
                    .unwrap_or(IpAddr::V4([0, 0, 0, 0]));
                let conn = self.next_conn;
                self.next_conn += 1;
                self.conns
                    .insert(conn, Conn::new(MioTcpStream::from_std(s)));
                self.register_conn(conn, registry);
                self.engine.on_accepted(conn, local);
                continue;
            }
            // The accepted socket's local address fixes the session's
            // address family (RFC 7552 section 7.1); normalize v4-mapped
            // endpoints back to IPv4.
            let local = stream
                .local_addr()
                .map(|a| match a.ip() {
                    std::net::IpAddr::V4(v4) => IpAddr::V4(v4.octets()),
                    std::net::IpAddr::V6(v6) => normalize_v6(v6),
                })
                .unwrap_or(IpAddr::V4([0, 0, 0, 0]));
            let conn = self.next_conn;
            self.next_conn += 1;
            self.conns
                .insert(conn, Conn::new(MioTcpStream::from_std(stream)));
            self.register_conn(conn, registry);
            self.engine.on_accepted(conn, local);
        }
    }

    /// One readiness event on a session stream: a readable event
    /// drains the receive queue into the engine (EOF and a hard read
    /// error end the connection); a writable event pushes the parked
    /// queue of a previously stalled send. A hard write error ends
    /// the connection the same way - the FSM and the kernel mirror
    /// unwind through the normal `SessionDown` path.
    fn conn_ready(
        &mut self,
        idx: usize,
        now: Instant,
        readable: bool,
        writable: bool,
        registry: &Registry,
    ) {
        let Some(conn) = self.conn_slots.get(idx).copied().flatten() else {
            // A retired slot: the connection was torn down between
            // the event being queued and this pass. mio stops a
            // deregistered fd's events after the deregister, so this
            // window is one iteration wide at most.
            return;
        };
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let mut dead = false;
        if readable {
            let mut buf = [0u8; 65535];
            loop {
                match c.stream.read(&mut buf) {
                    Ok(0) => {
                        dead = true;
                        break;
                    }
                    Ok(n) => self.engine.feed_tcp(now, conn, &buf[..n]),
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        break
                    }
                    Err(_) => {
                        dead = true;
                        break;
                    }
                }
            }
        }
        if writable && !dead && c.flush().is_err() {
            dead = true;
        }
        if dead {
            self.close_conn(now, conn, registry);
        } else {
            self.arm_conn(conn, registry);
        }
    }

    /// Register a fresh connection's stream readable under a new
    /// token (append-only slot table - see [`CONN_TOKEN_BASE`]).
    fn register_conn(&mut self, conn: u64, registry: &Registry) {
        let idx = self.conn_slots.len();
        self.conn_slots.push(Some(conn));
        self.conn_tokens.insert(conn, idx);
        if let Some(c) = self.conns.get_mut(&conn) {
            let _ = registry.register(
                &mut c.stream,
                Token(CONN_TOKEN_BASE + idx),
                Interest::READABLE,
            );
        }
    }

    /// Re-arm a connection's interest after a flush pass: a parked
    /// queue needs WRITABLE (the send event flushes it); a drained
    /// queue drops it. Reregistering with the same interest is a
    /// no-op at the epoll level, so the call is unconditional - the
    /// same posture the BGP reactor's flush path takes.
    fn arm_conn(&mut self, conn: u64, registry: &Registry) {
        let Some(idx) = self.conn_tokens.get(&conn).copied() else {
            return;
        };
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let interest = if c.queued() > 0 {
            Interest::READABLE | Interest::WRITABLE
        } else {
            Interest::READABLE
        };
        let _ = registry.reregister(&mut c.stream, Token(CONN_TOKEN_BASE + idx), interest);
    }

    /// Tear a connection's socket down: retire its token, deregister
    /// the stream, shut it down and drop it. No engine call - the
    /// callers decide whether the engine learns (`close_conn`) or
    /// already knows (the `CloseConnection` event it emitted itself).
    fn drop_conn_socket(&mut self, conn: u64, registry: &Registry) {
        if let Some(idx) = self.conn_tokens.remove(&conn) {
            if let Some(slot) = self.conn_slots.get_mut(idx) {
                *slot = None;
            }
        }
        if let Some(mut c) = self.conns.remove(&conn) {
            let _ = registry.deregister(&mut c.stream);
            let stream = std::net::TcpStream::from(c.into_stream());
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }

    /// End a connection from the transport side: socket teardown plus
    /// the `on_closed` the engine needs to unwind its session state.
    fn close_conn(&mut self, now: Instant, conn: u64, registry: &Registry) {
        self.drop_conn_socket(conn, registry);
        self.engine.on_closed(now, conn);
    }

    /// Originate link Hellos on every interface whose hold-time third
    /// has elapsed (section 3.5.2.1). Each interface's Hello is transmitted
    /// with the interface as the multicast egress so the source address
    /// (and thus the adjacency) is per-link; TTL 1 keeps the discovery
    /// datagram link-local. A dual-stack interface originates both
    /// families (RFC 7552 section 5: "the LSR MUST periodically transmit both
    /// IPv6 and IPv4 LDP Link Hellos ... using the same LDP
    /// Identifier").
    fn pump_link_hellos(&mut self, now_ms: u64) {
        // section 3.5.2: a 0 hold-time proposal selects the 15 s link
        // default; the cadence follows the effective hold time, not
        // the raw 0 (which would schedule a Hello every millisecond).
        // The daemon config validation rejects 0 hold times, so this
        // is defense-in-depth for embedder-built engine configs.
        let hold_secs = match self.engine.config().link_hello_hold {
            0 => lr_ldp::DEFAULT_LINK_HELLO_HOLD,
            h => h,
        };
        let interval = (u64::from(hold_secs) * 1000 / 3).max(1);
        let due: Vec<usize> = self
            .interfaces
            .iter()
            .enumerate()
            .filter(|(_, i)| now_ms.saturating_sub(i.last_hello_ms) >= interval)
            .map(|(idx, _)| idx)
            .collect();
        let has_v6 = self.udp_tx_v6.is_some() && self.engine.config().transport_addr_v6.is_some();
        for idx in due {
            self.engine.send_link_hello(IpAddr::V4(ALL_ROUTERS_V4));
            let datagrams = self.engine.drain_udp();
            let iface = &self.interfaces[idx];
            for (dest, bytes) in datagrams {
                self.transmit(iface, &dest, &bytes);
            }
            let (v6_empty, ifindex) = (
                &self.interfaces[idx].v6_addrs.is_empty(),
                self.interfaces[idx].ifindex,
            );
            self.interfaces[idx].last_hello_ms = now_ms;
            // The IPv6 link Hello of the same cadence (section 5: transmit
            // both families on a dual-stack interface).
            if has_v6 && !v6_empty && ifindex != 0 {
                self.engine.send_link_hello(IpAddr::V6(ALL_ROUTERS_V6));
                let datagrams = self.engine.drain_udp();
                let iface = &self.interfaces[idx];
                for (dest, bytes) in datagrams {
                    self.transmit_v6(iface, &dest, &bytes);
                }
                self.interfaces[idx].last_v6_hello_ms = now_ms;
            }
        }
    }

    /// Send one datagram: multicast destinations egress the interface
    /// (TTL 1), unicast destinations follow the routing table (targeted
    /// Hellos to remote peers).
    fn transmit(&self, iface: &LdpInterface, dest: &IpAddr, bytes: &[u8]) {
        let std_dest = crate::to_std_ip(*dest);
        let sock_addr = std::net::SocketAddr::from((std_dest, self.port));
        if std_dest.is_multicast() {
            // IP_MULTICAST_IF selects the egress; the kernel picks the
            // interface's primary address as the Hello source.
            if let Some(primary) = iface.addrs.first() {
                let _ = self.udp_tx.set_multicast_if_v4(primary);
            }
            let _ = self.udp_tx.set_multicast_ttl_v4(1);
        }
        let _ = self.udp_tx.send_to(bytes, &sock_addr.into());
    }

    /// IPv6 twin of [`transmit`](Self::transmit): multicast egress is
    /// selected per interface with IPV6_MULTICAST_IF. The hop limit of
    /// a link Hello is the socket's 255 default set at bind time
    /// (RFC 7552 section 5.1); a unicast targeted Hello keeps the host
    /// default, which section 5.2 leaves unconstrained.
    fn transmit_v6(&self, iface: &LdpInterface, dest: &IpAddr, bytes: &[u8]) {
        let Some(tx) = self.udp_tx_v6.as_ref() else {
            return;
        };
        let std_dest = crate::to_std_ip(*dest);
        let sock_addr = std::net::SocketAddr::from((std_dest, self.port));
        if std_dest.is_multicast() {
            // Portable socket2 wrappers for the raw IPV6 options.
            let _ = tx.set_multicast_if_v6(iface.ifindex);
        }
        let _ = tx.send_to(bytes, &sock_addr.into());
    }

    /// Surface engine events: log, track counters, drive the transport
    /// (active connects on EstablishTransport; re-advertise bindings on
    /// SessionUp) and the shutdown path.
    fn handle_events(&mut self, now: Instant, registry: &Registry) {
        let events = self.engine.take_events();
        for ev in events {
            match ev {
                EngineEvent::AdjacencyUp(a) => {
                    log_info!(
                        Component::Ldp,
                        "adjacency up peer {} kind {:?} source {} hold {:?}",
                        a.peer_id,
                        a.kind,
                        a.source,
                        a.hold_time
                    );
                    if a.kind == lr_ldp::discovery::DiscoveryKind::Link {
                        self.peers_dataplane.insert(a.peer_id, a.source);
                    }
                    self.counters
                        .adjacencies
                        .store(self.engine.adjacencies().len(), Ordering::Relaxed);
                }
                EngineEvent::AdjacencyDown { peer_id, kind, .. } => {
                    log_info!(
                        Component::Ldp,
                        "adjacency down peer {} kind {:?}",
                        peer_id,
                        kind
                    );
                    self.counters
                        .adjacencies
                        .store(self.engine.adjacencies().len(), Ordering::Relaxed);
                }
                EngineEvent::TargetedHelloRequested { source, .. } => {
                    log_info!(
                        Component::Ldp,
                        "targeted hello requested from {} - responding",
                        source
                    );
                }
                EngineEvent::HelloDiscarded {
                    peer_id,
                    source,
                    reason,
                } => {
                    log_warn!(
                        Component::Ldp,
                        "discarded Hello from {} (peer {}): {}",
                        source,
                        peer_id,
                        reason
                    );
                }
                EngineEvent::ConnectionRejected {
                    peer_id,
                    conn,
                    reason,
                } => {
                    log_warn!(
                        Component::Ldp,
                        "refused connection {} from peer {}: {}",
                        conn,
                        peer_id,
                        reason
                    );
                }
                EngineEvent::EstablishTransport {
                    peer_id,
                    transport_addr,
                } => {
                    self.peers_transport.insert(peer_id, transport_addr);
                    self.spawn_dial(peer_id, transport_addr);
                }
                EngineEvent::EstablishmentBackoff { peer_id, retry_ms } => {
                    // RFC 5036 section 2.5.3: the peer rejected the
                    // Initialization, so the next dial is held back.
                    log_info!(
                        Component::Ldp,
                        "peer {} rejected the initialization - next dial in {}ms",
                        peer_id,
                        retry_ms
                    );
                }
                EngineEvent::SessionUp {
                    peer_id, params, ..
                } => {
                    log_info!(
                        Component::Ldp,
                        "session up peer {} keepalive {}s max-pdu {}",
                        peer_id,
                        params.keepalive_time,
                        params.max_pdu_len
                    );
                    self.peers_up.insert(peer_id);
                    self.counters
                        .sessions
                        .store(self.peers_up.len(), Ordering::Relaxed);
                    // section 3.5.9 (DU): push the local LIB to the freshly
                    // operational peer (existing peers receive a
                    // harmless re-announcement).
                    for (prefix, label) in self.binds.clone() {
                        self.engine.advertise_mapping(prefix, label);
                    }
                }
                EngineEvent::SessionDown {
                    peer_id,
                    reason,
                    graceful,
                } => {
                    log_info!(
                        Component::Ldp,
                        "session down peer {} ({}){}",
                        peer_id,
                        down_reason_label(reason),
                        if graceful {
                            " - RFC 3478 bindings retained (stale)"
                        } else {
                            ""
                        }
                    );
                    self.peers_up.remove(&peer_id);
                    self.counters
                        .sessions
                        .store(self.peers_up.len(), Ordering::Relaxed);
                    // The learned bindings died with the session: undo
                    // the head half of the kernel mirror for this peer.
                    // With RFC 3478 graceful retention the LSPs stay
                    // programmed - they are reverted only when the
                    // stale bindings are actually withdrawn
                    // (MappingWithdrawn / TransitSwapRemoved).
                    #[cfg(target_os = "linux")]
                    if !graceful {
                        // The heads routed through this peer: match on
                        // its data-plane address (the same rule the
                        // installs used), not on the session transport.
                        // Cached at AdjacencyUp - the adjacency may
                        // have expired by the time the session down
                        // event is processed.
                        let reach = self.peers_dataplane.get(&peer_id).copied();
                        let affected: Vec<Prefix> = self
                            .heads
                            .iter()
                            .filter(|(_, (_, nh))| Some(*nh) == reach)
                            .map(|(k, _)| *k)
                            .collect();
                        for prefix in affected {
                            self.uninstall_head(&prefix);
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = graceful;
                }
                EngineEvent::CloseConnection(conn) => {
                    // Deliver any queued bytes (a fatal Notification,
                    // RFC 5036 section 3.5.1.2.7) before the FIN. The queue may
                    // be parked behind a full send buffer, so the final
                    // step drains it blocking with a bounded timeout -
                    // on the drainer thread, detached: the loop moves on
                    // and the write timeout bounds the drain.
                    self.flush_tcp(now, registry);
                    let _ = self.flush_conn_blocking(conn, registry);
                    self.drop_conn_socket(conn, registry);
                }
                EngineEvent::MappingLearned {
                    peer_id,
                    prefix,
                    label,
                } => {
                    log_info!(
                        Component::Ldp,
                        "mapping learned {} label {} from {}",
                        prefix,
                        label.0,
                        peer_id
                    );
                    self.counters
                        .mappings_learned
                        .fetch_add(1, Ordering::Relaxed);
                    // Head half of the kernel mirror: forward IP
                    // traffic for the prefix into the LSP toward the
                    // peer with the peer's label.
                    #[cfg(target_os = "linux")]
                    self.install_head(prefix, label, peer_id);
                    let _ = (&prefix, &label, &peer_id);
                }
                EngineEvent::MappingWithdrawn { peer_id, prefixes } => {
                    for prefix in &prefixes {
                        log_info!(
                            Component::Ldp,
                            "mapping withdrawn {} from {}",
                            prefix,
                            peer_id
                        );
                    }
                    self.counters
                        .mappings_withdrawn
                        .fetch_add(prefixes.len(), Ordering::Relaxed);
                    #[cfg(target_os = "linux")]
                    for prefix in &prefixes {
                        self.uninstall_head(prefix);
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = peer_id;
                }
                EngineEvent::MappingReleased { peer_id, prefix } => {
                    log_info!(Component::Ldp, "mapping released {} by {}", prefix, peer_id);
                }
                EngineEvent::AddressReceived { peer_id, addresses } => {
                    let addrs: Vec<String> =
                        addresses.addresses.iter().map(|a| a.to_string()).collect();
                    log_info!(
                        Component::Ldp,
                        "addresses from {}: {}",
                        peer_id,
                        addrs.join(",")
                    );
                }
                EngineEvent::AddressWithdrawn { peer_id, addresses } => {
                    let addrs: Vec<String> =
                        addresses.addresses.iter().map(|a| a.to_string()).collect();
                    log_info!(
                        Component::Ldp,
                        "address withdraw from {}: {} (RFC 5036 section 3.5.6)",
                        peer_id,
                        addrs.join(",")
                    );
                }
                EngineEvent::LabelAbortReceived {
                    peer_id,
                    message_id,
                    request_message_id,
                    prefixes,
                } => {
                    let pfxs: Vec<String> = prefixes.iter().map(|p| p.to_string()).collect();
                    log_info!(
                        Component::Ldp,
                        "label abort from {} (msg-id {} request-id {}): {} \
                         (RFC 5036 section 3.5.9 - outstanding request cancel is the \
                         daemon's job)",
                        peer_id,
                        message_id,
                        request_message_id.0,
                        if pfxs.is_empty() {
                            "wildcard".to_string()
                        } else {
                            pfxs.join(",")
                        }
                    );
                }
                EngineEvent::NotificationReceived { peer_id, status } => {
                    log_info!(
                        Component::Ldp,
                        "notification from {} status 0x{:08x}",
                        peer_id,
                        status.code.0
                    );
                }
                EngineEvent::LoopDetected {
                    peer_id,
                    prefix,
                    reason,
                } => {
                    log_error!(
                        Component::Ldp,
                        "LOOP DETECTED from {} for {} ({}); message rejected, \
                         Loop Detected signaled",
                        peer_id,
                        prefix,
                        reason
                    );
                }
                EngineEvent::TransitSwapChanged {
                    prefix,
                    in_label,
                    next_hop,
                    out_label,
                } => {
                    log_info!(
                        Component::Ldp,
                        "transit swap for {} in-label {} via {} out-label {}",
                        prefix,
                        in_label.0,
                        next_hop,
                        out_label.0
                    );
                    self.counters
                        .transit_labels
                        .store(self.engine.transit_label_count(), Ordering::Relaxed);
                    // The ingress half follows the same next hop: when
                    // a head exists for this prefix (or the FEC is not
                    // locally bound) refresh it so IP traffic enters
                    // the LSP at the current next hop.
                    #[cfg(target_os = "linux")]
                    {
                        // The ingress half follows the same next hop:
                        // refresh it for non-bound FECs (transit-owned)
                        // and for bound FECs that already carry a head,
                        // so IP traffic enters the LSP at the current
                        // next hop. Bound FECs keep their own head.
                        let bound = self.binds.contains_key(&prefix);
                        if !bound || self.heads.contains_key(&prefix) {
                            self.install_head_route(prefix, out_label, next_hop);
                        }
                        self.install_swap(prefix, in_label, out_label, next_hop);
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = (&prefix, &in_label, &out_label, &next_hop);
                }
                EngineEvent::TransitSwapRemoved { prefix, in_label } => {
                    log_info!(
                        Component::Ldp,
                        "transit swap for {} removed (in-label {} released, \
                         upstream withdrawn)",
                        prefix,
                        in_label.0
                    );
                    self.counters
                        .transit_labels
                        .store(self.engine.transit_label_count(), Ordering::Relaxed);
                    #[cfg(target_os = "linux")]
                    {
                        self.uninstall_swap(&prefix);
                        self.uninstall_head(&prefix);
                    }
                    #[cfg(not(target_os = "linux"))]
                    let _ = (&prefix, &in_label);
                }
                EngineEvent::TransitLabelExhausted { prefix } => {
                    log_error!(
                        Component::Ldp,
                        "transit label range exhausted - {} gets no LSP \
                         (widen [ldp] label_min/label_max)",
                        prefix
                    );
                }
                EngineEvent::UnknownMessage { peer_id, message } => {
                    log_info!(
                        Component::Ldp,
                        "unknown message type 0x{:04x} from {} (ignored, U=1)",
                        message.msg_type & 0x7fff,
                        peer_id
                    );
                }
                // `EngineEvent` is `#[non_exhaustive]` - future
                // variants land without a daemon-side handler and
                // surface as a generic log line. The daemon does not
                // need to act on every engine event; the embedder is
                // free to extend `EngineEvent` with new variants for
                // observability without breaking the daemon.
                _ => {
                    log_info!(Component::Ldp, "unhandled ldp engine event (dropped)");
                }
            }
        }
    }

    /// Active role: open the TCP session transport to the peer's
    /// advertised transport address (section 2.5.2). The blocking connect
    /// runs on a helper thread (`lr-ldp-dial`) - the 5 s connect
    /// timeout must not stall the event loop, which serves every
    /// other peer's Hellos and keepalives on the same poll. The
    /// helper wakes the poll once the result is queued, so the
    /// adoption at the loop's head is immediate. A duplicate request
    /// for a peer already dialing is ignored (the in-flight dial
    /// drives the next state either way); a failed dial returns the
    /// peer to the engine so the next Hello retries.
    fn spawn_dial(&mut self, peer_id: LdpId, transport_addr: IpAddr) {
        if !self.dialing.insert(peer_id) {
            return;
        }
        let std_addr = crate::to_std_ip(transport_addr);
        let port = self
            .peer_ports
            .get(&transport_addr)
            .copied()
            .unwrap_or(self.port);
        let addr = std::net::SocketAddr::from((std_addr, port));
        let tx = self.dial_tx.clone();
        let waker = Arc::clone(&self.waker);
        let auth = self.auth.clone();
        std::thread::Builder::new()
            .name("lr-ldp-dial".to_string())
            .spawn(move || {
                // RFC 2385: the outbound SYN must already carry the
                // MAC, so the key rides the socket before connect(2)
                // - `connect_auth` builds, arms and connects in one.
                // The unauthenticated posture keeps the plain
                // `connect_timeout` the historical path used.
                let result = if auth.is_none() {
                    TcpStream::connect_timeout(&addr, Duration::from_secs(5))
                } else {
                    lr_osroute::tcp_auth::connect_auth(
                        addr,
                        &auth,
                        Duration::from_secs(5),
                        None,
                        None,
                    )
                    // The dial-result channel carries the plain
                    // `io::Result` the unauthenticated path produces;
                    // the auth error's text survives the mapping (the
                    // connect-failed log prints it verbatim).
                    .map_err(|e| std::io::Error::other(e.to_string()))
                };
                // A send failure means the engine loop (and the
                // daemon) is gone; dropping the socket closes the
                // fresh connection, which is the only correct end.
                let _ = tx.send((peer_id, addr, result));
                // Hand the loop the result without waiting out its
                // poll timeout - the session bring-up (or the retry)
                // continues at the next head.
                let _ = waker.wake();
            })
            .map(|_| ())
            .unwrap_or_else(|e| {
                // The dial never left the ground: restore the peer's
                // retry state instead of leaving it stuck in the
                // dialing set until shutdown.
                log_error!(
                    Component::Ldp,
                    "dial thread to {addr} for peer {peer_id} could not start: {e}"
                );
                self.dialing.remove(&peer_id);
                self.engine.on_connect_failed(peer_id);
            });
    }

    /// Adopt a dial the helper thread completed: hand the stream to
    /// the engine exactly as the synchronous path did.
    fn finish_dial(
        &mut self,
        now: Instant,
        peer_id: LdpId,
        addr: SocketAddr,
        stream: TcpStream,
        registry: &Registry,
    ) {
        let _ = stream.set_nonblocking(true);
        // RFC 7552 section 9: an active IPv6 session connect sends with the
        // GTSM hop limit (the SYN must pass the peer's receive-side
        // check, and FRR's listener is min-hop-count 255 by default
        // over IPv6).
        let stream = if addr.is_ipv6() {
            let sock = Socket::from(stream);
            set_v6_session_hops(&sock);
            TcpStream::from(sock)
        } else {
            stream
        };
        let _ = stream.set_nonblocking(true);
        let conn = self.next_conn;
        self.next_conn += 1;
        self.conns
            .insert(conn, Conn::new(MioTcpStream::from_std(stream)));
        self.register_conn(conn, registry);
        self.engine.on_connected(now, conn, peer_id);
        log_info!(
            Component::Ldp,
            "connected to {} for peer {}",
            addr.ip(),
            peer_id
        );
    }

    /// Drain the dial-result channel: every completed active open the
    /// helper threads handed back since the last pass (success adopts
    /// the stream, failure returns the peer to the engine for the next
    /// Hello's retry). The dial threads wake the poll after their
    /// send, so the head runs promptly instead of at the next timer.
    fn drain_dials(&mut self, now: Instant, registry: &Registry) {
        while let Ok((peer_id, addr, result)) = self.dial_results.try_recv() {
            self.dialing.remove(&peer_id);
            match result {
                Ok(stream) => self.finish_dial(now, peer_id, addr, stream, registry),
                Err(e) => {
                    log_error!(
                        Component::Ldp,
                        "connect to {} failed: {} (will retry)",
                        addr.ip(),
                        e
                    );
                    self.engine.on_connect_failed(peer_id);
                }
            }
        }
    }

    /// Queue the engine's outbound TCP bytes and push every connection's
    /// queue into its socket.
    ///
    /// Queuing and flushing are separate steps: a write that fills the
    /// send buffer leaves the unsent tail parked in [`Conn::pending`]
    /// under WRITABLE interest, and the socket's send event flushes it.
    /// Writing the drain straight to the socket (`write_all` on a
    /// non-blocking stream) tore a PDU at the would-block point and
    /// discarded the rest, which RFC 5036 section 1.2 forbids - the peer
    /// cannot resynchronise a torn PDU.
    ///
    /// A hard write error means the transport is gone; the connection is
    /// dropped and the engine told, so the session FSM and the kernel
    /// mirror unwind through the normal `SessionDown` path instead of
    /// waiting for a read that may never report the closure.
    fn flush_tcp(&mut self, now: Instant, registry: &Registry) {
        for (conn, bytes) in self.engine.drain_tcp_all() {
            if let Some(c) = self.conns.get_mut(&conn) {
                c.enqueue(&bytes);
            }
        }
        let conns: Vec<u64> = self.conns.keys().copied().collect();
        for conn in conns {
            let failed = match self.conns.get_mut(&conn) {
                Some(c) => c.flush().is_err(),
                None => false,
            };
            if failed {
                self.close_conn(now, conn, registry);
            } else {
                self.arm_conn(conn, registry);
            }
        }
    }

    /// Deliver every parked PDU before the sockets close.
    ///
    /// The steady-state flush is non-blocking, so at shutdown a queue
    /// that the peer's window kept parked would be dropped with the
    /// socket and the peer would never see the Shutdown Notification
    /// (RFC 5036 section 3.5.1.2.4) that tells it the sessions are going away
    /// deliberately rather than by failure. Switching each socket to
    /// blocking with a bounded write timeout delivers the queue, and a
    /// peer that stopped reading cannot stall exit past that bound.
    fn flush_tcp_blocking(&mut self, registry: &Registry) {
        let conns: Vec<u64> = self.conns.keys().copied().collect();
        let drainers: Vec<std::thread::JoinHandle<()>> = conns
            .into_iter()
            .filter_map(|conn| self.flush_conn_blocking(conn, registry))
            .collect();
        // Shutdown joins the drainers: exit waits for the last
        // Notification, bounded per connection by the write timeout -
        // and the drains run in parallel, not one timeout each in
        // series.
        for drainer in drainers {
            let _ = drainer.join();
        }
    }

    /// Blocking drain of one connection's queue, bounded by
    /// [`FINAL_FLUSH_WRITE_TIMEOUT`], off the event loop. A connection
    /// with nothing parked keeps its registration (the caller decides
    /// its fate); one with bytes to deliver is taken out whole - the
    /// std socket the blocking flush needs and the mio registration
    /// are the same fd, and only one side may own it.
    ///
    /// The flush runs on a short-lived drainer thread, not the loop
    /// thread: the loop serves every session and both discovery
    /// sockets, and a peer that stopped reading would otherwise park
    /// all of them for the whole write timeout (the
    /// `lr-bgp-final-flush` pattern). The drainer receives the
    /// connection over a channel because `Builder::spawn` consumes
    /// its closure: a failed spawn would otherwise drop the
    /// connection - and the queued Notification with it - before the
    /// loop could fall back to the inline flush.
    ///
    /// Returns the drainer's join handle when the flush was
    /// offloaded: the loop drops the handle (the thread runs
    /// detached - the write timeout bounds its life), while the
    /// shutdown path joins every handle before exit.
    fn flush_conn_blocking(
        &mut self,
        conn: u64,
        registry: &Registry,
    ) -> Option<std::thread::JoinHandle<()>> {
        let queued = self.conns.get(&conn)?.queued();
        if queued == 0 {
            return None;
        }
        let mut c = self.conns.remove(&conn)?;
        if let Some(idx) = self.conn_tokens.remove(&conn) {
            if let Some(slot) = self.conn_slots.get_mut(idx) {
                *slot = None;
            }
        }
        let _ = registry.deregister(&mut c.stream);
        let (drain_tx, drain_rx) = mpsc::channel::<Conn<MioTcpStream>>();
        let drainer = std::thread::Builder::new()
            .name("lr-ldp-final-flush".to_string())
            .spawn(move || {
                let Ok(c) = drain_rx.recv() else {
                    return;
                };
                final_flush_blocking(c);
            });
        match drainer {
            Ok(handle) => {
                // The send cannot fail - the receiver lives inside
                // the thread.
                let _ = drain_tx.send(c);
                Some(handle)
            }
            Err(e) => {
                // No thread could be created: degrade to the inline
                // bounded flush rather than dropping the queue - the
                // same single-session stall the write timeout has
                // always bounded, just paid inline, and logged so the
                // degradation is observable.
                log_warn!(
                    Component::Ldp,
                    "ldp final flush: drainer could not spawn ({}): draining \
                     {queued} queued byte(s) inline",
                    e
                );
                final_flush_blocking(c);
                None
            }
        }
    }

    /// Transmit anything still queued (targeted Hellos from tick()).
    /// No interface is given: these follow the routing table; the port
    /// is the peer's override when configured, else the local LDP port.
    /// A send failure is a warning, never a silent drop: a targeted
    /// peer that cannot be reached never forms its adjacency, and the
    /// operator must be able to see why.
    fn flush_udp(&mut self) {
        for (dest, bytes) in self.engine.drain_udp() {
            let std_dest = crate::to_std_ip(dest);
            let port = self.peer_ports.get(&dest).copied().unwrap_or(self.port);
            let sock_addr = std::net::SocketAddr::from((std_dest, port));
            let sent = targeted_discovery_socket(&self.udp_tx, self.udp_tx_v6.as_ref(), std_dest)
                .and_then(|sock| sock.send_to(&bytes, &sock_addr.into()));
            if let Err(e) = sent {
                log_warn!(
                    Component::Ldp,
                    "targeted Hello to {dest}:{port} not sent: {e}"
                );
            }
        }
    }

    /// Graceful shutdown: targeted Shutdown to every operational peer
    /// (section 3.5.1.2.1.4), deliver the notifications, close the sockets,
    /// and undo the kernel mirror (the operator restarts into a clean
    /// dataplane instead of inheriting stale LSPs).
    fn shutdown(&mut self, now: Instant, registry: &Registry) {
        let peers: Vec<LdpId> = std::mem::take(&mut self.peers_up).into_iter().collect();
        for peer in peers {
            self.engine.shutdown_peer(now, peer);
        }
        // Queue the Shutdown Notifications, try one non-blocking pass,
        // then give every parked queue a bounded blocking drain before
        // the sockets go away.
        self.flush_tcp(now, registry);
        self.flush_tcp_blocking(registry);
        // Deregister what is left (the drained, parked-nothing
        // connections) before the drop closes the fds - the same exit
        // hygiene the BGP reactor's teardown runs.
        let conns: Vec<u64> = self.conns.keys().copied().collect();
        for conn in conns {
            self.drop_conn_socket(conn, registry);
        }
        self.conns.clear();
        #[cfg(target_os = "linux")]
        {
            let (swaps, heads, tails) =
                mirror_teardown_order(&self.swaps, &self.heads, &self.tails);
            for prefix in swaps {
                self.uninstall_swap(&prefix);
            }
            for prefix in heads {
                self.uninstall_head(&prefix);
            }
            for prefix in tails {
                self.uninstall_tail(&prefix);
            }
        }
    }

    // ------------------------------------------------------------------
    // Kernel MPLS mirror (Linux, [ldp] install_kernel)
    // ------------------------------------------------------------------

    /// Tail half: in-label pop to local delivery for a locally bound
    /// prefix (the same shape the BGP-LU mirror programs for
    /// originated labels).
    #[cfg(target_os = "linux")]
    fn install_tail(&mut self, prefix: &Prefix, label: GenericLabel) {
        let Some(mpls) = self.mpls.as_mut() else {
            return;
        };
        let lsp =
            lr_osroute::mpls_route::MplsRoute::pop_local(lr_mpls::Label::new(label.0), LO_IF_INDEX);
        match mpls.add_route(&lsp) {
            Ok(()) => {
                log_info!(
                    Component::Ldp,
                    "in-label {} -> pop (local delivery) for {}",
                    label.0,
                    prefix
                );
                self.tails.insert(*prefix, label);
            }
            Err(e) => log_error!(Component::Ldp, "pop install for {} failed: {}", prefix, e),
        }
    }

    #[cfg(target_os = "linux")]
    fn uninstall_tail(&mut self, prefix: &Prefix) {
        if let Some(label) = self.tails.remove(prefix) {
            if let Some(mpls) = self.mpls.as_mut() {
                if let Err(e) = mpls.delete_route(lr_mpls::Label::new(label.0)) {
                    log_error!(Component::Ldp, "pop delete for {} failed: {}", prefix, e);
                }
            }
        }
    }

    /// Head half: encap route pushing the peer's label toward the
    /// prefix. The gateway is the peer's *data-plane* address (see
    /// [`Self::peer_reach`]): for a Link adjacency the Hello source -
    /// the directly connected neighbor - not the TCP transport
    /// address, which is frequently a loopback (the FRR `mpls ldp
    /// router-id lo` convention) and is rejected by the kernel as an
    /// IPv4 encap gateway when it is not on-link.
    #[cfg(target_os = "linux")]
    fn install_head(&mut self, prefix: Prefix, label: GenericLabel, peer: LdpId) {
        let Some(nh) = self.peer_reach(peer) else {
            return;
        };
        self.install_head_route(prefix, label, nh);
    }

    /// The LSP next hop toward `peer`: a Link adjacency's Hello source
    /// (the directly connected neighbor - label mappings follow the
    /// hop-by-hop route, RFC 5036 section 2.6.1.2), else a Targeted
    /// adjacency's transport address (resolved via the FIB), else the
    /// cached data-plane address from AdjacencyUp, else the session
    /// transport bookkeeping. Mirrors `lr_ldp::LdpEngine`'s
    /// reach-address rule used for `TransitSwapChanged::next_hop`.
    #[cfg(target_os = "linux")]
    fn peer_reach(&self, peer: LdpId) -> Option<IpAddr> {
        let adjs = self.engine.adjacencies();
        let adj = adjs
            .iter()
            .find(|a| a.peer_id == peer && a.kind == lr_ldp::discovery::DiscoveryKind::Link)
            .or_else(|| adjs.iter().find(|a| a.peer_id == peer));
        match adj {
            Some(a) => Some(match a.kind {
                lr_ldp::discovery::DiscoveryKind::Link => a.source,
                lr_ldp::discovery::DiscoveryKind::Targeted => a.transport_addr,
            }),
            None => self
                .peers_dataplane
                .get(&peer)
                .copied()
                .or_else(|| self.peers_transport.get(&peer).copied()),
        }
    }

    /// Head half, next-hop-address flavor: the transit allocator
    /// reports the next hop directly (the learning peer may not be the
    /// selected next hop), so the refresh path installs by address.
    #[cfg(target_os = "linux")]
    fn install_head_route(&mut self, prefix: Prefix, label: GenericLabel, nh: IpAddr) {
        let Some(mpls) = self.mpls.as_mut() else {
            return;
        };
        let stack = lr_mpls::LabelStack::from_values([label.0]);
        match mpls.add_encap_route(&prefix, &stack, nh, 0) {
            Ok(()) => {
                log_info!(
                    Component::Ldp,
                    "{} encap mpls [{}] via {}",
                    prefix,
                    label.0,
                    nh
                );
                self.heads.insert(prefix, (label, nh));
            }
            Err(e) => log_error!(Component::Ldp, "encap install for {} failed: {}", prefix, e),
        }
    }

    #[cfg(target_os = "linux")]
    fn uninstall_head(&mut self, prefix: &Prefix) {
        if self.heads.remove(prefix).is_some() {
            if let Some(mpls) = self.mpls.as_mut() {
                if let Err(e) = mpls.delete_encap_route(prefix) {
                    log_error!(Component::Ldp, "encap delete for {} failed: {}", prefix, e);
                }
            }
        }
    }

    /// Transit half: swap an arriving packet's `in_label` for the next
    /// hop's `out_label` and forward it toward `nh`. The kernel needs
    /// the output interface for a via-route, so the address is resolved
    /// once per next hop through a FIB lookup (`ip route get` shape)
    /// and cached. Routed (non-adjacent) next hops are refused with a
    /// note: an LDP label binding is meaningful only toward the
    /// advertising LSR itself.
    #[cfg(target_os = "linux")]
    fn install_swap(
        &mut self,
        prefix: Prefix,
        in_label: GenericLabel,
        out_label: GenericLabel,
        nh: IpAddr,
    ) {
        let Some((if_index, gateway)) = self.resolve_nh(nh) else {
            return;
        };
        let Some(mpls) = self.mpls.as_mut() else {
            return;
        };
        // Directly connected next hop: the via carries the peer's own
        // address. A gateway means the peer is behind a router - the
        // label was allocated for the peer's link, so routing the
        // labeled frame elsewhere would blackhole it.
        if let Some(gw) = gateway {
            if gw != nh {
                log_warn!(
                    Component::Ldp,
                    "transit swap for {} via routed peer {} (gateway {}) - \
                     no install (an LDP binding is only valid toward the \
                     advertising LSR)",
                    prefix,
                    nh,
                    gw
                );
                return;
            }
        }
        let stack = lr_mpls::LabelStack::from_values([out_label.0]);
        let route = lr_osroute::mpls_route::MplsRoute::swap(
            lr_mpls::Label::new(in_label.0),
            stack,
            nh,
            if_index,
        );
        match mpls.add_route(&route) {
            Ok(()) => {
                log_info!(
                    Component::Ldp,
                    "swap in-label {} -> [{}] via {} dev #{} for {}",
                    in_label.0,
                    out_label.0,
                    nh,
                    if_index,
                    prefix
                );
                self.swaps.insert(prefix, (in_label, nh));
            }
            Err(e) => log_error!(Component::Ldp, "swap install for {} failed: {}", prefix, e),
        }
    }

    #[cfg(target_os = "linux")]
    fn uninstall_swap(&mut self, prefix: &Prefix) {
        if let Some((in_label, _)) = self.swaps.remove(prefix) {
            if let Some(mpls) = self.mpls.as_mut() {
                if let Err(e) = mpls.delete_route(lr_mpls::Label::new(in_label.0)) {
                    log_error!(Component::Ldp, "swap delete for {} failed: {}", prefix, e);
                }
            }
        }
    }

    /// FIB-lookup (cached) for a swap next hop: (output interface,
    /// gateway). Failures are remembered so an unroutable next hop
    /// logs once instead of once per mapping refresh.
    #[cfg(target_os = "linux")]
    fn resolve_nh(&mut self, nh: IpAddr) -> Option<(u32, Option<IpAddr>)> {
        if let Some(cached) = self.nh_resolved.get(&nh) {
            return *cached;
        }
        let resolved = match self.mpls.as_mut() {
            Some(mpls) => match mpls.resolve_nexthop(nh) {
                Ok(info) => Some((info.if_index, info.gateway)),
                Err(e) => {
                    log_error!(Component::Ldp, "no route toward LDP peer {}: {}", nh, e);
                    None
                }
            },
            None => None,
        };
        self.nh_resolved.insert(nh, resolved);
        resolved
    }
}

/// Prefixes whose kernel MPLS routes the shutdown path must delete.
///
/// Transit swaps come first: a swap's in-label is allocated locally for
/// a FEC learned from a downstream peer, so leaving it installed after
/// the daemon exits would forward labelled traffic toward a next hop
/// the restart no longer has a session with. The maps stay intact; each
/// per-route uninstall helper reads the label it needs and removes its
/// own entry.
#[cfg(target_os = "linux")]
fn mirror_teardown_order(
    swaps: &HashMap<Prefix, (GenericLabel, IpAddr)>,
    heads: &HashMap<Prefix, (GenericLabel, IpAddr)>,
    tails: &HashMap<Prefix, GenericLabel>,
) -> (Vec<Prefix>, Vec<Prefix>, Vec<Prefix>) {
    (
        swaps.keys().copied().collect(),
        heads.keys().copied().collect(),
        tails.keys().copied().collect(),
    )
}

/// Readable label for a session-down reason (log + operator parity
/// with the engine's section 2.5.4 teardown causes).
fn down_reason_label(reason: SessionDownReason) -> &'static str {
    match reason {
        SessionDownReason::PeerNotification(_) => "notification from peer",
        SessionDownReason::KeepAliveExpired => "keepalive expired",
        SessionDownReason::TransportClosed => "transport closed",
        SessionDownReason::ProtocolError => "protocol error",
        SessionDownReason::ParameterMismatch => "parameter mismatch",
        SessionDownReason::LocalShutdown => "local shutdown",
    }
}

#[cfg(test)]
#[path = "daemon_ldp_tests.rs"]
mod tests;
