//! `lr-daemon --protocol ospf` - OSPFv2 daemon mode.
//!
//! The OSPF counterpart of the BGP/Babel daemon modes: the router
//! pipeline ([`DefaultRouter`]) owns the protocol logic (neighbor FSMs,
//! per-area LSDBs, flooding, SPF), and this module owns everything the
//! poll-driven core leaves to the embedder:
//!
//! - **Transport** - one raw `IPPROTO_OSPF` socket per configured
//!   interface ([`lr_osroute::ospf_transport`]), multicasting to
//!   224.0.0.5 (RFC 2328 section A.1).
//! - **Hello origination** - one Hello per interface per
//!   `hello_interval`, listing the router-ids heard recently so peers
//!   advance their neighbor FSMs to 2-Way (section 9.5.4).
//! - **Router-LSA origination** - the router's own Router-LSA per area
//!   (section 12.4.1): one stub link per interface address plus one p2p link
//!   per Full adjacency. Re-originated when adjacencies come or go; the
//!   LSDB's `refresh_due` drives the 1800 s periodic refresh.
//! - **Neighbor discovery** - sessions are created on demand, keyed by
//!   `(area, router-id)`: the first packet from an unknown router gets
//!   a fresh session; the dead timer (`dead_interval` without a
//!   packet) tears it down again. One *anchor* session per area exists
//!   purely to register the area (and its type) with the router and to
//!   accept self-originated LSAs; its output never reaches the wire.
//!
//! ```text
//!   +------------------------------------------------------------+
//!   | lr-daemon --protocol ospf                                  |
//!   |                                                            |
//!   |  eth0 (area 0)      eth1 (area 1)          ticker thread   |
//!   | +------------+    +------------+          +--------------+ |
//!   | | raw :89    |    | raw :89    |   tick   | LSA refresh  | |
//!   | | 224.0.0.5  |    | 224.0.0.5  | -------> | aging(MaxAge)| |
//!   | +-----+------+    +-----+------+          +--------------+ |
//!   |  recv |  send          |                 events -> log/FIB |
//!   |       v                v                                   |
//!   |  feed_input / drain_output  <->  DefaultRouter             |
//!   |  (per-(area,rid) sessions)     (LSDB per area, SPF, RIB)   |
//!   |  Hello builder + Router-LSA originator                     |
//!   +------------------------------------------------------------+
//! ```
//!
//! Limitations (see docs/STATUS.md): this module covers OSPFv2 only; OSPFv3
//! lives in `daemon_ospf3` and dispatches from `--protocol ospf` when
//! `ospf_version = "v3"`. Authentication (RFC 2328 section D) is wired in for
//! all three strategies - NullAuth (the default, AuType 0), SimplePassword
//! (AuType 1, RFC 2328 section D.2) and CryptoAuth (AuType 2, RFC 2328 section
//! D.3 + RFC 5709 HMAC-SHA-1 / HMAC-SHA-256) - see `[ospf.auth]` in the daemon
//! reference. The crypto path appends the RFC 5709 authentication trailer to
//! every outgoing packet and verifies it on every received packet with
//! anti-replay protection (RFC 2328 section D.3.3). Broadcast segments (RFC
//! 2328 section 9.4) run the full DR/BDR election - Hello DR/BDR fields
//! (section A.3.2), the section 10.4 adjacency gate, section 12.4.1.2 transit
//! links and section 12.4.2 Network-LSAs - behind the per-interface
//! `network_type = "broadcast"` switch; p2p remains the default so existing
//! labs are unaffected.

use crate::Component;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use lr_core::addr::RouterId;
use lr_core::error::EncodeError;
use lr_ospf::codec::OspfCodec;
use lr_ospf::gr::{HelperCheck, HelperEntry, RestartTracker};
use lr_ospf::interface::{elect as dr_elect, Elector, IfState};
use lr_ospf::lsa::grace::{GraceLsaBody, GraceReason, OPTIONS_O_BIT};
use lr_ospf::lsa::sr::originate_sr_prefix_range_lsa;
use lr_ospf::lsa::Lsa;
use lr_ospf::lsa::LsaHeader;
use lr_ospf::lsa::LsaTypeV2;
use lr_ospf::lsa::{
    opaque_lsa_id, originate_sr_link_lsa, originate_sr_prefix_lsa, originate_sr_ri_lsa,
    OPAQUE_TYPE_EXT_LINK, OPAQUE_TYPE_EXT_PREFIX, OPAQUE_TYPE_RI,
};
use lr_ospf::origination::{
    finalize_v2_packet, originate_network_lsa, originate_router_lsa, v2_packet_checksum_gate_ok,
    RouterLsaLink,
};
use lr_ospf::packet::{HelloBody, LsUpdateBody, OspfBody, OspfHeader, OspfPacket, OspfPacketType};
use lr_ospf::spf::decode_router_links;
use lr_osroute::ospf_transport::{
    interface_v4_addrs, prefix_mask, InterfaceV4Addr, OspfV2Transport,
};
use lr_router::{
    DefaultRouter, OspfGraceEvent, OspfNetworkType, RouterEvent, RouterInstance, SessionConfig,
    SessionHandle,
};

use crate::daemon_config::{area_kind, area_label, DaemonConfig, OspfAreaSpec, OspfIfSpec};
use crate::daemon_multi::{EngineHost, EngineReport};

/// Cached `LR_OSPF_DEBUG` gate for the wire trace (checked per packet;
/// a raw var_os syscall each time showed up in profiling).
fn ospf_debug_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("LR_OSPF_DEBUG").is_some())
}

/// Delay before an adjacency-driven Router-LSA re-origination:
/// receivers throttle new LSA instances by MinLSArrival (RFC 2328
/// section 14, 1 s) - the exchange may have delivered the previous instance
/// moments earlier.
const REORIGINATE_DELAY_MS: u64 = 1_500;

/// Grace-LSA retransmissions during the graceful-shutdown flood
/// (RFC 3623 section 2.1: "retransmit the grace-LSAs until they are
/// acknowledged"; the flood path is fire-and-forget, so a bounded
/// repeat covers the ack-less gap) and their spacing. Shared by the
/// v2 and v3 daemons (RFC 5187 keeps the RFC 3623 section 2.1 behaviour).
pub(crate) const GRACE_FLOOD_REPEATS: usize = 5;
pub(crate) const GRACE_FLOOD_INTERVAL_MS: u64 = 1_000;

/// How often the graceful-shutdown flood services the protocol
/// between rounds (see `pump_grace_quiet`): a small slice keeps the
/// ACK latency for a peer's in-flight LSA refresh well under one
/// flood round, so the very next Grace-LSA instance re-runs the
/// peer's RFC 3623 section 3.1 helper checks against a drained LS
/// retransmission list.
pub(crate) const GRACE_PUMP_SLICE_MS: u64 = 50;

/// A Grace-LSA sequence base that survives the restart: derived from
/// the wallclock (seconds since the Unix epoch) so the flush the
/// restarting router sends after recovery is always *newer* than the
/// instances the helpers hold from before the restart. The signed
/// sequence space of RFC 2328 section 12.1.2 starts at 0x80000001 and the
/// epoch (~1.7e9) fits inside the 0x80000001..0xffffffff window, so
/// `INITIAL + unix` is a valid, monotonically increasing base for a
/// single router's Grace-LSA lineage. (BIRD notes the same
/// non-volatile-storage gap - "We should get end of grace period
/// from non-volatile storage" - and uses the configured time; the
/// clock-derived lineage needs no storage at all.) Shared with the
/// v3 daemon (RFC 5187 keeps the RFC 3623 section 2.1 sequence-lineage
/// requirement).
pub(crate) fn grace_sequence_base() -> u32 {
    const INITIAL: u32 = 0x8000_0001;
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let unix = (unix_ms / 1_000).min(u32::MAX as u64 - u64::from(INITIAL)) as u32;
    INITIAL.wrapping_add(unix)
}

/// The sequence floor for one self-originated LSA: the in-memory
/// lineage or the instance the area LSDB holds, whichever is newer
/// under the RFC 2328 section 12.1.2 **signed** comparison the install path
/// uses. An unsigned `max` picks the wrong winner whenever one side
/// sits at `0x7fffffff` (the signed-newest value) and the other in
/// the `0x80000001..=0xffffffff` half (signed-older despite the
/// larger bit pattern) - the re-originated instance would then carry
/// a sequence no receiver accepts as newer and the LSA could never
/// refresh again. Shared with the v3 daemon (the same section 12.1.2 space).
pub(crate) fn lsa_sequence_floor(memory: Option<u32>, lsdb: Option<u32>) -> Option<u32> {
    match (memory, lsdb) {
        (Some(a), Some(b)) => Some((a as i32).max(b as i32) as u32),
        (a, b) => a.or(b),
    }
}

/// One configured interface, resolved against the running kernel.
struct OspfInterface {
    name: String,
    area: u32,
    cost: u16,
    /// Interface MTU advertised in DBDs (RFC 2328 section 10.6).
    mtu: u16,
    hello_interval: u16,
    dead_interval: u32,
    /// RFC 2328 Appendix B `RxmtInterval` (BIRD `rxmtint`, FRR
    /// `retransmit-interval`) in milliseconds. Resolved from the
    /// per-interface `OspfIfSpec::rxmt_interval` (seconds) -> global
    /// `DaemonConfig::ospf_rxmt_interval` (seconds) -> 5 s default,
    /// multiplied by 1_000 so the underlying `DbExchange::poll` clock
    /// reads the right gap.
    rxmt_interval_ms: u64,
    priority: u8,
    /// RFC 2328 section 9.1 network type - `Broadcast` runs the DR/BDR
    /// election, `PointToPoint` (the default) adjacencies with every
    /// bidirectional neighbor.
    network_type: OspfNetworkType,
    /// Elected DR/BDR as IP interface addresses (section A.3.2; 0 = none).
    dr: u32,
    bdr: u32,
    /// This router's own router-id (the election tie-break input).
    router_id: u32,
    /// Interface FSM state (section 9.4): `Waiting` until the wait timer or
    /// BackupSeen, then DR/Backup/DR-Other from the election.
    if_state: IfState,
    /// When the section 9.3 WaitTimer fires (ms since daemon start;
    /// RouterDeadInterval after interface-up). 0 = not waiting.
    wait_deadline_ms: u64,
    /// Set when a neighbor started/stopped declaring itself DR/BDR or
    /// its priority changed (section 10.3 NeighborChange) or the bidirectional
    /// set changed - the next pump re-runs the election.
    election_dirty: bool,
    /// IPv4 addresses (primary + secondary) for stub links + the Hello
    /// network mask.
    addrs: Vec<InterfaceV4Addr>,
    transport: OspfV2Transport,
    /// RFC 8665 section 6: the adjacency segment advertised for this
    /// interface's Full adjacencies (an absolute SRLB label). `None` =
    /// the interface originates no Extended Link LSA.
    adj_sid: Option<u32>,
    /// Last Hello we sent on this interface (ms since daemon start).
    last_hello_ms: u64,
    /// Router-ids heard on this interface, parsed from their Hellos.
    /// Drives the Hello neighbor list, the dead timer and the election.
    heard: BTreeMap<u32, HeardNeighbor>,
    /// Sequence number of our current Network-LSA for this segment
    /// (section 12.4.2 - only originated when we are the DR), and whether one
    /// is currently active (needs flushing when we cease to be DR).
    net_lsa_seq: Option<u32>,
    net_lsa_active: bool,
    /// The E-bit / N-bit pair the section 10.5 receive check compares against
    /// and `build_hello` transmits, derived from the interface's area
    /// type: normal areas set the E-bit, stub areas set neither, NSSA
    /// areas set the N-bit only (RFC 2328 section 10.5, RFC 3101 section 2.1).
    hello_options: u8,
}

/// v2 Hello Options bits (RFC 2328 section A.1 / RFC 3101 section 2.1).
const HELLO_OPT_E_BIT: u8 = 0x02;
const HELLO_OPT_N_BIT: u8 = 0x08;

/// The Hello Options byte an interface's area implies: the E-bit
/// mirrors the area's ExternalRoutingCapability (RFC 2328 section 10.5) and
/// the N-bit marks an NSSA (RFC 3101 section 2.1). An area without a
/// `[[ospf.area]]` entry is a normal area - E-bit set.
fn area_hello_options(cfg: &DaemonConfig, area: u32) -> u8 {
    match cfg.ospf_areas.iter().find(|spec| spec.id == Some(area)) {
        Some(spec) => match spec.kind.as_deref() {
            Some("stub") => 0,
            Some("nssa") => HELLO_OPT_N_BIT,
            _ => HELLO_OPT_E_BIT,
        },
        None => HELLO_OPT_E_BIT,
    }
}

/// One neighbor heard on an interface (RFC 2328 section 10.5 Hello state).
#[derive(Debug, Clone, Copy)]
struct HeardNeighbor {
    /// The neighbor's IP interface address on the segment (source of
    /// its Hellos) - the election identity (section A.3.2 DR/BDR wire form).
    ip: u32,
    priority: u8,
    /// The DR/BDR the neighbor claims in its Hellos (IP addresses).
    stated_dr: u32,
    stated_bdr: u32,
    /// Last heard (ms since daemon start).
    last_ms: u64,
    /// The neighbor lists our router-id - bidirectional (state >= 2-Way
    /// per section 10.1), i.e. eligible for the section 9.4 election input.
    bidirectional: bool,
}

/// One dynamic neighbor session, keyed by `(area, router-id)` in
/// [`OspfDaemon::neighbors`].
struct Neighbor {
    handle: SessionHandle,
    /// Interface the neighbor was first heard on - outbound LSUs are
    /// transmitted there.
    ifindex: u32,
    established: bool,
    /// RFC 3623 section 3 helper state for this neighbour: while active the
    /// dead timer holds off removing the session and the Router-LSA
    /// keeps advertising the adjacency as if Full.
    helper: HelperEntry,
}

/// OSPFv2 authentication runtime state (RFC 2328 section D).
///
/// Carries the per-strategy state the send and receive paths need:
/// `None` is NullAuth (the default - au_type = 0, no per-packet work);
/// `Simple` carries the [`lr_ospf::auth::SimplePassword`] used to
/// stamp the 8-byte auth_data field; `Crypto` carries an
/// `Arc<Mutex<CryptoAuth>>` so the send path can advance the
/// crypto_seq and the receive path can update the anti-replay
/// last_peer_seq (RFC 2328 section D.3.3). The `Arc` clone in the existing
/// `let auth = self.auth.clone()` send-path pattern is a refcount
/// bump, so the borrow checker pattern stays the same.
///
/// The crypto anti-replay record is kept per sending neighbor (RFC
/// 2328 section D.5.3: "the cryptographic sequence number recorded in the
/// sending neighbor's data structure") - [`CryptoAuth::verify_from`]
/// keys the record by the packet's IPv4 source address, so one shared
/// key on a multi-access segment never lets neighbor A's sequence
/// number make neighbor B's legitimate packets look like replays.
impl OspfAuthState {
    /// RFC 2328 section D.5.3: the anti-replay record of a neighbor that
    /// went Down is reset - the neighbor's next session bootstraps a
    /// fresh record from its first accepted packet. No-op for the
    /// null and simple-password strategies (they keep no per-neighbor
    /// record).
    fn forget_peer(&mut self, ip: u32) {
        if let OspfAuthState::Crypto(arc) = self {
            arc.lock().unwrap().forget_peer(Ipv4Addr::from(ip).octets());
        }
    }
}

#[derive(Debug, Clone, Default)]
enum OspfAuthState {
    /// AuType 0 (NullAuth, the default).
    #[default]
    None,
    /// AuType 1 (SimplePassword, RFC 2328 section D.2).
    Simple(lr_ospf::auth::SimplePassword),
    /// AuType 2 (Crypto auth, RFC 2328 section D.3 + RFC 5709). The
    /// `Arc<Mutex<_>>` lets the send path advance the crypto_seq
    /// without re-borrowing `self`.
    Crypto(Arc<Mutex<lr_ospf::auth::CryptoAuth>>),
}

impl OspfAuthState {
    /// True when the strategy is anything other than NullAuth - the
    /// send path uses this to choose between "apply auth then finalize
    /// the checksum" (auth active) and "leave the existing checksum
    /// alone" (NullAuth).
    fn is_active(&self) -> bool {
        !matches!(self, Self::None)
    }
}

// ---------------------------------------------------------------------
// Configuration reload - the interface set as units (issue #101).
//
// The unit model mirrors the BGP engine's peer reload:
//
// - **One configured interface is one unit.** An interface added,
//   removed or re-tuned costs exactly that interface: a removal
//   closes its adjacencies (sessions withdrawn, its Network-LSA and
//   Extended-Link LSA flushed) and re-originates the area's
//   Router-LSA without its links; an add resolves against the kernel
//   and starts from interface-down; a re-tune updates the wire/LSA
//   parameters in place with the adjacencies kept. Every other
//   interface's adjacencies keep running.
// - **Identity fields (area, network type) change = unit restart** -
//   a Remove + Add pair (the FRR behaviour: nothing about the
//   adjacency is worth preserving across an area move or a type
//   change).
// - **Daemon-wide policy is swappable in place**: the RFC 2328 section D
//   auth strategy (new packets are stamped with the fresh strategy -
//   peers must be reconfigured in lockstep, exactly as they would
//   after a restart) and the RFC 3623 section 3 helper policy flags.
//
// Threading: the reload closure runs on the signal-handling or API
// thread, never on the engine loop; the plan it queues is applied by
// the engine's [`OspfDaemon::pump`] on its next pass (the loop's
// poll-timeout ceiling, <=50 ms). Everything fallible - parse,
// finalize, address resolution, the raw-socket bind for a new
// interface - happens in the planner, so the apply pass is
// infallible by construction (the atomicity contract every engine
// reload carries: a validation failure keeps the running
// configuration entirely unchanged).
//
// Not reloadable (reported as requiring a restart, honestly): the
// router-id, the SR origination config (SRGB / prefix-SIDs /
// mapping-server ranges), the graceful-restart role and period, and
// the `[[ospf.area]]` types. Those are daemon-wide identity or
// origination surfaces, not session-table state.
// ---------------------------------------------------------------------

/// The effective (resolved) parameters of one configured interface -
/// the diff surface of the interface-set reload. Per-interface values
/// override the `[ospf]` globals, which override the RFC 2328
/// defaults; the same resolution [`resolve_interface`] applies, minus
/// the kernel work (addresses, raw-socket bind, MTU) only the
/// engine's apply path needs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OspfIfEffective {
    name: String,
    area: u32,
    network_type: OspfNetworkType,
    cost: u16,
    hello_interval: u16,
    dead_interval: u32,
    rxmt_interval_ms: u64,
    priority: u8,
    adj_sid: Option<u32>,
}

impl OspfIfEffective {
    /// Resolve one spec against the config's globals (the pure half of
    /// [`resolve_interface`]). An invalid `network_type` is named per
    /// interface (finalize already rejects it globally).
    fn resolve(cfg: &DaemonConfig, spec: &OspfIfSpec) -> Result<Self, String> {
        let name = spec.label().to_string();
        let network_type = match spec.network_type.as_deref() {
            None | Some("p2p") | Some("point-to-point") | Some("") => OspfNetworkType::PointToPoint,
            Some("broadcast") => OspfNetworkType::Broadcast,
            Some(other) => {
                return Err(format!(
                    "interface {name}: unknown network_type '{other}' \
                     (use \"p2p\" or \"broadcast\")"
                ))
            }
        };
        let hello = spec
            .hello_interval
            .unwrap_or(cfg.ospf_hello_interval)
            .max(1);
        let dead = spec
            .dead_interval
            .unwrap_or(cfg.ospf_dead_interval)
            .max(u32::from(hello));
        let rxmt_secs = spec.rxmt_interval.unwrap_or(cfg.ospf_rxmt_interval).max(1);
        Ok(Self {
            name,
            area: spec.area.unwrap_or(cfg.ospf_area),
            network_type,
            cost: spec.cost.unwrap_or(10),
            hello_interval: hello,
            dead_interval: dead,
            rxmt_interval_ms: u64::from(rxmt_secs) * 1_000,
            priority: spec.priority.unwrap_or(1),
            adj_sid: spec.adj_sid,
        })
    }
}

/// In-place parameter deltas for one kept interface (identity - name,
/// area, network type - unchanged): `None` fields keep the live value.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct OspfIfRetune {
    cost: Option<u16>,
    hello_interval: Option<u16>,
    dead_interval: Option<u32>,
    rxmt_interval_ms: Option<u64>,
    priority: Option<u8>,
    /// `Some(None)` = the adj_sid was removed; `Some(Some(v))` = set
    /// or changed. `None` = unchanged.
    adj_sid: Option<Option<u32>>,
}

impl OspfIfRetune {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// One operator-facing summary of the changed fields
    /// (`"cost 10 -> 20, hello 10s -> 5s"`).
    fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(v) = self.cost {
            parts.push(format!("cost -> {v}"));
        }
        if let Some(v) = self.hello_interval {
            parts.push(format!("hello -> {v}s"));
        }
        if let Some(v) = self.dead_interval {
            parts.push(format!("dead -> {v}s"));
        }
        if let Some(v) = self.rxmt_interval_ms {
            parts.push(format!("rxmt -> {}s", v / 1_000));
        }
        if let Some(v) = self.priority {
            parts.push(format!("priority -> {v}"));
        }
        if let Some(v) = self.adj_sid {
            match v {
                Some(sid) => parts.push(format!("adj-sid -> {sid}")),
                None => parts.push("adj-sid removed".into()),
            }
        }
        parts.join(", ")
    }
}

/// One planned interface-set operation, in apply order (removals and
/// replace-teardowns first, retunes next, installs last).
enum OspfIfOp {
    /// Install a newly resolved interface. The transport is already
    /// bound (the planner's fallible half); the apply pass re-anchors
    /// the broadcast WaitTimer base to its own clock.
    Add(Box<OspfInterface>),
    /// Tear one interface down by name: adjacencies on it close, its
    /// Network-LSA and Extended-Link LSA flush, and - when it was the
    /// area's last interface - the area's Router-LSA and SR LSAs
    /// flush (MaxAge) and the anchor session closes.
    Remove(String),
    /// Update a kept interface's parameters in place.
    Retune(String, OspfIfRetune),
}

/// One validated reload plan: everything the engine's apply pass
/// needs, with the fallible work already done. Queued by the planner,
/// drained in order by [`OspfDaemon::drain_reload_queue`].
struct OspfReloadPlan {
    ops: Vec<OspfIfOp>,
    /// The fresh auth strategy when `[ospf.auth]` changed.
    auth: Option<OspfAuthState>,
    /// Fresh RFC 3623 section 3 helper policy `(enabled, cap)` when the
    /// flags changed.
    gr_helper: Option<(bool, u32)>,
    /// Fresh stub/NSSA kinds (`[[ospf.area]]` tables resolved to
    /// `OspfAreaType`) for areas whose anchor the apply pass may
    /// create - an interface added at reload can introduce a new
    /// area, and that area comes up with its configured kind, not
    /// Normal.
    area_kinds: BTreeMap<u32, lr_router::OspfAreaType>,
}

/// The reload coordination state shared between the reload closure
/// (signal / API thread) and the engine loop: the closure validates
/// the fresh configuration, resolves every new interface (the kernel
/// work: addresses + raw-socket bind) and queues the plan; the pump
/// applies it on its next pass.
///
/// The target tables are the diff base for the NEXT reload and are
/// updated at queue time, so consecutive SIGHUPs chain correctly even
/// when the pump has not drained the earlier plan yet (the same
/// contract the LDP daemon's `current_binds` carries).
struct OspfReloadCoord {
    /// Interface table the last queued reload targeted.
    target: Mutex<Vec<OspfIfEffective>>,
    /// `[ospf.auth]` spec the last queued reload targeted.
    target_auth: Mutex<crate::daemon_config::OspfAuthSpec>,
    /// Helper policy the last queued reload targeted: `(enabled, cap)`.
    target_gr_helper: Mutex<(bool, u32)>,
    /// SPF-run pacing the daemon last applied - `(delay, hold,
    /// max-hold)` in ms. The startup triple at construction; each
    /// live re-arm advances it, so consecutive SIGHUPs chain.
    target_spf_throttle: Mutex<(u32, u32, u32)>,
    /// The shared router the live re-arm applies to (the throttle is
    /// a router-global setter, not interface state, so the plan
    /// applies it directly instead of queuing an op).
    router: std::sync::Arc<std::sync::RwLock<lr_router::DefaultRouter>>,
    /// The daemon's startup identity/origination snapshot, for the
    /// restart-required diff lines: router-id string, SRGB, prefix-SID
    /// specs, mapping-server specs, area specs, graceful-restart role
    /// and grace period.
    identity: OspfIdentitySnapshot,
    /// Queued plans, drained by the engine pump in order.
    queue: Mutex<Vec<OspfReloadPlan>>,
}

/// The startup identity/origination snapshot behind
/// [`OspfReloadCoord::identity`] - a tuple alias so the field's type
/// stays a single name (a struct would buy nothing: every consumer
/// destructures positionally).
type OspfIdentitySnapshot = (
    String,
    Option<(u32, u32)>,
    Vec<crate::daemon_config::OspfPrefixSidSpec>,
    Vec<crate::daemon_config::OspfMappingServerSpec>,
    Vec<OspfAreaSpec>,
    (bool, u32),
    bool,
    Option<String>,
);

impl OspfReloadCoord {
    /// Snapshot the startup configuration's reload surface.
    pub(crate) fn new(
        cfg: &DaemonConfig,
        router: std::sync::Arc<std::sync::RwLock<lr_router::DefaultRouter>>,
    ) -> Self {
        let target = cfg
            .ospf_interfaces
            .iter()
            .map(|spec| OspfIfEffective::resolve(cfg, spec))
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_default();
        Self {
            target: Mutex::new(target),
            target_auth: Mutex::new(cfg.ospf_auth.clone()),
            target_gr_helper: Mutex::new((cfg.ospf_gr_helper, cfg.ospf_helper_grace_cap)),
            target_spf_throttle: Mutex::new((
                cfg.ospf_spf_delay_ms,
                cfg.ospf_spf_hold_ms,
                cfg.ospf_spf_max_hold_ms,
            )),
            router,
            identity: (
                cfg.router_id.clone(),
                cfg.ospf_srgb_base.zip(cfg.ospf_srgb_range),
                cfg.ospf_prefix_sids.clone(),
                cfg.ospf_mapping_servers.clone(),
                cfg.ospf_areas.clone(),
                (cfg.ospf_graceful_restart, cfg.ospf_grace_period),
                cfg.ospf_sr_receive,
                cfg.ospf_gr_state_file.clone(),
            ),
            queue: Mutex::new(Vec::new()),
        }
    }

    /// Take every queued plan (the pump's drain side).
    fn take_plans(&self) -> Vec<OspfReloadPlan> {
        std::mem::take(&mut *self.queue.lock().unwrap())
    }
}

/// Validate the fresh configuration against the live target and queue
/// the plan. Everything fallible happens here; an `Err` aborts the
/// whole reload with nothing queued (the running configuration keeps
/// running). Returns the operator-facing report lines.
fn plan_ospf_reload(fresh: &DaemonConfig, coord: &OspfReloadCoord) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    let mut ops: Vec<OspfIfOp> = Vec::new();

    let target = coord.target.lock().unwrap().clone();
    // The fresh table resolved against the fresh globals. Duplicate
    // names are rejected here (the unit identity is the name - a
    // duplicate would make the diff ambiguous).
    let mut fresh_eff: Vec<OspfIfEffective> = Vec::new();
    for spec in &fresh.ospf_interfaces {
        let eff = OspfIfEffective::resolve(fresh, spec).map_err(|e| format!("ospf: {e}"))?;
        if fresh_eff.iter().any(|e| e.name == eff.name) {
            return Err(format!(
                "ospf: duplicate interface '{}' in the fresh configuration",
                eff.name
            ));
        }
        fresh_eff.push(eff);
    }

    // Removals (and the teardown half of a replace) first, so a unit
    // restarted under the same name lands in a clean slot.
    for old in &target {
        if !fresh_eff.iter().any(|f| f.name == old.name) {
            ops.push(OspfIfOp::Remove(old.name.clone()));
            lines.push(format!(
                "ospf: interface {} removed (adjacencies closed, LSAs re-originated)",
                old.name
            ));
        }
    }

    // Adds, replaces and retunes.
    for eff in &fresh_eff {
        let spec = fresh
            .ospf_interfaces
            .iter()
            .find(|s| s.label() == eff.name)
            .expect("fresh_eff was built from this table");
        let Some(old) = target.iter().find(|t| t.name == eff.name) else {
            // New interface - resolve against the kernel now (the
            // fallible half: addresses, raw-socket bind, MTU).
            ops.push(OspfIfOp::Add(Box::new(
                resolve_interface(fresh, spec).map_err(|e| format!("ospf: {e}"))?,
            )));
            lines.push(format!(
                "ospf: interface {} added (area {}, {})",
                eff.name,
                area_label(eff.area),
                if eff.network_type == OspfNetworkType::Broadcast {
                    "broadcast"
                } else {
                    "point-to-point"
                },
            ));
            continue;
        };
        if old.area != eff.area || old.network_type != eff.network_type {
            // Identity change: restart the unit. The teardown half
            // rides the same Remove op shape (a replace under one
            // name is a Remove followed by an Add).
            let teardown = matches!(
                ops.last(),
                Some(OspfIfOp::Remove(n)) if *n == eff.name
            );
            if !teardown {
                ops.push(OspfIfOp::Remove(old.name.clone()));
            }
            ops.push(OspfIfOp::Add(Box::new(
                resolve_interface(fresh, spec).map_err(|e| format!("ospf: {e}"))?,
            )));
            lines.push(format!(
                "ospf: interface {} restarted ({} -> area {}, {})",
                eff.name,
                if old.area != eff.area {
                    format!("area {} ->", area_label(old.area))
                } else {
                    "type change".to_string()
                },
                area_label(eff.area),
                if eff.network_type == OspfNetworkType::Broadcast {
                    "broadcast"
                } else {
                    "point-to-point"
                },
            ));
            continue;
        }
        // Same unit identity: diff the parameters.
        let retune = OspfIfRetune {
            cost: (old.cost != eff.cost).then_some(eff.cost),
            hello_interval: (old.hello_interval != eff.hello_interval)
                .then_some(eff.hello_interval),
            dead_interval: (old.dead_interval != eff.dead_interval).then_some(eff.dead_interval),
            rxmt_interval_ms: (old.rxmt_interval_ms != eff.rxmt_interval_ms)
                .then_some(eff.rxmt_interval_ms),
            priority: (old.priority != eff.priority).then_some(eff.priority),
            adj_sid: (old.adj_sid != eff.adj_sid).then_some(eff.adj_sid),
        };
        if !retune.is_empty() {
            ops.push(OspfIfOp::Retune(eff.name.clone(), retune));
            lines.push(format!(
                "ospf: interface {} re-tuned ({})",
                eff.name,
                retune.summary()
            ));
        }
    }

    // Daemon-wide policy diffs.
    let fresh_auth = fresh.ospf_auth.clone();
    let auth_changed = *coord.target_auth.lock().unwrap() != fresh_auth;
    let auth = if auth_changed {
        Some(build_ospf_auth(fresh))
    } else {
        None
    };
    if auth_changed {
        lines.push(format!(
            "ospf: auth strategy -> {} (new packets carry the fresh strategy)",
            fresh.ospf_auth.effective_type()
        ));
    }
    let fresh_gr = (fresh.ospf_gr_helper, fresh.ospf_helper_grace_cap);
    let gr_changed = *coord.target_gr_helper.lock().unwrap() != fresh_gr;
    if gr_changed {
        lines.push(format!(
            "ospf: gr-helper policy -> enabled={} cap={}s",
            fresh_gr.0, fresh_gr.1
        ));
    }

    // SPF-run pacing is a live router-global: diff the fresh triple
    // against the last applied one and re-arm the router in place,
    // one report line - FRR's `timers throttle spf` applies the same
    // way, mid-run. A run already pending keeps its due time (the
    // setter's contract); the fresh intervals govern every schedule
    // decision after the swap.
    let fresh_spf = (
        fresh.ospf_spf_delay_ms,
        fresh.ospf_spf_hold_ms,
        fresh.ospf_spf_max_hold_ms,
    );
    {
        let mut applied = coord.target_spf_throttle.lock().unwrap();
        if *applied != fresh_spf {
            coord.router.write().unwrap().set_ospf_spf_throttle_ms(
                fresh_spf.0,
                fresh_spf.1,
                fresh_spf.2,
            );
            let (od, oh, om) = *applied;
            lines.push(format!(
                "ospf: spf throttle {od}/{oh}/{om} -> {}/{}/{} ms \
                 (delay/hold/max-hold re-armed in place)",
                fresh_spf.0, fresh_spf.1, fresh_spf.2
            ));
            *applied = fresh_spf;
        }
    }

    // Restart-required surfaces, reported honestly: the router-id,
    // the SR origination config, the graceful-restart role/period and
    // the area types.
    let (rid, srgb, sids, ranges, areas, gr_role, sr_receive, gr_state_file) = &coord.identity;
    if *rid != fresh.router_id {
        lines.push("ospf: router-id change requires a restart (the OSPF speaker identity)".into());
    }
    if *srgb != fresh.ospf_srgb_base.zip(fresh.ospf_srgb_range)
        || *sids != fresh.ospf_prefix_sids
        || *ranges != fresh.ospf_mapping_servers
    {
        lines.push(
            "ospf: SR configuration changes require a restart (srgb / prefix-sids / mapping-server)"
                .into(),
        );
    }
    if *areas != fresh.ospf_areas {
        lines.push("ospf: area type changes require a restart".into());
    }
    if *gr_role != (fresh.ospf_graceful_restart, fresh.ospf_grace_period) {
        lines.push(
            "ospf: graceful-restart role/period changes require a restart (the shutdown path)"
                .into(),
        );
    }
    // RFC 8665 reception: the resolver walks the LSDB as Prefix-SID
    // LSAs arrive, so arming (or disarming) it mid-flight would leave
    // the labels already learned before the switch resolved (or
    // stale after it) until their LSAs refresh - a half-applied
    // surface. The receipt lands instead; a restart arms the switch
    // against the full LSDB.
    if *sr_receive != fresh.ospf_sr_receive {
        lines.push(
            "ospf: sr_receive changes require a restart (the RFC 8665 resolver is armed at startup)"
                .into(),
        );
    }
    // The graceful-restart state file is read once, at boot, to
    // resume adjacencies a restart interrupted; a changed path or
    // socket-derived default takes effect at the next restart.
    if *gr_state_file != fresh.ospf_gr_state_file {
        lines.push(
            "ospf: gr_state_file changes require a restart (the state is read at boot)".into(),
        );
    }

    if ops.is_empty() && auth.is_none() && !gr_changed {
        // Nothing queued; the restart-required lines above (if any)
        // still surface.
        *coord.target.lock().unwrap() = fresh_eff;
        *coord.target_auth.lock().unwrap() = fresh_auth;
        *coord.target_gr_helper.lock().unwrap() = fresh_gr;
        return Ok(lines);
    }
    let n_units = ops.len();
    // The stub/NSSA kinds of the fresh configuration, for areas this
    // plan may anchor (an Add can introduce a new area).
    let area_kinds: BTreeMap<u32, lr_router::OspfAreaType> = fresh
        .ospf_areas
        .iter()
        .filter_map(|spec| Some((spec.id?, area_kind(spec)?)))
        .collect();
    coord.queue.lock().unwrap().push(OspfReloadPlan {
        ops,
        auth,
        gr_helper: gr_changed.then_some(fresh_gr),
        area_kinds,
    });
    // The plan is queued: the target tables advance to the fresh
    // state so the next reload diffs against what this one will
    // produce (chaining - see the struct doc).
    *coord.target.lock().unwrap() = fresh_eff;
    *coord.target_auth.lock().unwrap() = fresh_auth;
    *coord.target_gr_helper.lock().unwrap() = fresh_gr;
    lines.push(format!(
        "ospf: interface-set reload queued ({n_units} unit(s) - applied on the next engine pass)"
    ));
    Ok(lines)
}

/// Drop reasons the [`DropWarnGate`] tracks: an authentication
/// failure and a Hello mismatch.
pub(super) const DROP_WARN_AUTH: u8 = 0;
pub(super) const DROP_WARN_HELLO: u8 = 1;
pub(super) const DROP_WARN_SOURCE: u8 = 2;

/// One `warn` per (interface, peer, reason) per window.
const DROP_WARN_WINDOW_MS: u64 = 60_000;

/// Ceiling on remembered (interface, peer, reason) keys. The gate's
/// key space is attacker-influenceable (a spoofer controls the
/// Router-Id it sends), so a full gate stops accepting new keys
/// instead of growing without bound - a key it already knows keeps
/// its per-window warn.
const DROP_WARN_GATE_CAP: usize = 1024;

/// Per-(interface, peer) gate that keeps the receive-boundary drop
/// diagnostics bounded: a misconfigured or malicious peer can drop
/// packets at line rate (forged OSPF datagrams on 224.0.0.5), so
/// each drop reason logs at `warn` at most once per peer per
/// [`DROP_WARN_WINDOW_MS`]; the per-packet view stays on the debug
/// trace (`LR_OSPF_DEBUG`). Shared with `daemon_ospf3`.
#[derive(Default)]
pub(super) struct DropWarnGate {
    /// (if_index, peer router-id, reason) -> the `now_ms` of the last
    /// warn that fired.
    last: BTreeMap<(u32, u32, u8), u64>,
}

impl DropWarnGate {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// True when this (interface, peer, reason) may log its `warn`
    /// now - the first drop within a window, then one re-arm per
    /// elapsed window.
    pub(super) fn should_warn(&mut self, key: (u32, u32, u8), now_ms: u64) -> bool {
        match self.last.get(&key).copied() {
            Some(t) if now_ms.saturating_sub(t) < DROP_WARN_WINDOW_MS => false,
            Some(_) => {
                self.last.insert(key, now_ms);
                true
            }
            None if self.last.len() < DROP_WARN_GATE_CAP => {
                self.last.insert(key, now_ms);
                true
            }
            None => false,
        }
    }
}

/// Daemon-wide state (the router is shared with the ticker/API threads).
struct OspfDaemon {
    router: Arc<RwLock<DefaultRouter>>,
    /// Protocol snapshots shared with the runtime API (`show ospf`).
    views: Arc<crate::proto_views::ProtoViews>,
    interfaces: Vec<OspfInterface>,
    neighbors: BTreeMap<(u32, u32), Neighbor>,
    /// Router-LSA re-originations scheduled for the future (area -> due
    /// ms). RFC 2328 section 14 MinLSArrival: receivers reject a new instance
    /// of an LSA within ~1 s of the previous one, so adjacency-driven
    /// re-origination (new p2p links) must be spaced from the instance
    /// the exchange just delivered - mirroring the calc-cycle delay
    /// BIRD/FRR naturally have.
    pending_reorig: BTreeMap<u32, u64>,
    /// Latched ASBR state for the E-bit transition detection in
    /// [`Self::pump_reoriginate`] - `None` until the first pass.
    asbr_latched: Option<bool>,
    /// Area -> anchor session (registers the area, accepts
    /// self-originated LSAs; output never reaches the wire).
    anchors: BTreeMap<u32, SessionHandle>,
    /// Area -> sequence number of our current Router-LSA instance.
    lsa_seq: BTreeMap<u32, u32>,
    /// RFC 3623 section 3 helper policy (from the config; helpers are on by
    /// default, matching BIRD `AWARE` / FRR's helper default).
    gr_helper_enabled: bool,
    /// FRR `supported_grace_time`: the grace ceiling this router
    /// honours (longer requests are clamped, not refused).
    gr_helper_cap: u32,
    /// The configured grace period (seconds) - advertised in the
    /// shutdown Grace-LSAs and persisted to the state file.
    gr_grace_period: u32,
    /// Monotonic floor for this router's Grace-LSA sequence lineage:
    /// every originated instance is strictly newer than the floor,
    /// which is seeded from the state file across restarts. Keeps a
    /// post-flush shutdown (or a restart) from ever sending an
    /// older-sequence instance that receivers would dedup or drop.
    gr_seq_floor: u32,
    /// Where the graceful-restart state (deadline + grace period)
    /// survives the restart. `--ospf-gr-state-file`, defaulting to
    /// `<api-socket>.gr` when the runtime API socket is configured;
    /// `None` means restarts cannot resume recovery (helpers still
    /// work - the restarted router just re-syncs without section 2
    /// origination suppression).
    gr_state_file: Option<String>,
    /// RFC 3623 section 2 graceful-restart recovery, per area: each tracker
    /// holds that area's pre-restart adjacency set and latches its
    /// section 2.2 outcome. Non-empty only while the daemon (re)started with
    /// `graceful_restart` enabled and recovery has not finished; live
    /// trackers suppress topology-LSA origination (section 2 (1)).
    gr_recovery: BTreeMap<u32, RestartTracker>,
    /// Area -> topology version at the last pump pass - the section 3.2 (3)
    /// change detector that exits helpers.
    gr_topology: BTreeMap<u32, u64>,
    /// RFC 8665: this router's SRGB (base, range) when Segment Routing
    /// is configured. `None` = the node originates no SR LSAs.
    sr_srgb: Option<(u32, u32)>,
    /// RFC 8665: the locally originated prefix SIDs (one Extended
    /// Prefix Opaque LSA each).
    sr_sids: Vec<SrSidConfig>,
    /// RFC 8665 section 4: the locally originated mapping-server ranges (one
    /// Extended Prefix Opaque LSA carrying an Extended Prefix Range
    /// TLV each).
    sr_ranges: Vec<SrRangeConfig>,
    /// (area, ifindex) -> the interface's Extended Link LSA is active
    /// (some adjacency on it is Full). Drives the section 7.4.1 withdrawal
    /// when the last Full adjacency drops.
    sr_link_active: BTreeMap<(u32, u32), bool>,
    /// (area, ifindex, neighbor rid) -> the kernel pop label installed
    /// for that adjacency's tail (in-label -> pop, via the neighbour).
    /// Mirrored only with `install_kernel` + kernel MPLS available.
    sr_link_pops: BTreeMap<(u32, u32, u32), u32>,
    /// `install_kernel` (the daemon-wide kernel-mirror switch) -
    /// gates the adjacency tail pops alongside the prefix-SID ones.
    install_kernel_mpls: bool,
    /// (area, link_state_id) -> last originated sequence number for our
    /// SR LSAs (RI Opaque Type 4 + Extended Prefix Opaque Type 7). The
    /// LSDB instance is the floor, mirroring the Router-LSA rule.
    sr_seq: BTreeMap<(u32, u32), u32>,
    /// Snapshot of the graceful-restart state for the runtime API
    /// `status` command (shared with the API thread).
    gr_status: Arc<std::sync::Mutex<Vec<String>>>,
    router_id: RouterId,
    /// The daemon's router-event bus (the event-bus wiring). The main
    /// loop's `handle_router_events` publishes the
    /// batches it drains from `poll_events()` (in `pump_gr`, the
    /// packet-receive path, the dead-neighbor path and the shutdown
    /// path); the kernel-mirror thread subscribed to this bus applies
    /// the route events to the kernel FIB on its own thread - the
    /// Loc-RIB -> kernel path for OSPF routes without any mirror state
    /// on the daemon struct.
    event_bus: lr_router::event_bus::EventBus,
    /// OSPFv2 authentication state (RFC 2328 section D). The enum carries the
    /// per-strategy runtime state the send and receive paths need:
    ///
    /// - [`OspfAuthState::None`] = NullAuth (AuType 0, the RFC default)
    ///   -- every packet carries au_type = 0 and an all-zero auth_data
    ///   field; received packets are accepted regardless of the
    ///   auth_data value.
    /// - [`OspfAuthState::Simple`] = AuType 1 - every outgoing packet
    ///   has au_type = 1 and the auth_data field set to the configured
    ///   password (zero-padded / truncated to 8 bytes by
    ///   [`lr_ospf::auth::SimplePassword::new`]); received packets
    ///   whose au_type or auth_data do not match are dropped before
    ///   the LSDB sees them (RFC 2328 section D.1 "If the authentication
    ///   proves unsuccessful, the packet is dropped").
    /// - [`OspfAuthState::Crypto`] = AuType 2 (RFC 2328 section D.3 +
    ///   RFC 5709) - every outgoing packet has au_type = 2, the
    ///   header's auth_data field carries the RFC 2328 section D.3 Figure 18
    ///   layout `0(2) | key_id | auth_data_len | crypto_seq(4)`, and
    ///   the RFC 5709 section 3.3 (4) authentication trailer (the bare
    ///   HMAC-SHA digest) is appended after the OSPF body. Received
    ///   packets are verified: key_id, auth_data_len, MAC and the
    ///   anti-replay crypto_seq (RFC 2328 section D.5.3(2) - not less than
    ///   the last-seen value; equality is a legal retransmission).
    ///
    /// The crypto state is wrapped in `Arc<Mutex<_>>` because the
    /// send path advances the crypto_seq (the daemon is logically
    /// single-threaded but the borrow checker still requires
    /// interior mutability - the existing send loops clone the auth
    /// out of `&mut self` so the per-packet apply call can mutate
    /// without re-borrowing `self`). The `Arc` clone is a refcount
    /// bump, so the existing `let auth = self.auth.clone()` pattern
    /// in `pump_hellos` / `pump_outbound` / `send_grace_lsas` keeps
    /// working unchanged.
    auth: OspfAuthState,
    /// The reload coordination state shared with the reload closure
    /// (issue #101): the closure queues validated plans, the pump
    /// drains them - see [`OspfReloadCoord`].
    reload_coord: Arc<OspfReloadCoord>,
    /// The engine loop's registration handle (unix, mio loop): a
    /// reload-added interface registers its raw fd through it so
    /// its packets wake the loop immediately - the registration the
    /// startup fds get. `None` off the mio loop (non-unix, or the
    /// poll-and-sleep fallback), where the pump's own sweep still
    /// services new interfaces at the timeout ceiling.
    poll_registry: Option<crate::ospf_engine_loop::PollRegistry>,
    /// Receive-boundary drop diagnostics gate: an auth failure or a
    /// Hello mismatch logs at `warn` once per peer per minute, and
    /// at debug otherwise - see [`DropWarnGate`].
    drop_warn_gate: DropWarnGate,
}

/// One configured prefix SID (RFC 8665 section 5): the prefix, its SID index
/// into the SRGB, whether it is a node segment (RFC 7684 section 2.1 N-flag),
/// whether the penultimate hop must keep the label (RFC 8665 section 5 NP
/// flag, FRR `no-php-flag`) and the stable Opaque ID slot its Extended
/// Prefix Opaque LSA uses.
#[derive(Debug, Clone)]
struct SrSidConfig {
    prefix: [u8; 4],
    prefix_len: u8,
    sid: u32,
    node: bool,
    no_php: bool,
    opaque_index: u32,
}

/// One configured mapping-server range (RFC 8665 section 4): the Extended
/// Prefix Range TLV the daemon originates - `range_size` consecutive
/// prefixes from `prefix`, the first carrying `sid` (M-flag set on the
/// wire).
#[derive(Debug, Clone)]
struct SrRangeConfig {
    prefix: [u8; 4],
    prefix_len: u8,
    range_size: u32,
    no_php: bool,
    sid: u32,
    /// Stable Opaque ID slot of the carrying Extended Prefix LSA
    /// (continues after the prefix-SID slots).
    opaque_index: u32,
}

/// Entry point from `daemon.rs`.
pub(super) fn run_ospf_daemon(
    cfg: &DaemonConfig,
    rid: RouterId,
    host: Option<EngineHost>,
) -> ExitCode {
    // Note: `--user` / `--group` is honoured in this entry point.
    // Every configured interface's raw `IPPROTO_OSPF` socket is bound
    // below (in `resolve_interface`) BEFORE the privilege drop fires,
    // so the kernel sees the bind as root (or a user/network namespace
    // with `CAP_NET_RAW`); the drop then runs in the standalone arm of
    // the `match &host` block below, exactly mirroring the BGP and LDP
    // daemon paths. The previous code rejected the combination outright
    // (defects.txt `daemon_ospf.rs:L359-L366`); removing that gate keeps
    // the privileged work in privileged scope and the unprivileged work
    // (API socket, ticker, network I/O) under the reduced identity.
    if cfg.ospf_interfaces.is_empty() {
        log_error!(
            Component::Ospf,
            "--protocol ospf needs at least one interface \
             (--ospf-interface NAME or ospf interface blocks)"
        );
        return ExitCode::from(2);
    }
    // ---- Resolve interfaces against the kernel. ----
    let mut interfaces: Vec<OspfInterface> = Vec::new();
    for spec in &cfg.ospf_interfaces {
        match resolve_interface(cfg, spec) {
            Ok(mut iface) => {
                iface.router_id = rid.as_u32();
                log_info!(
                    Component::Ospf,
                    "ospf interface {} area {} - {} address(es), cost {}, \
                     hello {}s dead {}s rxmt {}s, {} (priority {}, state {})",
                    iface.name,
                    area_label(iface.area),
                    iface.addrs.len(),
                    iface.cost,
                    iface.hello_interval,
                    iface.dead_interval,
                    iface.rxmt_interval_ms / 1_000,
                    match iface.network_type {
                        OspfNetworkType::PointToPoint => "point-to-point",
                        OspfNetworkType::Broadcast => "broadcast",
                    },
                    iface.priority,
                    iface.if_state.name(),
                );
                interfaces.push(iface);
            }
            Err(e) => {
                log_warn!(Component::Daemon, "ospf interface {}: {}", spec.label(), e);
                return ExitCode::from(1);
            }
        }
    }
    // Standalone: apply the cross-protocol config ([[static]],
    // [[aggregate]], [[redistribute]]) like the multi-protocol
    // supervisor - a `--protocol ospf` daemon must not silently ignore
    // its [[static]] table.
    let router: Arc<RwLock<DefaultRouter>> = match &host {
        Some(h) => Arc::clone(&h.runtime.router),
        None => {
            let router = Arc::new(RwLock::new(DefaultRouter::new()));
            if let Err(e) = crate::apply_cross_protocol_config(
                cfg,
                &mut router.write().unwrap(),
                crate::import_connected_routes_enabled(cfg, false),
            ) {
                log_error!(Component::Ospf, "error: {e}");
                return ExitCode::from(2);
            }
            router
        }
    };
    // The event bus the daemon's drained events publish to (the
    // wiring). Standalone: the bus is created here and shared
    // with the Runtime below; embedded: the supervisor's runtime's bus
    // - every engine publishes to the same bus the supervisor's
    // kernel-mirror thread subscribes to.
    let event_bus = match &host {
        Some(h) => h.runtime.event_bus.clone(),
        None => lr_router::event_bus::EventBus::new(),
    };
    // The reload coordination (issue #101): built from the startup
    // config's interface table; shared between the reload closure
    // (standalone: `runtime.reload`; embedded: the supervisor's
    // engine-reload registry) and the daemon's pump.
    let reload_coord = Arc::new(OspfReloadCoord::new(cfg, std::sync::Arc::clone(&router)));
    let mut daemon = OspfDaemon {
        router,
        views: match &host {
            Some(h) => Arc::clone(&h.runtime.protocol_views),
            None => Arc::new(crate::proto_views::ProtoViews::new()),
        },
        event_bus: event_bus.clone(),
        interfaces,
        neighbors: BTreeMap::new(),
        pending_reorig: BTreeMap::new(),
        asbr_latched: None,
        anchors: BTreeMap::new(),
        lsa_seq: BTreeMap::new(),
        gr_helper_enabled: cfg.ospf_gr_helper,
        gr_helper_cap: cfg.ospf_helper_grace_cap,
        gr_grace_period: cfg.ospf_grace_period,
        gr_seq_floor: 0,
        gr_state_file: cfg
            .ospf_gr_state_file
            .clone()
            .or_else(|| cfg.api_socket.as_ref().map(|s| format!("{s}.gr"))),
        gr_recovery: BTreeMap::new(),
        gr_topology: BTreeMap::new(),
        sr_srgb: cfg.ospf_srgb_base.zip(cfg.ospf_srgb_range),
        sr_sids: {
            let mut sids = Vec::new();
            for (idx, spec) in cfg.ospf_prefix_sids.iter().enumerate() {
                let Some(prefix) = spec
                    .prefix
                    .as_deref()
                    .and_then(|p| p.parse::<lr_core::addr::Prefix>().ok())
                else {
                    continue; // finalize() already rejected this
                };
                let lr_core::addr::IpAddr::V4(octets) = prefix.addr else {
                    continue;
                };
                sids.push(SrSidConfig {
                    prefix: octets,
                    prefix_len: prefix.prefix_len,
                    sid: spec.sid.unwrap_or(0),
                    node: spec.node.unwrap_or(false),
                    no_php: spec.no_php.unwrap_or(false),
                    // Stable per-config-order slot: re-origination
                    // keeps the same (advertising router, opaque ID)
                    // key, so a SID change refreshes its own LSA.
                    opaque_index: (idx + 1) as u32,
                });
            }
            sids
        },
        sr_ranges: {
            // Mapping-server ranges continue the Opaque ID space after
            // the prefix-SID slots so every Extended Prefix LSA keeps a
            // stable (advertising router, opaque ID) key.
            let mut ranges = Vec::new();
            let slot_base = cfg.ospf_prefix_sids.len();
            for (idx, spec) in cfg.ospf_mapping_servers.iter().enumerate() {
                let Some(prefix) = spec
                    .prefix
                    .as_deref()
                    .and_then(|p| p.parse::<lr_core::addr::Prefix>().ok())
                else {
                    continue; // finalize() already rejected this
                };
                let lr_core::addr::IpAddr::V4(octets) = prefix.addr else {
                    continue;
                };
                ranges.push(SrRangeConfig {
                    prefix: octets,
                    prefix_len: prefix.prefix_len,
                    range_size: spec.range_size.unwrap_or(1).max(1),
                    no_php: spec.no_php.unwrap_or(false),
                    sid: spec.sid.unwrap_or(0),
                    opaque_index: (slot_base + idx + 1) as u32,
                });
            }
            ranges
        },
        sr_link_active: BTreeMap::new(),
        sr_link_pops: BTreeMap::new(),
        install_kernel_mpls: cfg.install_kernel,
        sr_seq: BTreeMap::new(),
        gr_status: Arc::new(std::sync::Mutex::new(Vec::new())),
        router_id: rid,
        auth: build_ospf_auth(cfg),
        reload_coord: Arc::clone(&reload_coord),
        poll_registry: None,
        drop_warn_gate: DropWarnGate::new(),
    };
    // Surface the resolved auth strategy at startup so the operator
    // sees whether the daemon is signing packets and which strategy is
    // in effect. A SimplePassword configuration with no password is
    // wire-valid (the auth_data field is all zeros) but weak - log a
    // warning so the operator notices. Crypto auth surfaces the key
    // id, algorithm and current crypto_seq so the operator can
    // correlate the startup line with the peer's expectations.
    match &daemon.auth {
        OspfAuthState::None => {
            log_info!(
                Component::Ospf,
                "ospf auth: null (AuType 0, no authentication)"
            );
        }
        OspfAuthState::Simple(auth) => {
            if auth.password == [0u8; 8] {
                log_warn!(
                    Component::Ospf,
                    "ospf auth: simple-password with an all-zero password \
                     (wire-valid but offers no security)"
                );
            } else {
                log_info!(
                    Component::Ospf,
                    "ospf auth: simple-password (AuType 1, 8-byte credential)"
                );
            }
        }
        OspfAuthState::Crypto(auth) => {
            let a = auth.lock().unwrap();
            log_info!(
                Component::Ospf,
                "ospf auth: crypto (AuType 2, RFC 2328 section D.3 + RFC 5709) - \
                 key_id={}, algorithm={}, crypto_seq={}",
                a.key_id,
                a.algorithm,
                a.crypto_seq,
            );
        }
    }
    // RFC 3623 section 2: recovery is *resumed*, not assumed - the state
    // file written by the pre-restart process carries the grace
    // deadline. A fresh start (no file, or a deadline already past)
    // runs normal OSPF; a resume keeps topology-LSA origination
    // suppressed until section 2.2 exits (every pre-restart adjacency Full,
    // an inconsistent LSA, or the grace timeout).
    if cfg.ospf_graceful_restart {
        let now_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mut remaining: Option<u64> = None;
        match daemon.gr_state_file.as_deref().map(std::fs::read_to_string) {
            Some(Ok(text)) => {
                let mut parts = text.split_whitespace();
                let (deadline, period, floor) = (
                    parts.next().and_then(|d| d.parse::<u64>().ok()),
                    parts.next().and_then(|p| p.parse::<u32>().ok()),
                    parts.next().and_then(|s| s.parse::<u32>().ok()),
                );
                match (deadline, period) {
                    (Some(deadline), Some(period)) if deadline > now_unix_ms => {
                        log_info!(
                            Component::Ospf,
                            "ospf graceful restart recovery started \
                             (grace period {period}s, resuming a restart)"
                        );
                        remaining = Some(deadline - now_unix_ms);
                        // The pre-restart process's Grace-LSA sequence
                        // floor: every instance we send from here on is
                        // strictly newer than the ones the helpers hold.
                        if let Some(floor) = floor {
                            daemon.gr_seq_floor = daemon.gr_seq_floor.max(floor);
                        }
                        // The trackers run on the main-loop clock; the
                        // remaining wallclock seconds translate 1:1.
                        let remaining_secs = u32::try_from((deadline - now_unix_ms) / 1_000)
                            .unwrap_or(1)
                            .max(1);
                        for area in daemon.interfaces.iter().map(|i| i.area) {
                            daemon
                                .gr_recovery
                                .entry(area)
                                .or_insert_with(|| RestartTracker::new(remaining_secs, 0));
                        }
                    }
                    _ => {
                        // Expired or malformed: remove so a later
                        // graceful shutdown rewrites it cleanly.
                        let _ = daemon.gr_state_file.as_deref().map(std::fs::remove_file);
                        log_info!(
                            Component::Daemon,
                            "ospf graceful restart state expired - fresh start"
                        );
                    }
                }
            }
            _ => {
                log_info!(
                    Component::Ospf,
                    "ospf graceful restart enabled (no prior grace state - fresh start)"
                );
            }
        }
        let _ = remaining;
    }
    // ---- Router: one anchor session per area + area types. ----
    let daemon_iface_mtu = daemon.interfaces.first().map(|i| i.mtu).unwrap_or(1500);
    // The anchor session carries the first interface's RxmtInterval so
    // the area-level anchor reflects the operator's per-interface knob
    // when only one interface is configured (the common case). A
    // multi-interface daemon drives per-neighbor overrides through the
    // per-neighbor session builder above (the anchor is a Loc-RIB
    // entry, not a real neighbour, so its RxmtInterval is informational
    // only - the same way its MTU is).
    let daemon_iface_rxmt_ms = daemon
        .interfaces
        .first()
        .map(|i| i.rxmt_interval_ms)
        .unwrap_or(u64::from(cfg.ospf_rxmt_interval.max(1)) * 1_000);
    {
        let router_arc = Arc::clone(&daemon.router);
        let mut router = router_arc.write().unwrap();
        for area in daemon.interfaces.iter().map(|i| i.area) {
            if daemon.anchors.contains_key(&area) {
                continue;
            }
            match router.add_session(
                SessionConfig::ospfv2(rid, area)
                    .with_ospf_mtu(daemon_iface_mtu)
                    .with_ospf_rxmt_interval(daemon_iface_rxmt_ms),
            ) {
                Ok(h) => {
                    daemon.anchors.insert(area, h);
                }
                Err(e) => {
                    log_warn!(
                        Component::Ospf,
                        "ospf add_session area {}: {}",
                        area_label(area),
                        e
                    );
                    return ExitCode::from(1);
                }
            }
        }
        for area_spec in &cfg.ospf_areas {
            let Some(area) = area_spec.id else {
                continue; // finalize() already rejected this
            };
            if !daemon.anchors.contains_key(&area) {
                continue; // declared area without interfaces - nothing to type
            }
            if let Some(kind) = area_kind(area_spec) {
                if !router.ospf_set_area_type(area, kind) {
                    log_warn!(
                        Component::Ospf,
                        "warning: could not set area {} type {:?}",
                        area_label(area),
                        area_spec.kind
                    );
                }
            }
        }
        // RFC 8665 reception: resolve learned Prefix-SIDs into Loc-RIB
        // labels (the kernel mirror turns them into RFC 8660 encap
        // routes). Off by default; enabling it on a router without SR
        // LSAs in scope changes nothing.
        if cfg.ospf_sr_receive {
            router.set_ospf_sr_receive(true);
            log_info!(Component::Daemon, "ospf SR reception enabled (RFC 8665)");
        }
        // SPF-run pacing (FRR `timers throttle spf`, RFC 2328
        // Appendix B's hold timer): the daemon arms FRR's shipped
        // 0/50/5000 ms unless the config says otherwise, so an LSU
        // burst - adjacency sync - pays the O(LSDB) recompute chain
        // once per growing interval instead of once per packet. The
        // ticker thread's 10 ms tick drains the pending runs.
        router.set_ospf_spf_throttle_ms(
            cfg.ospf_spf_delay_ms,
            cfg.ospf_spf_hold_ms,
            cfg.ospf_spf_max_hold_ms,
        );
        // RFC 8660 LSP tail: with `install_kernel`, locally originated
        // prefix-SIDs get an AF_MPLS pop route (in-label -> local
        // delivery), mirroring what peers' encap routes point at. The
        // kernel MPLS availability gates this like every LSP mirror.
        #[cfg(target_os = "linux")]
        if let (true, Some((base, _))) = (cfg.install_kernel, daemon.sr_srgb) {
            match lr_osroute::mpls_route::MplsNetlink::connect() {
                Ok(mut mpls) => {
                    for sid in &daemon.sr_sids {
                        let label = lr_mpls::Label::new_value(base + sid.sid);
                        let lsp =
                            lr_osroute::mpls_route::MplsRoute::pop_local(label, crate::LO_IF_INDEX);
                        match mpls.add_route(&lsp) {
                            Ok(()) => log_info!(
                                Component::Ospf,
                                "lsp: in-label {} -> pop (local delivery) for {}/{} (prefix-SID)",
                                label.value,
                                std::net::Ipv4Addr::from(sid.prefix),
                                sid.prefix_len
                            ),
                            Err(e) => log_error!(
                                Component::Ospf,
                                "lsp: pop install for {}/{} failed: {}",
                                std::net::Ipv4Addr::from(sid.prefix),
                                sid.prefix_len,
                                e
                            ),
                        }
                    }
                }
                Err(e) => log_warn!(
                    Component::Ospf,
                    "mpls route table unavailable ({}); SR pop routes disabled",
                    e
                ),
            }
        }
    }
    // ---- Signal handling + runtime API + ticker. ----
    // Signal installs are idempotent; the multi-protocol supervisor
    // already did them (and owns dispatch - see signal::set_supervised).
    if let Err(sig) = crate::signal::init() {
        log_error!(
            Component::Daemon,
            "cannot install signal handlers (signal {})",
            sig
        );
        return ExitCode::from(1);
    }
    // The OSPF status view (graceful-restart snapshot + SR projection)
    // serves through whichever runtime API socket exists: the engine's
    // own when standalone, the supervisor's shared one when embedded.
    let status_lines = {
        let snapshot = Arc::clone(&daemon.gr_status);
        let router = Arc::clone(&daemon.router);
        Arc::new(move || {
            let mut lines = snapshot.lock().map(|s| s.clone()).unwrap_or_default();
            // RFC 8665 SR view: SRGBs, adjacency segments and
            // mapping-server ranges projected from the area LSDBs
            // (the same data the library exposes through
            // `DefaultRouter::ospf_sr_databases`).
            let Ok(router) = router.read() else {
                return lines;
            };
            // The armed SPF-run pacing - one global row ahead of the
            // per-area detail, so `lrctl status` answers what the
            // daemon currently converges at without a config read.
            let (d, h, m) = router.ospf_spf_throttle_ms();
            lines.push(format!(
                "spf-throttle delay={d}ms hold={h}ms max-hold={m}ms"
            ));
            for (area, db) in router.ospf_sr_databases() {
                for (rid, srgb) in &db.srgbs {
                    lines.push(format!(
                        "ospf-sr srgb area={} router={} base={} range={}",
                        area_label(area),
                        fmt_rid(*rid),
                        srgb.srgb_base,
                        srgb.srgb_range
                    ));
                }
                for segments in db.links.values() {
                    for seg in segments {
                        let label = db
                            .srgbs
                            .get(&seg.advertising_router)
                            .and_then(|srgb| seg.sid.remote_label(srgb));
                        lines.push(format!(
                            "ospf-sr adj area={} router={} label={} type={} \
                                 link-id={} link-data={}{}",
                            area_label(area),
                            fmt_rid(seg.advertising_router),
                            label.map(|l| l.to_string()).unwrap_or_else(|| "-".into()),
                            if seg.sid.is_lan() { "lan" } else { "p2p" },
                            std::net::Ipv4Addr::from(seg.link_id),
                            std::net::Ipv4Addr::from(seg.link_data),
                            match (seg.sid.neighbor_id, label) {
                                (Some(rid), _) =>
                                    format!(" neighbor={}", std::net::Ipv4Addr::from(rid)),
                                (None, Some(l)) => format!(" via-label={l}"),
                                (None, None) => String::new(),
                            }
                        ));
                    }
                }
                for range in &db.prefix_ranges {
                    lines.push(format!(
                        "ospf-sr ms area={} router={} range={}/{} size={} sid={} \
                             mapping-server=yes",
                        area_label(area),
                        fmt_rid(range.advertising_router),
                        std::net::Ipv4Addr::from(range.range.prefix),
                        range.range.prefix_len,
                        range.range.range_size,
                        range.sid.sid
                    ));
                }
            }
            lines
        }) as Arc<dyn Fn() -> Vec<String> + Send + Sync>
    };
    // Standalone: own running flag, own runtime, own API socket and
    // ticker. Embedded: the supervisor's shared runtime, with the OSPF
    // status view registered into its MultiStatus registry and a
    // startup gate between the raw-socket binds above and the LSA
    // origination + main loop below.
    //
    // The engine-reload closure (issue #101): validates the fresh
    // configuration, resolves every new interface and queues the plan
    // the pump applies. Registered twice - standalone, wrapped in the
    // config-file re-parse the `runtime.reload` entry point needs;
    // embedded, pushed onto the supervisor's engine-reload registry
    // (the supervisor loads and finalizes the fresh configuration
    // itself and hands every engine its slice).
    let engine_reload: crate::EngineReloadFn = {
        let coord = Arc::clone(&reload_coord);
        Arc::new(move |fresh: &DaemonConfig| plan_ospf_reload(fresh, &coord))
    };
    let runtime = match &host {
        Some(h) => {
            h.status.register(Arc::clone(&status_lines));
            h.runtime
                .engine_reloads
                .lock()
                .unwrap()
                .push(Arc::clone(&engine_reload));
            Arc::clone(&h.runtime)
        }
        None => {
            // daemon-wide drain: install the drain gate on
            // the router's import chain BEFORE the Runtime takes
            // ownership of the Arc. The OSPF daemon's queue is
            // typically the static-routes table (no BGP-originated
            // routes here, but [[static.route]] entries still
            // contribute). Returns None in immediate mode.
            let shutdown = crate::build_shutdown(cfg, &daemon.router);
            Arc::new(crate::Runtime {
                event_bus: event_bus.clone(),
                kernel_mirror: std::sync::OnceLock::new(),
                reload_gate: Arc::new(Mutex::new(())),
                reload_in_flight: Arc::new(AtomicBool::new(false)),
                reload: Arc::new({
                    let engine_reload = Arc::clone(&engine_reload);
                    let config_path = cfg.config_path.clone();
                    let config_dialect = cfg.config_dialect.clone();
                    let identity = crate::daemon_config::ReloadIdentity::from_config(cfg);
                    let surface_engines =
                        crate::daemon_static_surface::SurfaceEngines::from_protocols(
                            &cfg.protocol_set(),
                        );
                    let reload_router = Arc::clone(&daemon.router);
                    // The `[shutdown]` block the daemon booted with -
                    // the drain controller the standalone path builds
                    // above is a startup-only install, and the receipt
                    // the reload contract owes the block.
                    let shutdown_surface = crate::daemon_static_surface::ShutdownSurface::of(cfg);
                    // The daemon-owned surfaces no reload re-applies
                    // (the API socket, the metrics endpoint, the
                    // kernel mirror, the privilege drop, startup-only
                    // protocol config): the startup file's own
                    // snapshot, so a SIGHUP that edits one of those
                    // keys answers with a restart-required line
                    // instead of applying nothing in silence.
                    let static_surface = cfg.config_path.as_deref().and_then(|path| {
                        crate::daemon_static_surface::DaemonStaticSurface::of_file(
                            path,
                            cfg.config_dialect.as_deref(),
                            &identity,
                            surface_engines,
                        )
                    });
                    move || {
                        // The log file is re-opened on every SIGHUP so
                        // the operator's `logrotate` postrotate works
                        // even when the reload cannot parse or apply
                        // the fresh config; a successful parse replays
                        // the fresh `[logging]` block below.
                        let Some(path) = config_path.as_deref() else {
                            let mut lines = crate::reopen_logging("ospf");
                            lines.push(
                                "ospf: no config file in use; nothing to reload \
                                 (only log file re-opened)"
                                    .to_string(),
                            );
                            return lines;
                        };
                        // Re-parse through the same dialect path the
                        // startup used (a BIRD/FRR-loaded daemon
                        // re-parses as BIRD/FRR). No stamped dialect
                        // means detection, exactly like a startup
                        // without `--config-dialect` - the same
                        // contract the BGP/Babel and supervisor
                        // reloads follow. (This arm once forced the
                        // TOML dialect; with TOML removed it would
                        // answer every unstamped reload with the
                        // migration error instead of reloading.)
                        let forced = match config_dialect.as_deref() {
                            Some(name) => match crate::compat::Dialect::from_flag(name) {
                                Ok(d) => Some(d),
                                Err(e) => {
                                    let mut lines = crate::reopen_logging("ospf");
                                    lines.push(format!("ospf: {e} (keeping current config)"));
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
                            let mut lines = crate::reopen_logging("ospf");
                            lines.push(format!("ospf: {e} (keeping current config)"));
                            return lines;
                        }
                        if let Err(e) = fresh.finalize() {
                            let mut lines = crate::reopen_logging("ospf");
                            lines.push(format!("ospf: {e} (keeping current config)"));
                            return lines;
                        }
                        let mut lines = Vec::new();
                        for w in &fresh.warnings {
                            lines.push(format!("ospf: config warning: {w}"));
                        }
                        match engine_reload(&fresh) {
                            Ok(mut engine_lines) => {
                                lines.append(&mut engine_lines);
                            }
                            Err(e) => lines.push(format!("ospf: {e} (keeping current config)")),
                        }
                        // The `[[static.route]]` tables the standalone
                        // daemon applied at startup re-apply on reload
                        // - the same diff the shared reload path runs
                        // for the BGP and Babel daemons and the
                        // supervisor, so a `--protocol ospf` daemon's
                        // static table is not a startup-only install
                        // the reload silently ignores.
                        lines.extend(crate::apply_static_routes_reload(&reload_router, &fresh));
                        lines.extend(shutdown_surface.moved_lines(
                            &crate::daemon_static_surface::ShutdownSurface::of(&fresh),
                        ));
                        lines.extend(crate::replay_logging("ospf", &fresh));
                        // The daemon-owned surfaces the reload does not
                        // re-apply (the API socket, the metrics
                        // endpoint, the kernel mirror, the privilege
                        // drop, startup-only protocol config): one
                        // restart-required line per changed group,
                        // diffed against the startup file's own
                        // snapshot. A steady-state reload over an
                        // unedited file stays quiet.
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
                        lines
                    }
                }),
                router: Arc::clone(&daemon.router),
                running: Arc::new(AtomicBool::new(true)),
                status_lines: Arc::clone(&status_lines),
                roa_len: None,
                roa_store: None,
                peer_health_table: None,
                filter_metrics: Mutex::new(None),
                session_idents: Arc::new(Mutex::new(HashMap::new())),
                engine_reloads: Arc::new(Mutex::new(Vec::new())),
                protocol_views: Arc::clone(&daemon.views),
                shutdown,
                speaker_identity: RwLock::new((cfg.local_as, cfg.router_id.clone())),
            })
        }
    };
    let running = Arc::clone(&runtime.running);
    // Standalone ticker handle - joined at shutdown so the final
    // drain's withdrawals were published before the bus closes; the
    // supervisor owns the shared ticker in embedded mode.
    let mut ticker: Option<std::thread::JoinHandle<()>> = None;
    match &host {
        None => {
            // Privileged work is done: every interface's raw OSPF
            // socket was bound in `resolve_interface` above. Standalone:
            // drop root, then create the management socket as the
            // reduced user. Embedded: the supervisor does the drop
            // before releasing this engine's startup gate, so this arm
            // is the no-socket version of `daemon.rs`'s BGP standalone
            // privdrop+spawn sequence (and the LDP equivalent). The
            // drop is a no-op when `--user` is unset, so unconditional
            // invocation matches the BGP and LDP shapes.
            if let Err(e) = crate::do_privdrop(cfg) {
                log_error!(Component::Daemon, "{e}");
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
            // The ticker drives tick() (LSA refresh + MaxAge aging) and
            // publishes the Loc-RIB events it drains to the event bus -
            // the kernel-mirror thread (subscribed to that bus, spawned
            // with the ticker) applies them to the kernel FIB off the
            // router lock. The BGP-LS driver is not active on an
            // OSPF-only daemon (no BGP session to push to); the
            // multi-protocol supervisor spawns the ticker with the
            // driver when both `bgp` and `ospf` are in the protocol set.
            ticker = Some(
                match crate::spawn_ticker(
                    &runtime,
                    cfg,
                    Arc::new(AtomicUsize::new(0)),
                    Arc::new(Mutex::new(None)),
                ) {
                    Ok(handle) => handle,
                    Err(e) => return crate::daemon_policy::policy_error(e),
                },
            );
        }
        Some(h) => {
            // Embedded: every interface's raw socket is bound; report
            // readiness and wait for the supervisor's release (privilege
            // drop + API socket happen in between).
            let _ = h.report.send(EngineReport::Started);
            if h.gate.wait().is_err() {
                log_error!(Component::Daemon, "ospf engine startup aborted");
                return ExitCode::SUCCESS;
            }
        }
    }

    // ---- Initial Router-LSA per area. ----
    // RFC 3623 section 2 (1): suppressed while graceful-restart recovery is
    // live - the pre-restart instances (re-received from the helping
    // neighbours) keep describing the topology until section 2.2 exits.
    if daemon.gr_recovery.is_empty() {
        let router_arc = Arc::clone(&daemon.router);
        let mut router = router_arc.write().unwrap();
        let areas: Vec<u32> = daemon.anchors.keys().copied().collect();
        for area in areas {
            daemon.reoriginate_area(&mut router, area);
            // RFC 8665: the SR RI + Extended Prefix LSAs ride the same
            // startup pass (SR-disabled daemons originate nothing).
            daemon.reoriginate_sr(&mut router, area);
        }
    }

    // ---- Main loop. ----
    let start = std::time::Instant::now();
    let mut recv_buf = [0u8; 65535];
    log_info!(
        Component::Ospf,
        "ospf main loop started ({} interface(s))",
        daemon.interfaces.len()
    );
    // ---- Main loop: the engine runs on a mio event loop -
    // `ospf_engine_loop`; a readable event on an interface socket
    // wakes the pump immediately instead of up to the old 50 ms sleep
    // later. ----
    #[cfg(target_family = "unix")]
    let fds: Vec<i32> = daemon
        .interfaces
        .iter()
        .map(|i| i.transport.raw_fd())
        .collect();
    // Non-unix targets run the loop's poll-and-sleep fallback; no fd
    // registration exists there.
    #[cfg(not(target_family = "unix"))]
    let fds: Vec<i32> = Vec::new();
    // Build the loop here, not inside `run_engine_loop`, so the
    // daemon holds its registration handle before the first pump
    // pass - a reload that lands inside the loop registers its
    // new interface's fd through it.
    let built = crate::ospf_engine_loop::build_engine_loop(&fds, &running);
    daemon.poll_registry = built.as_ref().map(|l| l.registry_handle(fds.len()));
    {
        let mut pump_pass = |now_ms: u64| daemon.pump(&mut recv_buf, now_ms);
        crate::ospf_engine_loop::run_engine_loop(built, &runtime, &running, &start, &mut pump_pass);
    }
    // The loop is gone - no registration survives it, and the
    // graceful-restart flood below never reloads.
    daemon.poll_registry = None;
    // Graceful shutdown. With graceful restart enabled (RFC 3623 section 2.1)
    // the teardown is replaced: originate a Grace-LSA per interface
    // (retransmitted a few times via the per-neighbor Link State
    // Retransmission List, RFC 2328 section 13.6) and exit *without* closing
    // sessions, so no Loc-RIB withdrawals fire and the kernel FIB the
    // forwarding plane relies on survives the restart. Between flood
    // rounds the daemon keeps servicing the protocol (see
    // `graceful_shutdown_flood`) so peers whose LSA refresh is still
    // un-ACKed can drain their retransmission lists and engage helper
    // mode on a later round. Without it: close every session so the
    // router emits the down events, then let the ticker drain them.
    if cfg.ospf_graceful_restart {
        daemon.graceful_shutdown_flood(&mut recv_buf, &start);
        let period = lr_ospf::gr::clamp_grace_period(cfg.ospf_grace_period);
        log_info!(
            Component::Ospf,
            "ospf graceful shutdown complete (neighbours asked to retain LSAs for {period}s)"
        );
        // Graceful exit keeps the LSAs (the helpers' retention) but
        // still owns the bus lifecycle: the ticker's final drain
        // published the shutdown withdrawals - wait for the kernel
        // mirror to apply them before the process exits. Standalone
        // only (the supervisor owns the shared bus in embedded mode).
        if let Some(t) = ticker.take() {
            let _ = t.join();
            runtime.shutdown_event_bus();
        }
        return ExitCode::SUCCESS;
    }
    {
        let router_arc = Arc::clone(&daemon.router);
        let mut router = router_arc.write().unwrap();
        for n in daemon.neighbors.values() {
            router.close_session(n.handle);
        }
        for anchor in daemon.anchors.values() {
            router.close_session(*anchor);
        }
        // Close sessions emit RouteWithdrawn events - publish them on
        // the bus so the kernel-mirror thread removes the routes on
        // shutdown, not leaving them dangling until the netns is torn
        // down.
        let events = router.poll_events();
        drop(router);
        daemon.handle_router_events(events);
    }
    // Standalone: the joined ticker guarantees its final drain was
    // published; the bus handshake waits for the kernel mirror to
    // apply the shutdown withdrawals before the process exits.
    if let Some(t) = ticker.take() {
        let _ = t.join();
        runtime.shutdown_event_bus();
    }
    log_info!(Component::Daemon, "ospf shutdown complete");
    ExitCode::SUCCESS
}

/// Resolve one configured interface into runtime state: addresses from
/// the kernel, timers from the config (per-interface -> global -> RFC
/// defaults), and the raw transport bound to the device.
fn resolve_interface(cfg: &DaemonConfig, spec: &OspfIfSpec) -> Result<OspfInterface, String> {
    let name = spec.label().to_string();
    let addrs = interface_v4_addrs(&name).map_err(|e| e.to_string())?;
    if addrs.is_empty() {
        // The transport works on unnumbered links, but without an
        // address there is no stub link and no Hello mask.
        return Err(format!("no IPv4 address on {}", name));
    }
    let transport = OspfV2Transport::bind(&name, false).map_err(|e| {
        if e.is_permission_denied() {
            format!(
                "{} (raw OSPF sockets need root or a user/network namespace \
                 - e.g. unshare -Urn)",
                e
            )
        } else {
            e.to_string()
        }
    })?;
    // The main loop polls every interface each pass - blocking sockets
    // would deadlock it (the Babel daemon does the same for UDP).
    transport
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking on {}: {}", name, e))?;
    let iface_mtu = transport.mtu().unwrap_or(1500);
    let hello = spec
        .hello_interval
        .unwrap_or(cfg.ospf_hello_interval)
        .max(1);
    let dead = spec
        .dead_interval
        .unwrap_or(cfg.ospf_dead_interval)
        .max(u32::from(hello));
    // RFC 2328 Appendix B `RxmtInterval`. BIRD/FRR expose the knob in
    // seconds; the underlying `DbExchange::poll` clock is
    // millisecond-grained so multiply by 1_000. A 0 s value is clamped
    // to 1 ms inside `DbExchange::with_rxmt_interval` (matches the
    // `SessionConfig::with_ospf_rxmt_interval` contract) so the poll
    // loop never busy-spins; the config / CLI parser rejects 0 s
    // upstream so this is defense-in-depth only.
    let rxmt_secs = spec.rxmt_interval.unwrap_or(cfg.ospf_rxmt_interval).max(1);
    let rxmt_interval_ms = u64::from(rxmt_secs) * 1_000;
    // RFC 2328 section 9.1 network type. The default stays point-to-point (the
    // historical lr behavior); `network_type = "broadcast"` opts the
    // segment into the section 9.4 DR/BDR election.
    let network_type = match spec.network_type.as_deref() {
        None | Some("p2p") | Some("point-to-point") | Some("") => OspfNetworkType::PointToPoint,
        Some("broadcast") => OspfNetworkType::Broadcast,
        Some(other) => {
            return Err(format!(
                "unknown network_type '{other}' (use \"p2p\" or \"broadcast\")"
            ))
        }
    };
    Ok(OspfInterface {
        name,
        area: spec.area.unwrap_or(cfg.ospf_area),
        cost: spec.cost.unwrap_or(10),
        mtu: iface_mtu,
        hello_interval: hello,
        dead_interval: dead,
        rxmt_interval_ms,
        priority: spec.priority.unwrap_or(1),
        network_type,
        hello_options: area_hello_options(cfg, spec.area.unwrap_or(cfg.ospf_area)),
        dr: 0,
        bdr: 0,
        router_id: 0,
        // section 9.3: broadcast interfaces come up in Waiting and wait
        // RouterDeadInterval before electing (p2p has no DR election;
        // priority-0 routers skip Waiting per section 9.4 - they are never
        // eligible, BIRD goes straight to DR-Other too).
        if_state: if network_type == OspfNetworkType::Broadcast && spec.priority.unwrap_or(1) > 0 {
            IfState::Waiting
        } else {
            IfState::DrOther
        },
        wait_deadline_ms: if network_type == OspfNetworkType::Broadcast
            && spec.priority.unwrap_or(1) > 0
        {
            // section 9.3: the WaitTimer runs RouterDeadInterval from ifup.
            // The main-loop clock starts right after resolve, so the
            // deadline is the dead interval itself.
            u64::from(dead) * 1000
        } else {
            0
        },
        election_dirty: false,
        addrs,
        transport,
        adj_sid: spec.adj_sid,
        last_hello_ms: 0,
        heard: BTreeMap::new(),
        net_lsa_seq: None,
        net_lsa_active: false,
    })
}

impl OspfInterface {
    /// section 10.5: fold one received Hello into the interface's neighbor
    /// table. Flags the interface election-dirty when the neighbor
    /// started/stopped declaring itself DR/BDR or its priority changed
    /// (section 10.3 NeighborChange), or when bidirectionality is first
    /// established (the section 9.4 elector set grew).
    fn track_hello(&mut self, rid: u32, ip: u32, body: &HelloBody, our_rid: u32, now_ms: u64) {
        let bidirectional = body.neighbors.contains(&our_rid);
        let became_bidirectional = match self.heard.get(&rid) {
            Some(prev) => {
                // section 10.3 NeighborChange: transitions of the neighbor's
                // own DR/BDR claims or its priority (BIRD hello.c
                // parity - only declare-transitions matter, not every
                // claim value change).
                if prev.priority != body.priority
                    || (prev.stated_dr == prev.ip) != (body.dr == ip)
                    || (prev.stated_bdr == prev.ip) != (body.bdr == ip)
                {
                    self.election_dirty = true;
                }
                bidirectional && !prev.bidirectional
            }
            None => bidirectional,
        };
        if became_bidirectional {
            self.election_dirty = true;
        }
        self.heard.insert(
            rid,
            HeardNeighbor {
                ip,
                priority: body.priority,
                stated_dr: body.dr,
                stated_bdr: body.bdr,
                last_ms: now_ms,
                bidirectional,
            },
        );
    }

    /// The address mask of the primary address - the value the section 10.5
    /// network-mask check compares against and `pump_hellos` transmits.
    fn primary_mask(&self) -> u32 {
        self.addrs
            .first()
            .map(|a| prefix_mask(a.prefix_len))
            .unwrap_or(0xffff_ffff)
    }

    /// RFC 2328 section 8.2 (1): a same-area packet "has been sent over a
    /// single hop", so its IP source must be on the receiving
    /// interface's network - see [`source_is_on_link`], the free
    /// function this interface's receive boundary calls.
    fn source_is_on_link(&self, src: Ipv4Addr) -> bool {
        source_is_on_link(&self.addrs, src)
    }
}

/// RFC 2328 section 8.2 (1): a same-area packet "has been sent over a single
/// hop", so its IP source must be on the receiving interface's network
/// -- the source is accepted when it falls inside any configured
/// prefix. BIRD applies this on every OSPFv2 interface
/// (`ospf_ipa_local`: the source is in the instance's prefix, or the
/// instance's own address is a host address - the `IA_HOST` case). A
/// /32 address (an unnumbered point-to-point link) accepts any
/// source, which is the section 8.2 exemption the RFC spells out next: "on
/// point-to-point networks, the interface addresses of each end of
/// the link are assigned independently, if they are assigned at all".
///
/// A multi-prefix speaker runs one OSPF instance per prefix (BIRD:
/// one `ospf_iface` per address) and each instance only accepts
/// sources from its own prefix - BIRD's other instance drops our
/// primary-sourced packets as "strange source address". Without the
/// symmetric check here, that other instance's Hellos (whose
/// neighbour list can never contain us - no adjacency lives there)
/// reach this interface's neighbour FSM and read as `1-WayReceived`,
/// tearing down the adjacency that formed over the real prefix.
fn source_is_on_link(addrs: &[InterfaceV4Addr], src: Ipv4Addr) -> bool {
    let src = u32::from(src);
    addrs.iter().any(|a| {
        a.prefix_len >= 32 || a.network() == Ipv4Addr::from(src & prefix_mask(a.prefix_len))
    })
}

/// The RFC 2328 section 10.5 receive-time Hello checks. `None` accepts the
/// Hello; `Some(reason)` names the first mismatching field and the
/// caller drops the packet (the neighbor table and the session FSM
/// never see it - a mismatched peer must not form an adjacency, the
/// asymmetric-liveness case section 10.5 exists to prevent).
///
/// Checked against the receiving interface's configuration:
/// - `HelloInterval` and `RouterDeadInterval` must match exactly
///   (section 10.5).
/// - The `NetworkMask` must match on broadcast segments; section 10.5 says
///   to ignore it on point-to-point links (the mask is meaningless
///   there - BIRD sends the interface mask, FRR the interface mask,
///   some speakers send 0.0.0.0).
/// - The E-bit must match the area's ExternalRoutingCapability and the N-bit
///   its NSSA-ness (section 10.5, RFC 3101 section 2.1). The remaining Options
///   bits are ignored, as section 10.5 directs.
fn hello_segment_mismatch(
    hello_interval: u16,
    dead_interval: u32,
    network_type: OspfNetworkType,
    mask: u32,
    area_options: u8,
    body: &HelloBody,
) -> Option<&'static str> {
    if body.hello_interval != hello_interval {
        return Some("hello interval mismatch");
    }
    if body.dead_interval != dead_interval {
        return Some("dead interval mismatch");
    }
    if network_type == OspfNetworkType::Broadcast && body.network_mask != mask {
        return Some("network mask mismatch");
    }
    let received = body.options as u8;
    if received & (HELLO_OPT_E_BIT | HELLO_OPT_N_BIT)
        != area_options & (HELLO_OPT_E_BIT | HELLO_OPT_N_BIT)
    {
        return Some("area options (E/N bit) mismatch");
    }
    None
}

/// The interface transport's poll-registration input: its raw fd on
/// unix. Off unix there is no raw-fd surface (`raw_fd` exists on the
/// linux/BSD transports only) and no loop registration to feed, so
/// the sentinel is inert.
fn iface_poll_fd(iface: &OspfInterface) -> i32 {
    #[cfg(target_family = "unix")]
    let fd = iface.transport.raw_fd();
    #[cfg(not(target_family = "unix"))]
    let fd = {
        let _ = iface;
        -1
    };
    fd
}

impl OspfDaemon {
    /// Register a reload-added interface's fd with the engine loop's
    /// poll (unix, mio loop) - the same registration the startup fds
    /// get, so the interface's readable events wake the pump at the
    /// packet instead of the next timeout ceiling. Off the mio loop
    /// (non-unix, or the registration-failure fallback) the handle is
    /// absent and this is a no-op: the pump's own sweep still
    /// services the interface every pass.
    fn register_reload_fd(&mut self, iface: &OspfInterface) {
        if let Some(pr) = self.poll_registry.as_mut() {
            pr.register_interface_fd(iface_poll_fd(iface));
        }
    }

    /// Deregister a to-be-removed interface's fd - call before the
    /// transport closes it.
    fn deregister_reload_fd(&mut self, iface: &OspfInterface) {
        if let Some(pr) = self.poll_registry.as_mut() {
            pr.deregister_interface_fd(iface_poll_fd(iface));
        }
    }

    /// One main-loop pass: receive, demultiplex, track neighbors, run
    /// the DR election, check adjacency transitions and the dead timer,
    /// originate Hellos, drain and transmit.
    fn pump(&mut self, recv_buf: &mut [u8], now_ms: u64) {
        self.drain_reload_queue(now_ms);
        self.pump_inbound(recv_buf, now_ms);
        self.pump_election(now_ms);
        self.pump_adjacency(now_ms);
        self.pump_dead_timer(now_ms);
        self.pump_reoriginate(now_ms);
        self.pump_gr(now_ms);
        self.pump_hellos(now_ms);
        self.pump_outbound();
        self.publish_views(now_ms);
    }

    /// Publish the interface/heard-neighbour slice the runtime API's
    /// `show ospf` family needs. The adjacency FSM state is read from
    /// the router by the renderer; this snapshot carries only the
    /// daemon-owned data (names, timers, election, Hello history).
    fn publish_views(&self, now_ms: u64) {
        let interfaces = self
            .interfaces
            .iter()
            .map(|iface| {
                let heard = iface
                    .heard
                    .iter()
                    .map(|(router_id, h)| crate::proto_views::OspfHeardView {
                        router_id: *router_id,
                        address: std::net::Ipv4Addr::from(h.ip).to_string(),
                        priority: h.priority,
                        stated_dr: h.stated_dr,
                        stated_bdr: h.stated_bdr,
                        last_ms: h.last_ms,
                        bidirectional: h.bidirectional,
                        session: self
                            .neighbors
                            .get(&(iface.area, *router_id))
                            .map(|n| n.handle.0),
                    })
                    .collect();
                crate::proto_views::OspfIfaceView {
                    name: iface.name.clone(),
                    area: iface.area,
                    state: iface.if_state.name().to_string(),
                    network_type: match iface.network_type {
                        OspfNetworkType::PointToPoint => "point-to-point".to_string(),
                        OspfNetworkType::Broadcast => "broadcast".to_string(),
                    },
                    cost: iface.cost,
                    priority: iface.priority,
                    hello_interval: iface.hello_interval,
                    dead_interval: iface.dead_interval,
                    rxmt_interval_ms: iface.rxmt_interval_ms,
                    dr: iface.dr,
                    bdr: iface.bdr,
                    addresses: iface.addrs.iter().map(|a| a.addr.to_string()).collect(),
                    last_hello_ms: iface.last_hello_ms,
                    heard,
                }
            })
            .collect();
        let _ = now_ms;
        self.views.publish_ospf(crate::proto_views::OspfViews {
            present: true,
            protocol: "ospf",
            router_id: self.router_id.as_u32(),
            now_ms,
            interfaces,
        });
    }

    /// Apply every reload plan the reload closure queued since the
    /// last pass, in order (issue #101). The plans were fully
    /// validated and resolved by [`plan_ospf_reload`]; this pass is
    /// infallible by construction.
    fn drain_reload_queue(&mut self, now_ms: u64) {
        for plan in self.reload_coord.take_plans() {
            self.apply_reload(plan, now_ms);
        }
    }

    /// Apply one validated reload plan. Ordering inside the pass:
    /// teardowns (removals) first - flushing LSAs and draining the
    /// wire BEFORE the sessions close, so the MaxAge instances reach
    /// the neighbours - then retunes, then installs, then the
    /// daemon-wide policy swaps, and finally the re-origination
    /// scheduling for every touched area.
    fn apply_reload(&mut self, plan: OspfReloadPlan, now_ms: u64) {
        let mut touched_areas: BTreeMap<u32, bool> = BTreeMap::new();
        for op in plan.ops {
            match op {
                OspfIfOp::Remove(name) => {
                    if let Some(area) = self.teardown_interface(&name, now_ms) {
                        touched_areas.insert(area, true);
                    }
                }
                OspfIfOp::Retune(name, retune) => {
                    if let Some(area) = self.retune_interface(&name, &retune, now_ms) {
                        // A cost change re-originates the Router-LSA
                        // (the links re-metric); timer/priority changes
                        // do not (they are wire/FSM parameters the next
                        // Hello carries). An adj_sid removal flushes
                        // its Extended-Link LSA inside
                        // `retune_interface` - the reoriginate pass
                        // skips interfaces without an adj_sid, so the
                        // forced flag is not needed for it. The flag
                        // merges (several retunes can hit one area in
                        // a single plan).
                        let forced = touched_areas.entry(area).or_insert(false);
                        *forced |= retune.cost.is_some();
                    }
                }
                OspfIfOp::Add(mut iface) => {
                    let area = iface.area;
                    // Re-anchor the broadcast WaitTimer base to this
                    // pass: `resolve_interface` assumed the clock
                    // starts at resolution time, but the engine clock
                    // has been running since daemon start (RFC 2328
                    // section 9.3: the WaitTimer runs RouterDeadInterval
                    // from ifup - ifup is now).
                    if iface.if_state == IfState::Waiting {
                        iface.wait_deadline_ms = now_ms + u64::from(iface.dead_interval) * 1000;
                    }
                    iface.router_id = self.router_id.as_u32();
                    log_info!(
                        Component::Ospf,
                        "ospf interface {} area {} - {} address(es), cost {}, \
                         hello {}s dead {}s rxmt {}s, {} (priority {}, reload)",
                        iface.name,
                        area_label(area),
                        iface.addrs.len(),
                        iface.cost,
                        iface.hello_interval,
                        iface.dead_interval,
                        iface.rxmt_interval_ms / 1_000,
                        match iface.network_type {
                            OspfNetworkType::PointToPoint => "point-to-point",
                            OspfNetworkType::Broadcast => "broadcast",
                        },
                        iface.priority,
                    );
                    // Register the new fd before the interface joins the
                    // table: the mio loop's readable events then wake the
                    // pump at this pass's packet, not the next timeout
                    // ceiling.
                    self.register_reload_fd(&iface);
                    self.interfaces.push(*iface);
                    touched_areas.insert(area, true);
                }
            }
        }
        // Anchor sessions for areas that gained their first interface.
        // `add_session` for a fresh `(rid, area)` pair cannot collide
        // (the anchor map is keyed by area); the defensive error keeps
        // the engine running and names the failure instead of
        // unwinding a half-applied plan.
        {
            let router_arc = Arc::clone(&self.router);
            let mut router = router_arc.write().unwrap();
            for area in touched_areas.keys() {
                if self.anchors.contains_key(area) {
                    continue;
                }
                let mtu = self.interfaces.first().map(|i| i.mtu).unwrap_or(1500);
                let rxmt_ms = self
                    .interfaces
                    .iter()
                    .find(|i| i.area == *area)
                    .map(|i| i.rxmt_interval_ms)
                    .unwrap_or(5_000);
                // A newly anchored area takes its configured kind at
                // construction - the same `[[ospf.area]]` mapping
                // startup applies, so a stub area added at reload
                // never comes up carrying the E-bit.
                let kind = plan.area_kinds.get(area).copied();
                let mut session = SessionConfig::ospfv2(self.router_id, *area).with_ospf_mtu(mtu);
                if let Some(kind) = kind {
                    session = session.with_ospf_area_type(kind);
                }
                match router.add_session(session.with_ospf_rxmt_interval(rxmt_ms)) {
                    Ok(h) => {
                        self.anchors.insert(*area, h);
                    }
                    Err(e) => {
                        log_error!(
                            Component::Ospf,
                            "ospf reload: anchor session for area {}: {e}",
                            area_label(*area)
                        );
                    }
                }
            }
        }
        // Daemon-wide policy swaps.
        if let Some(auth) = plan.auth {
            // RFC 2328 section D.3.2 / section D.5.3(2): the cryptographic
            // sequence number and the per-neighbour replay records are runtime
            // state, not properties of the configured key - a crypto-to-crypto
            // strategy swap carries them across. The fresh instance restarts at
            // zero otherwise, and every peer keeps its replay records across
            // our change, so the next packets would all read as replays and the
            // adjacencies would never re-form.
            if let (OspfAuthState::Crypto(previous), OspfAuthState::Crypto(fresh)) =
                (&self.auth, &auth)
            {
                if let (Ok(previous), Ok(mut fresh)) = (previous.lock(), fresh.lock()) {
                    fresh.carry_sequence_state_from(&previous);
                }
            }
            self.auth = auth;
        }
        if let Some((enabled, cap)) = plan.gr_helper {
            self.gr_helper_enabled = enabled;
            self.gr_helper_cap = cap;
        }
        // Re-origination scheduling for every touched area: the
        // Router-LSA links changed (a removal dropped them, an add
        // will grow them, a cost change re-metrics them). Removals
        // and adds schedule immediately (true); a pure retune of
        // non-LSA fields (timers) does not force the LSA (false) -
        // MinLSArrival spacing applies as on every adjacency change.
        for (area, lsa_relevant) in touched_areas {
            if lsa_relevant {
                self.schedule_reoriginate(area, now_ms);
            }
        }
        // Publish whatever the teardown closed (route withdrawals).
        let events = self.router.write().unwrap().poll_events();
        self.handle_router_events(events);
    }

    /// The teardown half of one interface unit: close its adjacencies,
    /// flush its Network-LSA and Extended-Link LSA, drop the transport
    /// and - when it was the area's last interface - flush the area's
    /// Router-LSA and SR LSAs (MaxAge) and close the anchor session.
    /// Returns the affected area.
    ///
    /// Flush-before-close ordering: the MaxAge instances are fed
    /// through the anchor (the router floods them onto the area's
    /// live sessions) and the outbound queues are drained BEFORE the
    /// sessions close, so the flushes actually reach the wire - a
    /// session closed with undrained output would take its flush
    /// datagrams with it.
    fn teardown_interface(&mut self, name: &str, now_ms: u64) -> Option<u32> {
        let pos = self.interfaces.iter().position(|i| i.name == name)?;
        let iface = self.interfaces.remove(pos);
        let area = iface.area;
        let ifindex = iface.transport.ifindex();
        let local = iface.addrs.first().map(|a| u32::from(a.addr)).unwrap_or(0);
        let rid = self.router_id.as_u32();
        log_info!(
            Component::Ospf,
            "ospf interface {} removed (area {}) - closing adjacencies",
            name,
            area_label(area)
        );
        // Drop the fd's poll registration while the transport still
        // owns it - a deregister after the close has no fd to name.
        self.deregister_reload_fd(&iface);
        {
            let router_arc = Arc::clone(&self.router);
            let mut router = router_arc.write().unwrap();
            let mut flush: Vec<Lsa> = Vec::new();
            // section 12.4.2 / section 14.1: a removed DR's Network-LSA
            // flushes.
            if iface.net_lsa_active {
                if let Some(seq) = iface.net_lsa_seq {
                    if let Some(mut lsa) = originate_network_lsa(
                        rid,
                        local,
                        prefix_mask(iface.addrs.first().map(|a| a.prefix_len).unwrap_or(24)),
                        &[rid],
                        Some(seq),
                    ) {
                        lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                        lsa.finalize();
                        flush.push(lsa);
                    }
                }
            }
            // RFC 8665 section 7.4.1: the interface's Extended-Link LSA
            // flushes with the unit; its kernel tail pops go with it.
            let sr_key = (area, ifindex);
            if self.sr_link_active.remove(&sr_key).is_some() {
                let lsid = opaque_lsa_id(OPAQUE_TYPE_EXT_LINK, link_slot(ifindex));
                if let Some(prev) = self.sr_prev_seq(&router, area, lsid) {
                    let mut lsa = Lsa {
                        header: LsaHeader {
                            ls_age: lr_ospf::lsdb::MAX_AGE_SECS,
                            options: 0x02 | OPTIONS_O_BIT,
                            ls_type: LsaTypeV2::OpaqueAreaLsa as u16,
                            link_state_id: lsid,
                            advertising_router: rid,
                            ls_sequence_number: prev,
                            ls_checksum: 0,
                            length: 0,
                        },
                        body: Vec::new(),
                    };
                    lsa.finalize();
                    flush.push(lsa);
                }
            }
            if let Some(&anchor) = self.anchors.get(&area) {
                if !flush.is_empty() {
                    let packet = self_lsu(self.router_id, area, flush);
                    if let Ok(mut bytes) = OspfCodec::v2().encode_vec(&packet) {
                        finalize_v2_packet(&mut bytes);
                        if let Err(e) = router.feed_input(anchor, &bytes) {
                            log_warn!(Component::Daemon, "ospf reload flush feed: {e}");
                        }
                    }
                }
            }
            // The area's Router-LSA and SR LSAs flush when this was
            // its last interface (the router leaves the area - the
            // BIRD/FRR area-removal behaviour).
            let area_emptied = !self.interfaces.iter().any(|i| i.area == area);
            if area_emptied {
                let mut area_flush: Vec<Lsa> = Vec::new();
                // Router-LSA (section 12.4.1): premature-age the live
                // instance; an empty-links body is fine - receivers
                // purge a MaxAge instance on sight.
                let lsdb_prev = router.ospf_area_lsa(area, 1, rid, rid);
                let prev = self
                    .lsa_seq
                    .get(&area)
                    .copied()
                    .or(lsdb_prev.map(|l| l.header.ls_sequence_number));
                if let Some(mut lsa) =
                    originate_router_lsa(rid, router.ospf_router_lsa_flags(area), &[], prev)
                {
                    lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                    lsa.finalize();
                    area_flush.push(lsa);
                }
                // SR LSAs (RFC 8665 section 3/section 5/section 4): the RI LSA
                // and every Extended Prefix slot this daemon originated in the
                // area (prefix SIDs and mapping-server ranges share the
                // Extended Prefix LSA shape - the range's own re-origination
                // fields map onto the SID config's).
                if let Some((base, range)) = self.sr_srgb {
                    let ri_lsid = opaque_lsa_id(OPAQUE_TYPE_RI, 0);
                    if let Some(prev) = self.sr_prev_seq(&router, area, ri_lsid) {
                        if let Some(mut lsa) = originate_sr_ri_lsa(rid, base, range, Some(prev)) {
                            lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                            lsa.finalize();
                            area_flush.push(lsa);
                        }
                    }
                    let range_slots: Vec<SrSidConfig> = self
                        .sr_ranges
                        .iter()
                        .map(|r| SrSidConfig {
                            prefix: r.prefix,
                            prefix_len: r.prefix_len,
                            sid: r.sid,
                            node: false,
                            no_php: r.no_php,
                            opaque_index: r.opaque_index,
                        })
                        .collect();
                    for cfg in self.sr_sids.iter().chain(range_slots.iter()) {
                        let lsid = opaque_lsa_id(OPAQUE_TYPE_EXT_PREFIX, cfg.opaque_index);
                        if let Some(prev) = self.sr_prev_seq(&router, area, lsid) {
                            let advert = lr_ospf::lsa::SrPrefixAdvert {
                                route_type: 1,
                                flags: if cfg.node { 0x40 } else { 0x00 },
                                prefix: cfg.prefix,
                                prefix_len: cfg.prefix_len,
                                sid_flags: if cfg.no_php {
                                    lr_ospf::lsa::sr::sid_flags::NP
                                } else {
                                    0
                                },
                                sid: cfg.sid,
                                algorithm: 0,
                            };
                            if let Some(mut lsa) =
                                originate_sr_prefix_lsa(rid, &advert, cfg.opaque_index, Some(prev))
                            {
                                lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                                lsa.finalize();
                                area_flush.push(lsa);
                            }
                        }
                    }
                }
                if !area_flush.is_empty() {
                    if let Some(&anchor) = self.anchors.get(&area) {
                        let packet = self_lsu(self.router_id, area, area_flush);
                        if let Ok(mut bytes) = OspfCodec::v2().encode_vec(&packet) {
                            finalize_v2_packet(&mut bytes);
                            if let Err(e) = router.feed_input(anchor, &bytes) {
                                log_warn!(Component::Daemon, "ospf reload flush feed: {e}");
                            }
                        }
                    }
                }
            }
        }
        // Drain the wire BEFORE the sessions close: the flushes above
        // sit on the neighbour sessions' output queues - closing now
        // would take the datagrams with them.
        self.pump_outbound();
        // Close every adjacency heard on the removed interface. A
        // neighbour that is also heard on a surviving interface is
        // re-discovered by the next Hello (the session key includes
        // the area; pump_inbound re-creates missing sessions).
        {
            let router_arc = Arc::clone(&self.router);
            let mut router = router_arc.write().unwrap();
            let gone: Vec<(u32, u32)> = self
                .neighbors
                .iter()
                .filter(|((_, _), n)| n.ifindex == ifindex)
                .map(|(k, _)| *k)
                .collect();
            for key in gone {
                if let Some(n) = self.neighbors.remove(&key) {
                    router.close_session(n.handle);
                    log_info!(
                        Component::Ospf,
                        "ospf neighbor {} session closed (interface {} removed)",
                        fmt_rid(key.1),
                        name
                    );
                }
            }
            if !self.interfaces.iter().any(|i| i.area == area) {
                if let Some(anchor) = self.anchors.remove(&area) {
                    router.close_session(anchor);
                }
            }
        }
        // Kernel tail pops for the removed interface's adjacencies
        // (only with install_kernel - the mirror is opt-in).
        if self.install_kernel_mpls {
            #[cfg(target_os = "linux")]
            {
                let stale: Vec<(u32, u32, u32)> = self
                    .sr_link_pops
                    .keys()
                    .filter(|(a, idx, _)| *a == area && *idx == ifindex)
                    .copied()
                    .collect();
                if !stale.is_empty() {
                    if let Ok(mut mpls) = lr_osroute::mpls_route::MplsNetlink::connect() {
                        for key in stale {
                            if let Some(label) = self.sr_link_pops.remove(&key) {
                                if let Err(e) = mpls.delete_route(lr_mpls::Label::new_value(label))
                                {
                                    log_error!(
                                        Component::Ospf,
                                        "lsp: adj pop delete for {label}: {e}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        let _ = now_ms;
        Some(area)
    }

    /// The retune half of one interface unit: in-place parameter
    /// updates with the adjacencies kept. Returns the affected area.
    fn retune_interface(&mut self, name: &str, retune: &OspfIfRetune, now_ms: u64) -> Option<u32> {
        // (area, ifindex, adj_sid-was-removed) - computed under the
        // interfaces borrow, applied after it ends so the adj_sid
        // flush below can take `&mut self`.
        let outcome: Option<(u32, u32, bool)> = {
            let iface = self.interfaces.iter_mut().find(|i| i.name == name)?;
            let area = iface.area;
            let ifindex = iface.transport.ifindex();
            if let Some(v) = retune.cost {
                iface.cost = v;
            }
            if let Some(v) = retune.hello_interval {
                iface.hello_interval = v;
            }
            if let Some(v) = retune.dead_interval {
                iface.dead_interval = v;
            }
            if let Some(v) = retune.rxmt_interval_ms {
                iface.rxmt_interval_ms = v;
            }
            if let Some(v) = retune.priority {
                iface.priority = v;
                // A priority change re-enters the election on
                // broadcast segments (section 9.3 NeighborChange on
                // ourselves).
                iface.election_dirty = true;
            }
            let mut adj_sid_removed = false;
            if let Some(v) = retune.adj_sid {
                adj_sid_removed = iface.adj_sid.is_some() && v.is_none();
                iface.adj_sid = v;
            }
            Some((area, ifindex, adj_sid_removed))
        };
        let (area, ifindex, adj_sid_removed) = outcome?;
        if adj_sid_removed {
            // The Extended-Link LSA's content is gone with the
            // adj_sid: flush it (the section 7.4.1 withdrawal - the
            // reoriginate pass skips interfaces without an adj_sid,
            // so the flush is driven from here).
            self.flush_ext_link_lsa(area, ifindex, now_ms);
        }
        Some(area)
    }

    /// Flush one interface's Extended-Link LSA (RFC 8665 section 7.4.1 - the
    /// "below 2-Way the advertisement MUST be withdrawn" rule applied
    /// to a configuration removal) and drop its kernel tail pops.
    fn flush_ext_link_lsa(&mut self, area: u32, ifindex: u32, now_ms: u64) {
        if self.sr_link_active.remove(&(area, ifindex)).is_none() {
            return;
        }
        {
            let router_arc = Arc::clone(&self.router);
            let mut router = router_arc.write().unwrap();
            let lsid = opaque_lsa_id(OPAQUE_TYPE_EXT_LINK, link_slot(ifindex));
            if let Some(prev) = self.sr_prev_seq(&router, area, lsid) {
                let mut lsa = Lsa {
                    header: LsaHeader {
                        ls_age: lr_ospf::lsdb::MAX_AGE_SECS,
                        options: 0x02 | OPTIONS_O_BIT,
                        ls_type: LsaTypeV2::OpaqueAreaLsa as u16,
                        link_state_id: lsid,
                        advertising_router: self.router_id.as_u32(),
                        ls_sequence_number: prev,
                        ls_checksum: 0,
                        length: 0,
                    },
                    body: Vec::new(),
                };
                lsa.finalize();
                if let Some(&anchor) = self.anchors.get(&area) {
                    let packet = self_lsu(self.router_id, area, vec![lsa]);
                    if let Ok(mut bytes) = OspfCodec::v2().encode_vec(&packet) {
                        finalize_v2_packet(&mut bytes);
                        if let Err(e) = router.feed_input(anchor, &bytes) {
                            log_warn!(Component::Daemon, "ospf ext-link flush feed: {e}");
                        }
                    }
                }
            }
        }
        if self.install_kernel_mpls {
            #[cfg(target_os = "linux")]
            {
                let stale: Vec<(u32, u32, u32)> = self
                    .sr_link_pops
                    .keys()
                    .filter(|(a, idx, _)| *a == area && *idx == ifindex)
                    .copied()
                    .collect();
                if !stale.is_empty() {
                    if let Ok(mut mpls) = lr_osroute::mpls_route::MplsNetlink::connect() {
                        for key in stale {
                            if let Some(label) = self.sr_link_pops.remove(&key) {
                                if let Err(e) = mpls.delete_route(lr_mpls::Label::new_value(label))
                                {
                                    log_error!(
                                        Component::Ospf,
                                        "lsp: adj pop delete for {label}: {e}"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        let _ = now_ms;
    }

    /// Receive every pending datagram and feed it into the matching
    /// neighbor session, creating sessions for unknown routers.
    /// Hellos additionally update the per-interface neighbor table
    /// (section 10.5) that drives the DR/BDR election.
    ///
    /// RFC 2328 section D.1: every received packet is auth-verified before
    /// the LSDB sees it - a mismatched au_type or auth_data field
    /// drops the packet (the daemon logs the first `ospf auth: ...`
    /// warning per peer per minute so the operator can correlate a
    /// misconfigured peer with the silent adjacency without a
    /// line-rate spoofer flooding the log). NullAuth (the
    /// default) accepts every packet; SimplePassword requires the
    /// peer to send au_type = 1 and the matching 8-byte auth_data;
    /// Crypto (AuType 2, RFC 2328 section D.3 + RFC 5709) requires the
    /// appended trailer to verify against the configured key with
    /// the anti-replay crypto_seq strictly greater than the last
    /// seen value.
    fn pump_inbound(&mut self, recv_buf: &mut [u8], now_ms: u64) {
        // Clone the auth out of `self` before the `&mut self.interfaces`
        // loop - see `pump_hellos` for the rationale. The per-packet
        // verify_auth call needs the auth, not `self`. Crypto auth
        // carries `Arc<Mutex<CryptoAuth>>`; the clone is a refcount
        // bump so the same mutable state is shared across every
        // verify call (the anti-replay `last_peer_seq` survives).
        let mut auth = self.auth.clone();
        // Collect: (ifindex, interface area, datagram bytes).
        let mut datagrams: Vec<(u32, u32, Vec<u8>)> = Vec::new();
        for iface in &mut self.interfaces {
            loop {
                match iface.transport.recv_from(recv_buf) {
                    Ok(Some((n, src))) => {
                        // Linux raw sockets deliver the full IP datagram;
                        // strip the header so the router's OSPF codec
                        // sees a bare packet.
                        if let Some(ospf) = strip_ipv4_header(&recv_buf[..n]) {
                            // RFC 2328 section D.1: verify auth before any
                            // further processing. A mismatched credential
                            // drops the packet - the daemon logs the
                            // first drop per peer per minute so the
                            // operator can spot a misconfigured peer
                            // (the alternative - silently dropping -
                            // leaves the operator debugging a "session
                            // stuck in Init" with no signal that the
                            // auth failed) while a spoofer at line rate
                            // cannot flood the log.
                            let Some(authed) = authenticated_ospf_packet(&mut auth, ospf, src)
                            else {
                                // A truncated OSPF payload (the IP header
                                // only guarantees 20 bytes of datagram, so
                                // the payload can be shorter than the OSPF
                                // header) must not index past the buffer
                                // on the drop path.
                                let peer_rid = ospf_router_id(ospf);
                                if self.drop_warn_gate.should_warn(
                                    (iface.transport.ifindex(), peer_rid, DROP_WARN_AUTH),
                                    now_ms,
                                ) {
                                    log_warn!(
                                        Component::Ospf,
                                        "ospf auth: dropping packet from {:08x} on {} \
                                         (au_type / auth_data mismatch)",
                                        peer_rid,
                                        iface.name
                                    );
                                } else if ospf_debug_enabled() {
                                    log_debug!(
                                        Component::Ospf,
                                        "dbg-drop auth from {:08x} on {}",
                                        peer_rid,
                                        iface.name
                                    );
                                }
                                continue;
                            };
                            if authed.len() >= lr_ospf::packet::OspfHeader::LEN
                                && ospf_debug_enabled()
                            {
                                log_debug!(
                                    Component::Ospf,
                                    "dbg-recv kind={} len={} rid={:08x}",
                                    authed.get(1).copied().unwrap_or(0),
                                    u16::from_be_bytes([authed[2], authed[3]]),
                                    ospf_router_id(authed)
                                );
                            }
                            // RFC 2328 section 8.2: the checksum gate runs
                            // before ANY further processing - the
                            // Hello branch below drives the neighbor
                            // table (DR/BDR election, dead-timer
                            // refresh), and a corrupted Hello that
                            // fails the checksum must not keep a
                            // ghost neighbor electable. Crypto-auth
                            // packets (AuType 2) pass without a
                            // checksum: section D.4.3(2) sends the field as 0
                            // and the digest carries the integrity -
                            // without the exemption an FRR or BIRD
                            // authenticated peer's packets all land
                            // here, and the adjacency never forms.
                            if !v2_packet_checksum_gate_ok(authed) {
                                if ospf_debug_enabled() {
                                    log_debug!(
                                        Component::Ospf,
                                        "dbg-drop pre-hello checksum kind={} len={}",
                                        authed.get(1).copied().unwrap_or(0),
                                        authed.len()
                                    );
                                }
                                continue;
                            }
                            // RFC 2328 section 8.2 (1): a same-area packet
                            // must originate on the receiving
                            // interface's network. A multi-prefix
                            // peer runs one OSPF instance per prefix
                            // and only its primary instance's
                            // packets belong to our adjacency - the
                            // other instances' Hellos would otherwise
                            // read as `1-WayReceived` and tear the
                            // adjacency down (`source_is_on_link` has
                            // the full story).
                            if !iface.source_is_on_link(src) {
                                let peer_rid = ospf_router_id(authed);
                                if self.drop_warn_gate.should_warn(
                                    (iface.transport.ifindex(), peer_rid, DROP_WARN_SOURCE),
                                    now_ms,
                                ) {
                                    log_warn!(
                                        Component::Ospf,
                                        "ospf: dropping packet from {} on {} \
                                         (source is outside every configured prefix)",
                                        src,
                                        iface.name
                                    );
                                } else if ospf_debug_enabled() {
                                    log_debug!(
                                        Component::Ospf,
                                        "dbg-drop off-link source {} on {}",
                                        src,
                                        iface.name
                                    );
                                }
                                continue;
                            }
                            // section 10.5: parse Hellos for the interface's
                            // neighbor table (election + Hello lists).
                            // Only same-area Hellos from other routers
                            // update the table (section 10.5 drops mismatched
                            // area/our-own packets silently).
                            if authed.len() >= 12
                                && authed.get(1).copied() == Some(OspfPacketType::Hello as u8)
                            {
                                let hello_rid = u32::from_be_bytes([
                                    authed[4], authed[5], authed[6], authed[7],
                                ]);
                                let hello_area = u32::from_be_bytes([
                                    authed[8], authed[9], authed[10], authed[11],
                                ]);
                                if hello_rid != self.router_id.as_u32() && hello_area == iface.area
                                {
                                    if let Some(body) = parse_hello_body(authed) {
                                        // section 10.5: the HelloInterval,
                                        // RouterDeadInterval, network mask
                                        // (broadcast segments) and the E/N
                                        // option bits must match the
                                        // receiving interface - a mismatch
                                        // drops the packet before the
                                        // neighbor table or the session FSM
                                        // sees it, so a misconfigured peer
                                        // never forms an asymmetric
                                        // adjacency. The warn follows the
                                        // auth-drop pattern above: a
                                        // mismatched peer is an operator
                                        // problem the log must name, not a
                                        // silent "stuck in Init" - and the
                                        // same per-peer gate keeps a
                                        // mismatched (or spoofing) peer
                                        // from flooding it.
                                        if let Some(reason) = hello_segment_mismatch(
                                            iface.hello_interval,
                                            iface.dead_interval,
                                            iface.network_type,
                                            iface.primary_mask(),
                                            iface.hello_options,
                                            &body,
                                        ) {
                                            if self.drop_warn_gate.should_warn(
                                                (
                                                    iface.transport.ifindex(),
                                                    hello_rid,
                                                    DROP_WARN_HELLO,
                                                ),
                                                now_ms,
                                            ) {
                                                log_warn!(
                                                    Component::Ospf,
                                                    "ospf hello: dropping packet from {} on {} \
                                                     ({reason}; local hello {}s dead {}s mask {})",
                                                    fmt_rid(hello_rid),
                                                    iface.name,
                                                    iface.hello_interval,
                                                    iface.dead_interval,
                                                    Ipv4Addr::from(iface.primary_mask())
                                                );
                                            } else if ospf_debug_enabled() {
                                                log_debug!(
                                                    Component::Ospf,
                                                    "dbg-drop hello mismatch from {} on {} \
                                                     ({reason})",
                                                    fmt_rid(hello_rid),
                                                    iface.name
                                                );
                                            }
                                            continue;
                                        }
                                        iface.track_hello(
                                            hello_rid,
                                            u32::from(src),
                                            &body,
                                            self.router_id.as_u32(),
                                            now_ms,
                                        );
                                    }
                                }
                            }
                            datagrams.push((
                                iface.transport.ifindex(),
                                iface.area,
                                authed.to_vec(),
                            ));
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        log_warn!(Component::Daemon, "ospf recv {}: {}", iface.name, e);
                        break;
                    }
                }
            }
        }
        // Demux: parse the fixed header, keep only packets for this
        // interface's area from other routers with a valid checksum.
        let mut accepted: Vec<(u32, u32, u32, usize, u16)> = Vec::new(); // (ifindex, area, rid, idx, mtu)
        for (idx, (ifindex, iface_area, bytes)) in datagrams.iter().enumerate() {
            let Some((rid, area, len)) = demux_header(bytes) else {
                if ospf_debug_enabled() {
                    log_debug!(Component::Ospf, "dbg-drop demux");
                }
                continue;
            };
            if area != *iface_area {
                continue; // foreign area on this interface
            }
            if rid == self.router_id.as_u32() {
                continue; // our own multicast (loopback)
            }
            if !v2_packet_checksum_gate_ok(&bytes[..len as usize]) {
                if ospf_debug_enabled() {
                    log_debug!(
                        Component::Ospf,
                        "dbg-drop checksum kind={} len={}",
                        bytes.get(1).copied().unwrap_or(0),
                        len
                    );
                }
                continue; // corrupt - BIRD/FRR would drop it too
            }
            let mtu = self
                .interfaces
                .iter()
                .find(|i| i.transport.ifindex() == *ifindex)
                .map(|i| i.mtu)
                .unwrap_or(1500);
            accepted.push((*ifindex, area, rid, idx, mtu));
        }
        if accepted.is_empty() {
            return;
        }
        let mut new_neighbors: Vec<(u32, u32, u32)> = Vec::new(); // (ifindex, area, rid)
        {
            let router_arc = Arc::clone(&self.router);
            let mut router = router_arc.write().unwrap();
            for (ifindex, area, rid, idx, mtu) in accepted {
                let key = (area, rid);
                if !self.neighbors.contains_key(&key) {
                    // RFC 2328 section 8.2: "All other packet types are
                    // sent/received only on adjacencies ... Packets not
                    // matching any active neighbor are discarded." A
                    // DD/LSR/LSU/LSAck from a router no Hello has
                    // introduced is dropped - not turned into a
                    // session. The neighbor table (the `heard` map)
                    // is the Hello Protocol's product (section 10.5), and a
                    // session with no `heard` entry would never be
                    // reaped by the dead timer (it scans `heard`),
                    // so a forged non-Hello datagram would otherwise
                    // grow the table without bound. The debug trace
                    // keeps the drop observable.
                    let kind = datagrams[idx].2.get(1).copied().unwrap_or(0);
                    let heard = self
                        .interfaces
                        .iter()
                        .find(|i| i.transport.ifindex() == ifindex)
                        .is_some_and(|i| i.heard.contains_key(&rid));
                    if !datagram_may_open_session(kind, heard) {
                        if ospf_debug_enabled() {
                            log_debug!(
                                Component::Ospf,
                                "dbg-drop {} from {} (area {}) - not an active neighbor",
                                packet_kind_name(kind),
                                fmt_rid(rid),
                                area_label(area)
                            );
                        }
                        continue;
                    }
                    // Broadcast segments carry the network type and the
                    // segment identities into the session: section 10.4 gates
                    // adjacency on the elected DR/BDR, identified by IP
                    // interface address (section A.3.2).
                    let cfg_build = self
                        .interfaces
                        .iter()
                        .find(|i| i.transport.ifindex() == ifindex)
                        .map(|iface| {
                            let cfg = SessionConfig::ospfv2(self.router_id, area)
                                .with_ospf_mtu(mtu)
                                .with_ospf_network_type(iface.network_type)
                                .with_ospf_rxmt_interval(iface.rxmt_interval_ms);
                            let our_ip = iface.addrs.first().map(|a| u32::from(a.addr));
                            let peer_ip = iface.heard.get(&rid).map(|h| h.ip);
                            let cfg = match our_ip {
                                Some(ip) => cfg.with_ospf_interface_ip(ip),
                                None => cfg,
                            };
                            match peer_ip {
                                Some(ip) => cfg.with_ospf_neighbor_ip(ip),
                                None => cfg,
                            }
                        })
                        .unwrap_or_else(|| SessionConfig::ospfv2(self.router_id, area));
                    match router.add_session(cfg_build) {
                        Ok(h) => {
                            // Push the current election result so a
                            // session joining mid-life adopts the
                            // segment's DR/BDR immediately.
                            let (dr, bdr) = self
                                .interfaces
                                .iter()
                                .find(|i| i.transport.ifindex() == ifindex)
                                .map(|i| (i.dr, i.bdr))
                                .unwrap_or((0, 0));
                            let _ = router.set_ospf_dr_state(h, dr, bdr);
                            self.neighbors.insert(
                                key,
                                Neighbor {
                                    handle: h,
                                    ifindex,
                                    established: false,
                                    helper: HelperEntry::default(),
                                },
                            );
                            new_neighbors.push((ifindex, area, rid));
                        }
                        Err(e) => {
                            log_warn!(Component::Ospf, "ospf add_session: {}", e);
                            continue;
                        }
                    }
                }
                let handle = self.neighbors[&key].handle;
                if let Err(e) = router.feed_input(handle, &datagrams[idx].2) {
                    log_warn!(Component::Daemon, "ospf feed_input: {}", e);
                }
            }
            let events = router.poll_events();
            self.handle_router_events(events);
        }
        for (ifindex, area, rid) in new_neighbors {
            log_info!(
                Component::Ospf,
                "ospf neighbor {} discovered (area {}, iface {})",
                fmt_rid(rid),
                area_label(area),
                self.iface_name(ifindex)
            );
        }
    }

    /// Drive the interface state machine and the DR/BDR election on broadcast
    /// segments (RFC 2328 section 9.3, section 9.4). p2p interfaces never elect
    /// (section 9.4 does not apply) and are skipped.
    fn pump_election(&mut self, now_ms: u64) {
        let mut changed_areas: Vec<u32> = Vec::new();
        for iface in &mut self.interfaces {
            if iface.network_type != OspfNetworkType::Broadcast {
                continue;
            }
            let fire = match iface.if_state {
                IfState::Waiting => {
                    // section 9.3 BackupSeen: a bidirectional neighbor declared
                    // itself BDR, or declared itself DR with no BDR -
                    // track_hello flags both by dirtying the interface.
                    iface.election_dirty
                        || (iface.wait_deadline_ms != 0 && now_ms >= iface.wait_deadline_ms)
                }
                IfState::DrOther | IfState::Backup | IfState::Dr => {
                    // section 9.3 NeighborChange: the DR/BDR relationship of a
                    // neighbor (or the bidirectional set) changed.
                    iface.election_dirty
                }
                _ => false,
            };
            if fire {
                iface.wait_deadline_ms = 0;
                iface.election_dirty = false;
                if Self::run_election(iface, &mut self.neighbors, &self.router, now_ms) {
                    // The transit-link set (section 12.4.1.2) and the
                    // Network-LSA membership (section 12.4.2) may have changed.
                    if !changed_areas.contains(&iface.area) {
                        changed_areas.push(iface.area);
                    }
                }
            }
        }
        let now = now_ms;
        for area in changed_areas {
            self.schedule_reoriginate(area, now);
        }
    }

    /// One section 9.4 election round on `iface`: the elector list is the
    /// bidirectional neighbors heard within the dead window plus this
    /// router itself. The result lands in the Hello DR/BDR fields
    /// (section A.3.2) and is pushed into every session on the segment, whose
    /// section 10.4 adjacency gate the router re-runs (section 9.4 step 7).
    ///
    /// Returns whether the elected pair (or our role) changed.
    fn run_election(
        iface: &mut OspfInterface,
        neighbors: &mut BTreeMap<(u32, u32), Neighbor>,
        router: &RwLock<DefaultRouter>,
        now_ms: u64,
    ) -> bool {
        let self_ip = iface.addrs.first().map(|a| u32::from(a.addr)).unwrap_or(0);
        let dead_ms = u64::from(iface.dead_interval) * 1000;
        let mut electors: Vec<Elector> = iface
            .heard
            .iter()
            .filter(|(_, h)| h.bidirectional && now_ms.saturating_sub(h.last_ms) <= dead_ms)
            .map(|(&rid, h)| Elector {
                router_id: rid,
                ip: h.ip,
                priority: h.priority,
                stated_dr: h.stated_dr,
                stated_bdr: h.stated_bdr,
            })
            .collect();
        // Router X itself is on the list (section 9.4), claiming its current
        // view of the segment.
        electors.push(Elector {
            router_id: iface.router_id,
            ip: self_ip,
            priority: iface.priority,
            stated_dr: iface.dr,
            stated_bdr: iface.bdr,
        });
        let (dr, bdr) = dr_elect(&electors, self_ip);
        let changed = dr != iface.dr || bdr != iface.bdr;
        iface.dr = dr;
        iface.bdr = bdr;
        // section 9.4 step 5: derive our interface state from the result.
        let next_state = if self_ip != 0 && self_ip == dr {
            IfState::Dr
        } else if self_ip != 0 && self_ip == bdr {
            IfState::Backup
        } else {
            IfState::DrOther
        };
        let role_changed = next_state != iface.if_state;
        iface.if_state = next_state;
        // section 9.4 step 7: the AdjOK? event on every neighbor - pushed via
        // set_ospf_dr_state, which re-runs the section 10.4 decision per
        // session (advance to ExStart or demote to 2-Way).
        let mut router = router.write().unwrap();
        for ((area, _rid), n) in neighbors.iter_mut() {
            if *area != iface.area || n.ifindex != iface.transport.ifindex() {
                continue;
            }
            match router.set_ospf_dr_state(n.handle, dr, bdr) {
                Ok(_) => {}
                Err(e) => log_error!(Component::Ospf, "ospf dr state: {}", e),
            }
        }
        if changed || role_changed {
            log_info!(
                Component::Ospf,
                "ospf iface {} elected DR {} / BDR {} - we are {}",
                iface.name,
                fmt_rid(dr),
                fmt_rid(bdr),
                iface.if_state.name()
            );
        }
        changed || role_changed
    }

    /// Watch for sessions reaching Full - each one adds a p2p link to
    /// the area's Router-LSA (RFC 2328 section 12.4.1). Sessions leaving
    /// Full (an adjacency demoted by `1-WayReceived` section 10.2, a
    /// sequence-mismatch restart that never re-formed, a BFD-driven
    /// reset) drop the p2p link the same way - the v3 driver
    /// (`daemon_ospf3.rs::pump_adjacency`) has always demoted; the
    /// v2 side only latched the up-edge, so every downstream
    /// consumer read a stale Full: the Router-LSA kept the link,
    /// the Network-LSA kept the attached router, the SR Extended
    /// Link LSA kept its adjacency TLV and the graceful-restart
    /// helper kept granting grace to a neighbour whose adjacency
    /// was long gone.
    fn pump_adjacency(&mut self, now_ms: u64) {
        let mut newly_full: Vec<(u32, u32)> = Vec::new(); // (area, rid)
        let mut dropped_full: Vec<(u32, u32)> = Vec::new();
        {
            let router_arc = Arc::clone(&self.router);
            let router = router_arc.read().unwrap();
            let summaries = router.session_summaries();
            let mut changed_areas: Vec<u32> = Vec::new();
            for ((area, rid), n) in self.neighbors.iter_mut() {
                let est = summaries
                    .iter()
                    .any(|s| s.handle == n.handle && s.established);
                if est && !n.established {
                    n.established = true;
                    changed_areas.push(*area);
                    newly_full.push((*area, *rid));
                } else if !est && n.established {
                    n.established = false;
                    changed_areas.push(*area);
                    dropped_full.push((*area, *rid));
                }
            }
            for area in changed_areas {
                self.schedule_reoriginate(area, now_ms);
            }
        }
        for (area, rid) in newly_full {
            log_info!(
                Component::Ospf,
                "ospf neighbor {} Full (area {})",
                fmt_rid(rid),
                area_label(area)
            );
        }
        for (area, rid) in dropped_full {
            log_info!(
                Component::Ospf,
                "ospf neighbor {} left Full (area {}) - adjacency demoted",
                fmt_rid(rid),
                area_label(area)
            );
        }
    }

    /// Schedule a Router-LSA re-origination for `area` at
    /// now + MinLSArrival (+ slack). No-op while graceful-restart
    /// recovery is live: RFC 3623 section 2 (1) - the pre-restart LSAs the
    /// helpers retained keep describing the topology until section 2.2
    /// exits recovery (the exit path re-origination is driven
    /// directly, not through here).
    fn schedule_reoriginate(&mut self, area: u32, now_ms: u64) {
        if self.gr_recovery.contains_key(&area) {
            return;
        }
        let due = now_ms + REORIGINATE_DELAY_MS;
        let prev = self.pending_reorig.insert(area, due);
        if prev.is_none() {
            log_info!(
                Component::Ospf,
                "ospf area {} Router-LSA re-origination scheduled",
                area_label(area)
            );
        }
    }

    /// Fire due re-originations.
    fn pump_reoriginate(&mut self, now_ms: u64) {
        // ASBR transition (RFC 2328 A.4.2 E-bit): the first
        // redistribution (or the last withdraw) flips the router's
        // AS boundary status - every area's Router-LSA must
        // re-originate so peers re-evaluate 16.4 eligibility for our
        // type-5 LSAs instead of waiting out the 1800 s refresh.
        {
            let router_arc = Arc::clone(&self.router);
            let router = router_arc.read().unwrap();
            let asbr = router.ospf_is_asbr();
            if self.asbr_latched.map(|l| l != asbr).unwrap_or(false) {
                let areas: Vec<u32> = self.anchors.keys().copied().collect();
                for area in areas {
                    self.schedule_reoriginate(area, now_ms);
                }
            }
            self.asbr_latched = Some(asbr);
        }
        let due: Vec<u32> = self
            .pending_reorig
            .iter()
            .filter(|(_, &d)| now_ms >= d)
            .map(|(&a, _)| a)
            .collect();
        if due.is_empty() {
            return;
        }
        let router_arc = Arc::clone(&self.router);
        let mut router = router_arc.write().unwrap();
        for area in due {
            self.pending_reorig.remove(&area);
            self.reoriginate_area(&mut router, area);
            // The SR LSAs ride the same re-origination cycle so a
            // (re)formed adjacency always sees them (RFC 8665 section 6:
            // extended LSAs flood like any area-scoped LSA).
            self.reoriginate_sr(&mut router, area);
            // The Extended Link LSAs follow the adjacency state: a
            // Full adjacency gains its TLV, a drop below Full loses
            // it, the last drop flushes the LSA (section 7.4.1).
            self.reoriginate_sr_links(&mut router, area, now_ms);
        }
    }

    /// Tear down sessions whose router went silent for the interface's
    /// dead interval (RFC 2328 section 10.2 inactivity timer). Neighbours in
    /// graceful-restart helper mode (RFC 3623 section 3) are exempt: their
    /// sessions, `heard` entries and advertised adjacencies are
    /// retained for the grace period; the helper exits re-evaluate.
    fn pump_dead_timer(&mut self, now_ms: u64) {
        let mut expired: Vec<(u32, u32)> = Vec::new(); // (area, rid)
                                                       // RFC 3623 section 3
                                                       // retention set,
                                                       // computed up front so
                                                       // the interface loop
                                                       // below can stay a plain
                                                       // mutable walk.
        let retained: std::collections::BTreeSet<(u32, u32)> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.helper.is_active())
            .map(|((area, rid), _)| (*area, *rid))
            .collect();
        // RFC 2328 section D.5.3: a neighbor's death resets its anti-replay
        // record ("set to zero whenever the neighbor's state
        // transitions to 'Down'") - collect the dying sources' IPv4
        // addresses alongside the expiry so the auth table forgets
        // them below.
        let mut dead_ips: Vec<u32> = Vec::new();
        for iface in &mut self.interfaces {
            let dead_ms = u64::from(iface.dead_interval) * 1000;
            let gone: Vec<u32> = iface
                .heard
                .iter()
                .filter(|(rid, h)| {
                    now_ms.saturating_sub(h.last_ms) > dead_ms
                        && !retained.contains(&(iface.area, **rid))
                })
                .map(|(rid, _)| *rid)
                .collect();
            for rid in gone {
                if let Some(h) = iface.heard.remove(&rid) {
                    dead_ips.push(h.ip);
                }
                expired.push((iface.area, rid));
            }
        }
        for ip in dead_ips {
            self.auth.forget_peer(ip);
        }
        if expired.is_empty() {
            return;
        }
        let router_arc = Arc::clone(&self.router);
        let mut router = router_arc.write().unwrap();
        for (area, rid) in expired {
            // The bidirectional elector set shrank (section 9.3 NeighborChange)
            // and the dead router leaves the Hello list.
            let gone_ifindex = self.neighbors.get(&(area, rid)).map(|n| n.ifindex);
            if let Some(ifindex) = gone_ifindex {
                if let Some(iface) = self
                    .interfaces
                    .iter_mut()
                    .find(|i| i.transport.ifindex() == ifindex)
                {
                    iface.heard.remove(&rid);
                    iface.election_dirty = true;
                }
            }
            if let Some(n) = self.neighbors.remove(&(area, rid)) {
                router.close_session(n.handle);
                log_info!(
                    Component::Ospf,
                    "ospf neighbor {} dead (area {}) - session closed",
                    fmt_rid(rid),
                    area_label(area)
                );
            }
        }
        let events = router.poll_events();
        self.handle_router_events(events);
        // The p2p links to the dead routers are gone from the LSA.
        drop(router);
        let areas: Vec<u32> = self.anchors.keys().copied().collect();
        for area in areas {
            self.schedule_reoriginate(area, now_ms);
        }
    }

    /// Send one Hello per interface whose interval elapsed, listing the
    /// router-ids heard inside the dead window (RFC 2328 section A.3.2).
    /// Debug-gated wire trace of an outbound packet stream.
    #[allow(dead_code)]
    fn dbg_send_trace(bytes: &[u8]) {
        if std::env::var_os("LR_OSPF_DEBUG").is_none() {
            return;
        }
        let mut off = 0usize;
        while off + 24 <= bytes.len() {
            let len = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
            if off + len > bytes.len() {
                break;
            }
            log_debug!(
                Component::Ospf,
                "dbg-send kind={} len={} rid={:08x}",
                bytes[off + 1],
                len,
                u32::from_be_bytes([
                    bytes[off + 4],
                    bytes[off + 5],
                    bytes[off + 6],
                    bytes[off + 7]
                ])
            );
            off += len;
        }
    }

    fn pump_hellos(&mut self, now_ms: u64) {
        // Clone the auth out of `self` before the `&mut self.interfaces`
        // loop so the per-packet apply_auth call does not re-borrow
        // `self`. `OspfAuthState::None`/`Simple` are 9-byte clones; the
        // `Crypto` variant carries `Arc<Mutex<CryptoAuth>>` so the clone
        // is a refcount bump and the crypto_seq advances land on the
        // shared state.
        let mut auth = self.auth.clone();
        let auth_active = auth.is_active();
        for iface in self.interfaces.iter_mut() {
            let interval_ms = u64::from(iface.hello_interval) * 1000;
            if now_ms.saturating_sub(iface.last_hello_ms) < interval_ms {
                continue;
            }
            iface.last_hello_ms = now_ms;
            let dead_ms = u64::from(iface.dead_interval) * 1000;
            let neighbors: Vec<u32> = iface
                .heard
                .iter()
                .filter(|(_, h)| now_ms.saturating_sub(h.last_ms) <= dead_ms)
                .map(|(rid, _)| *rid)
                .collect();
            let mask = iface.primary_mask();
            let (rid, area, hello, dead, priority) = (
                self.router_id,
                iface.area,
                iface.hello_interval,
                iface.dead_interval,
                iface.priority,
            );
            // section A.3.2: the Hello carries the elected DR/BDR by their IP
            // interface addresses (0.0.0.0 while none is elected -
            // e.g. during the section 9.3 Waiting window).
            let wire = HelloWire {
                network_mask: mask,
                hello_interval: hello,
                options: iface.hello_options,
                dead_interval: dead,
                priority,
                dr: iface.dr,
                bdr: iface.bdr,
            };
            let mut bytes = match build_hello(rid, area, &wire, neighbors) {
                Ok(b) => b,
                Err(e) => {
                    log_warn!(Component::Daemon, "ospf hello encode: {}", e);
                    continue;
                }
            };
            // RFC 2328 section D: apply auth (sets au_type + auth_data +
            // zeros checksum) before the checksum is finalized - the
            // au_type field is covered by the section A.1 checksum, so the
            // order is apply_auth -> finalize_v2_packet. `build_hello`
            // returns a freshly encoded packet (checksum field = 0),
            // so finalize_v2_packet is needed regardless of whether
            // auth was applied.
            if !apply_ospf_auth(&mut auth, &mut bytes) && auth_active {
                log_warn!(Component::Daemon, "ospf hello auth: truncated header");
                continue;
            }
            finalize_v2_packet(&mut bytes);
            Self::dbg_send_trace(&bytes);
            if let Err(e) = iface.transport.send_multicast(&bytes) {
                log_warn!(Component::Daemon, "ospf hello send {}: {}", iface.name, e);
            }
        }
    }

    /// Drain neighbor sessions (transmit on the interface the neighbor
    /// was heard on) and anchors (discard - no wire neighbor).
    ///
    /// The drained stream can hold several back-to-back packets (an
    /// LSR plus its LSU answer, an LSAck plus a flood, ...) - each one
    /// MUST ride its own IP datagram: one OSPF packet per datagram is
    /// how every implementation parses the protocol, and trailing
    /// bytes of a concatenated send are silently ignored by BIRD/FRR.
    fn pump_outbound(&mut self) {
        // (ifindex, destination, datagram). RFC 2328 section 8.1: on
        // broadcast networks only Hello, LSU and LSAck ride multicast
        // (AllSPFRouters) - the per-adjacency conversation packets
        // (DD, LSR) are unicast at the neighbor's interface address.
        // Multicasting those breaks segments with three or more
        // speakers: every router dispatches by header Router-ID, so
        // the DR's two independent sequence-numbered conversations
        // interleave in each DR-Other's single session with it and the
        // negotiation deadlocks (v3 twin caught by
        // tests/interop/ospf6_e_lsa_endx_lan.sh).
        let mut outbound: Vec<(u32, Option<u32>, Vec<u8>)> = Vec::new(); // (ifindex, unicast dst, datagram)
        {
            let router_arc = Arc::clone(&self.router);
            let mut router = router_arc.write().unwrap();
            for ((_area, rid), n) in &self.neighbors {
                let stream = router.drain_output(n.handle);
                if stream.is_empty() {
                    continue;
                }
                // The neighbor's interface address (Hello source).
                // Unknown - fall back to multicast rather than drop.
                let peer_ip = self
                    .interfaces
                    .iter()
                    .find(|i| i.transport.ifindex() == n.ifindex)
                    .and_then(|i| i.heard.get(rid))
                    .map(|h| h.ip);
                // The router finalizes the RFC 2328 section A.1 checksum on
                // every OSPFv2 packet it emits (feed_input, tick exchange,
                // flood). Finalizing again would zero the checksum - the second
                // pass folds the already-set field and recomputes a wrong
                // value.
                let mut off = 0usize;
                while off + lr_ospf::packet::OspfHeader::LEN <= stream.len() {
                    let len = u16::from_be_bytes([stream[off + 2], stream[off + 3]]) as usize;
                    if len < lr_ospf::packet::OspfHeader::LEN || off + len > stream.len() {
                        break; // malformed tail
                    }
                    let kind = stream[off + 1];
                    let conversational = matches!(
                        kind,
                        k if k == lr_ospf::packet::OspfPacketType::DatabaseDescription as u8
                            || k == lr_ospf::packet::OspfPacketType::LinkStateRequest as u8
                    );
                    let dst = if conversational { peer_ip } else { None };
                    outbound.push((n.ifindex, dst, stream[off..off + len].to_vec()));
                    off += len;
                }
            }
            for anchor in self.anchors.values() {
                let _ = router.drain_output(*anchor); // discard
            }
        }
        for (ifindex, dst, mut bytes) in outbound {
            // RFC 2328 section D: apply auth to every drained packet before
            // it hits the wire. The router finalized the checksum on
            // every packet it emitted (the comment at the drain site
            // explains why a second finalize on a finalized packet is
            // wrong); apply_auth zeroes the checksum when it modifies
            // the au_type field, so the subsequent finalize_v2_packet
            // recomputes from the zeroed field - exactly the contract
            // finalize_v2_packet expects. When auth is NullAuth,
            // apply_auth returns false without touching the bytes,
            // and the router's checksum stands.
            if apply_ospf_auth(&mut self.auth, &mut bytes) {
                finalize_v2_packet(&mut bytes);
            }
            if let Some(iface) = self
                .interfaces
                .iter()
                .find(|i| i.transport.ifindex() == ifindex)
            {
                Self::dbg_send_trace(&bytes);
                match dst {
                    Some(ip) => {
                        if let Err(e) = iface
                            .transport
                            .send_unicast(std::net::Ipv4Addr::from(ip), &bytes)
                        {
                            log_warn!(Component::Daemon, "ospf send {} unicast: {}", iface.name, e);
                        }
                    }
                    None => {
                        if let Err(e) = iface.transport.send_multicast(&bytes) {
                            log_warn!(Component::Daemon, "ospf send {}: {}", iface.name, e);
                        }
                    }
                }
            }
        }
    }

    /// Build, install and flood our Router-LSA for `area` (RFC 2328
    /// section 12.4.1) plus - where we are the elected Designated Router of a
    /// broadcast segment with at least one Full adjacency - the
    /// segment's Network-LSA (section 12.4.2). The LSAs enter the area LSDB
    /// through the anchor session, which floods them to the neighbor
    /// sessions (section 13.3).
    fn reoriginate_area(&mut self, router: &mut DefaultRouter, area: u32) {
        let mut links: Vec<RouterLsaLink> = Vec::new();
        let mut network_lsas: Vec<Lsa> = Vec::new();
        for iface in &mut self.interfaces {
            if iface.area != area {
                continue;
            }
            let local = iface.addrs.first().map(|a| u32::from(a.addr)).unwrap_or(0);
            let established: Vec<u32> = self
                .neighbors
                .iter()
                .filter(|(&(n_area, rid), n)| {
                    n_area == area
                        && n.ifindex == iface.transport.ifindex()
                        && n.established
                        && iface.heard.contains_key(&rid)
                })
                .map(|(&(_, rid), _)| rid)
                .collect();
            match iface.network_type {
                OspfNetworkType::PointToPoint => {
                    for addr in &iface.addrs {
                        links.push(RouterLsaLink::Stub {
                            network: u32::from(addr.network()),
                            mask: prefix_mask(addr.prefix_len),
                            metric: iface.cost,
                        });
                    }
                    for rid in &established {
                        links.push(RouterLsaLink::PointToPoint {
                            neighbor: *rid,
                            local_addr: local,
                            metric: iface.cost,
                        });
                    }
                }
                OspfNetworkType::Broadcast => {
                    // section 12.4.1.2: Waiting (or no DR elected yet) -
                    // describe the segment as a stub network. Once a DR
                    // exists and we are fully adjacent to it (or we are
                    // the DR with at least one adjacency), the transit
                    // link replaces the stub link.
                    let waiting = iface.if_state == IfState::Waiting || iface.dr == 0;
                    // The neighbor whose interface address equals the
                    // elected DR, translated back to a router-id.
                    let dr_rid = if iface.dr == 0 {
                        None
                    } else {
                        iface
                            .heard
                            .iter()
                            .find(|(_, h)| h.ip == iface.dr)
                            .map(|(rid, _)| *rid)
                    };
                    let dr_established = if iface.dr == local {
                        // We are the DR ourselves.
                        !established.is_empty()
                    } else {
                        dr_rid
                            .map(|rid| established.contains(&rid))
                            .unwrap_or(false)
                    };
                    if waiting || !dr_established {
                        for addr in &iface.addrs {
                            links.push(RouterLsaLink::Stub {
                                network: u32::from(addr.network()),
                                mask: prefix_mask(addr.prefix_len),
                                metric: iface.cost,
                            });
                        }
                    } else {
                        // The transit link describes the connection to
                        // the transit network itself (its prefix is
                        // recovered from the Network-LSA). Secondary
                        // addresses on the interface are separate
                        // attached networks - they stay stub links
                        // (BIRD models them as one broadcast interface
                        // per address; FRR keeps one oi per connected
                        // prefix - both keep the extra prefixes routed).
                        let primary_net = iface
                            .addrs
                            .first()
                            .map(|a| u32::from(a.network()))
                            .unwrap_or(0);
                        for addr in &iface.addrs {
                            if u32::from(addr.network()) != primary_net {
                                links.push(RouterLsaLink::Stub {
                                    network: u32::from(addr.network()),
                                    mask: prefix_mask(addr.prefix_len),
                                    metric: iface.cost,
                                });
                            }
                        }
                        // section 12.4.1.2: transit link with Link ID = the
                        // DR's interface address (our own when we are the DR)
                        // and Link Data = our interface address.
                        links.push(RouterLsaLink::Transit {
                            dr_addr: iface.dr,
                            local_addr: local,
                            metric: iface.cost,
                        });
                    }
                    // section 12.4.2: as the DR with at least one Full
                    // adjacency, originate the Network-LSA listing every
                    // fully adjacent router (ourselves included).
                    let we_are_dr = iface.if_state == IfState::Dr && iface.dr == local;
                    if we_are_dr && !established.is_empty() {
                        let mut attached = vec![self.router_id.as_u32()];
                        attached.extend_from_slice(&established);
                        let mask = iface
                            .addrs
                            .first()
                            .map(|a| prefix_mask(a.prefix_len))
                            .unwrap_or(0xffff_ffff);
                        // Sequence floor: after a graceful-restart
                        // recovery the pre-restart Network-LSA the
                        // helpers re-delivered through the database
                        // exchange is the floor - a fresh 0x80000001
                        // would be older than every neighbour's copy
                        // and silently ignored (RFC 2328 section 12.1.2),
                        // so the LSA would never refresh and age out
                        // an hour later (same pattern as the
                        // Router-LSA floor above).
                        let net_seq = lsa_sequence_floor(
                            iface.net_lsa_seq,
                            router
                                .ospf_area_lsa(
                                    area,
                                    LsaTypeV2::NetworkLsa as u16,
                                    local,
                                    self.router_id.as_u32(),
                                )
                                .map(|l| l.header.ls_sequence_number),
                        );
                        match originate_network_lsa(
                            self.router_id.as_u32(),
                            local,
                            mask,
                            &attached,
                            net_seq,
                        ) {
                            Some(lsa) => {
                                iface.net_lsa_seq = Some(lsa.header.ls_sequence_number);
                                iface.net_lsa_active = true;
                                network_lsas.push(lsa);
                            }
                            None => log_error!(
                                Component::Ospf,
                                "ospf network-LSA sequence space exhausted on {}",
                                iface.name
                            ),
                        }
                    } else if iface.net_lsa_active {
                        // section 12.4.2: a former DR flushes the Network-LSA
                        // it originated (section 14.1 MaxAge reflood).
                        if let Some(seq) = iface.net_lsa_seq {
                            if let Some(mut lsa) = originate_network_lsa(
                                self.router_id.as_u32(),
                                local,
                                prefix_mask(
                                    iface.addrs.first().map(|a| a.prefix_len).unwrap_or(24),
                                ),
                                &[self.router_id.as_u32()],
                                Some(seq),
                            ) {
                                lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                                lsa.finalize();
                                network_lsas.push(lsa);
                            }
                        }
                        iface.net_lsa_active = false;
                    }
                }
            }
        }
        // Sequence floor: the helpers may hold instances of our LSAs
        // with higher sequences than this process ever originated
        // (received back during graceful restart). The pre-restart
        // instance in the area LSDB (if any) is the floor - a fresh
        // 0x80000001 would be older than what every neighbour holds
        // and silently ignored (RFC 2328 section 12.1.2 signed comparison).
        let lsdb_prev =
            router.ospf_area_lsa(area, 1, self.router_id.as_u32(), self.router_id.as_u32());
        let lsdb_seq = lsdb_prev.as_ref().map(|l| l.header.ls_sequence_number);
        let prev = lsa_sequence_floor(self.lsa_seq.get(&area).copied(), lsdb_seq);
        // RFC 2328 section A.4.2: the V/E/B body bits follow the router's
        // current state - the E-bit in particular, or peers (BIRD,
        // FRR) refuse to compute section 16.4 routes from our type-5 LSAs.
        let flags = router.ospf_router_lsa_flags(area);
        let Some(lsa) = originate_router_lsa(self.router_id.as_u32(), flags, &links, prev) else {
            log_error!(
                Component::Ospf,
                "ospf router-LSA sequence space exhausted for area {}",
                area_label(area)
            );
            return;
        };
        self.lsa_seq.insert(area, lsa.header.ls_sequence_number);
        let Some(&anchor) = self.anchors.get(&area) else {
            return;
        };
        let mut all_lsas = vec![lsa];
        all_lsas.extend(network_lsas);
        let packet = self_lsu(self.router_id, area, all_lsas);
        match OspfCodec::v2().encode_vec(&packet) {
            Ok(mut bytes) => {
                finalize_v2_packet(&mut bytes);
                if let Err(e) = router.feed_input(anchor, &bytes) {
                    log_warn!(Component::Daemon, "ospf self-origination feed: {}", e);
                }
            }
            Err(e) => log_error!(Component::Ospf, "ospf router-LSA encode: {}", e),
        }
    }

    fn iface_name(&self, ifindex: u32) -> &str {
        self.interfaces
            .iter()
            .find(|i| i.transport.ifindex() == ifindex)
            .map(|i| i.name.as_str())
            .unwrap_or("?")
    }

    // -----------------------------------------------------------------
    // RFC 8665 Segment Routing: RI + Extended Prefix Opaque LSAs
    // -----------------------------------------------------------------

    /// Originate (or re-originate) the SR LSAs into `area`: the
    /// area-scoped Router Information LSA carrying the SRGB
    /// (RFC 8665 section 3) plus one Extended Prefix Opaque LSA per configured
    /// prefix SID (RFC 8665 section 5). Follows the Router-LSA self-
    /// origination path exactly: the LSDB instance is the sequence
    /// floor (section 12.1.2) and the LSU rides the anchor session so the
    /// router floods it to every neighbour. SR-disabled daemons
    /// originate nothing (no config -> no LSA -> no behaviour change).
    fn reoriginate_sr(&mut self, router: &mut DefaultRouter, area: u32) {
        let Some((base, range)) = self.sr_srgb else {
            return;
        };
        let Some(&anchor) = self.anchors.get(&area) else {
            return;
        };
        let rid = self.router_id.as_u32();
        let mut lsas: Vec<Lsa> = Vec::new();
        // Router Information LSA (Opaque Type 4, Opaque ID 0).
        let ri_lsid = opaque_lsa_id(OPAQUE_TYPE_RI, 0);
        let prev = self.sr_prev_seq(router, area, ri_lsid);
        if let Some(lsa) = originate_sr_ri_lsa(rid, base, range, prev) {
            self.sr_seq
                .insert((area, ri_lsid), lsa.header.ls_sequence_number);
            lsas.push(lsa);
        }
        // One Extended Prefix Opaque LSA per configured SID (Opaque
        // Type 7; the Opaque ID is the config slot, stable across
        // re-origination so a change refreshes only its own LSA).
        for cfg in &self.sr_sids {
            let lsid = opaque_lsa_id(OPAQUE_TYPE_EXT_PREFIX, cfg.opaque_index);
            let prev = self.sr_prev_seq(router, area, lsid);
            let advert = lr_ospf::lsa::SrPrefixAdvert {
                // section 6: an advertised prefix in the router's own area is
                // intra-area; the N-flag marks a node segment.
                route_type: 1,
                flags: if cfg.node { 0x40 } else { 0x00 },
                prefix: cfg.prefix,
                prefix_len: cfg.prefix_len,
                // PHP by default (FRR's default); NP set keeps the
                // label on the penultimate hop (FRR `no-php-flag`).
                sid_flags: if cfg.no_php {
                    lr_ospf::lsa::sr::sid_flags::NP
                } else {
                    0
                },
                sid: cfg.sid,
                algorithm: 0,
            };
            if let Some(lsa) = originate_sr_prefix_lsa(rid, &advert, cfg.opaque_index, prev) {
                self.sr_seq
                    .insert((area, lsid), lsa.header.ls_sequence_number);
                lsas.push(lsa);
            }
        }
        // One Extended Prefix Opaque LSA per mapping-server range: the Extended
        // Prefix Range TLV with the M-flagged Prefix-SID (RFC 8665 section 4 /
        // section 7.1 - bindings on behalf of the owners).
        for cfg in &self.sr_ranges {
            let lsid = opaque_lsa_id(OPAQUE_TYPE_EXT_PREFIX, cfg.opaque_index);
            let prev = self.sr_prev_seq(router, area, lsid);
            let range = lr_ospf::lsa::sr::SrPrefixRangeCore {
                prefix_len: cfg.prefix_len,
                range_size: cfg.range_size as u16,
                flags: 0,
                prefix: cfg.prefix,
            };
            let sid = lr_ospf::lsa::SrPrefixSidTlv {
                flags: if cfg.no_php {
                    lr_ospf::lsa::sr::sid_flags::M | lr_ospf::lsa::sr::sid_flags::NP
                } else {
                    lr_ospf::lsa::sr::sid_flags::M
                },
                mt_id: 0,
                algorithm: 0,
                sid: cfg.sid,
            };
            if let Some(lsa) =
                originate_sr_prefix_range_lsa(rid, &range, &sid, cfg.opaque_index, prev)
            {
                self.sr_seq
                    .insert((area, lsid), lsa.header.ls_sequence_number);
                lsas.push(lsa);
            }
        }
        if lsas.is_empty() {
            return;
        }
        let packet = self_lsu(self.router_id, area, lsas);
        match OspfCodec::v2().encode_vec(&packet) {
            Ok(mut bytes) => {
                finalize_v2_packet(&mut bytes);
                if let Err(e) = router.feed_input(anchor, &bytes) {
                    log_warn!(Component::Daemon, "ospf sr self-origination feed: {}", e);
                }
            }
            Err(e) => log_error!(Component::Ospf, "ospf sr LSA encode: {}", e),
        }
    }

    /// Originate (or withdraw) the RFC 8665 section 6 **Extended Link Opaque
    /// LSAs** for `area`: one LSA per interface with `adj_sid`
    /// configured, its body listing one Extended Link TLV per Full
    /// adjacency on that interface (section 7.4.1: p2p adjacencies advertise
    /// the Adj-SID; section 7.4.2: on broadcast segments the adjacency to the
    /// DR gets the Adj-SID and the other neighbours LAN Adj-SIDs).
    /// Runs on the same adjacency-change cadence as the Router-LSA:
    /// a Full adjacency adds its TLV, a drop below Full removes it,
    /// and the last drop flushes the LSA (MaxAge). With
    /// `install_kernel`, every advertised adjacency also mirrors a
    /// tail pop route into the kernel dataplane (in-label -> pop, via
    /// the neighbour) and a drop removes it.
    fn reoriginate_sr_links(&mut self, router: &mut DefaultRouter, area: u32, now_ms: u64) {
        let Some(&anchor) = self.anchors.get(&area) else {
            return;
        };
        let rid = self.router_id.as_u32();
        let mut lsas: Vec<Lsa> = Vec::new();
        let mut installed: BTreeMap<(u32, u32, u32), u32> = BTreeMap::new();
        for iface in self
            .interfaces
            .iter()
            .filter(|i| i.area == area && i.adj_sid.is_some())
        {
            let Some(sid) = iface.adj_sid else { continue };
            let ifindex = iface.transport.ifindex();
            let local = iface.addrs.first().map(|a| u32::from(a.addr)).unwrap_or(0);
            // The interface's Full adjacencies, ordered for a stable
            // LSA body.
            let mut full: Vec<(u32, u32)> = self
                .neighbors
                .iter()
                .filter(|((a, r), n)| {
                    *a == area
                        && n.ifindex == ifindex
                        && n.established
                        && iface.heard.contains_key(r)
                })
                .map(|((_, r), _)| (*r, iface.heard.get(r).map(|h| h.ip).unwrap_or(0)))
                .collect();
            full.sort_unstable();
            let key = (area, ifindex);
            if full.is_empty() {
                // section 7.4.1: below 2-Way the advertisement MUST be
                // withdrawn. With no Full adjacency left, flush the
                // interface's LSA (MaxAge) when one is active.
                if self.sr_link_active.remove(&key).is_some() {
                    let lsid = opaque_lsa_id(OPAQUE_TYPE_EXT_LINK, link_slot(ifindex));
                    if let Some(prev) = self.sr_prev_seq(router, area, lsid) {
                        let mut lsa = Lsa {
                            header: LsaHeader {
                                ls_age: lr_ospf::lsdb::MAX_AGE_SECS,
                                options: 0x02 | OPTIONS_O_BIT,
                                ls_type: LsaTypeV2::OpaqueAreaLsa as u16,
                                link_state_id: lsid,
                                advertising_router: rid,
                                ls_sequence_number: prev,
                                ls_checksum: 0,
                                length: 0,
                            },
                            body: Vec::new(),
                        };
                        lsa.finalize();
                        lsas.push(lsa);
                        // The sequence record stays: once the MaxAge
                        // instance ages out of the LSDB the floor
                        // would be lost and a fresh 0x80000001
                        // re-origination would be older than what the
                        // neighbours still hold (RFC 2328 section 12.1.2).
                    }
                }
                // Kernel tails for adjacencies that no longer exist
                // are dropped by the diff below.
                continue;
            }
            let mut links: Vec<(lr_ospf::lsa::SrLinkAdvert, Vec<lr_ospf::lsa::SrAdjSidTlv>)> =
                Vec::new();
            for (neigh_rid, neigh_ip) in &full {
                // section 7.4.2: on a broadcast segment the adjacency to the
                // DR rides a transit-shaped TLV (Link ID = the DR's
                // address); every other neighbour is a LAN adjacency.
                let (link_type, link_id) = match iface.network_type {
                    OspfNetworkType::Broadcast => {
                        let is_dr = iface.dr != 0 && iface.dr == *neigh_ip;
                        let dr_addr = if iface.if_state == IfState::Dr {
                            local
                        } else {
                            iface.dr
                        };
                        if is_dr {
                            (lr_ospf::lsa::sr::link_type::TRANSIT, *neigh_ip)
                        } else {
                            (lr_ospf::lsa::sr::link_type::TRANSIT, dr_addr)
                        }
                    }
                    OspfNetworkType::PointToPoint => {
                        (lr_ospf::lsa::sr::link_type::POINT_TO_POINT, *neigh_rid)
                    }
                };
                let adj = lr_ospf::lsa::SrAdjSidTlv {
                    // The configured label is local significance
                    // (SRLB): V/L set, persistent (the config fixes the
                    // value across restarts).
                    flags: lr_ospf::lsa::sr::adj_flags::V
                        | lr_ospf::lsa::sr::adj_flags::L
                        | lr_ospf::lsa::sr::adj_flags::P,
                    mt_id: 0,
                    weight: 0,
                    sid,
                    // LAN shape toward non-DR neighbours on broadcast.
                    neighbor_id: match iface.network_type {
                        OspfNetworkType::Broadcast if iface.dr == 0 || iface.dr != *neigh_ip => {
                            Some(neigh_rid.to_be_bytes())
                        }
                        _ => None,
                    },
                };
                links.push((
                    lr_ospf::lsa::SrLinkAdvert {
                        link_type,
                        link_id: link_id.to_be_bytes(),
                        link_data: local.to_be_bytes(),
                    },
                    vec![adj],
                ));
                installed.insert((area, ifindex, *neigh_rid), sid);
            }
            let lsid = opaque_lsa_id(OPAQUE_TYPE_EXT_LINK, link_slot(ifindex));
            let prev = self.sr_prev_seq(router, area, lsid);
            if let Some(lsa) = originate_sr_link_lsa(rid, &links, link_slot(ifindex), prev) {
                self.sr_seq
                    .insert((area, lsid), lsa.header.ls_sequence_number);
                self.sr_link_active.insert(key, true);
                lsas.push(lsa);
            }
        }
        // Kernel tail diff: install pops for new adjacencies, remove
        // the ones whose adjacency is gone (only with install_kernel -
        // the mirror is opt-in like every kernel write). AF_MPLS is a
        // Linux facility; other platforms keep the tails userspace-side
        // (the LSAs still advertise them).
        let stale: Vec<(u32, u32, u32)> = self
            .sr_link_pops
            .keys()
            .filter(|k| !installed.contains_key(k))
            .copied()
            .collect();
        let changed =
            !stale.is_empty() || installed.keys().any(|k| !self.sr_link_pops.contains_key(k));
        if changed && self.install_kernel_mpls {
            #[cfg(target_os = "linux")]
            match lr_osroute::mpls_route::MplsNetlink::connect() {
                Ok(mut mpls) => {
                    for key in &stale {
                        if let Some(label) = self.sr_link_pops.remove(key) {
                            if let Err(e) = mpls.delete_route(lr_mpls::Label::new_value(label)) {
                                log_error!(Component::Ospf, "lsp: adj pop delete for {label}: {e}");
                            }
                        }
                    }
                    for (key @ (area, ifindex, neigh), label) in &installed {
                        if self.sr_link_pops.contains_key(key) {
                            continue;
                        }
                        let Some(nh) = self
                            .interfaces
                            .iter()
                            .find(|i| i.area == *area && i.transport.ifindex() == *ifindex)
                            .and_then(|i| i.heard.get(neigh))
                            .map(|h| h.ip)
                        else {
                            continue;
                        };
                        let route = lr_osroute::mpls_route::MplsRoute::pop(
                            lr_mpls::Label::new_value(*label),
                            lr_core::addr::IpAddr::V4(nh.to_be_bytes()),
                            *ifindex,
                        );
                        match mpls.add_route(&route) {
                            Ok(()) => {
                                self.sr_link_pops.insert(*key, *label);
                                log_info!(
                                    Component::Ospf,
                                    "lsp: in-label {} -> pop via {} (adjacency {}/{})",
                                    label,
                                    std::net::Ipv4Addr::from(nh),
                                    area_label(*area),
                                    fmt_rid(*neigh)
                                );
                            }
                            Err(e) => {
                                log_error!(Component::Ospf, "lsp: adj pop install for {label}: {e}")
                            }
                        }
                    }
                }
                Err(e) => log_warn!(
                    Component::Ospf,
                    "mpls route table unavailable ({}); adjacency pops disabled",
                    e
                ),
            }
        }
        if lsas.is_empty() {
            return;
        }
        let packet = self_lsu(self.router_id, area, lsas);
        match OspfCodec::v2().encode_vec(&packet) {
            Ok(mut bytes) => {
                finalize_v2_packet(&mut bytes);
                if let Err(e) = router.feed_input(anchor, &bytes) {
                    log_warn!(
                        Component::Daemon,
                        "ospf sr link self-origination feed: {}",
                        e
                    );
                }
            }
            Err(e) => log_error!(Component::Ospf, "ospf sr link LSA encode: {}", e),
        }
        let _ = now_ms;
    }

    /// The sequence floor for one of our SR LSAs: the newest of our
    /// last originated instance and the one the area LSDB holds (a
    /// received-back or pre-restart instance - RFC 2328 section 12.1.2 signed
    /// comparison; a fresh 0x80000001 would be silently older).
    fn sr_prev_seq(&self, router: &DefaultRouter, area: u32, lsid: u32) -> Option<u32> {
        let lsdb_seq = router
            .ospf_area_lsa(area, 10, self.router_id.as_u32(), lsid)
            .map(|l| l.header.ls_sequence_number);
        let own = self.sr_seq.get(&(area, lsid)).copied();
        lsa_sequence_floor(own, lsdb_seq)
    }

    // -----------------------------------------------------------------
    // RFC 3623 graceful restart: helper mode + restarting-recovery
    // -----------------------------------------------------------------

    /// Route polled router events to the log and the event bus.
    /// Grace-LSA events ride their own channel (`drain_ospf_grace_events`,
    /// drained in pump_gr) so the ticker thread's share of `poll_events()`
    /// can never swallow one.
    ///
    /// The OSPF daemon's main loop drains events via `poll_events()`
    /// (here in pump_gr, the packet-receive path and the dead-neighbor
    /// path) and publishes each batch on the daemon's event bus - the
    /// kernel-mirror thread (subscribed to that bus) applies the route
    /// events to the kernel FIB on its own thread, off the router
    /// lock. The ticker is a second publisher for the events its own
    /// `tick()` generates; each drained event is published exactly
    /// once, by whichever thread drained it.
    fn handle_router_events(&mut self, events: Vec<RouterEvent>) {
        crate::publish_and_log(&self.event_bus, events);
    }

    /// One received Grace-LSA (the router already decoded + deduped
    /// it). RFC 3623 section 3.1: on a flush (MaxAge) exit helper mode; on a
    /// fresh instance run the entry checks against the neighbour
    /// session and the configured policy.
    fn on_grace_lsa_event(&mut self, ev: &OspfGraceEvent, now_ms: u64) {
        let area = ev.area;
        let advertising_router = ev.advertising_router;
        // section 3.1 neighbour identity: on broadcast segments the Grace-LSA
        // body's IP interface address identifies the restarting
        // neighbour (its Hellos may not have been heard since); on p2p
        // (and as a fallback) the Advertising Router does.
        let rid = ev
            .interface_addr_v4
            .and_then(|a| {
                let addr = u32::from_be_bytes(a);
                self.interfaces
                    .iter()
                    .find(|i| i.area == area && i.heard.values().any(|h| h.ip == addr))
                    .and_then(|i| {
                        i.heard
                            .iter()
                            .find(|(_, h)| h.ip == addr)
                            .map(|(rid, _)| *rid)
                    })
            })
            .unwrap_or(advertising_router);
        let Some(n) = self.neighbors.get_mut(&(area, rid)) else {
            if !ev.purged {
                log_info!(
                    Component::Ospf,
                    "ospf grace-LSA from {} (area {}): no session, not helping \
                     (RFC 3623 3.1 (1) - neighbour not Full)",
                    fmt_rid(advertising_router),
                    area_label(area)
                );
            }
            return;
        };
        if ev.purged {
            if let Some(exit) = n.helper.on_flush() {
                log_info!(
                    Component::Ospf,
                    "ospf neighbor {} (area {}): helper mode exited - {}",
                    fmt_rid(rid),
                    area_label(area),
                    exit.reason()
                );
                self.after_helper_exit(area, rid, now_ms);
            }
            return;
        }
        let body = GraceLsaBody {
            grace_period: ev.grace_period_secs,
            reason: GraceReason::from_u8(ev.reason),
            ipv4_address: ev.interface_addr_v4,
            ipv6_address: ev.interface_addr_v6,
        };
        let neighbor_full = n.established;
        let check = HelperCheck {
            neighbor_full,
            helper_enabled: self.gr_helper_enabled,
            supported_grace_cap_secs: self.gr_helper_cap,
            self_restarting: self.gr_recovery.contains_key(&area),
            lsa: &body,
            lsa_age_secs: ev.ls_age_secs,
            now_ms,
        };
        let transition = n.helper.on_grace_lsa(check);
        match transition {
            lr_ospf::gr::HelperTransition::Entered { .. } => {
                log_info!(
                    Component::Ospf,
                    "ospf neighbor {} (area {}): helper mode entered (grace {}s, \
                     reason {}) - adjacency and LSAs retained",
                    fmt_rid(rid),
                    area_label(area),
                    ev.grace_period_secs,
                    match ev.reason {
                        1 => "software restart",
                        2 => "software reload/upgrade",
                        3 => "redundant switchover",
                        _ => "unknown",
                    }
                );
            }
            lr_ospf::gr::HelperTransition::Refreshed { .. } => {}
            lr_ospf::gr::HelperTransition::Refused(why) => {
                log_info!(
                    Component::Ospf,
                    "ospf neighbor {} (area {}): not helping - {}",
                    fmt_rid(rid),
                    area_label(area),
                    why.reason()
                );
            }
        }
    }

    /// Re-evaluate a neighbour after its helper relationship ended
    /// (section 3.2): re-run the DR election inputs, re-originate the area's
    /// Router-LSA (the retained adjacency drops unless the neighbour
    /// is really back), and reap the session if it stayed silent
    /// past the dead interval.
    fn after_helper_exit(&mut self, area: u32, rid: u32, now_ms: u64) {
        if let Some(ifindex) = self.neighbors.get(&(area, rid)).map(|n| n.ifindex) {
            if let Some(iface) = self
                .interfaces
                .iter_mut()
                .find(|i| i.transport.ifindex() == ifindex)
            {
                iface.election_dirty = true;
            }
        }
        // Reap a neighbour that is still silent: without the helper
        // retention the dead timer would have removed it already.
        let still_quiet = self
            .interfaces
            .iter()
            .find(|i| {
                i.area == area
                    && self
                        .neighbors
                        .get(&(area, rid))
                        .is_some_and(|n| n.ifindex == i.transport.ifindex())
            })
            .and_then(|i| i.heard.get(&rid))
            .is_some_and(|h| {
                let dead_ms = u64::from(
                    self.interfaces
                        .iter()
                        .find(|i| i.area == area)
                        .map(|i| i.dead_interval)
                        .unwrap_or(40),
                ) * 1_000;
                now_ms.saturating_sub(h.last_ms) > dead_ms
            });
        if still_quiet {
            if let Some(n) = self.neighbors.remove(&(area, rid)) {
                let router_arc = Arc::clone(&self.router);
                let mut router = router_arc.write().unwrap();
                router.close_session(n.handle);
                log_info!(
                    Component::Ospf,
                    "ospf neighbor {} dead (area {}) - session closed",
                    fmt_rid(rid),
                    area_label(area)
                );
                let events = router.poll_events();
                drop(router);
                self.handle_router_events(events);
            }
            if let Some(iface) = self
                .interfaces
                .iter_mut()
                .find(|i| i.area == area && i.heard.contains_key(&rid))
            {
                iface.heard.remove(&rid);
                iface.election_dirty = true;
            }
        }
        self.schedule_reoriginate(area, now_ms);
    }

    /// One pump pass of the graceful-restart machines: the received Grace-LSA
    /// events (section 3.1 helper entry / section 3.2 (1) flush exit), the
    /// section 3.2 (3) topology-change exits for helpers, the section 3.2 (2)
    /// grace timeouts, and the section 2.2 recovery evaluation for the
    /// restarting side.
    fn pump_gr(&mut self, now_ms: u64) {
        // The grace channel first: a flush event must be able to end
        // helper mode before the topology/timeout machinery below
        // re-evaluates the same neighbour.
        {
            let router_arc = Arc::clone(&self.router);
            let mut router = router_arc.write().unwrap();
            let grace_events = router.drain_ospf_grace_events();
            drop(router);
            for ev in &grace_events {
                self.on_grace_lsa_event(ev, now_ms);
            }
        }
        let mut helper_exits: Vec<(u32, u32, lr_ospf::gr::HelperExit)> = Vec::new();
        let mut gr_recovery_done: Option<lr_ospf::gr::RestartOutcome> = None;
        {
            let router_arc = Arc::clone(&self.router);
            let router = router_arc.read().unwrap();

            // section 3.2 (3): topology changes terminate helpers. Per area,
            // the poll-side counterpart of BIRD's LSDB-change walk
            // (area granularity: a p2p lab's area maps 1:1 to a
            // segment; the flooding-allowed refinement of section 3.2 (3)b
            // is future work).
            for area in self.anchors.keys().copied().collect::<Vec<u32>>() {
                let version = router.ospf_area_topology_version(area).unwrap_or(0);
                let known = self.gr_topology.get(&area).copied();
                match known {
                    None => {
                        // First observation after startup - no change yet.
                        self.gr_topology.insert(area, version);
                        continue;
                    }
                    Some(v) if v != version => {
                        self.gr_topology.insert(area, version);
                        for ((n_area, rid), n) in self.neighbors.iter_mut() {
                            if *n_area == area && n.helper.is_active() {
                                if let Some(exit) = n.helper.on_topology_change() {
                                    helper_exits.push((*n_area, *rid, exit));
                                }
                            }
                        }
                    }
                    Some(_) => {}
                }
            }
            // section 3.2 (2): grace-period deadlines.
            for ((area, rid), n) in self.neighbors.iter_mut() {
                if let Some(exit) = n.helper.poll(now_ms) {
                    helper_exits.push((*area, *rid, exit));
                }
            }

            // section 2.2: the restarting side. Feed adjacency observations,
            // verify back-links, poll the outcome.
            if !self.gr_recovery.is_empty() {
                let our_rid = self.router_id.as_u32();
                let areas: Vec<u32> = self.gr_recovery.keys().copied().collect();
                for area in areas {
                    let Some(tracker) = self.gr_recovery.get_mut(&area) else {
                        continue;
                    };
                    // Seed the pre-restart adjacency set once our old
                    // Router-LSA (re-received from a helper through
                    // database exchange) shows up in the LSDB.
                    if let Some(lsa) = router.ospf_area_lsa(area, 1, our_rid, our_rid) {
                        let p2p: Vec<u32> = decode_router_links(&lsa.body)
                            .into_iter()
                            .filter(|l| l.link_type == 1)
                            .map(|l| l.link_id)
                            .collect();
                        tracker.set_pre_restart_adjacencies(p2p);
                    }
                    // section 2.2 (1) yardstick: every listed adjacency Full.
                    let listed: Vec<u32> = tracker.adjacency_ids().collect();
                    for rid in listed {
                        let full = self.neighbors.get(&(area, rid)).map(|n| n.established);
                        tracker.observe_adjacency(rid, full);
                        // section 2.2 (2): back-link verification - a Full
                        // neighbour whose router-LSA no longer links
                        // to us means it never helped (or stopped).
                        if full == Some(true) {
                            if let Some(their) = router.ospf_area_lsa(area, 1, rid, rid) {
                                let links = decode_router_links(&their.body);
                                let back = links
                                    .iter()
                                    .any(|l| l.link_type == 1 && l.link_id == our_rid)
                                    || links.iter().any(|l| l.link_type == 2 && l.link_id != 0);
                                if !back {
                                    tracker.mark_inconsistent();
                                }
                            }
                        }
                    }
                    if let Some(outcome) = tracker.poll(now_ms) {
                        if outcome != lr_ospf::gr::RestartOutcome::AdjacenciesRestablished {
                            gr_recovery_done = Some(outcome);
                        }
                    }
                }
                // Global section 2.2 (1): recovery succeeds when every area's
                // tracker reports all adjacencies back.
                if gr_recovery_done.is_none()
                    && !self.gr_recovery.is_empty()
                    && self.gr_recovery.values_mut().all(|t| {
                        t.poll(now_ms).is_some_and(|o| {
                            o == lr_ospf::gr::RestartOutcome::AdjacenciesRestablished
                        })
                    })
                {
                    gr_recovery_done = Some(lr_ospf::gr::RestartOutcome::AdjacenciesRestablished);
                }
            }
        }
        for (area, rid, exit) in helper_exits {
            log_info!(
                Component::Ospf,
                "ospf neighbor {} (area {}): helper mode exited - {}",
                fmt_rid(rid),
                area_label(area),
                exit.reason()
            );
            self.after_helper_exit(area, rid, now_ms);
        }
        if let Some(outcome) = gr_recovery_done {
            self.exit_gr_recovery(outcome, now_ms);
        }
        self.refresh_gr_status(now_ms);
    }

    /// section 2.3: leave graceful restart (success or failure): flush the
    /// Grace-LSAs this router originated (helpers exit on the MaxAge
    /// instance), re-enable origination and re-originate the
    /// Router-/Network-LSAs from current state.
    fn exit_gr_recovery(&mut self, outcome: lr_ospf::gr::RestartOutcome, now_ms: u64) {
        let areas: Vec<u32> = self.gr_recovery.keys().copied().collect();
        log_info!(
            Component::Ospf,
            "ospf graceful restart recovery ended - {}",
            outcome.reason()
        );
        self.gr_recovery.clear();
        if let Some(state) = self.gr_state_file.as_deref() {
            let _ = std::fs::remove_file(state);
        }
        // section 2.3 (6): flush the Grace-LSAs - the MaxAge instances tell
        // the helpers the restart finished (section 3.2 (1)).
        self.send_grace_lsas(true);
        // section 2.3 (1)/(2): re-originate the Router-/Network-LSAs from
        // current state - via the scheduled path so MinLSArrival
        // (RFC 2328 section 14) paces the instance the exchange just
        // delivered. The sequence floor comes from the retained
        // pre-restart LSAs inside reoriginate_area.
        for area in areas {
            self.schedule_reoriginate(area, now_ms);
        }
        // A topology-observing restart exit refreshes the helper-side
        // snapshot so our own re-origination does not read as a
        // topology change (helpers for other routers on this box).
        {
            let router_arc = Arc::clone(&self.router);
            let router = router_arc.read().unwrap();
            for area in self.anchors.keys() {
                if let Some(v) = router.ospf_area_topology_version(*area) {
                    self.gr_topology.insert(*area, v);
                }
            }
        }
    }

    /// Build and (re)transmit the Grace-LSA of every interface inside
    /// one LS-Update per interface, directly on the transport (the
    /// restarting router speaks before any adjacency exists; section 2.1).
    /// `flush` selects the section 2.3 MaxAge flush form instead of the
    /// shutdown announcement.
    fn send_grace_lsas(&mut self, flush: bool) {
        let period_hint = lr_ospf::gr::clamp_grace_period(self.gr_grace_period);
        let our_rid = self.router_id.as_u32();
        // Clone the auth out of `self` before the `&mut self.interfaces`
        // loop - see `pump_hellos` for the rationale. Crypto auth
        // carries `Arc<Mutex<_>>`, so the clone shares the crypto_seq
        // state across every packet in the loop.
        let mut auth = self.auth.clone();
        // Sequence derivation: strictly newer than every instance this
        // router ever sent - the wallclock base (which grows across
        // restarts) OR the persisted floor + 1, whichever is larger.
        // Each originated LSA advances the floor, so a flush followed
        // by another shutdown (or a restart) can never emit an
        // older/equal instance.
        let mut floor = self.gr_seq_floor;
        for iface in &mut self.interfaces {
            let local = iface.addrs.first().map(|a| u32::from(a.addr)).unwrap_or(0);
            // The flush keeps a valid body (period >= 1, reason <= 3):
            // FRR's grace-LSA extraction rejects a period of 0 or an
            // unknown reason code even for the MaxAge instance
            // (ospf_extract_grace_lsa_fields: "Wrong Grace LSA
            // packet"), and FRR's own purge (`ospf_gr_lsa_originate`
            // with maxage) sends the full TLV set - only the age and
            // sequence differ from the announcement. BIRD and lr
            // ignore the flush body, so the richer shape is safe
            // everywhere.
            let body = GraceLsaBody {
                grace_period: period_hint,
                reason: GraceReason::SoftwareRestart,
                ipv4_address: local.to_be_bytes().into(),
                ipv6_address: None,
            };
            let seq = grace_sequence_base().max(floor.wrapping_add(1));
            floor = seq;
            let Some(lsa) = lr_ospf::lsa::grace::originate_grace_lsa_v2(
                our_rid,
                &body,
                Some(seq.wrapping_sub(1)),
            ) else {
                continue;
            };
            let mut lsa = lsa;
            if flush {
                lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                lsa.finalize();
            }
            let packet = self_lsu(self.router_id, iface.area, vec![lsa]);
            match OspfCodec::v2().encode_vec(&packet) {
                Ok(mut bytes) => {
                    // RFC 2328 section D: apply auth before finalizing the
                    // checksum - the freshly encoded packet has
                    // checksum = 0, so finalize_v2_packet is needed
                    // regardless of whether auth was applied.
                    apply_ospf_auth(&mut auth, &mut bytes);
                    finalize_v2_packet(&mut bytes);
                    if let Err(e) = iface.transport.send_multicast(&bytes) {
                        log_warn!(
                            Component::Daemon,
                            "ospf grace-LSA send {}: {}",
                            iface.name,
                            e
                        );
                    }
                    // RFC 2328 section 13.5 direct flooding: every
                    // bidirectional neighbour on this interface also
                    // gets a unicast copy - the helper election must
                    // not hinge on one multicast surviving a loaded
                    // scheduler (RFC 3623 section 2.1: retransmit until
                    // received).
                    let heard: Vec<u32> = iface
                        .heard
                        .values()
                        .filter(|n| n.bidirectional)
                        .map(|n| n.ip)
                        .collect();
                    for ip in heard {
                        let dst = core::net::Ipv4Addr::from(ip);
                        if let Err(e) = iface.transport.send_unicast(dst, &bytes) {
                            log_warn!(Component::Daemon, "ospf grace-LSA unicast {}: {}", dst, e);
                        }
                    }
                }
                Err(e) => log_error!(Component::Ospf, "ospf grace-LSA encode: {}", e),
            }
        }
        self.gr_seq_floor = floor;
    }

    /// The section 2.1 shutdown flood: send the Grace-LSAs on every
    /// interface, retransmitting a bounded number of times (the
    /// flood path is fire-and-forget; BIRD performs ack-tracked
    /// reliable flooding, we approximate with repeats). Also persists
    /// the grace state file so the restarted process knows to enter
    /// recovery (deadline, grace period) - the non-volatile-storage
    /// note of RFC 3623 section 2.1 / BIRD's ospf.c.
    fn graceful_shutdown_flood(&mut self, recv_buf: &mut [u8], start: &std::time::Instant) {
        let period = lr_ospf::gr::clamp_grace_period(self.gr_grace_period);
        for attempt in 0..GRACE_FLOOD_REPEATS {
            self.send_grace_lsas(false);
            if attempt + 1 < GRACE_FLOOD_REPEATS {
                let next_round =
                    std::time::Instant::now() + Duration::from_millis(GRACE_FLOOD_INTERVAL_MS);
                // Service the protocol while the flood window runs:
                // a peer that just re-originated its Router-LSA (the
                // post-Full refresh) has it on its LS retransmission
                // list for us, and RFC 3623 section 3.1 (2) makes it refuse
                // helper mode until the ACK arrives. Pumping input
                // between rounds sends that ACK, keeps our Hellos
                // flowing so the peer's neighbour state stays Full
                // (section 3.1 (1)), and lets the next round's fresh
                // Grace-LSA instance re-run the helper checks.
                while std::time::Instant::now() < next_round {
                    let now_ms = start.elapsed().as_millis() as u64;
                    self.pump_grace_quiet(recv_buf, now_ms);
                    std::thread::sleep(Duration::from_millis(GRACE_PUMP_SLICE_MS));
                }
            }
        }
        // Persist the grace state AFTER the flood so the sequence
        // floor covers every instance just sent (the deadline runs
        // from the shutdown moment).
        let deadline_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
            + u64::from(period) * 1_000;
        if let Some(state) = &self.gr_state_file {
            let line = format!("{deadline_unix_ms} {period} {}\n", self.gr_seq_floor);
            if let Err(e) = std::fs::write(state, line) {
                log_warn!(Component::Daemon, "ospf grace state write {state}: {e}");
            }
        }
    }

    /// Minimal protocol servicing during the graceful-shutdown flood
    /// window: receive (so in-flight peer LSAs get ACKed by the session
    /// machinery), Hellos (keep the peer's view of us Full, RFC 3623
    /// section 3.1 (1)), outbound. Everything that mutates the pre-restart
    /// topology - re-origination, DR election, adjacency teardown - is
    /// deliberately skipped: section 2.1 wants the router's LSAs frozen while
    /// the Grace-LSAs are announced and acknowledged.
    fn pump_grace_quiet(&mut self, recv_buf: &mut [u8], now_ms: u64) {
        self.pump_inbound(recv_buf, now_ms);
        self.pump_hellos(now_ms);
        self.pump_outbound();
    }

    /// Refresh the runtime-API status snapshot (cheap: a small vec).
    ///
    /// `now_ms` is the main-loop clock the snapshot is taken against.
    /// The "grace until +Xs" line carries the absolute deadline in
    /// seconds since daemon start (the caller-clock view an operator
    /// correlates against the daemon's other `+Xs` log lines); the
    /// per-helper "Xs grace left" line is the *remaining* grace, the
    /// deadline minus `now_ms`. A regression that drops `now_ms` from
    /// the call (the previous shape left `saturating_sub(0)` as a
    /// placeholder) would show the absolute deadline where the
    /// operator expects the remaining seconds - a stuck "60s grace
    /// left" forever, even when only 1 s actually remains.
    fn refresh_gr_status(&self, now_ms: u64) {
        let mut lines = Vec::new();
        if let Some((_, tracker)) = self.gr_recovery.first_key_value() {
            lines.push(format!(
                "ospf graceful restart: recovering (grace until +{}s)",
                tracker.grace_deadline_ms() / 1_000
            ));
        }
        let helpers: Vec<String> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.helper.is_active())
            .map(|((area, rid), n)| {
                format!(
                    "  helper {} (area {}, {}s grace left)",
                    fmt_rid(*rid),
                    area_label(*area),
                    n.helper.grace_deadline_ms().saturating_sub(now_ms) / 1_000
                )
            })
            .collect();
        if !helpers.is_empty() {
            lines.push("ospf graceful restart helpers:".to_string());
            lines.extend(helpers);
        }
        if let Ok(mut s) = self.gr_status.lock() {
            *s = lines;
        }
    }
}

/// Apply OSPFv2 auth (RFC 2328 section D) to an encoded packet in place.
/// `bytes` is the OSPF packet body (header + payload) the codec
/// produced; for crypto auth the trailer is appended to the buffer
/// and the OSPF length field at offset 2..4 stays at the body length
/// (RFC 5709 section 3 - the trailer is *not* counted in the OSPF length).
///
/// Callers inside a `&mut self` borrow (the `for iface in &mut
/// self.interfaces` loops in `pump_hellos` / `send_grace_lsas`) pass
/// `&mut auth` so the crypto path can advance the `crypto_seq`
/// (RFC 2328 section D.3.2: "a non-decreasing sequence number"). The
/// `Arc<Mutex<_>>` keeps the seq monotonic across every send site
/// that shares the same daemon's auth state.
///
/// Returns `true` when the caller should re-run [`finalize_v2_packet`]
/// (auth was applied, checksum was zeroed and possibly the trailer
/// appended), `false` when the packet is unchanged (NullAuth - the
/// existing checksum stands). Returns `false` on a truncated header.
fn apply_ospf_auth(auth: &mut OspfAuthState, bytes: &mut Vec<u8>) -> bool {
    match auth {
        OspfAuthState::None => false, // NullAuth: nothing to do, existing checksum stands
        OspfAuthState::Simple(simple) => {
            if bytes.len() < lr_ospf::packet::OspfHeader::LEN {
                return false;
            }
            // Zero the checksum first - the au_type change invalidates
            // it, and finalize_v2_packet computes the new value from
            // the (zero-checksum) bytes.
            bytes[12..14].copy_from_slice(&0u16.to_be_bytes());
            // au_type = 1 (SimplePassword) at offset 14..16, big-endian.
            bytes[14..16].copy_from_slice(&1u16.to_be_bytes());
            // auth_data field (offset 16..24) carries the password.
            bytes[16..24].copy_from_slice(&simple.password);
            true
        }
        OspfAuthState::Crypto(arc) => {
            if bytes.len() < lr_ospf::packet::OspfHeader::LEN {
                return false;
            }
            let mut ca = arc.lock().unwrap();
            // RFC 2328 section D.4.3(5): the crypto_seq is set to a
            // "non-decreasing" value - advance it on every packet so
            // a replay of an earlier transmission stays behind the
            // newest one the receiver accepted (RFC 2328 section D.5.3(2)
            // discards strictly-lower sequences).
            ca.advance_seq();
            // Rebuild the header with au_type = 2 and the RFC 2328
            // section D.3 (Figure 18) auth_data field
            // `0(2) | key_id | auth_data_len | crypto_seq(4)` - the
            // reserved zero octets lead, the Key ID sits at byte 2 of
            // the field, which is where FRR, BIRD and Wireshark read
            // it. RFC 2328 section D.4.3(2) sets the checksum field to 0 -
            // "The checksum field in the standard OSPF header is not
            // calculated, but is instead set to 0" - and the MAC
            // input matches the packet AS TRANSMITTED (RFC 5709
            // section 3.3): a zero checksum, the auth fields in place,
            // header + body, and the trailer appended after (not
            // counted in the OSPF length field).
            let l = ca.algorithm.digest_len();
            let mut header_bytes: Vec<u8> = bytes[..lr_ospf::packet::OspfHeader::LEN].to_vec();
            header_bytes[12..14].copy_from_slice(&0u16.to_be_bytes());
            // au_type = 2 (Crypto) at offset 14..16, big-endian.
            header_bytes[14..16].copy_from_slice(&2u16.to_be_bytes());
            // RFC 2328 section D.3, Figure 18: the auth_data field (offset
            // 16..24) carries the reserved zeros, then the Key ID,
            // the Auth Data Len (the digest length) and the Crypto
            // Sequence Number.
            header_bytes[16..18].copy_from_slice(&[0u8, 0u8]);
            header_bytes[18] = ca.key_id;
            header_bytes[19] = l as u8;
            header_bytes[20..24].copy_from_slice(&ca.crypto_seq.to_be_bytes());
            // The checksum stays 0 on the wire - the FRR and BIRD
            // form: FRR's `ospf_fill_header` writes checksum 0 for
            // crypto packets, BIRD's `ospf_pkt_finalize2` leaves the
            // field zeroed for `OSPF_AUTH_CRYPT`, and both skip the
            // checksum verification on receive for AuType 2. A
            // previously finalized checksum in `bytes` is discarded
            // with the rebuild above.
            let (header_finalized, body_finalized) = (
                header_bytes.as_slice(),
                &bytes[lr_ospf::packet::OspfHeader::LEN..],
            );
            // The trailer RFC 5709 section 3.3 (4) appends is the digest
            // alone - the Key ID, Auth Data Len and Crypto Seq live
            // in the header field set above.
            let trailer = ca.sign_trailer(header_finalized, body_finalized);
            // Reassemble: zero-checksum header + body + trailer. The
            // `body_finalized` slice is the same body the codec
            // produced; only the header changed.
            let mut out = header_finalized.to_vec();
            out.extend_from_slice(body_finalized);
            out.extend_from_slice(&trailer);
            *bytes = out;
            true
        }
    }
}

/// Verify OSPFv2 auth (RFC 2328 section D.1) on a received packet and
/// return the authenticated OSPF packet - the exact bytes the session
/// codec must decode. Free function counterpart of the send-side
/// [`apply_ospf_auth`] - kept split out for symmetry with the send
/// path.
///
/// Returns `None` when the packet's auth does not match the configured
/// strategy: the au_type (a packet declaring any authentication type
/// the interface did not configure is a section D.5 mismatch - under NullAuth
/// an AuType-2 declaration is rejected here, not merely exempted from
/// the checksum gate), the password, the key id, the digest length or
/// the digest differ, or the anti-replay `crypto_seq` is less than the
/// last-seen value (RFC 2328 section D.5.3(2)).
///
/// For NullAuth and SimplePassword the whole input is the packet.
/// For crypto auth (AuType 2) the RFC 5709 section 3.3 (4) trailer - the bare
/// digest the header's Auth Data Len names - is verified and then
/// removed from the returned slice: the OSPF length field counts only
/// header + body, so the session's streaming decoder would otherwise
/// read the trailer's leading bytes as the next frame's header - the
/// decoder waits for a frame that never comes and the adjacency stops
/// processing packets permanently. Stripping here is the receive-side
/// counterpart of the send path appending the trailer in
/// `apply_ospf_auth`.
fn authenticated_ospf_packet<'a>(
    auth: &mut OspfAuthState,
    bytes: &'a [u8],
    src: Ipv4Addr,
) -> Option<&'a [u8]> {
    match auth {
        OspfAuthState::None => {
            // RFC 2328 section D.5: the packet's Autype "matches the setting
            // of Autype for the receiving OSPF interface". A NullAuth
            // interface accepts AuType 0 - a packet declaring any
            // other authentication type is a mismatch and is discarded
            // (BIRD's `ospf_pkt_checkauth2` holds the same gate before
            // its strategy switch). Without the check, a packet
            // declaring AuType 2 slipped through NullAuth AND the
            // checksum gate's crypto exemption with zero integrity
            // verification - the one path into the LSDB with no
            // checksum and no digest.
            if bytes.len() < lr_ospf::packet::OspfHeader::LEN {
                return None;
            }
            let au_type = u16::from_be_bytes([bytes[14], bytes[15]]);
            (au_type == lr_ospf::auth::AuType::Null as u16).then_some(bytes)
        }
        OspfAuthState::Simple(simple) => {
            if bytes.len() < lr_ospf::packet::OspfHeader::LEN {
                return None;
            }
            let au_type = u16::from_be_bytes([bytes[14], bytes[15]]);
            if au_type != lr_ospf::auth::AuType::SimplePassword as u16 {
                return None;
            }
            (bytes[16..24] == simple.password).then_some(bytes)
        }
        OspfAuthState::Crypto(arc) => {
            if bytes.len() < lr_ospf::packet::OspfHeader::LEN {
                return None;
            }
            let au_type = u16::from_be_bytes([bytes[14], bytes[15]]);
            if au_type != lr_ospf::auth::AuType::Md5 as u16 {
                return None;
            }
            // The Key ID + Auth Data Len + Crypto Seq live in the
            // header's auth_data field (RFC 2328 section D.3, Figure 18:
            // `0(2) | Key ID | Auth Data Len | Crypto Seq(4)`). Auth
            // Data Len is the *digest length only*, and the RFC 5709
            // section 3.3 (4) trailer appended after the OSPF body is the
            // digest alone - that length, not a header copy.
            let auth_data_len = bytes[19] as usize;
            let ospf_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
            // The OSPF length field at offset 2..4 counts header +
            // body only (RFC 5709 section 3 - the trailer is *not* counted),
            // so the packet bytes are header + body + trailer and the
            // split lands where the length field says the packet
            // ends. A trailer that does not fit the datagram is a
            // hard reject (the FRR `plen + auth_data_len > len`
            // gate).
            if ospf_len < lr_ospf::packet::OspfHeader::LEN || bytes.len() < ospf_len + auth_data_len
            {
                return None;
            }
            let (packet, trailer) = bytes.split_at(ospf_len);
            let mut ca = arc.lock().unwrap();
            // RFC 2328 section D.5.3(2): the anti-replay record is per
            // sending neighbor, so the packet's IPv4 source keys the
            // recorded sequence number.
            ca.verify_from(packet, &trailer[..auth_data_len], src.octets())
                .then_some(packet)
        }
    }
}

/// Build the OSPFv2 auth state from the daemon config. Returns
/// `OspfAuthState::None` for `null` (the default),
/// `OspfAuthState::Simple` for `simple`, and
/// `OspfAuthState::Crypto` for `crypto`. The config is validated at
/// parse time and at finalize time, so this function only has to
/// map the typed fields.
fn build_ospf_auth(cfg: &DaemonConfig) -> OspfAuthState {
    match cfg.ospf_auth.effective_type() {
        "simple" => {
            let password = cfg.ospf_auth.password.as_deref().unwrap_or("");
            OspfAuthState::Simple(lr_ospf::auth::SimplePassword::new(password.as_bytes()))
        }
        "crypto" => {
            // finalize_ospf() already verified key_id and key are
            // present; the algorithm string was validated at parse
            // time. Map the algorithm string onto the typed enum
            // (defaulting to HMAC-SHA-256 per RFC 5709 section 2.2).
            let key_id = cfg.ospf_auth.key_id.unwrap_or(1);
            let key = cfg
                .ospf_auth
                .key
                .as_deref()
                .unwrap_or("")
                .as_bytes()
                .to_vec();
            let mut ca = lr_ospf::auth::CryptoAuth::new(key_id, key);
            // The parser already rejected unknown values; the only
            // override is SHA-1 (the CryptoAuth::new default is
            // HMAC-SHA-256 per RFC 5709 section 2.2).
            if cfg.ospf_auth.effective_algorithm() == "hmac-sha1" {
                ca = ca.with_sha1();
            }
            OspfAuthState::Crypto(Arc::new(Mutex::new(ca)))
        }
        _ => OspfAuthState::None, // "null" or any unknown value falls back to NullAuth
    }
}

/// A self-originated LS-Update carrying `lsas` (RFC 2328 section A.3.5).
fn self_lsu(rid: RouterId, area: u32, lsas: Vec<Lsa>) -> OspfPacket {
    OspfPacket {
        header: OspfHeader {
            version: 2,
            kind: OspfPacketType::LinkStateUpdate as u8,
            length: 0,
            router_id: rid.as_u32(),
            area_id: area,
            checksum: 0,
            au_type_or_instance: 0,
            auth_data: 0,
        },
        body: OspfBody::LsUpdate(LsUpdateBody {
            lsa_count: lsas.len() as u32,
            lsas,
        }),
    }
}

/// Strip the IPv4 header of a raw-socket datagram, verifying that it
/// carries OSPF (protocol 89). Returns the OSPF packet bytes.
fn strip_ipv4_header(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.len() < 20 {
        return None;
    }
    if bytes[0] >> 4 != 4 {
        return None; // not IPv4
    }
    let ihl = (bytes[0] & 0x0f) as usize * 4;
    if ihl < 20 || bytes.len() < ihl {
        return None;
    }
    if bytes[9] != 89 {
        return None; // not OSPF
    }
    Some(&bytes[ihl..])
}

/// The sending router's id at offset 4..8 of an OSPFv2 packet, or 0
/// when the payload is too short to carry one. The receive paths use
/// this for their log lines: a truncated datagram (the IP header only
/// guarantees 20 bytes) must never index past the buffer while
/// reporting the drop.
fn ospf_router_id(bytes: &[u8]) -> u32 {
    if bytes.len() < 8 {
        return 0;
    }
    u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
}

/// Extract `(router-id, area, length)` from a raw OSPFv2 datagram
/// without a full decode. Returns `None` for short or non-v2 packets.
fn demux_header(bytes: &[u8]) -> Option<(u32, u32, u16)> {
    if bytes.len() < OspfHeader::LEN {
        return None;
    }
    if bytes[0] != 2 {
        return None;
    }
    let len = u16::from_be_bytes([bytes[2], bytes[3]]);
    if (len as usize) < OspfHeader::LEN || (len as usize) > bytes.len() {
        return None;
    }
    let rid = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let area = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    Some((rid, area, len))
}

/// One Hello packet's wire-level knobs (RFC 2328 section A.3.2) - grouped so
/// the builder stays readable.
struct HelloWire {
    network_mask: u32,
    hello_interval: u16,
    /// The area-derived Options byte (E-bit / N-bit - RFC 2328 section 10.5,
    /// RFC 3101 section 2.1). Normal areas set the E-bit, stub areas set
    /// neither, NSSA areas the N-bit only.
    options: u8,
    dead_interval: u32,
    priority: u8,
    /// The elected DR/BDR by IP interface address (0.0.0.0 = none).
    dr: u32,
    bdr: u32,
}

/// Encode one Hello packet (RFC 2328 section A.3.2).
fn build_hello(
    rid: RouterId,
    area: u32,
    wire: &HelloWire,
    neighbors: Vec<u32>,
) -> Result<Vec<u8>, EncodeError> {
    let packet = OspfPacket {
        header: OspfHeader {
            version: 2,
            kind: OspfPacketType::Hello as u8,
            length: 0,
            router_id: rid.as_u32(),
            area_id: area,
            checksum: 0,
            au_type_or_instance: 0,
            auth_data: 0,
        },
        body: OspfBody::Hello(HelloBody {
            network_mask: wire.network_mask,
            hello_interval: wire.hello_interval,
            options: u32::from(wire.options),
            priority: wire.priority,
            dead_interval: wire.dead_interval,
            dr: wire.dr,
            bdr: wire.bdr,
            neighbors,
        }),
    };
    OspfCodec::v2().encode_vec(&packet)
}

/// Decode a received OSPFv2 Hello body (section A.3.2) for the neighbor
/// table. Returns `None` for short, non-v2 or non-Hello packets.
fn parse_hello_body(bytes: &[u8]) -> Option<HelloBody> {
    match OspfCodec::v2().decode_slice(bytes).ok()?? {
        OspfPacket {
            body: OspfBody::Hello(body),
            ..
        } => Some(body),
        _ => None,
    }
}

fn fmt_rid(rid: u32) -> String {
    RouterId::from_u32(rid).to_string()
}

/// The stable Opaque ID slot of an interface's Extended Link Opaque
/// LSA (RFC 7684 section 3: the Opaque ID disambiguates a router's LSAs).
/// The kernel ifindex is unique per interface and well inside the
/// 24-bit Opaque ID space; masking keeps a pathological index from
/// folding into the Opaque Type byte.
fn link_slot(ifindex: u32) -> u32 {
    ifindex & 0x00ff_ffff
}

/// Name a packet type byte for the debug trace (RFC 2328 section A.3 Table 3
/// names). Unknown values render as "type N". Whether a datagram from a router
/// with no session may establish one: RFC 2328 section 8.2 - the Hello Protocol
/// (section 10.5) introduces neighbors; every other packet type is
/// sent/received on adjacencies and "Packets not matching any active neighbor
/// are discarded". The receiving interface's `heard` map is that neighbor
/// table, so a non-Hello datagram - or a Hello whose body never parsed - never
/// opens a session. A session without a `heard` entry would never be reaped by
/// the dead timer (it scans `heard`), so a forged datagram would otherwise grow
/// the neighbor table without bound.
pub(crate) fn datagram_may_open_session(kind: u8, heard: bool) -> bool {
    kind == OspfPacketType::Hello as u8 && heard
}

pub(crate) fn packet_kind_name(kind: u8) -> String {
    match kind {
        1 => "Hello".into(),
        2 => "Database Description".into(),
        3 => "Link State Request".into(),
        4 => "Link State Update".into(),
        5 => "Link State Acknowledgment".into(),
        other => format!("type {other}"),
    }
}

#[cfg(test)]
#[path = "daemon_ospf_tests.rs"]
mod tests;
