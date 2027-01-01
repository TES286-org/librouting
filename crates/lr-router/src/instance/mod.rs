//! High-level router instance. Ties sessions + Adj-RIBs + Loc-RIB + policy.
//!
//! # Data-plane pipeline
//!
//! ```text
//!              feed_input(session, bytes)
//!                        |
//!                        v
//!              +------------------+
//!              | protocol FSM     |  (BgpPeer / OspfSession / BabelSession)
//!              +--------+---------+
//!                       | InstallRoute / WithdrawRoute actions
//!                       v
//!   +----------- import pipeline -----------+
//!   | 1. SafetyNet  (AS-loop, martian, ...) |
//!   | 2. Import hooks (HookChain)           |
//!   | 3. Adj-RIB-In                         |
//!   | 4. Decision: BestPath / RouteSelector |
//!   | 5. Loc-RIB + RouterEvent              |
//!   +---------------+-----------------------+
//!                   | best route changed
//!                   v
//!   +----------- export pipeline -----------+
//!   | 1. iBGP split-horizon / RR / OTC      |
//!   | 2. Export hooks (HookChain)           |
//!   | 3. egress rules (AS prepend, ...)     |
//!   | 4. Adj-RIB-Out -> outbound bytes      |
//!   +---------------------------------------+
//! ```
//!
//! The router is poll-driven: the embedder pushes bytes in, pumps the clock
//! via [`RouterInstance::tick`], drains bytes per session via
//! [`RouterInstance::drain_output`] and consumes events via
//! [`RouterInstance::poll_events`]. It never owns sockets.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashSet};

use crate::connection::{Connection, MemoryConn};
use crate::event::{OspfGraceEvent, RouterEvent};
use crate::session::{
    OspfAreaType, SessionConfig, SessionEndpoints, SessionErrorKind, SessionHandle, SessionKind,
    SessionStats, SessionSummary,
};

use lr_core::addr::{Asn, IpAddr, Prefix, RouterId};

use lr_core::codec::Decoder;
use lr_core::fsm::{StateMachine, TimerId};
use lr_core::nlri::NlriFamily;
use lr_core::rib::{Protocol, Route, RouteKey, RouteOrigin};
use lr_core::time::Instant;
use lr_core::timer::TimerQueue;

use lr_bgp::best_path::{BestPath, BestPathConfig};
use lr_bgp::error::{BgpCeaseSubcode, BgpErrorCode};
use lr_bgp::path::{AttrType, Community, PathAttrFlags, PathAttribute, PathAttributes};
use lr_bgp::{BgpAction, BgpEvent, BgpPeer, BgpState, PeerConfig as BgpPeerConfig};
use lr_ospf::abr::{flush_summary_lsa, originate_v3_inter_area_prefix_lsa, SummaryDestination};
use lr_ospf::external::{
    external_routes_excluding_self, flush_external_lsa, originate_external_lsa,
    originate_summary_asbr_lsa, ExternalDestination, ExternalMetricType,
};
use lr_ospf::lsa::v3::{
    originate_v3_as_external_lsa, originate_v3_inter_area_router_lsa, originate_v3_nssa_lsa,
    V3ExternalDestination,
};
use lr_ospf::lsa::{prefix_len_to_mask, Lsa, LsaTypeV2};
use lr_ospf::lsdb::Lsdb;
use lr_ospf::neighbor::{NeighborEvent, NeighborState};
use lr_ospf::nssa::{
    flush_nssa_lsa, is_elected_translator_with_reachability, nssa_routes_excluding_self,
    originate_nssa_default_lsa, originate_nssa_lsa, NssaCalcOpts, NssaDefault, N_P_BIT,
};
use lr_ospf::spf;
use lr_policy::hooks::{HookChain, HookVerdict};
use lr_policy::safety::{SafetyNet, SafetyViolation};
use lr_rib::selection::RouteSelector;
use lr_rib::{AdjRibIn, AdjRibOut, LocRib, RibMux};

mod babel;
mod inspect;
mod ospf;
mod ospf_ops;

pub use inspect::{BabelNeighborInfo, BabelRouteInfo, OspfNeighborInfo};

/// OSPF LSDB -> BGP-LS projection (RFC 7752 section 3 + RFC 9514 section 6
/// follow-up): pure function on the area LSDB that emits the BGP-LS NLRI a
/// controller needs to rebuild the IGP graph. Layer 2 of issue #60.
pub mod lsdb_to_bgpls;

/// BGP peer sessions -> BGP-LS Egress Peer Engineering Link NLRI
/// projection (RFC 9086 section 3 + section 5). The peer of `lsdb_to_bgpls` for
/// the daemon's BGP peer sessions: a pure function on a snapshot of
/// the session table that produces the BGP-LS Link NLRI set an
/// EPE-aware controller learns to steer traffic to the daemon's BGP
/// peer sessions. Issue #60 follow-up.
pub mod epe;

use babel::*;
use ospf::*;

/// The router trait - embedders can plug a mock implementation.
pub trait RouterInstance {
    fn add_session(&mut self, cfg: SessionConfig) -> Result<SessionHandle, String>;
    fn remove_session(&mut self, h: SessionHandle) -> Result<(), String>;
    /// Begin protocol operation on a session (BGP: ManualStart +
    /// TransportOpen). Call once the transport is connected.
    fn start_session(&mut self, h: SessionHandle) -> Result<(), String>;
    /// Report the BFD liveness for a BGP session
    /// (draft-ietf-idr-bgp-bfd-strict-mode-19 section 4). `None` means BFD is
    /// not configured for the session. Seeding the state before
    /// [`Self::start_session`] lets the OPEN-time strict-mode gate see
    /// it; later calls drive the FSM's `Bfd` events. A Down transition
    /// on a session with BFD configured queues Cease / BFD Down (6/10)
    /// and tears the session down. The default no-op keeps embedders
    /// without BFD source-compatible.
    fn set_bfd_state(&mut self, _h: SessionHandle, _state: Option<lr_bgp::BfdState>) {}
    /// Record the transport's remote address for a BGP session - the
    /// ground truth behind [`SessionConfig::peer_address`]'s configured
    /// expectation, learned from the connected socket itself. Call once
    /// the transport is connected, before [`Self::start_session`]:
    /// the value feeds the BMP per-peer header's Peer Address (RFC
    /// 7854 section 3.3) and the best-path comparator's step-8 peer-source
    /// stamping (lr's tiebreak past the RFC 4271 section 9.1.2.2 (a)-(g)
    /// list) - including sessions whose
    /// configured peer address is unknown (an accept-any listener, a
    /// hostname remote resolved at dial time). The default no-op
    /// keeps embedders without transport metadata source-compatible.
    fn set_session_peer_address(
        &mut self,
        _h: SessionHandle,
        _addr: Option<lr_core::addr::IpAddr>,
    ) {
    }
    /// Record the transport endpoints of a BGP session's TCP
    /// connection - the local address and both port numbers a BMP
    /// Peer Up message carries (RFC 7854 section 4.10). Call once
    /// the transport is connected, before [`Self::start_session`],
    /// from the same socket the session rides. `None` clears a
    /// previous record (the transport went away); a session that
    /// never gets a record still reports Peer Up, with the zero
    /// address and port pair the RFC assigns to a session without a
    /// transport. The default no-op keeps embedders without endpoint
    /// metadata source-compatible.
    fn set_session_endpoints(&mut self, _h: SessionHandle, _endpoints: Option<SessionEndpoints>) {}
    fn feed_input(&mut self, h: SessionHandle, bytes: &[u8]) -> Result<(), String>;
    /// Feed one received datagram together with the transport's clocks:
    /// `now_ms` - wall-clock milliseconds since the transport started,
    /// the liveness/expiry reference (RFC 8966 section 3.2.5) - and `now_us` -
    /// the 32-bit microsecond BABEL-RTT timestamp reference (RFC 8966
    /// section A.2.4). Both must be drawn from the same clock the outgoing
    /// Hello/IHU timestamps use. Defaults to zeroing both for
    /// implementors without fine-grained clocks; only the Babel runtime
    /// consumes the extra precision.
    fn feed_input_at(
        &mut self,
        h: SessionHandle,
        bytes: &[u8],
        now_ms: u64,
        now_us: u32,
    ) -> Result<(), String> {
        let _ = (now_ms, now_us);
        self.feed_input(h, bytes)
    }
    fn drain_output(&mut self, h: SessionHandle) -> Vec<u8>;
    fn tick(&mut self, now: Instant);
    /// Request that an established peer resend its Adj-RIB-Out for `family`.
    /// Returns `false` if RFC 2918 was not negotiated for that session.
    fn request_route_refresh(&mut self, h: SessionHandle, family: NlriFamily) -> bool;
    /// Set the per-prefix RFC 4271 MRAI interval for a BGP session.
    fn set_mrai(&mut self, h: SessionHandle, interval_ms: u64) -> Result<(), String>;
    fn poll_events(&mut self) -> Vec<RouterEvent>;
    /// Push events back to the *front* of the pending queue, keeping
    /// their relative order. Used by embedders whose poll buffer fills
    /// mid-batch (the FFI event-poll shape): poll + serialize + requeue
    /// is one logical drain, so no event is lost. The default no-op
    /// keeps mock implementations source-compatible.
    fn requeue_events(&mut self, _events: Vec<RouterEvent>) {}
    /// The Loc-RIB best-path snapshot, owned. The multi-threaded RIB
    /// keeps the Loc-RIB behind per-family shard locks,
    /// so a snapshot cannot borrow from the router's borrowed
    /// interior - the routes are cloned out under each family's read
    /// lock, in `NlriFamily` order.
    fn rib_snapshot(&self) -> Vec<Route>;

    /// Current BGP FSM state name of a session ("Idle", "Connect", ...,
    /// "Established"), or `None` for non-BGP / unknown sessions.
    /// Embedders use it to notice a transport the router closed while
    /// the TCP connection is still alive - the RFC 4271 section 6.8 collision
    /// loser: the Cease NOTIFICATION was queued and must be flushed,
    /// then the socket goes away.
    fn session_peer_state(&self, _h: SessionHandle) -> Option<&'static str> {
        None
    }

    /// Remaining milliseconds of the max-prefix `Restart` cooldown for a
    /// session, or `None` when no cooldown is in effect (the session never
    /// tripped `Restart`, or the configured cooldown has elapsed). The
    /// daemon's outbound connector reads this before dialing so a peer that
    /// exceeded its prefix limit cannot re-establish until the configured
    /// cooldown elapses (FRR `bgp maximum-prefix restart <secs>`, BIRD
    /// `restart time`). Driven by the router clock advanced in [`tick`].
    fn session_restart_cooldown_remaining(&self, _h: SessionHandle) -> Option<u64> {
        None
    }

    /// Consume the section 6.8 collision-loss latch of a session: `true` when
    /// the session lost an RFC 4271 section 6.8 collision - its own resolver
    /// closed it, or a Cease / Connection Collision Resolution
    /// NOTIFICATION (RFC 4486 subcode 7) arrived - since the latch was
    /// last consumed (or the session last started). Embedders use it to
    /// back the connector off instead of redialing into a peer that
    /// already holds a live session (BIRD parity: the collision loser
    /// waits out its ConnectRetry, it does not hammer).
    fn take_collision_lost(&mut self, _h: SessionHandle) -> bool {
        false
    }

    /// Whether the session's CURRENT transport incarnation ever reached
    /// Established. Used by embedders to reset reconnect backoff only
    /// after a genuinely working session (a handshake that died at
    /// OpenConfirm must keep the exponential backoff growing).
    fn session_was_established(&self, _h: SessionHandle) -> bool {
        false
    }

    /// Whether the BGP FSM's last close of this session was a BFD-down
    /// teardown (the `bfd_down_teardown` latch of
    /// draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.7.2: set when the FSM
    /// queues Cease / BFD Down, cleared by the next `start_session`).
    /// The FSM reaches Idle on every deliberate close and an embedder
    /// that only observes "Idle" cannot tell a BFD-driven teardown
    /// from a hold-time expiry; this accessor names it, so the
    /// operator-facing close reason keeps the fast-fail contract
    /// visible. The default `false` keeps embedders without BFD
    /// source-compatible.
    fn session_bfd_down_teardown(&self, _h: SessionHandle) -> bool {
        false
    }

    /// Every path of every prefix (the RFC 7911 Add-Path view of the
    /// Loc-RIB), owned. Defaults to the best-path snapshot for
    /// implementors without path multiplicity.
    fn rib_paths_snapshot(&self) -> Vec<Route> {
        self.rib_snapshot()
    }

    /// The feasible routes learned over every Babel session except
    /// `exclude` (per-session split horizon - the re-advertisement set
    /// RFC 8966 section 3.7.1 requires a multi-interface speaker to offer on
    /// its other interfaces). Duplicates across sessions collapse to
    /// the lowest metric per (destination, source, router-id) claim.
    /// Defaults to empty for implementors without a Babel runtime.
    fn babel_reachable(&self, _exclude: SessionHandle) -> Vec<lr_babel::BabelRoute> {
        Vec::new()
    }

    /// Drop every route learned over the Babel session `h` and apply the
    /// withdrawal delta to Loc-RIB - the `check link` response when an
    /// interface goes operationally down (BIRD `check link yes`,
    /// RFC 8966 section A.2). Defaults to a no-op for implementors without a
    /// Babel runtime.
    fn babel_flush_session(&mut self, _h: SessionHandle) {}

    /// The smoothed RTT measured toward the peer of Babel session `h`
    /// (BABEL-RTT, RFC 8966 section A.2.4), when a fresh sample exists.
    /// Defaults to `None` for implementors without a Babel runtime.
    fn babel_rtt_us(&self, _h: SessionHandle, _now_ms: u64) -> Option<u32> {
        None
    }

    /// The BABEL-RTT pair the next IHU toward the session's peer should
    /// echo - `(peer Hello timestamp, our receive time)`, valid only
    /// while the Hello is fresh (RFC 8966 section A.2.4; babeld's 1 s echo
    /// window). Defaults to `None` for implementors without a Babel
    /// runtime.
    fn babel_rtt_echo(&self, _h: SessionHandle, _now_ms: u64) -> Option<(u32, u32)> {
        None
    }

    /// One Babel expiry sweep (RFC 8966 section 3.2.5): expire routes whose
    /// re-announcement hold time lapsed and retract everything a dead
    /// neighbour taught us, applying the Loc-RIB deltas. The transport
    /// should call this about once a second. Default: no-op for
    /// implementors without a Babel runtime.
    fn babel_gc(&mut self, _now_ms: u64) {}

    /// Pin the Babel router-id this node announces on session `h` (RFC 8966
    /// section 3.3). Updates that echo it back - a peer re-advertising our own
    /// claims - are then ignored, exactly like BIRD's `babel_handle_update`
    /// self-router-id guard. Default: no-op for implementors without a Babel
    /// runtime.
    fn set_babel_own_router_id(&mut self, _h: SessionHandle, _id: [u8; 8]) {}

    /// Configure the reception-side link-cost parameters of Babel
    /// session `h`: the RTT penalty bounds and maximum (RFC 8966
    /// section A.2.4) applied on top of the txcost learned from the peer's
    /// IHU when an Update's advertised metric is folded into the local
    /// route metric, and the interface's nominal receive cost C
    /// (RFC 8966 section A.2.1 - babeld's `ifp->cost`, BIRD's `cf->rxcost`) -
    /// the rxcost the session's neighbours report while their Hello
    /// history passes the k-out-of-j selection. `rtt_cost` 0
    /// (babeld's default) keeps the RTT feature off; the nominal cost
    /// defaults to 96 (the wired default - a wireless interface passes
    /// 256). Default: no-op for implementors without a Babel runtime.
    fn set_babel_link_cost_params(
        &mut self,
        _h: SessionHandle,
        _rtt_min_us: u32,
        _rtt_max_us: u32,
        _rtt_cost: u16,
        _nominal_rxcost: u16,
    ) {
    }

    /// Tell the Babel runtime every address bound for Babel on session
    /// `h`'s interface. An IHU whose destination address is not among
    /// them is not for this node and is ignored (RFC 8966 section 4.6.6) -
    /// babeld's `interface_ll_address` gate. Without the call the
    /// runtime keeps an empty set and accepts every IHU, preserving
    /// the direct-embedding behaviour. Default: no-op for implementors
    /// without a Babel runtime.
    fn set_babel_local_addresses(&mut self, _h: SessionHandle, _locals: &[lr_core::addr::IpAddr]) {}

    /// Tell the Babel runtime the address the peer's datagrams come
    /// from. RFC 8966 section 3.5.3: an Update with no preceding NextHop TLV
    /// resolves its next hop to the *sender* - BIRD relies on this and
    /// omits the v6 NextHop TLV for its own announcements. The runtime
    /// is constructed with the local bind address, so the transport
    /// MUST call this per datagram or v6 routes fall back to our own
    /// address as the next hop. Default: no-op for implementors without
    /// a Babel runtime.
    fn babel_note_peer(&mut self, _h: SessionHandle, _peer: lr_core::addr::IpAddr) {}

    /// The current next-hop addresses the Babel peer of session `h`
    /// advertises in its Update streams - `(AE 1 v4, AE 2/3 v6)` as
    /// learned from the NextHop TLVs (RFC 8966 section 4.6.4), plus the
    /// implicit peer-address fallbacks once a datagram has been seen.
    ///
    /// The egress interface for every route learned on the session is
    /// the session's own interface (babeld installs kernel routes with
    /// `neigh->ifp`; BIRD resolves through the neighbour's iface) -
    /// *not* whatever interface the kernel's own next-hop resolution
    /// prefers. Embedders that mirror the Loc-RIB into the kernel FIB
    /// use these addresses to pin the egress interface per next hop,
    /// especially for v4-in-v6 transport where the v4 next hop is not
    /// on-link anywhere and longest-prefix resolution can land the
    /// route on an unrelated adapter (the rc.4 Windows production
    /// defect). Default: `None` for implementors without a Babel
    /// runtime.
    fn babel_egress_nexthops(
        &self,
        _h: SessionHandle,
    ) -> Option<(Option<lr_core::addr::IpAddr>, Option<lr_core::addr::IpAddr>)> {
        None
    }

    /// Withdraw every Loc-RIB route (queueing the RouteWithdrawn events
    /// the kernel mirror consumes). Called once during daemon shutdown
    /// after the sessions flushed their close NOTIFICATIONs, so the
    /// routes this daemon installed leave the kernel with it - BIRD's
    /// krt parity. Default: no-op for implementors without a RIB.
    fn flush_rib_for_shutdown(&mut self) {}

    /// Take the pending "a Route Request arrived" flag (RFC 8966
    /// section 3.2.6): true exactly once after any Route Request TLV (wildcard
    /// or specific) was seen on session `h`. The transport answers by
    /// announcing immediately instead of waiting for the periodic tick.
    /// Default: `false` for implementors without a Babel runtime.
    fn babel_take_route_request(&mut self, _h: SessionHandle) -> bool {
        false
    }

    /// Take the pending "a Seqno Request for *our own* router-id
    /// arrived" event (RFC 8966 section 3.2.6.2): `Some(seqno)` exactly once
    /// after a peer asked us to re-announce with (at least) that seqno
    /// -- the restart-recovery path when a peer remembers a higher
    /// seqno than our fresh boot value. The transport bumps its
    /// announcement seqno by exactly one (section 3.8.1.2: "A node MUST NOT
    /// increase its sequence number by more than 1 in reaction to a
    /// single seqno request") and re-announces.
    /// Default: `None` for implementors without a Babel runtime.
    fn babel_take_own_seqno_request(&mut self, _h: SessionHandle) -> Option<u16> {
        None
    }

    /// Take the pending Acknowledgment Requests received on session `h` (RFC
    /// 8966 section 3.3: "every Babel speaker MUST be able to reply to such a
    /// request"), at most `cap` of them: one `(peer, opaque)` pair per AckReq
    /// TLV, in arrival order. A short read (fewer than `cap` entries) means the
    /// queue is drained; a full read leaves any remainder pending for the next
    /// call - a caller with a fixed buffer loops until the read comes back
    /// short. The transport answers each with an Acknowledgment TLV echoing the
    /// opaque value, sent unicast to the requesting peer before its interval
    /// elapses (section 4.6.3). Default: empty for implementors without a Babel
    /// runtime.
    fn babel_take_ack_requests(
        &mut self,
        _h: SessionHandle,
        _cap: usize,
    ) -> Vec<(lr_core::addr::IpAddr, u16)> {
        Vec::new()
    }

    /// Take the pending Seqno Requests the router decided to forward
    /// (RFC 8966 section 3.8.1.2), at most `cap` of them: `(target neighbour,
    /// request with the hop count already decremented)` pairs, each to
    /// send unicast to the target neighbour on session `h`'s
    /// transport. The short-read contract is
    /// [`Self::babel_take_ack_requests`]'s. Default: empty for
    /// implementors without a Babel runtime.
    fn babel_take_seqno_forwards(
        &mut self,
        _h: SessionHandle,
        _cap: usize,
    ) -> Vec<(lr_core::addr::IpAddr, lr_babel::message::SeqnoRequest)> {
        Vec::new()
    }

    /// Take the pending Seqno Requests the router generated on an
    /// infeasible update (RFC 8966 section 3.8.2.2), at most `cap` of them:
    /// `(sending neighbour, request asking the origin for
    /// fd.seqno + 1)` pairs, each to send unicast to the neighbour that
    /// delivered the infeasible update on session `h`'s transport -
    /// babeld's `send_unfeasible_request`, BIRD's one-off
    /// `babel_generate_seqno_request`. The short-read contract is
    /// [`Self::babel_take_ack_requests`]'s. Default: empty for
    /// implementors without a Babel runtime.
    fn babel_take_generated_seqno_requests(
        &mut self,
        _h: SessionHandle,
        _cap: usize,
    ) -> Vec<(lr_core::addr::IpAddr, lr_babel::message::SeqnoRequest)> {
        Vec::new()
    }
}

/// Per-session protocol runtime.
enum SessionState {
    Bgp {
        /// Boxed: the FSM outweighs the other runtimes by far and would
        /// inflate every session slot otherwise.
        peer: Box<BgpPeer>,
        conn: MemoryConn,
        established: bool,
        /// Whether THIS transport incarnation ever reached Established.
        /// Latched for the transport's lifetime: RFC 4724 retention only
        /// protects routes a session actually learned, so the teardown
        /// path gates on this instead of the live `established` flag
        /// (which the FSM clears the moment the session drops).
        was_established: bool,
        /// Operational statistics: uptime, state
        /// transitions, last error kind + time. Owned here, alongside
        /// the FSM, so the router can update them at the dispatch
        /// sites that already detect transitions and errors.
        stats: SessionStats,
        /// The peer's transport source address. The router instance
        /// attaches this to every BGP route learned from the session
        /// under the private `LrPeerSourceAddress` attribute tag at
        /// InstallRoute time;
        /// the best-path comparator's step 8 (lr's tiebreak past the
        /// RFC 4271 section 9.1.2.2 (a)-(g) list) then compares the route's
        /// `next_hop` to the peer source. `None` when the embedder
        /// has not configured a peer transport address - the
        /// comparator's step 8 ties through to the remaining
        /// tiebreakers in that case.
        peer_address: Option<lr_core::addr::IpAddr>,
        /// Transport endpoints for the BMP Peer Up message (RFC 7854
        /// section 4.10): the local address and both port numbers of
        /// the session's TCP connection, recorded by the embedder
        /// from the connected socket via
        /// [`RouterInstance::set_session_endpoints`]. `None` until
        /// then; Peer Up falls back to the RFC's zero endpoint pair.
        bmp_endpoints: Option<SessionEndpoints>,
        /// Set by [`DefaultRouter::close_session_remote`] right
        /// before the close dispatches, so the BMP Peer Down message
        /// (RFC 7854 section 4.9) can distinguish a remote-caused
        /// teardown (reason 4) from a local one (reason 2). Consumed
        /// and cleared by the Peer Down emission.
        bmp_remote_close: bool,
    },
    Ospf {
        runtime: OspfRuntime,
        conn: MemoryConn,
        /// Operational statistics - same shape as the BGP variant. OSPF does
        /// not have a NOTIFICATION mechanism; the dedicated
        /// `SessionErrorKind::OspfKill` / `OspfSeqMismatch` / `OspfBadLsa`
        /// variants (RFC 2328 section 10.6 / section 10.9 / section 13.7) carry
        /// the cause when the OSPF neighbour FSM emits an
        /// `Event::OspfNeighborReset` for an unrecoverable mismatch. The
        /// router's OSPF dispatch path (search this file for
        /// `Event::OspfNeighborReset`) records the cause into `last_error` and
        /// also synthesises a `RouterEvent::Log` line, so the operator-visible
        /// log stream is unchanged.
        stats: SessionStats,
    },
    Babel {
        runtime: BabelRuntime,
        conn: MemoryConn,
        /// Operational statistics - same shape as the BGP
        /// variant.
        stats: SessionStats,
    },
}

/// Pending per-prefix outbound UPDATE state for one BGP session.
///
/// The latest desired advertisement set supersedes any older pending one,
/// so route churn collapses to the final state at MRAI expiry. The set
/// holds every RFC 7911 path of the prefix destined for the wire (one
/// element in single-path mode); withdrawals bypass MRAI entirely and are
/// transmitted immediately.
#[derive(Debug, Clone)]
struct PendingMraiUpdate {
    routes: Vec<Route>,
    due_ms: u64,
}

/// Which local surface a non-BGP install path is registering - the
/// one map its own contribution lives in, so
/// [`DefaultRouter::other_contribution_present`] does not count the
/// fresh entry as the other side. The BGP-side origination paths use
/// [`DefaultRouter::peer_paths_only_hold`] instead.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LocalContribution {
    /// [`DefaultRouter::install_static`] - the `static_routes` map.
    Static,
    /// [`DefaultRouter::install_connected`] - the `connected_routes`
    /// map.
    Connected,
}

/// Per-session MRAI state. `last_sent` is keyed by prefix so unrelated routes
/// are never delayed by a busy peer; this matches RFC 4271 section 9.2.1.1's
/// per-destination model.
#[derive(Debug, Default)]
struct MraiState {
    interval_ms: u64,
    last_sent: BTreeMap<RouteKey, u64>,
    pending: BTreeMap<RouteKey, PendingMraiUpdate>,
    /// Withdrawals since the last anchor sweep. Anchors for keys the
    /// session no longer advertises serve no future pacing - but
    /// dropping one at the moment of its withdrawal would let a
    /// withdraw/re-announce cycle inside the interval bypass MRAI
    /// entirely. Instead the sweep runs only after
    /// [`MRAI_ANCHOR_GC_WITHDRAWALS`] further withdrawals, so the
    /// pacing anchor of a recently withdrawn destination survives a
    /// flap, and the retained set stays bounded by the advertised
    /// table plus one sweep's worth of churn.
    withdrawals_since_gc: u32,
}

/// How many withdrawals on one session trip its `last_sent` sweep.
/// At most this many stale anchors accumulate between sweeps; at
/// ~40 bytes a key that is a few hundred KB of slack on a full-table
/// session, against an anchor set otherwise bounded by Adj-RIB-Out.
const MRAI_ANCHOR_GC_WITHDRAWALS: u32 = 4096;

/// Retention for one peer and address family (RFC 4724 section 4.2 and
/// RFC 9494 section 4.2). A family stops retaining routes independently when
/// it synchronizes or its retention timer expires.
#[derive(Debug)]
struct GracefulRestartFamily {
    /// End of the RFC 4724 restart window (ms since the router epoch).
    restart_expires_at_ms: u64,
    /// Restart expiry plus the negotiated, locally capped LLST.
    llgr_expires_at_ms: Option<u64>,
    /// Whether the retained routes have already been marked LLGR_STALE.
    marked_stale: bool,
    /// A received path is present. Its value is true once it passes
    /// import policy and replaces the retained path in the admitted RIB.
    refreshed: BTreeMap<(RouteKey, u32), bool>,
}

enum RestartExpiry {
    Graceful,
    BeginLongLived,
    LongLived,
}

impl SessionState {
    fn conn(&mut self) -> &mut MemoryConn {
        match self {
            SessionState::Bgp { conn, .. } => conn,
            SessionState::Ospf { conn, .. } => conn,
            SessionState::Babel { conn, .. } => conn,
        }
    }
}

/// Per-aggregate options carried alongside every registered BGP route
/// aggregate (RFC 4271 section 9.2.2.2). Mirrors the FRR `aggregate-address`
/// qualifiers and the BIRD `aggregate { ... }` block's `summary only` /
/// `merge by as` toggles.
///
/// Defaults (`summary_only = false`, `as_set = false`) match FRR's
/// `aggregate-address` defaults - both the aggregate and the more-
/// specific routes are advertised, and the aggregate carries an empty
/// AS_SEQUENCE + ATOMIC_AGGREGATE.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AggregateOptions {
    /// `summary-only`: suppress more-specific routes from the
    /// Adj-RIB-Out toward every peer (RFC 4271 section 9.2.2.2 c). The
    /// Loc-RIB is unchanged.
    pub summary_only: bool,
    /// `as-set`: build an `AS_SET` segment in the aggregate's AS_PATH
    /// enumerating every AS that contributed a more-specific route
    /// (RFC 4271 section 9.2.2.2 d). `ATOMIC_AGGREGATE` is omitted in this
    /// mode.
    pub as_set: bool,
}

/// Live peer-health tier + stale lookup for pre-best-path candidate
/// tiering.
///
/// The router holds an `Option<Arc<dyn PeerHealthLookup>>` set by the
/// daemon when `[bgp.peer_health]` rollout is not `off`. During
/// [`DefaultRouter::reselect`], when the lookup is present, the router
/// queries the **current** per-`(peer, AFI/SAFI)` tier for each BGP
/// candidate and restricts the candidate set to the lowest non-empty
/// tier (falling back to all candidates when every path is degraded).
/// It also excludes stale paths from the ECMP / add-path set, keeping
/// the best path even if it is stale so the prefix stays reachable in
/// the all-degraded fallback.
///
/// This is a **dynamic** lookup - the tier reflects the state machine's
/// current view, not a stamp frozen at import time. A route imported
/// while the peer was at L0 is correctly deprefed when the peer later
/// escalates, without needing to re-stamp the route in Adj-RIB-In.
///
/// The trait lives in `lr-router` (not `lr-peer-health`) so the core
/// router has no direct dependency on the peer-health crate; the daemon
/// supplies a concrete implementation backed by `PeerHealthTable`.
pub trait PeerHealthLookup: Send + Sync {
    /// Current effective tier (0..=3) for `(peer, family)`. `0` means
    /// the peer is not degraded (or the table has no state for it).
    /// Shadow rollout modes return `0` so routing is unaffected.
    fn tier(&self, peer: u64, family: NlriFamily) -> u8;

    /// Whether `prefix` from `(peer, family)` is currently marked
    /// stale. Stale paths are reachable but excluded from ECMP /
    /// add-path until re-admitted by a fresh UPDATE or swept by the
    /// ticker.
    fn is_stale(&self, peer: u64, family: NlriFamily, prefix: &Prefix) -> bool;
}

/// Default router implementation. Poll-based, embedder-driven.
pub struct DefaultRouter {
    sessions: BTreeMap<u64, SessionState>,
    next_handle: u64,
    timers: TimerQueue,
    /// Logical "now" the embedder sets via tick().
    now_ms: u64,
    /// Import pipeline state (post-safety-net, post-import-hook -
    /// the "post-policy" Adj-RIB-In consumed by the decision process).
    adj_rib_in: AdjRibIn,
    /// Pre-policy Adj-RIB-In (W2.4 - FRR soft-reconfiguration inbound):
    /// the **raw** received routes before the safety net or import
    /// hooks run, kept only for peers with `soft_reconfig_inbound` on.
    /// `soft_reconfig_inbound(h)` re-runs the import hooks against
    /// this view and replaces the session's entries in `adj_rib_in`,
    /// so a policy change can be applied without re-fetching from the
    /// peer (`clear ip bgp * soft in`).
    pre_policy_adj_rib_in: AdjRibIn,
    /// Export bookkeeping (what we advertised to whom).
    adj_rib_out: AdjRibOut,
    /// The Loc-RIB, shared so read-side consumers (the daemon's API
    /// socket, the metrics endpoint) can read the RIB through the
    /// per-family shard locks without taking the router's writer
    /// lock. Writers
    /// reach it through the same `Arc` - the shard locks serialise
    /// the per-family write against the reads, and the router's own
    /// `RwLock` still serialises the decision process itself.
    loc_rib: std::sync::Arc<LocRib>,
    #[allow(dead_code)]
    rib_mux: RibMux,
    safety: Option<SafetyNet>,
    hooks: HookChain,
    best_path_cfg: BestPathConfig,
    /// RFC 7911: how many paths per prefix the decision process keeps in
    /// Loc-RIB (and therefore can advertise to Add-Path peers). 1 = the
    /// historical single-path behaviour.
    add_path_max_paths: usize,
    /// Locally originated routes (kept so unoriginate can remove them).
    originated: BTreeMap<RouteKey, Route>,
    /// Operator-configured static routes (BIRD `protocol static`, FRR
    /// `ip route`). Kept so [`Self::uninstall_static`] can remove
    /// them, and so a configuration reload can diff old vs new (the
    /// daemon's reload path re-applies the static table wholesale
    /// like it does for the ROA table).
    static_routes: BTreeMap<RouteKey, Route>,
    /// Interface-connected routes (BIRD `protocol direct`, FRR
    /// `redistribute connected`). Populated by the daemon from the
    /// kernel interface table at startup and on every configuration
    /// reload: one entry per `(interface, address, prefix-len)` triple
    /// the kernel reports, with `protocol = Connected` and admin
    /// distance 0 (so a connected route wins over a static route of
    /// the same prefix, matching BIRD/FRR). Kept so
    /// [`Self::uninstall_connected`] can remove them and so a
    /// configuration reload can diff old vs new - interface address
    /// changes (DHCP lease, manual `ip addr` add/del) drive a
    /// re-enumeration, the diff withdraws entries that disappeared
    /// and installs ones that appeared.
    connected_routes: BTreeMap<RouteKey, Route>,
    pending_events: Vec<RouterEvent>,
    /// OSPF: per-area link-state databases, shared by all sessions of an
    /// area and keyed by area ID.
    ospf_areas: BTreeMap<u32, OspfAreaState>,
    /// OSPF: last Grace-LSA instance seen per (area, advertising
    /// router) - dedup so a retransmitted copy of the same instance
    /// emits one [`OspfGraceEvent`], not N (RFC 3623 flooding
    /// is reliable, retransmissions are expected). Instance identity
    /// is the RFC 2328 section 13 tuple (sequence, age, checksum, length) -
    /// NOT sequence alone: a flush (MaxAge, empty body) and a fresh
    /// announcement can share a sequence number at second boundaries
    /// of the wallclock-derived lineage and are different LSAs.
    ospf_grace_seen: BTreeMap<(u32, u32), (u32, u16, u16, u16)>,
    /// OSPF: received Grace-LSA instances (RFC 3623 section 3.1 /
    /// RFC 5187 section 2) awaiting the embedder's helper-mode policy - drained
    /// through [`Self::drain_ospf_grace_events`]. A channel of its own
    /// (not `pending_events`) so an embedder that delegates event
    /// consumption to a mirror/ticker thread still sees every grace
    /// instance.
    ospf_grace_events: Vec<OspfGraceEvent>,
    /// OSPF: SPF-run pacing (RFC 2328 Appendix B's hold-time
    /// recommendation, FRR `timers throttle spf`'s adaptive shape).
    /// Coalesces the O(LSDB) recompute chain
    /// ([`Self::ospf_on_lsdb_change`]) when LSDB changes arrive in a
    /// burst - adjacency sync and LSA storms - so the router pays the
    /// chain once per interval instead of once per LSU packet. The
    /// default disables pacing (every change recomputes inline), the
    /// semantics every library embedder and every in-process test
    /// drives; the daemon arms FRR's shipped defaults
    /// (0 / 50 / 5000 ms) at startup.
    ospf_spf_throttle: OspfSpfThrottle,
    /// OSPF router ID (all OSPF sessions must agree on it).
    ospf_router_id: Option<u32>,
    /// BGP speaker identity `(local_as, local_bgp_id)` learned from the
    /// first BGP session added to the instance - the daemon wires the
    /// same identity into every BGP session, so the first one carries
    /// the speaker's own. `recompute_aggregate` needs it when no BGP
    /// session is live (pure origination, or every peer torn down):
    /// RFC 4271 section 9.2.2.2's AGGREGATOR wants "the AS number and BGP
    /// Identifier of the last BGP speaker that performed route
    /// aggregation", and the historical fallback `(AS 0, 0.0.0.0)` put
    /// an AS 0 on the wire - RFC 7607 forbids emitting it and a
    /// compliant peer discards the route.
    bgp_speaker_identity: Option<(u32, RouterId)>,
    /// RFC 8665 reception: when on, every area recompute projects the
    /// area LSDB into a per-node SR database and attaches the resolved
    /// Prefix-SID labels (RFC 8660 head-end) to the routes they map
    /// onto. Off by default - fail-closed like every behavioural flag.
    ospf_sr_receive: bool,
    /// RFC 9513 section 5 reception: when on, every OSPFv3 area recompute
    /// installs the SRv6 locators of supported algorithms as IPv6
    /// forwarding entries (the Srv6Database exposes the End SIDs for
    /// embedders). Off by default - fail-closed like every behavioural
    /// flag.
    ospf_srv6_receive: bool,
    /// RFC 8362 Extended-LSA mode for OSPFv3 (the `ExtendedLSASupport`
    /// knob of Appendix A): the v3 calculations prefer a speaker's
    /// E-Router/E-Network/E-Link/E-Intra-Area-Prefix LSAs over its
    /// legacy shapes and admit the E inter-area/external forms; E-LSAs
    /// still store and re-flood in legacy mode (section 6.2). Off by default
    /// -- a router that never enables it stays byte-identical to a
    /// pre-E-LSA one.
    ospf_v3_extended_lsas: bool,
    /// OSPF route table currently published to Loc-RIB: the merged view
    /// across all areas, diffed on every recompute.
    ospf_published: BTreeMap<RouteKey, Route>,
    /// Externally redistributed destinations requested through
    /// [`Self::ospf_redistribute`] (RFC 2328 section 12.4.3), keyed by their
    /// link-state ID (the masked network). Re-originated into every
    /// attached OSPFv2 area so areas that (re)attach later catch up.
    ospf_externals: BTreeMap<u32, ExternalDestination>,
    /// Externally redistributed IPv6 destinations on the OSPFv3 plane
    /// (RFC 5340 section 4.4.3.6), keyed by prefix. Re-originated as 0x4005
    /// LSAs into every attached OSPFv3 area so areas that (re)attach
    /// later catch up.
    ospf_v3_externals: BTreeMap<Prefix, lr_ospf::lsa::v3::V3ExternalDestination>,
    /// Stable 0x4005 LS IDs per external prefix - the LS ID carries no
    /// addressing semantics (section 4.4.3.6) and must match across the areas
    /// the LSA is installed in (FRR reuses the previous instance's ID).
    ospf_v3_external_lsids: BTreeMap<Prefix, u32>,
    /// Stable 0x2003 inter-area-prefix LS IDs per (area, prefix) - the
    /// v3 LS ID carries no addressing semantics (section 4.4.3.4), so the ABR
    /// must keep a stable prefix -> LS ID mapping across
    /// re-origination (FRR reuses the previous instance's LS ID).
    ospf_v3_summary_lsids: BTreeMap<u32, BTreeMap<Prefix, u32>>,
    /// Type-7 -> type-5 translations this router currently maintains as
    /// an elected NSSA border router (RFC 3101 section 3.2), keyed by the
    /// source type-7 (NSSA area ID, link-state ID, advertising router).
    /// A tracked translation is flushed when its source disappears, the
    /// P-bit clears or the translator role is lost.
    ospf_translations: BTreeSet<(u32, u32, u32)>,
    /// RFC 3101 section 3.1 translator-election reachability cache: the set
    /// of OSPF router IDs the local router can reach through its
    /// regular (non-stubby, non-NSSA) v2 areas' intra-area SPF.
    /// Populated by [`Self::ospf_summarize_areas_v2`] from the same
    /// per-area SPF run that drives summary origination, and consumed
    /// by [`Self::ospf_translate_nssa`] to gate the section 3.1 "reachable
    /// as an ASBR over the AS's transit topology" qualifier on
    /// candidate border routers. Empty until the first summarize run,
    /// which is the same LSDB-change tick that drives the first
    /// translation attempt - so the first election sees a populated
    /// set rather than a stale `None` filter.
    ospf_as_reachable_routers: HashSet<u32>,
    /// Per-area SRv6 database cache (RFC 9513 section 2/section 5). The SRv6
    /// database is a pure projection of the area LSDB's
    /// Router-Information LSAs, Locator LSAs and E-Router-LSAs; the
    /// v3 SPF (`spf::run_spf_v3` / `spf::run_spf_v3_extended`) consumes
    /// it to install the section 5 locator routes. Re-projecting it on every
    /// SPF run re-walks the entire LSDB; the cache reuses the prior
    /// projection whenever the area's [`Lsdb::version`] has not
    /// moved (the counter bumps only on a body change - a section 14.1
    /// refresh that re-writes the same body under a new sequence
    /// number leaves it untouched, so a refresh tick never pays the
    /// re-projection cost). Keyed by area id; the cached value is the
    /// `(version, projection)` pair. Empty until the first v3 SPF
    /// run; cleared whenever an OSPFv3 area is detached.
    ospf_v3_srv6_db_cache: BTreeMap<u32, (u64, lr_ospf::srv6db::Srv6Database)>,
    /// Configured virtual links (RFC 2328 section 15), keyed by
    /// (transit area, endpoint router ID).
    ospf_vlinks: BTreeMap<(u32, u32), OspfVirtualLink>,
    /// RFC 4271 MRAI state keyed by BGP session.
    mrai: BTreeMap<u64, MraiState>,
    /// Due-time index over every session's MRAI-pending keys:
    /// `(due_ms, session, key)` with the earliest deadline on top, so
    /// [`DefaultRouter::flush_mrai`] pops what the clock reached
    /// instead of scanning every session's whole pending set on every
    /// tick. Lazy deletion: a superseded or withdrawn pending leaves a
    /// stale entry behind, and the pop validates against the live
    /// `pending` map before sending (a stale entry is skipped, its
    /// replacement pushed its own entry). Every entry becomes due
    /// eventually - `now_ms` advances monotonically - so the heap
    /// drains itself and never outgrows the churn that feeds it.
    mrai_due: BinaryHeap<Reverse<(u64, u64, RouteKey)>>,
    /// RFC 4724 / RFC 9494 stale-route retention keyed by BGP session.
    graceful_restart: BTreeMap<u64, BTreeMap<NlriFamily, GracefulRestartFamily>>,
    /// Local cap (seconds) for the LLGR stale time received from a peer
    /// (RFC 9494 section 4.2), keyed by BGP session.
    llgr_caps: BTreeMap<u64, u32>,
    /// Per-peer maximum-prefix state: `(exceeded, threshold_warned)`.
    /// `exceeded` is latched once the hard limit is hit so the teardown
    /// event fires only once per session lifetime. `threshold_warned`
    /// is latched when the early-warning percentage is crossed.
    max_prefix_state: BTreeMap<u64, MaxPrefixState>,
    /// RFC 4271 section 6.8 connection-collision bookkeeping for BGP sessions
    /// with a `collision_group`, keyed by session:
    /// `(group, locally_initiated)`. Sessions absent from the map never
    /// participate in collision resolution.
    collision_meta: BTreeMap<u64, (u64, bool)>,
    /// Sessions that LOST a section 6.8 collision - either the resolver closed
    /// them (`close_collision_loser`) or a Cease / Connection Collision
    /// Resolution NOTIFICATION arrived from the peer (the peer's resolver
    /// decided against us). Latched until the embedder consumes it via
    /// [`Router::take_collision_lost`], so the embedder can distinguish
    /// the two Idle causes and stop dialing into a peer that already
    /// holds a live session.
    collision_lost: BTreeSet<u64>,
    /// Sessions closed by an administrative [`Self::shutdown_session`]:
    /// the deliberate goodbye (RFC 4486 section 4.1) must not arm RFC 4724 /
    /// RFC 9494 stale-route retention - nobody is restarting, the
    /// session ended on purpose (BIRD protocol-disable parity).
    administrative_close: BTreeSet<u64>,
    /// Configured redistribution pipes (BIRD `pipe` / FRR `redistribute`).
    /// Each pipe bridges routes from `source` to `target` protocol.
    pipes: Vec<crate::redistribution::RedistributionPipe>,
    /// Routes this router has redistributed into BGP, keyed by the
    /// original Loc-RIB key. The value is the re-originated BGP route:
    /// it carries the source route's peer (so the export split horizon
    /// never re-advertises it to the session it came from) and competes
    /// with the peer's Adj-RIB-In paths for the Loc-RIB slot through the
    /// decision process. When the source route disappears, the copy is
    /// dropped via `unredistribute_route`.
    redistributed_bgp: BTreeMap<RouteKey, Route>,
    /// Loc-RIB keys an OSPF-target pipe (`redistribute <src> -> ospf`)
    /// currently feeds, with the attribution of the source route that
    /// last ran through the pipe: `(source protocol, origin peer)`.
    /// The attribution drives the withdrawal side of the pipe: when
    /// the source route disappears (`unredistribute_route` when the
    /// key holds no candidate at all, `unredistribute_route_sourced_by`
    /// when one contribution vanished while others may remain), the
    /// type-5/0x4005 externals the pipe originated are MaxAge-flushed
    /// through [`Self::ospf_unredistribute`] instead of flooding
    /// forever, and `remove_redistribution_pipe` drops the entries a
    /// removed pipe fed. Without this map the receive side had no
    /// record to trigger on - the LSA outlived its source route.
    redistributed_ospf: BTreeMap<RouteKey, (Protocol, u64)>,
    /// Protocol-direct Loc-RIB contributions (OSPF/Babel runtimes, rc.3):
    /// routes installed through `apply_runtime_delta` without passing
    /// through the Adj-RIB-In pipeline. Keyed like
    /// [`Self::redistributed_bgp`]; consulted by `reselect` so a BGP
    /// re-ranking of a shared key never evicts them, and by the export
    /// filter so they never leak into BGP advertisements (redistribution
    /// into BGP stays opt-in through pipes).
    direct_rib: BTreeMap<RouteKey, Route>,
    /// Optional BMP (RFC 7854) sink: when set, the router mirrors
    /// peer state changes and route events to this closure as encoded
    /// BMP messages. The embedder connects the closure to a TCP
    /// collector.
    #[allow(clippy::type_complexity)]
    bmp_sink: Option<Box<dyn Fn(&[u8]) + Send + Sync>>,
    /// Registered BGP route aggregates (RFC 4271 section 9.2.2.2). When the
    /// Loc-RIB contains at least one route more specific than a
    /// registered aggregate, the aggregate is originated (with the
    /// options the registration carries - see [`AggregateOptions`]).
    /// When all specifics disappear, the aggregate is withdrawn.
    aggregates: BTreeMap<lr_core::addr::Prefix, AggregateOptions>,
    /// RFC 8212 mode: external BGP sessions (eBGP *and* confederation
    /// boundaries, per section 1) without an explicit import policy discard
    /// all received routes, and without an explicit export policy
    /// advertise nothing. Off by default (the library embedder opts
    /// in; the shipped daemon turns it on).
    ebgp_requires_policy: bool,
    /// FRR `bgp enforce-first-as`: when on, an eBGP UPDATE whose
    /// leftmost AS_PATH segment's first AS is not equal to the peer's
    /// AS is rejected before Adj-RIB-In. Off by default - matches
    /// FRR's default and the RFC 4271 section 9.1.2.2 "MAY reject" latitude
    /// (RFC 4271 section 6.3 MUST accept when the first AS is the peer's AS,
    /// but does not mandate rejection otherwise).
    enforce_first_as: bool,
    /// RFC 8212 section 3 per-session state: which directions the embedder
    /// attached an explicit policy to, plus one-time denial log
    /// latches (a full table from a policy-less peer must not produce
    /// one log event per route).
    session_policy: BTreeMap<u64, SessionPolicy>,
    /// Live ROA database (RFC 6482 / RFC 6811). Owned by the router so
    /// FFI embedders that don't go through the daemon's DaemonFilterContext
    /// can still install ROAs via `lr_router_add_roa_entry` and toggle
    /// prefix-origin validation via `lr_router_set_roa_validate`. The
    /// daemon does **not** share this store - it builds its own
    /// `DaemonFilterContext` from `[[roa]]` config at startup, so the
    /// two paths are independent and never stomp on each other.
    roa: std::sync::Arc<lr_bgp::RoaStore>,
    /// Whether the [`lr_policy::hooks::RoaValidationImportHook`] is
    /// currently installed on `self.hooks`. Tracks the flag so
    /// `set_roa_validate(true)` is idempotent and `set_roa_validate(false)`
    /// can find and remove the hook again.
    roa_validate_enabled: bool,
    /// Exchange plane state per BGP session (feature
    /// `exchange-plane`): the last verified record set per prefix and
    /// the partial-transit counter (design section 7).
    #[cfg(feature = "exchange-plane")]
    exchange_plane_state: BTreeMap<u64, ExchangePlaneState>,
    /// Live peer-health lookup for pre-best-path candidate tiering
    ///. `Some` when the daemon installed a
    /// `PeerHealthImportHook` (i.e. `[bgp.peer_health]` rollout !=
    /// `off`); the router queries it in `reselect` to restrict
    /// candidates to the lowest non-empty health tier and exclude
    /// stale paths from ECMP / add-path. `None` when peer-health is
    /// off - the standard `BestPath::rank` runs unchanged.
    peer_health: Option<std::sync::Arc<dyn PeerHealthLookup>>,
    /// RFC 5291 ORF entries received from each peer, applied to that
    /// peer's Adj-RIB-Out. Cleared when the session is torn down (the
    /// ORF lifetime is the BGP session, section 6).
    orf_rx: BTreeMap<u64, OrfSessionState>,
    /// RFC 5291 ORF entries this router should send to each peer once
    /// the session establishes (and after an operator update). The
    /// lifetime is the session; the map is cleared on teardown.
    orf_tx: BTreeMap<u64, Vec<OrfTxEntry>>,
}

/// Exchange plane bookkeeping for one BGP session (feature
/// `exchange-plane`).
#[cfg(feature = "exchange-plane")]
#[derive(Debug, Clone, Default)]
struct ExchangePlaneState {
    /// The last verified record set per announced prefix (design section 5:
    /// hints are per prefix, policy intent per session - the latest
    /// record set a session sent replaces its previous entries).
    records: BTreeMap<lr_core::addr::Prefix, lr_bgp::extensions::exchange_plane::ExchangeRecord>,
    /// Number of record sets that arrived with the Partial bit set on
    /// this session - provenance that crossed a non-lr transit speaker
    /// (design section 7, reported in the runtime API).
    partial_transit: u64,
}

/// SPF-run pacing state (RFC 2328 Appendix B's hold timer, in the
/// adaptive shape FRR's `timers throttle spf` implements).
///
/// A change that arrives while the LSDB is quiet recomputes after
/// `delay_ms` - zero by configuration, so an idle router converces
/// immediately. A change that arrives within the current hold
/// window defers: the hold interval doubles (up to `max_hold_ms`)
/// per consecutive deferred run and only decays back to
/// `hold_ms` once a run completes outside the window, so a burst of
/// LSDB changes - adjacency sync flooding hundreds of LSU packets,
/// an LSA storm - pays the O(LSDB) recompute chain once per growing
/// interval instead of once per packet. This is FRR's exact
/// algorithm (`ospf_spf_calculate_schedule` in `ospfd/ospf_spf.c`),
/// where the defaults are `0 / 50 / 5000` ms; the zero default
/// below *disables* pacing (every change recomputes inline), the
/// semantics library embedders drive through
/// [`super::DefaultRouter::feed_input`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OspfSpfThrottle {
    /// Delay from a quiet-window change to the run, in ms
    /// (FRR `spf_delay`).
    delay_ms: u32,
    /// Hold interval between consecutive runs, in ms (FRR
    /// `spf_holdtime`); doubled per deferred run, capped at
    /// `max_hold_ms`. Zero disables pacing.
    hold_ms: u32,
    /// Cap on the grown hold interval, in ms (FRR `spf_max_holdtime`).
    max_hold_ms: u32,
    /// Hold multiplier: 1 after a run that started outside the
    /// previous window, doubled per run that started inside one
    /// (FRR `spf_hold_multiplier`).
    multiplier: u32,
    /// The logical clock of the last run (FRR `ts_spf`).
    last_run_ms: u64,
    /// A change is pending and runs at `due_ms`.
    pending: bool,
    /// The logical clock at which the pending run starts.
    due_ms: u64,
}

impl Default for OspfSpfThrottle {
    fn default() -> Self {
        Self {
            delay_ms: 0,
            hold_ms: 0,
            max_hold_ms: 0,
            multiplier: 1,
            last_run_ms: 0,
            pending: false,
            due_ms: 0,
        }
    }
}

impl OspfSpfThrottle {
    /// Reconfigure the intervals (the daemon arms FRR's shipped
    /// `0 / 50 / 5000`; a zero `hold_ms` restores the inline
    /// default). Values already clamped by the caller; a pending
    /// request keeps its due time - the fresh intervals govern the
    /// next schedule decision.
    fn reconfigure(&mut self, delay_ms: u32, hold_ms: u32, max_hold_ms: u32) {
        self.delay_ms = delay_ms;
        self.hold_ms = hold_ms;
        self.max_hold_ms = max_hold_ms;
    }

    /// Record one LSDB change at `now_ms` and decide when its
    /// recompute runs. Returns `Some(run_ms)` when the router
    /// should run the chain inline at `now_ms` (the change landed
    /// outside every hold window, or pacing is off), `None` when a
    /// run is pending for later - a request that arrives while one
    /// is pending merges into it (the coalescing: the pending run
    /// will see the LSDB as it stands when it fires).
    fn request(&mut self, now_ms: u64) -> Option<u64> {
        if self.pending {
            return None;
        }
        // The grown hold interval that governs this decision, capped
        // at the configured maximum.
        let mut ht = u64::from(self.hold_ms) * u64::from(self.multiplier);
        if self.max_hold_ms > 0 {
            ht = ht.min(u64::from(self.max_hold_ms));
        }
        let elapsed = now_ms.saturating_sub(self.last_run_ms);
        if elapsed < ht {
            // Inside the hold window: the next run backs off. The
            // multiplier only grows while the cap has room (FRR
            // stops doubling at the cap so the interval stays
            // constant once it maxes out).
            if ht < u64::from(self.max_hold_ms) {
                self.multiplier = self.multiplier.saturating_mul(2);
            }
            // Always honour the initial delay: a configured delay
            // shorter than the remaining window still applies.
            let delay = (ht - elapsed).max(u64::from(self.delay_ms));
            self.pending = true;
            self.due_ms = now_ms + delay;
            None
        } else {
            // Quiet window: run now (after the initial delay, which
            // the caller applies by treating 0 as inline - FRR
            // schedules even a 0 ms delay through its event loop;
            // the inline run is this router's equivalent, and a
            // nonzero delay takes the pending path below).
            self.multiplier = 1;
            if self.delay_ms > 0 {
                self.pending = true;
                self.due_ms = now_ms + u64::from(self.delay_ms);
                return None;
            }
            Some(now_ms)
        }
    }

    /// The due time of the pending run, when one is pending.
    fn pending_due_ms(&self) -> Option<u64> {
        self.pending.then_some(self.due_ms)
    }

    /// Record that a run executes at `now_ms` - both the inline path
    /// (a change outside every hold window) and the pending drain
    /// call this, so the next schedule decision measures its elapsed
    /// window from the actual run time and the run's own LSDB-change
    /// side effects (ABR summary origination, NSSA translation)
    /// schedule against the run time, not the request time.
    fn note_run(&mut self, now_ms: u64) {
        self.pending = false;
        self.last_run_ms = now_ms;
    }
}

/// RFC 8212 bookkeeping for one BGP session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct SessionPolicy {
    /// The embedder attached an explicit import policy to the session.
    has_import: bool,
    /// The embedder attached an explicit export policy to the session.
    has_export: bool,
    /// Latched after the first import denial is logged.
    warned_import: bool,
    /// Latched after the first export denial is logged.
    warned_export: bool,
    /// Latched after the first PATHS-LIMIT ingress discard is logged
    /// for this session (draft-ietf-idr-addpath-paths-limit-00 section 5).
    warned_paths_limit: bool,
    /// Latched after the first RFC 9234 section 5 egress withhold is logged
    /// for this session: a configured role refused a route carrying
    /// OTC (`BgpPeer::otc_withheld` counts them). Once per session
    /// lifetime, like `warned_export` - a full-table peer may see
    /// thousands of OTC-tagged routes and a per-route line would bury
    /// the log.
    warned_otc_egress: bool,
    /// Rejections the admission gates (the safety net with
    /// `allowas-in`, `enforce-first-as`) have logged for this session:
    /// the first rejection logs its full detail, every later one
    /// counts silently, the decade crossings log one line each and
    /// the session teardown logs the total. A full-table peer that
    /// fails a gate pushes one event per route - a per-route line
    /// for a 400k-route feed buries every session-level message -
    /// so the detail level is once and the volume is bounded at one
    /// line per decade of rejections.
    gate_rejections: u64,
    /// Latched after the PATHS-LIMIT section 4 teardown NOTIFICATION was
    /// queued for this session, so the Cease fires once per session
    /// lifetime. Cleared in `teardown_bgp_session` - a re-established
    /// session that exceeds again tears down again.
    torndown_paths_limit: bool,
}

/// Per-session maximum-prefix bookkeeping.
#[derive(Debug, Clone, Copy, Default)]
struct MaxPrefixState {
    /// True once the hard limit was exceeded and the action fired.
    /// Cleared on session reset.
    exceeded: bool,
    /// True once the threshold percentage was crossed and the warning
    /// was emitted. Cleared on session reset.
    threshold_warned: bool,
    /// Current number of routes this session contributed to the
    /// post-policy Adj-RIB-In, maintained incrementally on every
    /// install/withdraw/purge so `check_max_prefix` is O(1) per install
    /// instead of scanning the whole Adj-RIB-In (which made table
    /// convergence O(R^2)).
    count: u32,
    /// When [`lr_bgp::MaxPrefixAction::Restart`] tore the session down,
    /// the router time (ms) after which the connector may re-establish.
    /// `None` (or a value <= `now_ms`) means "no cooldown in effect".
    /// Survives the teardown so the connector can read it; a fresh
    /// exceedance overwrites it, and once `now_ms` passes it the gate
    /// re-opens.
    restart_cooldown_until: Option<u64>,
}

/// RFC 5291 ORF state received from one peer, applied to that peer's
/// Adj-RIB-Out.
#[derive(Debug, Clone, Default)]
struct OrfSessionState {
    /// Per-family Address Prefix ORF entries, keyed by sequence (the
    /// RFC 5292 section 2 ordering field). A route is advertised only when the
    /// first matching entry (smallest sequence) is PERMIT; a route
    /// matching no entry is not advertised (RFC 5291 section 6). An absent
    /// family has no ORF installed, so everything is advertised.
    families: BTreeMap<NlriFamily, BTreeMap<u32, lr_bgp::message::AddressPrefixOrf>>,
    /// Families for which a plain ROUTE-REFRESH or an IMMEDIATE ORF
    /// arrived. RFC 5291 section 6 tells the sender not to advertise a family
    /// before that point when the peer advertised a willingness to
    /// send ORF entries for it; the initial dump consults this set.
    ready: BTreeSet<NlriFamily>,
}

/// One ORF family the router should send to a peer after establishing
/// the session (RFC 5291 section 6: after ORF changes, send the updated
/// entries with IMMEDIATE).
pub type OrfTxEntry = (NlriFamily, Vec<lr_bgp::message::AddressPrefixOrf>);

impl Default for DefaultRouter {
    fn default() -> Self {
        Self {
            sessions: BTreeMap::new(),
            next_handle: 1,
            timers: TimerQueue::new(),
            now_ms: 0,
            adj_rib_in: AdjRibIn::new(),
            pre_policy_adj_rib_in: AdjRibIn::new(),
            adj_rib_out: AdjRibOut::new(),
            loc_rib: std::sync::Arc::new(LocRib::new()),
            rib_mux: RibMux::new(),
            safety: None,
            hooks: HookChain::new(),
            best_path_cfg: BestPathConfig::default(),
            add_path_max_paths: 1,
            originated: BTreeMap::new(),
            static_routes: BTreeMap::new(),
            connected_routes: BTreeMap::new(),
            pending_events: Vec::new(),
            ospf_areas: BTreeMap::new(),
            ospf_grace_seen: BTreeMap::new(),
            ospf_grace_events: Vec::new(),
            ospf_spf_throttle: OspfSpfThrottle::default(),
            ospf_router_id: None,
            bgp_speaker_identity: None,
            ospf_sr_receive: false,
            ospf_srv6_receive: false,
            ospf_v3_extended_lsas: false,
            ospf_published: BTreeMap::new(),
            ospf_externals: BTreeMap::new(),
            ospf_v3_externals: BTreeMap::new(),
            ospf_v3_external_lsids: BTreeMap::new(),
            ospf_v3_summary_lsids: BTreeMap::new(),
            ospf_translations: BTreeSet::new(),
            ospf_as_reachable_routers: HashSet::new(),
            ospf_v3_srv6_db_cache: BTreeMap::new(),
            ospf_vlinks: BTreeMap::new(),
            mrai: BTreeMap::new(),
            mrai_due: BinaryHeap::new(),
            graceful_restart: BTreeMap::new(),
            llgr_caps: BTreeMap::new(),
            max_prefix_state: BTreeMap::new(),
            orf_rx: BTreeMap::new(),
            orf_tx: BTreeMap::new(),
            collision_meta: BTreeMap::new(),
            collision_lost: BTreeSet::new(),
            administrative_close: BTreeSet::new(),
            pipes: Vec::new(),
            redistributed_bgp: BTreeMap::new(),
            redistributed_ospf: BTreeMap::new(),
            direct_rib: BTreeMap::new(),
            bmp_sink: None,
            aggregates: BTreeMap::new(),
            ebgp_requires_policy: false,
            enforce_first_as: false,
            session_policy: BTreeMap::new(),
            roa: std::sync::Arc::new(lr_bgp::RoaStore::new()),
            roa_validate_enabled: false,
            #[cfg(feature = "exchange-plane")]
            exchange_plane_state: BTreeMap::new(),
            peer_health: None,
        }
    }
}

/// Timer IDs are encoded as `(session_handle << 8) | timer_code` so expiry
/// can be routed back to the owning session. Protocol timer codes live in
/// the low byte (BGP uses 1..=4, see [`lr_bgp::fsm::timer_ids`]); the
/// u32 TimerId leaves the handle 24 bits, the budget `alloc_handle`
/// allocates inside.
fn encode_timer(session: u64, timer: TimerId) -> TimerId {
    debug_assert!(
        session <= 0x00ff_ffff,
        "session handle {session} exceeds the timer encoding's 24 bits"
    );
    TimerId((((session & 0x00ff_ffff) << 8) | u64::from(timer.0 & 0xff)) as u32)
}

fn decode_timer(id: TimerId) -> (u64, u8) {
    (u64::from(id.0) >> 8, (id.0 & 0xff) as u8)
}

/// The candidate restriction half of the reselect ranking with a
/// **dynamic** peer-health lookup.
///
/// Queries the lookup for each BGP candidate's current
/// per-`(peer, AFI/SAFI)` tier, restricts the candidate set to the
/// lowest non-empty health tier. Falls back to **all** candidates
/// when every path is degraded - issue #99: "Fall back to all
/// candidates if every path is degraded." The sort that follows runs
/// through the selection-hook-aware comparator in
/// [`Self::reselect`].
///
/// Unlike the stamp-based [`BestPath::rank_tiered`], the tier reflects
/// the state machine's current view, so a route imported while the
/// peer was at L0 is correctly deprefed when the peer later escalates
/// (no re-stamp of Adj-RIB-In needed).
/// Restrict the owned candidate set in place to the lowest non-empty
/// health tier - the in-place form the reselect ranking works on, so
/// the surviving candidates move into the ranking (and from there
/// into the Loc-RIB) without being cloned out of a borrowed view. A
/// candidate whose peer the table has no state for reads as L0 (not
/// degraded); when every candidate is degraded (min tier > L0), the
/// whole set is kept - the issue #99 fallback.
fn dynamic_tier_retain(candidates: &mut Vec<Route>, lookup: &dyn PeerHealthLookup) {
    // Compute the current tier for each candidate once; the retained
    // prefix then compacts against the precomputed tiers.
    let tiers: Vec<u8> = candidates
        .iter()
        .map(|r| lookup.tier(r.origin.peer, r.key.family))
        .collect();
    let min_tier = tiers.iter().copied().min().unwrap_or(0);
    if min_tier == 0 {
        let mut i = 0;
        candidates.retain(|_| {
            let keep = tiers[i] == 0;
            i += 1;
            keep
        });
    }
}

/// Cap the ranked set at `max_paths`, excluding stale paths from the
/// ECMP / add-path tail (issue #99 section Recovery: "Stale paths are
/// excluded from ECMP until re-admitted") - in place, so the ranked
/// set the decision process built is the set the Loc-RIB receives.
///
/// The best path (index 0) is always kept - even if it is stale - so
/// the prefix stays reachable in the all-degraded fallback. When no
/// lookup is supplied (`lookup` is `None`), stale filtering is skipped
/// (the stamp-based path has stale state on the route attribute, not
/// in the table).
fn retain_ranked_with_stale_filter(
    ranked: &mut Vec<Route>,
    max_paths: usize,
    lookup: Option<&std::sync::Arc<dyn PeerHealthLookup>>,
) {
    let max_paths = max_paths.max(1);
    if let Some(l) = lookup {
        let mut index = 0;
        ranked.retain(|r| {
            let keep = index == 0 || !l.is_stale(r.origin.peer, r.key.family, &r.key.prefix);
            index += 1;
            keep
        });
    }
    ranked.truncate(max_paths);
}

impl DefaultRouter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Configure the import/export safety net (enabled by default: none).
    pub fn set_safety_net(&mut self, net: SafetyNet) {
        self.safety = Some(net);
    }

    /// Remove the installed safety net - the configuration that armed
    /// it is gone. A no-op when none is installed. The reload path
    /// pairs this with [`Self::set_safety_net`] so a configuration
    /// reload can re-arm, re-point or drop the net without a restart.
    pub fn clear_safety_net(&mut self) {
        self.safety = None;
    }

    /// The installed safety net, when one was configured. The daemon's
    /// reload path reads it to re-point the local AS on a
    /// speaker-identity change (the AS_PATH loop check counts against
    /// `SafetyNet::local_as`, which is otherwise frozen at startup).
    pub fn safety_net(&self) -> Option<&SafetyNet> {
        self.safety.as_ref()
    }

    /// Access the hook chain to register import/selection/export hooks.
    pub fn hooks_mut(&mut self) -> &mut HookChain {
        &mut self.hooks
    }

    /// The installed hook chain, read-only - the reload's in-place
    /// hook replacement locates its slot by name through this.
    pub fn hooks(&self) -> &HookChain {
        &self.hooks
    }

    /// Enable or disable RFC 8212 default eBGP route behaviors.
    ///
    /// When on, an external BGP session (eBGP or a confederation
    /// boundary - RFC 8212 section 1 counts both) whose embedder declared no
    /// explicit import policy discards every received route, and a
    /// session with no explicit export policy advertises nothing
    /// (RFC 8212 section 3 replaces the RFC 4271 default-accept behavior).
    ///
    /// Policy presence is declared per session with
    /// [`DefaultRouter::set_session_policy`]; absence means no policy,
    /// so enabling the mode is fail-closed by construction. The
    /// library default is off to keep embedder pipelines untouched;
    /// the shipped daemon enables it.
    pub fn set_ebgp_requires_policy(&mut self, on: bool) {
        self.ebgp_requires_policy = on;
    }

    /// Enable or disable FRR `bgp enforce-first-as`.
    ///
    /// When on, an UPDATE from an external peer (eBGP or a confederation
    /// boundary, mirroring the [`Self::set_ebgp_requires_policy`] scope)
    /// whose AS_PATH's leftmost sequence segment's first AS is not equal
    /// to the peer's negotiated AS is dropped before Adj-RIB-In, and the
    /// rejection is surfaced once per session as a [`RouterEvent::Log`].
    /// When off (the default - FRR `no bgp enforce-first-as`), the route
    /// is admitted subject to the ordinary policy and safety checks.
    ///
    /// This matches FRR's deployment-meaningful read of RFC 4271 section 6.3:
    /// the spec mandates that an UPDATE with the peer's AS as the first
    /// AS be accepted, and leaves the other case (peer did not prepend
    /// its own AS) to the implementation; operators with this flag on
    /// reject it as a forgery / misconfiguration guard. iBGP and
    /// confederation-internal sessions are exempt, mirroring FRR.
    pub fn set_enforce_first_as(&mut self, on: bool) {
        self.enforce_first_as = on;
    }

    /// True when [`Self::set_enforce_first_as`] is currently engaged.
    pub fn enforce_first_as(&self) -> bool {
        self.enforce_first_as
    }

    /// Borrow the router's live ROA store (RFC 6482 / RFC 6811).
    ///
    /// Returns a shared `Arc` so the caller can keep the store alive
    /// across router mutations and the import hook can read the
    /// latest snapshot without re-cloning. The store starts empty -
    /// FFI embedders populate it via `lr_router_add_roa_entry`, the
    /// daemon builds its own `DaemonFilterContext` from `[[roa]]`
    /// config (the two paths are independent and never stomp on each
    /// other).
    pub fn roa_store(&self) -> &std::sync::Arc<lr_bgp::RoaStore> {
        &self.roa
    }

    /// Replace the router's ROA store wholesale.
    ///
    /// Used when an embedder has its own `RoaStore` (e.g. an RTR
    /// client thread feeding deltas into a store built off-line)
    /// and wants the router's import hook to consult that store
    /// instead of the default-empty one. The previously-installed
    /// hook (if any) keeps its own `Arc` clone - call
    /// [`Self::set_roa_validate`]`(false)` then `(true)` after the
    /// swap so the hook re-binds to the new store.
    pub fn set_roa_store(&mut self, store: std::sync::Arc<lr_bgp::RoaStore>) {
        self.roa = store;
    }

    /// Insert one ROA entry into the router's static ROA layer
    /// (the FFI's `lr_router_add_roa_entry` path). Returns `true`
    /// when the entry was newly inserted (snapshot rebuilt), `false`
    /// when it was already present (no-op).
    ///
    /// The entry's RFC 6482 invariants (`max_length >= prefix_len`,
    /// `max_length <= family width`) are enforced at construction
    /// time by [`lr_bgp::RoaEntry::exact`] /
    /// [`lr_bgp::RoaEntry::with_max_length`], so callers that build
    /// the entry through those constructors cannot smuggle a
    /// malformed entry past this method.
    pub fn add_roa_entry(&mut self, entry: lr_bgp::RoaEntry) -> bool {
        self.roa.add_static(entry)
    }

    /// Toggle RFC 6811 section 2 prefix-origin validation on or off.
    ///
    /// When on, an [`lr_policy::hooks::RoaValidationImportHook`] is
    /// installed on the import hook chain - every BGP UPDATE is
    /// validated against the router's [`roa_store`](Self::roa_store)
    /// *before* it enters Adj-RIB-In. Routes whose origin AS is not
    /// authorized by any covering ROA are dropped (`Invalid`);
    /// `Valid` and `NotFound` routes pass through unchanged.
    ///
    /// When off, the hook is removed (if previously installed) and
    /// ROA validation stops. Idempotent: turning it on twice in a row
    /// installs the hook once; turning it off twice is a no-op.
    ///
    /// The hook shares its `Arc<RoaStore>` with the router - entries
    /// added via [`Self::add_roa_entry`] after the hook is installed
    /// are visible to the next import without re-installing it.
    pub fn set_roa_validate(&mut self, enable: bool) {
        if enable == self.roa_validate_enabled {
            return;
        }
        if enable {
            let hook =
                lr_policy::hooks::RoaValidationImportHook::new(std::sync::Arc::clone(&self.roa));
            self.hooks.import.push(Box::new(hook));
            self.roa_validate_enabled = true;
        } else {
            // The hook chain is a Vec<Box<dyn ImportHook>>; we cannot
            // compare trait objects by identity, so we rebuild the
            // chain without `rfc6811-roa` hooks. Other import hooks
            // (drain-mode, damping, custom embedder hooks) survive.
            let kept: Vec<Box<dyn lr_policy::hooks::ImportHook>> = self
                .hooks
                .import
                .drain(..)
                .filter(|h| h.name() != "rfc6811-roa")
                .collect();
            self.hooks.import = kept;
            self.roa_validate_enabled = false;
        }
    }

    /// True when [`Self::set_roa_validate`] is currently engaged.
    pub fn roa_validate_enabled(&self) -> bool {
        self.roa_validate_enabled
    }

    /// Declare which directions of a BGP session carry an explicit
    /// policy (RFC 8212 section 3). Call after `add_session` returned the
    /// handle; `Err` on unknown handles (typo protection, fail
    /// closed).
    ///
    /// A direction declared `true` suppresses the RFC 8212 default
    /// deny for it; the policy itself runs through the ordinary hook
    /// chain (e.g. `lr-policy` route-maps bound to the session).
    /// Changing the export declaration re-evaluates every prefix
    /// toward the session immediately: a newly declared policy
    /// advertises what it permits, a removed one withdraws what the
    /// session still carried.
    pub fn set_session_policy(
        &mut self,
        h: SessionHandle,
        import: bool,
        export: bool,
    ) -> Result<(), String> {
        if !self.sessions.contains_key(&h.0) {
            return Err(format!("set_session_policy: unknown session {}", h.0));
        }
        let export_changed = self
            .session_policy
            .get(&h.0)
            .is_none_or(|p| p.has_export != export);
        let st = self.session_policy.entry(h.0).or_default();
        st.has_import = import;
        st.has_export = export;
        if export_changed {
            // Re-evaluate every prefix toward the session: a newly
            // declared policy advertises what it permits, a removed
            // one withdraws what the session still carries (RFC 8212
            // section 3 keeps routes without an explicit export policy out
            // of the Adj-RIB-Out). No-op before the session
            // establishes.
            let hooks = std::mem::take(&mut self.hooks);
            let sets: Vec<(RouteKey, Vec<Route>)> = self.loc_rib.iter_sets();
            let mut work: Vec<(RouteKey, Vec<Route>, Vec<u32>)> = Vec::new();
            for (key, ranked) in &sets {
                let (advertise, withdraw_ids) = self.export_work_for(&hooks, h.0, key, ranked);
                if advertise.is_empty() && withdraw_ids.is_empty() {
                    continue;
                }
                work.push((key.clone(), advertise, withdraw_ids));
            }
            self.hooks = hooks;
            for (key, advertise, withdraw_ids) in work {
                if !withdraw_ids.is_empty() {
                    self.queue_or_send_withdrawal(h.0, &key, &withdraw_ids);
                }
                if !advertise.is_empty() {
                    self.queue_or_send_advertisement(h.0, advertise);
                }
            }
        }
        Ok(())
    }

    /// Access the BGP best-path configuration knobs.
    pub fn best_path_config_mut(&mut self) -> &mut BestPathConfig {
        &mut self.best_path_cfg
    }

    /// The BGP best-path configuration knobs, read-only - the reload
    /// path's reporting reads what the write side set.
    pub fn best_path_config(&self) -> &BestPathConfig {
        &self.best_path_cfg
    }

    /// RFC 7911: how many paths per prefix the decision process keeps in
    /// Loc-RIB and advertises to Add-Path peers. Values below 1 are
    /// treated as 1 (single-path). Only takes effect for sessions whose
    /// Add-Path capability was negotiated.
    pub fn set_add_path_max_paths(&mut self, max_paths: usize) {
        self.add_path_max_paths = max_paths.max(1);
    }

    /// Install a live peer-health lookup. When set,
    /// [`Self::reselect`] queries the lookup for each BGP
    /// candidate's current per-`(peer, AFI/SAFI)` tier and restricts
    /// the candidate set to the lowest non-empty health tier before
    /// the standard decision process. Stale
    /// paths are excluded from the ECMP / add-path set (issue #99
    /// section Recovery). Pass `None` to disable dynamic tiering and revert
    /// to the stamp-based `BestPath::rank_tiered` path.
    ///
    /// The daemon calls this when `[bgp.peer_health]` rollout is not
    /// `off`, supplying a wrapper around the shared
    /// `PeerHealthTable`. The lookup is `Send + Sync` so the router
    /// can hold it across `tick()` / `feed_input()` without
    /// borrowing the table.
    pub fn set_peer_health_lookup(&mut self, lookup: Option<std::sync::Arc<dyn PeerHealthLookup>>) {
        self.peer_health = lookup;
    }

    /// Read-only access to the installed peer-health lookup, if any.
    /// Used by the daemon's `lrctl show peer-health` path and by
    /// reload logic that needs to swap the underlying table.
    pub fn peer_health_lookup(&self) -> Option<&std::sync::Arc<dyn PeerHealthLookup>> {
        self.peer_health.as_ref()
    }

    /// Install a BMP (RFC 7854) sink. When set, the router mirrors
    /// peer state changes (Peer Up / Peer Down) and route events (Route
    /// Monitoring) to this closure as encoded BMP messages. The
    /// embedder connects the closure to a TCP collector.
    ///
    /// The closure receives raw BMP message bytes - one call per
    /// message. It is called from within `tick()` / `feed_input()`, so
    /// it must be non-blocking.
    pub fn set_bmp_sink(&mut self, sink: impl Fn(&[u8]) + Send + Sync + 'static) {
        self.bmp_sink = Some(Box::new(sink));
    }

    /// Build a BMP Peer Header for the given BGP session, using the
    /// session's negotiated peer info. Returns `None` for non-BGP
    /// sessions or sessions that haven't completed OPEN.
    fn bmp_peer_header(&self, session: u64) -> Option<lr_bmp::PeerHeader> {
        let state = self.sessions.get(&session)?;
        let SessionState::Bgp {
            peer, peer_address, ..
        } = state
        else {
            return None;
        };
        let peer_bgp_id = peer.peer_bgp_id()?;
        let peer_as = peer.peer_as()?;
        // RFC 7854 section 3.3: the V flag names the peer address family,
        // and an IPv6 session carries the peer's real 16-byte address
        // (a collector keys its per-peer state on exactly this
        // field). An IPv4 session carries the address in the field's
        // low-order 4 bytes.
        let (flags, addr) = match peer_address {
            Some(lr_core::addr::IpAddr::V6(bytes)) => (lr_bmp::PeerFlags::ipv6(), *bytes),
            v4 => {
                let mut addr = [0u8; 16];
                // An IPv4 session's address; a session whose
                // transport address was never configured falls back
                // to the BGP-ID spelling the header has always
                // carried (an embedder that never set the peer
                // address still gets a stable, distinguishable key).
                let low = match v4 {
                    Some(lr_core::addr::IpAddr::V4(b)) => *b,
                    _ => peer_bgp_id.to_v4_bytes(),
                };
                addr[12..16].copy_from_slice(&low);
                (lr_bmp::PeerFlags::ipv4(), addr)
            }
        };
        Some(lr_bmp::PeerHeader {
            peer_type: lr_bmp::PeerType::Global,
            peer_flags: flags,
            peer_distinguisher: 0,
            peer_address: addr,
            peer_as: peer_as.as_u32(),
            peer_bgp_id: peer_bgp_id.as_u32(),
            timestamp_secs: (self.now_ms / 1000) as u32,
            timestamp_fraction: 0,
        })
    }

    /// Look up the BGP Identifier of the peer on the far end of `session`
    /// (RFC 4271 section 4.2). Returns `None` for non-BGP sessions or BGP
    /// sessions that have not yet completed the OPEN handshake (the
    /// peer's BGP Identifier is announced in OPEN and recorded by the
    /// FSM at Established).
    ///
    /// Used at every `BgpPeer::advertise_with_originator` call site to
    /// stamp the ORIGINATOR_ID attribute per RFC 4456 section 8 - the
    /// ORIGINATOR_ID carries the BGP Identifier of the originator of
    /// the route in the local AS, which for an iBGP-learned route is
    /// the source peer's BGP Identifier (NOT the route reflector's
    /// own). Looking up the source peer's BGP Identifier at the
    /// egress call site - rather than storing it on every Loc-RIB
    /// route as a private attribute - keeps the Loc-RIB route shape
    /// stable and the lookup O(1) per distinct source session.
    fn session_peer_bgp_id(&self, session: u64) -> Option<RouterId> {
        let state = self.sessions.get(&session)?;
        let SessionState::Bgp { peer, .. } = state else {
            return None;
        };
        peer.peer_bgp_id()
    }

    /// Whether the peer on the far end of `session` is configured as a
    /// route-reflector client of this speaker (RFC 4456 section 5). Used at
    /// every `BgpPeer::advertise_with_originator` call site so the
    /// egress path can apply section 6 rule 2: a route learned FROM a client
    /// is reflected to the non-client iBGP peers as well, not only to
    /// the other clients. False for non-BGP sessions.
    fn session_is_rr_client(&self, session: u64) -> bool {
        let Some(state) = self.sessions.get(&session) else {
            return false;
        };
        let SessionState::Bgp { peer, .. } = state else {
            return false;
        };
        peer.config().route_reflector_client
    }

    /// Whether `session` is an internal (iBGP or confederation-internal)
    /// peer. Mirrors the role the BGP FSM uses to stamp
    /// `RouteOrigin::proto` on installation (0 = eBGP, 1 = iBGP), so
    /// withdrawal-side lookups address the same origin slot. False for
    /// unknown or non-BGP sessions.
    fn session_is_internal(&self, session: u64) -> bool {
        let Some(SessionState::Bgp { peer, .. }) = self.sessions.get(&session) else {
            return false;
        };
        peer.config().peer_role().is_internal()
    }

    /// Emit a BMP Peer Up message (RFC 7854 section 4.10) to the sink,
    /// when configured. Called when a BGP session transitions to
    /// Established.
    ///
    /// The body carries what section 4.10 requires a collector to key
    /// on: the connection's local address (spelled in the peer
    /// header's family, per the V flag), both port numbers, and the
    /// full OPEN PDUs the session exchanged - read back from the FSM's
    /// wire retention, so a collector parsing the OPEN sees the exact
    /// bytes the speakers sent. A session whose embedder never
    /// recorded the endpoints (an embedder without
    /// [`RouterInstance::set_session_endpoints`]) reports the zero
    /// address and port pair section 8.2 assigns to a session with no
    /// transport.
    fn bmp_peer_up(&self, session: u64) {
        let Some(sink) = &self.bmp_sink else {
            return;
        };
        let Some(state) = self.sessions.get(&session) else {
            return;
        };
        let SessionState::Bgp {
            peer,
            bmp_endpoints,
            ..
        } = state
        else {
            return;
        };
        let Some(header) = self.bmp_peer_header(session) else {
            return;
        };
        // The local address follows the peer header's V flag (section
        // 4.10: the field length "as determined by the V flag") - an
        // IPv4-mapped spelling when the peer side is IPv4, the full 16
        // bytes when it is IPv6. A dual-stack socket whose local side
        // family differs from the peer's maps across.
        let local_addr = match (header.peer_flags.is_ipv6(), bmp_endpoints) {
            (true, Some(e)) => match e.local_address {
                IpAddr::V4(b) => {
                    // A v4 local on a v6-flagged message: the IPv4-mapped
                    // IPv6 form spells the same address.
                    let mut a = [0u8; 16];
                    a[10..12].copy_from_slice(&[0xff, 0xff]);
                    a[12..16].copy_from_slice(&b);
                    a
                }
                IpAddr::V6(b) => b,
            },
            (false, Some(e)) => match e.local_address {
                IpAddr::V4(b) => {
                    let mut a = [0u8; 16];
                    a[12..16].copy_from_slice(&b);
                    a
                }
                IpAddr::V6(b) => {
                    // A v6 local on a v4-flagged message: only the
                    // v4-mapped form fits the 4-byte spelling; anything
                    // else has no honest representation, so report the
                    // zero address.
                    let v4_mapped = b[0..10].iter().all(|&x| x == 0) && b[10..12] == [0xff, 0xff];
                    let mut a = [0u8; 16];
                    if v4_mapped {
                        a[12..16].copy_from_slice(&b[12..16]);
                    }
                    a
                }
            },
            (_, None) => [0u8; 16],
        };
        let (local_port, remote_port) = match bmp_endpoints {
            Some(e) => (e.local_port, e.remote_port),
            None => (0, 0),
        };
        let msg = lr_bmp::BmpMessage::peer_up(
            header,
            local_addr,
            local_port,
            remote_port,
            peer.sent_open_wire().unwrap_or(&[]),
            peer.received_open_wire().unwrap_or(&[]),
        );
        if let Ok(bytes) = lr_bmp::BmpCodec::new().encode_vec(&msg) {
            sink(&bytes);
        }
    }

    /// Emit a BMP Peer Down message (RFC 7854 section 4.9) to the sink, when
    /// configured. Called when a BGP session leaves Established.
    ///
    /// The reason ladder, most specific first:
    ///
    /// - The session sent a NOTIFICATION this incarnation: reason 1
    ///   (the local system closed the session), the sent PDU as the
    ///   data. Every deliberate local close queues one (administrative
    ///   shutdown, hold-timer expiry, a malformed UPDATE the receiver
    ///   rejected).
    /// - The peer sent a NOTIFICATION: reason 3 (the remote system
    ///   closed the session), the received PDU as the data.
    /// - The embedder closed through [`Self::close_session_remote`]:
    ///   reason 4 (the remote system closed the session without a
    ///   notification - a peer FIN, a transport failure, a BFD-declared
    ///   unreachable peer).
    /// - Anything else: reason 2 (the local system closed without a
    ///   notification), carrying the FSM event code 0, 0 - "no
    ///   relevant Event code is defined".
    fn bmp_peer_down(&mut self, session: u64) {
        let Some(sink) = &self.bmp_sink else {
            return;
        };
        let (remote_close, sent_pdu, received_pdu) = match self.sessions.get_mut(&session) {
            Some(SessionState::Bgp {
                peer,
                bmp_remote_close,
                ..
            }) => {
                let latched = *bmp_remote_close;
                // Consume the classification: one Peer Down reads it.
                *bmp_remote_close = false;
                (
                    latched,
                    peer.sent_notification_wire().map(<[u8]>::to_vec),
                    peer.received_notification_wire().map(<[u8]>::to_vec),
                )
            }
            _ => (false, None, None),
        };
        let Some(peer) = self.bmp_peer_header(session) else {
            return;
        };
        let (reason, data): (lr_bmp::PeerDownReason, Vec<u8>) = if let Some(pdu) = sent_pdu {
            (lr_bmp::PeerDownReason::LocalCloseNotification, pdu)
        } else if let Some(pdu) = received_pdu {
            (lr_bmp::PeerDownReason::RemoteCloseNotification, pdu)
        } else if remote_close {
            (lr_bmp::PeerDownReason::RemoteClose, Vec::new())
        } else {
            (lr_bmp::PeerDownReason::LocalCloseNoNotification, vec![0, 0])
        };
        let msg = lr_bmp::BmpMessage::peer_down(peer, reason, &data);
        if let Ok(bytes) = lr_bmp::BmpCodec::new().encode_vec(&msg) {
            sink(&bytes);
        }
    }

    /// Emit a BMP Route Monitoring message (RFC 7854 section 4.6) for a route
    /// that just entered the Loc-RIB. The payload is a real BGP
    /// UPDATE carrying the route's own path attributes (mirroring what
    /// the session sent): IPv4 NLRI in the legacy withdrawn/NLRI
    /// section, IPv6 through MP_REACH_NLRI. A BGP header precedes the
    /// UPDATE per section 4.6's per-message framing.
    fn bmp_route_monitor(&self, route: &Route) {
        let Some(sink) = &self.bmp_sink else {
            return;
        };
        // A real BGP UPDATE (RFC 7854 section 4.6 mirrors what the session
        // sent): the route's own path attributes, IPv4 NLRI in the
        // legacy section, IPv6 via MP_REACH_NLRI.
        use lr_bgp::message::update::{Nlri, Update};
        let mut attrs: PathAttributes = route.attributes.clone().into();
        let update = if route.key.family == NlriFamily::IPV4_UNICAST {
            Update {
                withdrawn: Vec::new(),
                attributes: attrs,
                nlri: vec![Nlri {
                    path_id: route.path_id,
                    prefix: route.key.prefix,
                }],
            }
        } else {
            let next_hop = match route.next_hop {
                Some(IpAddr::V4(b)) => lr_bgp::path::MpNextHop::V4(b),
                Some(IpAddr::V6(b)) => lr_bgp::path::MpNextHop::V6Global(b),
                None => lr_bgp::path::MpNextHop::V6Global([0; 16]),
            };
            let mp = lr_bgp::path::MpReach::new(
                route.key.family,
                next_hop,
                vec![Nlri {
                    path_id: route.path_id,
                    prefix: route.key.prefix,
                }],
            );
            attrs.insert(PathAttribute::new(
                PathAttrFlags::new().set_optional(true),
                AttrType::MpReachNlri,
                mp.encode(),
            ));
            Update {
                withdrawn: Vec::new(),
                attributes: attrs,
                nlri: Vec::new(),
            }
        };
        let Ok(bgp_msg) =
            lr_bgp::codec::BgpCodec::new().encode_vec(&lr_bgp::message::BgpMessage::Update(update))
        else {
            return;
        };
        let peer = match self.bmp_peer_header(route.origin.peer) {
            Some(p) => p,
            None => return,
        };
        let msg = lr_bmp::BmpMessage::route_monitoring(peer, &bgp_msg);
        if let Ok(bytes) = lr_bmp::BmpCodec::new().encode_vec(&msg) {
            sink(&bytes);
        }
    }

    /// RFC 7911 path cap currently in force.
    pub fn add_path_max_paths(&self) -> usize {
        self.add_path_max_paths
    }

    /// Enable or disable RFC 7911 Add-Path on one BGP session. Must be
    /// called before the session establishes (the capability is exchanged
    /// in OPEN); later calls are rejected.
    pub fn set_session_add_path(&mut self, h: SessionHandle, enabled: bool) -> Result<(), String> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => {
                if peer.is_established() {
                    return Err(format!(
                        "session {} already established: add-path must be set before start",
                        h.0
                    ));
                }
                peer.config_mut().add_path = enabled;
                Ok(())
            }
            _ => Err(format!("BGP session {} not found", h.0)),
        }
    }

    /// Configure RFC 5549 Extended Next-Hop tuples on a BGP session.
    /// Each tuple is `(NLRI AFI, NLRI SAFI, Nexthop AFI)`; the canonical
    /// entry is `(1, 1, 2)` - IPv4 unicast NLRI resolved over an IPv6
    /// next-hop. Must be called before `start_session` (OPEN negotiation).
    pub fn set_session_extended_next_hop(
        &mut self,
        h: SessionHandle,
        tuples: &[(u16, u8, u16)],
    ) -> Result<(), String> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => {
                if peer.is_established() {
                    return Err(format!(
                        "session {} already established: extended-next-hop must be set before start",
                        h.0
                    ));
                }
                peer.config_mut().extended_next_hop = tuples.to_vec();
                Ok(())
            }
            _ => Err(format!("BGP session {} not found", h.0)),
        }
    }

    /// Override the MP-BGP families advertised in OPEN. Must be called
    /// before `start_session`. Use this to enable IPv6 unicast
    /// (`NlriFamily::IPV6_UNICAST`) alongside the default IPv4 unicast,
    /// or to restrict the session to a single family.
    pub fn set_session_mp_families(
        &mut self,
        h: SessionHandle,
        families: &[NlriFamily],
    ) -> Result<(), String> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => {
                if peer.is_established() {
                    return Err(format!(
                        "session {} already established: mp_families must be set before start",
                        h.0
                    ));
                }
                peer.config_mut().mp_families = families.to_vec();
                Ok(())
            }
            _ => Err(format!("BGP session {} not found", h.0)),
        }
    }

    /// Set the local source address used for next-hop-self egress
    /// (eBGP) and as the protocol identity for Babel/OSPF runtimes.
    /// Must be called before `start_session`. For RFC 5549 ENH egress
    /// over IPv6 the address should be IPv6.
    pub fn set_session_local_address(
        &mut self,
        h: SessionHandle,
        addr: IpAddr,
    ) -> Result<(), String> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => {
                if peer.is_established() {
                    return Err(format!(
                        "session {} already established: local_address must be set before start",
                        h.0
                    ));
                }
                peer.config_mut().local_address = Some(addr);
                Ok(())
            }
            _ => Err(format!("BGP session {} not found", h.0)),
        }
    }

    /// Set the per-session NEXT_HOP egress policy (FRR
    /// `neighbor X next-hop-self [force]` / BIRD `next hop self` /
    /// `next hop keep`): `policy` widens or narrows the role-based
    /// rewrite the advertise path applies. Must be called before
    /// `start_session`; unknown handles or already-established
    /// sessions return Err.
    pub fn set_session_next_hop_policy(
        &mut self,
        h: SessionHandle,
        policy: lr_bgp::NextHopPolicy,
    ) -> Result<(), String> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => {
                if peer.is_established() {
                    return Err(format!(
                        "session {} already established: next_hop_policy must be set before start",
                        h.0
                    ));
                }
                peer.config_mut().next_hop_policy = policy;
                Ok(())
            }
            _ => Err(format!("BGP session {} not found", h.0)),
        }
    }

    /// Set the FRR `bgp default ipv4-unicast` posture for a
    /// single BGP session. When `on` is `true` (the library default -
    /// matches FRR), IPv4 unicast is implicitly active even when
    /// `mp_families` does not list it. When `false`, IPv4 unicast must
    /// be added explicitly to `mp_families` to be active (FRR
    /// `no bgp default ipv4-unicast` with explicit
    /// `address-family ipv4 unicast` activation).
    ///
    /// Must be called before `start_session`. Affects the FSM's
    /// processing of legacy-section IPv4 NLRI, the egress in
    /// `advertise.rs`, End-of-RIB emission, and the families listed
    /// by the Add-Path / LLGR capabilities.
    pub fn set_session_default_ipv4_unicast(
        &mut self,
        h: SessionHandle,
        on: bool,
    ) -> Result<(), String> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => {
                if peer.is_established() {
                    return Err(format!(
                        "session {} already established: default_ipv4_unicast must be set before start",
                        h.0
                    ));
                }
                peer.config_mut().default_ipv4_unicast = on;
                Ok(())
            }
            _ => Err(format!("BGP session {} not found", h.0)),
        }
    }

    /// Set the FRR `neighbor X allowas-in N` / BIRD `allow local as`
    /// tolerance for a single BGP session.
    ///
    /// `tolerance = 0` (the default) rejects any occurrence of the
    /// local AS in a received AS_PATH (RFC 4271 section 9.1.2 AS_PATH loop
    /// check). `tolerance = N > 0` admits a route whose AS_PATH
    /// contains the local AS up to N times (FRR `allowas-in N`,
    /// default N=1). `tolerance = u32::MAX` admits any number (FRR
    /// `allowas-any`). iBGP sessions are exempt (FRR/BIRD scope the
    /// relaxation to eBGP).
    ///
    /// Must be called after `add_session` and before `start_session`;
    /// unknown handles or already-established sessions return Err.
    pub fn set_session_local_as_tolerance(
        &mut self,
        h: SessionHandle,
        tolerance: u32,
    ) -> Result<(), String> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => {
                if peer.is_established() {
                    return Err(format!(
                        "session {} already established: local_as_tolerance must be set before start",
                        h.0
                    ));
                }
                peer.config_mut().local_as_tolerance = tolerance;
                Ok(())
            }
            _ => Err(format!("BGP session {} not found", h.0)),
        }
    }

    /// Enable or disable FRR `neighbor X soft-reconfiguration inbound`
    /// for a BGP session.
    ///
    /// When `on`, the router retains the **pre-policy** view of the
    /// peer's Adj-RIB-In - the raw received routes before the import
    /// hook chain runs - so [`Self::soft_reconfig_inbound`] can apply
    /// a policy reconfiguration without re-fetching from the peer
    /// (`clear ip bgp * soft in`). Off by default (FRR's default; the
    /// cost is duplicate RIB memory per peer).
    ///
    /// Must be called after `add_session` and before `start_session`;
    /// unknown handles or already-established sessions return Err.
    pub fn set_session_soft_reconfig_inbound(
        &mut self,
        h: SessionHandle,
        on: bool,
    ) -> Result<(), String> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => {
                if peer.is_established() {
                    return Err(format!(
                        "session {} already established: soft_reconfig_inbound must be set before start",
                        h.0
                    ));
                }
                peer.config_mut().soft_reconfig_inbound = on;
                Ok(())
            }
            _ => Err(format!("BGP session {} not found", h.0)),
        }
    }

    /// Exchange plane (feature `exchange-plane`): attach the
    /// plane configuration to a single BGP session. The config is
    /// advertised in OPEN (capability 251) and - when the peer also
    /// advertises it with a shared key id - activates the record
    /// attach/detach hooks for the session
    /// (`docs/research/EXCHANGE-PLANE.md`). Sessions without a config
    /// never advertise the capability and are byte-identical to a
    /// build without the feature.
    ///
    /// Must be called after `add_session` and before `start_session`;
    /// unknown handles or already-established sessions return Err.
    #[cfg(feature = "exchange-plane")]
    pub fn set_session_exchange_plane(
        &mut self,
        h: SessionHandle,
        cfg: lr_bgp::extensions::exchange_plane::ExchangePlaneConfig,
    ) -> Result<(), String> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => {
                if peer.is_established() {
                    return Err(format!(
                        "session {} already established: exchange_plane must be set before start",
                        h.0
                    ));
                }
                peer.set_exchange_plane(cfg);
                Ok(())
            }
            _ => Err(format!("BGP session {} not found", h.0)),
        }
    }

    /// Exchange plane (feature `exchange-plane`): the last
    /// verified record set per prefix the session `h` sent us, most
    /// recent first. Empty when the plane never activated for the
    /// session or nothing was received yet.
    #[cfg(feature = "exchange-plane")]
    pub fn exchange_plane_records(
        &self,
        h: SessionHandle,
    ) -> Vec<(
        lr_core::addr::Prefix,
        lr_bgp::extensions::exchange_plane::ExchangeRecord,
    )> {
        self.exchange_plane_state
            .get(&h.0)
            .map(|st| st.records.iter().map(|(k, v)| (*k, v.clone())).collect())
            .unwrap_or_default()
    }

    /// Exchange plane (feature `exchange-plane`): how many record
    /// sets arrived with the Partial bit set on session `h` -
    /// provenance that crossed a non-lr transit speaker (design section 7).
    #[cfg(feature = "exchange-plane")]
    pub fn exchange_plane_partial_transit(&self, h: SessionHandle) -> u64 {
        self.exchange_plane_state
            .get(&h.0)
            .map(|st| st.partial_transit)
            .unwrap_or(0)
    }

    /// FRR `clear ip bgp * soft in`: re-run the full import pipeline
    /// -- the admission gates (RFC 8212, the safety net,
    /// `enforce-first-as`) and the import hook chain - against the
    /// pre-policy Adj-RIB-In for `h`, replacing the session's entries
    /// in the post-policy `adj_rib_in` with the re-imported routes,
    /// and re-selecting every affected prefix.
    ///
    /// Returns the number of routes re-evaluated. No-ops (returns 0)
    /// when the session did not have `soft_reconfig_inbound` enabled
    /// (the pre-policy RIB was not retained), or when the session is
    /// not a known BGP peer.
    pub fn soft_reconfig_inbound(&mut self, h: SessionHandle) -> Result<usize, String> {
        let origin = RouteOrigin {
            proto: u32::from(self.session_is_internal(h.0)),
            peer: h.0,
        };
        // Collect the session's raw routes (clone to release the
        // borrow on `pre_policy_adj_rib_in` before we mutate
        // `adj_rib_in` / `loc_rib` via `reselect`).
        let raw_routes: Vec<Route> = self
            .pre_policy_adj_rib_in
            .iter_origin(origin)
            .cloned()
            .collect();
        if raw_routes.is_empty() {
            return Ok(0);
        }
        // Drop the session's existing post-policy slice - every raw
        // route will be re-imported below.
        let affected_keys: Vec<RouteKey> = self
            .adj_rib_in
            .iter_origin(origin)
            .map(|r| r.key.clone())
            .collect();
        self.adj_rib_in.clear_for(origin);
        // Re-run the import pipeline against every raw route: the
        // admission gates (RFC 8212, the safety net,
        // `enforce-first-as`) first, then the import hook chain - the
        // same sequence a live announcement takes, and the same one
        // FRR's soft reconfiguration walks (its `clear soft in` feeds
        // the retained Adj-RIB-In back through `bgp_update`, which
        // carries the full gate set). The gates are not invariant
        // under a reconfiguration: removing an import policy re-arms
        // the RFC 8212 deny for the peer, and a re-armed safety net
        // rejects the retained routes its rules now match - the
        // re-import must honour both or the policy-less peer's routes
        // keep flowing until a session bounce.
        let hooks = std::mem::take(&mut self.hooks);
        let mut reimported_keys: Vec<RouteKey> = Vec::new();
        for mut route in raw_routes {
            route.age_ms = self.now_ms;
            let is_ebgp = route.protocol == Protocol::Bgp && route.origin.proto == 0;
            // Local policy can admit more cached paths than fit. Apply
            // the negotiated cap while rebuilding, without sending Cease.
            if self.exceeded_paths_limit(&route).is_some()
                || !self.import_admission(&route, is_ebgp)
            {
                continue;
            }
            if matches!(hooks.run_import(&mut route), HookVerdict::Drop) {
                continue;
            }
            let key = route.key.clone();
            let route_origin = route.origin;
            // Only a wire update refreshes a retained path. Reapplying
            // policy can admit a fresh path that was previously rejected.
            if let Some(state) = self.restart_family_mut(h.0, key.family) {
                if let Some(admitted) = state.refreshed.get_mut(&(key.clone(), route.path_id)) {
                    *admitted = true;
                } else if state.marked_stale {
                    let mut attrs: PathAttributes = route.attributes.into();
                    if attrs.has_community(Community::NO_LLGR) {
                        continue;
                    }
                    attrs.insert_community(Community::LLGR_STALE);
                    route.attributes = attrs.into();
                }
            }
            self.adj_rib_in.feed_pre_policy(route_origin, route);
            reimported_keys.push(key);
        }
        self.hooks = hooks;
        // Re-select every affected prefix (the union of old + new).
        let mut all_keys: std::collections::BTreeSet<RouteKey> =
            affected_keys.into_iter().collect();
        all_keys.extend(reimported_keys);
        for key in all_keys {
            self.reselect(&key);
        }
        // Count the post-policy slice for this session.
        let count = self.adj_rib_in.len_for_origin(origin);
        // The slice was cleared and re-imported wholesale: reset the
        // incremental max-prefix counter to the new slice size.
        if let Some(st) = self.max_prefix_state.get_mut(&h.0) {
            st.count = count as u32;
        }
        self.pending_events.push(RouterEvent::Log(format!(
            "session {}: soft reconfiguration inbound - re-evaluated {} routes",
            h.0, count
        )));
        Ok(count)
    }

    /// FRR `clear ip bgp * soft out`: re-run the full egress
    /// pipeline - the RFC 8212 export posture, the well-known
    /// community gates, the non-transitive stripping, the export
    /// hook chain and the originator stamping - for every family
    /// session `h` carries, against the current Loc-RIB. Routes the
    /// fresh policy no longer permits are withdrawn; the ones it
    /// permits are re-advertised with the fresh attributes. Unlike
    /// [`Self::soft_reconfig_inbound`] this needs no negotiation with
    /// the peer: the sender re-derives its own Adj-RIB-Out.
    ///
    /// Locally originated routes (which never passed an Adj-RIB-In)
    /// are covered by the pass - a tightened export policy stops
    /// announcing them here instead of waiting for an unrelated
    /// Loc-RIB change to re-run the pipeline for that prefix.
    ///
    /// Returns the number of routes re-advertised. `Err` when the
    /// session is not a known BGP peer.
    pub fn soft_reconfig_outbound(&mut self, h: SessionHandle) -> Result<usize, String> {
        let families: Vec<NlriFamily> = match self.sessions.get(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => peer.config().mp_families.clone(),
            _ => return Err(format!("BGP session {} not found", h.0)),
        };
        let mut re_advertised = 0;
        for family in families {
            re_advertised += self.reannounce_to_session(h.0, family, false);
        }
        if re_advertised > 0 {
            self.pending_events.push(RouterEvent::Log(format!(
                "session {}: soft reconfiguration outbound - re-advertised {} routes",
                h.0, re_advertised
            )));
        }
        Ok(re_advertised)
    }

    /// Return the **pre-policy** Adj-RIB-In snapshot for `h` - the
    /// raw received routes (before the safety net or import hook
    /// chain ran), retained only when `soft_reconfig_inbound` is on
    /// for the session (W2.4 - FRR `neighbor X soft-reconfiguration
    /// inbound`). Returns an empty vec when the session is unknown
    /// or has no pre-policy routes retained.
    pub fn adj_rib_in_snapshot(&self, h: SessionHandle) -> Vec<Route> {
        let origin = RouteOrigin {
            proto: u32::from(self.session_is_internal(h.0)),
            peer: h.0,
        };
        self.pre_policy_adj_rib_in
            .iter_origin(origin)
            .cloned()
            .collect()
    }

    /// Originate a local route (e.g. from `network` statements): injects it
    /// into Loc-RIB and advertises it to all suitable BGP peers.
    pub fn originate(&mut self, prefix: Prefix, next_hop: Option<IpAddr>) -> RouteKey {
        self.originate_family(prefix, NlriFamily::IPV4_UNICAST, next_hop)
    }

    /// Originate a route for an explicit address family. Use this for
    /// IPv6 unicast (`NlriFamily::IPV6_UNICAST`) or any other MP-BGP
    /// family the session speaks. The IPv4 unicast convenience wrapper
    /// [`Self::originate`] covers the historical single-family case.
    pub fn originate_family(
        &mut self,
        prefix: Prefix,
        family: NlriFamily,
        next_hop: Option<IpAddr>,
    ) -> RouteKey {
        let route = self.build_originated_route(prefix, family, next_hop);
        self.install_originated(route)
    }

    /// Build the [`Route`] object that [`Self::originate_family`] /
    /// [`Self::originate_family_with_route_map`] install into the
    /// Loc-RIB. The route carries the canonical locally-originated
    /// attribute set (`ORIGIN = IGP`, empty `AS_PATH`, `NEXT_HOP` on
    /// IPv4 unicast) and is ready for a route-map to mutate.
    ///
    /// Factored out of `originate_family` so the route-map variant
    /// can build the route, run the route-map's `evaluate` against
    /// it (which may rewrite `LOCAL_PREF` / `MED` / `AS_PATH` /
    /// communities / `NEXT_HOP` / `metric` / `tag`), and then install
    /// the mutated route - without duplicating the attribute
    /// construction between the two paths.
    fn build_originated_route(
        &self,
        prefix: Prefix,
        family: NlriFamily,
        next_hop: Option<IpAddr>,
    ) -> Route {
        let key = RouteKey::new(prefix, family);
        let mut attrs = PathAttributes::new();
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_transitive(true),
            AttrType::Origin,
            vec![0], // IGP
        ));
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_transitive(true),
            AttrType::AsPath,
            Vec::new(), // empty AS_PATH: locally originated
        ));
        // IPv4 unicast uses the well-known NEXT_HOP attribute; every
        // other family is carried by MP_REACH_NLRI. The egress path will
        // synthesize the correct attribute from `next_hop` regardless of
        // where it lives, but populating it here keeps the Loc-RIB route
        // self-describing for tools that snapshot it directly.
        if family == NlriFamily::IPV4_UNICAST {
            if let Some(nh) = next_hop {
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_transitive(true),
                    AttrType::NextHop,
                    match nh {
                        IpAddr::V4(b) => b.to_vec(),
                        IpAddr::V6(b) => b.to_vec(),
                    },
                ));
            }
        }
        Route {
            key,
            origin: RouteOrigin { proto: 2, peer: 0 }, // 2 = locally originated
            protocol: Protocol::Bgp,
            preference: lr_core::rib::Preference::new(lr_core::rib::BGP_ADMIN_DISTANCE_LOCAL, 0),
            next_hop,
            attributes: attrs.into(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    /// Install a locally originated [`Route`] into the Loc-RIB,
    /// record it on the originated set, emit a `RouteInstalled`
    /// event, and run the export pipeline so the Adj-RIB-Out picks
    /// it up. Shared between [`Self::originate_family`],
    /// [`Self::originate_family_with_route_map`],
    /// [`Self::originate_with_attributes`] and
    /// [`Self::originate_labeled`].
    ///
    /// A key only peer paths contribute to re-runs the merged
    /// decision process instead of the direct install: the wholesale
    /// `install_set` of the single new route evicted every peer path
    /// for the key from the Loc-RIB (an Add-Path runner-up, a second
    /// peer's path) until the next event re-ranked the key. The
    /// reselect the redistribution path runs keeps the peer
    /// contributions ranked alongside the origination - every
    /// candidate is a BGP path, the originated copy (`proto == 2`)
    /// wins the BGP layer, and the peer paths keep their Loc-RIB
    /// slots.
    ///
    /// A key a *non-BGP* surface also contributes to (a static, a
    /// connected route, a protocol-direct OSPF/Babel route) keeps the
    /// direct install: the merged ranking for a mixed set reduces to
    /// the zebra-layer winner, whose distance order could drop the
    /// originated path from the export set, but a `network`
    /// statement must keep advertising its route while the other
    /// protocol wins the forwarding slot (bgpd still advertises its
    /// locally originated path when zebra prefers the OSPF copy -
    /// the shape `direct_ospf_route_is_not_exported_to_bgp_without_a_pipe`
    /// pins).
    fn install_originated(&mut self, route: Route) -> RouteKey {
        let key = route.key.clone();
        self.originated.insert(key.clone(), route.clone());
        if self.peer_paths_only_hold(&key) {
            self.reselect(&key);
            return key;
        }
        self.loc_rib.install_set(&key, vec![route.clone()]);
        self.pending_events
            .push(RouterEvent::RouteInstalled(route.clone()));
        // Push the originated route through any matching redistribution
        // pipe and the BMP route monitor - the post-install steps the
        // static/connected fast paths and `apply_selection` both run.
        // Without this, a route originated while no peer path competes
        // for the key (the daemon's `--network` on a fresh daemon)
        // never reached a pipe or the monitor: the fast path skipped
        // both, and neither re-ran until an unrelated event re-ranked
        // the key.
        self.redistribute_route(&route);
        self.bmp_route_monitor(&route);
        self.export_selection(&key, &[route]);
        key
    }

    /// Originate a route for an explicit address family, applying a
    /// route-map (RFC 4271 section 9.1.2.1 - FRR `network PREFIX route-map
    /// NAME`) at origination. The route-map's `set` actions
    /// (`SetLocalPref` / `SetMed` / `PrependAs` / `AddCommunity` /
    /// `SetNextHop` / `SetMetric` / `SetTag`) are applied to the
    /// locally originated route **before** it enters the Loc-RIB, so
    /// the modified attributes flow through every Adj-RIB-Out (the
    /// per-session export policy is unchanged). The route-map's
    /// `permit` / `deny` verdict gates origination: a `deny`
    /// verdict suppresses the route entirely (returns `None`), a
    /// `permit` verdict with no sets installs the route unchanged
    /// (equivalent to [`Self::originate_family`]), and a fall-
    /// through (no entry matched) also suppresses - FRR's route-maps
    /// end in an implicit deny, so `bgp_static_update` withdraws the
    /// route when `route_map_apply` returns `RMAP_DENYMATCH`.
    ///
    /// This is the FRR `network PREFIX route-map NAME` semantic: the
    /// route-map is evaluated **once** at origination, not per-peer
    /// at export, and only a matching `permit` entry originates the
    /// route. Embedders wanting per-peer policy on a locally
    /// originated route still use the `[[peer]] import = "..."` /
    /// `export = "..."` surface; the per-network route-map is the
    /// hook for origin-wide attribute rewriting.
    ///
    /// Returns `Some(RouteKey)` when the route was originated
    /// (route-map permitted), `None` when the route-map denied or
    /// fell through (RFC 4271 section 9.1.2.1: a route whose network
    /// statement's route-map denies is not originated).
    pub fn originate_family_with_route_map(
        &mut self,
        prefix: Prefix,
        family: NlriFamily,
        next_hop: Option<IpAddr>,
        route_map: &lr_policy::RouteMap,
        resolver: &dyn lr_policy::action::MatchResolver,
    ) -> Option<RouteKey> {
        let mut route = self.build_originated_route(prefix, family, next_hop);
        match route_map.evaluate(&mut route, resolver) {
            Some(true) => {
                // Route-map permitted (sets applied): install the
                // route (RFC 4271 section 9.1.2.1).
                Some(self.install_originated(route))
            }
            Some(false) | None => {
                // Route-map denied, or no entry matched - FRR
                // route-maps end in an implicit deny, so both
                // suppress origination (RFC 4271 section 9.1.2.1). The
                // daemon's own policy surface follows the same
                // rule (`PolicySet::evaluate_bound` treats a
                // fall-through as deny).
                None
            }
        }
    }

    /// Originate a route with an explicit attribute set (the BMP
    /// collector and MRT restore paths: observation feeds the Loc-RIB
    /// with the attributes exactly as received). NEXT_HOP is injected
    /// only when the caller's set does not already carry one.
    pub fn originate_with_attributes(
        &mut self,
        prefix: Prefix,
        family: NlriFamily,
        next_hop: Option<IpAddr>,
        attributes: lr_core::attr::Attributes,
    ) -> RouteKey {
        let key = RouteKey::new(prefix, family);
        let mut attrs: PathAttributes = attributes.into();
        if next_hop.is_some() && attrs.next_hop().is_none() {
            if let Some(nh) = next_hop {
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_transitive(true),
                    AttrType::NextHop,
                    match nh {
                        IpAddr::V4(b) => b.to_vec(),
                        IpAddr::V6(b) => b.to_vec(),
                    },
                ));
            }
        }
        let route = Route {
            key: key.clone(),
            origin: RouteOrigin { proto: 2, peer: 0 }, // 2 = locally originated
            protocol: Protocol::Bgp,
            preference: lr_core::rib::Preference::new(lr_core::rib::BGP_ADMIN_DISTANCE_LOCAL, 0),
            next_hop,
            attributes: attrs.into(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        self.install_originated(route)
    }

    /// Originate a labelled BGP route (RFC 8277). The label stack is
    /// stored under the private `LrMplsLabelStack` attribute so egress
    /// encoding can put it back into the labelled NLRI. The family must
    /// be `IPV4_LABELED_UNICAST` or `IPV6_LABELED_UNICAST`; for any other
    /// family this falls back to plain origination (the label stack is
    /// silently dropped, matching the conservative behaviour of BIRD's
    /// `route` filter when MPLS is not in scope).
    #[cfg(feature = "labeled_unicast")]
    pub fn originate_labeled(
        &mut self,
        prefix: Prefix,
        family: NlriFamily,
        label_stack: lr_mpls::LabelStack,
        next_hop: Option<IpAddr>,
    ) -> RouteKey {
        if !family.is_labeled_unicast() {
            // Defensive: caller passed a non-labelled family. Originate
            // the route without the label stack rather than panicking.
            return self.originate_family(prefix, family, next_hop);
        }
        let key = RouteKey::new(prefix, family);
        let mut attrs = PathAttributes::new();
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_transitive(true),
            AttrType::Origin,
            vec![0], // IGP
        ));
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_transitive(true),
            AttrType::AsPath,
            Vec::new(), // empty AS_PATH: locally originated
        ));
        attrs.set_label_stack(&label_stack);
        let route = Route {
            key: key.clone(),
            origin: RouteOrigin { proto: 2, peer: 0 },
            protocol: Protocol::Bgp,
            preference: lr_core::rib::Preference::new(lr_core::rib::BGP_ADMIN_DISTANCE_LOCAL, 0),
            next_hop,
            attributes: attrs.into(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        self.install_originated(route)
    }

    /// Remove a locally originated route and withdraw it everywhere
    /// (FRR `no network ...`, BIRD removing the protocol's static route).
    ///
    /// The decision process re-runs for the prefix (RFC 4271 section 9.1.2): a
    /// peer path that was ranked below the originated route is restored,
    /// and an empty candidate set withdraws the prefix from every session
    /// (via `apply_selection`). Any redistribution-sourced copy of the
    /// route is flushed first - its source (this originated route) is
    /// gone.
    ///
    /// Returns `true` when a locally originated route was removed and
    /// `false` when the key was not locally originated (never
    /// `originate`d, or already unoriginated) - nothing changes in that
    /// case, matching FRR/BIRD `no network` on an absent statement.
    pub fn unoriginate(&mut self, key: &RouteKey) -> bool {
        if let Some(originated) = self.originated.remove(key) {
            // Flush the redistributed BGP copy whose source was this
            // originated route.
            self.unredistribute_route_sourced_by(key, originated.origin.peer);
            // Re-run selection: a beaten peer path comes back, or the
            // empty ranking withdraws the prefix everywhere.
            self.reselect(key);
            true
        } else {
            false
        }
    }

    /// Install a static route into the Loc-RIB (BIRD `protocol static
    /// { route; }`, FRR `ip route <prefix> <next-hop>`). The route's
    /// `protocol` is [`Protocol::Static`]; its admin distance is 1
    /// (FRR's default for static); its metric is the operator-
    /// configured value (default 0). The route is tracked in the
    /// router's static-route map so [`Self::uninstall_static`] can
    /// remove it and the daemon's reload path can re-apply the table
    /// wholesale.
    ///
    /// A static route wins over every other protocol except Connected
    /// (admin distance 0) and competes with BGP-originated routes
    /// (FRR's local distance 200) by admin distance - the FRR/BIRD
    /// model. When `next_hop` is `None`, the route is a blackhole (FRR
    /// `ip route <prefix> Null0`, BIRD `route <prefix> blackhole`).
    pub fn install_static(
        &mut self,
        prefix: Prefix,
        family: NlriFamily,
        next_hop: Option<IpAddr>,
        metric: u32,
        tag: Option<u32>,
    ) -> RouteKey {
        let key = RouteKey::new(prefix, family);
        let route = Route {
            key: key.clone(),
            origin: RouteOrigin { proto: 2, peer: 0 },
            protocol: Protocol::Static,
            preference: lr_core::rib::Preference::new(
                Protocol::Static.default_admin_distance(),
                metric,
            ),
            next_hop,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag,
        };
        self.static_routes.insert(key.clone(), route.clone());
        if self.other_contribution_present(&key, LocalContribution::Static) {
            // Another surface already contributes to this key: the
            // merged decision process ranks every contribution
            // (the reselect the redistribution and protocol-runtime
            // paths run), so the events, the redistribution pipe, the
            // BMP monitor and the egress diff all run against the
            // fresh ranking - the wholesale `install_set` of the
            // single static would instead drop every other path for
            // the key from the Loc-RIB.
            self.reselect(&key);
            return key;
        }
        self.loc_rib.install_set(&key, vec![route.clone()]);
        self.pending_events
            .push(RouterEvent::RouteInstalled(route.clone()));
        // Push the static through any matching `[[redistribute]]
        // static -> bgp|ospf|ospf3` pipe - the existing
        // `apply_cross_protocol_config` order installs pipes BEFORE
        // static routes, so the pipes' startup-time Loc-RIB scan
        // (see [`Self::add_redistribution_pipe`]) does not see the
        // static. Without this call the static would sit in the
        // Loc-RIB without ever being re-originated into the target
        // protocol, breaking the BIRD `redistribute static` / FRR
        // `redistribute static` parity.
        self.redistribute_route(&route);
        self.bmp_route_monitor(&route);
        self.export_selection(&key, &[route]);
        key
    }

    /// Remove a previously-installed static route. Returns `true` when
    /// a static route was removed and `false` when the key was not a
    /// static route (matching `unoriginate`'s contract for BGP
    /// originated routes).
    pub fn uninstall_static(&mut self, key: &RouteKey) -> bool {
        if let Some(static_route) = self.static_routes.remove(key) {
            self.unredistribute_route_sourced_by(key, static_route.origin.peer);
            self.reselect(key);
            true
        } else {
            false
        }
    }

    /// Read-only access to the operator-configured static routes -
    /// the daemon's reload path diffs the configured set against
    /// this map and removes dropped entries.
    pub fn static_routes(&self) -> &BTreeMap<RouteKey, Route> {
        &self.static_routes
    }

    /// Install one interface-connected route (BIRD `protocol direct`,
    /// FRR `redistribute connected`). The route's `protocol` is
    /// [`Protocol::Connected`]; its admin distance is 0 (the FRR/BIRD
    /// default for directly-connected networks) so it wins over a
    /// static route of the same prefix (admin distance 1) and competes
    /// with the dynamic protocols' lower preferences only by admin
    /// distance - exactly the priority table every routing daemon
    /// implements. The route's `tag` slot is left at `None` (the tag
    /// is operator-controlled via `[[redistribute]] tag`); the
    /// interface attribution is carried in the route's `origin.peer`
    /// field as a small opaque stable id the daemon allocates per
    /// interface.
    ///
    /// The route is tracked in the router's connected-route map so
    /// [`Self::uninstall_connected`] can remove it and the daemon's
    /// reload path can diff old vs new (interface address changes
    /// drive a re-enumeration).
    ///
    /// A connected route with a blackhole `next_hop = None` is
    /// permitted (a point-to-point /32 or /128 the kernel reports
    /// without a gateway). When `next_hop` is `Some`, it is the
    /// interface's own address - the route is the network the
    /// interface sits on.
    pub fn install_connected(
        &mut self,
        prefix: Prefix,
        family: NlriFamily,
        next_hop: Option<IpAddr>,
        metric: u32,
        if_id: u64,
    ) -> RouteKey {
        let key = RouteKey::new(prefix, family);
        let route = Route {
            key: key.clone(),
            // `RouteOrigin::proto` convention (stamped by the BGP
            // session at fsm.rs, consulted by best_path): 0 = eBGP-
            // learned, 1 = iBGP-learned, 2 = locally originated
            // (networks, aggregates, redistributed copies, static),
            // 3 = connected. The `Protocol` field, not this tag, is
            // what names the route's source on the operator surface.
            origin: RouteOrigin {
                proto: 3,
                peer: if_id,
            },
            protocol: Protocol::Connected,
            preference: lr_core::rib::Preference::new(
                Protocol::Connected.default_admin_distance(),
                metric,
            ),
            next_hop,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        self.connected_routes.insert(key.clone(), route.clone());
        if self.other_contribution_present(&key, LocalContribution::Connected) {
            // Same shape as [`Self::install_static`]: a key another
            // surface contributes to re-ranks through the merged
            // decision process, so the Loc-RIB set, the events, the
            // redistribution pipe, the BMP monitor and the egress
            // diff all reflect the fresh ranking.
            self.reselect(&key);
            return key;
        }
        self.loc_rib.install_set(&key, vec![route.clone()]);
        self.pending_events
            .push(RouterEvent::RouteInstalled(route.clone()));
        // Push the connected route through any matching
        // `[[redistribute]] connected -> bgp|ospf|ospf3` pipe -
        // mirrors the `install_static` call so a connected route the
        // daemon enumerates from the kernel interface table at startup
        // flows into the target protocol without waiting for a
        // reselect (the BIRD `redistribute direct` / FRR
        // `redistribute connected` parity).
        self.redistribute_route(&route);
        self.bmp_route_monitor(&route);
        self.export_selection(&key, &[route]);
        key
    }

    /// Remove a previously-installed connected route. Returns `true`
    /// when a connected route was removed and `false` when the key was
    /// not a connected route (matching [`Self::uninstall_static`]'s
    /// contract for static routes).
    pub fn uninstall_connected(&mut self, key: &RouteKey) -> bool {
        if let Some(connected) = self.connected_routes.remove(key) {
            self.unredistribute_route_sourced_by(key, connected.origin.peer);
            self.reselect(key);
            true
        } else {
            false
        }
    }

    /// Read-only access to the kernel-enumerated connected routes -
    /// the daemon's reload path diffs the freshly-enumerated set
    /// against this map and removes entries that disappeared (interface
    /// address removed, interface deleted) and installs ones that
    /// appeared (DHCP lease, manual `ip addr add`).
    pub fn connected_routes(&self) -> &BTreeMap<RouteKey, Route> {
        &self.connected_routes
    }

    /// The keys of every route the daemon originated locally
    /// (`originate` / `originate_family` / `originate_with_attributes`
    /// / `originate_labeled`), in stable [`RouteKey`] order. Intended
    /// for the daemon-wide graceful drain: the worker
    /// snapshot this returns is the work queue the drain walks at the
    /// configured rate. The returned `Vec` owns the keys so the caller
    /// can drop the router read lock before calling [`Self::unoriginate`].
    pub fn originated_keys(&self) -> Vec<RouteKey> {
        self.originated.keys().cloned().collect()
    }

    /// The prefixes of every registered BGP route aggregate (RFC
    /// 4271 section 9.2.2.2), in stable prefix order. Mirrors
    /// [`Self::originated_keys`] for the drain worker: the snapshot
    /// is the queue; the caller drops the lock before calling
    /// [`Self::remove_aggregate`].
    pub fn aggregate_prefixes(&self) -> Vec<lr_core::addr::Prefix> {
        self.aggregates.keys().copied().collect()
    }

    /// Register a BGP route aggregate (RFC 4271 section 9.2.2.2) with the
    /// default options (`summary_only = false`, `as_set = false`):
    /// the aggregate is originated with a zeroed AS_PATH,
    /// ATOMIC_AGGREGATE, and AGGREGATOR attributes while at least one
    /// more-specific route is present in the Loc-RIB, and withdrawn
    /// when the last specific disappears. Both the specific and the
    /// aggregate are advertised to peers.
    ///
    /// This is the BIRD `aggregate` / FRR `aggregate-address` equivalent
    /// for the no-qualifier form. Use [`Self::add_aggregate_with_options`]
    /// for the FRR `aggregate-address ... summary-only` / `... as-set`
    /// qualifier forms.
    pub fn add_aggregate(&mut self, prefix: lr_core::addr::Prefix) {
        self.aggregates.insert(prefix, AggregateOptions::default());
        self.recompute_aggregates();
    }

    /// Register a BGP route aggregate (RFC 4271 section 9.2.2.2) with the
    /// supplied [`AggregateOptions`]. Re-registering an existing prefix
    /// replaces its options (matches FRR's last-write-wins semantics
    /// when the same `aggregate-address` line appears twice in a
    /// config). The aggregate's presence/withdrawal follows the same
    /// rule as [`Self::add_aggregate`]; the options shape the
    /// aggregate's AS_PATH construction and the suppression of
    /// more-specific routes from the Adj-RIB-Out.
    ///
    /// When the `summary_only` flag changes (turning suppression on or
    /// off), the more-specific routes' export pipeline must be re-flushed
    /// for the change to take effect on the Adj-RIB-Out - the
    /// per-prefix `export_work_for` was last computed against the old
    /// flag, and the router does not auto-flush every affected prefix
    /// when an aggregate is re-registered. This method walks the
    /// Loc-RIB for every prefix more-specific than `prefix` and re-runs
    /// `export_selection` for each, so turning `summary_only` on
    /// produces the per-peer withdrawals and turning it off produces
    /// the per-peer re-advertisements.
    pub fn add_aggregate_with_options(
        &mut self,
        prefix: lr_core::addr::Prefix,
        options: AggregateOptions,
    ) {
        let prev_summary_only = self
            .aggregates
            .get(&prefix)
            .map(|o| o.summary_only)
            .unwrap_or(false);
        self.aggregates.insert(prefix, options);
        self.recompute_aggregates();
        // When `summary_only` changed, the more-specific routes' export
        // state was last computed against the old flag. Walk the
        // Loc-RIB for every prefix more-specific than `prefix` and
        // re-run `export_selection` for each so the Adj-RIB-Out diff
        // reflects the new suppression policy (withdrawals when
        // turning on, re-advertisements when turning off).
        if prev_summary_only != options.summary_only {
            self.reflush_summary_only_specifics(&prefix);
        }
    }

    /// Re-run [`Self::export_selection`] for every Loc-RIB prefix more-
    /// specific than `agg`. Used by [`Self::add_aggregate_with_options`]
    /// when the `summary_only` flag changes - the more-specific routes'
    /// export state was last computed against the old flag, and the
    /// router needs a fresh `export_work_for` for each affected prefix
    /// so the Adj-RIB-Out diff reflects the new suppression policy.
    fn reflush_summary_only_specifics(&mut self, agg: &lr_core::addr::Prefix) {
        // Collect the affected (key, ranked) pairs first to avoid
        // borrowing self.loc_rib while we mutate it inside
        // `export_selection`. `iter_sets` returns owned
        // `(key, ranked set)` pairs (Add-Path included).
        let affected: Vec<(RouteKey, Vec<Route>)> = self
            .loc_rib
            .iter_sets()
            .into_iter()
            .filter(|(k, _)| agg.contains_prefix(&k.prefix) && k.prefix.prefix_len > agg.prefix_len)
            .collect();
        for (key, ranked) in affected {
            self.export_selection(&key, &ranked);
        }
    }

    /// Remove a registered aggregate. The aggregate route (if currently
    /// originated) is withdrawn.
    pub fn remove_aggregate(&mut self, prefix: &lr_core::addr::Prefix) {
        if self.aggregates.remove(prefix).is_some() {
            // Withdraw the aggregate if it was originated.
            let family = match prefix.addr {
                lr_core::addr::IpAddr::V4(_) => NlriFamily::IPV4_UNICAST,
                lr_core::addr::IpAddr::V6(_) => NlriFamily::IPV6_UNICAST,
            };
            let key = RouteKey::new(*prefix, family);
            self.unoriginate(&key);
        }
    }

    /// True when `key`'s prefix is more-specific than a registered
    /// `summary_only` aggregate (RFC 4271 section 9.2.2.2 c) - the route must
    /// not be exported to any peer; only the aggregate is advertised.
    /// The aggregate's own prefix is not more-specific than itself, so
    /// the aggregate escapes this filter. Used by [`Self::export_work_for`]
    /// to suppress the more-specific routes from the Adj-RIB-Out while
    /// leaving the Loc-RIB untouched.
    fn summary_only_suppresses(&self, key: &RouteKey) -> bool {
        self.aggregates.iter().any(|(agg, opts)| {
            opts.summary_only
                && agg.contains_prefix(&key.prefix)
                && key.prefix.prefix_len > agg.prefix_len
        })
    }

    /// Scan the Loc-RIB for routes more specific than each registered
    /// aggregate. Originates or withdraws aggregate routes as needed.
    /// When an aggregate carries [`AggregateOptions::as_set`], the
    /// aggregate's AS_PATH is rebuilt with an `AS_SET` segment
    /// enumerating every AS that contributed a more-specific route
    /// (RFC 4271 section 9.2.2.2 d); the aggregate is re-originated when the
    /// contributing-AS set changes so the wire AS_SET tracks the live
    /// Loc-RIB.
    ///
    /// The full pass runs when the aggregate table itself changes
    /// ([`Self::add_aggregate`], [`Self::add_aggregate_with_options`]);
    /// a Loc-RIB change for one key goes through
    /// [`Self::recompute_aggregates_for`], which re-evaluates only
    /// the aggregates the changed prefix can affect.
    fn recompute_aggregates(&mut self) {
        if self.aggregates.is_empty() {
            return;
        }
        // Collect the aggregate list with its options first to avoid
        // borrowing self while we mutate it below.
        let aggregates: Vec<(lr_core::addr::Prefix, AggregateOptions)> =
            self.aggregates.iter().map(|(p, o)| (*p, *o)).collect();
        for (agg, options) in &aggregates {
            self.recompute_aggregate(agg, options);
        }
    }

    /// Recompute only the aggregates whose covered range includes
    /// `changed` - the aggregates whose contributing set a Loc-RIB
    /// change for that one key can affect. Every other aggregate's
    /// contributing set is untouched by the change, so re-evaluating
    /// it would reach the same verdict.
    ///
    /// The aggregate's own prefix counts as covered: `unoriginate`
    /// re-enters the decision process through `reselect`, and the
    /// re-origination rides on the recompute that re-entry triggers.
    fn recompute_aggregates_for(&mut self, changed: &RouteKey) {
        if self.aggregates.is_empty() {
            return;
        }
        let aggregates: Vec<(lr_core::addr::Prefix, AggregateOptions)> = self
            .aggregates
            .iter()
            .filter(|(agg, _)| agg.contains_prefix(&changed.prefix))
            .map(|(p, o)| (*p, *o))
            .collect();
        for (agg, options) in &aggregates {
            self.recompute_aggregate(agg, options);
        }
    }

    /// Re-evaluate one aggregate against the live Loc-RIB: originate
    /// it while at least one more-specific route is present, withdraw
    /// it when the last specific disappears, and rebuild the RFC 4271
    /// section 9.2.2.2 d AS_SET when the contributing-AS set shifts.
    fn recompute_aggregate(&mut self, agg: &lr_core::addr::Prefix, options: &AggregateOptions) {
        let family = match agg.addr {
            lr_core::addr::IpAddr::V4(_) => NlriFamily::IPV4_UNICAST,
            lr_core::addr::IpAddr::V6(_) => NlriFamily::IPV6_UNICAST,
        };
        let key = RouteKey::new(*agg, family);
        // The more-specific routes that fall inside this aggregate
        // (the contributing routes for AS_SET construction and the
        // presence/withdraw decision). Range-bounded: the previous
        // shape snapshotted the whole Loc-RIB (best route of every
        // key, attributes cloned) once per re-select - an O(R) walk
        // every imported route paid during a convergence with a
        // registered aggregate.
        //
        // Only an `as_set` aggregate needs the routes themselves -
        // the RFC 4271 section 9.2.2.2 d construction input. Every other
        // aggregate needs the presence + ORIGIN verdict alone, so it
        // takes the lean origin walk instead of the attribute-clone
        // walk; the contributing walk is O(paths under the
        // aggregate), the cost FRR's aggregate maintenance pays per
        // update as well.
        let contributing: Vec<(lr_core::addr::Prefix, lr_bgp::path::PathAttributes)> =
            if options.as_set {
                self.loc_rib
                    .iter_best_more_specific(agg, family)
                    .into_iter()
                    .map(|r| (r.key.prefix, r.attributes.clone().into()))
                    .collect()
            } else {
                Vec::new()
            };
        // RFC 4271 section 9.2.2.2 ORIGIN rule: any contributing route with
        // ORIGIN INCOMPLETE makes the aggregate INCOMPLETE; otherwise
        // any EGP contributor makes it EGP; only when every
        // contributor is IGP does the aggregate carry IGP. FRR's
        // aggregate maintenance counts the same two flags on every
        // walk, `as_set` or not. The contributing routes are already
        // in hand under `as_set`; without it the lean origin walk
        // supplies both the presence verdict and the two flags.
        let origin_summary = if options.as_set {
            let mut s = lr_rib::loc_rib::OriginSummary::default();
            for (_, attrs) in &contributing {
                s.count += 1;
                match attrs.origin().map(|o| o.0) {
                    Some(lr_bgp::path::OriginKind::Incomplete) => s.incomplete = true,
                    Some(lr_bgp::path::OriginKind::Egp) => s.egp = true,
                    _ => {}
                }
            }
            s
        } else {
            self.loc_rib.origin_summary_more_specific(
                agg,
                family,
                lr_core::attr::AttrTag(lr_bgp::path::AttrType::Origin.to_u8()),
            )
        };
        let has_specific = origin_summary.count > 0;
        let aggregate_origin: u8 = if origin_summary.incomplete {
            lr_bgp::path::OriginKind::Incomplete as u8
        } else if origin_summary.egp {
            lr_bgp::path::OriginKind::Egp as u8
        } else {
            lr_bgp::path::OriginKind::Igp as u8
        };
        // RFC 4271 section 9.2.2.2: the AGGREGATOR carries "the AS number and
        // BGP Identifier of the last BGP speaker that performed route
        // aggregation". The identity comes from a live session, falling
        // back to the one cached from the first BGP session the
        // instance ever had - an aggregate computed with every peer
        // torn down (or a pure-origination instance) still names the
        // speaker. With no identity ever known the attribute is
        // omitted: it is optional (RFC 4271 section 4.3), and the historical
        // `(AS 0, 0.0.0.0)` fallback put an AS 0 on the wire - RFC
        // 7607 forbids emitting it, and a compliant peer answers by
        // discarding the whole route.
        let aggregator_identity = self
            .sessions
            .values()
            .find_map(|s| match s {
                SessionState::Bgp { peer, .. } => {
                    Some((peer.config().local_as.as_u32(), peer.config().local_bgp_id))
                }
                _ => None,
            })
            .or(self.bgp_speaker_identity);
        let already_originated = self.originated.contains_key(&key);
        // RFC 4271 section 9.2.2.2 d: when `as_set` is set, the aggregate's
        // AS_PATH carries an `AS_SET` segment enumerating every AS
        // that contributed a more-specific route. The set is rebuilt
        // from the contributing routes' AS_PATHs on every recompute;
        // a single segment holds the unique ASes in stable ascending
        // order so the wire encoding is deterministic for a given
        // Loc-RIB (RFC 4271 section 5.1.2 does not constrain the order,
        // but BIRD sorts the set numerically - match that to keep
        // tests stable and the wire diff-free across recomputes).
        let contributing_ases: Vec<lr_core::addr::Asn> = if options.as_set {
            let mut set: BTreeSet<u32> = BTreeSet::new();
            for (_, attrs) in &contributing {
                if let Some(path) = attrs.as_path() {
                    for seg in &path.segments {
                        // AS_SEQUENCE / AS_SET members both contribute
                        // their AS numbers; AS_CONFED_* segments are
                        // local to the confederation and do not cross
                        // the aggregate boundary (RFC 5065 section 6).
                        if matches!(
                            seg.kind,
                            lr_bgp::path::AsPathType::Sequence | lr_bgp::path::AsPathType::Set
                        ) {
                            for asn in &seg.ases {
                                set.insert(asn.as_u32());
                            }
                        }
                    }
                }
            }
            set.into_iter().map(lr_core::addr::Asn).collect()
        } else {
            Vec::new()
        };
        // Re-originate the aggregate when a wire-shape input shifted:
        // the AS_SET under `as_set` (the contributing ASes move as
        // specifics come and go) or the section 9.2.2.2 ORIGIN (a specific
        // whose origin flips IGP -> INCOMPLETE with an unchanged
        // contributing-AS set). The re-origination path is
        // `unoriginate` followed by the standard originate path
        // below, mirroring the summary-only / withdraw + re-install
        // cycle a config reload drives.
        let needs_re_originate = already_originated
            && match self.originated.get(&key) {
                None => true,
                Some(r) => {
                    let attrs: lr_bgp::path::PathAttributes = r.attributes.clone().into();
                    // The ORIGIN verdict must match what this
                    // recompute would put on the wire; a missing
                    // stored ORIGIN reads as IGP.
                    let stored_origin = attrs.origin().map(|o| o.0 as u8).unwrap_or(0);
                    if stored_origin != aggregate_origin {
                        true
                    } else if !options.as_set {
                        false
                    } else {
                        attrs
                            .as_path()
                            .map(|current| {
                                // Compare the current AS_SET against
                                // the freshly computed one. The
                                // current path either has no segments
                                // (legacy empty AS_SEQUENCE) or one
                                // AS_SET segment; in either case we
                                // re-originate when the new
                                // contributing-AS set differs from the
                                // segment's ASes.
                                let current_ases: BTreeSet<u32> = current
                                    .segments
                                    .iter()
                                    .find(|s| s.kind == lr_bgp::path::AsPathType::Set)
                                    .map(|s| s.ases.iter().map(|a| a.as_u32()).collect())
                                    .unwrap_or_default();
                                let new_ases: BTreeSet<u32> =
                                    contributing_ases.iter().map(|a| a.as_u32()).collect();
                                current_ases != new_ases
                            })
                            .unwrap_or(true)
                    }
                }
            };
        if needs_re_originate {
            self.unoriginate(&key);
            // `unoriginate` removed the entry from `originated`;
            // the originate path below re-creates it.
            // already_originated is now stale; the rest of the
            // recompute proceeds as if the aggregate were not
            // originated.
        }
        let already_originated = self.originated.contains_key(&key);
        if has_specific && !already_originated {
            let mut attrs = PathAttributes::new();
            attrs.insert(PathAttribute::new(
                PathAttrFlags::new().set_transitive(true),
                AttrType::Origin,
                // RFC 4271 section 9.2.2.2: the contributing routes decide -
                // see `aggregate_origin` above.
                vec![aggregate_origin],
            ));
            if options.as_set {
                // RFC 4271 section 9.2.2.2 d: build an AS_SET segment
                // carrying every contributing AS. `ATOMIC_AGGREGATE`
                // is omitted in this mode - the AS_SET itself is the
                // signal that the path may be incomplete (RFC 4271
                // section 5.1.4: ATOMIC_AGGREGATE "MUST NOT be used when
                // the BGP speaker aggregates ... and includes the
                // AS_PATH ... in the AS_SET").
                let as_path = lr_bgp::path::AsPath {
                    segments: vec![lr_bgp::path::AsPathSegment {
                        kind: lr_bgp::path::AsPathType::Set,
                        ases: contributing_ases.clone(),
                    }],
                };
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_transitive(true),
                    AttrType::AsPath,
                    as_path.encode_4(),
                ));
            } else {
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_transitive(true),
                    AttrType::AsPath,
                    Vec::new(),
                ));
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_transitive(true),
                    AttrType::AtomicAggregate,
                    Vec::new(),
                ));
            }
            // The AGGREGATOR rides the route only when a speaker
            // identity is known - see the lookup above.
            if let Some((local_as, bgp_id)) = aggregator_identity {
                let mut agg_val = Vec::with_capacity(8);
                agg_val.extend_from_slice(&local_as.to_be_bytes());
                agg_val.extend_from_slice(&bgp_id.to_v4_bytes());
                attrs.insert(PathAttribute::new(
                    // AGGREGATOR is optional transitive (RFC 4271 section 4.3,
                    // flags 0xC0). BIRD rejects a non-optional AGGREGATOR
                    // with "Malformed attribute - conflicting flags" -
                    // caught live in the aggregate_bird.sh interop.
                    PathAttrFlags::new().set_optional(true).set_transitive(true),
                    AttrType::Aggregator,
                    agg_val,
                ));
            }
            let route = Route {
                key: key.clone(),
                origin: RouteOrigin { proto: 2, peer: 0 },
                protocol: Protocol::Bgp,
                preference: lr_core::rib::Preference::new(
                    lr_core::rib::BGP_ADMIN_DISTANCE_LOCAL,
                    0,
                ),
                next_hop: None,
                attributes: attrs.into(),
                age_ms: self.now_ms,
                path_id: 0,
                tag: None,
            };
            self.originated.insert(key.clone(), route.clone());
            if self.peer_paths_only_hold(&key) {
                // Peer paths contribute to the aggregate's own key:
                // rank them against the fresh origination (the same
                // reselect [`Self::install_originated`] runs) so the
                // aggregate wins the BGP layer while the peer paths
                // keep their Loc-RIB slots, instead of the wholesale
                // `install_set` below dropping them.
                self.reselect(&key);
            } else {
                self.loc_rib.install_set(&key, vec![route.clone()]);
                self.pending_events
                    .push(RouterEvent::RouteInstalled(route.clone()));
                // Flush the export pipeline for the aggregate: this
                // origination fires from `apply_selection` (a specific
                // just arrived) while the peer sessions are already
                // Established - without the flush the aggregate sits
                // in the Loc-RIB but is never queued into any
                // Adj-RIB-Out (the session-up full sync has already
                // run). Mirrors the `export_selection` tail of
                // `originate_family`.
                self.export_selection(&key, std::slice::from_ref(&route));
            }
        } else if !has_specific && already_originated {
            self.unoriginate(&key);
        }
    }

    /// Number of routes currently in Loc-RIB.
    pub fn rib_len(&self) -> usize {
        self.loc_rib.len()
    }

    /// A shared handle to the Loc-RIB (issue #101 - the
    /// multi-threaded RIB read path). The handle keeps the same RIB
    /// the router writes: every method on it takes the per-family
    /// shard locks, so a reader iterating IPv6 never waits for an
    /// IPv4 writer, and never takes the router's writer lock. The
    /// daemon hands this handle to the runtime API and the metrics
    /// endpoint; embedders can share it the same way.
    pub fn rib_handle(&self) -> std::sync::Arc<LocRib> {
        std::sync::Arc::clone(&self.loc_rib)
    }

    /// Operational summaries of every configured session, ordered by
    /// handle. Intended for management surfaces (runtime APIs, dumps).
    pub fn session_summaries(&self) -> Vec<SessionSummary> {
        self.sessions
            .iter()
            .map(|(id, state)| {
                // Per-session count from the incremental per-origin
                // counters - the session's two origin slots hold
                // exactly its paths, and the counters stay exact
                // across feeds, withdrawals and retention purges. The
                // previous `iter_origin().count()` range walk visited
                // every path of every summarized session once per
                // scrape, so a metrics poll over a full table counted
                // the whole Adj-RIB-In per tick.
                let adj_rib_in_len = [
                    RouteOrigin {
                        proto: 0,
                        peer: *id,
                    },
                    RouteOrigin {
                        proto: 1,
                        peer: *id,
                    },
                ]
                .into_iter()
                .map(|origin| self.adj_rib_in.len_for_origin(origin))
                .sum();
                match state {
                    SessionState::Bgp {
                        peer,
                        established,
                        stats,
                        ..
                    } => {
                        let s = *peer.message_stats();
                        SessionSummary {
                            handle: SessionHandle(*id),
                            kind: "bgp",
                            local_as: peer.config().local_as,
                            peer_as: peer.config().peer_as,
                            state: peer.state().name(),
                            established: *established,
                            peer_bgp_id: peer.peer_bgp_id(),
                            negotiated_hold_time: peer.negotiated_hold_time(),
                            adj_rib_in_len,
                            updates_received: s.update_received,
                            updates_sent: s.update_sent,
                            message_stats: s,
                            stats: *stats,
                            uptime_ms: stats.uptime_ms(self.now_ms),
                            peer_fqdn: peer.peer_fqdn(),
                            peer_software_version: peer.peer_software_version(),
                        }
                    }
                    SessionState::Ospf { runtime, stats, .. } => SessionSummary {
                        handle: SessionHandle(*id),
                        kind: "ospf",
                        local_as: Asn(0),
                        peer_as: Asn(0),
                        state: runtime.neighbor.state.name(),
                        established: runtime.neighbor.state == NeighborState::Full,
                        peer_bgp_id: None,
                        negotiated_hold_time: 0,
                        adj_rib_in_len,
                        updates_received: 0,
                        updates_sent: 0,
                        message_stats: lr_bgp::PeerMessageStats::default(),
                        stats: *stats,
                        uptime_ms: stats.uptime_ms(self.now_ms),
                        peer_fqdn: None,
                        peer_software_version: None,
                    },
                    SessionState::Babel {
                        runtime,
                        stats: session_stats,
                        ..
                    } => {
                        let heard = runtime.neighbor.hello_cnt > 0;
                        SessionSummary {
                            handle: SessionHandle(*id),
                            kind: "babel",
                            local_as: Asn(0),
                            peer_as: Asn(0),
                            state: if heard { "Up" } else { "Down" },
                            established: heard,
                            peer_bgp_id: None,
                            negotiated_hold_time: 0,
                            adj_rib_in_len,
                            updates_received: 0,
                            updates_sent: 0,
                            message_stats: lr_bgp::PeerMessageStats::default(),
                            stats: *session_stats,
                            uptime_ms: session_stats.uptime_ms(self.now_ms),
                            peer_fqdn: None,
                            peer_software_version: None,
                        }
                    }
                }
            })
            .collect()
    }

    fn alloc_handle(&mut self) -> SessionHandle {
        // Session handles stay below `SYNTHETIC_ORIGIN_BASE`: the egress
        // gates tell "learned from this session" apart from a synthetic
        // origin (the MRT feed's, which the base reserves its own range
        // for) by whether `origin.peer` equals a handle, so the two
        // identifier spaces must never overlap. They also stay below
        // 2^24: `encode_timer` packs the handle into the high 24 bits
        // of a u32 TimerId, and a wider handle would route timer
        // expiries to a foreign session.
        debug_assert!(self.next_handle < lr_core::rib::SYNTHETIC_ORIGIN_BASE);
        debug_assert!(self.next_handle <= 0x00ff_ffff);
        let h = SessionHandle(self.next_handle);
        self.next_handle += 1;
        h
    }

    // ----- import pipeline -----

    /// RFC 8212 section 3 classification for one session: `(deny_import,
    /// deny_export)`. Both are false unless the mode is enabled and the
    /// session is an external BGP session (eBGP or confederation
    /// boundary, per section 1); for those, a direction is denied exactly when
    /// the embedder declared no explicit policy for it. Pure - callers
    /// with a `&mut self` handle the one-time log latching themselves.
    fn rfc8212_denies(&self, session: u64) -> (bool, bool) {
        if !self.ebgp_requires_policy {
            return (false, false);
        }
        match self.sessions.get(&session) {
            Some(SessionState::Bgp { peer, .. }) if peer.config().peer_role().is_external() => {
                let p = self.session_policy.get(&session).copied();
                (
                    !p.is_some_and(|p| p.has_import),
                    !p.is_some_and(|p| p.has_export),
                )
            }
            _ => (false, false),
        }
    }

    /// Re-run the full import pipeline for routes an import hook
    /// previously dropped - the RFC 2439 section 4.8.7 reuse step: the
    /// damping hook held the newest announcement of a suppressed
    /// prefix, and the decay ticker calls this once the figure of
    /// merit falls below the reuse threshold. The routes pass through
    /// the same safety net, RFC 8212 check and hook chain as a live
    /// announcement (by then the damping hook admits them). Returns
    /// the number of routes re-imported.
    pub fn reimport_damped(&mut self, routes: Vec<Route>) -> usize {
        let mut count = 0;
        for route in routes {
            let before = self.adj_rib_in.len();
            self.import_route(route);
            if self.adj_rib_in.len() > before {
                count += 1;
            }
        }
        count
    }

    /// The admission gates every received route passes before its
    /// import hook chain runs: the RFC 8212 policy-less-external
    /// check, the safety net (with the per-peer `allowas-in`
    /// tolerance) and `enforce-first-as`. Shared by the live import
    /// path and [`Self::soft_reconfig_inbound`] - a soft
    /// reconfiguration re-applies the whole import pipeline (FRR's
    /// `clear soft in` walks the retained Adj-RIB-In through
    /// `bgp_update`, which carries the same gates), so a gate whose
    /// inputs changed at runtime (a removed import policy, a re-armed
    /// safety net) takes effect on the retained routes too. Returns
    /// `false` when the route is rejected (the reason is logged).
    fn import_admission(&mut self, route: &Route, is_ebgp: bool) -> bool {
        // RFC 8212 section 3: routes from an external peer with no explicit
        // import policy are not eligible for the decision process -
        // drop them before Adj-RIB-In (a policy-less peer must not
        // leak a single route into the pipeline).
        let (rfc8212_deny_import, _) = self.rfc8212_denies(route.origin.peer);
        if rfc8212_deny_import {
            let session = route.origin.peer;
            let prefix = route.key.prefix;
            let st = self.session_policy.entry(session).or_default();
            if !st.warned_import {
                st.warned_import = true;
                self.pending_events.push(RouterEvent::Log(format!(
                    "session {session}: no import policy - discarding received routes (RFC 8212), e.g. {prefix}"
                )));
            }
            return false;
        }
        if let Some(net) = &self.safety {
            // The borrow of `self.safety` ends with `check` - the
            // tolerance verdict below borrows `self` mutably (it logs
            // into `pending_events`).
            let violation = net.check(route, is_ebgp).err();
            if let Some(v) = violation {
                if !self.allowas_in_admits(route, &v, is_ebgp) {
                    return false;
                }
                // Admitted under the per-peer tolerance: the remaining
                // admission gates below still run. The tolerance
                // relaxes the AS_PATH loop check only - a peer whose
                // path carries the local AS but does not start with
                // its own AS is still a forged UPDATE, and
                // `enforce-first-as` (FRR `bgp enforce-first-as`) must
                // still catch it.
            }
        }
        // FRR `bgp enforce-first-as`: for an external BGP peer, the
        // leftmost AS of the first AS_PATH sequence segment must equal
        // the peer's AS - a peer that did not prepend its own AS is
        // either misconfigured or forging the path. The check is
        // silent when there is no AS_PATH at all (the safety net's
        // `reject_empty_as_path_ebgp` knob handles that case if the
        // operator wants it).
        if self.enforce_first_as && is_ebgp {
            if let Some(rejection) = self.check_first_as(route) {
                let session = route.origin.peer;
                self.log_admission_rejection(session, rejection);
                return false;
            }
        }
        true
    }

    /// FRR `neighbor X allowas-in N` / BIRD `allow local as`: a
    /// per-peer tolerance of `N > 0` admits a route whose AS_PATH
    /// contains the local AS up to N times, overriding the safety
    /// net's AS_PATH loop checks (RFC 4271 section 9.1.2) - both the strict
    /// `AsLoop` gate and the `ExcessiveAsLoop` count gate: FRR's
    /// tolerance admits up to N occurrences whichever loop knob
    /// would have fired. iBGP is exempt - FRR/BIRD scope the
    /// relaxation to eBGP sessions.
    ///
    /// The return value is the verdict on the *loop check alone*.
    /// `true` means the caller keeps walking the remaining admission
    /// gates, not that the route is in - an early `true` here used to
    /// skip `enforce-first-as`, letting a path that the peer never
    /// started with its own AS through on a tolerance-configured peer.
    fn allowas_in_admits(
        &mut self,
        route: &Route,
        violation: &SafetyViolation,
        is_ebgp: bool,
    ) -> bool {
        let reject = |me: &mut Self, reason: String| {
            me.log_admission_rejection(route.origin.peer, reason);
            false
        };
        // The local-AS count the tolerance is measured against: the
        // excessive gate already reports its exception-adjusted
        // count; the strict gate reports none, so it is recounted
        // below. Any other violation is not the loop check's to
        // relax.
        let count = match violation {
            SafetyViolation::AsLoop { .. } => None,
            SafetyViolation::ExcessiveAsLoop { count, .. } => Some(u32::from(*count)),
            _ => {
                return reject(
                    self,
                    format!("safety: rejected {}: {}", route.key.prefix, violation),
                );
            }
        };
        if !is_ebgp {
            return reject(
                self,
                format!("safety: rejected {}: {}", route.key.prefix, violation),
            );
        }
        let tolerance = self
            .sessions
            .get(&route.origin.peer)
            .and_then(|s| match s {
                SessionState::Bgp { peer, .. } => Some(peer.config().local_as_tolerance),
                _ => None,
            })
            .unwrap_or(0);
        if tolerance == 0 {
            return reject(
                self,
                format!("safety: rejected {}: {}", route.key.prefix, violation),
            );
        }
        let count = count.unwrap_or_else(|| self.count_local_as(route));
        if count <= tolerance {
            // Admitted under the per-peer tolerance.
            true
        } else {
            reject(
                self,
                format!(
                    "safety: rejected {}: AS_PATH contains local AS {} times \
                     (peer tolerance {}, is_ebgp={})",
                    route.key.prefix, count, tolerance, is_ebgp
                ),
            )
        }
    }

    /// Record one admission-gate rejection (the safety net with
    /// `allowas-in`, `enforce-first-as`): the first rejection on a
    /// session logs the full `detail`; every later one counts, one
    /// line per decade crossing carries the running total, and
    /// `teardown_bgp_session` logs the final count. Bounded volume
    /// for any table size - see `SessionPolicy::gate_rejections`.
    fn log_admission_rejection(&mut self, session: u64, detail: String) {
        let st = self.session_policy.entry(session).or_default();
        st.gate_rejections = st.gate_rejections.saturating_add(1);
        let n = st.gate_rejections;
        match n {
            1 => self.pending_events.push(RouterEvent::Log(detail)),
            10 | 100 | 1_000 | 10_000 | 100_000 | 1_000_000 | 10_000_000 => {
                self.pending_events.push(RouterEvent::Log(format!(
                    "session {session}: admission gates have now rejected {n} routes \
                     (latest: {detail})"
                )));
            }
            _ => {}
        }
    }

    /// Check the negotiated per-prefix receive cap for new path IDs
    /// (draft-ietf-idr-addpath-paths-limit-00 section section 3-5).
    fn exceeded_paths_limit(
        &self,
        route: &Route,
    ) -> Option<(u16, lr_bgp::PathsLimitAction, Option<u8>)> {
        let SessionState::Bgp { peer, .. } = self.sessions.get(&route.origin.peer)? else {
            return None;
        };
        let limit = peer.paths_limit_rx_for(route.key.family)?;
        if self
            .adj_rib_in
            .get(route.origin, &route.key, route.path_id)
            .is_some()
            || self.adj_rib_in.paths_len_for(route.origin, &route.key) < usize::from(limit)
        {
            return None;
        }
        let cfg = peer.config();
        Some((limit, cfg.paths_limit_action, cfg.paths_limit_cease_subcode))
    }

    fn import_route(&mut self, mut route: Route) {
        let is_ebgp = route.protocol == Protocol::Bgp && route.origin.proto == 0;
        if let Some((limit, action, cease_subcode)) = self.exceeded_paths_limit(&route) {
            let session = route.origin.peer;
            let st = self.session_policy.entry(session).or_default();
            if !st.warned_paths_limit {
                st.warned_paths_limit = true;
                self.pending_events.push(RouterEvent::Log(format!(
                    "session {session}: PATHS-LIMIT {limit} reached for {}; \
                         discarding excess Add-Path paths",
                    route.key.prefix
                )));
            }
            // section 4: when the operator chose to terminate the peering
            // over the excess (and supplied a wire value for the
            // still-TBD subcode - section 7.2), send the Cease /
            // "Maximum Number of Paths Reached" NOTIFICATION with
            // the Figure 2 Data field (AFI, SAFI, the advertised
            // limit). Like the max-prefix teardown, the message
            // is queued and flushed; the peer closes on receipt
            // (RFC 4271 section 6.5) and the ordinary teardown path
            // purges or retains the session's routes.
            if action == lr_bgp::PathsLimitAction::Teardown {
                if let Some(subcode) = cease_subcode {
                    // One NOTIFICATION per session lifetime; a
                    // re-established session re-arms (the latch
                    // clears in `teardown_bgp_session`).
                    let fire = {
                        let st = self.session_policy.entry(session).or_default();
                        if st.torndown_paths_limit {
                            false
                        } else {
                            st.torndown_paths_limit = true;
                            true
                        }
                    };
                    if fire {
                        if let Some(SessionState::Bgp { peer, .. }) =
                            self.sessions.get_mut(&session)
                        {
                            peer.enqueue_notification_with_data(
                                lr_bgp::BgpErrorCode::Cease,
                                subcode,
                                lr_bgp::extensions::paths_limit::cease_data(
                                    route.key.family,
                                    limit,
                                ),
                            );
                        }
                        self.pending_events.push(RouterEvent::Log(format!(
                            "session {session}: PATHS-LIMIT {limit} exceeded for {}; \
                                 tearing down (Cease/{subcode} Maximum Number of Paths Reached)",
                            route.key.prefix
                        )));
                        self.flush_peer_output(session);
                    }
                }
            }
            return;
        }
        // Exchange plane (feature `exchange-plane`): snapshot the
        // private record store off the raw route before the admission
        // gates run - the store is surfaced only if the route is
        // admitted, but the route is consumed by the pipeline.
        #[cfg(feature = "exchange-plane")]
        let xp_store: Option<(u8, std::vec::Vec<u8>)> = route
            .attributes
            .get(lr_core::attr::AttrTag(
                lr_bgp::path::AttrType::LrExchangePlaneRecords.to_u8(),
            ))
            .and_then(|a| {
                lr_bgp::extensions::exchange_plane::load_store(a.value)
                    .map(|(k, payload)| (k, payload.to_vec()))
            });
        // W2.4 - FRR soft-reconfiguration inbound: retain the raw
        // received route in the pre-policy RIB before any safety net
        // or import hook runs. Only peers with `soft_reconfig_inbound`
        // on pay the memory cost; the snapshot is consumed by
        // `soft_reconfig_inbound(h)` on a policy change.
        let soft_reconfig = self
            .sessions
            .get(&route.origin.peer)
            .and_then(|s| match s {
                SessionState::Bgp { peer, .. } => Some(peer.config().soft_reconfig_inbound),
                _ => None,
            })
            .unwrap_or(false);
        if soft_reconfig {
            if let Some(state) = self.restart_family_mut(route.origin.peer, route.key.family) {
                state
                    .refreshed
                    .entry((route.key.clone(), route.path_id))
                    .or_insert(false);
            }
            // The pre-policy snapshot shares the RIB's intern table, so
            // its bags merge onto the same canonical instances the
            // post-hook store holds - the raw and the filtered view of
            // one route share one bag wherever the hooks changed
            // nothing.
            route.attributes = self.loc_rib.intern_attributes(&mut route.attributes);
            self.pre_policy_adj_rib_in
                .feed_pre_policy(route.origin, route.clone());
        }
        // RFC 8212 + safety net + enforce-first-as: the admission gates
        // shared with the soft-reconfiguration path.
        if !self.import_admission(&route, is_ebgp) {
            return;
        }
        route.age_ms = self.now_ms;
        if matches!(self.hooks.run_import(&mut route), HookVerdict::Drop) {
            return;
        }
        // Merge the final bag onto its canonical instance before the
        // Adj-RIB-In store takes it: every route the RIBs hold from
        // here on shares one bag per distinct attribute set (the
        // Adj-RIB-In entry, the Loc-RIB's selected set and the
        // Adj-RIB-Out copy all Arc-clone this instance), instead of a
        // private bag per route. A hook that rewrote the bag interned
        // here still deduplicates - equal rewrites of equal inputs
        // produce equal bags.
        route.attributes = self.loc_rib.intern_attributes(&mut route.attributes);
        let key = route.key.clone();
        let origin = route.origin;
        let session = origin.peer;
        // Track re-advertised routes while the session is resynchronizing after
        // a restart (RFC 4724 section 4.2: at EoR, unrefreshed stale routes are
        // deleted; RFC 9494 section 4.2 keeps the LLST timer running until
        // then).
        if let Some(state) = self.restart_family_mut(session, key.family) {
            state.refreshed.insert((key.clone(), route.path_id), true);
        }
        // Maintain the incremental per-session Adj-RIB-In count that
        // `check_max_prefix` reads (O(1) per install). Re-announcing an
        // existing (origin, key, path_id) replaces in place and does not
        // double-count.
        let is_new = self.adj_rib_in.get(origin, &key, route.path_id).is_none();
        self.adj_rib_in.feed_pre_policy(origin, route);
        if is_new {
            let st = self.max_prefix_state.entry(session).or_default();
            st.count = st.count.saturating_add(1);
        }
        self.reselect(&key);
        // Per-peer maximum-prefix enforcement (BIRD `maximum prefix`,
        // FRR `maximum-prefix`). Count the session's routes in Adj-RIB-In
        // after the install; if the count crosses the threshold or the
        // hard limit, fire the corresponding event.
        self.check_max_prefix(session);
        // Exchange plane (feature `exchange-plane`): surface the
        // record set the route carried. Only admitted routes reach this
        // point - records of routes dropped by policy/safety die with
        // them.
        #[cfg(feature = "exchange-plane")]
        self.consume_exchange_plane_store(session, &key, xp_store);
    }

    /// Exchange plane (feature `exchange-plane`): expose a record
    /// set from a freshly admitted route - the scope-1 classes go to
    /// the log + the typed accessor, Partial-bit forwarding material
    /// bumps the partial-transit counter (design section 7). The store itself
    /// stays on the route for the egress re-sign path.
    #[cfg(feature = "exchange-plane")]
    fn consume_exchange_plane_store(
        &mut self,
        session: u64,
        key: &RouteKey,
        xp_store: Option<(u8, std::vec::Vec<u8>)>,
    ) {
        use lr_bgp::extensions::exchange_plane as xp;

        let Some((kind, payload)) = xp_store else {
            return;
        };
        let state = self.exchange_plane_state.entry(session).or_default();
        match kind {
            xp::STORE_VERIFIED => {
                let Ok(record) = xp::ExchangeRecord::decode(&payload) else {
                    return;
                };
                // One log line per record set (not per prefix per second:
                // a full table from a plane-active peer would flood).
                let summary = record
                    .records
                    .iter()
                    .map(|r| match r {
                        xp::Record::Hint(_) => "hint",
                        xp::Record::Policy(_) => "policy",
                        xp::Record::Origin(_) => "origin",
                        xp::Record::Segment(_) => "segment",
                    })
                    .collect::<Vec<_>>()
                    .join("+");
                self.pending_events.push(RouterEvent::Log(format!(
                    "exchange-plane: session {session} {} records for {} [{}]",
                    record.records.len(),
                    key.prefix,
                    summary
                )));
                state.records.insert(key.prefix, record);
            }
            xp::STORE_PARTIAL_RAW => {
                state.partial_transit = state.partial_transit.saturating_add(1);
            }
            _ => {}
        }
    }

    /// FRR `bgp enforce-first-as` check: return `Some(log)` when the
    /// route's AS_PATH leftmost sequence segment's first AS does not
    /// equal the session's peer AS (the peer did not prepend its own
    /// AS - either a forgery or a misconfiguration). Returns `None`
    /// when the route is acceptable, when the route carries no
    /// AS_PATH (the safety net handles the empty case), or when the
    /// session is not a known BGP peer (no peer AS to compare
    /// against - fail-open to keep the import pipeline moving).
    ///
    /// The route attributes have already been through the BGP FSM's
    /// normalize step (see `lr-bgp::fsm`): AS4_PATH (RFC 4893) is
    /// merged into AS_PATH, and AS_PATH is stored in the canonical
    /// 4-byte form. We therefore decode with
    /// [`PathAttributes::as_path`] (which always reads 4-byte) rather
    /// than guessing the wire width from the tag.
    ///
    /// Only AS_SEQUENCE / AS_CONFED_SEQUENCE segments participate -
    /// RFC 4271 section 5.1.2 puts the "first AS" in the leftmost
    /// AS_SEQUENCE. An AS_SET on the left has no single "first AS",
    /// so we fall back to `None` (do not reject) for that shape; the
    /// safety net covers the genuinely malformed cases.
    fn check_first_as(&self, route: &Route) -> Option<String> {
        let session = route.origin.peer;
        let peer_as = match self.sessions.get(&session) {
            Some(SessionState::Bgp { peer, .. }) => peer.config().peer_as,
            _ => return None,
        };
        // Read the AS_PATH straight off the bag: this check runs per
        // eBGP route while `enforce-first-as` is armed, and building
        // the map form (one heap allocation per attribute the route
        // carries) to read one attribute paid it 2xN allocations.
        let path = lr_bgp::path::as_path_from_bag(&route.attributes)?;
        // Find the leftmost AS_SEQUENCE / AS_CONFED_SEQUENCE segment
        // and inspect its first AS - FRR's "first AS" is the one the
        // peer is supposed to prepend when advertising eBGP.
        for seg in &path.segments {
            if !matches!(
                seg.kind,
                lr_bgp::path::AsPathType::Sequence | lr_bgp::path::AsPathType::ConfedSequence
            ) {
                continue;
            }
            if let Some(first) = seg.ases.first() {
                if first.0 == peer_as.0 {
                    return None;
                }
                return Some(format!(
                    "enforce-first-as: session {session} rejected {} - first AS {} != peer AS {}",
                    route.key.prefix, first.0, peer_as.0
                ));
            }
            // Empty sequence segment - keep scanning; the safety
            // net's `reject_empty_as_path_ebgp` covers this shape.
        }
        None
    }

    /// Count how many times the local AS appears in the route's
    /// normalized AS_PATH (W2.3 - FRR `neighbor X allowas-in N` /
    /// BIRD `allow local as`). Uses the FSM-normalized canonical
    /// AS_PATH (always 4-byte after the `lr-bgp` codec's AS4_PATH
    /// merge) via `PathAttributes::as_path()` - fixes the latent
    /// width-guessing bug in the safety net's `local_as_count`
    /// (which treats tag-2 AS_PATH as 2-byte even after the FSM
    /// rewrites it to 4-byte).
    ///
    /// Counts AS_SEQUENCE and AS_CONFED_SEQUENCE segments only (RFC
    /// 4271 section 5.1.2 puts the loop check on ordered segments). AS_SET
    /// and AS_CONFED_SET membership is also counted by FRR's
    /// implementation, so we follow parity.
    fn count_local_as(&self, route: &Route) -> u32 {
        let session = route.origin.peer;
        let local_as = match self.sessions.get(&session) {
            Some(SessionState::Bgp { peer, .. }) => peer.config().local_as,
            _ => return 0,
        };
        // Bag-form read - see `check_first_as` for why this must not
        // rebuild the map form.
        let Some(path) = lr_bgp::path::as_path_from_bag(&route.attributes) else {
            return 0;
        };
        let mut count = 0u32;
        for seg in &path.segments {
            for as_ in &seg.ases {
                if as_.0 == local_as.0 {
                    count = count.saturating_add(1);
                }
            }
        }
        count
    }

    /// Enforce the per-session maximum-prefix limit. Emits
    /// [`RouterEvent::MaxPrefixThreshold`] once when the early-warning
    /// percentage is crossed, and [`RouterEvent::MaxPrefixExceeded`] once
    /// when the hard limit is hit. For `Teardown`/`Restart` the session is
    /// closed with a NOTIFICATION CEASE (subcode 1 - "Maximum Number of
    /// Prefixes Reached", RFC 4486 section 3/section 4).
    fn check_max_prefix(&mut self, session: u64) {
        // Read the config without borrowing self mutably.
        let (limit, action, threshold_pct, restart_time) = match self.sessions.get(&session) {
            Some(SessionState::Bgp { peer, .. }) => {
                let cfg = peer.config();
                match cfg.maximum_prefix {
                    Some(limit) => (
                        limit,
                        cfg.maximum_prefix_action,
                        cfg.maximum_prefix_threshold,
                        cfg.maximum_prefix_restart_time,
                    ),
                    None => return, // no limit configured
                }
            }
            _ => return, // not a BGP session
        };
        // The per-session Adj-RIB-In count is maintained incrementally on
        // every install/withdraw/purge - no whole-RIB scan per install.
        let count: u32 = self
            .max_prefix_state
            .get(&session)
            .map(|s| s.count)
            .unwrap_or(0);
        // Early-warning threshold (fires once per crossing).
        if threshold_pct > 0 && count > 0 {
            let threshold_count = (u64::from(limit) * u64::from(threshold_pct) / 100) as u32;
            if count >= threshold_count && count < limit {
                let state = self.max_prefix_state.entry(session).or_default();
                if !state.threshold_warned {
                    state.threshold_warned = true;
                    self.pending_events.push(RouterEvent::MaxPrefixThreshold {
                        session: SessionHandle(session),
                        count,
                        limit,
                        pct: threshold_pct,
                    });
                }
            }
        }
        // Hard limit (fires once per session lifetime).
        if count > limit {
            let state = self.max_prefix_state.entry(session).or_default();
            if !state.exceeded {
                state.exceeded = true;
                self.pending_events.push(RouterEvent::MaxPrefixExceeded {
                    session: SessionHandle(session),
                    count,
                    limit,
                    action,
                });
                match action {
                    lr_bgp::MaxPrefixAction::Warn => {
                        self.pending_events.push(RouterEvent::Log(format!(
                            "max-prefix: session {} exceeded limit ({count}/{limit}), action=warn",
                            session
                        )));
                    }
                    lr_bgp::MaxPrefixAction::Teardown | lr_bgp::MaxPrefixAction::Restart => {
                        // A Restart with a non-zero cooldown arms the
                        // re-establishment gate the connector reads before
                        // it dials again (FRR `bgp maximum-prefix restart
                        // <secs>` / BIRD `restart time`). A zero cooldown
                        // keeps the historical behaviour: Restart tears
                        // down exactly like Teardown.
                        if matches!(action, lr_bgp::MaxPrefixAction::Restart) && restart_time > 0 {
                            if let Some(st) = self.max_prefix_state.get_mut(&session) {
                                st.restart_cooldown_until =
                                    Some(self.now_ms.saturating_add(restart_time as u64 * 1000));
                            }
                        }
                        self.pending_events.push(RouterEvent::Log(format!(
                            "max-prefix: session {} exceeded limit ({count}/{limit}), action={}",
                            session,
                            action.name()
                        )));
                        // Tear the session down with a CEASE NOTIFICATION
                        // (subcode 1 - "Maximum Number of Prefixes
                        // Reached", RFC 4486 section 3).
                        if let Some(SessionState::Bgp { peer, .. }) =
                            self.sessions.get_mut(&session)
                        {
                            peer.enqueue_notification(
                                lr_bgp::BgpErrorCode::Cease,
                                lr_bgp::BgpCeaseSubcode::MaximumPrefixes as u8,
                            );
                        }
                        self.flush_peer_output(session);
                    }
                }
            }
        }
    }

    fn withdraw_from_session(&mut self, origin: RouteOrigin, key: &RouteKey, path_id: u32) {
        // Notify import hooks that a route has been withdrawn. The
        // notification fires for every withdraw, including routes
        // that were dropped by an import hook (never made it into
        // Adj-RIB-In) - RFC 2439 damping needs every flap event to
        // keep its figure-of-merit accurate. The hook's return is
        // informational only; it cannot "drop" a withdraw.
        //
        // The per-origin variant carries `origin` so
        // per-(peer, AFI/SAFI) hooks like `PeerHealthImportHook`
        // account the churn at the right session. The legacy
        // 2-parameter `run_import_withdraw` is still available for
        // embedders that do not have the origin.
        self.hooks
            .run_import_withdraw_with_origin(origin, key, self.now_ms / 1000);
        // W2.4: a withdrawal also removes the route from the pre-policy
        // RIB (it is gone from the peer either way).
        self.pre_policy_adj_rib_in.withdraw(origin, key, path_id);
        if self.adj_rib_in.withdraw(origin, key, path_id).is_some() {
            if let Some(st) = self.max_prefix_state.get_mut(&origin.peer) {
                st.count = st.count.saturating_sub(1);
            }
            // A redistributed copy sourced from this peer path goes
            // with it (a BGP->BGP pipe re-originated the peer-learned
            // route; the copy carries the peer's session handle as
            // its origin.peer). Copies sourced from other
            // contributions survive - their sources are still alive.
            self.unredistribute_route_sourced_by(key, origin.peer);
            self.reselect(key);
        }
        // Exchange plane: the prefix's record set leaves with the
        // route that carried it (feature `exchange-plane`).
        #[cfg(feature = "exchange-plane")]
        if let Some(st) = self.exchange_plane_state.get_mut(&origin.peer) {
            st.records.remove(&key.prefix);
        }
    }

    /// True when peer paths (Adj-RIB-In) hold `key` and no non-BGP
    /// surface does - the shape in which every candidate the merged
    /// decision process would rank is a BGP path, so
    /// [`Self::reselect`] installs the full ranked set (all-BGP
    /// branch) instead of the zebra-layer winner alone. The
    /// origination install paths re-rank exactly this shape: the
    /// direct install otherwise replaces the whole path set for the
    /// key and evicts the peer paths from the Loc-RIB, while for any
    /// mixed set the reselect would reduce the key to the zebra
    /// winner and could drop the originated path from the export set
    /// (a `network` statement must keep advertising while another
    /// protocol wins the forwarding slot - bgpd still advertises its
    /// locally originated path when zebra prefers the other copy).
    fn peer_paths_only_hold(&self, key: &RouteKey) -> bool {
        self.adj_rib_in.contains_key(key)
            && !self.static_routes.contains_key(key)
            && !self.connected_routes.contains_key(key)
            && !self.direct_rib.contains_key(key)
            && !self.redistributed_bgp.contains_key(key)
    }

    /// True when a contribution other than `except` holds a candidate
    /// for `key`: a peer path (Adj-RIB-In), a locally originated
    /// route, a static, a connected, a protocol-direct route (OSPF /
    /// Babel runtimes) or a redistribution copy.
    ///
    /// The static and connected installs call this after registering
    /// their own contribution and use it to pick between the direct
    /// install (a key with no other contributor keeps the historical
    /// single-route `install_set`) and the merged decision process
    /// ([`Self::reselect`]): a key another surface contributes to must
    /// re-rank, because installing the single new route wholesale
    /// would evict every other path for the key from the Loc-RIB
    /// until the next event re-ranked it. The redistribution path
    /// ([`Self::redistribute_route`]) and the protocol-runtime path
    /// ([`Self::apply_runtime_delta`]) run the same check; the
    /// origination installs rank through
    /// [`Self::peer_paths_only_hold`] instead (their advertised path
    /// must survive a losing distance, see there).
    fn other_contribution_present(&self, key: &RouteKey, except: LocalContribution) -> bool {
        self.adj_rib_in.contains_key(key)
            || self.direct_rib.contains_key(key)
            || self.redistributed_bgp.contains_key(key)
            || match except {
                LocalContribution::Static => {
                    self.originated.contains_key(key) || self.connected_routes.contains_key(key)
                }
                LocalContribution::Connected => {
                    self.originated.contains_key(key) || self.static_routes.contains_key(key)
                }
            }
    }

    /// Re-run the decision process for one prefix and propagate deltas.
    ///
    /// RFC 7911: instead of a single best path the decision process now
    /// produces a *ranking* (best first, [`BestPath::rank`]) truncated to
    /// `add_path_max_paths`. The whole ranked set is installed into
    /// Loc-RIB; Add-Path peers receive every path while single-path peers
    /// continue to see only the head of the set.
    fn reselect(&mut self, key: &RouteKey) {
        // Index-backed candidate collection. `iter_key` walks the
        // secondary key index (the paths of *this* prefix), and the
        // router-side maps are keyed by `RouteKey` themselves,
        // so a `get` reaches their candidate directly. The previous
        // shape filtered every route of every peer out of `iter_all`
        // and `.values()` - one whole-table scan per re-selected
        // prefix, which a full-table convergence pays once per
        // imported route (O(R^2)).
        //
        // The redistributed copy is a candidate like the others:
        // every contribution to the key must enter the same ranking,
        // or the two candidate sets diverge - the ranking that
        // produced the copy (Adj-RIB-In paths plus the copy, nothing
        // else) silently evicted a static/connected/direct candidate
        // it never saw, while a later re-select excluded the copy and
        // evicted it in turn. One ranking over every contribution
        // keeps the Loc-RIB slot stable no matter which side changed
        // (the copy's proto-2 origin still wins the local-route
        // step against peer paths; a static or connected route still
        // wins on admin distance).
        let mut candidates: Vec<Route> = self
            .adj_rib_in
            .iter_key(key)
            .cloned()
            .chain(self.originated.get(key).cloned())
            .chain(self.static_routes.get(key).cloned())
            .chain(self.connected_routes.get(key).cloned())
            .chain(self.direct_rib.get(key).cloned())
            .chain(self.redistributed_bgp.get(key).cloned())
            .collect();

        let ranked: Vec<Route> = if candidates.is_empty() {
            Vec::new()
        } else if candidates.iter().all(|r| r.protocol == Protocol::Bgp) {
            // section Hooks 3: pre-best-path candidate tiering.
            // When a live peer-health lookup is installed, query the
            // CURRENT per-(peer, AFI/SAFI) tier for each candidate
            // (not a stamp frozen at import time - a route imported
            // while the peer was at L0 must be deprefed when the peer
            // later escalates). Restrict the candidate set to the
            // lowest non-empty health tier; fall back to all
            // candidates when every path is degraded (issue #99:
            // "Fall back to all candidates if every path is
            // degraded"). Then rank the restricted set with the
            // standard comparator.
            //
            // section Recovery: stale paths are excluded from
            // the ECMP / add-path set. The best path is always kept
            // (even if stale) so the prefix stays reachable in the
            // all-degraded fallback.
            //
            // When no lookup is installed (peer-health off), fall
            // back to the stamp-based tier restriction for routes that
            // carry the private tier attribute (back-compat for
            // embedders that stamp without wiring the lookup), else
            // every candidate ranks.
            //
            // Every step below works on the owned candidate set in
            // place - the tier restriction retains, the ranking
            // shuffles, the stale filter retains again - so the
            // ranked set the Loc-RIB receives is the candidate set
            // the collection step already paid for. The previous
            // shape ranked a `Vec<&Route>` borrowed from the
            // candidates and then cloned each surviving path out of
            // it; a full-table convergence reselects once per
            // imported route, so that clone sat on the hottest path
            // in the router.
            if let Some(lookup) = &self.peer_health {
                dynamic_tier_retain(&mut candidates, lookup.as_ref());
            } else {
                let has_tier = candidates
                    .iter()
                    .any(|r| r.attributes.get(lr_core::attr::AttrTag(244)).is_some());
                if has_tier {
                    BestPath::tiered_retain(&mut candidates);
                }
            }
            // section Hooks 4: selection hooks run inside the comparator -
            // the first hook that returns Some(Ordering) decides the
            // pair, the standard comparator orders the rest. This is
            // the surface `hooks_mut().selection` promises (the
            // peer-health shadow-best-path divergence counter rides
            // it; a hook that always defers leaves the ranking
            // unchanged). An empty chain - the default - takes the
            // plain comparator with no per-pair dispatch: selection is
            // the hot path of a full-table convergence. The ordering
            // itself is the insertion-based `stable_rank`, never
            // `sort_by`: the same-neighbor MED rule (RFC 4271
            // section 9.1.2.2 (c)) makes the comparator non-total across
            // candidates, and `sort_by` aborts on inconsistent
            // comparators.
            if self.hooks.selection.is_empty() {
                BestPath::stable_rank(&mut candidates, |a, b| {
                    BestPath::compare(a, b, &self.best_path_cfg)
                });
            } else {
                BestPath::stable_rank(&mut candidates, |a, b| {
                    self.hooks
                        .run_selection(a, b)
                        .unwrap_or_else(|| BestPath::compare(a, b, &self.best_path_cfg))
                });
            }
            // Exclude stale paths from the add-path / ECMP set,
            // keeping the best even if stale. Only meaningful when
            // the lookup is installed (stale state lives in the
            // table, not on the route).
            retain_ranked_with_stale_filter(
                &mut candidates,
                self.add_path_max_paths,
                self.peer_health.as_ref(),
            );
            candidates
        } else {
            RouteSelector::select(&candidates)
                .cloned()
                .into_iter()
                .collect()
        };
        self.apply_selection(key, ranked);
    }

    /// Apply a fresh ranking for one prefix to Loc-RIB, events and egress.
    fn apply_selection(&mut self, key: &RouteKey, ranked: Vec<Route>) {
        let old_best = self.loc_rib.best(key);
        if ranked.is_empty() {
            self.loc_rib.uninstall(key);
            self.pending_events
                .push(RouterEvent::RouteWithdrawn(key.clone()));
            self.propagate_withdrawal(key);
            self.unredistribute_route(key);
            self.recompute_aggregates_for(key);
            return;
        }
        let new_best = ranked[0].clone();
        // Export first, install last: the egress enumeration only
        // reads the ranking, while `install_set` takes the ranked set
        // by value (its frozen contract), so handing the set over
        // after the export consumes the very `Vec` the ranking built
        // instead of cloning it.
        //
        // An unchanged re-arrival must not re-enter the export
        // pipeline either: the egress walk clones and strips every
        // candidate per session only for the Adj-RIB-Out diff to
        // discard it, so a soft-reconfiguration or refresh storm pays
        // O(table x sessions) of pure churn (FRR's `bgp_update` walk
        // re-enters nothing for an unchanged route). The Adj-RIB-Out
        // was computed from the stored set - by a previous export, the
        // initial dump, or a re-announcement - and every path that
        // changes it without a ranked-set change (session up, policy
        // reload, ORF, aggregate registration) re-runs its own export,
        // so a set identical to the stored one has nothing new to
        // export. The `same_path` guard below already keeps the
        // events, the redistribution and the BMP monitor quiet.
        //
        // One flow breaks that identity: a redistributed copy the
        // ranking truncated out (the single-path `add_path_max_paths`
        // cap keeps only the best path, and the copy's local distance
        // 200 loses the source's 110) still reaches the Adj-RIB-Out
        // through the diff's fallback, and the direct-path install
        // (`apply_runtime_delta`'s else arm) stores its source into
        // the Loc-RIB without an export - the reselect the pipe runs
        // is the walk that carries the copy. A copy waiting outside
        // the ranked set keeps the walk running; the pipe fires the
        // reselect only when the copy changed, so the walk still
        // skips for the unchanged re-arrivals the guard exists for.
        let copy_waits_outside = self
            .redistributed_bgp
            .get(key)
            .is_some_and(|copy| !ranked.iter().any(|r| Self::same_export_path(r, copy)));
        if copy_waits_outside || !self.loc_rib.set_unchanged(key, &ranked) {
            self.export_selection(key, &ranked);
        }
        self.loc_rib.install_set(key, ranked);
        // The best-path change detector is `Route::same_path`, not
        // `==`: every re-import refreshes `age_ms` (a soft
        // reconfiguration, a live re-announcement), and an unchanged
        // re-arrival must not re-fire `RouteInstalled`, re-redistribute
        // or re-monitor - FRR's `bgp_update` re-enters nothing for an
        // unchanged route.
        if old_best
            .as_ref()
            .is_none_or(|old| !old.same_path(&new_best))
        {
            self.pending_events
                .push(RouterEvent::RouteInstalled(new_best.clone()));
            self.redistribute_route(&new_best);
            self.bmp_route_monitor(&new_best);
        }
        // Recompute the aggregates this key can affect after the
        // Loc-RIB change - a new specific may trigger an aggregate,
        // or a withdrawn specific may remove the last covering route.
        self.recompute_aggregates_for(key);
    }

    // ----- export pipeline -----

    /// Queue an UPDATE (one per path) until the per-prefix MRAI expires,
    /// or transmit it immediately when the prefix has no active interval.
    /// `routes` is the desired advertisement set for one prefix: multiple
    /// elements only occur on Add-Path sessions (RFC 7911).
    ///
    /// The immediate branch also drops whatever the interval queued
    /// earlier for the same key: that set is stale (a newer change
    /// produced the set being transmitted now), and the next
    /// `flush_mrai` pass would re-send it after the fresh UPDATE,
    /// regressing the peer's Adj-RIB-In to paths that no longer win
    /// selection here.
    fn queue_or_send_advertisement(&mut self, session: u64, routes: Vec<Route>) {
        let Some(first) = routes.first() else {
            return;
        };
        let key = first.key.clone();
        let now_ms = self.now_ms;
        {
            let state = self.mrai.entry(session).or_default();
            if state.interval_ms != 0 {
                if let Some(last) = state.last_sent.get(&key) {
                    let due_ms = last.saturating_add(state.interval_ms);
                    if now_ms < due_ms {
                        state
                            .pending
                            .insert(key.clone(), PendingMraiUpdate { routes, due_ms });
                        // Index the new deadline; a superseded pending's
                        // older heap entry is skipped by the pop's
                        // validation, not removed here.
                        self.mrai_due.push(Reverse((due_ms, session, key)));
                        return;
                    }
                }
                state.pending.remove(&key);
            }
        }
        self.send_advertisement_set(session, &routes);
    }

    /// Surface the first RFC 9234 section 5 egress withhold of session `h` as a
    /// log event, once per session lifetime: the export passes count each
    /// withheld route on `BgpPeer::otc_withheld`, and the first nonzero
    /// reading after a pass turns into one log line. A role-less session
    /// never reaches here - without a configured role the section 5 procedure
    /// does not apply and nothing is withheld.
    fn note_otc_egress_withhold(&mut self, h: u64, withheld: u64) {
        if withheld == 0 {
            return;
        }
        let st = self.session_policy.entry(h).or_default();
        if st.warned_otc_egress {
            return;
        }
        st.warned_otc_egress = true;
        self.pending_events.push(RouterEvent::Log(format!(
            "session {h}: RFC 9234 section 5 withheld {withheld} OTC-carrying \
             route(s) from this peer (the configured role confines OTC \
             routes to customers and RS-clients)"
        )));
    }

    /// Transmit the advertisement set: one UPDATE per path (each path has
    /// its own attributes), recorded in Adj-RIB-Out under its assigned
    /// transmit path identifier.
    fn send_advertisement_set(&mut self, session: u64, routes: &[Route]) {
        let Some(first) = routes.first() else {
            return;
        };
        let key = first.key.clone();
        // Pre-compute the source peer's BGP Identifier and RR-client
        // flag for each distinct originator session in `routes` before
        // the egress session's mutable borrow -
        // `BgpPeer::advertise_with_originator` stamps the identifier
        // into ORIGINATOR_ID per RFC 4456 section 8 (the originator of the
        // route in the local AS, not the route reflector's own BGP
        // Identifier) and applies section 6 rule 2 with the client flag (a
        // client's route reflects to the non-client iBGP peers too).
        // The lookup is O(distinct source sessions) - typically 1 in
        // steady-state.
        let originators: BTreeMap<u64, (Option<RouterId>, bool)> = routes
            .iter()
            .map(|r| {
                (
                    r.origin.peer,
                    (
                        self.session_peer_bgp_id(r.origin.peer),
                        self.session_is_rr_client(r.origin.peer),
                    ),
                )
            })
            .collect();
        // Per-route accounting: only the routes whose UPDATE actually
        // went out are recorded in Adj-RIB-Out. `advertise` returns
        // `false` (and encodes nothing) for a route this peer will
        // not receive - iBGP split-horizon, OTC's RFC 9234 section 5 egress
        // rule, LLGR_STALE to a non-LLGR neighbour - and recording
        // those anyway diverged the Adj-RIB-Out from the wire: the
        // export diff believed the route advertised, so later
        // recomputes never re-tried it and the peer's view and the
        // Adj-RIB-Out disagreed permanently. The initial-dump and
        // refresh paths already record only the succeeded set; this
        // path matches them.
        let mut advertised: Vec<&Route> = Vec::with_capacity(routes.len());
        // Read after the route loop: the first nonzero value turns into
        // the once-per-session RFC 9234 section 5 notice.
        let mut otc_withheld = 0;
        if let Some(SessionState::Bgp { peer, conn, .. }) = self.sessions.get_mut(&session) {
            for route in routes {
                let (originator, origin_is_rr_client) = originators
                    .get(&route.origin.peer)
                    .copied()
                    .unwrap_or((None, false));
                if peer.advertise_with_originator(route, originator, origin_is_rr_client) {
                    advertised.push(route);
                }
            }
            otc_withheld = peer.otc_withheld();
            let bytes = peer.drain_outgoing();
            if !bytes.is_empty() {
                conn.put_output(&bytes);
            }
        }
        self.note_otc_egress_withhold(session, otc_withheld);
        if !advertised.is_empty() {
            self.mrai
                .entry(session)
                .or_default()
                .last_sent
                .insert(key, self.now_ms);
            let dest = RouteOrigin {
                proto: 0,
                peer: session,
            };
            for route in advertised {
                self.adj_rib_out.advertise(dest, route, route.path_id);
            }
            self.pending_events
                .push(RouterEvent::PrefixAdvertised(first.key.prefix));
        }
    }

    /// Push the current ranking of one prefix to every BGP session:
    /// Add-Path peers (RFC 7911) receive each path under the transmit
    /// identifier `rank slot + 1`; single-path peers receive only the best
    /// path. Transmits are diffs against Adj-RIB-Out, so paths that fell
    /// out of the ranking (or are no longer exported) are withdrawn.
    ///
    /// Split horizon (RFC 4271 section 10) is per path: a path learned from a
    /// session is never re-advertised to that same session.
    fn export_selection(&mut self, key: &RouteKey, ranked: &[Route]) {
        // Hooks borrow self immutably while session enumeration requires a
        // mutable borrow, so collect policy-approved work before transmitting.
        let hooks = std::mem::take(&mut self.hooks);
        let sessions: Vec<u64> = self.sessions.keys().copied().collect();
        let mut work: Vec<(u64, Vec<Route>, Vec<u32>)> = Vec::new();
        for session in sessions {
            let (advertise, withdraw_ids) = self.export_work_for(&hooks, session, key, ranked);
            work.push((session, advertise, withdraw_ids));
        }
        self.hooks = hooks;
        for (session, advertise, withdraw_ids) in work {
            if !withdraw_ids.is_empty() {
                self.queue_or_send_withdrawal(session, key, &withdraw_ids);
            }
            if !advertise.is_empty() {
                self.queue_or_send_advertisement(session, advertise);
            }
        }
    }

    /// Whether two entries are the same BGP path for export purposes.
    /// Egress assigns a per-session path identifier to a clone, so the
    /// identifier itself is not part of the identity; `age_ms` is not
    /// either - it is an arrival timestamp, never wire content, and a
    /// re-import refreshes it (see `Route::same_path`).
    fn same_export_path(a: &Route, b: &Route) -> bool {
        a.key == b.key
            && a.origin == b.origin
            && a.protocol == b.protocol
            && a.preference == b.preference
            && a.next_hop == b.next_hop
            && a.attributes == b.attributes
            && a.tag == b.tag
    }

    /// Merge one egress candidate's attribute bag onto its interned
    /// instance. The RFC 4271 section 5 strip and an export hook rewrote the
    /// bag in place; without re-interning, every (session, prefix)
    /// entry the Adj-RIB-Out stores carries a private copy of the
    /// stripped form. The intern table - the same one the import side
    /// feeds - holds one bag per distinct form instead, and
    /// `Attributes::eq`'s pointer fast path turns the Adj-RIB-Out
    /// diff's `same_path` and `stable_path_ids`' identity match into a
    /// pointer check for the shared ones.
    fn intern_egress_bag(&self, route: &mut Route) {
        route.attributes = self.loc_rib.intern_attributes(&mut route.attributes);
    }

    /// Assign the RFC 7911 transmit path identifiers for one prefix
    /// toward one session: a path that is already advertised under an
    /// identifier keeps it, a departing path's identifier is recycled
    /// for a new path first, and only then is a fresh identifier
    /// allocated. [`Self::same_export_path`] is the path identity -
    /// the identifier itself and the arrival age are not.
    ///
    /// RFC 7911 section 1 lets the identifier be a local matter but requires
    /// that (prefix, identifier) identify one advertised path, and section 5
    /// makes a new advertisement for the same (prefix, identifier)
    /// replace the previous one - so an identifier must follow its
    /// path for as long as the path is advertised. The identifier a
    /// rank slot produced re-keyed every surviving path whenever the
    /// ranking shifted: the peer saw each re-rank as an update of
    /// every path (an update of the same (prefix, id) with different
    /// content), and a BMP monitor behind it saw the whole path set
    /// churn. The recycle-first order matches FRR's
    /// `bgp_addpath_update_ids`, which frees the identifiers of paths
    /// that left the advertised set and hands them to the paths that
    /// need one so a swap does not need a withdraw plus a fresh
    /// identifier.
    ///
    /// Callers pass the desired set with placeholder identifier 0; the
    /// set is bounded by `add_path_max_paths` (and the per-peer
    /// PATHS-LIMIT), so the quadratic match here is over a handful of
    /// entries.
    fn stable_path_ids(desired: &mut [Route], current: &[(u32, Route)]) {
        // 1. A path already advertised keeps its identifier.
        let mut used: Vec<u32> = Vec::with_capacity(desired.len());
        for route in desired.iter_mut() {
            if let Some((id, _)) = current
                .iter()
                .find(|(id, cur)| !used.contains(id) && Self::same_export_path(route, cur))
            {
                route.path_id = *id;
                used.push(*id);
            }
        }
        // 2. Identifiers freed by paths leaving the set in this same
        //    round - they are withdrawn before the new advertisement
        //    goes out, so they are safe to hand to a new path.
        let mut freed: Vec<u32> = current
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| !used.contains(id))
            .collect();
        freed.sort_unstable();
        // 3. New paths: recycled identifiers first, then the smallest
        //    identifier no path holds.
        let mut next_fresh = 1u32;
        for route in desired.iter_mut() {
            if route.path_id != 0 {
                continue;
            }
            let id = if let Some(id) = freed.first().copied() {
                freed.remove(0);
                id
            } else {
                while used.contains(&next_fresh) {
                    next_fresh += 1;
                }
                next_fresh
            };
            route.path_id = id;
            used.push(id);
        }
    }

    /// Per-session slice of [`Self::export_selection`]: the (advertise,
    /// withdraw) delta for `key` toward one established session under
    /// `hooks`, computed against Adj-RIB-Out. Pure with respect to the
    /// wire - callers transmit the returned work after restoring the
    /// hook chain (the borrow split forces this two-phase shape).
    fn export_work_for(
        &self,
        hooks: &HookChain,
        session: u64,
        key: &RouteKey,
        ranked: &[Route],
    ) -> (Vec<Route>, Vec<u32>) {
        let Some(SessionState::Bgp { peer, .. }) = self.sessions.get(&session) else {
            return (Vec::new(), Vec::new());
        };
        if !peer.is_established() {
            return (Vec::new(), Vec::new());
        }
        // RFC 5291 section 6: do not advertise a family while the peer's ORF
        // for it is still pending - the initial dump helper and the
        // steady-state export path must agree, or a route originated
        // after establishment would leak past the suppression.
        if self.orf_initial_suppressed(session, key.family) {
            return (Vec::new(), Vec::new());
        }
        // RFC 8212 section 3: an external session with no explicit export
        // policy must not carry routes in its Adj-RIB-Out. Desired
        // stays empty so the diff below withdraws anything the
        // session still advertises (e.g. exported before the mode was
        // enabled or the policy removed).
        let (_, rfc8212_deny_export) = self.rfc8212_denies(session);
        // RFC 4271 section 9.2.2.2 c (`summary-only`): a more-specific route
        // that falls inside a registered `summary_only` aggregate is
        // suppressed from the Adj-RIB-Out - only the aggregate is
        // advertised. `desired` stays empty so the diff below withdraws
        // any previously-advertised more-specific (e.g. advertised
        // before `summary_only` was turned on, or before the aggregate
        // was registered). The aggregate's own prefix is not more-
        // specific than itself, so the aggregate is not suppressed.
        let summary_only_suppressed = self.summary_only_suppresses(key);
        let add_path_tx = peer.add_path_tx_for(key.family);
        // BIRD `pipe` / FRR `redistribute` semantics: a route
        // re-originated into BGP by a pipe belongs to BGP's table even
        // when its source outranks the copy in the shared Loc-RIB. A
        // static blackhole aggregate is the common case - admin
        // distance 1 keeps the Static route as the best path (so the
        // kernel mirror never installs the blackhole) while the BGP
        // copy, FRR's local distance 200, sits only in
        // `redistributed_bgp`. The ranked set then carries no BGP
        // path at all; without the copy as an extra export candidate
        // the aggregate is never advertised and is withdrawn from
        // peers on the next reselect.
        let redistributed = self.redistributed_bgp.get(key).cloned().filter(|copy| {
            copy.origin.peer != session && self.orf_permits(session, key.family, &copy.key.prefix)
        });
        let redistributed =
            redistributed.filter(|copy| !ranked.iter().any(|r| Self::same_export_path(r, copy)));
        let mut desired: Vec<Route> = Vec::new();
        if !summary_only_suppressed && add_path_tx && !rfc8212_deny_export {
            for route in ranked.iter() {
                if route.protocol != Protocol::Bgp {
                    // rc.3 shared RIB: protocol-direct contributions
                    // (OSPF, Babel) never enter BGP advertisements -
                    // cross-protocol export stays opt-in through
                    // redistribution pipes (FRR `redistribute` / BIRD
                    // `pipe` semantics).
                    continue;
                }
                if route.origin.peer == session {
                    continue; // split horizon, per path
                }
                // RFC 5291 section 6: the peer's ORF constrains the Adj-RIB-Out
                // in addition to local export policy.
                if !self.orf_permits(session, key.family, &route.key.prefix) {
                    continue;
                }
                // RFC 1997 section 2: a route carrying NO_ADVERTISE / NO_EXPORT
                // / NO_EXPORT_SUBCONFED stays out of the desired set, so the
                // Adj-RIB-Out diff withdraws what the session advertised before
                // the community arrived.
                if !peer.community_egress_permits(route) {
                    continue;
                }
                let mut candidate = route.clone();
                // Placeholder: the transmit identifier is assigned
                // from the Adj-RIB-Out below (`stable_path_ids`), not
                // from the rank slot.
                candidate.path_id = 0;
                // RFC 4271 section 5 strip of the non-transitive attributes
                // (MED / ORIGINATOR_ID / CLUSTER_LIST) runs before the
                // export hooks, so a route-map `set_med` still reaches
                // the wire (FRR `bgp_attr_adjust` ordering).
                peer.strip_non_transitive_egress(&mut candidate);
                if matches!(
                    hooks.run_export_to(&mut candidate, session),
                    HookVerdict::Drop
                ) {
                    continue;
                }
                self.intern_egress_bag(&mut candidate);
                desired.push(candidate);
            }
            if let Some(copy) = redistributed {
                if peer.community_egress_permits(&copy) {
                    let mut candidate = copy;
                    candidate.path_id = 0;
                    peer.strip_non_transitive_egress(&mut candidate);
                    if !matches!(
                        hooks.run_export_to(&mut candidate, session),
                        HookVerdict::Drop
                    ) {
                        self.intern_egress_bag(&mut candidate);
                        desired.push(candidate);
                    }
                }
            }
        } else if !summary_only_suppressed {
            if let Some(best) = ranked.first() {
                if best.protocol == Protocol::Bgp
                    && best.origin.peer != session
                    && !rfc8212_deny_export
                    && self.orf_permits(session, key.family, &best.key.prefix)
                    && peer.community_egress_permits(best)
                {
                    let mut candidate = best.clone();
                    candidate.path_id = 0;
                    peer.strip_non_transitive_egress(&mut candidate);
                    if !matches!(
                        hooks.run_export_to(&mut candidate, session),
                        HookVerdict::Drop
                    ) {
                        self.intern_egress_bag(&mut candidate);
                        desired.push(candidate);
                    }
                }
            }
            // Single-path peers advertise one route per prefix: only
            // fall back to the redistributed copy when the ranked set
            // contributed no BGP path (the static-aggregate case).
            if desired.is_empty() && !rfc8212_deny_export {
                if let Some(copy) = redistributed {
                    if peer.community_egress_permits(&copy) {
                        let mut candidate = copy;
                        candidate.path_id = 0;
                        peer.strip_non_transitive_egress(&mut candidate);
                        if !matches!(
                            hooks.run_export_to(&mut candidate, session),
                            HookVerdict::Drop
                        ) {
                            self.intern_egress_bag(&mut candidate);
                            desired.push(candidate);
                        }
                    }
                }
            }
        }
        // draft-ietf-idr-addpath-paths-limit-00 section 3: the peer's
        // advertised receive limit caps how many paths we send for
        // one prefix. The ranking is already truncated to
        // `add_path_max_paths`; this is the per-peer half of the
        // effective minimum the draft describes in section 6.
        if let Some(limit) = peer.paths_limit_tx_for(key.family) {
            desired.truncate(usize::from(limit));
        }
        let current = self.adj_rib_out.paths_for(
            RouteOrigin {
                proto: 0,
                peer: session,
            },
            key,
        );
        // RFC 7911 section 1: the transmit path identifier is a local matter,
        // but MUST let the receiver identify a path by (prefix, id),
        // and section 5 replaces a previous advertisement for the same
        // (prefix, id) - so a surviving path keeps the identifier it
        // is already advertised under instead of being re-keyed to
        // its new rank slot on every re-rank (which presented every
        // ranking shift to the peer and every BMP monitor behind it
        // as a full path-set change).
        Self::stable_path_ids(&mut desired, &current);
        let mut withdraw_ids: Vec<u32> = Vec::new();
        let mut advertise: Vec<Route> = Vec::new();
        for (id, cur) in &current {
            match desired.iter().find(|r| r.path_id == *id) {
                None => withdraw_ids.push(*id),
                // `same_path`, not `==`: a re-arrival with unchanged
                // attributes refreshes only `age_ms`, and re-advertising
                // an unchanged path to every established peer is exactly
                // what FRR's Adj-RIB-Out diff (its `bgp_update` walk)
                // never does.
                Some(new) if new.same_path(cur) => {}
                Some(new) => advertise.push(new.clone()),
            }
        }
        for new in &desired {
            if !current.iter().any(|(id, _)| *id == new.path_id) {
                advertise.push(new.clone());
            }
        }
        (advertise, withdraw_ids)
    }

    /// Whether the ORF entries received from `session` permit advertising
    /// `prefix` of `family` (RFC 5291 section 6 / RFC 5292 section 4).
    ///
    /// A family with no ORF installed (or with every entry removed)
    /// permits everything. Otherwise the route must match at least one
    /// entry and the first match (smallest sequence) must be PERMIT: a
    /// route that matches no entry is not advertised (section 6), and ORFs
    /// from different types combine with DENY winning (this
    /// implementation advertises only the Address Prefix ORF, so the
    /// type-64 list is the whole combination).
    fn orf_permits(&self, session: u64, family: NlriFamily, prefix: &Prefix) -> bool {
        let Some(state) = self.orf_rx.get(&session) else {
            return true;
        };
        let Some(entries) = state.families.get(&family) else {
            return true;
        };
        if entries.is_empty() {
            return true;
        }
        match entries.values().find(|e| e.matches(prefix)) {
            Some(entry) => entry.permit,
            None => false,
        }
    }

    /// RFC 5291 section 6: while the peer has advertised that it will send ORF
    /// entries for `family` and none has arrived (or arrived only with
    /// `DEFER`), the initial dump must withhold that family.
    fn orf_initial_suppressed(&self, session: u64, family: NlriFamily) -> bool {
        let ready = self
            .orf_rx
            .get(&session)
            .is_some_and(|s| s.ready.contains(&family));
        if ready {
            return false;
        }
        match self.sessions.get(&session) {
            Some(SessionState::Bgp { peer, .. }) => lr_bgp::extensions::orf::peer_will_send_any(
                peer.config(),
                peer.peer_capabilities(),
                family,
            ),
            _ => false,
        }
    }

    /// Apply an RFC 5291 ORF update received from `session` and, when
    /// `When-to-refresh` is IMMEDIATE, re-advertise the family so the
    /// peer's new filter takes effect (section 6). `DEFER` stores the entries
    /// and leaves re-advertisement to the next plain ROUTE-REFRESH or
    /// IMMEDIATE ORF.
    fn apply_orf(
        &mut self,
        session: u64,
        family: NlriFamily,
        when: lr_bgp::message::OrfWhenToRefresh,
        lists: &[lr_bgp::message::OrfList],
    ) {
        use lr_bgp::message::{OrfAction, OrfEntry, OrfWhenToRefresh};
        let initial_dump = self.orf_initial_suppressed(session, family);
        {
            let state = self.orf_rx.entry(session).or_default();
            for list in lists {
                // Only the Address Prefix ORF is advertised from config;
                // RFC 5291 section 6 lets a receiver ignore types it did not
                // advertise. The FSM already filters on that.
                if list.orf_type != lr_bgp::message::OrfList::ADDRESS_PREFIX {
                    continue;
                }
                let entries = state.families.entry(family).or_default();
                for entry in &list.entries {
                    match entry {
                        OrfEntry::RemoveAll => entries.clear(),
                        OrfEntry::AddressPrefix(e) => match e.action {
                            OrfAction::Add => {
                                entries.insert(e.sequence, *e);
                            }
                            OrfAction::Remove => {
                                // RFC 5291 section 6: a REMOVE for an entry
                                // that is not installed is ignored.
                                entries.remove(&e.sequence);
                            }
                            // section 6: an unrecognized field value removes
                            // the whole ORF previously received.
                            OrfAction::Unknown => entries.clear(),
                            OrfAction::RemoveAll => entries.clear(),
                        },
                        OrfEntry::Raw(_) => {}
                    }
                }
                // RFC 5291 section 6: an ORF is removed when its last entry
                // is removed, so a family with no entries permits
                // every route (the `orf_permits` fast path).
                if entries.is_empty() {
                    state.families.remove(&family);
                }
            }
            // RFC 5291 section 6: a DEFER update applies the entries but leaves
            // re-advertisement to the next plain ROUTE-REFRESH (which
            // always re-announces and consults the stored filter) or an
            // IMMEDIATE ORF.
            if when == OrfWhenToRefresh::Immediate {
                state.ready.insert(family);
            }
        }
        if when == OrfWhenToRefresh::Immediate {
            self.reannounce_to_session(session, family, initial_dump);
        }
    }

    /// Send RFC 5291 ORF entries to a peer. Requires the session to be
    /// established and both speakers to have advertised the ORF
    /// capability with compatible Send/Receive modes; returns `false`
    /// (and writes nothing) otherwise.
    pub fn send_orf(
        &mut self,
        h: SessionHandle,
        family: NlriFamily,
        when: lr_bgp::message::OrfWhenToRefresh,
        entries: &[lr_bgp::message::AddressPrefixOrf],
    ) -> Result<bool, String> {
        let list = lr_bgp::message::OrfList::address_prefix(entries.to_vec());
        let sent = match self.sessions.get_mut(&h.0) {
            Some(SessionState::Bgp { peer, conn, .. }) => {
                let sent = peer.send_orf(family, when, std::slice::from_ref(&list));
                if sent {
                    let bytes = peer.drain_outgoing();
                    if !bytes.is_empty() {
                        conn.put_output(&bytes);
                    }
                }
                sent
            }
            _ => return Err(format!("BGP session {} not found", h.0)),
        };
        Ok(sent)
    }

    /// Replace the ORF entries this router sends to a peer after the
    /// session establishes. The daemon calls this from the config build
    /// path; an embedder may call it to drive ORF from its own policy.
    pub fn set_orf_tx(&mut self, h: SessionHandle, entries: Vec<OrfTxEntry>) {
        self.orf_tx.insert(h.0, entries);
    }

    /// The Address Prefix ORF entries currently installed from a peer,
    /// per family. Empty when no ORF is active. Used by `show`.
    pub fn orf_entries(
        &self,
        h: SessionHandle,
    ) -> Vec<(NlriFamily, Vec<lr_bgp::message::AddressPrefixOrf>)> {
        self.orf_rx
            .get(&h.0)
            .map(|s| {
                s.families
                    .iter()
                    .map(|(f, entries)| (*f, entries.values().copied().collect()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Re-evaluate and resend one address family after an RFC 2918 request.
    ///
    /// This intentionally re-runs export hooks rather than replaying cached
    /// bytes so a policy update is reflected immediately. Entries no longer
    /// permitted by policy are withdrawn before the refreshed advertisements.
    /// The refreshed snapshot passes the same gates as the initial dump and
    /// the steady-state export: the protocol-direct exclusion (only BGP
    /// routes re-enter advertisements; redistributed copies ride along),
    /// `summary_only` suppression and the peer's ORF. Returns the number of
    /// routes the pass re-advertised.
    fn reannounce_to_session(
        &mut self,
        session: u64,
        family: NlriFamily,
        initial_dump: bool,
    ) -> usize {
        let origin = RouteOrigin {
            proto: 0,
            peer: session,
        };
        // `advertised_keys` is family-scoped (the range walk filters
        // by the family argument), so `prior` holds only this
        // family's keys.
        let prior: Vec<(RouteKey, Vec<u32>)> = self
            .adj_rib_out
            .advertised_keys(origin, family)
            .into_iter()
            .collect();
        // Single-path peers refresh the best path per prefix; Add-Path
        // peers (RFC 7911) refresh the whole ranked set.
        let (add_path_tx, paths_limit) = self
            .sessions
            .get(&session)
            .map(|state| match state {
                SessionState::Bgp { peer, .. } => (
                    peer.add_path_tx_for(family),
                    peer.paths_limit_tx_for(family),
                ),
                _ => (false, None),
            })
            .unwrap_or((false, None));
        // One shard: the refresh walk reads the family's own RIB shard
        // (`iter_sets_by_family`), not the whole Loc-RIB - a
        // cross-family `iter_sets` walk cloned every family's table
        // into this pass only to drop the keys whose family differs,
        // so a peer's ROUTE-REFRESH of one family paid a transient
        // clone of the whole table (every family) on every refresh.
        let mut snapshot: Vec<Vec<Route>> = self
            .loc_rib
            .iter_sets_by_family(family)
            .filter(|(key, _)| !self.summary_only_suppresses(key))
            .map(|(_key, set)| {
                if add_path_tx {
                    let limit = paths_limit.map(usize::from).unwrap_or(usize::MAX);
                    set.iter()
                        .filter(|r| {
                            // The same gates the initial dump and the
                            // steady-state `export_work_for` apply:
                            // split horizon (RFC 4271 section 9.1.3), the
                            // protocol-direct exclusion (rc.3 - OSPF and
                            // Babel contributions never enter BGP
                            // advertisements; they lack BGP's mandatory
                            // attributes and must cross through a
                            // redistribution pipe), and the peer's ORF
                            // (RFC 5291 section 6).
                            r.protocol == Protocol::Bgp
                                && r.origin.peer != session
                                && self.orf_permits(session, family, &r.key.prefix)
                        })
                        .take(limit)
                        .map(|r| {
                            let mut c = r.clone();
                            // Placeholder: the transmit identifier is
                            // assigned after the export hooks run (a
                            // hook may rewrite the attributes the path
                            // is identified by), from the Adj-RIB-Out
                            // - RFC 7911 section 1/section 5,
                            //   `stable_path_ids`.
                            c.path_id = 0;
                            c
                        })
                        .collect::<Vec<_>>()
                } else {
                    set.first()
                        .filter(|r| {
                            // Same gates as the Add-Path branch.
                            r.protocol == Protocol::Bgp
                                && r.origin.peer != session
                                && self.orf_permits(session, family, &r.key.prefix)
                        })
                        .cloned()
                        .into_iter()
                        .collect::<Vec<_>>()
                }
            })
            .collect();
        // Redistribution copies kept outside Loc-RIB (see
        // `export_work_for`) belong in the refresh snapshot for the
        // same reason they belong in the initial dump: the refresh
        // withdraws every prior advertisement before re-advertising
        // the snapshot, so a pipe-installed copy that is missing here
        // is withdrawn and never re-added - the aggregate a static
        // blackhole backs would vanish from the peer on every
        // ROUTE-REFRESH. A single-path peer receives one route per
        // prefix, so the copy rides along only when the Loc-RIB
        // contributed no BGP path for it (the static-aggregate case).
        for copy in self.redistributed_bgp.values() {
            if copy.key.family != family
                || self.summary_only_suppresses(&copy.key)
                || copy.origin.peer == session
                || !self.orf_permits(session, family, &copy.key.prefix)
                || snapshot
                    .iter()
                    .any(|set| set.iter().any(|r| Self::same_export_path(r, copy)))
                || (!add_path_tx
                    && snapshot
                        .iter()
                        .any(|set| set.iter().any(|r| r.key == copy.key)))
            {
                continue;
            }
            let mut c = copy.clone();
            c.path_id = 0;
            snapshot.push(vec![c]);
        }
        let hooks = std::mem::take(&mut self.hooks);
        let mut advertised: Vec<&Route> = Vec::new();
        // The flattened refresh snapshot the batch packer receives;
        // declared outside the session borrow because `advertised`
        // holds references into it past the borrow's end.
        let mut candidates: Vec<Route> = Vec::new();
        // RFC 8212 section 3: an external session with no explicit export
        // policy re-advertises nothing after a route refresh - the
        // prior entries were withdrawn above, leaving the session's
        // Adj-RIB-Out empty as the RFC requires.
        let (_, rfc8212_deny_export) = self.rfc8212_denies(session);

        // Export hooks and (for Add-Path peers) the transmit path identifiers
        // are decided before the egress session's mutable borrow. The hooks run
        // first because a hook may rewrite the attributes a path is identified
        // by - the Adj-RIB-Out stores post-hook advertisements, so the
        // identifier assignment must compare post-hook routes or a surviving
        // path would not match its own stored copy (RFC 7911 section 1/section
        // 5, `stable_path_ids`). RFC 1997 section 2 gates the communities and
        // RFC 4271 section 5 strips the non-transitive attributes before the
        // hooks run - the same pre-policy position `export_work_for` uses, so a
        // refreshed table and a steady-state re-export emit the same
        // attributes.
        let Some(SessionState::Bgp { peer, .. }) = self.sessions.get(&session) else {
            self.hooks = hooks;
            return 0;
        };
        let snapshot: Vec<Vec<Route>> = snapshot
            .into_iter()
            .map(|mut set| {
                set.retain_mut(|route| {
                    !rfc8212_deny_export && peer.community_egress_permits(route) && {
                        peer.strip_non_transitive_egress(route);
                        if matches!(hooks.run_export_to(route, session), HookVerdict::Drop) {
                            false
                        } else {
                            self.intern_egress_bag(route);
                            true
                        }
                    }
                });
                if add_path_tx && !set.is_empty() {
                    let key = set[0].key.clone();
                    let current = self.adj_rib_out.paths_for(origin, &key);
                    Self::stable_path_ids(&mut set, &current);
                }
                set
            })
            .filter(|set| !set.is_empty())
            .collect();

        // Pre-compute the source peer's BGP Identifier and RR-client
        // flag for each route in `snapshot` before the egress session's
        // mutable borrow - `BgpPeer::advertise_with_originator` stamps
        // the identifier into ORIGINATOR_ID per RFC 4456 section 8 and applies
        // the section 6 rule 2 reflection with the client flag. The snapshot
        // may contain routes from many distinct source sessions
        // (Add-Path refresh of the full Loc-RIB view), so the lookup is
        // keyed by `route.origin.peer` and de-duplicated by the
        // BTreeMap.
        let originators: BTreeMap<u64, (Option<RouterId>, bool)> = snapshot
            .iter()
            .flatten()
            .map(|r| {
                (
                    r.origin.peer,
                    (
                        self.session_peer_bgp_id(r.origin.peer),
                        self.session_is_rr_client(r.origin.peer),
                    ),
                )
            })
            .collect();

        // Read after the route loops: the first nonzero value turns
        // into the once-per-session RFC 9234 section 5 notice.
        let mut otc_withheld = 0;
        if let Some(SessionState::Bgp { peer, conn, .. }) = self.sessions.get_mut(&session) {
            if !peer.is_established() {
                self.hooks = hooks;
                return 0;
            }
            // RFC 7313 brackets the refreshed table with BoRR/EoRR when
            // negotiated. Older RFC 2918 peers receive the same UPDATE delta
            // without the optional demarcation messages.
            let enhanced_refresh = !initial_dump && peer.begin_enhanced_route_refresh(family);
            for (key, ids) in &prior {
                let entries: Vec<lr_bgp::message::update::Nlri> = ids
                    .iter()
                    .map(|id| lr_bgp::message::update::Nlri::new(*id, key.prefix))
                    .collect();
                peer.withdraw_paths(&entries, family);
                for id in ids {
                    self.adj_rib_out.suppress(origin, key, *id);
                }
            }
            for set in snapshot {
                candidates.extend(set);
            }
            // RFC 4271 section 4.3: like the initial dump, the refresh
            // re-advertisement packs attribute-sharing routes into
            // shared UPDATEs instead of one message per prefix.
            let originators_ref = &originators;
            let announced = peer.advertise_batch_with_originator(&candidates, |r| {
                originators_ref
                    .get(&r.origin.peer)
                    .copied()
                    .unwrap_or((None, false))
            });
            advertised.extend(announced.into_iter().map(|i| &candidates[i]));
            otc_withheld = peer.otc_withheld();
            // ORF can defer a family's initial dump (RFC 5291 section 6).
            // RFC 7313 section 3.2 places its EoR before any enhanced refresh.
            if initial_dump && family != NlriFamily::BGP_LS {
                peer.send_end_of_rib_for(family);
            }
            if enhanced_refresh {
                peer.end_enhanced_route_refresh(family);
            }
            let bytes = peer.drain_outgoing();
            if !bytes.is_empty() {
                conn.put_output(&bytes);
            }
        }
        self.note_otc_egress_withhold(session, otc_withheld);
        self.hooks = hooks;
        let re_advertised = advertised.len();
        for route in advertised {
            self.adj_rib_out.advertise(origin, route, route.path_id);
            self.pending_events
                .push(RouterEvent::PrefixAdvertised(route.key.prefix));
        }
        re_advertised
    }

    /// Withdraw specific advertised paths of one prefix. Withdrawals are
    /// transmitted immediately (RFC 4271 section 9.2.1.1 applies MRAI to
    /// advertisements only) and cancel any pending advertisement set for
    /// the prefix.
    fn queue_or_send_withdrawal(&mut self, session: u64, key: &RouteKey, ids: &[u32]) {
        if let Some(state) = self.mrai.get_mut(&session) {
            state.pending.remove(key);
        }
        self.send_withdrawal(session, key, ids);
    }

    fn send_withdrawal(&mut self, session: u64, key: &RouteKey, ids: &[u32]) {
        let sent =
            if let Some(SessionState::Bgp { peer, conn, .. }) = self.sessions.get_mut(&session) {
                let entries: Vec<lr_bgp::message::update::Nlri> = ids
                    .iter()
                    .map(|id| lr_bgp::message::update::Nlri::new(*id, key.prefix))
                    .collect();
                peer.withdraw_paths(&entries, key.family);
                let bytes = peer.drain_outgoing();
                let sent = !bytes.is_empty();
                if sent {
                    conn.put_output(&bytes);
                }
                sent
            } else {
                false
            };
        if sent {
            // RFC 4271 section 9.2.1.1 paces *advertisements* only - the
            // interval does not apply to withdrawals, so a withdrawal
            // must not anchor `last_sent`: a withdraw followed by a
            // re-announce inside the same window would otherwise wait
            // a full interval past the withdrawal before the fresh
            // advertisement could leave, even though the previous
            // advertisement is already `interval_ms` old. The next
            // advertisement is paced against the last UPDATE that
            // carried one.
            let dest = RouteOrigin {
                proto: 0,
                peer: session,
            };
            for id in ids {
                self.adj_rib_out.suppress(dest, key, *id);
            }
            if let Some(state) = self.mrai.get_mut(&session) {
                state.withdrawals_since_gc = state.withdrawals_since_gc.saturating_add(1);
            }
            self.pending_events
                .push(RouterEvent::PrefixRetracted(key.prefix));
        }
    }

    fn flush_mrai(&mut self) {
        // Pop the due index until the clock: every entry whose
        // `(session, key)` still holds the very update that pushed it
        // sends now; an entry whose pending was superseded (a newer
        // change re-queued its own entry) or removed (a withdrawal
        // bypasses MRAI) is stale and skipped. The pop loop only
        // collects; the sends run after, so `send_advertisement_set`
        // can touch `mrai` freely.
        let mut due: Vec<(u64, Vec<Route>)> = Vec::new();
        while let Some(&Reverse((due_ms, session, ref key))) = self.mrai_due.peek() {
            if due_ms > self.now_ms {
                break;
            }
            let stale_or_live = self.mrai.get_mut(&session).and_then(|state| {
                let live = state
                    .pending
                    .get(key)
                    .is_some_and(|update| update.due_ms == due_ms);
                live.then(|| state.pending.remove(key).map(|update| update.routes))
                    .flatten()
            });
            self.mrai_due.pop();
            if let Some(routes) = stale_or_live {
                due.push((session, routes));
            }
        }
        for (session, routes) in due {
            self.send_advertisement_set(session, &routes);
        }
        // Sweep the pacing anchors of sessions whose withdrawals
        // accumulated since the last pass: an anchor whose key holds
        // no path in Adj-RIB-Out paces nothing the peer can receive,
        // and without the sweep one anchor per ever-advertised prefix
        // stays resident until the session itself comes down. The
        // counter gates the cost - the pass walks a session's whole
        // anchor set, so it runs only after real churn, not on every
        // idle tick.
        for (session, state) in self.mrai.iter_mut() {
            if state.withdrawals_since_gc < MRAI_ANCHOR_GC_WITHDRAWALS {
                continue;
            }
            state.withdrawals_since_gc = 0;
            let dest = RouteOrigin {
                proto: 0,
                peer: *session,
            };
            state
                .last_sent
                .retain(|key, _| !self.adj_rib_out.tx_path_ids(dest, key).is_empty());
        }
    }

    /// Withdraw every advertised path of one prefix from every session
    /// (the prefix has left the Loc-RIB entirely).
    fn propagate_withdrawal(&mut self, key: &RouteKey) {
        let sessions: Vec<u64> = self
            .sessions
            .iter()
            .filter_map(|(session, state)| {
                matches!(state, SessionState::Bgp { peer, .. } if peer.is_established())
                    .then_some(*session)
            })
            .filter(|session| {
                !self
                    .adj_rib_out
                    .tx_path_ids(
                        RouteOrigin {
                            proto: 0,
                            peer: *session,
                        },
                        key,
                    )
                    .is_empty()
            })
            .collect();
        for session in sessions {
            let ids = self.adj_rib_out.tx_path_ids(
                RouteOrigin {
                    proto: 0,
                    peer: session,
                },
                key,
            );
            self.queue_or_send_withdrawal(session, key, &ids);
        }
    }

    /// When a BGP session first reaches Established, advertise the whole
    /// Loc-RIB to it (initial table dump). Add-Path peers (RFC 7911)
    /// receive every ranked path of each prefix, single-path peers the
    /// best path only.
    fn on_bgp_established(&mut self, h: u64) {
        // The families the session speaks, each with its Add-Path mode
        // and the peer's PATHS-LIMIT receive value - the pair decides
        // which Loc-RIB view to dump and how deep. The third flag is
        // RFC 5291 section 6's initial suppression: when the peer advertised
        // that it will send ORF entries for the family, the sender waits
        // for them (or a plain ROUTE-REFRESH) before advertising that
        // family. Legacy IPv4 unicast joins the list only when the
        // session activates it (`default_ipv4_unicast` or an explicit
        // `mp_families` entry) - the per-family walk below reads one
        // RIB shard, so an inactive family must not appear here or a
        // v6-only session pays a full IPv4 table walk whose every
        // route the egress gate then refuses one by one.
        let families: Vec<(NlriFamily, bool, bool, Option<u16>)> = match self.sessions.get(&h) {
            Some(SessionState::Bgp { peer, .. }) => {
                let mut fams = Vec::new();
                if peer.config().ipv4_unicast_active() {
                    fams.push(NlriFamily::IPV4_UNICAST);
                }
                for f in &peer.config().mp_families {
                    if !fams.contains(f) {
                        fams.push(*f);
                    }
                }
                fams.into_iter()
                    .map(|f| {
                        (
                            f,
                            peer.add_path_tx_for(f),
                            self.orf_initial_suppressed(h, f),
                            peer.paths_limit_tx_for(f),
                        )
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        let mut snapshot: Vec<Route> = Vec::new();
        for (family, add_path_tx, suppressed, paths_limit) in &families {
            if *suppressed {
                continue;
            }
            if *add_path_tx {
                // draft-ietf-idr-addpath-paths-limit-00 section 3/section 6:
                // the peer's advertised receive limit caps how many paths the
                // sender places in one prefix's Add-Path set. The steady-state
                // export (`export_work_for`) and the refresh snapshot already
                // truncate to it; the initial dump must agree, or a peer
                // enforcing the limit with a teardown action resets on every
                // reconnect - the dump exceeds the limit, the session resets,
                // the reconnect dumps the same table again.
                let limit = paths_limit.map(usize::from).unwrap_or(usize::MAX);
                // One shard: the walk reads the family's own RIB shard
                // (`iter_sets_by_family`), not the whole Loc-RIB. A
                // cross-family `iter_sets` walk clones every family's
                // table into the snapshot pass only to drop the keys
                // whose family differs - with one dump per family, the
                // whole-table clone repeats once per spoken family.
                for (key, set) in self.loc_rib.iter_sets_by_family(*family) {
                    // RFC 4271 section 9.2.2.2 c (`summary-only`): a
                    // more-specific route inside a registered
                    // `summary_only` aggregate stays out of the dump
                    // - the steady-state export suppresses it, so the
                    // initial dump must agree or every new session
                    // learns the more-specifics its whole lifetime
                    // suppressed.
                    if self.summary_only_suppresses(&key) {
                        continue;
                    }
                    let mut admitted = 0usize;
                    for (slot, route) in set.iter().enumerate() {
                        if admitted >= limit {
                            break;
                        }
                        // Split horizon (RFC 4271 section 9.1.3 Phase 3): a
                        // route retained from this very session (e.g.
                        // under graceful restart) is not advertised back
                        // to it - the steady-state export path applies
                        // the same filter.
                        if route.origin.peer == h {
                            continue;
                        }
                        // rc.3 shared RIB: protocol-direct contributions
                        // (OSPF, Babel) never enter BGP advertisements -
                        // cross-protocol export stays opt-in through
                        // redistribution pipes (FRR `redistribute` /
                        // BIRD `pipe` semantics). The steady-state
                        // `export_selection` applies the same gate; the
                        // initial dump must agree, or every session
                        // establishment leaks non-BGP routes onto the
                        // wire without BGP's mandatory attributes
                        // (BIRD: "Missing mandatory ORIGIN attribute").
                        if route.protocol != Protocol::Bgp {
                            continue;
                        }
                        if !self.orf_permits(h, *family, &route.key.prefix) {
                            continue;
                        }
                        let mut r = route.clone();
                        r.path_id = slot as u32 + 1;
                        snapshot.push(r);
                        admitted += 1;
                    }
                }
            } else {
                // One shard, the single-path view of it - the same
                // per-family walk the Add-Path branch takes, so the
                // dump reads no other family's table.
                for route in self.loc_rib.iter_best_by_family(*family) {
                    // Same gates as the Add-Path branch: split
                    // horizon, the protocol-direct exclusion,
                    // summary-only suppression, and the peer's ORF.
                    if route.origin.peer == h
                        || route.protocol != Protocol::Bgp
                        || self.summary_only_suppresses(&route.key)
                        || !self.orf_permits(h, *family, &route.key.prefix)
                    {
                        continue;
                    }
                    snapshot.push(route);
                }
            }
        }
        // Redistribution copies kept outside Loc-RIB (see
        // `export_work_for`) must be part of the initial dump too -
        // otherwise a static aggregate that loses the Loc-RIB slot to
        // its own source is missing from every session established
        // after the pipe installed it.
        for (family, add_path_tx, suppressed, paths_limit) in &families {
            if *suppressed {
                continue;
            }
            for copy in self.redistributed_bgp.values() {
                if copy.key.family != *family
                    || self.summary_only_suppresses(&copy.key)
                    || copy.origin.peer == h
                    || !self.orf_permits(h, *family, &copy.key.prefix)
                    || snapshot.iter().any(|r| Self::same_export_path(r, copy))
                {
                    continue;
                }
                let mut r = copy.clone();
                if *add_path_tx {
                    // The same PATHS-LIMIT cap the ranked set just
                    // honoured: a copy for a key the Loc-RIB already
                    // filled to the peer's limit stays out of the
                    // dump (the steady-state `export_work_for`
                    // truncates the whole desired list, copy included).
                    let limit = paths_limit.map(usize::from).unwrap_or(usize::MAX);
                    let same_key = snapshot
                        .iter()
                        .filter(|existing| existing.key == copy.key)
                        .count();
                    if same_key >= limit {
                        continue;
                    }
                    r.path_id = snapshot
                        .iter()
                        .filter(|existing| existing.key == copy.key)
                        .map(|existing| existing.path_id)
                        .max()
                        .unwrap_or(0)
                        + 1;
                } else {
                    // A single-path peer receives one route per prefix;
                    // the Loc-RIB entry (if any) already covers it.
                    if snapshot.iter().any(|existing| existing.key == copy.key) {
                        continue;
                    }
                    r.path_id = 0;
                }
                snapshot.push(r);
            }
        }
        let hooks = std::mem::take(&mut self.hooks);
        // The gate-surviving, hook-adjusted routes the batch packer
        // receives, as indices into `candidates`: RFC 4271 section 4.3 packs
        // these into shared UPDATEs. Indices (not references) so the
        // egress bags can be merged onto their interned instances
        // after the session borrow ends, before the Adj-RIB-Out store.
        let mut advertised: Vec<usize> = Vec::new();
        let mut candidates: Vec<Route> = Vec::new();
        // Read after the route loop: the first nonzero value turns into
        // the once-per-session RFC 9234 section 5 notice.
        let mut otc_withheld = 0;
        // RFC 8212 section 3: an external session with no explicit export
        // policy receives an empty initial dump (EoR still flows - the
        // peer's convergence logic depends on it). Warn once per
        // session lifetime, not per establishment.
        let (_, rfc8212_deny_export) = self.rfc8212_denies(h);
        if rfc8212_deny_export {
            let st = self.session_policy.entry(h).or_default();
            if !st.warned_export {
                st.warned_export = true;
                self.pending_events.push(RouterEvent::Log(format!(
                    "session {h}: no export policy - advertising nothing (RFC 8212)"
                )));
            }
        }

        // Pre-compute the source peer's BGP Identifier and RR-client
        // flag for each route in `snapshot` before the egress session's
        // mutable borrow - `BgpPeer::advertise_with_originator` stamps
        // the identifier into ORIGINATOR_ID per RFC 4456 section 8 and applies
        // the section 6 rule 2 reflection with the client flag. The initial
        // dump covers the whole Loc-RIB, so the snapshot typically
        // contains routes from many distinct source sessions; the
        // lookup is keyed by `route.origin.peer` and de-duplicated by
        // the BTreeMap.
        let originators: BTreeMap<u64, (Option<RouterId>, bool)> = snapshot
            .iter()
            .map(|r| {
                (
                    r.origin.peer,
                    (
                        self.session_peer_bgp_id(r.origin.peer),
                        self.session_is_rr_client(r.origin.peer),
                    ),
                )
            })
            .collect();

        // RFC 5291 section 6: send the configured ORF entries once the session
        // is up, so the peer can constrain its Adj-RIB-Out before (or
        // while) it sends routes. The FSM drops the message when the
        // capability was not negotiated in a send-compatible direction.
        let orf_tx = self.orf_tx.get(&h).cloned().unwrap_or_default();

        if let Some(SessionState::Bgp { peer, conn, .. }) = self.sessions.get_mut(&h) {
            for (family, entries) in &orf_tx {
                if entries.is_empty() {
                    continue;
                }
                let list = lr_bgp::message::OrfList::address_prefix(entries.clone());
                peer.send_orf(
                    *family,
                    lr_bgp::message::OrfWhenToRefresh::Immediate,
                    std::slice::from_ref(&list),
                );
            }
            for route in &snapshot {
                if rfc8212_deny_export {
                    continue;
                }
                // RFC 1997 section 2 community gate and RFC 4271 section 5
                // strip run before the export hooks - the pre-policy position
                // the steady-state `export_work_for` uses, so the initial dump
                // carries the same attributes a re-export would.
                if !peer.community_egress_permits(route) {
                    continue;
                }
                let mut r = route.clone();
                peer.strip_non_transitive_egress(&mut r);
                if matches!(hooks.run_export_to(&mut r, h), HookVerdict::Drop) {
                    continue;
                }
                candidates.push(r);
            }
            // RFC 4271 section 4.3: the dump packs routes whose egress
            // attributes are identical into shared UPDATEs (one message
            // carries many prefixes) instead of one message per route -
            // the shape FRR and BIRD emit for a table dump.
            let originators_ref = &originators;
            let announced = peer.advertise_batch_with_originator(&candidates, |r| {
                originators_ref
                    .get(&r.origin.peer)
                    .copied()
                    .unwrap_or((None, false))
            });
            advertised.extend(announced);
            otc_withheld = peer.otc_withheld();
            // RFC 4724 section 4: signal convergence for every completed dump.
            // RFC 5291 section 6: a deferred family gets its marker when ORF
            // or the first Route Refresh releases its initial dump.
            for (family, _, suppressed, _) in families {
                // BGP-LS is published by its separate topology driver.
                if !suppressed && family != NlriFamily::BGP_LS {
                    peer.send_end_of_rib_for(family);
                }
            }
            let bytes = peer.drain_outgoing();
            if !bytes.is_empty() {
                conn.put_output(&bytes);
            }
        }
        self.note_otc_egress_withhold(h, otc_withheld);
        self.hooks = hooks;
        // Merge each advertised egress bag onto its interned instance
        // before the store: the dump stripped every route in place, so
        // without this each (session, prefix) entry would hold a
        // private copy of the stripped form the whole table just
        // produced a shared instance of.
        for i in &advertised {
            self.intern_egress_bag(&mut candidates[*i]);
        }
        for i in advertised {
            let r = &candidates[i];
            self.adj_rib_out
                .advertise(RouteOrigin { proto: 0, peer: h }, r, r.path_id);
        }
    }

    // ----- BGP action dispatch -----

    fn dispatch_bgp_actions(&mut self, session: u64, actions: Vec<BgpAction>) {
        // Track establishment transitions so embedders learn about session
        // death from tick() too, not only from feed_input().
        let mut transition_up = false;
        let mut transition_down = false;
        if let Some(SessionState::Bgp {
            peer,
            established,
            stats,
            ..
        }) = self.sessions.get_mut(&session)
        {
            let now_est = peer.is_established();
            if now_est && !*established {
                *established = true;
                transition_up = true;
                // latch the established timestamp and bump
                // the monotonic transition counter. `now_ms` is the
                // logical clock the embedder drives via `tick()`.
                stats.record_transition(self.now_ms, true);
                self.pending_events.push(RouterEvent::PeerStateChange {
                    session: SessionHandle(session),
                    state: "Established",
                });
            } else if !now_est && *established {
                *established = false;
                transition_down = true;
                stats.record_transition(self.now_ms, false);
                self.pending_events.push(RouterEvent::PeerStateChange {
                    session: SessionHandle(session),
                    state: "Idle",
                });
            }
        }
        // BMP events fire outside the borrow scope so they can read
        // session state without conflicting with the mutable borrow above.
        if transition_up {
            self.bmp_peer_up(session);
        }
        if transition_down {
            self.bmp_peer_down(session);
        }
        for a in actions {
            match a {
                BgpAction::Send(b) => {
                    if let Some(state) = self.sessions.get_mut(&session) {
                        state.conn().put_output(&b);
                    }
                }
                BgpAction::SetTimer(id, spec) => {
                    self.timers
                        .arm(Instant(self.now_ms), encode_timer(session, id), spec);
                }
                BgpAction::CancelTimer(id) => {
                    self.timers.cancel(encode_timer(session, id));
                }
                BgpAction::InstallRoute(mut r) => {
                    // Stamp the route with the session's peer transport source
                    // address under the private `LrPeerSourceAddress` attribute
                    // tag. The best-path comparator's step 8 (lr's tiebreak
                    // past the RFC 4271 section 9.1.2.2 (a)-(g) list) then
                    // compares the route's `next_hop` to the peer source - a
                    // route whose NEXT_HOP matches its peer source is the route
                    // the peer originated (IGP cost zero by construction),
                    // winning over one the peer re-advertises. Skipped when the
                    // session has no configured peer address (the comparator's
                    // step 8 then ties through to the remaining tiebreakers).
                    //
                    // The same block stamps the peer's BGP Identifier
                    // (`LrPeerBgpId`): the comparator's step 10 uses
                    // it when the route carries no ORIGINATOR_ID (the
                    // FRR/BIRD substitution - without it such a route
                    // compared as identifier 0 and beat every real
                    // router id). Skipped when the session's peer id
                    // is not known yet.
                    //
                    // Both stamps write straight into the bag: this
                    // is the per-route import path, and rebuilding the
                    // map form (one heap allocation per attribute the
                    // route carries) to attach two tags cost the
                    // import 2xN allocations on every learned route.
                    if let Some(SessionState::Bgp { .. }) = self.sessions.get(&r.origin.peer) {
                        if let Some(SessionState::Bgp {
                            peer_address: Some(addr),
                            ..
                        }) = self.sessions.get(&r.origin.peer)
                        {
                            lr_bgp::path::stamp_peer_source_address(&mut r.attributes, *addr);
                        }
                        if let Some(rid) = self.session_peer_bgp_id(r.origin.peer) {
                            lr_bgp::path::stamp_peer_bgp_id(&mut r.attributes, rid.as_u32());
                        }
                    }
                    self.import_route(r);
                }
                BgpAction::WithdrawRoute { key, path_id } => {
                    // Withdrawals carry the origin implicitly: the session
                    // that reports them is the origin. The proto slot must
                    // match the one the FSM used at installation
                    // (0 = eBGP, 1 = iBGP), or an iBGP withdrawal misses
                    // the Adj-RIB-In entry and leaves a stale path.
                    let origin = RouteOrigin {
                        proto: u32::from(self.session_is_internal(session)),
                        peer: session,
                    };
                    self.withdraw_from_session(origin, &key, path_id);
                }
                BgpAction::RouteRefreshRequested(family) => {
                    // RFC 5291 section 6: a plain ROUTE-REFRESH also lifts the
                    // initial ORF suppression for the family and applies
                    // any entries received with `DEFER`.
                    let initial_dump = self.orf_initial_suppressed(session, family);
                    self.orf_rx.entry(session).or_default().ready.insert(family);
                    self.reannounce_to_session(session, family, initial_dump);
                }
                BgpAction::OrfReceived {
                    family,
                    when,
                    lists,
                } => {
                    self.apply_orf(session, family, when, &lists);
                }
                BgpAction::BeginOfRouteRefresh(family) => {
                    // RFC 7313 section 3.2 BoRR: the peer is about to
                    // start sending the refreshed table for this
                    // family. The router logs the demarcation marker
                    // so the operator can correlate the BoRR with the
                    // matching EoRR (`BgpAction::EndOfRib` runs the
                    // existing `on_end_of_rib` purge for the family)
                    // and any routes the peer did not refresh are
                    // removed. The router does not pre-mark the
                    // session's routes as "expected to be replaced"
                    // in this slice - the `on_end_of_rib` purge
                    // already removes any route the peer did not
                    // refresh (matching the implicit EoR marker
                    // shape), so a pre-mark would only be useful for
                    // an embedder that wants live visibility into
                    // "this route is being refreshed" (a follow-up
                    // could add a `RouteRefreshing` flag to the
                    // session stats; not needed for correctness).
                    self.pending_events.push(RouterEvent::Log(format!(
                        "session {} received Begin-of-Route-Refresh (BoRR) for AFI {}/SAFI {} - enhanced route refresh in progress",
                        session, family.afi, family.safi
                    )));
                }
                BgpAction::EndOfRib(family) => {
                    // RFC 4724 section 4.2 and RFC 9494 section 4.2: complete
                    // restart retention for the signaled family.
                    self.on_end_of_rib(session, family);
                }
                BgpAction::Emit(ev) => {
                    let ev: RouterEvent = ev.into();
                    self.pending_events.push(ev);
                }
                BgpAction::Close => {
                    // The FSM ended the session (hold timer expiry,
                    // NOTIFICATION received, parse error, ManualStop):
                    // tear it down exactly like a transport close -
                    // purge the peer's routes (or retain them under
                    // RFC 4724/9494) - and let the embedder close the
                    // transport. When the transport also closes later,
                    // the teardown re-runs idempotently (nothing left
                    // to purge).
                    //
                    // latch the close reason into the
                    // session stats. `peer.received_notification()`
                    // is the most precise signal here - it is set
                    // before the FSM emits Close on a NOTIFICATION
                    // and cleared on `reset()`, so it cleanly
                    // distinguishes the NOTIFICATION path from the
                    // hold-timer / transport-close / ManualStop paths.
                    // A NOTIFICATION the FSM itself sent names the
                    // remaining deliberate closes: its RFC 4271 section 4.5
                    // error code classifies the cause (a hold-timer
                    // expiry, a malformed UPDATE the codec rejected)
                    // and its Data field carries the diagnostic the
                    // operator would otherwise need a packet capture
                    // to read.
                    let cause = match self.sessions.get(&session) {
                        Some(SessionState::Bgp { peer, .. }) if peer.bfd_down_teardown() => {
                            SessionErrorKind::BfdDown
                        }
                        Some(SessionState::Bgp { peer, .. }) if peer.notification_received() => {
                            SessionErrorKind::NotificationReceived
                        }
                        // `administrative_close` is set by
                        // `shutdown_session` before the FSM emits a
                        // Close with a Cease NOTIFICATION - distinguish
                        // it from a peer-initiated NOTIFICATION.
                        _ if self.administrative_close.contains(&session) => {
                            SessionErrorKind::Manual
                        }
                        Some(SessionState::Bgp { peer, .. }) => {
                            match peer.last_sent_notification() {
                                // Hold Timer Expired (code 4): the
                                // FSM's own timer armed the NOTIFICATION.
                                Some(n) if n.code == 4 => SessionErrorKind::HoldTimerExpired,
                                // Message Header (1) / Open (2) /
                                // Update (3) errors: the peer's bytes
                                // could not be parsed - the codec
                                // rejected them.
                                Some(n) if matches!(n.code, 1..=3) => SessionErrorKind::ParseError,
                                // Every other sent NOTIFICATION (a
                                // Cease the router asked for, an FSM
                                // error) keeps the generic bucket.
                                Some(_) => SessionErrorKind::Other,
                                None => SessionErrorKind::Other,
                            }
                        }
                        _ => SessionErrorKind::Other,
                    };
                    // RFC 7606 section 6 asks that a session-resetting defect
                    // be logged naming the cause. The NOTIFICATION the
                    // FSM queued carries it - surface the codes and the
                    // diagnostic Data field so the operator sees the
                    // same text the peer received.
                    if let Some(SessionState::Bgp { peer, .. }) = self.sessions.get(&session) {
                        if let Some(n) = peer.last_sent_notification() {
                            let diag = if n.reason.is_empty() {
                                String::new()
                            } else {
                                format!(": {}", n.reason)
                            };
                            self.pending_events.push(RouterEvent::Log(format!(
                                "session {session} closed by a NOTIFICATION sent to the peer \
                                 (error {}/{}){diag}",
                                n.code, n.subcode
                            )));
                        }
                    }
                    if let Some(SessionState::Bgp { stats, .. }) = self.sessions.get_mut(&session) {
                        stats.record_error(cause, self.now_ms);
                    }
                    self.teardown_bgp_session(session);
                }
                BgpAction::None => {}
            }
        }
        // The FSM buffers outbound bytes internally (OPEN/KEEPALIVE/UPDATE
        // are appended to `peer.out_buf`, not emitted as Send actions).
        // Flush them into the session connection so drain_output sees them.
        self.flush_peer_output(session);
    }

    /// Move any bytes the peer FSM buffered into the session connection.
    fn flush_peer_output(&mut self, session: u64) {
        if let Some(SessionState::Bgp { peer, conn, .. }) = self.sessions.get_mut(&session) {
            let bytes = peer.drain_outgoing();
            if !bytes.is_empty() {
                conn.put_output(&bytes);
            }
        }
    }
    /// Tell a session its transport went away (peer closed, TCP reset,
    /// connect timeout). RFC 4724 / RFC 9494 peers retain routes until the
    /// negotiated deadline; all other sessions follow RFC 4271 immediate
    /// purge.
    ///
    /// `BgpEvent::TransportClose` always yields [`BgpAction::Close`],
    /// which [`Self::dispatch_bgp_actions`] routes through
    /// [`Self::teardown_bgp_session`] - the same path an FSM-initiated
    /// close takes (hold timer expiry, NOTIFICATION received, parse
    /// error, ManualStop). A transport close arriving after the FSM
    /// already closed re-runs the teardown idempotently, so nothing is
    /// double-purged.
    pub fn close_session(&mut self, h: SessionHandle) {
        let Some(state) = self.sessions.get_mut(&h.0) else {
            return;
        };
        let actions = match state {
            SessionState::Bgp { peer, .. } => peer.step(BgpEvent::TransportClose),
            SessionState::Ospf { .. } | SessionState::Babel { .. } => Vec::new(),
        };
        self.dispatch_bgp_actions(h.0, actions);
    }

    /// Close a BGP session whose teardown the *remote* end caused: the
    /// peer closed the connection, the transport failed, or the BFD
    /// probe declared the peer unreachable. Same close path as
    /// [`Self::close_session`]; the difference is bookkeeping for the
    /// BMP Peer Down message (RFC 7854 section 4.9), which reports
    /// reason 4 ("the remote system closed the session without a
    /// notification - including any unexpected termination of the
    /// transport session") instead of reason 2 (a local close). A
    /// NOTIFICATION the peer sent earlier in the incarnation still
    /// wins: the Peer Down emission prefers reason 3 with the received
    /// PDU.
    pub fn close_session_remote(&mut self, h: SessionHandle) {
        if let Some(SessionState::Bgp {
            bmp_remote_close, ..
        }) = self.sessions.get_mut(&h.0)
        {
            *bmp_remote_close = true;
        }
        self.close_session(h);
    }

    /// Administratively close a live session with a Cease / Administrative
    /// Shutdown NOTIFICATION (RFC 4486 section 4.1 subcode 2) instead of a bare
    /// FIN - the graceful-shutdown path for embedders (FRR `neighbor
    /// shutdown`, BIRD protocol disable parity). A session whose FSM is
    /// already Idle (the transport died first, or the peer already sent
    /// its own NOTIFICATION) is closed without a queued message.
    pub fn shutdown_session(&mut self, h: SessionHandle) {
        self.admin_close_session(h, BgpCeaseSubcode::AdministrativeShutdown);
    }

    /// Close a live session with a Cease / Administrative Reset
    /// NOTIFICATION (RFC 4486 section 4.1 subcode 4) - the configuration-reload
    /// path for a peer whose session-affecting fields changed (FRR sends
    /// the same subcode when `clear bgp` re-establishes a neighbor after
    /// a reconfiguration). The peer flushes the routes it learned (no
    /// RFC 4724/9494 retention: the close is deliberate).
    pub fn reset_session(&mut self, h: SessionHandle) {
        self.admin_close_session(h, BgpCeaseSubcode::AdministrativeReset);
    }

    /// Close a live session with a Cease / Peer De-configured
    /// NOTIFICATION (RFC 4486 section 4.1 subcode 3) - the path for a peer
    /// removed from the configuration at runtime.
    pub fn deconfigure_session(&mut self, h: SessionHandle) {
        self.admin_close_session(h, BgpCeaseSubcode::PeerDeconfigured);
    }

    /// The shared body of the administrative close family: queue the
    /// NOTIFICATION (unless the FSM is already Idle), latch the
    /// deliberate-goodbye bit that suppresses RFC 4724/9494 route
    /// retention, then run the ordinary transport close.
    fn admin_close_session(&mut self, h: SessionHandle, subcode: BgpCeaseSubcode) {
        let mut administrative = false;
        if let Some(SessionState::Bgp { peer, .. }) = self.sessions.get_mut(&h.0) {
            if peer.state() != BgpState::Idle {
                peer.enqueue_notification(BgpErrorCode::Cease, subcode as u8);
                administrative = true;
            }
        }
        // Only a session we actually said goodbye to (FSM still live,
        // RFC 4486 section 4.1 NOTIFICATION queued) counts as a deliberate
        // teardown; a session the transport already killed keeps its
        // silent-death semantics (RFC 4724/9494 retention).
        if administrative {
            self.administrative_close.insert(h.0);
        }
        self.close_session(h);
    }

    /// RFC 4271 section 6.8 connection collision resolution. Called after an
    /// OPEN advanced `session` out of OpenSent (it is in OpenConfirm or
    /// -- with an OPEN+KEEPALIVE in one read - Established).
    ///
    /// A sibling session collides when it belongs to the same
    /// `collision_group`, speaks BGP to a remote whose BGP Identifier
    /// equals the one in the just-received OPEN, and is in OpenSent or
    /// OpenConfirm (section 6.8: OpenConfirm MUST be examined, OpenSent MAY -
    /// we follow FRR `bgp_collision_detect` and examine both; the
    /// OPEN-bearing sibling's role settles the winner without racy
    /// arrival-order assumptions). An Established sibling always wins:
    /// "unless allowed via configuration, a connection collision with
    /// an existing BGP connection that is in the Established state
    /// causes closing of the newly created connection".
    ///
    /// Resolution follows the convention - retain the connection
    /// initiated by the speaker with the higher BGP Identifier
    /// (4-octet unsigned comparison, RFC 4271 section 6.8 step 1) - expressed
    /// through the sessions' TCP initiator roles, which is the
    /// convergent reading of the (erratum-corrected) steps 2/3 and
    /// exactly what FRR implements. Identical BGP Identifiers never
    /// reach this path: the FSM's OPEN validation rejects a peer
    ///Identifier equal to the local one (FRR
    /// `BGP_NOTIFY_OPEN_BAD_BGP_ID` parity) before OpenConfirm; the AS
    /// tie-break below remains as a defensive fallback.
    ///
    /// The losing side gets its FSM-buffered OPEN reply dropped, a
    /// Cease / Connection Collision Resolution NOTIFICATION (RFC 4486
    /// subcode 7) queued, and a full teardown - the embedder flushes
    /// the notification and closes the transport.
    ///
    /// Returns `true` when `session` itself lost: the caller must drop
    /// the pending actions its feed produced (the FSM already moved to
    /// Idle here).
    fn resolve_connection_collision(&mut self, session: u64) -> bool {
        // Sessions without a group never collide (the zero-overhead path
        // for every single-transport peer).
        let Some((group, s_locally_initiated)) = self.collision_meta.get(&session).copied() else {
            return false;
        };
        let Some(SessionState::Bgp { peer, .. }) = self.sessions.get(&session) else {
            return false;
        };
        let Some(remote_id) = peer.peer_bgp_id() else {
            return false;
        };
        let local_id = peer.config().local_bgp_id;
        let local_as = peer.config().local_as;
        let peer_as = peer.config().peer_as;

        let siblings: Vec<u64> = self
            .collision_meta
            .iter()
            .filter(|(sid, (g, _))| **sid != session && *g == group)
            .map(|(sid, _)| *sid)
            .collect();

        for t in siblings {
            let Some(SessionState::Bgp { peer: t_peer, .. }) = self.sessions.get(&t) else {
                continue;
            };
            // section 6.8: only a connection to a speaker whose BGP Identifier
            // equals the one in the OPEN message collides. An OpenSent
            // sibling has not received an OPEN yet, so it cannot carry
            // its peer's Identifier - but the shared collision group is
            // precisely the "BGP Identifier of the peer known by means
            // outside of the protocol" the RFC's OpenSent clause asks
            // for: the embedder declared both sessions to be the same
            // peer.
            if t_peer.state() != BgpState::OpenSent && t_peer.peer_bgp_id() != Some(remote_id) {
                continue;
            }
            match t_peer.state() {
                BgpState::Established => {
                    self.close_collision_loser(
                        session,
                        t,
                        "an Established connection wins (RFC 4271 section 6.8)",
                    );
                    return true;
                }
                BgpState::OpenSent | BgpState::OpenConfirm => {
                    let t_locally_initiated = self
                        .collision_meta
                        .get(&t)
                        .map(|(_, li)| *li)
                        .unwrap_or(false);
                    if t_locally_initiated == s_locally_initiated {
                        // Both sides play the same transport role - the
                        // section 6.8 convention cannot rank them; leave the
                        // embedder's configuration alone.
                        continue;
                    }
                    let remote_initiated_wins = if local_id.0 < remote_id.0 {
                        true
                    } else if local_id.0 > remote_id.0 {
                        false
                    } else {
                        // Identical BGP Identifiers are a misconfiguration;
                        // FRR tie-breaks by AS number and logs loudly.
                        self.pending_events.push(RouterEvent::Log(format!(
                            "connection collision: peer's router-id {remote_id} equals ours \
                             (RFC 4271 section 6.8); tie-breaking by AS number"
                        )));
                        local_as < peer_as
                    };
                    let session_wins = if s_locally_initiated {
                        !remote_initiated_wins
                    } else {
                        remote_initiated_wins
                    };
                    if session_wins {
                        self.close_collision_loser(
                            t,
                            session,
                            "the connection initiated by the higher BGP Identifier wins \
                             (RFC 4271 section 6.8)",
                        );
                    } else {
                        self.close_collision_loser(
                            session,
                            t,
                            "the connection initiated by the higher BGP Identifier wins \
                             (RFC 4271 section 6.8)",
                        );
                        return true;
                    }
                    return false;
                }
                _ => {}
            }
        }
        false
    }

    /// Close one side of a resolved section 6.8 collision: drop any
    /// FSM-buffered reply (the KEEPALIVE an OpenConfirm peer already
    /// queued), queue the Cease / Connection Collision Resolution
    /// NOTIFICATION (RFC 4486 subcode 7), drive the FSM to Idle and run
    /// the ordinary teardown. `winner` only feeds the log line.
    fn close_collision_loser(&mut self, loser: u64, winner: u64, why: &str) {
        let actions = if let Some(SessionState::Bgp { peer, .. }) = self.sessions.get_mut(&loser) {
            peer.drain_outgoing();
            peer.enqueue_notification(
                BgpErrorCode::Cease,
                BgpCeaseSubcode::ConnectionCollision as u8,
            );
            peer.step(BgpEvent::ManualStop)
        } else {
            return;
        };
        // Latch the loss so the embedder's connector backs off instead of
        // redialing while the winning transport (here or at the peer)
        // completes its handshake.
        self.collision_lost.insert(loser);
        self.pending_events.push(RouterEvent::Log(format!(
            "connection collision between sessions #{loser} and #{winner} resolved: \
             closing #{loser} - {why}"
        )));
        self.dispatch_bgp_actions(loser, actions);
    }

    /// Common teardown for a BGP session that went down - whether the
    /// FSM itself reported it via [`BgpAction::Close`] or the transport
    /// closed underneath us (see [`Self::close_session`]). Clears the
    /// session's outbound bookkeeping, then either enters RFC 4724 /
    /// RFC 9494 retention (routes stay in Adj-RIB-In until the
    /// negotiated deadline) or purges the session's contribution from
    /// the RIB pipeline (RFC 4271 section 6: the Adj-RIB-In is cleared and the
    /// Loc-RIB re-selected, withdrawing the stale best routes from the
    /// other sessions' Adj-RIB-Out).
    fn teardown_bgp_session(&mut self, session: u64) {
        for origin in Self::bgp_route_origins(session) {
            self.adj_rib_out.clear_for(origin);
        }
        // RFC 5291 section 6: the lifetime of a received ORF is the BGP
        // session, so the peer's entries die with the transport
        // incarnation. The locally configured ORF we send (`orf_tx`)
        // survives, because a re-established session must resend it.
        self.orf_rx.remove(&session);
        if let Some(mrai) = self.mrai.get_mut(&session) {
            mrai.last_sent.clear();
            mrai.pending.clear();
        }
        // Clear maximum-prefix bookkeeping so a re-established session
        // starts with fresh threshold/exceeded latches.
        if let Some(state) = self.max_prefix_state.get_mut(&session) {
            state.exceeded = false;
            state.threshold_warned = false;
        }
        // The PATHS-LIMIT latches follow the same rule: a
        // re-established session starts with a fresh section 5 discard log
        // and a fresh section 4 teardown arm. The admission-gate rejection
        // counter resets too, after one closing line carries its
        // total - the session-level summary of what the gates
        // withheld over the session's lifetime (the first rejection
        // and every decade crossing were logged as they happened).
        if let Some(state) = self.session_policy.get_mut(&session) {
            state.warned_paths_limit = false;
            state.torndown_paths_limit = false;
            let rejections = state.gate_rejections;
            state.gate_rejections = 0;
            if rejections > 1 {
                self.pending_events.push(RouterEvent::Log(format!(
                    "session {session}: admission gates rejected {rejections} routes \
                     over the session"
                )));
            }
        }
        // Exchange plane: the record sets a session sent leave with
        // it; the partial-transit counter resets too (feature
        // `exchange-plane`).
        #[cfg(feature = "exchange-plane")]
        self.exchange_plane_state.remove(&session);
        // Compute the retention windows from the peer's negotiated
        // GR/LLGR values. The FSM step that produced Close clears
        // nothing, but keep the ordering explicit: this must run before
        // any mutation that could reset the negotiated state.
        let retention = match self.sessions.get(&session) {
            Some(SessionState::Bgp {
                peer,
                was_established,
                ..
            }) => {
                // RFC 4724 section 2: retention protects the routes an
                // ESTABLISHED session learned. A transport that died
                // mid-handshake (e.g. a section 6.8 collision loser) carries no
                // routes - entering retention would only pin an empty
                // window and short-circuit the next teardown's cleanup.
                //
                // Deliberate goodbyes never retain either (BIRD parity -
                // BIRD arms GR only on a silent transport failure, never
                // on a received NOTIFICATION): the peer announced it is
                // going away on purpose (any received NOTIFICATION,
                // RFC 4486), or WE administratively closed the session -
                // nobody is restarting, so stale routes would only
                // blackhole traffic for the whole window.
                if peer.notification_received()
                    || peer.bfd_down_teardown()
                    || self.administrative_close.contains(&session)
                {
                    return self.session_down_cleanup(session);
                }
                if !*was_established {
                    // A failed reconnect leaves earlier retention
                    // deadlines in effect (RFC 9494 section 4.2).
                    if !self.graceful_restart.contains_key(&session) {
                        self.session_down_cleanup(session);
                    }
                    return;
                }
                let restart_time = peer.negotiated_graceful_restart_time().unwrap_or(0);
                // RFC 9494 section 4.2: per-family LLST extends the retention
                // window beyond the RFC 4724 restart time. The received
                // timer may be capped by local configuration.
                let cap = self.llgr_caps.get(&session).copied();
                let mut llgr_deadlines = BTreeMap::new();
                for (family, llst) in peer.negotiated_llgr_families() {
                    let llst = cap.map(|c| llst.min(c)).unwrap_or(llst);
                    if llst > 0 {
                        let deadline = self
                            .now_ms
                            .saturating_add(u64::from(restart_time).saturating_mul(1_000))
                            .saturating_add(u64::from(llst).saturating_mul(1_000));
                        llgr_deadlines.insert(family, deadline);
                    }
                }
                Some((restart_time, llgr_deadlines))
            }
            _ => None,
        };
        let Some((restart_time, llgr_deadlines)) = retention else {
            return self.session_down_cleanup(session);
        };
        if restart_time == 0 && llgr_deadlines.is_empty() {
            return self.session_down_cleanup(session);
        }

        let families: BTreeSet<_> = Self::bgp_route_origins(session)
            .into_iter()
            .flat_map(|origin| {
                self.adj_rib_in
                    .iter_origin(origin)
                    .chain(self.pre_policy_adj_rib_in.iter_origin(origin))
            })
            .map(|route| route.key.family)
            .collect();
        let restart_expires_at_ms = self.now_ms.saturating_add(u64::from(restart_time) * 1_000);
        let mut pending = self.graceful_restart.remove(&session).unwrap_or_default();
        let mut added = false;
        for family in families {
            if let Some(state) = pending.get_mut(&family) {
                // Consecutive restarts retain this family's original
                // deadline. A route must be refreshed on the new session.
                if state.refreshed.values().any(|admitted| *admitted) {
                    state.marked_stale = false;
                }
                state.refreshed.clear();
                continue;
            }
            let llgr_expires_at_ms = llgr_deadlines.get(&family).copied();
            if restart_time == 0 && llgr_expires_at_ms.is_none() {
                self.purge_unrefreshed_family(session, family, &BTreeMap::new());
                continue;
            }
            pending.insert(
                family,
                GracefulRestartFamily {
                    restart_expires_at_ms,
                    llgr_expires_at_ms,
                    marked_stale: false,
                    refreshed: BTreeMap::new(),
                },
            );
            added = true;
        }
        if added {
            let llgr_families: Vec<_> = pending
                .iter()
                .filter(|(_, state)| state.llgr_expires_at_ms.is_some())
                .map(|(f, _)| format!("{}/{}", f.afi, f.safi))
                .collect();
            self.pending_events.push(RouterEvent::Log(format!(
                "session {session} entered graceful-restart retention for {restart_time} seconds{}",
                if llgr_families.is_empty() {
                    String::new()
                } else {
                    format!(" + LLGR for families {llgr_families:?}")
                }
            )));
        }
        if !pending.is_empty() {
            self.graceful_restart.insert(session, pending);
        }
    }

    fn bgp_route_origins(session: u64) -> [RouteOrigin; 2] {
        [
            RouteOrigin {
                proto: 0,
                peer: session,
            },
            RouteOrigin {
                proto: 1,
                peer: session,
            },
        ]
    }

    /// Purge a session's contribution from the RIB pipeline after the
    /// session went down: clear its Adj-RIB-In slice and re-run selection
    /// for the affected prefixes (RFC 4271: routes learned from a peer do
    /// not survive the session that carried them).
    fn session_down_cleanup(&mut self, session: u64) {
        self.graceful_restart.remove(&session);
        let origins = Self::bgp_route_origins(session);
        let affected: Vec<RouteKey> = origins
            .into_iter()
            .flat_map(|origin| self.adj_rib_in.iter_origin(origin))
            .map(|r| r.key.clone())
            .collect();
        // One entry per purged route (both origins counted) - keep the
        // incremental max-prefix counter exact.
        if let Some(st) = self.max_prefix_state.get_mut(&session) {
            st.count = st.count.saturating_sub(affected.len() as u32);
        }
        for origin in origins {
            self.adj_rib_in.clear_for(origin);
            // W2.4: also drop the session's pre-policy slice - the
            // peer's raw routes do not survive the session either.
            self.pre_policy_adj_rib_in.clear_for(origin);
            self.adj_rib_out.clear_for(origin);
        }
        if affected.is_empty() {
            return;
        }
        for key in affected {
            self.reselect(&key);
        }
        self.pending_events.push(RouterEvent::Log(format!(
            "session {} down: purged its Adj-RIB-In routes",
            session
        )));
    }

    // ----- RFC 4724 + RFC 9494 retention processing -----

    /// At the start of a family's LLGR period, mark its unrefreshed
    /// paths stale and purge paths carrying NO_LLGR (RFC 9494 section 4.2).
    fn enter_llgr_period(
        &mut self,
        session: u64,
        family: NlriFamily,
        refreshed: &BTreeMap<(RouteKey, u32), bool>,
    ) {
        let mut affected: Vec<RouteKey> = Vec::new();
        for origin in Self::bgp_route_origins(session) {
            let stale: Vec<_> = self
                .adj_rib_in
                .iter_origin(origin)
                .filter(|route| route.key.family == family)
                .map(|route| (route.key.clone(), route.path_id))
                .filter(|path| refreshed.get(path) != Some(&true))
                .collect();
            for (key, path_id) in stale {
                let mut route = self
                    .adj_rib_in
                    .withdraw(origin, &key, path_id)
                    .expect("path just collected");
                let mut attrs: PathAttributes = route.attributes.into();
                if attrs.has_community(Community::NO_LLGR) {
                    if !refreshed.contains_key(&(key.clone(), path_id)) {
                        self.pre_policy_adj_rib_in.withdraw(origin, &key, path_id);
                    }
                    if let Some(state) = self.max_prefix_state.get_mut(&session) {
                        state.count = state.count.saturating_sub(1);
                    }
                } else {
                    attrs.insert_community(Community::LLGR_STALE);
                    route.attributes = attrs.into();
                    self.adj_rib_in.feed_pre_policy(origin, route);
                }
                affected.push(key);
            }
        }
        for key in &affected {
            self.reselect(key);
            self.withdraw_stale_from_non_llgr_sessions(key);
        }
        if !affected.is_empty() {
            self.pending_events.push(RouterEvent::Log(format!(
                "session {} restart window elapsed: {} route(s) entered LLGR stale state",
                session,
                affected.len()
            )));
        }
    }

    /// RFC 9494 section 4.3: an LLGR_STALE route is not advertised to neighbors
    /// that did not negotiate LLGR - the previous advertisement must be
    /// withdrawn from them.
    fn withdraw_stale_from_non_llgr_sessions(&mut self, key: &RouteKey) {
        let dest = |session: u64| RouteOrigin {
            proto: 0,
            peer: session,
        };
        let sessions: Vec<u64> = self
            .sessions
            .iter()
            .filter_map(|(session, state)| match state {
                SessionState::Bgp { peer, .. }
                    if peer.is_established() && !peer.llgr_negotiated() =>
                {
                    Some(*session)
                }
                _ => None,
            })
            .filter(|session| !self.adj_rib_out.tx_path_ids(dest(*session), key).is_empty())
            .collect();
        for session in sessions {
            let ids = self.adj_rib_out.tx_path_ids(dest(session), key);
            self.queue_or_send_withdrawal(session, key, &ids);
        }
    }

    /// Delete a session's unrefreshed routes of one address family and re-run
    /// selection for them. Used at EoR (RFC 4724 section 4.2) and at LLST
    /// expiry during resynchronization (RFC 9494 section 4.2): anything the
    /// peer did not re-advertise goes away.
    fn purge_unrefreshed_family(
        &mut self,
        session: u64,
        family: NlriFamily,
        refreshed: &BTreeMap<(RouteKey, u32), bool>,
    ) {
        let mut purged = 0usize;
        for origin in Self::bgp_route_origins(session) {
            // Expire raw paths too so a later soft reconfiguration
            // cannot restore routes the peer omitted from its dump.
            let stale_raw: Vec<_> = self
                .pre_policy_adj_rib_in
                .iter_origin(origin)
                .filter(|route| route.key.family == family)
                .map(|route| (route.key.clone(), route.path_id))
                .filter(|path| !refreshed.contains_key(path))
                .collect();
            for (key, path_id) in stale_raw {
                self.pre_policy_adj_rib_in.withdraw(origin, &key, path_id);
            }
            let stale: Vec<(RouteKey, u32)> = self
                .adj_rib_in
                .iter_origin(origin)
                .filter(|r| r.key.family == family)
                .map(|r| (r.key.clone(), r.path_id))
                .filter(|path| refreshed.get(path) != Some(&true))
                .collect();
            purged += stale.len();
            for (key, path_id) in stale {
                self.adj_rib_in.withdraw(origin, &key, path_id);
                if let Some(st) = self.max_prefix_state.get_mut(&session) {
                    st.count = st.count.saturating_sub(1);
                }
                self.reselect(&key);
            }
        }
        if purged > 0 {
            self.pending_events.push(RouterEvent::Log(format!(
                "session {} resynchronized for AFI {}/SAFI {}: purged {} stale route(s)",
                session, family.afi, family.safi, purged
            )));
        }
    }

    fn restart_family_mut(
        &mut self,
        session: u64,
        family: NlriFamily,
    ) -> Option<&mut GracefulRestartFamily> {
        self.graceful_restart.get_mut(&session)?.get_mut(&family)
    }

    fn take_restart_family(
        &mut self,
        session: u64,
        family: NlriFamily,
    ) -> Option<GracefulRestartFamily> {
        let pending = self.graceful_restart.get_mut(&session)?;
        let state = pending.remove(&family)?;
        if pending.is_empty() {
            self.graceful_restart.remove(&session);
        }
        Some(state)
    }

    /// End-of-RIB received for one family (RFC 4271 initial
    /// synchronization / RFC 4724 section 4): the peer finished re-advertising
    /// its table. The convergence event is emitted for EVERY session -
    /// the marker is how a speaker signals "initial table dump complete"
    /// regardless of graceful restart; operators and e2e suites key on
    /// it ("session established + synchronized"). Pre-fix the event only
    /// fired for GR-retained sessions, so an ordinary iBGP session
    /// synchronized silently. The stale-route purge only applies to
    /// GR-retained sessions.
    fn on_end_of_rib(&mut self, session: u64, family: NlriFamily) {
        if let Some(state) = self.take_restart_family(session, family) {
            self.purge_unrefreshed_family(session, family, &state.refreshed);
        }
        self.pending_events.push(RouterEvent::Log(format!(
            "session {} received End-of-RIB for AFI {}/SAFI {} - synchronization complete",
            session, family.afi, family.safi
        )));
    }

    /// Drive the RFC 4724 / RFC 9494 retention state machines for all
    /// down-but-retained sessions. Called from [`Self::tick`].
    fn process_graceful_restart(&mut self) {
        let now = self.now_ms;
        let due: Vec<_> = self
            .graceful_restart
            .iter()
            .flat_map(|(&session, families)| {
                let established = matches!(
                    self.sessions.get(&session),
                    Some(SessionState::Bgp {
                        established: true,
                        ..
                    })
                );
                families.iter().filter_map(move |(&family, state)| {
                    let expiry = match state.llgr_expires_at_ms {
                        Some(deadline) if deadline <= now => RestartExpiry::LongLived,
                        Some(_) if !state.marked_stale && state.restart_expires_at_ms <= now => {
                            RestartExpiry::BeginLongLived
                        }
                        // Conventional GR waits for EoR once the session
                        // re-establishes (RFC 4724 section 4.2).
                        None if !established && state.restart_expires_at_ms <= now => {
                            RestartExpiry::Graceful
                        }
                        _ => return None,
                    };
                    Some((session, family, expiry))
                })
            })
            .collect();
        for (session, family, expiry) in due {
            let Some(mut state) = self.take_restart_family(session, family) else {
                continue;
            };
            if matches!(expiry, RestartExpiry::BeginLongLived) {
                self.enter_llgr_period(session, family, &state.refreshed);
                state.marked_stale = true;
                self.graceful_restart
                    .entry(session)
                    .or_default()
                    .insert(family, state);
                continue;
            }
            self.purge_unrefreshed_family(session, family, &state.refreshed);
            let timer = match expiry {
                RestartExpiry::LongLived => "long-lived stale time",
                _ => "graceful-restart retention",
            };
            self.pending_events.push(RouterEvent::Log(format!(
                "session {session} {timer} expired for AFI {}/SAFI {}; purged",
                family.afi, family.safi
            )));
        }
    }
}

impl RouterInstance for DefaultRouter {
    fn add_session(&mut self, cfg: SessionConfig) -> Result<SessionHandle, String> {
        let h = self.alloc_handle();
        match cfg.kind {
            SessionKind::Bgp => {
                let mut p_cfg = BgpPeerConfig::new(cfg.local_as, cfg.peer_as, cfg.local_bgp_id);
                p_cfg.hold_time = cfg.hold_time;
                p_cfg.keepalive = cfg.keepalive;
                p_cfg.asn4 = cfg.asn4;
                p_cfg.route_refresh = cfg.route_refresh;
                p_cfg.enhanced_rr = cfg.enhanced_route_refresh;
                p_cfg.add_path = cfg.add_path;
                p_cfg.graceful_restart = cfg.graceful_restart;
                p_cfg.graceful_restart_time = cfg.graceful_restart_time;
                p_cfg.graceful_restart_state = cfg.graceful_restart_state;
                p_cfg.long_lived = cfg.long_lived_gr;
                p_cfg.long_lived_stale_time = cfg.long_lived_stale_time;
                if let Some(cap) = cfg.llgr_max_stale_time {
                    self.llgr_caps.insert(h.0, cap);
                }
                p_cfg.mp_families = cfg.mp_families.clone();
                // W2.1: propagate the FRR `bgp default ipv4-unicast`
                // posture to PeerConfig so the FSM can gate legacy-section
                // IPv4 NLRI on it (see PeerConfig::ipv4_unicast_active).
                p_cfg.default_ipv4_unicast = cfg.default_ipv4_unicast;
                // W2.3: propagate the FRR `neighbor X allowas-in N` /
                // BIRD `allow local as` tolerance to PeerConfig so the
                // router's per-peer AS-loop tolerance check sees it.
                p_cfg.local_as_tolerance = cfg.local_as_tolerance;
                // W2.4: propagate the FRR `neighbor X soft-reconfiguration
                // inbound` flag to PeerConfig so import_route knows to
                // retain the raw received route in the pre-policy RIB.
                p_cfg.soft_reconfig_inbound = cfg.soft_reconfig_inbound;
                p_cfg.peer_id = h.0;
                p_cfg.local_address = cfg.local_address;
                // FRR `neighbor X next-hop-self [force]` / BIRD
                // `next hop self` / `next hop keep`: the per-session
                // NEXT_HOP egress policy rides PeerConfig into the
                // advertise path; see `lr_bgp::peer::NextHopPolicy`.
                p_cfg.next_hop_policy = cfg.next_hop_policy;
                p_cfg.extended_next_hop = cfg.extended_next_hop.clone();
                p_cfg.maximum_prefix = cfg.maximum_prefix;
                p_cfg.maximum_prefix_action = cfg.maximum_prefix_action;
                p_cfg.maximum_prefix_threshold = cfg.maximum_prefix_threshold;
                p_cfg.maximum_prefix_restart_time = cfg.maximum_prefix_restart_time;
                // RFC 4456: route-reflector posture is per-speaker
                // (RouteReflectorConfig.enabled) and per-peer
                // (route_reflector_client). Both live on PeerConfig
                // downstream; propagate them here so an embedder using
                // SessionConfig + add_session reaches the reflection path
                // without touching PeerConfig directly. See
                // docs/examples/bgp_route_reflector.md.
                p_cfg.route_reflector_client = cfg.route_reflector_client;
                p_cfg.route_reflector = cfg.route_reflector.clone();
                // FRR `neighbor X shutdown` / BIRD `disabled` (RFC 4486 section
                // 3, RFC 8203 section 2): the per-peer admin-down flag flips
                // the daemon's connector passive and refuses inbound SYNs from
                // this peer's address. The router core does not itself
                // short-circuit the FSM - the daemon consults the propagated
                // `PeerConfig::admin_down` before invoking `start_session`
                // (ManualStart) on the outbound transport and before handing an
                // accepted inbound TCP connection to `run_peer_session`.
                p_cfg.admin_down = cfg.admin_down;
                // 2.x capability block (issue #101): propagate each
                // new capability field to PeerConfig so the FSM's OPEN
                // builder advertises them.
                p_cfg.extended_message = cfg.extended_message;
                p_cfg.bgp_role = cfg.bgp_role;
                p_cfg.fqdn = cfg.fqdn.clone();
                p_cfg.bfd_enabled = cfg.bfd_enabled;
                p_cfg.bfd_strict_mode = cfg.bfd_strict_mode;
                p_cfg.software_version = cfg.software_version.clone();
                p_cfg.software_version_encoding = cfg.software_version_encoding;
                p_cfg.paths_limit = cfg.paths_limit.clone();
                p_cfg.paths_limit_action = cfg.paths_limit_action;
                p_cfg.paths_limit_cease_subcode = cfg.paths_limit_cease_subcode;
                p_cfg.link_local_next_hop = cfg.link_local_next_hop;
                p_cfg.orf = cfg.orf.clone();
                // RFC 9234: when the daemon resolved a BGP Role
                // capability role, the OTC attribute path uses the
                // same role. An explicit FFI-set `PeerConfig::otc_role`
                // (still `OtcRole::Unset` at this point in the daemon
                // path) keeps precedence - embedders that drive the
                // two independently leave `cfg.otc_role` as `None`.
                if let Some(role) = cfg.otc_role {
                    if p_cfg.otc_role == lr_bgp::role::OtcRole::Unset {
                        p_cfg.otc_role = role;
                    }
                }
                let peer = BgpPeer::new(p_cfg);
                if let Some(group) = cfg.collision_group {
                    self.collision_meta
                        .insert(h.0, (group, cfg.locally_initiated));
                }
                self.sessions.insert(
                    h.0,
                    SessionState::Bgp {
                        peer: Box::new(peer),
                        conn: MemoryConn::new(),
                        established: false,
                        was_established: false,
                        stats: SessionStats::default(),
                        peer_address: cfg.peer_address,
                        bmp_endpoints: None,
                        bmp_remote_close: false,
                    },
                );
                self.mrai.insert(
                    h.0,
                    MraiState {
                        interval_ms: cfg.mrai_ms,
                        ..MraiState::default()
                    },
                );
                if !cfg.orf_entries.is_empty() {
                    self.orf_tx.insert(h.0, cfg.orf_entries.clone());
                }
                if self.safety.is_none() {
                    self.safety = Some(SafetyNet::new(cfg.local_as));
                }
                // Learn the speaker identity for the aggregate
                // origination path - see the field's doc comment. First
                // BGP session wins; the daemon wires one identity into
                // every session, and a mid-life divergence is a
                // configuration the embedder built deliberately.
                if self.bgp_speaker_identity.is_none() {
                    self.bgp_speaker_identity = Some((cfg.local_as.as_u32(), cfg.local_bgp_id));
                }
            }
            SessionKind::Ospfv2 | SessionKind::Ospfv3 => {
                let router_id = cfg.local_bgp_id.as_u32();
                if let Some(existing) = self.ospf_router_id {
                    if existing != router_id {
                        return Err(format!(
                            "OSPF router-id {router_id} does not match established {existing}"
                        ));
                    }
                } else {
                    self.ospf_router_id = Some(router_id);
                }
                let protocol = if cfg.kind == SessionKind::Ospfv3 {
                    Protocol::Ospfv3
                } else {
                    Protocol::Ospfv2
                };
                if let Some(area) = self.ospf_areas.get(&cfg.area_id) {
                    if area.protocol != protocol {
                        return Err(format!(
                            "OSPF area {} already runs {}",
                            cfg.area_id,
                            if area.protocol == Protocol::Ospfv3 {
                                "OSPFv3"
                            } else {
                                "OSPFv2"
                            }
                        ));
                    }
                    if area.kind != cfg.ospf_area_type {
                        return Err(format!(
                            "OSPF area {} already configured as {:?} (requested {:?}); \
                             use ospf_set_area_type to change it",
                            cfg.area_id, area.kind, cfg.ospf_area_type
                        ));
                    }
                }
                // RFC 2328 section 3.6: the backbone is never a stub area (nor
                // an NSSA - RFC 3101 section 2.1).
                if cfg.area_id == 0 && cfg.ospf_area_type != OspfAreaType::Normal {
                    return Err("the OSPF backbone (area 0) cannot be a stub or NSSA area".into());
                }
                self.ospf_areas.entry(cfg.area_id).or_insert(OspfAreaState {
                    lsdb: Lsdb::new(),
                    protocol,
                    kind: cfg.ospf_area_type,
                    topology_version: 0,
                });
                let runtime = OspfRuntime::new(
                    router_id,
                    cfg.area_id,
                    protocol == Protocol::Ospfv3,
                    cfg.ospf_mtu,
                    cfg.ospf_network_type,
                    cfg.ospf_interface_ip,
                    cfg.ospf_neighbor_ip,
                    cfg.ospf_rxmt_interval_ms,
                    cfg.ospf_area_type,
                    cfg.ospf_instance_id,
                );
                self.sessions.insert(
                    h.0,
                    SessionState::Ospf {
                        runtime,
                        conn: MemoryConn::new(),
                        stats: SessionStats::default(),
                    },
                );
                // Areas attached after a redistribution call catch up on
                // the self-originated type-5 set (RFC 2328 section 12.4.3).
                if self.ospf_sync_externals() {
                    let delta = self.ospf_on_lsdb_change();
                    self.apply_runtime_delta(delta);
                }
                // A newly attached (transit) area may bring configured
                // virtual links up (RFC 2328 section 15).
                if self.ospf_eval_virtual_links() {
                    let delta = self.ospf_on_lsdb_change();
                    self.apply_runtime_delta(delta);
                }
            }
            SessionKind::Babel => {
                let runtime = BabelRuntime::new(
                    cfg.local_address.unwrap_or(IpAddr::V4([127, 0, 0, 1])),
                    self.now_ms,
                );
                self.sessions.insert(
                    h.0,
                    SessionState::Babel {
                        runtime,
                        conn: MemoryConn::new(),
                        stats: SessionStats::default(),
                    },
                );
            }
        }
        Ok(h)
    }

    fn remove_session(&mut self, h: SessionHandle) -> Result<(), String> {
        // Remember the OSPF area before the session goes away so the last
        // session of an area can tear its shared LSDB down.
        let ospf_area = match self.sessions.get(&h.0) {
            Some(SessionState::Ospf { runtime, .. }) => Some(runtime.area_id),
            _ => None,
        };
        if self.sessions.remove(&h.0).is_none() {
            return Err(format!("session {} not found", h.0));
        }
        self.mrai.remove(&h.0);
        self.graceful_restart.remove(&h.0);
        self.session_policy.remove(&h.0);
        // Per-session bookkeeping must not outlive the session: LLGR caps,
        // max-prefix state and the Adj-RIB-Out / pre-policy slices.
        self.llgr_caps.remove(&h.0);
        self.max_prefix_state.remove(&h.0);
        // section 6.8 bookkeeping must not outlive the session either - a stale
        // group entry would make a future session collide with a ghost.
        self.collision_meta.remove(&h.0);
        // The ORF state of both directions: the peer's received entries
        // die with the transport incarnation (`teardown_bgp_session`
        // clears them on Close), and the locally configured entries the
        // session would resend on a re-establishment die with the
        // session itself - the entries of a removed session can never
        // reach a wire again, and session handles are never reused, so
        // keeping them is a leak with no aliasing upside.
        self.orf_rx.remove(&h.0);
        self.orf_tx.remove(&h.0);
        // The latches `start_session` clears on a session's next
        // incarnation have no next incarnation to clear them: a session
        // deleted while administratively closed, or after losing a
        // section 6.8 collision, keeps its marker forever otherwise.
        self.administrative_close.remove(&h.0);
        self.collision_lost.remove(&h.0);
        // Exchange-plane records the session sent leave with it (the
        // feature is compiled out of some builds; the teardown path
        // clears the same entry on transport close).
        #[cfg(feature = "exchange-plane")]
        self.exchange_plane_state.remove(&h.0);
        for origin in [
            RouteOrigin {
                proto: 0,
                peer: h.0,
            },
            RouteOrigin {
                proto: 1,
                peer: h.0,
            },
        ] {
            self.adj_rib_out.clear_for(origin);
            self.pre_policy_adj_rib_in.clear_for(origin);
        }
        // Remove every route that session contributed and re-select.
        // Withdraw with each route's *actual* origin (proto 0 or 1) so
        // iBGP-origin paths are not left behind. The two `iter_origin`
        // walks are range-bounded to the peer's two origin slots -
        // the previous `iter_all().filter(peer)` shape scanned the
        // whole Adj-RIB-In to find one session's routes.
        let keys: Vec<(RouteOrigin, RouteKey, u32)> = [
            RouteOrigin {
                proto: 0,
                peer: h.0,
            },
            RouteOrigin {
                proto: 1,
                peer: h.0,
            },
        ]
        .into_iter()
        .flat_map(|origin| self.adj_rib_in.iter_origin(origin))
        .map(|r| (r.origin, r.key.clone(), r.path_id))
        .collect();
        for (origin, k, path_id) in keys {
            self.withdraw_from_session(origin, &k, path_id);
        }
        // OSPF: LSAs live per area, so the area survives while any session
        // remains. Dropping the last session discards the area LSDB and
        // recomputes - its routes must not outlive the area (and summaries
        // that lost their source area are flushed).
        if let Some(area_id) = ospf_area {
            let still_attached = self.sessions.values().any(
                |s| matches!(s, SessionState::Ospf { runtime, .. } if runtime.area_id == area_id),
            );
            if !still_attached {
                self.ospf_areas.remove(&area_id);
                if self.ospf_areas.is_empty() {
                    self.ospf_router_id = None;
                }
                let delta = self.ospf_on_lsdb_change();
                self.apply_runtime_delta(delta);
            }
        }
        Ok(())
    }

    fn start_session(&mut self, h: SessionHandle) -> Result<(), String> {
        if let Some(mrai) = self.mrai.get_mut(&h.0) {
            mrai.last_sent.clear();
            mrai.pending.clear();
        }
        let state = self
            .sessions
            .get_mut(&h.0)
            .ok_or_else(|| format!("no session {}", h.0))?;
        match state {
            SessionState::Bgp { peer, conn, .. } => {
                // A (re)start must begin from a clean slate: a previous run of
                // this session may have died mid-conversation, leaving the FSM
                // in Established with stale peer state. RFC 4271 section 8.2.2
                // sends the FSM to Idle on transport failure - the next
                // ManualStart then re-runs the full handshake. The transport
                // itself is a new incarnation: any bytes the old connection
                // buffered (an OPEN/KEEPALIVE/dump the embedder never drained)
                // cannot follow the peer into the new stream - drop them so a
                // stale OPEN does not look like a post-Established duplicate
                // and trigger a FSM Error NOTIFICATION under RFC 4271 section
                // 8.2.4.
                let _ = conn.drain_output();
                peer.reset();
                let a1 = peer.step(BgpEvent::ManualStart);
                let a2 = peer.step(BgpEvent::TransportOpen);
                let mut actions = a1;
                actions.extend(a2);
                self.dispatch_bgp_actions(h.0, actions);
            }
            SessionState::Ospf { .. } | SessionState::Babel { .. } => {
                // Link-state/distance-vector protocols begin exchanging as
                // soon as bytes flow - no explicit start event needed.
            }
        }
        // Clear the established latch so a re-established session is
        // recognised as *newly* established (initial table dump), and
        // start the new transport incarnation with fresh RFC 4724 /
        // section 6.8 bookkeeping.
        if let Some(SessionState::Bgp {
            established,
            was_established,
            bmp_remote_close,
            ..
        }) = self.sessions.get_mut(&h.0)
        {
            *established = false;
            *was_established = false;
            // A stale remote-close classification must not colour the
            // new incarnation's first Peer Down.
            *bmp_remote_close = false;
        }
        self.collision_lost.remove(&h.0);
        self.administrative_close.remove(&h.0);
        Ok(())
    }

    fn set_session_peer_address(&mut self, h: SessionHandle, addr: Option<lr_core::addr::IpAddr>) {
        // The transport's remote address is the ground truth the
        // configured `SessionConfig::peer_address` only predicts - an
        // accept-any listener has no configured prediction at all, and
        // a hostname remote resolves only at dial time. Overwrite the
        // prediction with reality; non-BGP sessions never carry one.
        if let Some(SessionState::Bgp { peer_address, .. }) = self.sessions.get_mut(&h.0) {
            *peer_address = addr;
        }
    }

    fn set_session_endpoints(&mut self, h: SessionHandle, endpoints: Option<SessionEndpoints>) {
        // RFC 7854 section 4.10: the BMP Peer Up message reports the
        // connection's local address and both port numbers. The router
        // never sees the socket, so the embedder records what the
        // connected transport reports; non-BGP sessions never carry
        // endpoints.
        if let Some(SessionState::Bgp { bmp_endpoints, .. }) = self.sessions.get_mut(&h.0) {
            *bmp_endpoints = endpoints;
        }
    }

    fn set_bfd_state(&mut self, h: SessionHandle, state: Option<lr_bgp::BfdState>) {
        let actions = {
            let Some(SessionState::Bgp { peer, .. }) = self.sessions.get_mut(&h.0) else {
                return;
            };
            if peer.bfd_state() == state {
                return;
            }
            match state {
                Some(s) => {
                    peer.set_bfd_state(Some(s));
                    peer.step(BgpEvent::Bfd(s))
                }
                None => {
                    // `Bfd_Disabled`: releases an OpenSentBfdUpPending
                    // handshake, ignored elsewhere (draft
                    // draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.5.1).
                    // The event sets the FSM's state to Disabled, so
                    // clear it afterwards to keep "not configured"
                    // distinct.
                    let actions = peer.step(BgpEvent::Bfd(lr_bgp::BfdState::Disabled));
                    peer.set_bfd_state(None);
                    actions
                }
            }
        };
        if !actions.is_empty() {
            self.dispatch_bgp_actions(h.0, actions);
        }
    }

    fn feed_input(&mut self, h: SessionHandle, bytes: &[u8]) -> Result<(), String> {
        self.feed_input_at(h, bytes, 0, 0)
    }

    fn feed_input_at(
        &mut self,
        h: SessionHandle,
        bytes: &[u8],
        now_ms: u64,
        now_us: u32,
    ) -> Result<(), String> {
        // Phase 1 (borrow sessions): decode + drive the protocol FSM.
        enum Pending {
            Bgp {
                actions: Vec<BgpAction>,
                newly_established: bool,
                /// The feed drove a live session out of Established
                /// (a NOTIFICATION from the peer, most commonly). The
                /// BMP Peer Down event keys on this rather than on
                /// `dispatch_bgp_actions`'s transition detection,
                /// which phase 1's `*established` latch already
                /// satisfies - without it a feed-driven death never
                /// reported a Peer Down at all.
                newly_closed: bool,
                /// FSM state before/after the feed - the RFC 4271 section 6.8
                /// collision hook keys on an OpenSent -> OpenConfirm
                /// (or Established) transition.
                prev_state: BgpState,
                post_state: BgpState,
            },
            Babel {
                delta: RuntimeDelta,
                /// Seqno Requests (RFC 8966 section 4.6.11) the frame deferred:
                /// `(session, request)` pairs awaiting the cross-session
                /// section 3.8.1.2 pass, which reads the node-wide route table
                /// rather than one interface's cache.
                seqno_queries: Vec<(u64, ForeignSeqnoRequest)>,
            },
            OspfLsas {
                lsas: Vec<Lsa>,
            },
        }
        let pending = {
            let state = self
                .sessions
                .get_mut(&h.0)
                .ok_or_else(|| format!("no session {}", h.0))?;
            match state {
                SessionState::Bgp {
                    peer,
                    conn,
                    established,
                    was_established,
                    stats,
                    ..
                } => {
                    conn.push_input(bytes);
                    let input = conn.take_input();
                    if input.is_empty() {
                        return Ok(());
                    }
                    let prev_state = peer.state();
                    // Capture the keepalive-received counter before
                    // the feed so we can detect a KEEPALIVE arrival
                    // and latch the timestamp (issue #52 follow-up:
                    // "peer response speed" health metric). The FSM
                    // does not take a timestamp, so we observe the
                    // counter delta - non-breaking.
                    let keepalive_rx_before = peer.message_stats().keepalive_received;
                    let actions = peer.feed_bytes(&input).map_err(|e| e.to_string())?;
                    let keepalive_rx_after = peer.message_stats().keepalive_received;
                    if keepalive_rx_after > keepalive_rx_before {
                        stats.last_keepalive_received_ms = now_ms;
                    }
                    let was_established_before = *established;
                    let now_established = peer.is_established();
                    // Record the establishment flip here, at the arrival
                    // instant of the bytes that drove it - not in
                    // `dispatch_bgp_actions`, whose `now_est &&
                    // !*established` detection never sees a feed-driven
                    // flip because phase 1 latches `*established` below.
                    // Both directions ride this path: the KEEPALIVE that
                    // completes the handshake (up) and the NOTIFICATION
                    // that tears it down (down).
                    if now_established && !was_established_before {
                        stats.record_transition(now_ms, true);
                    } else if !now_established && was_established_before {
                        stats.record_transition(now_ms, false);
                    }
                    *established = now_established;
                    if *established {
                        *was_established = true;
                    }
                    // A Cease / Connection Collision Resolution (RFC 4486
                    // subcode 7) NOTIFICATION means the PEER's resolver
                    // closed this transport - the same loss a local
                    // resolver produces, just decided remotely. Latch it
                    // so the embedder can hold the connector back instead
                    // of redialing into an occupied peer.
                    if peer.received_cease_collision() {
                        self.collision_lost.insert(h.0);
                    }
                    let post_state = peer.state();
                    Pending::Bgp {
                        actions,
                        newly_established: *established && !was_established_before,
                        newly_closed: !*established && was_established_before,
                        prev_state,
                        post_state,
                    }
                }
                SessionState::Ospf {
                    runtime,
                    conn,
                    stats,
                    ..
                } => {
                    conn.push_input(bytes);
                    let input = conn.take_input();
                    if input.is_empty() {
                        return Ok(());
                    }
                    let mut lsas = Vec::new();
                    let mut outbound: Vec<u8> = Vec::new();
                    // Reset-cause queue: the OSPF neighbour FSM emits
                    // `Event::OspfNeighborReset` actions inside the
                    // decode loop. We cannot call `stats.record_error`
                    // directly there because `runtime` is borrowed
                    // mutably from this `SessionState::Ospf` arm for the
                    // whole loop, and `stats` lives in the same struct
                    // (the borrow checker rejects a second mutable
                    // borrow). Defer each cause onto this Vec and drain
                    // it after the loop ends - the `now_ms` timestamp
                    // is the same the FSM saw, so the recorded
                    // `last_error_at_ms` is exact.
                    let mut ospf_resets: Vec<SessionErrorKind> = Vec::new();
                    let area_id = runtime.area_id;
                    // The area LSDB is the header-comparison source for
                    // the DBD exchange (disjoint field borrow from the
                    // session map entry).
                    let empty_lsdb = lr_ospf::lsdb::Lsdb::new();
                    let lsdb = self
                        .ospf_areas
                        .get(&area_id)
                        .map(|a| &a.lsdb)
                        .unwrap_or(&empty_lsdb);
                    let mut r = lr_core::buf::ReadBuf::new(&input);
                    loop {
                        let pkt = match runtime.codec.decode(&mut r) {
                            Ok(Some(pkt)) => pkt,
                            Ok(None) => break,
                            Err(e) => {
                                // A frame that fails to decode ends
                                // the batch: no RFC 2328/5340 framing
                                // rule resynchronises the stream
                                // after a broken packet, so the
                                // remaining bytes stay dropped - but
                                // the drop is no longer silent. The
                                // parse failure lands in the
                                // session's error stats and the
                                // operator-visible log, the same
                                // visibility the BGP feed path has
                                // always had (`feed_bytes` errors
                                // propagate to the embedder).
                                ospf_resets.push(SessionErrorKind::ParseError);
                                self.pending_events.push(RouterEvent::Log(format!(
                                    "OSPF session {}: malformed packet dropped ({e})",
                                    h.0
                                )));
                                break;
                            }
                        };
                        let step = runtime.handle_packet(&pkt, lsdb, self.now_ms);
                        lsas.extend(step.lsas);
                        for p in step.outbound {
                            if let Ok(bytes) = runtime.codec.encode_vec(&p) {
                                outbound.extend_from_slice(&bytes);
                            }
                        }
                        // Drain the neighbor-FSM actions captured by
                        // the OSPF runtime: translate them into the
                        // router-level event channel so OSPF neighbor
                        // transitions surface the same way BGP ones
                        // do. The FSM stamps `Event::PeerStateChange`
                        // with `session: 0` because it has no session
                        // handle of its own; substitute the live
                        // session handle here.
                        for action in step.actions {
                            if let lr_core::fsm::Action::EmitEvent(ev) = action {
                                match ev {
                                    lr_core::event::Event::PeerStateChange {
                                        peer_state, ..
                                    } => {
                                        self.pending_events.push(RouterEvent::PeerStateChange {
                                            session: h,
                                            state: peer_state,
                                        });
                                    }
                                    lr_core::event::Event::OspfNeighborReset {
                                        router_id,
                                        kind,
                                    } => {
                                        // RFC 2328 section 10.6 / section 10.9
                                        // / section 13.7: record the cause into
                                        // the session's `last_error` via the
                                        // dedicated `SessionErrorKind` variants
                                        // so `show sessions` /
                                        // `lrctl session <h>` surfaces the RFC
                                        // 2328 reason. The previous
                                        // fall-through collapsed every OSPF
                                        // reset into `SessionErrorKind::Other`,
                                        // losing the cause on the
                                        // operator-visible stats surface.
                                        //
                                        // `stats` lives in the same
                                        // `SessionState::Ospf` struct
                                        // `runtime` is borrowed from, so
                                        // we cannot take a second mutable
                                        // borrow inside the decode loop.
                                        // Defer the cause onto the
                                        // `ospf_resets` queue and apply
                                        // it after the loop ends.
                                        let cause = match kind {
                                            lr_core::event::OspfNeighborResetKind::Kill => {
                                                SessionErrorKind::OspfKill
                                            }
                                            lr_core::event::OspfNeighborResetKind::SeqMismatch => {
                                                SessionErrorKind::OspfSeqMismatch
                                            }
                                            lr_core::event::OspfNeighborResetKind::BadLsa => {
                                                SessionErrorKind::OspfBadLsa
                                            }
                                            lr_core::event::OspfNeighborResetKind::OneWay => {
                                                SessionErrorKind::OspfOneWay
                                            }
                                            // `OspfNeighborResetKind` is
                                            // `#[non_exhaustive]` so future
                                            // variants (e.g. OSPFv3-specific
                                            // reset causes) compile against
                                            // this match without forcing a
                                            // major bump. An unknown kind
                                            // falls back to the generic
                                            // `Other` classification - the
                                            // same surface the previous
                                            // fall-through produced - and
                                            // the log line below still
                                            // surfaces the raw kind name.
                                            _ => SessionErrorKind::Other,
                                        };
                                        ospf_resets.push(cause);
                                        // Synthesise a `RouterEvent::Log`
                                        // line for backwards
                                        // compatibility with embedders
                                        // that consumed the previous
                                        // free-form log message - the
                                        // operator-visible log stream
                                        // stays the same shape.
                                        self.pending_events.push(RouterEvent::Log(format!(
                                            "OSPF neighbor {router_id} reset ({})",
                                            cause.as_str(),
                                        )));
                                    }
                                    lr_core::event::Event::Log(msg) => {
                                        self.pending_events.push(RouterEvent::Log(msg));
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    if !outbound.is_empty() {
                        Self::finalize_ospf_v2_egress(runtime.protocol, &mut outbound);
                        conn.put_output(&outbound);
                    }
                    // Apply the deferred reset causes (RFC 2328 section 10.6 /
                    // section 10.9 / section 13.7) to the session stats. The
                    // loop above pushed one entry per
                    // `Event::OspfNeighborReset` the neighbour FSM emitted;
                    // `record_error` keeps the *last* cause in `last_error` and
                    // stamps the `last_error_at_ms` timestamp, matching the
                    // "most recent" semantics the BGP path uses for
                    // NOTIFICATION/hold-timer errors.
                    for cause in ospf_resets {
                        stats.record_error(cause, self.now_ms);
                    }
                    Pending::OspfLsas { lsas }
                }
                SessionState::Babel {
                    runtime,
                    conn,
                    stats,
                } => {
                    conn.push_input(bytes);
                    let input = conn.take_input();
                    if input.is_empty() {
                        return Ok(());
                    }
                    // RFC 8966 section 4: a Babel packet is the body of one
                    // UDP datagram - each pushed batch is exactly one
                    // datagram and is decoded whole. A streaming decode
                    // would carry undecoded bytes across batches: a
                    // datagram whose header declared more body than it
                    // carried parked those bytes, every later datagram
                    // appended behind them, and a four-octet forged
                    // header wedged the session until the neighbour
                    // died. A datagram that is not one well-formed
                    // packet is dropped; its bytes never outlive it.
                    let mut delta = RuntimeDelta {
                        installed: Vec::new(),
                        withdrawn: Vec::new(),
                        withdraw_reason: String::new(),
                    };
                    match runtime.codec.decode_datagram(&input) {
                        Ok(frame) => {
                            let d = runtime.handle_frame(&frame, now_ms, now_us);
                            delta.installed.extend(d.installed);
                            delta.withdrawn.extend(d.withdrawn);
                            // Preserve the withdraw reason of a
                            // retraction packet - the operator's
                            // diagnostic for why the routes left.
                            if !d.withdraw_reason.is_empty() {
                                delta.withdraw_reason = d.withdraw_reason;
                            }
                        }
                        Err(e) => {
                            // Same posture as the OSPF decode loop
                            // above: the malformed datagram is dropped
                            // and recorded in the session's error
                            // stats and the operator log instead of
                            // vanishing silently.
                            stats.record_error(SessionErrorKind::ParseError, self.now_ms);
                            self.pending_events.push(RouterEvent::Log(format!(
                                "Babel session {}: malformed packet dropped ({e})",
                                h.0
                            )));
                        }
                    }
                    // AFTER the frame ran its TLVs: the Seqno Requests
                    // the frame deferred ride the pending to phase 2 -
                    // the cross-session pass answers or forwards them
                    // once this borrow of `sessions` is released.
                    let seqno_queries = std::mem::take(&mut runtime.foreign_seqno_requests)
                        .into_iter()
                        .map(|q| (h.0, q))
                        .collect::<Vec<_>>();
                    Pending::Babel {
                        delta,
                        seqno_queries,
                    }
                }
            }
        };
        // Phase 1.5 (borrow released): RFC 4271 section 6.8 collision
        // resolution. Runs before any of the fresh actions dispatch so
        // a losing session never emits its OPEN-confirm state or arms
        // its timers.
        let collision_lost = match &pending {
            Pending::Bgp {
                prev_state,
                post_state,
                ..
            } => {
                *prev_state == BgpState::OpenSent
                    && matches!(post_state, BgpState::OpenConfirm | BgpState::Established)
                    && self.resolve_connection_collision(h.0)
            }
            _ => false,
        };
        // Phase 2 (borrow released): apply results to the RIB pipeline.
        match pending {
            Pending::Bgp {
                actions,
                newly_established,
                newly_closed,
                ..
            } => {
                if collision_lost {
                    // This session lost the section 6.8 collision: the resolver
                    // already queued the Cease/7 NOTIFICATION, drove the
                    // FSM to Idle and tore the session down. The actions
                    // the feed produced (OPEN-confirm timer arms, ...) are
                    // stale - drop them.
                    return Ok(());
                }
                if newly_established {
                    // BMP (RFC 7854 section 4.10): the Peer Up event mirrors
                    // *before* any Route Monitoring from the same batch
                    // - with TCP coalescing the KEEPALIVE that completes
                    // the handshake and the first UPDATE arrive in one
                    // read, and collectors expect Peer Up ordering.
                    self.bmp_peer_up(h.0);
                    // Initial table dump to the newly established peer.
                    self.on_bgp_established(h.0);
                }
                self.dispatch_bgp_actions(h.0, actions);
                if newly_closed {
                    // BMP (RFC 7854 section 4.9): the Peer Down event
                    // follows the batch's dispatch, so any Route
                    // Monitoring the same feed produced (an UPDATE
                    // coalesced with the closing NOTIFICATION) reaches
                    // the station ahead of the peer's retirement.
                    self.bmp_peer_down(h.0);
                }
            }
            Pending::Babel {
                delta,
                seqno_queries,
            } => {
                // Babel routes land directly in Loc-RIB (their egress
                // is protocol-internal, not BGP advertisement).
                self.apply_runtime_delta(delta);
                if !seqno_queries.is_empty() {
                    self.babel_process_seqno_requests(seqno_queries);
                }
            }
            Pending::OspfLsas { lsas } => {
                // LSAs belong to the session's area: install into the
                // shared area LSDB, flood what changed to the area's other
                // sessions (RFC 2328 section 13.3) and recompute. Type-5
                // AS-external-LSAs are AS-scoped: they are additionally
                // installed into every other attached *regular* area and
                // flooded there (section 13.3) - stub/NSSA areas refuse them
                // (RFC 2328 section 3.6, RFC 3101 section 2.1).
                //
                // Grace-LSAs (RFC 3623/5187: OSPFv2 type-9 opaque type 3,
                // OSPFv3 LS type 0x000b) are the exception: link-scoped (RFC
                // 5250 section 3.1 / RFC 5187 section 2.1), never installed
                // into the area LSDB nor re-flooded - each changed instance
                // surfaces through drain_ospf_grace_events() for the embedder's
                // helper-mode policy instead.
                let Some(SessionState::Ospf { runtime, .. }) = self.sessions.get(&h.0) else {
                    return Ok(()); // session vanished between phases
                };
                let area_id = runtime.area_id;
                let kind = self
                    .ospf_areas
                    .get(&area_id)
                    .map(|a| a.kind)
                    .unwrap_or(OspfAreaType::Normal);
                let mut changed = false;
                let mut to_flood = Vec::new();
                let mut as_scope: Vec<Lsa> = Vec::new();
                let mut grace_lsas: Vec<Lsa> = Vec::new();
                if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                    for lsa in lsas {
                        // Grace-LSA: the graceful-restart signal, not
                        // topology. Link-scoped (RFC 5250 section 3.1) -
                        // parked here and surfaced after the LSDB
                        // borrow ends; never installed, never flooded.
                        if is_grace_lsa(&lsa) {
                            grace_lsas.push(lsa.clone());
                            continue;
                        }
                        // Stub/NSSA LSA policy (RFC 2328 section 3.6, RFC
                        // 3101).
                        if !ospf_area_accepts(&kind, &lsa) {
                            continue;
                        }
                        // Topology-change bookkeeping (RFC 3623 section 3.2
                        // (3)) needs the *previous* instance before install.
                        let prev = area.lsdb.get(&lsa.key()).map(|e| e.lsa.clone());
                        let outcome = area.lsdb.install(lsa.clone(), self.now_ms);
                        if outcome.changed() {
                            if lsa_topology_changed(prev.as_ref(), &lsa, outcome) {
                                area.topology_version += 1;
                            }
                            if lsa.header.ls_type == LsaTypeV2::AsExternalLsa as u16
                                || lsa.header.ls_type == lr_ospf::lsa::v3::LS_TYPE_AS_EXTERNAL
                                || lsa.header.ls_type == lr_ospf::lsa::LS_TYPE_E_AS_EXTERNAL
                            {
                                as_scope.push(lsa.clone());
                            }
                            to_flood.push(lsa);
                            changed = true;
                        }
                    }
                }
                for lsa in &grace_lsas {
                    self.on_ospf_grace_lsa(area_id, lsa);
                }
                if !as_scope.is_empty() {
                    // v2 type-5 bodies never enter OSPFv3 areas and are
                    // refused by stub/NSSA areas; v3 0x4005 LSAs mirror
                    // them onto the v3 areas (RFC 5340 section 4.4.3.6 - AS
                    // flooding scope).
                    let others: Vec<u32> = self
                        .ospf_areas
                        .iter()
                        .filter(|(a, area)| {
                            **a != area_id
                                && !area.kind.is_stubby()
                                && area.protocol
                                    == if as_scope[0].header.ls_type
                                        == LsaTypeV2::AsExternalLsa as u16
                                    {
                                        Protocol::Ospfv2
                                    } else {
                                        Protocol::Ospfv3
                                    }
                        })
                        .map(|(a, _)| *a)
                        .collect();
                    for other in others {
                        let mut newly = Vec::new();
                        if let Some(area) = self.ospf_areas.get_mut(&other) {
                            for lsa in &as_scope {
                                if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                                    newly.push(lsa.clone());
                                    changed = true;
                                }
                            }
                        }
                        if !newly.is_empty() {
                            self.ospf_flood(other, &newly, None);
                        }
                    }
                }
                if changed {
                    self.ospf_flood(area_id, &to_flood, Some(h.0));
                    let delta = self.ospf_on_lsdb_change();
                    self.apply_runtime_delta(delta);
                }
            }
        }
        Ok(())
    }

    fn drain_output(&mut self, h: SessionHandle) -> Vec<u8> {
        match self.sessions.get_mut(&h.0) {
            Some(state) => state.conn().drain_output(),
            None => Vec::new(),
        }
    }

    fn tick(&mut self, now: Instant) {
        self.now_ms = now.0;
        let expired = self.timers.tick(now);
        for tid in expired {
            let (session, code) = decode_timer(tid);
            let Some(state) = self.sessions.get_mut(&session) else {
                continue;
            };
            let SessionState::Bgp { peer, .. } = state else {
                continue;
            };
            let ev = match code {
                c if c == lr_bgp::fsm::timer_ids::HOLD.0 as u8 => BgpEvent::TimerHoldExpired,
                c if c == lr_bgp::fsm::timer_ids::KEEPALIVE.0 as u8 => BgpEvent::TimerKeepalive,
                c if c == lr_bgp::fsm::timer_ids::CONNECT_RETRY.0 as u8 => {
                    BgpEvent::TimerConnectRetry
                }
                c if c == lr_bgp::fsm::timer_ids::IDLE_HOLD.0 as u8 => BgpEvent::TimerIdleHold,
                c if c == lr_bgp::fsm::timer_ids::BFD_HOLD.0 as u8 => BgpEvent::TimerBfdHoldExpired,
                _ => continue,
            };
            let actions = peer.step(ev);
            self.dispatch_bgp_actions(session, actions);
        }

        // OSPF DBD/LSR exchange retransmissions (RFC 2328 section 10.8
        // RxmtInterval): poll every session's driver and queue what it
        // wants repeated.
        for state in self.sessions.values_mut() {
            let SessionState::Ospf { runtime, conn, .. } = state else {
                continue;
            };
            for p in runtime.exchange.poll(self.now_ms) {
                if let Ok(mut bytes) = runtime.codec.encode_vec(&p) {
                    Self::finalize_ospf_v2_egress(runtime.protocol, &mut bytes);
                    conn.put_output(&bytes);
                }
            }
        }

        // OSPF LSA flood retransmissions (RFC 2328 section 13.6): every
        // RxmtInterval, re-flood any LSA still on this neighbor's
        // Link State Retransmission List - the LS-Acknowledgment
        // handler drains the list as acks arrive (section 13.7); what's left
        // here is the dropped-LS-Update (or dropped-LS-Ack) recovery
        // path. The retransmit is unicast to the one neighbor that
        // owes us an ack, never re-broadcast - matching BIRD's
        // `ospf_ls_upd_queue_lsa` per-neighbor retransmission.
        for state in self.sessions.values_mut() {
            let SessionState::Ospf { runtime, conn, .. } = state else {
                continue;
            };
            let rxmt_interval = runtime.exchange.rxmt_interval_ms();
            let lsas = runtime.retransmit.poll(self.now_ms, rxmt_interval);
            if lsas.is_empty() {
                continue;
            }
            let packet = ospf_ls_update(
                runtime.protocol,
                runtime.router_id,
                runtime.area_id,
                runtime.exchange.instance_id(),
                lsas,
            );
            if let Ok(mut bytes) = runtime.codec.encode_vec(&packet) {
                Self::finalize_ospf_v2_egress(runtime.protocol, &mut bytes);
                conn.put_output(&bytes);
            }
        }

        // OSPF uses periodic self-LSA refresh (RFC 2328 section 14.1) rather
        // than an individual timer per LSA. One poll-driven pass keeps the
        // router compact while preserving exact caller-controlled timestamps.
        if let Some(router_id) = self.ospf_router_id {
            let mut refreshed: Vec<(u32, Vec<Lsa>)> = Vec::new();
            let mut aged_out: Vec<(u32, Vec<Lsa>)> = Vec::new();
            for (area_id, area) in self.ospf_areas.iter_mut() {
                let lsas = area.lsdb.refresh_due(router_id, self.now_ms);
                if !lsas.is_empty() {
                    refreshed.push((*area_id, lsas));
                }
                let aged = area.lsdb.age_out(self.now_ms);
                if !aged.is_empty() {
                    aged_out.push((*area_id, aged));
                }
            }
            for (area_id, lsas) in &refreshed {
                self.ospf_flood(*area_id, lsas, None);
            }
            // RFC 2328 section 14: an LSA whose age reaches MaxAge is flushed
            // by "reflooding the MaxAge LSA just as if it was a newly
            // originated LSA" - the same `ospf_flood` path (with its
            // retransmission lists) the refresh above rides. A
            // neighbour that missed the flush would otherwise keep
            // routing on the expired instance until its own clock
            // caught up, and a late retransmission from it could
            // re-introduce the instance as if it were new.
            for (area_id, lsas) in &aged_out {
                self.ospf_flood(*area_id, lsas, None);
            }
            if !aged_out.is_empty() {
                let delta = self.ospf_on_lsdb_change();
                self.apply_runtime_delta(delta);
            }
        }
        // A pending, due SPF run (SPF-run pacing armed by
        // `set_ospf_spf_throttle_ms`): the last pass of the tick so a
        // request the earlier passes raised - the aging pass above,
        // a timer-driven exchange step - can fire in the same tick
        // when its due time is now.
        self.ospf_spf_drain_due();
        self.flush_mrai();
        self.process_graceful_restart();
    }

    fn request_route_refresh(&mut self, h: SessionHandle, family: NlriFamily) -> bool {
        let requested = match self.sessions.get_mut(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => peer.request_route_refresh(family),
            _ => false,
        };
        if requested {
            self.flush_peer_output(h.0);
        }
        requested
    }

    fn set_mrai(&mut self, h: SessionHandle, interval_ms: u64) -> Result<(), String> {
        if !matches!(self.sessions.get(&h.0), Some(SessionState::Bgp { .. })) {
            return Err(format!("BGP session {} not found", h.0));
        }
        let state = self.mrai.entry(h.0).or_default();
        state.interval_ms = interval_ms;
        if interval_ms == 0 {
            let pending: Vec<(RouteKey, Vec<Route>)> = state
                .pending
                .iter()
                .map(|(key, update)| (key.clone(), update.routes.clone()))
                .collect();
            state.pending.clear();
            for (_key, routes) in pending {
                self.send_advertisement_set(h.0, &routes);
            }
        }
        Ok(())
    }

    fn poll_events(&mut self) -> Vec<RouterEvent> {
        core::mem::take(&mut self.pending_events)
    }

    /// Push events back to the *front* of the pending queue, keeping
    /// their relative order. The FFI embedder shape: a caller whose
    /// poll buffer filled mid-batch requeues the remainder so no event
    /// is lost (poll + serialize + requeue is one logical drain).
    fn requeue_events(&mut self, mut events: Vec<RouterEvent>) {
        if events.is_empty() {
            return;
        }
        events.append(&mut self.pending_events);
        self.pending_events = events;
    }

    fn rib_snapshot(&self) -> Vec<Route> {
        self.loc_rib.iter_best().collect()
    }

    fn rib_paths_snapshot(&self) -> Vec<Route> {
        self.loc_rib.iter_paths().collect()
    }

    fn session_peer_state(&self, h: SessionHandle) -> Option<&'static str> {
        match self.sessions.get(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => Some(peer.state().name()),
            _ => None,
        }
    }

    fn session_restart_cooldown_remaining(&self, h: SessionHandle) -> Option<u64> {
        let until = self
            .max_prefix_state
            .get(&h.0)
            .and_then(|s| s.restart_cooldown_until)?;
        // `now_ms` is advanced by the daemon's ticker; a cooldown whose
        // deadline has passed is "no cooldown" so the connector dials at
        // once. Saturating subtract guards against a clock that jumped.
        if until <= self.now_ms {
            return None;
        }
        Some(until - self.now_ms)
    }

    fn take_collision_lost(&mut self, h: SessionHandle) -> bool {
        self.collision_lost.remove(&h.0)
    }

    fn session_was_established(&self, h: SessionHandle) -> bool {
        match self.sessions.get(&h.0) {
            Some(SessionState::Bgp {
                was_established, ..
            }) => *was_established,
            _ => false,
        }
    }

    fn session_bfd_down_teardown(&self, h: SessionHandle) -> bool {
        match self.sessions.get(&h.0) {
            Some(SessionState::Bgp { peer, .. }) => peer.bfd_down_teardown(),
            _ => false,
        }
    }

    fn babel_reachable(&self, exclude: SessionHandle) -> Vec<lr_babel::BabelRoute> {
        // The feasible best set per foreign session, deduplicated by the
        // full source claim (destination, source prefix, router-id) with
        // the lowest metric winning - what one interface re-advertises on
        // every other (RFC 8966 section 3.7.1).
        let mut best: BTreeMap<lr_babel::RouteKey, lr_babel::BabelRoute> = BTreeMap::new();
        for (handle, state) in &self.sessions {
            if *handle == exclude.0 {
                continue;
            }
            let SessionState::Babel { runtime, .. } = state else {
                continue;
            };
            for r in runtime.reachable_routes() {
                match best.get(&r.key) {
                    Some(prev) if prev.metric <= r.metric => {}
                    _ => {
                        best.insert(r.key.clone(), r.clone());
                    }
                }
            }
        }
        best.into_values().collect()
    }

    fn babel_flush_session(&mut self, h: SessionHandle) {
        let Some(SessionState::Babel { runtime, .. }) = self.sessions.get_mut(&h.0) else {
            return;
        };
        // Drop the learned table; the diff against `published` emits the
        // withdrawal delta, and the session stays alive for the link's
        // return (routes re-learn from the peer's Updates).
        runtime.routes = lr_babel::BabelRouteCache::new();
        runtime.selected.clear();
        let mut delta = runtime.diff();
        if !delta.withdrawn.is_empty() {
            delta.withdraw_reason = format!(
                "babel interface link-down flush ({} route(s))",
                delta.withdrawn.len()
            );
        }
        self.apply_runtime_delta(delta);
    }

    fn babel_rtt_us(&self, h: SessionHandle, now_ms: u64) -> Option<u32> {
        match self.sessions.get(&h.0) {
            Some(SessionState::Babel { runtime, .. }) => runtime.neighbor.rtt_us(now_ms),
            _ => None,
        }
    }

    fn babel_rtt_echo(&self, h: SessionHandle, now_ms: u64) -> Option<(u32, u32)> {
        match self.sessions.get(&h.0) {
            Some(SessionState::Babel { runtime, .. }) => runtime.neighbor.rtt_echo_pair(now_ms),
            _ => None,
        }
    }

    fn babel_gc(&mut self, now_ms: u64) {
        // Collect first, apply after: the sessions map borrows self.
        let mut deltas: Vec<RuntimeDelta> = Vec::new();
        for state in self.sessions.values_mut() {
            let SessionState::Babel { runtime, .. } = state else {
                continue;
            };
            deltas.push(runtime.gc(now_ms));
        }
        for delta in deltas {
            self.apply_runtime_delta(delta);
        }
    }

    fn set_babel_own_router_id(&mut self, h: SessionHandle, id: [u8; 8]) {
        if let Some(SessionState::Babel { runtime, .. }) = self.sessions.get_mut(&h.0) {
            runtime.own_router_id = Some(id);
        }
    }

    fn set_babel_local_addresses(&mut self, h: SessionHandle, locals: &[lr_core::addr::IpAddr]) {
        if let Some(SessionState::Babel { runtime, .. }) = self.sessions.get_mut(&h.0) {
            runtime.locals = locals.to_vec();
        }
    }

    fn set_babel_link_cost_params(
        &mut self,
        h: SessionHandle,
        rtt_min_us: u32,
        rtt_max_us: u32,
        rtt_cost: u16,
        nominal_rxcost: u16,
    ) {
        if let Some(SessionState::Babel { runtime, .. }) = self.sessions.get_mut(&h.0) {
            runtime.rtt_min_us = rtt_min_us;
            runtime.rtt_max_us = rtt_max_us;
            runtime.rtt_cost = rtt_cost;
            runtime.nominal_rxcost = nominal_rxcost;
            // The live neighbours recompute their rxcost from the new
            // nominal cost right away, so an operator's reload applies
            // without waiting for the next Hello arrival or expiry.
            runtime.neighbor.set_configured_rxcost(nominal_rxcost);
            for state in runtime.peers.values_mut() {
                state.neighbor.set_configured_rxcost(nominal_rxcost);
            }
        }
    }

    fn babel_note_peer(&mut self, h: SessionHandle, peer: lr_core::addr::IpAddr) {
        if let Some(SessionState::Babel { runtime, .. }) = self.sessions.get_mut(&h.0) {
            // The transport already filters our own looped-back
            // multicasts (the `locals` set); every datagram that reaches
            // here is a genuine peer source. The runtime keeps per-source
            // link costs and next hops so one interface can serve a mesh.
            runtime.note_peer(peer);
        }
    }

    fn babel_egress_nexthops(
        &self,
        h: SessionHandle,
    ) -> Option<(Option<lr_core::addr::IpAddr>, Option<lr_core::addr::IpAddr>)> {
        let SessionState::Babel { runtime, .. } = self.sessions.get(&h.0)? else {
            return None;
        };
        // The next hop of last resort per family is the current peer's own
        // source address (RFC 8966 section 3.5.3) - once traffic has been seen
        // both that and any TLV-advertised address egress the session's
        // interface, so both are useful to an egress-pinning embedder.
        Some(runtime.egress_nexthops())
    }

    fn flush_rib_for_shutdown(&mut self) {
        // The process is on its way out: queue one withdrawal per
        // Loc-RIB key. The event consumer (the ticker's final drain)
        // hands them to the kernel mirror; no bookkeeping beyond the
        // events is needed.
        let keys: Vec<RouteKey> = self.loc_rib.iter_best().map(|r| r.key.clone()).collect();
        for key in keys {
            self.pending_events.push(RouterEvent::RouteWithdrawn(key));
        }
    }

    fn babel_take_route_request(&mut self, h: SessionHandle) -> bool {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Babel { runtime, .. }) => {
                core::mem::replace(&mut runtime.route_request, false)
            }
            _ => false,
        }
    }

    fn babel_take_own_seqno_request(&mut self, h: SessionHandle) -> Option<u16> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Babel { runtime, .. }) => runtime.own_seqno_request.take(),
            _ => None,
        }
    }

    fn babel_take_ack_requests(
        &mut self,
        h: SessionHandle,
        cap: usize,
    ) -> Vec<(lr_core::addr::IpAddr, u16)> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Babel { runtime, .. }) => {
                let end = cap.min(runtime.ack_requests.len());
                runtime.ack_requests.drain(..end).collect()
            }
            _ => Vec::new(),
        }
    }

    fn babel_take_seqno_forwards(
        &mut self,
        h: SessionHandle,
        cap: usize,
    ) -> Vec<(lr_core::addr::IpAddr, lr_babel::message::SeqnoRequest)> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Babel { runtime, .. }) => {
                let end = cap.min(runtime.seqno_forwards.len());
                runtime.seqno_forwards.drain(..end).collect()
            }
            _ => Vec::new(),
        }
    }

    fn babel_take_generated_seqno_requests(
        &mut self,
        h: SessionHandle,
        cap: usize,
    ) -> Vec<(lr_core::addr::IpAddr, lr_babel::message::SeqnoRequest)> {
        match self.sessions.get_mut(&h.0) {
            Some(SessionState::Babel { runtime, .. }) => {
                let end = cap.min(runtime.generated_seqno_requests.len());
                runtime.generated_seqno_requests.drain(..end).collect()
            }
            _ => Vec::new(),
        }
    }
}

impl DefaultRouter {
    // ------------------------------------------------------------------
    // Babel cross-session Seqno Request pass (RFC 8966 section 3.8.1.2)
    // ------------------------------------------------------------------

    /// Answer or forward the Seqno Requests one Babel frame deferred
    /// (RFC 8966 section 3.8.1.2 - babeld's `handle_request`, BIRD's
    /// `babel_handle_seqno_request`). The receiving interface's runtime
    /// owns only its own route cache, so the decision runs here, where
    /// every session's routes and the Loc-RIB are visible:
    ///
    /// 1. **Answer**: a selected route for the requested (destination,
    ///    source) claim with a finite metric whose router-id differs
    ///    from the request, or whose seqno is no smaller modulo 2^16 -
    ///    trigger the immediate announcement on the receiving session,
    ///    whose Updates carry the satisfying route (BIRD's
    ///    `babel_trigger_iface_update`).
    /// 2. **Own origination**: the request names our own router-id and
    ///    the destination is one we announce (a Loc-RIB contribution
    ///    Babel did not learn - babeld's xroute) - raise the pending
    ///    own-seqno event so the transport bumps its announcement seqno
    ///    by exactly one and re-announces.
    /// 3. **Forward**: the hop count is at least 2 and we hold a route
    ///    toward the claim whose neighbour is not the requester - queue
    ///    the request on that route's session for a unicast send with
    ///    the hop count decremented, the feasible lowest-metric route
    ///    first, else any such route (BIRD's
    ///    `babel_find_seqno_request_target`).
    ///
    /// A request naming our own router-id is never forwarded - the
    /// origin it seeks is us. BIRD and babeld answer only when they
    /// hold something for the prefix; with nothing to answer from and
    /// nothing to forward along, the request dies here, bounded by its
    /// hop count.
    fn babel_process_seqno_requests(&mut self, queries: Vec<(u64, ForeignSeqnoRequest)>) {
        for (rx_session, q) in queries {
            // The node-wide candidate set: every Babel session's routes
            // toward the claim. BIRD keys its `babel_entry` and babeld
            // its installed route on node-wide tables, not one
            // interface's cache - a request received on one interface
            // is answered by a route learned on another.
            let mut candidates: Vec<(u64, lr_babel::PeerRoute)> = Vec::new();
            let mut own = None;
            for (handle, state) in &self.sessions {
                let SessionState::Babel { runtime, .. } = state else {
                    continue;
                };
                if *handle == rx_session {
                    own = runtime.own_router_id;
                }
                for r in runtime.routes.routes_for_dest(q.dest) {
                    candidates.push((*handle, r.clone()));
                }
            }
            // The node's selected route for the claim: the
            // lowest-metric finite candidate - the comparison that
            // elected the Loc-RIB winner.
            let selected = candidates
                .iter()
                .filter(|(_, r)| r.metric < 0xffff)
                .min_by_key(|(_, r)| (r.metric, r.neighbor));
            // Arm 1 - answer (section 3.8.1.2 first paragraph).
            if let Some((_, sel)) = selected {
                let no_smaller = (sel.seqno as i16).wrapping_sub(q.request.seqno as i16) >= 0;
                if sel.key.router_id != q.request.router_id || no_smaller {
                    if let Some(SessionState::Babel { runtime, .. }) =
                        self.sessions.get_mut(&rx_session)
                    {
                        runtime.route_request = true;
                    }
                    continue;
                }
            }
            // Arm 2 - the request names our own router-id: satisfy it
            // from our own origination (babeld's xroute, BIRD's
            // `p->update_seqno_inc`), never by forwarding.
            if own == Some(q.request.router_id) {
                let family = match q.dest.0.addr {
                    lr_core::addr::IpAddr::V4(_) => NlriFamily::IPV4_UNICAST,
                    lr_core::addr::IpAddr::V6(_) => NlriFamily::IPV6_UNICAST,
                };
                let we_announce = self
                    .loc_rib
                    .best(&RouteKey::new(q.dest.0, family))
                    .is_some_and(|r| r.protocol != Protocol::Babel);
                if we_announce {
                    if let Some(SessionState::Babel { runtime, .. }) =
                        self.sessions.get_mut(&rx_session)
                    {
                        runtime.own_seqno_request =
                            Some(runtime.own_seqno_request.map_or(q.request.seqno, |prev| {
                                let a = prev as i16;
                                let b = q.request.seqno as i16;
                                if b.wrapping_sub(a) > 0 {
                                    q.request.seqno
                                } else {
                                    prev
                                }
                            }));
                        runtime.route_request = true;
                    }
                }
                continue;
            }
            // Arm 3 - forward toward a route we hold, never back to
            // the requester (section 3.8.1.2 "a next hop that is not the
            // requesting node"), feasible first (the MUST), else any
            // such route (the SHOULD).
            if q.request.hop_count < 2 {
                continue;
            }
            let usable = |r: &lr_babel::PeerRoute| r.neighbor != q.requester && r.metric < 0xffff;
            let pick = candidates
                .iter()
                .filter(|(_, r)| usable(r) && r.feasible)
                .min_by_key(|(_, r)| (r.metric, r.neighbor))
                .or_else(|| {
                    candidates
                        .iter()
                        .filter(|(_, r)| usable(r))
                        .min_by_key(|(_, r)| (r.metric, r.neighbor))
                });
            if let Some((session, r)) = pick {
                if let Some(SessionState::Babel { runtime, .. }) = self.sessions.get_mut(session) {
                    let mut forward = q.request.clone();
                    forward.hop_count -= 1;
                    runtime.seqno_forwards.push((r.neighbor, forward));
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // OSPF multi-area plumbing
    // ------------------------------------------------------------------

    /// Apply one protocol-runtime delta (installed/withdrawn routes) to
    /// Loc-RIB and emit the corresponding events.
    ///
    /// rc.3 shared RIB: the OSPF/Babel runtimes install *protocol-direct*
    /// routes that never passed through the Adj-RIB-In pipeline. When the
    /// key also carries BGP candidates (Adj-RIB-In paths or a local
    /// origination) - an operator-configured static route, or a
    /// kernel-enumerated connected route - the change goes through the
    /// merged decision process so the best path falls out of the full
    /// preference order (connected 0 < static 1 < BGP 20 < OSPF 110 <
    /// Babel 120) and a withdrawal from either side falls back to the
    /// other's contribution. Keys with no other contributor keep the
    /// historical direct-install behaviour (single-path `install` +
    /// event) - exactly what a single-protocol OSPF/Babel daemon sees
    /// today.
    ///
    /// The static- and connected-side comparisons are load-bearing:
    /// before the static one existed, a Babel-learned route for a prefix
    /// the operator had *also* configured as a static (e.g. both ends of
    /// a tunnel announcing the same aggregate) blindly replaced the
    /// static in the Loc-RIB - the daemon then stopped announcing its own
    /// aggregate (the remote peer's copy expired: "babel routes not
    /// fully propagated") and the kernel mirror clobbered the operator's
    /// blackhole with the learned route. Without the connected arm, the
    /// same shape replaces the interface's own network: a learned route
    /// (admin distance 110/100) evicts a connected route (0) through the
    /// single-path `install`, whose `path_id` match overwrites the set.
    fn apply_runtime_delta(&mut self, delta: RuntimeDelta) {
        for route in delta.installed {
            let key = route.key.clone();
            self.direct_rib.insert(key.clone(), route.clone());
            // Index-backed presence check: whether any peer path
            // competes for this key. The previous `iter_all().any()`
            // scanned the whole Adj-RIB-In per installed route - an
            // SPF recompute that reinstalls the table paid O(RxN).
            let other_side = self.adj_rib_in.contains_key(&key)
                || self.originated.contains_key(&key)
                || self.redistributed_bgp.contains_key(&key)
                || self.static_routes.contains_key(&key)
                || self.connected_routes.contains_key(&key);
            if other_side {
                self.reselect(&key);
            } else {
                // Deduplicate on the byte-identical re-install: OSPF/Babel
                // runtimes call this on every SPF recompute / every Babel
                // UPDATE re-advertisement, and a recompute that yields the
                // same best route must not emit a fresh `RouteInstalled`
                // event - without this guard the kernel mirror would
                // re-issue `CreateIpForwardEntry2` (Windows:
                // `ERROR_OBJECT_ALREADY_EXISTS` delete+recreate) or
                // `ip route replace` (Linux: redundant RTM_NEWROUTE) on
                // every tick, exactly the churn observed in the Windows
                // production report (`mirror: route installed ...` four
                // times in a row for the same prefix).
                let changed = self.loc_rib.install(route.clone());
                if changed {
                    self.pending_events
                        .push(RouterEvent::RouteInstalled(route.clone()));
                }
                // Opt-in redistribution still sees the new direct best:
                // a BGP-side candidate reaches the same call through
                // apply_selection, and the direct path must not skip it
                // (an OSPF/Babel-learned route with an Ospf/Babel -> BGP
                // pipe re-originates into BGP exactly like a BGP-side
                // route would). `redistribute_route` itself is a no-op
                // when the route is byte-identical to what was last
                // redistributed for the key.
                self.redistribute_route(&route);
            }
        }
        // If the delta carries a withdraw reason, surface it as a Log
        // event BEFORE the RouteWithdrawn events so the operator can
        // correlate the withdrawal with its cause. This is the
        // diagnostic the production report asked for: "why does Babel
        // withdraw routes?" - the reason is now in the daemon log.
        if !delta.withdrawn.is_empty() && !delta.withdraw_reason.is_empty() {
            self.pending_events.push(RouterEvent::Log(format!(
                "babel withdraw: {} - {} route(s): {}",
                delta.withdraw_reason,
                delta.withdrawn.len(),
                delta
                    .withdrawn
                    .iter()
                    .map(|k| k.prefix.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        for key in delta.withdrawn {
            if let Some(withdrawn) = self.direct_rib.remove(&key) {
                // A pipe copy this route sourced goes with it; a copy
                // sourced from a different protocol's contribution to
                // the same key survives (its source is still alive).
                self.unredistribute_route_sourced_by(&key, withdrawn.origin.peer);
                // The direct contribution is gone; the merged decision
                // process restores a surviving BGP/originated/static
                // candidate (or uninstalls the key when none is left).
                self.reselect(&key);
            } else {
                self.loc_rib.uninstall(&key);
                self.pending_events.push(RouterEvent::RouteWithdrawn(key));
            }
        }
    }

    /// Patch the RFC 2328 section A.1 packet checksum into every encoded OSPFv2
    /// packet of an egress stream. The `lr-ospf` codec deliberately emits
    /// the checksum field zeroed and the receive side validates it
    /// (RFC 2328 section 8.2 discards bad packets), so every v2 packet this
    /// router puts on the wire must be finalized first. OSPFv3 streams
    /// are left untouched - RFC 5340 computes a different checksum over a
    /// pseudo-header.
    fn finalize_ospf_v2_egress(protocol: Protocol, bytes: &mut [u8]) {
        if protocol == Protocol::Ospfv2 {
            lr_ospf::origination::finalize_v2_stream(bytes);
        }
    }
    // ----- cross-protocol redistribution engine -----

    /// Add a redistribution pipe (BIRD `pipe` / FRR `redistribute`).
    /// Routes from `pipe.source` that enter the Loc-RIB will be
    /// re-originated into `pipe.target` with the configured metric
    /// policy. Existing Loc-RIB routes are scanned immediately so the
    /// pipe takes effect on already-installed routes.
    pub fn add_redistribution_pipe(&mut self, pipe: crate::redistribution::RedistributionPipe) {
        self.pipes.push(pipe);
        // Scan existing Loc-RIB for routes that match the new pipe.
        let routes: Vec<Route> = self.loc_rib.iter_best().collect();
        for route in routes {
            self.redistribute_route(&route);
        }
    }

    /// Remove all redistribution pipes matching `(source, target)`.
    /// Returns the number of pipes removed. When a pipe targeting BGP is
    /// removed, the re-originated copies it produced are flushed and the
    /// affected prefixes re-selected, so the Loc-RIB falls back to the
    /// remaining candidates (a copy produced by another still-configured
    /// BGP-target pipe is re-created on the next source change). When a
    /// pipe targeting OSPF is removed, the type-5/0x4005 externals it
    /// originated are MaxAge-flushed - the LSAs are not Loc-RIB
    /// candidates, so no re-select is owed - while a still-configured
    /// pipe from another source protocol to OSPF re-feeds the same
    /// key on the next source change. The flush is per plane: an
    /// entry's plane is its prefix family (a v4 prefix rides the v2
    /// external plane, a v6 one the v3 plane), so removing a v2 pipe
    /// leaves the entries a still-configured v3 pipe fed alone.
    pub fn remove_redistribution_pipe(&mut self, source: Protocol, target: Protocol) -> usize {
        let before = self.pipes.len();
        self.pipes
            .retain(|p| !(p.source == source && p.target == target));
        let removed = before - self.pipes.len();
        if removed == 0 {
            return removed;
        }
        match target {
            Protocol::Bgp => {
                let keys: Vec<RouteKey> = self.redistributed_bgp.keys().cloned().collect();
                for key in keys {
                    // The BGP copy alone - an OSPF-target pipe (still
                    // configured, possibly from another source) can hold
                    // an attribution for the same key and must keep it.
                    self.redistributed_bgp.remove(&key);
                    self.pending_events.push(RouterEvent::Log(format!(
                        "redistribute: withdraw {} from BGP",
                        key.prefix
                    )));
                    self.reselect(&key);
                }
            }
            Protocol::Ospfv2 | Protocol::Ospfv3 => {
                // The stale scan reads the entry's plane, not just its
                // source protocol: a v4 prefix rides the v2 external
                // plane and a v6 one the v3 plane (the same pairing
                // `redistribute_route` applies), so removing a v2 pipe
                // never flushes an entry a still-configured v3 pipe
                // fed - the source-only filter did exactly that when
                // both planes carried pipes from the same source.
                let keys: Vec<RouteKey> = self
                    .redistributed_ospf
                    .iter()
                    .filter(|(key, &(proto, _))| {
                        let entry_plane = match key.prefix.addr {
                            IpAddr::V4(_) => Protocol::Ospfv2,
                            IpAddr::V6(_) => Protocol::Ospfv3,
                        };
                        entry_plane == target && proto == source
                    })
                    .map(|(key, _)| key.clone())
                    .collect();
                for key in keys {
                    self.unredistribute_ospf_route(&key);
                }
            }
            _ => {}
        }
        removed
    }

    /// Apply redistribution for a single route that just entered (or
    /// changed in) the Loc-RIB. Called from `apply_selection` when the
    /// best route for a prefix changes.
    fn redistribute_route(&mut self, route: &Route) {
        // Terminate the apply_selection -> redistribute_route feedback
        // loop: a stored copy is locally originated (proto 2), so it
        // outranks the peer path that produced it (the bestpath
        // local-route step, FRR's `bgp_path_info_cmp` step 3 - not the
        // incidental empty AS_PATH), becomes the Loc-RIB best and
        // re-enters this function with the copy itself. The
        // copy is the engine's own output - re-running it through the
        // pipes would be a feedback cycle. The `unchanged` guard in the
        // BGP arm below is not sufficient on its own: under
        // `MetricPolicy::Add(N)` the metric grows on every pass, so the
        // produced copy never equals the stored one and the recursion
        // only stops when the stack overflows.
        if self
            .redistributed_bgp
            .get(&route.key)
            .is_some_and(|existing| {
                existing.protocol == route.protocol
                    && existing.origin == route.origin
                    && existing.preference == route.preference
                    && existing.attributes == route.attributes
                    && existing.next_hop == route.next_hop
            })
        {
            return;
        }
        // Collect matching pipes first to avoid borrowing self.pipes
        // while we mutate self via ospf_redistribute.
        let matches: Vec<crate::redistribution::RedistributionPipe> = self
            .pipes
            .iter()
            .filter(|p| p.source == route.protocol && p.matches(&route.key.prefix))
            .cloned()
            .collect();
        for pipe in matches {
            let metric = pipe.metric.apply(route.preference.metric);
            match pipe.target {
                Protocol::Bgp => {
                    let family = match route.key.family {
                        NlriFamily::IPV4_UNICAST => NlriFamily::IPV4_UNICAST,
                        NlriFamily::IPV6_UNICAST => NlriFamily::IPV6_UNICAST,
                        _ => continue,
                    };
                    let mut attrs = PathAttributes::new();
                    attrs.insert(PathAttribute::new(
                        PathAttrFlags::new().set_transitive(true),
                        AttrType::Origin,
                        vec![0],
                    ));
                    attrs.insert(PathAttribute::new(
                        PathAttrFlags::new().set_transitive(true),
                        AttrType::AsPath,
                        Vec::new(),
                    ));
                    if family == NlriFamily::IPV4_UNICAST {
                        if let Some(nh) = route.next_hop {
                            attrs.insert(PathAttribute::new(
                                PathAttrFlags::new().set_transitive(true),
                                AttrType::NextHop,
                                match nh {
                                    IpAddr::V4(b) => b.to_vec(),
                                    IpAddr::V6(b) => b.to_vec(),
                                },
                            ));
                        }
                    }
                    let bgp_route = Route {
                        key: route.key.clone(),
                        // The re-originated copy keeps the source route's
                        // peer so the export split horizon (RFC 4271
                        // section 9.1.3 Phase 3) never re-advertises it to the
                        // session it was learned from; proto 2 marks it as
                        // locally (re-)originated.
                        origin: RouteOrigin {
                            proto: 2,
                            peer: route.origin.peer,
                        },
                        protocol: Protocol::Bgp,
                        preference: lr_core::rib::Preference::new(
                            lr_core::rib::BGP_ADMIN_DISTANCE_LOCAL,
                            metric,
                        ),
                        next_hop: route.next_hop,
                        attributes: attrs.into(),
                        age_ms: self.now_ms,
                        path_id: 0,
                        // The pipe's tag is applied to the route's tag
                        // slot - zero collapses to `None` so the
                        // absence-of-tag and tag-zero cases stay
                        // distinct, matching how the OSPF type-5 / v3
                        // type-7 paths feed `pipe.tag` into the LSA's
                        // `external_route_tag` field (RFC 2328 section A.4.5).
                        tag: (pipe.tag != 0).then_some(pipe.tag),
                    };
                    let key = route.key.clone();
                    // No-op when the copy is unchanged (age aside). This
                    // also terminates the apply_selection ->
                    // redistribute_route cycle when the copy itself is
                    // the Loc-RIB best and re-matches its own pipe. The
                    // `tag` field is part of the comparison so a pipe
                    // whose `tag` was edited (or whose tag-zero <->
                    // tag-non-zero boundary was crossed) re-installs the
                    // redistributed copy with the new tag.
                    let unchanged = self.redistributed_bgp.get(&key).is_some_and(|existing| {
                        existing.origin == bgp_route.origin
                            && existing.preference == bgp_route.preference
                            && existing.attributes == bgp_route.attributes
                            && existing.next_hop == bgp_route.next_hop
                            && existing.tag == bgp_route.tag
                    });
                    if unchanged {
                        continue;
                    }
                    self.redistributed_bgp
                        .insert(key.clone(), bgp_route.clone());
                    // Run the full decision process for the key -
                    // `reselect` ranks every contribution (the
                    // Adj-RIB-In paths, the local origination, the
                    // static, connected and protocol-direct routes,
                    // and the copy itself) and installs the winner.
                    // The ranking this replaced considered only the
                    // Adj-RIB-In paths plus the copy, so a copy
                    // created for a key that also held a static,
                    // connected or direct candidate replaced the
                    // Loc-RIB set wholesale and evicted a candidate
                    // it never ranked - a static blackhole aggregate
                    // under a `redistribute static -> bgp` pipe lost
                    // its own Loc-RIB slot at startup. With the copy
                    // a reselect candidate, the feedback loop
                    // terminates in `redistribute_route`'s entry
                    // guard: the winning copy re-enters unchanged
                    // and returns early.
                    self.reselect(&key);
                    self.pending_events.push(RouterEvent::Log(format!(
                        "redistribute: {} -> BGP (metric={})",
                        route.key.prefix, metric
                    )));
                }
                Protocol::Ospfv2 | Protocol::Ospfv3 => {
                    match route.key.prefix.addr {
                        IpAddr::V4(_) if pipe.target == Protocol::Ospfv2 => {
                            let dest = ExternalDestination {
                                prefix: route.key.prefix,
                                metric,
                                metric_type: ExternalMetricType::Type1,
                                forwarding_addr: 0,
                                route_tag: pipe.tag,
                                p_bit: true,
                            };
                            if self.ospf_redistribute(dest) {
                                // The attribution the withdrawal side
                                // triggers on: the type-5 must not
                                // outlive the route that fed the pipe.
                                self.redistributed_ospf
                                    .insert(route.key.clone(), (route.protocol, route.origin.peer));
                            }
                            self.pending_events.push(RouterEvent::Log(format!(
                                "redistribute: {} -> OSPF (metric={})",
                                route.key.prefix, metric
                            )));
                        }
                        IpAddr::V6(_) if pipe.target == Protocol::Ospfv3 => {
                            let dest = V3ExternalDestination {
                                prefix: route.key.prefix,
                                metric,
                                type2: false, // type 1, the v4 path's choice
                                forwarding_addr: None,
                                // 0 means "no tag" - the T bit stays clear.
                                route_tag: (pipe.tag != 0).then_some(pipe.tag),
                            };
                            if self.ospf_redistribute_v3(dest) {
                                self.redistributed_ospf
                                    .insert(route.key.clone(), (route.protocol, route.origin.peer));
                            }
                            self.pending_events.push(RouterEvent::Log(format!(
                                "redistribute: {} -> OSPFv3 (metric={})",
                                route.key.prefix, metric
                            )));
                        }
                        // A v6 prefix cannot ride the v2 external plane
                        // and a v4 prefix cannot ride the v3 one.
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }

    /// Withdraw the redistributed copies a key's disappearance takes with
    /// it. Called when the source route disappears from the Loc-RIB -
    /// an empty ranking (`apply_selection`), so no candidate remains to
    /// re-feed any pipe. The BGP copy is dropped from the redistributed
    /// pool and the OSPF externals the key's pipe originated are
    /// MaxAge-flushed; the caller re-runs the decision process so the
    /// Loc-RIB converges to the remaining candidates (RFC 4271
    /// section 9.1.2).
    fn unredistribute_route(&mut self, key: &RouteKey) {
        if self.redistributed_bgp.remove(key).is_some() {
            self.pending_events.push(RouterEvent::Log(format!(
                "redistribute: withdraw {} from BGP",
                key.prefix
            )));
        }
        self.unredistribute_ospf_route(key);
    }

    /// MaxAge-flush the OSPF externals a key's pipe originated, when
    /// the key carries an OSPF-redistribution record. Split out of
    /// [`Self::unredistribute_route`] so the sourced-by variant can
    /// match its attribution before dropping the record.
    fn unredistribute_ospf_route(&mut self, key: &RouteKey) {
        if self.redistributed_ospf.remove(key).is_some() {
            let prefix = key.prefix;
            let flushed = self.ospf_unredistribute(prefix);
            self.pending_events.push(RouterEvent::Log(format!(
                "redistribute: withdraw {} from OSPF{}",
                prefix,
                if flushed {
                    ""
                } else {
                    " (no attached area held it)"
                }
            )));
        }
    }

    /// Drop the redistributed BGP copy for `key` when the route being
    /// removed is the copy's source. A copy carries its source route's
    /// `origin.peer` (the export split-horizon marker), so a removal
    /// only takes the copy its own route sourced - a copy
    /// re-originated from another protocol's contribution to the same
    /// key outlives it, and the reselect that follows re-feeds its
    /// source through `redistribute_route`. An unconditional drop
    /// here would silently withdraw the surviving copy's advertisement
    /// until its source flapped.
    ///
    /// The OSPF-side record follows the same attribution discipline:
    /// the type-5 the pipe originated for the key is flushed only when
    /// the vanished contribution is the one that fed the pipe; the
    /// reselect that follows re-feeds a surviving candidate through
    /// `redistribute_route` and re-originates the LSA with its
    /// metric.
    fn unredistribute_route_sourced_by(&mut self, key: &RouteKey, source_peer: u64) {
        let sourced = self
            .redistributed_bgp
            .get(key)
            .is_some_and(|copy| copy.origin.peer == source_peer);
        if sourced {
            self.redistributed_bgp.remove(key);
            self.pending_events.push(RouterEvent::Log(format!(
                "redistribute: withdraw {} from BGP",
                key.prefix
            )));
        }
        let ospf_sourced = self
            .redistributed_ospf
            .get(key)
            .is_some_and(|&(_, peer)| peer == source_peer);
        if ospf_sourced {
            self.unredistribute_ospf_route(key);
        }
    }

    /// Redistribute one external destination into OSPF (RFC 2328
    /// section 12.4.3): originate a type-5 AS-external-LSA into every attached
    /// regular OSPFv2 area - type-5s are AS-scoped - and flood it. In
    /// NSSA areas the destination is originated as an area-scoped type-7
    /// LSA instead (RFC 3101 section 2.4): with the P-bit set and a non-zero
    /// forwarding address it is later translated back into a type-5 by
    /// the elected border router; when this router is itself a border
    /// router that also sources the type-5 elsewhere, the P-bit is
    /// forced clear (section 2.4). Stub areas receive nothing - they cannot
    /// carry external routing.
    ///
    /// The destination is remembered so areas attached later (or
    /// re-attached after their LSDB was dropped) receive it too.
    ///
    /// Returns `false` (and records nothing) for non-IPv4 destinations
    /// -- IPv6 destinations belong on the OSPFv3 plane, see
    /// [`Self::ospf_redistribute_v3`]. The intent is still recorded when
    /// no OSPF session exists yet; it is originated as soon as the
    /// first OSPFv2 area attaches.
    ///
    /// Overlapping prefixes whose masked networks coincide (e.g.
    /// `10.0.0.0/8` and `10.0.0.0/16`) collide on one link-state ID - the
    /// later call replaces the earlier LSA (same limitation as summary
    /// origination; see `lr_ospf::abr`).
    pub fn ospf_redistribute(&mut self, dest: ExternalDestination) -> bool {
        let lr_core::addr::IpAddr::V4(octets) = dest.prefix.addr else {
            return false;
        };
        let mask = prefix_len_to_mask(dest.prefix.prefix_len);
        let network = u32::from_be_bytes(octets) & mask;
        self.ospf_externals.insert(network, dest);
        let changed = self.ospf_originate_externals(network);
        if changed {
            let delta = self.ospf_on_lsdb_change();
            self.apply_runtime_delta(delta);
        }
        true
    }

    /// Stop redistributing the external destination covering `prefix`
    /// (RFC 2328 section 12.4.3, RFC 3101 section 2.4): MaxAge-flush the
    /// self-originated type-5 LSA (regular areas) and type-7 LSA (NSSAs)
    /// from every area and flood the flush. Returns `false` when no
    /// matching redistribution exists.
    pub fn ospf_unredistribute(&mut self, prefix: Prefix) -> bool {
        if matches!(prefix.addr, lr_core::addr::IpAddr::V6(_)) {
            return self.ospf_unredistribute_v3(prefix);
        }
        let mask = prefix_len_to_mask(prefix.prefix_len);
        let lr_core::addr::IpAddr::V4(octets) = prefix.addr else {
            return false;
        };
        let network = u32::from_be_bytes(octets) & mask;
        if self.ospf_externals.remove(&network).is_none() {
            return false;
        }
        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        let areas: Vec<u32> = self.ospf_areas.keys().copied().collect();
        for area_id in areas {
            let mut flushes = Vec::new();
            if let Some(area) = self.ospf_areas.get(&area_id) {
                for (key, entry) in area.lsdb.iter() {
                    let external = key.ls_type == LsaTypeV2::AsExternalLsa as u16
                        || key.ls_type == LsaTypeV2::NssaExternalLsa as u16;
                    if external
                        && key.advertising_router == self.ospf_router_id.unwrap_or(0)
                        && key.link_state_id == network
                    {
                        if let Some(flush) = flush_external_lsa(&entry.lsa) {
                            flushes.push(flush);
                        }
                    }
                }
            }
            if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                for flush in flushes {
                    if area.lsdb.install(flush.clone(), self.now_ms).changed() {
                        floods.push((area_id, vec![flush]));
                        changed = true;
                    }
                }
            }
        }
        for (area_id, lsas) in floods {
            self.ospf_flood(area_id, &lsas, None);
        }
        if changed {
            let delta = self.ospf_on_lsdb_change();
            self.apply_runtime_delta(delta);
        }
        changed
    }

    /// Ensure every attached OSPFv2 area carries the current
    /// self-originated type-5 set (areas that attached after the
    /// redistribution call, or whose LSDB was dropped and recreated,
    /// re-originate from [`Self::ospf_externals`]). Installs nothing when
    /// every area is already up to date. Returns whether any LSDB changed.
    fn ospf_sync_externals(&mut self) -> bool {
        let mut changed = false;
        if !self.ospf_externals.is_empty() {
            let networks: Vec<u32> = self.ospf_externals.keys().copied().collect();
            for network in networks {
                changed |= self.ospf_originate_externals(network);
            }
        }
        if !self.ospf_v3_externals.is_empty() {
            let prefixes: Vec<Prefix> = self.ospf_v3_externals.keys().copied().collect();
            for prefix in prefixes {
                changed |= self.ospf_originate_externals_v3(prefix);
            }
        }
        changed
    }

    /// Redistribute an IPv6 external destination on the OSPFv3 plane
    /// (RFC 5340 section 4.4.3.6): originate a 0x4005 AS-external-LSA into
    /// every attached OSPFv3 area and remember the destination so areas
    /// that attach later catch up (see [`Self::ospf_sync_externals`]).
    ///
    /// The forwarding address, when set, must be a *global* IPv6
    /// address - unspecified and link-local values are illegal
    /// (section A.4.7) and are refused. Returns `false` (and records nothing)
    /// for non-IPv6 destinations. The intent is still recorded when no
    /// OSPF session exists yet; it is originated as soon as the first
    /// OSPFv3 area attaches.
    pub fn ospf_redistribute_v3(&mut self, dest: V3ExternalDestination) -> bool {
        let lr_core::addr::IpAddr::V6(_) = dest.prefix.addr else {
            return false;
        };
        if let Some(fa) = dest.forwarding_addr {
            let illegal = fa == [0u8; 16] || (fa[0] == 0xfe && (fa[1] & 0xc0) == 0x80);
            if illegal {
                return false;
            }
        }
        // Store the network-normalized form - the LS ID and the
        // unchanged-detection compare against the wire body, which is
        // always normalized (section A.4.1).
        let mut dest = dest;
        let lr_core::addr::IpAddr::V6(net) = dest.prefix.network() else {
            return false;
        };
        dest.prefix = Prefix::new_v6(net, dest.prefix.prefix_len);
        let prefix = dest.prefix;
        self.ospf_v3_externals.insert(prefix, dest);
        let changed = self.ospf_originate_externals_v3(prefix);
        if changed {
            let delta = self.ospf_on_lsdb_change();
            self.apply_runtime_delta(delta);
        }
        true
    }

    /// Stop redistributing an IPv6 external destination (RFC 5340
    /// section 4.4.3.6): MaxAge-flush the self-originated 0x4005 LSA from
    /// every attached OSPFv3 area and flood the flush. Returns `false`
    /// when no matching redistribution exists.
    pub fn ospf_unredistribute_v3(&mut self, prefix: Prefix) -> bool {
        // Compare against the network-normalized key.
        let lr_core::addr::IpAddr::V6(net) = prefix.network() else {
            return false;
        };
        let prefix = Prefix::new_v6(net, prefix.prefix_len);
        if self.ospf_v3_externals.remove(&prefix).is_none() {
            return false;
        }
        let Some(ls_id) = self.ospf_v3_external_lsids.remove(&prefix) else {
            return false;
        };
        let router_id = self.ospf_router_id.unwrap_or(0);
        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        let areas: Vec<u32> = self.ospf_areas.keys().copied().collect();
        for area_id in areas {
            let mut flushes = Vec::new();
            if let Some(area) = self.ospf_areas.get(&area_id) {
                for (key, entry) in area.lsdb.iter() {
                    // Both self-originated forms flush: the AS-scoped
                    // type-5 (0x4005) of a regular area and the
                    // area-scoped type-7 (0x2007) an NSSA carried -
                    // they share the per-prefix Link State ID.
                    if (key.ls_type == lr_ospf::lsa::v3::LS_TYPE_AS_EXTERNAL
                        || key.ls_type == lr_ospf::lsa::v3::LS_TYPE_NSSA)
                        && key.advertising_router == router_id
                        && key.link_state_id == ls_id
                    {
                        if let Some(flush) = flush_external_lsa(&entry.lsa) {
                            flushes.push(flush);
                        }
                    }
                }
            }
            if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                for flush in flushes {
                    if area.lsdb.install(flush.clone(), self.now_ms).changed() {
                        floods.push((area_id, vec![flush]));
                        changed = true;
                    }
                }
            }
        }
        for (area_id, lsas) in floods {
            self.ospf_flood(area_id, &lsas, None);
        }
        if changed {
            let delta = self.ospf_on_lsdb_change();
            self.apply_runtime_delta(delta);
        }
        changed
    }

    /// Originate (or refresh) the self-originated 0x4005 for `prefix`
    /// in every attached OSPFv3 area (RFC 5340 section 4.4.3.6): the same LSA
    /// content everywhere - the LS ID is stable per prefix so every
    /// area's instance is the same LSA. Floods what changed. Returns
    /// whether any LSDB changed.
    fn ospf_originate_externals_v3(&mut self, prefix: Prefix) -> bool {
        let Some(router_id) = self.ospf_router_id else {
            return false; // no OSPF session yet - kept for later
        };
        let Some(&dest) = self.ospf_v3_externals.get(&prefix) else {
            return false;
        };
        // Stable LS ID: the router's mapping first, else a previous
        // instance advertising the same prefix in any v3 area, else the
        // lowest ID free across all v3 areas.
        let v3_areas: Vec<u32> = self
            .ospf_areas
            .iter()
            .filter(|(_, a)| a.protocol == Protocol::Ospfv3)
            .map(|(id, _)| *id)
            .collect();
        let ls_id = match self.ospf_v3_external_lsids.get(&prefix) {
            Some(&id) => id,
            None => {
                let reused = v3_areas.iter().find_map(|&area| {
                    self.ospf_areas
                        .get(&area)?
                        .lsdb
                        .iter()
                        .find(|(key, entry)| {
                            key.ls_type == lr_ospf::lsa::v3::LS_TYPE_AS_EXTERNAL
                                && key.advertising_router == router_id
                                && lr_ospf::lsa::v3::V3AsExternalBody::decode(&entry.lsa.body)
                                    .and_then(|b| b.prefix_addr_prefix())
                                    .is_some_and(|p| p == prefix)
                        })
                        .map(|(key, _)| key.link_state_id)
                });
                let in_use: BTreeSet<u32> = v3_areas
                    .iter()
                    .filter_map(|&area| self.ospf_areas.get(&area))
                    .flat_map(|area| {
                        area.lsdb
                            .iter()
                            .filter(|(key, _)| {
                                key.ls_type == lr_ospf::lsa::v3::LS_TYPE_AS_EXTERNAL
                                    && key.advertising_router == router_id
                            })
                            .map(|(key, _)| key.link_state_id)
                    })
                    .collect();
                let id =
                    reused.unwrap_or_else(|| (1u32..).find(|id| !in_use.contains(id)).unwrap_or(0));
                self.ospf_v3_external_lsids.insert(prefix, id);
                id
            }
        };
        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        // RFC 3101 section 2.4 (the v2 twin's rule, on the v3 wire): a border
        // router that also sources the type-5 into its regular areas
        // clears the type-7's P-bit, so no other border router
        // translates a duplicate type-5.
        let sources_type5_too = self.ospf_is_abr_for(Protocol::Ospfv3)
            && self
                .ospf_areas
                .values()
                .any(|a| a.protocol == Protocol::Ospfv3 && !a.kind.is_stubby());
        for area_id in v3_areas {
            let kind = self
                .ospf_areas
                .get(&area_id)
                .map(|a| a.kind)
                .unwrap_or(OspfAreaType::Normal);
            // NSSA: an area-scoped type-7 (RFC 3101 section 2.4 on the v3
            // wire - the 0x2007 body is byte-identical to the type-5's
            // except the P-bit, which rides the prefix-options byte,
            // RFC 5340 section A.4.1.1). A P-bit needs a forwarding address
            // (section 2.3); without one the type-7 still originates, P-bit
            // clear - the v2 path's posture.
            if kind.is_nssa() {
                let p_bit = !sources_type5_too && dest.forwarding_addr.is_some();
                let prev = self.ospf_areas.get(&area_id).and_then(|area| {
                    area.lsdb
                        .iter()
                        .find(|(key, _)| {
                            key.ls_type == lr_ospf::lsa::v3::LS_TYPE_NSSA
                                && key.advertising_router == router_id
                                && key.link_state_id == ls_id
                        })
                        .map(|(_, entry)| entry.lsa.clone())
                });
                let unchanged = prev.as_ref().is_some_and(|lsa| {
                    lr_ospf::lsa::v3::V3AsExternalBody::decode(&lsa.body).is_some_and(|b| {
                        (b.prefix.options & lr_ospf::lsa::v3::PREFIX_OPT_P != 0) == p_bit
                            && b.e_bit == dest.type2
                            && b.metric == dest.metric
                            && b.prefix.prefix_len == dest.prefix.prefix_len
                            && b.forwarding_addr == dest.forwarding_addr
                            && b.route_tag == dest.route_tag
                    })
                });
                if unchanged {
                    continue;
                }
                let prev_seq = prev.as_ref().map(|lsa| lsa.header.ls_sequence_number);
                if let Some(lsa) = originate_v3_nssa_lsa(router_id, ls_id, &dest, p_bit, prev_seq) {
                    if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                        if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                            floods.push((area_id, vec![lsa]));
                            changed = true;
                        }
                    }
                }
                continue;
            }
            // Stub areas carry no externals at all (RFC 2328 section 3.6).
            if kind.is_stub() {
                continue;
            }
            let prev = self.ospf_areas.get(&area_id).and_then(|area| {
                area.lsdb
                    .iter()
                    .find(|(key, _)| {
                        key.ls_type == lr_ospf::lsa::v3::LS_TYPE_AS_EXTERNAL
                            && key.advertising_router == router_id
                            && key.link_state_id == ls_id
                    })
                    .map(|(_, entry)| entry.lsa.clone())
            });
            let unchanged = prev.as_ref().is_some_and(|lsa| {
                lr_ospf::lsa::v3::V3AsExternalBody::decode(&lsa.body).is_some_and(|b| {
                    b.e_bit == dest.type2
                        && b.metric == dest.metric
                        && b.prefix.prefix_len == dest.prefix.prefix_len
                        && b.forwarding_addr == dest.forwarding_addr
                        && b.route_tag == dest.route_tag
                })
            });
            if unchanged {
                continue;
            }
            let prev_seq = prev.map(|lsa| lsa.header.ls_sequence_number);
            if let Some(lsa) = originate_v3_as_external_lsa(router_id, ls_id, &dest, prev_seq) {
                if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                    if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                        floods.push((area_id, vec![lsa]));
                        changed = true;
                    }
                }
            }
        }
        for (area_id, lsas) in floods {
            self.ospf_flood(area_id, &lsas, None);
        }
        changed
    }

    /// Originate (or refresh) the self-originated external LSA for
    /// `network` in every attached OSPFv2 area: a type-5 in regular
    /// areas, an area-scoped type-7 in NSSAs (RFC 3101 section 2.4 - with the
    /// P-bit forced clear when this border router also sources the
    /// type-5 into its regular areas, so no other border router
    /// translates a duplicate) and nothing in stub areas. Floods what
    /// changed. Returns whether any LSDB changed.
    fn ospf_originate_externals(&mut self, network: u32) -> bool {
        let Some(router_id) = self.ospf_router_id else {
            return false; // no OSPF session yet - kept for later
        };
        let Some(&dest) = self.ospf_externals.get(&network) else {
            return false;
        };
        // RFC 3101 section 2.4: an NSSA border router originating both the
        // type-5 and the type-7 for one network must clear the type-7's
        // P-bit (otherwise another border router would translate a
        // duplicate type-5).
        let sources_type5_too = self.ospf_is_abr()
            && self
                .ospf_areas
                .values()
                .any(|a| a.protocol == Protocol::Ospfv2 && !a.kind.is_stubby());
        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        let areas: Vec<u32> = self.ospf_areas.keys().copied().collect();
        for area_id in areas {
            let Some(kind) = self
                .ospf_areas
                .get(&area_id)
                .filter(|a| a.protocol == Protocol::Ospfv2)
                .map(|a| a.kind)
            else {
                continue; // v2 bodies only
            };
            // NSSA: area-scoped type-7 (RFC 3101 section 2.4).
            if kind.is_nssa() {
                let mut nssa_dest = dest;
                if sources_type5_too {
                    nssa_dest.p_bit = false;
                }
                let prev = self.ospf_areas.get(&area_id).and_then(|area| {
                    area.lsdb
                        .iter()
                        .find(|(key, _)| {
                            key.ls_type == LsaTypeV2::NssaExternalLsa as u16
                                && key.advertising_router == router_id
                                && key.link_state_id == network
                        })
                        .map(|(_, entry)| entry.lsa.clone())
                });
                let desired_p = nssa_dest.p_bit && nssa_dest.forwarding_addr != 0;
                let unchanged = prev.as_ref().is_some_and(|lsa| {
                    (lsa.header.options & N_P_BIT != 0) == desired_p
                        && lr_ospf::lsa::decode_as_external_body(&lsa.body).is_some_and(|body| {
                            body.network_mask == prefix_len_to_mask(dest.prefix.prefix_len)
                                && body.external_type2() == dest.metric_type.e_bit()
                                && body.metric_value() == dest.metric
                                && body.forwarding_addr == dest.forwarding_addr
                                && body.route_tag == dest.route_tag
                        })
                });
                if unchanged {
                    continue;
                }
                let prev_seq = prev.as_ref().map(|lsa| lsa.header.ls_sequence_number);
                if let Some(lsa) = originate_nssa_lsa(router_id, &nssa_dest, prev_seq) {
                    if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                        if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                            floods.push((area_id, vec![lsa]));
                            changed = true;
                        }
                    }
                }
                continue;
            }
            // Stub areas carry no externals at all.
            if kind.is_stub() {
                // Stale self type-5s from a pre-conversion era are
                // flushed so they cannot linger in the LSDB.
                let flush = self.ospf_areas.get(&area_id).and_then(|area| {
                    area.lsdb
                        .iter()
                        .find(|(key, _)| {
                            key.ls_type == LsaTypeV2::AsExternalLsa as u16
                                && key.advertising_router == router_id
                                && key.link_state_id == network
                        })
                        .and_then(|(_, entry)| flush_external_lsa(&entry.lsa))
                });
                if let Some(flush) = flush {
                    if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                        if area.lsdb.install(flush.clone(), self.now_ms).changed() {
                            floods.push((area_id, vec![flush]));
                            changed = true;
                        }
                    }
                }
                continue;
            }
            // Regular area: AS-scoped type-5.
            let prev = self.ospf_areas.get(&area_id).and_then(|area| {
                area.lsdb
                    .iter()
                    .find(|(key, _)| {
                        key.ls_type == LsaTypeV2::AsExternalLsa as u16
                            && key.advertising_router == router_id
                            && key.link_state_id == network
                    })
                    .map(|(_, entry)| entry.lsa.clone())
            });
            let unchanged = prev.as_ref().is_some_and(|lsa| {
                lr_ospf::lsa::decode_as_external_body(&lsa.body).is_some_and(|body| {
                    body.network_mask == prefix_len_to_mask(dest.prefix.prefix_len)
                        && body.external_type2() == dest.metric_type.e_bit()
                        && body.metric_value() == dest.metric
                        && body.forwarding_addr == dest.forwarding_addr
                        && body.route_tag == dest.route_tag
                })
            });
            if unchanged {
                continue;
            }
            let prev_seq = prev.as_ref().map(|lsa| lsa.header.ls_sequence_number);
            if let Some(lsa) = originate_external_lsa(router_id, &dest, prev_seq) {
                if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                    if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                        floods.push((area_id, vec![lsa]));
                        changed = true;
                    }
                }
            }
        }
        for (area_id, lsas) in floods {
            self.ospf_flood(area_id, &lsas, None);
        }
        changed
    }

    /// Toggle RFC 8665 SR reception: when on, every OSPF area recompute
    /// projects the area LSDB into a per-node SR database and attaches
    /// the resolved Prefix-SID labels (RFC 8660 head end) to the routes
    /// they map onto. Off by default - the kernel mirror only acts on
    /// labelled routes, so a router that never enables this stays
    /// byte-identical to a pre-SR one. Set once at startup, before
    /// sessions feed the router.
    pub fn set_ospf_sr_receive(&mut self, on: bool) {
        self.ospf_sr_receive = on;
    }

    /// Whether RFC 8665 SR reception is enabled (see
    /// [`Self::set_ospf_sr_receive`]).
    pub fn ospf_sr_receive(&self) -> bool {
        self.ospf_sr_receive
    }

    /// Toggle RFC 9513 section 5 SRv6 reception: when on, every OSPFv3 area
    /// recompute installs the intra-area SRv6 locators of supported
    /// algorithms as IPv6 forwarding entries (section 5 - a locator route's
    /// metric is the advertising router's SPF distance). Off by
    /// default; a router that never enables this stays byte-identical
    /// to a pre-SRv6 one. Set once at startup, before sessions feed
    /// the router.
    pub fn set_ospf_srv6_receive(&mut self, on: bool) {
        self.ospf_srv6_receive = on;
    }

    /// Whether RFC 9513 SRv6 reception is enabled (see
    /// [`Self::set_ospf_srv6_receive`]).
    pub fn ospf_srv6_receive(&self) -> bool {
        self.ospf_srv6_receive
    }

    /// Enable the RFC 8362 Extended-LSA mode for the OSPFv3
    /// calculations (`ExtendedLSASupport`, Appendix A): the v3 SPF,
    /// inter-area and external calculations prefer a speaker's
    /// Extended LSAs and admit the E inter-area/external forms. Set
    /// once at startup, before sessions feed the router - the flag is
    /// read at every recompute, but origination switches belong to the
    /// embedder (the daemon pairs this with its own E-LSA
    /// origination).
    pub fn set_ospf_v3_extended_lsas(&mut self, on: bool) {
        self.ospf_v3_extended_lsas = on;
    }

    /// Whether the RFC 8362 Extended-LSA mode is enabled (see
    /// [`Self::set_ospf_v3_extended_lsas`]).
    pub fn ospf_v3_extended_lsas(&self) -> bool {
        self.ospf_v3_extended_lsas
    }

    /// The IGP algorithms this router supports for SRv6 locator
    /// installation (RFC 9513 section 5: locators "associated with algorithms
    /// supported by the receiving OSPFv3 router" install). Algorithm 0
    /// (SPF) only - flexible algorithm support is future work.
    fn ospf_srv6_algorithm_supported(algorithm: u8) -> bool {
        algorithm == 0
    }

    /// Project every area's SRv6 database (RFC 9513): capabilities,
    /// algorithms, MSDs, locators and End SIDs per advertising router.
    /// Area ID -> [`lr_ospf::srv6db::Srv6Database`]; empty map when no
    /// OSPFv3 areas are attached. The runtime API surfaces this for
    /// its SRv6 status; embedders get the same read-only view.
    pub fn ospf_srv6_databases(&self) -> BTreeMap<u32, lr_ospf::srv6db::Srv6Database> {
        self.ospf_areas
            .iter()
            .map(|(id, area)| (*id, lr_ospf::srv6db::Srv6Database::from_lsdb(&area.lsdb)))
            .collect()
    }

    /// Project every area's SR database (RFC 8665): SRGBs, Prefix-SID
    /// mappings, adjacency segments (Extended Link LSAs) and
    /// mapping-server ranges (Extended Prefix Range TLVs). Area ID ->
    /// [`lr_ospf::srdb::SrDatabase`]; empty map when no OSPF areas are
    /// attached. The daemon's runtime API uses this for its `sr`
    /// status lines; embedders get the same read-only view.
    pub fn ospf_sr_databases(&self) -> BTreeMap<u32, lr_ospf::srdb::SrDatabase> {
        self.ospf_areas
            .iter()
            .map(|(id, area)| (*id, lr_ospf::srdb::SrDatabase::from_lsdb(&area.lsdb)))
            .collect()
    }

    /// Change the type policy of an attached OSPF area (RFC 2328 section 3.6,
    /// RFC 3101). Self-originated LSAs the new type refuses are
    /// MaxAge-flushed and flooded; LSAs of other routers that the new
    /// type refuses are dropped locally (they age out at their
    /// originators' refresh, which the install filter refuses from now
    /// on). The route table is recomputed. Returns whether the
    /// conversion was applied - `false` for unknown areas or no-op
    /// conversions.
    pub fn ospf_set_area_type(&mut self, area_id: u32, kind: OspfAreaType) -> bool {
        let Some(router_id) = self.ospf_router_id else {
            return false;
        };
        // Scoped LSDB surgery: partition refused LSAs - ours get flushed
        // (so neighbors purge them too), others' are dropped locally.
        let mut to_flood: Vec<Lsa> = Vec::new();
        {
            let Some(area) = self.ospf_areas.get_mut(&area_id) else {
                return false;
            };
            if area.kind == kind {
                return false;
            }
            // RFC 2328 section 3.6: the backbone is never a stub area (nor an
            // NSSA - RFC 3101 section 2.1).
            if area_id == 0 && kind != OspfAreaType::Normal {
                return false;
            }
            area.kind = kind;
            let mut flushes: Vec<Lsa> = Vec::new();
            let mut drop_keys = Vec::new();
            for (key, entry) in area.lsdb.iter() {
                if ospf_area_accepts(&kind, &entry.lsa) {
                    continue;
                }
                if key.advertising_router == router_id {
                    if let Some(flush) = flush_summary_lsa(&entry.lsa) {
                        flushes.push(flush);
                    }
                } else {
                    drop_keys.push(*key);
                }
            }
            for key in drop_keys {
                area.lsdb.remove(&key);
            }
            for flush in flushes {
                if area.lsdb.install(flush.clone(), self.now_ms).changed() {
                    to_flood.push(flush);
                }
            }
        }
        if !to_flood.is_empty() {
            self.ospf_flood(area_id, &to_flood, None);
        }
        // Re-run the origination machinery: summaries per the new kind,
        // defaults, externals per area type - then recompute.
        let delta = self.ospf_on_lsdb_change();
        self.apply_runtime_delta(delta);
        true
    }

    /// Monotonic topology version of one OSPF area: bumped on every
    /// content change of a topology LSA (v2 types 1-5, 7; periodic
    /// refreshes excluded) in that area's LSDB - the RFC 3623 section 3.2 (3)
    /// "network topology change" signal. Embedders running
    /// graceful-restart helper mode poll this (once per main-loop pass,
    /// the same pattern as the LSDB refresh driver) and exit helping
    /// when the counter moves. `None` for unknown areas.
    pub fn ospf_area_topology_version(&self, area_id: u32) -> Option<u64> {
        self.ospf_areas.get(&area_id).map(|a| a.topology_version)
    }

    /// Snapshot of every OSPF area ID the router currently holds
    ///. The BGP-LS driver polls this when
    /// `[bgp_ls] areas = []` (the "every area" default) so a router
    /// that learns areas dynamically does not need them listed up
    /// front. The order is ascending (BTreeMap iteration).
    pub fn ospf_area_ids(&self) -> Vec<u32> {
        self.ospf_areas.keys().copied().collect()
    }

    /// Read one area's type policy (RFC 2328 section 3.6 / RFC 3101).
    ///
    /// Mirrors what [`Self::ospf_set_area_type`] last installed on the
    /// area, or the type the first session attaching to the area
    /// pinned (see [`SessionConfig::with_ospf_area_type`]). The
    /// reader exists so an embedder can inspect the live router state
    /// -- for the daemon's reload path to diff the configured area
    /// kind against the live one, for a BGP-LS driver to gate
    /// AS-external projection on stub areas, and for the C ABI to
    /// surface the same struct-value the Rust API sees. Returns
    /// `None` for unknown areas (an area not yet attached or already
    /// torn down).
    pub fn ospf_area_type(&self, area_id: u32) -> Option<OspfAreaType> {
        self.ospf_areas.get(&area_id).map(|a| a.kind)
    }

    /// Read one LSA out of an area's LSDB by its exact key
    /// (type, link-state ID, advertising router). The
    /// graceful-restart restarting router uses this to fetch its own
    /// pre-restart router-LSA - re-received from helping neighbours
    /// through database exchange (RFC 3623 section 2.2 (1)) - and walk the
    /// adjacencies listed in that LSA. `None` for unknown areas or
    /// missing LSAs.
    pub fn ospf_area_lsa(&self, area_id: u32, ls_type: u16, ls_id: u32, adv: u32) -> Option<Lsa> {
        let area = self.ospf_areas.get(&area_id)?;
        area.lsdb
            .get(&lr_ospf::lsa::LsaKey {
                ls_type,
                link_state_id: ls_id,
                advertising_router: adv,
            })
            .map(|e| e.lsa.clone())
    }

    /// Project one OSPF area's LSDB onto the BGP-LS NLRI set
    /// (RFC 7752 section 3 + RFC 9514 section 6 SRv6 SID NLRI for OSPFv3). Pure
    /// function on the area's LSDB; does not touch the daemon loop.
    /// Layer 2 of issue #60 - the daemon-wiring half (capability
    /// negotiation and incremental republish driver) and the interop
    /// lab against BIRD are follow-ups.
    ///
    /// `as_number` and `bgp_ls_id` come from the daemon's BGP-LS
    /// speaker configuration; `area_id` is the OSPF area being
    /// projected and `protocol` selects the v2 / v3 LSA-type match
    /// arms; `instance_id` is the RFC 9552 section 3.2 BGP-LS Instance-ID
    /// the daemon pins for the IGP routing domain the projection
    /// belongs to (0 for the single-instance default). The projection
    /// emits one Node NLRI per Router-LSA /
    /// Network-LSA, one Link NLRI per transit / P2P link in a
    /// Router-LSA, one IPv4 / IPv6 Topology Prefix NLRI per
    /// Summary-LSA / AS-External-LSA / stub link / Intra-Area-Prefix
    /// LSA, and (for OSPFv3) one RFC 9514 section 6 SRv6 SID NLRI per End
    /// SID the SRv6 database holds. See [`lsdb_to_bgpls`] for the
    /// per-LSA and per-SID mapping and
    /// [`lsdb_to_bgpls::diff_bgpls`] for the incremental-republish
    /// helper.
    ///
    /// `None` for unknown areas. An empty `Vec` for a known area
    /// with an empty LSDB.
    ///
    pub fn ospf_area_bgpls_nlris(
        &self,
        area_id: u32,
        as_number: u32,
        bgp_ls_id: u32,
        instance_id: u64,
    ) -> Option<Vec<lr_bgp::path::bgp_ls::BgpLsNlri>> {
        Some(
            self.ospf_area_bgpls_nlris_with_attrs(area_id, as_number, bgp_ls_id, instance_id)?
                .into_iter()
                .map(|(nlri, _attr)| nlri)
                .collect(),
        )
    }

    /// The paired view of [`Self::ospf_area_bgpls_nlris`]: every NLRI
    /// with its BGP-LS Attribute (RFC 7752 section 3.3) - Link NLRIs carry
    /// the IGP Metric TLV, Prefix NLRIs the Prefix Metric TLV.
    pub fn ospf_area_bgpls_nlris_with_attrs(
        &self,
        area_id: u32,
        as_number: u32,
        bgp_ls_id: u32,
        instance_id: u64,
    ) -> Option<
        Vec<(
            lr_bgp::path::bgp_ls::BgpLsNlri,
            lr_bgp::path::bgp_ls_attr::BgpLsAttr,
        )>,
    > {
        let area = self.ospf_areas.get(&area_id)?;
        let ctx = lsdb_to_bgpls::OspfAreaBgplsContext {
            as_number,
            bgp_ls_id,
            area_id,
            protocol: area.protocol,
            instance_id,
        };
        Some(lsdb_to_bgpls::project_area_lsdb_to_bgpls_with_attrs(
            &area.lsdb, &ctx,
        ))
    }

    /// Incremental BGP-LS republish for one OSPF area (issue #60 daemon
    /// wiring). Projects the area LSDB through
    /// [`ospf_area_bgpls_nlris_with_attrs`](Self::ospf_area_bgpls_nlris_with_attrs),
    /// diffs against `prev` via [`lsdb_to_bgpls::diff_bgpls_with_attrs`], and
    /// pushes UPDATEs to every BGP session that negotiated the BGP-LS family in
    /// OPEN. The projection pairs each NLRI with its BGP-LS Attribute (RFC 7752
    /// section 3.3 - Link NLRIs carry the IGP Metric TLV section 3.3.2.4,
    /// Prefix NLRIs the Prefix Metric TLV section 3.3.3.4), so the send splits
    /// by the attribute side: an empty attribute batches through
    /// [`BgpPeer::advertise_bgpls`](lr_bgp::BgpPeer::advertise_bgpls) (one
    /// UPDATE, no attribute - RFC 7752 makes it optional), a carrying attribute
    /// goes per NLRI through
    /// [`BgpPeer::advertise_bgpls_with_attr`](lr_bgp::BgpPeer::advertise_bgpls_with_attr)
    /// -- one UPDATE each, since an UPDATE carries one attribute for the NLRI
    /// set. An `updated` pair (NLRI unchanged, metric moved) re-advertises the
    /// NLRI with its new attribute; `removed` NLRIs ride an MP_UNREACH_NLRI via
    /// [`BgpPeer::withdraw_bgpls`](lr_bgp::BgpPeer::withdraw_bgpls).
    ///
    /// The caller passes the previous projection as `prev` and
    /// receives the new projection through `*prev = curr` so the next
    /// republish call sees the new baseline - mirrors the
    /// `gr_topology` poll pattern in `daemon_ospf.rs`.
    ///
    /// Returns the [`lsdb_to_bgpls::BgplsAttrDiff`] so the caller can
    /// account for the added / removed / updated / unchanged counts
    /// (the daemon logs them). Returns an empty diff (no `added`, no
    /// `removed`, no `updated`) when the area is unknown, the
    /// projection is unchanged, or no BGP-LS session is up - in those
    /// cases no UPDATEs are sent.
    /// With no BGP-LS session up the baseline is NOT advanced either:
    /// the pending changes ride the next call's diff, and the daemon's
    /// driver (which clears the baselines when the BGP-LS session set
    /// changes) makes that call re-send the full projection, so a
    /// session that comes up later receives the whole topology.
    ///
    pub fn bgpls_republish(
        &mut self,
        area_id: u32,
        as_number: u32,
        bgp_ls_id: u32,
        instance_id: u64,
        prev: &mut Vec<(
            lr_bgp::path::bgp_ls::BgpLsNlri,
            lr_bgp::path::bgp_ls_attr::BgpLsAttr,
        )>,
    ) -> lsdb_to_bgpls::BgplsAttrDiff {
        // No BGP-LS session to push to: nothing can be sent, and the
        // diff must not be consumed - leave `prev` where it is so the
        // pending changes ride the next call's diff (see the doc
        // comment above for how the daemon re-sends the full set when
        // a session comes up).
        if !self.any_bgpls_session_up() {
            return lsdb_to_bgpls::BgplsAttrDiff::default();
        }
        // Compute the current projection. Unknown area -> no-op with
        // an empty diff (the daemon may be polling every area it
        // holds; a missing area is normal during shutdown).
        let curr =
            match self.ospf_area_bgpls_nlris_with_attrs(area_id, as_number, bgp_ls_id, instance_id)
            {
                Some(n) => n,
                None => return lsdb_to_bgpls::BgplsAttrDiff::default(),
            };
        let diff = lsdb_to_bgpls::diff_bgpls_with_attrs(prev, &curr);
        // Update the caller's baseline before sending so a transient
        // failure in `advertise_bgpls` doesn't double-send on retry -
        // the next republish call computes the diff against the new
        // baseline and emits only the delta since the last successful
        // send.
        *prev = curr;
        if diff.added.is_empty() && diff.removed.is_empty() && diff.updated.is_empty() {
            return diff;
        }
        // Walk every BGP session; for each Established session with
        // BGP-LS in its `mp_families`, push the added/updated/removed
        // pairs. Sessions without BGP-LS see nothing - matches the
        // per-peer family gating the FSM already enforces on the
        // receive side.
        for state in self.sessions.values_mut() {
            let SessionState::Bgp { peer, conn, .. } = state else {
                continue;
            };
            if !peer.is_established() {
                continue;
            }
            if !peer.config().mp_families.iter().any(|f| f.is_bgp_ls()) {
                continue;
            }
            let mut sent_any = false;
            // An UPDATE carries ONE BGP-LS Attribute for the NLRI set
            // it carries (RFC 7752 section 3.3), so the pairs split by their
            // attribute side: an empty attribute (Node NLRIs, End
            // SIDs, v3 intra-area prefixes) rides the plain batch
            // UPDATE - the attribute is optional, so none is encoded -
            // while a carrying attribute (the metric TLVs) rides one
            // UPDATE per NLRI, the same shape the End.X republish
            // uses. `updated` re-advertises an unchanged NLRI with
            // its new attribute value (RFC 4271 section 9.2.1.2 permits an
            // attribute change without a withdraw).
            let mut plain: Vec<lr_bgp::path::bgp_ls::BgpLsNlri> = Vec::new();
            for (nlri, attr) in diff.added.iter().chain(diff.updated.iter()) {
                if attr.is_empty() {
                    plain.push(nlri.clone());
                } else if peer.advertise_bgpls_with_attr(std::slice::from_ref(nlri), attr) {
                    sent_any = true;
                }
            }
            if !plain.is_empty() && peer.advertise_bgpls(&plain) {
                sent_any = true;
            }
            if !diff.removed.is_empty() && peer.withdraw_bgpls(&diff.removed) {
                sent_any = true;
            }
            if sent_any {
                let bytes = peer.drain_outgoing();
                if !bytes.is_empty() {
                    conn.put_output(&bytes);
                }
            }
        }
        diff
    }

    /// Incremental BGP-LS republish for the OSPFv3 SRv6 End.X / LAN
    /// End.X SID NLRIs of one area (issue #60 follow-up - End.X
    /// projection with attribute). The End.X projection pairs each
    /// SRv6 SID NLRI with the BGP-LS Attribute (RFC 7752 section 3.3) that
    /// carries the mandatory section 7 SRv6 Endpoint Behavior TLV (RFC 9514
    /// section 7.1) and the optional section 8 SRv6 SID Structure TLV - the
    /// attribute is the channel a controller learns the End.X
    /// behavior on, since the NLRI shape is identical to the plain
    /// End SID NLRI (both carry the 16-byte SID value).
    ///
    /// Projects the area LSDB through
    /// [`lsdb_to_bgpls::project_v3_srv6_end_x_nlris`], diffs against
    /// `prev` via [`lsdb_to_bgpls::diff_bgpls_with_attrs`], and pushes
    /// UPDATEs to every BGP session that negotiated the BGP-LS family
    /// in OPEN - `added` pairs ride an MP_REACH_NLRI + BGP-LS Attribute
    /// via
    /// [`BgpPeer::advertise_bgpls_with_attr`](lr_bgp::BgpPeer::advertise_bgpls_with_attr)
    /// (one UPDATE per pair, since each End.X NLRI has its own
    /// attribute); `removed` NLRIs ride a single MP_UNREACH_NLRI via
    /// [`BgpPeer::withdraw_bgpls`](lr_bgp::BgpPeer::withdraw_bgpls);
    /// `updated` pairs ride an MP_REACH_NLRI + BGP-LS Attribute (the
    /// new attribute value re-advertises the NLRI's link-state
    /// metadata without a withdraw - BGP permits attribute updates
    /// without MP_UNREACH_NLRI per RFC 4271 section 9.2.1.2).
    ///
    /// The caller passes the previous projection as `prev` and
    /// receives the new projection through `*prev = curr` so the next
    /// republish call sees the new baseline.
    ///
    /// Returns the [`lsdb_to_bgpls::BgplsAttrDiff`] so the caller can
    /// account for the added / removed / updated / unchanged counts.
    /// Returns an empty diff (no `added`, no `removed`, no `updated`)
    /// when the area is unknown, the projection is unchanged, or no
    /// BGP-LS session is up - in those cases no UPDATEs are sent.
    ///
    pub fn bgpls_republish_end_x(
        &mut self,
        area_id: u32,
        as_number: u32,
        bgp_ls_id: u32,
        instance_id: u64,
        prev: &mut Vec<(
            lr_bgp::path::bgp_ls::BgpLsNlri,
            lr_bgp::path::bgp_ls_attr::BgpLsAttr,
        )>,
    ) -> lsdb_to_bgpls::BgplsAttrDiff {
        // No BGP-LS session to push to: nothing can be sent, and the
        // diff must not be consumed - leave `prev` where it is so the
        // pending changes ride the next call's diff (the daemon's
        // driver clears the baselines when the BGP-LS session set
        // changes, which makes that call re-send the full set).
        if !self.any_bgpls_session_up() {
            return lsdb_to_bgpls::BgplsAttrDiff::default();
        }
        // Compute the current projection. Unknown area or a non-v3
        // protocol (the End.X projection is OSPFv3-only) -> no-op.
        let area = match self.ospf_areas.get(&area_id) {
            Some(a) if a.protocol == Protocol::Ospfv3 => a,
            _ => {
                return lsdb_to_bgpls::BgplsAttrDiff::default();
            }
        };
        let ctx = lsdb_to_bgpls::OspfAreaBgplsContext {
            as_number,
            bgp_ls_id,
            area_id,
            protocol: area.protocol,
            instance_id,
        };
        let curr = lsdb_to_bgpls::project_v3_srv6_end_x_nlris(&area.lsdb, &ctx);
        let diff = lsdb_to_bgpls::diff_bgpls_with_attrs(prev, &curr);
        // Update the caller's baseline before sending so a transient
        // failure doesn't double-send on retry.
        *prev = curr;
        if diff.added.is_empty() && diff.removed.is_empty() && diff.updated.is_empty() {
            return diff;
        }
        // Walk every BGP session; for each Established session with
        // BGP-LS in its `mp_families`, push the added/removed/updated
        // End.X NLRIs.
        for state in self.sessions.values_mut() {
            let SessionState::Bgp { peer, conn, .. } = state else {
                continue;
            };
            if !peer.is_established() {
                continue;
            }
            if !peer.config().mp_families.iter().any(|f| f.is_bgp_ls()) {
                continue;
            }
            let mut sent_any = false;
            // RFC 9514 section 7.1: the SRv6 Endpoint Behavior TLV is
            // mandatory in the BGP-LS Attribute of every SRv6 SID NLRI.
            // The BGP-LS Attribute does not key on individual NLRIs
            // (RFC 7752 section 3.3) - a single UPDATE carries one attribute
            // for the NLRI set it carries - so the End.X driver emits
            // one UPDATE per End.X NLRI: each End.X SID's behavior may
            // differ (End.X vs End.X with PSP/USP, etc.) and the
            // attribute must match. This matches BIRD's `bgp_ls`
            // channel and FRR's `bgp_bgp_ls.c` per-NLRI attribute
            // model for SRv6 SIDs.
            for (nlri, attr) in &diff.added {
                if peer.advertise_bgpls_with_attr(std::slice::from_ref(nlri), attr) {
                    sent_any = true;
                }
            }
            for (nlri, attr) in &diff.updated {
                if peer.advertise_bgpls_with_attr(std::slice::from_ref(nlri), attr) {
                    sent_any = true;
                }
            }
            if !diff.removed.is_empty() && peer.withdraw_bgpls(&diff.removed) {
                sent_any = true;
            }
            if sent_any {
                let bytes = peer.drain_outgoing();
                if !bytes.is_empty() {
                    conn.put_output(&bytes);
                }
            }
        }
        diff
    }

    /// Incremental BGP-LS Egress Peer Engineering (RFC 9086) republish
    /// for the daemon's BGP peer sessions (issue #60 EPE follow-up -
    /// the daemon-side projection the codec explicitly defers).
    /// Snapshots the live BGP peer sessions, projects each Established
    /// session onto a BGP-LS Link NLRI (RFC 7752 section 3.3 NLRI Type 2,
    /// Protocol-ID = `Bgp`) paired with a BGP-LS Attribute carrying
    /// the PeerNode SID (RFC 9086 section 5.1, mandatory) and any optional
    /// PeerAdj / PeerSet SIDs the caller supplied, diffs against
    /// `prev` via [`lsdb_to_bgpls::diff_bgpls_with_attrs`], and pushes
    /// UPDATEs to every BGP session that negotiated the BGP-LS family.
    ///
    /// The projection walks `self.sessions` - the same map the FSM
    /// updates - and selects every Established BGP session with a
    /// learned peer BGP-ID and peer AS. Each session becomes one
    /// [`epe::EpePeerSession`] input the projection runs on. The
    /// session's local AS, local BGP-ID, peer AS, peer BGP-ID, and
    /// local interface address (when known) are pulled directly from
    /// the per-session [`lr_bgp::PeerConfig`]; the BGP-LS ID is the
    /// daemon's `[bgp_ls]` speaker identity. The PeerNode SID is a
    /// deterministic per-session placeholder (V flag clear, 4-byte
    /// SRGB index derived from the session handle) - operator-
    /// configurable SID values are a follow-up that does not change
    /// the projection shape.
    ///
    /// `added` pairs ride MP_REACH_NLRI + BGP-LS Attribute via
    /// [`BgpPeer::advertise_bgpls_with_attr`](lr_bgp::BgpPeer::advertise_bgpls_with_attr)
    /// (one UPDATE per pair, since each EPE NLRI carries its own
    /// attribute - same model the End.X projection uses); `removed`
    /// NLRIs ride a single MP_UNREACH_NLRI via
    /// [`BgpPeer::withdraw_bgpls`](lr_bgp::BgpPeer::withdraw_bgpls);
    /// `updated` pairs ride MP_REACH_NLRI + BGP-LS Attribute (the
    /// new attribute value re-advertises the NLRI's link-state
    /// metadata without a withdraw - RFC 4271 section 9.2.1.2 permits
    /// attribute updates without MP_UNREACH_NLRI).
    ///
    /// The caller passes the previous projection as `prev` and
    /// receives the new projection through `*prev = curr` so the next
    /// republish call sees the new baseline - mirrors the
    /// `bgpls_republish_end_x` pattern.
    ///
    /// Returns the [`lsdb_to_bgpls::BgplsAttrDiff`] so the caller can
    /// account for the added / removed / updated / unchanged counts.
    /// Returns an empty diff (no `added`, no `removed`, no `updated`)
    /// when no BGP-LS session is up - in that case no UPDATEs are
    /// sent and the baseline is NOT advanced, so the pending changes
    /// ride the next call's diff. The daemon's driver clears the
    /// baselines when the BGP-LS session set changes (a session that
    /// comes up later), which makes that call re-send the full set.
    ///
    pub fn bgpls_republish_epe(
        &mut self,
        as_number: u32,
        bgp_ls_id: u32,
        instance_id: u64,
        prev: &mut Vec<(
            lr_bgp::path::bgp_ls::BgpLsNlri,
            lr_bgp::path::bgp_ls_attr::BgpLsAttr,
        )>,
    ) -> lsdb_to_bgpls::BgplsAttrDiff {
        // No BGP-LS session to push to: nothing can be sent, and the
        // diff must not be consumed - leave `prev` where it is so the
        // pending changes ride the next call's diff (the daemon's
        // driver clears the baselines when the BGP-LS session set
        // changes, which makes that call re-send the full set).
        if !self.any_bgpls_session_up() {
            return lsdb_to_bgpls::BgplsAttrDiff::default();
        }
        // Snapshot the session set. The projection does not consult
        // the router again - a Vec<EpePeerSession> is a stable input
        // even if `advertise_bgpls_with_attr` mutates session state
        // mid-walk.
        let sessions = self.epe_peer_sessions_snapshot(as_number, bgp_ls_id, instance_id);
        let curr = epe::project_epe_peer_sessions(&sessions);
        let diff = lsdb_to_bgpls::diff_bgpls_with_attrs(prev, &curr);
        // Update the caller's baseline before sending so a transient
        // failure doesn't double-send on retry - same reason the End.X
        // driver does the same.
        *prev = curr;
        if diff.added.is_empty() && diff.removed.is_empty() && diff.updated.is_empty() {
            return diff;
        }
        // Walk every BGP session; for each Established session with
        // BGP-LS in its `mp_families`, push the added/removed/updated
        // EPE NLRIs. Sessions without BGP-LS see nothing - same per-
        // peer family gating the plain projection uses.
        for state in self.sessions.values_mut() {
            let SessionState::Bgp { peer, conn, .. } = state else {
                continue;
            };
            if !peer.is_established() {
                continue;
            }
            if !peer.config().mp_families.iter().any(|f| f.is_bgp_ls()) {
                continue;
            }
            let mut sent_any = false;
            // RFC 7752 section 3.3: the BGP-LS Attribute does not key on
            // individual NLRIs in one UPDATE - emit one UPDATE per
            // EPE NLRI so each carries its own PeerNode SID / flags /
            // weight. Same model the End.X driver uses for SRv6
            // End.X SIDs.
            for (nlri, attr) in &diff.added {
                if peer.advertise_bgpls_with_attr(std::slice::from_ref(nlri), attr) {
                    sent_any = true;
                }
            }
            for (nlri, attr) in &diff.updated {
                if peer.advertise_bgpls_with_attr(std::slice::from_ref(nlri), attr) {
                    sent_any = true;
                }
            }
            if !diff.removed.is_empty() && peer.withdraw_bgpls(&diff.removed) {
                sent_any = true;
            }
            if sent_any {
                let bytes = peer.drain_outgoing();
                if !bytes.is_empty() {
                    conn.put_output(&bytes);
                }
            }
        }
        diff
    }

    /// Snapshot the live BGP peer sessions into EPE projection inputs.
    /// Returns one [`epe::EpePeerSession`] per Established BGP session
    /// with a learned peer BGP-ID and peer AS, in `BTreeMap` key
    /// order (the session-table iteration order - deterministic for
    /// tests).
    ///
    /// The PeerNode SID is a deterministic per-session placeholder:
    /// `V = 0` (SRGB index form), `L = 0`, `B = 0`, `P = 0`, weight 0,
    /// reserved 0, SRGB index = `session_handle as u32`. This gives
    /// the controller a stable identity per session that a follow-up
    /// can bind to real operator-configured labels without changing
    /// the projection shape. The placeholder is chosen over `V = 1`
    /// (label form) because lr does not yet own an SR-MPLS label
    /// allocation surface, so emitting a label would imply a
    /// forwarding-plane contract the daemon does not yet honour.
    fn epe_peer_sessions_snapshot(
        &self,
        as_number: u32,
        bgp_ls_id: u32,
        instance_id: u64,
    ) -> Vec<epe::EpePeerSession> {
        use lr_bgp::path::bgp_ls_attr::{BgpPeeringSid, BgpPeeringSidFlags, BgpPeeringSidValue};
        let mut out = Vec::new();
        for (&handle, state) in &self.sessions {
            let SessionState::Bgp { peer, .. } = state else {
                continue;
            };
            if !peer.is_established() {
                continue;
            }
            // A session that has not yet completed OPEN (no peer
            // BGP-ID / peer AS learned) cannot be projected - RFC
            // 9086 section 3.1 names the BGP Router-ID as the Local / Remote
            // Node Descriptor's identity sub-TLV.
            let Some(peer_bgp_id) = peer.peer_bgp_id() else {
                continue;
            };
            let Some(peer_as) = peer.peer_as() else {
                continue;
            };
            let cfg = peer.config();
            let local_as = cfg.local_as.as_u32();
            let local_bgp_id = cfg.local_bgp_id.as_u32();
            // Local interface address, when known, rides the Link
            // Descriptor's IPv4/IPv6 Interface Address sub-TLV.
            let (local_v4, local_v6) = match cfg.local_address {
                Some(lr_core::addr::IpAddr::V4(b)) => (Some(b), None),
                Some(lr_core::addr::IpAddr::V6(b)) => (None, Some(b)),
                None => (None, None),
            };
            // Peer confederation membership is not negotiated in
            // OPEN; the operator's per-peer config would carry it in
            // a follow-up. The local speaker's confederation member
            // AS is `cfg.confederation_member` (RFC 5065 section 4) - true
            // when the local speaker is itself inside a
            // confederation.
            let local_confederation_member = if cfg.confederation_member {
                Some(local_as)
            } else {
                None
            };
            // PeerNode SID placeholder: V flag clear (index form),
            // SRGB index = the session handle. Stable across
            // projection runs for the same live session; changes
            // only if the daemon tears the session down and brings
            // up a fresh one with a new handle.
            let peer_node_sid = BgpPeeringSid {
                flags: BgpPeeringSidFlags::from_raw(0),
                weight: 0,
                reserved: 0,
                sid: BgpPeeringSidValue::Index(handle as u32),
            };
            out.push(epe::EpePeerSession {
                local_as,
                local_bgp_id,
                bgp_ls_id,
                peer_as: peer_as.as_u32(),
                peer_bgp_id: peer_bgp_id.as_u32(),
                local_confederation_member,
                peer_confederation_member: None,
                local_address_v4: local_v4,
                local_address_v6: local_v6,
                remote_address_v4: None,
                remote_address_v6: None,
                peer_node_sid,
                peer_adj_sid: None,
                peer_set_sid: None,
                instance_id,
            });
            // `as_number` (the daemon's BGP-LS speaker AS) overrides
            // the per-session local_as when the daemon's [bgp_ls]
            // block declares a different speaker AS than the BGP
            // session's local AS. This matches the OSPF projection,
            // which takes `as_number` from the [bgp_ls] config rather
            // than from any individual BGP session.
            let last = out.last_mut().unwrap();
            last.local_as = as_number;
        }
        out
    }

    /// A cheap, deterministic hash of the currently-established BGP
    /// session identities. The daemon ticker (see
    /// [`BgplsDriver`](../../lr_cli/daemon/struct.BgplsDriver.html))
    /// polls this once per tick and re-projects the EPE NLRI set
    /// only when it changes - saves a per-tick full projection when
    /// the session table is stable.
    ///
    /// The hash folds in every BGP session's `(handle, established,
    /// peer_bgp_id, peer_as)` tuple, in `BTreeMap` iteration order.
    /// A change in any of those four values bumps the hash; a
    /// session whose `peer_bgp_id` is not yet known contributes
    /// `(handle, false, 0, 0)` so the hash still changes the moment
    /// OPEN completes.
    pub fn bgp_session_identity_hash(&self) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325; // FNV-1a 64-bit offset basis
        for (&handle, state) in &self.sessions {
            // Skip non-BGP sessions entirely - an OSPF adjacency churn
            // must not spuriously re-project the EPE NLRI set.
            let SessionState::Bgp {
                peer, established, ..
            } = state
            else {
                continue;
            };
            let peer_bgp_id = peer.peer_bgp_id().map(|r| r.as_u32()).unwrap_or(0);
            let peer_as = peer.peer_as().map(|a| a.as_u32()).unwrap_or(0);
            // FNV-1a: xor the byte then multiply by the prime.
            for b in handle.to_be_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            for b in (*established as u8).to_be_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            for b in peer_bgp_id.to_be_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            for b in peer_as.to_be_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
        }
        h
    }

    /// Whether any BGP session that negotiated the BGP-LS family in
    /// OPEN is Established - the receive gate every BGP-LS republish
    /// path checks before consuming a diff: with no listener the
    /// changes stay pending for the next call instead of being
    /// swallowed by a baseline advance nobody could send.
    fn any_bgpls_session_up(&self) -> bool {
        self.sessions.values().any(|state| {
            matches!(state, SessionState::Bgp { peer, .. }
                if peer.is_established()
                    && peer.config().mp_families.iter().any(|f| f.is_bgp_ls()))
        })
    }

    /// A hash over the Established BGP-LS session set - one
    /// FNV-1a fold per session handle. The daemon's BGP-LS driver
    /// watches it to re-dump the full projection when the set
    /// changes: the first session coming up, a drop, or a
    /// re-establishment all need the whole topology re-sent, not
    /// only the deltas since the last diff (a fresh session has no
    /// prior state on the wire to delta against - same reason an
    /// AFI/SAFI's Loc-RIB is dumped on session establishment).
    pub fn bgpls_session_set_hash(&self) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325; // FNV-1a 64-bit offset basis
        for (&handle, state) in &self.sessions {
            // Skip non-BGP sessions and non-BGP-LS / non-Established
            // ones - an OSPF adjacency or a plain eBGP session churn
            // must not re-dump the BGP-LS topology.
            let SessionState::Bgp { peer, .. } = state else {
                continue;
            };
            if !peer.is_established() || !peer.config().mp_families.iter().any(|f| f.is_bgp_ls()) {
                continue;
            }
            for b in handle.to_be_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
        }
        h
    }

    /// Surface one received Grace-LSA as an [`OspfGraceEvent`] (the RFC 3623
    /// section 3.1 / RFC 5187 section 2 helper trigger, drained through
    /// [`Self::drain_ospf_grace_events`]). Deduplicated by sequence number per
    /// (area, advertising router): the restarting router retransmits its
    /// Grace-LSAs until acknowledged, and the helper decision must run once per
    /// instance, not per copy. A MaxAge instance maps to `purged = true` - the
    /// section 3.2 (1) successful-exit signal.
    fn on_ospf_grace_lsa(&mut self, area_id: u32, lsa: &Lsa) {
        use lr_ospf::lsa::grace::{GraceLsaBody, GraceReason};
        let adv = lsa.header.advertising_router;
        let key = (area_id, adv);
        // RFC 2328 section 13 instance identity: same sequence AND age AND
        // checksum AND length = the same instance (a retransmission);
        // anything else is a new instance worth an event. Sequence
        // alone is not enough: a flush (MaxAge, empty body) and a
        // fresh announcement can share a sequence number at second
        // boundaries of the wallclock-derived lineage and are
        // different LSAs.
        let instance = (
            lsa.header.ls_sequence_number,
            lsa.header.ls_age,
            lsa.header.ls_checksum,
            lsa.header.length,
        );
        if self.ospf_grace_seen.get(&key) == Some(&instance) {
            return;
        }
        // The signed sequence comparison of RFC 2328 section 12.1.2 guards
        // against going backwards to an older instance; equal-seq
        // different-content instances still pass (they are distinct).
        let seen_seq = self.ospf_grace_seen.get(&key).map(|(s, ..)| *s);
        let is_older = match seen_seq {
            Some(prev) => (lsa.header.ls_sequence_number as i32) < (prev as i32),
            None => false,
        };
        if is_older {
            return;
        }
        self.ospf_grace_seen.insert(key, instance);
        // RFC 1793 section 2.2: the DoNotAge bit is masked off before the age
        // takes part in the MaxAge test - a grace-LSA whose age carries
        // the bit is a live instance, not a flush.
        let purged = lsa.header.age_seconds() >= lr_ospf::lsdb::MAX_AGE_SECS;
        // A MaxAge flush does not carry a meaningful body (and a
        // restart-completing router may zero it) - period/reason fall
        // back to the last seen instance's values.
        let (period, reason, addr_v4, addr_v6, age) = if purged {
            (
                0,
                GraceReason::Unknown as u8,
                None,
                None,
                lr_ospf::lsdb::MAX_AGE_SECS,
            )
        } else {
            match GraceLsaBody::decode(&lsa.body) {
                Some(body) => (
                    body.grace_period,
                    body.reason as u8,
                    body.ipv4_address,
                    body.ipv6_address,
                    lsa.header.ls_age,
                ),
                None => {
                    self.pending_events.push(RouterEvent::Log(format!(
                        "ospf: malformed grace-LSA from {} (area {}) ignored",
                        lr_core::addr::RouterId::from_u32(adv),
                        area_id
                    )));
                    return;
                }
            }
        };
        self.ospf_grace_events.push(OspfGraceEvent {
            area: area_id,
            advertising_router: adv,
            grace_period_secs: period,
            reason,
            interface_addr_v4: addr_v4,
            interface_addr_v6: addr_v6,
            ls_age_secs: age,
            purged,
        });
    }

    /// Drain the received Grace-LSA events (RFC 3623 section 3.1 /
    /// RFC 5187 section 2) accumulated by OSPF LSA processing - one per
    /// changed instance. Embedders running OSPF graceful-restart
    /// helper (or restarting-router) policy call this from their poll
    /// loop; the events never ride `poll_events()` so an embedder
    /// that delegates general event consumption to a ticker/mirror
    /// thread (the daemon's shape) still receives every grace
    /// instance deterministically.
    pub fn drain_ospf_grace_events(&mut self) -> Vec<OspfGraceEvent> {
        core::mem::take(&mut self.ospf_grace_events)
    }

    /// Push grace events back to the *front* of the pending queue,
    /// keeping their relative order. The FFI embedder shape: a caller
    /// whose drain buffer filled mid-batch requeues the remainder so
    /// no event is lost (drain + serialize + requeue is one logical
    /// drain, the same contract
    /// [`requeue_events`](Self::requeue_events) gives the general
    /// event poll).
    pub fn requeue_ospf_grace_events(&mut self, mut events: Vec<OspfGraceEvent>) {
        if events.is_empty() {
            return;
        }
        events.append(&mut self.ospf_grace_events);
        self.ospf_grace_events = events;
    }

    /// Push the current DR/BDR election result (RFC 2328 section 9.4) for the
    /// segment a session's interface attaches to. The embedder (the
    /// daemon or an OSPF-speaking embedder) runs the election over the
    /// bidirectional neighbors - [`lr_ospf::interface::elect`] is the
    /// reference algorithm - and reports the elected routers here as
    /// their IP interface addresses (section A.3.2 wire identity).
    ///
    /// When the result changes, this re-runs the section 10.4 adjacency
    /// decision for the session's neighbor (section 9.4 step 7 - the AdjOK?
    /// event): a bidirectional neighbor that now qualifies advances to
    /// ExStart (the initial DBD is queued), and one that no longer
    /// qualifies drops back to 2-Way with its exchange state reset.
    ///
    /// Returns whether the DR/BDR pair changed. Unknown handles and
    /// non-OSPF sessions return `Err`.
    pub fn set_ospf_dr_state(
        &mut self,
        h: SessionHandle,
        dr: u32,
        bdr: u32,
    ) -> Result<bool, String> {
        let mut outbound: Vec<u8> = Vec::new();
        let mut captured_actions: Vec<lr_core::fsm::Action> = Vec::new();
        {
            let state = self
                .sessions
                .get_mut(&h.0)
                .ok_or_else(|| format!("no session {}", h.0))?;
            let SessionState::Ospf { runtime, conn, .. } = state else {
                return Err(format!("session {} is not an OSPF session", h.0));
            };
            if runtime.dr == dr && runtime.bdr == bdr {
                return Ok(false);
            }
            runtime.dr = dr;
            runtime.bdr = bdr;
            // section 9.4 step 7 / section 10.3: the AdjOK? event re-examines
            // the adjacency eligibility of the neighbor. Capture the FSM
            // actions - the transition into / out of ExStart surfaces to the
            // embedder the same way the Hello-driven transitions do (handled in
            // `feed_input`'s OSPF dispatch path).
            let was = runtime.neighbor.state;
            if was == NeighborState::TwoWay && runtime.adjacency_viable() {
                captured_actions.extend(
                    runtime
                        .neighbor
                        .step(NeighborEvent::AdjOk { proceed: true }),
                );
            } else if was >= NeighborState::ExStart && !runtime.adjacency_viable() {
                captured_actions.extend(
                    runtime
                        .neighbor
                        .step(NeighborEvent::AdjOk { proceed: false }),
                );
                // BIRD's INM_ADJOK demotion resets the exchange lists so
                // a later re-adjacency starts a fresh DBD negotiation.
                // Rebuild with the session's protocol version,
                // RxmtInterval and Options: a v2-constructed driver on a
                // v3 session would page with the wrong overhead, and
                // dropping either knob would silently restore the
                // default (the interval, or the area-derived DD
                // E-bit).
                let version = if runtime.protocol == Protocol::Ospfv3 {
                    lr_ospf::packet::OspfVersion::V3
                } else {
                    lr_ospf::packet::OspfVersion::V2
                };
                let rxmt_interval_ms = runtime.exchange.rxmt_interval_ms();
                let options = runtime.exchange.options();
                runtime.exchange = lr_ospf::exchange::DbExchange::with_version(
                    runtime.router_id,
                    runtime.area_id,
                    runtime.iface_mtu,
                    version,
                )
                .with_rxmt_interval(rxmt_interval_ms)
                .with_options(options);
            }
            // Entering ExStart emits the initial DBD (section 10.3), exactly
            // like the Hello path.
            if runtime.neighbor.state == NeighborState::ExStart && !runtime.exchange.started() {
                let seq = self.now_ms as u32 ^ runtime.router_id | 1;
                let pkt = runtime.exchange.initial_db_desc(seq, self.now_ms);
                if let Ok(bytes) = runtime.codec.encode_vec(&pkt) {
                    outbound.extend_from_slice(&bytes);
                }
            }
            if !outbound.is_empty() {
                Self::finalize_ospf_v2_egress(runtime.protocol, &mut outbound);
                conn.put_output(&outbound);
            }
        }
        // Translate the FSM actions into the router-level event
        // channel - the FSM stamps `Event::PeerStateChange` with
        // `session: 0` because it has no session handle of its own;
        // substitute the live session handle here.
        for action in captured_actions {
            if let lr_core::fsm::Action::EmitEvent(ev) = action {
                match ev {
                    lr_core::event::Event::PeerStateChange { peer_state, .. } => {
                        self.pending_events.push(RouterEvent::PeerStateChange {
                            session: h,
                            state: peer_state,
                        });
                    }
                    lr_core::event::Event::Log(msg) => {
                        self.pending_events.push(RouterEvent::Log(msg));
                    }
                    _ => {}
                }
            }
        }
        Ok(true)
    }

    // ------------------------------------------------------------------
    // Virtual links (RFC 2328 section 15)
    // ------------------------------------------------------------------

    /// The Router-LSA body flags (RFC 2328 section A.4.2 V/E/B bits) this
    /// router should advertise for `area`, derived from its current
    /// state:
    ///
    /// * `E` (ASBR) - any AS-external redistribution intent exists
    ///   ([`Self::ospf_redistribute`] recorded one and no withdraw
    ///   removed it since). Peers key RFC 2328 section 16.4 external-route
    ///   eligibility on this bit; without it a type-5 LSA sits in
    ///   every neighbour's LSDB but computes to nothing (BIRD and FRR
    ///   behaviour, caught live by `tests/interop/redistribute_bird.sh`).
    ///   A stub area never carries the bit: it refuses type-5 flooding
    ///   (RFC 2328 section 3.6), so an ASBR claim there is the phantom-ASBR
    ///   shape - FRR clears `ROUTER_LSA_EXTERNAL` for stub areas the
    ///   same way (`ospf_lsa.c`). An NSSA keeps it (RFC 3101 section 2.5: an
    ///   NSSA ASBR announces itself with the E-bit).
    /// * `B` (ABR) - the router is attached to more than one area
    ///   (section 12.4.1 / BIRD `oa_arearange` posture).
    /// * `V` - the router is an endpoint of a virtual link whose
    ///   transit area is `area` (section 15: the V-bit rides the transit
    ///   area's Router-LSA).
    ///
    /// The daemon re-originate path consults this on every
    /// Router-LSA; embedders doing their own origination should too.
    pub fn ospf_router_lsa_flags(&self, area: u32) -> lr_ospf::origination::RouterLsaFlags {
        let v2_areas = self
            .ospf_areas
            .values()
            .filter(|a| a.protocol == Protocol::Ospfv2)
            .count();
        // RFC 2328 section 3.6: a stub area carries no AS-external routing,
        // so the Router-LSA E-bit it carries is clear even while the
        // router redistributes into other attached areas.
        let stub = self.ospf_areas.get(&area).is_some_and(|a| a.kind.is_stub());
        lr_ospf::origination::RouterLsaFlags {
            virtual_link: self.ospf_vlinks.keys().any(|&(ta, _)| ta == area),
            asbr: !self.ospf_externals.is_empty() && !stub,
            border: v2_areas > 1,
        }
    }

    /// True while at least one AS-external redistribution intent is
    /// recorded (the `E`-bit condition of
    /// [`Self::ospf_router_lsa_flags`]) - lets the daemon notice the
    /// ASBR status flip and re-originate its Router-LSAs immediately.
    pub fn ospf_is_asbr(&self) -> bool {
        !self.ospf_externals.is_empty() || !self.ospf_v3_externals.is_empty()
    }

    /// Configure a virtual link to the area border router `endpoint`,
    /// riding through `transit_area` (RFC 2328 section 15). Both endpoints must
    /// configure each other; the link is up as soon as this router's
    /// transit-area SPF reaches the endpoint. While up it materializes a
    /// backbone (area 0) adjacency - see
    /// [`Self::ospf_virtual_link_session`] for the transport handle.
    ///
    /// Refused (`false`) when OSPF is not active, the transit area is not
    /// attached, runs OSPFv3 or is a stub/NSSA area (section 15: virtual links
    /// cannot cross stub areas; RFC 3101 section 2.1 extends this to NSSAs),
    /// the endpoint is this router itself, or the link already exists.
    ///
    /// Router-LSA origination stays with the embedder: the endpoints
    /// advertise the link as a type-4 link in their backbone router-LSAs
    /// (metric = transit-area path cost) and set the V-bit in their
    /// transit-area router-LSAs, exactly as on the wire.
    pub fn ospf_add_virtual_link(&mut self, transit_area: u32, endpoint: u32) -> bool {
        let Some(router_id) = self.ospf_router_id else {
            return false;
        };
        if endpoint == router_id {
            return false;
        }
        if self.ospf_vlinks.contains_key(&(transit_area, endpoint)) {
            return false;
        }
        match self.ospf_areas.get(&transit_area) {
            Some(area) if area.protocol == Protocol::Ospfv2 && !area.kind.is_stubby() => {}
            _ => return false,
        }
        self.ospf_vlinks
            .insert((transit_area, endpoint), OspfVirtualLink { session: None });
        if self.ospf_eval_virtual_links() {
            let delta = self.ospf_on_lsdb_change();
            self.apply_runtime_delta(delta);
        }
        true
    }

    /// Remove a configured virtual link, tearing down its backbone
    /// adjacency (and the routes it justified) when it was up. Returns
    /// whether the link existed.
    pub fn ospf_remove_virtual_link(&mut self, transit_area: u32, endpoint: u32) -> bool {
        let Some(vlink) = self.ospf_vlinks.remove(&(transit_area, endpoint)) else {
            return false;
        };
        if let Some(h) = vlink.session {
            if self.sessions.contains_key(&h.0) {
                let _ = self.remove_session(h);
            }
        }
        true
    }

    /// Whether the virtual link through `transit_area` to `endpoint` is
    /// currently up (RFC 2328 section 15: the endpoint is intra-area reachable
    /// through the transit area).
    pub fn ospf_virtual_link_up(&self, transit_area: u32, endpoint: u32) -> bool {
        self.ospf_vlinks
            .get(&(transit_area, endpoint))
            .is_some_and(|v| v.session.is_some())
    }

    /// The backbone session handle of an up virtual link - the embedder
    /// wires its transport: drain it with
    /// [`RouterInstance::drain_output`] and deliver the bytes to the
    /// peer endpoint's virtual session (tunnelled through the transit
    /// area), feeding what returns the same way. `None` while the link
    /// is down.
    pub fn ospf_virtual_link_session(
        &self,
        transit_area: u32,
        endpoint: u32,
    ) -> Option<SessionHandle> {
        self.ospf_vlinks
            .get(&(transit_area, endpoint))
            .and_then(|v| v.session)
    }

    /// Re-evaluate every configured virtual link (RFC 2328 section 15): a link
    /// is up when this router's SPF over the transit area's LSDB reaches
    /// the endpoint. Coming up materializes a backbone (area 0) session -
    /// restoring border-router status for a router without a physical
    /// backbone attachment; going down tears that session down again
    /// (flushing whatever it justified). Returns whether any session
    /// churned; callers follow up with [`Self::ospf_on_lsdb_change`].
    fn ospf_eval_virtual_links(&mut self) -> bool {
        let Some(router_id) = self.ospf_router_id else {
            return false;
        };
        let mut changed = false;
        let keys: Vec<(u32, u32)> = self.ospf_vlinks.keys().copied().collect();
        for key in keys {
            let up = self
                .ospf_areas
                .get(&key.0)
                .filter(|area| area.protocol == Protocol::Ospfv2)
                .is_some_and(|area| {
                    let transit_spf = spf::run_spf(&area.lsdb, router_id);
                    transit_spf
                        .vertices
                        .contains_key(&spf::VertexId::Router(key.1))
                });
            // A session the embedder removed behind our back counts as
            // down so the link is re-materialized on the next pass.
            let current = self
                .ospf_vlinks
                .get(&key)
                .and_then(|v| v.session)
                .filter(|h| self.sessions.contains_key(&h.0));
            if let Some(v) = self.ospf_vlinks.get_mut(&key) {
                v.session = current;
            }
            match (up, current) {
                (true, None) => {
                    // Materialize the backbone adjacency. The session is
                    // registered before any re-entrant evaluation so the
                    // link cannot be brought up twice. The handle comes
                    // from the one allocator that carries the identifier
                    // budgets.
                    let handle = self.alloc_handle();
                    self.ospf_areas.entry(0).or_insert(OspfAreaState {
                        lsdb: Lsdb::new(),
                        protocol: Protocol::Ospfv2,
                        kind: OspfAreaType::Normal,
                        topology_version: 0,
                    });
                    // Virtual links are point-to-point by definition
                    // (RFC 2328 section 10.4) - no DR relationship applies.
                    // They use the OSPF default RxmtInterval (5 s,
                    // [`lr_ospf::exchange::RXMT_INTERVAL_MS`]) since the
                    // virtual-link session is constructed without an
                    // OspfIfSpec - the operator's per-interface
                    // retransmit interval does not propagate to virtual
                    // links (matches FRR `area virtual-link ...` not
                    // inheriting `ip ospf retransmit-interval`).
                    let runtime = OspfRuntime::new(
                        router_id,
                        0,
                        false,
                        1500,
                        crate::session::OspfNetworkType::PointToPoint,
                        None,
                        None,
                        lr_ospf::exchange::RXMT_INTERVAL_MS,
                        // Virtual links ride the backbone (RFC 2328
                        // section 15) - never a stub area.
                        OspfAreaType::Normal,
                        // Virtual links are an OSPFv2 surface here -
                        // no Instance ID to carry.
                        0,
                    );
                    self.sessions.insert(
                        handle.0,
                        SessionState::Ospf {
                            runtime,
                            conn: MemoryConn::new(),
                            stats: SessionStats::default(),
                        },
                    );
                    if let Some(v) = self.ospf_vlinks.get_mut(&key) {
                        v.session = Some(handle);
                    }
                    changed = true;
                }
                (false, Some(h)) => {
                    // Tear the adjacency down; `remove_session` runs the
                    // full pipeline (flushing summaries that lost their
                    // justification).
                    if let Some(v) = self.ospf_vlinks.get_mut(&key) {
                        v.session = None;
                    }
                    let _ = self.remove_session(h);
                    changed = true;
                }
                _ => {}
            }
        }
        if changed {
            // A freshly attached virtual backbone must catch up on the
            // self-originated type-5 set, like any newly attached area.
            self.ospf_sync_externals();
        }
        changed
    }
}

#[cfg(test)]
mod collision_tests;
#[cfg(test)]
mod tests;
