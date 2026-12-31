//! The LDP engine: discovery + sessions + label bindings in one unit.
//!
//! [`LdpEngine`] is the embedder-facing glue, engine-shaped like
//! `lr-bfd`'s session: the library performs no I/O, the embedder moves
//! bytes and owns the sockets.
//!
//! ## Flow
//!
//! 1. Construct the engine with the local transport address and label
//!    space. The embedder listens on TCP (passive role) and a UDP
//!    socket.
//! 2. Feed received UDP datagrams to [`feed_udp`](LdpEngine::feed_udp)
//!    and drive [`tick`](LdpEngine::tick). Hellos build adjacencies;
//!    when an adjacency exists without a session the section 2.5.2 role
//!    decision runs: the active side gets an
//!    [`EngineEvent::EstablishTransport`] and must call
//!    [`on_connected`](LdpEngine::on_connected) once its TCP connect
//!    succeeds; the passive side calls
//!    [`on_accepted`](LdpEngine::on_accepted) for each accepted
//!    connection.
//! 3. Feed TCP stream bytes to [`feed_tcp`](LdpEngine::feed_tcp). The
//!    engine buffers per connection, frames PDUs, drives the section 2.5.4
//!    session FSM and answers label-message bookkeeping (learning
//!    mappings into the LIB, replying Release to Withdraw, answering
//!    Label Requests from the advertised half).
//! 4. Drain [`take_events`](LdpEngine::take_events),
//!    [`drain_udp`](LdpEngine::drain_udp) and
//!    [`drain_tcp_all`](LdpEngine::drain_tcp_all) after every call and
//!    transmit what comes out.

use crate::discovery::{
    DiscoveryEvent, DiscoveryKind, HelloAdjacency, LdpDiscovery, LdpDiscoveryConfig, OutgoingHello,
};
use crate::mapping::{FecKey, LabelMappingStore};
use crate::message::{
    LabelMappingMsg, LabelReleaseMsg, LabelWithdrawMsg, LdpCodec, LdpMessage, LdpPdu,
    NotificationMsg, RawMessage,
};
use crate::pdu::{AdvertisementMode, LdpId, MessageType, LDP_VERSION};
use crate::session::{
    role_for, SessionConfig, SessionDownReason, SessionEvent, SessionRole, SessionState,
};
use crate::tlv::{AddressList, GenericLabel, Status, StatusCode, TransportPreference};
use crate::transit::PeerBinding;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use lr_core::addr::{IpAddr, Prefix};
use lr_core::buf::{ReadBuf, WriteBuf};
use lr_core::codec::{Decoder, Encoder};
use lr_core::time::{Duration, Instant};

/// The section 2.5.3 establishment window: a session that never completes its
/// Init/KeepAlive handshake - an Init sent to a silent peer, a lost
/// KeepAlive on the passive side, an accepted connection whose peer
/// never speaks - holds the TCP transport and its buffers forever.
/// Tear such a session down after this long; the peer gets an explicit
/// Shutdown instead of silence, and the next Hello re-runs the section 2.5.2
/// role decision (natural reconnect). FRR's ldpd uses the same 15 s
/// window; RFC 5036 leaves establishment timing to the implementation.
const ESTABLISHMENT_TIMEOUT: Duration = Duration(15_000);

/// The event-log reason for a section 3.5.3 PVLim verdict: appending the local
/// LSR Id onto a Path Vector already at the configured limit would
/// exceed it, so the FEC is treated as looped.
const PV_LIMIT_REASON: &str = "the path vector would exceed the configured maximum (PVLim)";

/// Why a transit mapping can or cannot be propagated upstream, and
/// with which attributes (section 3.4.4.1 / section 3.5.3 / section A.2.8).
#[derive(Debug, Clone, PartialEq, Eq)]
enum TransitAttributes {
    /// Attach these TLVs to the outgoing Label Mapping (either may be
    /// absent - no Hop Count in the binding, or no Loop Detection on
    /// the session).
    Attach {
        hop_count: Option<crate::tlv::HopCount>,
        path_vector: Option<crate::tlv::PathVector>,
    },
    /// The hop count is already at the wire maximum and cannot be
    /// incremented - section A.1.1.2.3: the LSR MUST NOT advertise the FEC
    /// with a hop count over the maximum, so the mapping is not
    /// propagated (silently - no loop verdict).
    HopCountCeiling,
    /// Appending our own LSR Id would exceed the configured Path
    /// Vector limit - section 3.5.3 PVLim: "If the Loop Detection procedures
    /// would require the LSR to send a Path Vector that exceeds this
    /// limit, the LSR will behave as if a loop had been detected for
    /// the FEC in question."
    LoopDetected,
}

/// Engine configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdpEngineConfig {
    /// The local label space (platform-wide spaces use label space 0).
    pub local_id: LdpId,
    /// The IPv4 transport address advertised in IPv4 Hellos and used
    /// for the section 2.5.2 role decision on IPv4 adjacencies.
    pub transport_addr: IpAddr,
    /// The IPv6 transport address advertised in IPv6 Hellos (RFC
    /// 7552). `None` = single-stack IPv4 speaker.
    pub transport_addr_v6: Option<IpAddr>,
    /// The section 6.1.1 transport-connection preference for dual-stack
    /// peers (the RFC default is LDPoIPv6).
    pub prefer_ipv6: bool,
    /// Proposed KeepAlive Time in seconds (section 3.5.3).
    pub keepalive_time: u16,
    /// Proposed Max PDU Length.
    pub max_pdu_len: u16,
    /// Proposed advertisement discipline.
    pub advertisement: AdvertisementMode,
    /// Targeted-discovery peers (extended discovery).
    pub targeted_peers: Vec<IpAddr>,
    /// Whether targeted Hellos from others are accepted.
    pub accept_targeted: bool,
    /// Local interface addresses advertised in the Address message.
    pub interface_addresses: Vec<IpAddr>,
    /// Proposed Link Hello hold time.
    pub link_hello_hold: u16,
    /// Proposed Targeted Hello hold time.
    pub targeted_hello_hold: u16,
    /// RFC 5036 section 2.8: Loop Detection is a configurable option. When
    /// on, the Init proposes the D bit with `path_vector_limit` as
    /// PVLim, and received Label Mapping / Label Request attributes
    /// are checked per section 3.4.4.1 / A.2.6 (the local configuration
    /// governs enforcement - the D bit is not negotiated).
    pub loop_detection: bool,
    /// RFC 5036 section 2.8: the configured maximum Hop Count. A received
    /// Hop Count TLV above it behaves like a loop (0 = unknown, never
    /// enforced). Only meaningful with `loop_detection` on.
    pub hop_count_limit: u8,
    /// RFC 5036 section 2.8: the maximum allowable Path Vector length. A
    /// received Path Vector at or above its own LSR Id or exceeding
    /// this length behaves like a loop. Only meaningful with
    /// `loop_detection` on.
    pub path_vector_limit: u8,
    /// Transit-LSR label allocation (RFC 5036 section 3.5.7.1.1, independent
    /// control): when on, the engine allocates one local label per FEC
    /// learned from peers, re-advertises it upstream to every
    /// operational peer, and surfaces the resulting swap state as
    /// [`EngineEvent::TransitSwapChanged`] / [`EngineEvent::TransitSwapRemoved`]
    /// so the embedder can mirror the transit LSP into a dataplane.
    /// FECs the embedder already advertises (local bindings) are
    /// egress FECs and never transit-allocated.
    pub transit_allocation: bool,
    /// Lower bound of the transit label range (section 3.5.7.1.1 platform
    /// label space). RFC 3032 section 1.2: 16..=1048575.
    pub label_min: u32,
    /// Upper bound of the transit label range.
    pub label_max: u32,
    /// Label values already promised to embedder-configured bindings;
    /// the transit allocator never hands them out.
    pub reserved_labels: Vec<u32>,
    /// RFC 3478 graceful restart. When on, the Initialization message
    /// carries the FT Session TLV (section 2) and a peer's bindings are
    /// retained across an unexpected session failure (section 3.3) instead of
    /// being purged: they are marked stale, kept for the lesser of the
    /// peer's advertised FT Reconnect Timeout and
    /// [`Self::gr_neighbor_liveness_ms`], and either refreshed (the
    /// peer came back within the window and preserved its forwarding
    /// state) or deleted (window expired, or the peer came back with a
    /// zero Recovery Time).
    pub graceful_restart: bool,
    /// Advertised FT Reconnect Timeout in milliseconds (section 2): how long
    /// a peer should keep the forwarding state for OUR LSPs when the
    /// session with us fails. 0 = don't bother waiting (we still
    /// support the section 3.3 procedures for them).
    pub gr_reconnect_ms: u32,
    /// Advertised Recovery Time in milliseconds (section 2). 0 = honest
    /// default: this speaker does not preserve MPLS forwarding state
    /// across its own restart (the daemon deletes the kernel mirror on
    /// shutdown), so peers delete their stale bindings for us on
    /// reconnection and relearn from our re-advertisements.
    pub gr_recovery_ms: u32,
    /// Local Neighbor Liveness Timer in milliseconds (section 3.3): the cap
    /// on how long stale bindings of a failed peer are kept, no matter
    /// what the peer advertised.
    pub gr_neighbor_liveness_ms: u64,
    /// Local Maximum Recovery Time in milliseconds (section 3.3): the cap on
    /// the recovery window of a reconnected peer.
    pub gr_max_recovery_ms: u64,
}

impl LdpEngineConfig {
    /// A config with the RFC defaults for tests and simple embedders.
    pub fn new(local_id: LdpId, transport_addr: IpAddr) -> Self {
        Self {
            local_id,
            transport_addr,
            transport_addr_v6: None,
            prefer_ipv6: true,
            keepalive_time: crate::pdu::DEFAULT_KEEPALIVE_TIME,
            max_pdu_len: crate::pdu::DEFAULT_MAX_PDU_LEN,
            advertisement: AdvertisementMode::DownstreamUnsolicited,
            targeted_peers: Vec::new(),
            accept_targeted: false,
            interface_addresses: Vec::new(),
            link_hello_hold: crate::pdu::DEFAULT_LINK_HELLO_HOLD,
            targeted_hello_hold: crate::pdu::DEFAULT_TARGETED_HELLO_HOLD,
            loop_detection: false,
            hop_count_limit: 32,
            path_vector_limit: 32,
            transit_allocation: false,
            label_min: 16,
            label_max: 1_048_575,
            reserved_labels: Vec::new(),
            graceful_restart: false,
            gr_reconnect_ms: 15_000,
            gr_recovery_ms: 0,
            gr_neighbor_liveness_ms: 15_000,
            gr_max_recovery_ms: 120_000,
        }
    }
}

/// Events the engine surfaces to the embedder.
///
/// `#[non_exhaustive]` allows new event variants (e.g.
/// `AddressWithdrawn`, `LabelAbortReceived`) to land on `main`
/// between releases without forcing every `match EngineEvent { ... }`
/// site to grow a new arm at every minor.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EngineEvent {
    AdjacencyUp(HelloAdjacency),
    AdjacencyDown {
        peer_id: LdpId,
        kind: DiscoveryKind,
        source: IpAddr,
    },
    TargetedHelloRequested {
        source: IpAddr,
        peer_id: LdpId,
    },
    /// A Hello was discarded (RFC 7552 section 6.1.1 checks) - for logging.
    HelloDiscarded {
        peer_id: LdpId,
        source: IpAddr,
        reason: &'static str,
    },
    /// RFC 5036 section 2.8: a received Label Mapping or Label Request
    /// triggered the section 3.4.4.1/A.2.6 loop check (Hop Count over the
    /// limit, or a Path Vector containing our LSR Id / over the
    /// limit). The offending message was dropped and Loop Detected
    /// was signaled to the source; a looping mapping is not installed
    /// (and an existing one for the FEC is released).
    LoopDetected {
        peer_id: LdpId,
        prefix: Prefix,
        reason: &'static str,
    },
    /// Open a TCP connection to the peer's transport address (port per
    /// the deployment; 646 per RFC 5036 section 3.10.1). Call `on_connected`
    /// when established.
    EstablishTransport {
        peer_id: LdpId,
        transport_addr: IpAddr,
    },
    /// RFC 5036 section 2.5.3: the peer rejected the Initialization message
    /// (a fatal Notification arrived while the session was OPENSENT),
    /// so the next transport-establishment attempt for this peer is
    /// held back `retry_ms` - 15 s after the first NAK, doubling up to
    /// the 2-minute maximum. No action is owed: the engine re-runs the
    /// section 2.5.2 decision itself once the backoff expires (the Hello
    /// cadence drives it), and the event exists so the embedder can
    /// surface why a peer with a live adjacency is not being dialled.
    EstablishmentBackoff {
        peer_id: LdpId,
        retry_ms: u64,
    },
    /// An accepted connection was refused before session
    /// establishment: its Initialization came from a peer whose
    /// section 2.5.2 transport-address comparison assigns the active role
    /// to this LSR, so the peer dialled out of turn. The connection
    /// closes via the accompanying [`EngineEvent::CloseConnection`];
    /// the next establishment pass dials the peer as the address
    /// comparison assigns. For logging - the embedder otherwise sees
    /// a connection accepted and then closed with no diagnosis.
    ConnectionRejected {
        peer_id: LdpId,
        conn: u64,
        reason: &'static str,
    },
    SessionUp {
        peer_id: LdpId,
        conn: u64,
        params: crate::session::NegotiatedParams,
    },
    SessionDown {
        peer_id: LdpId,
        reason: SessionDownReason,
        /// RFC 3478 section 3.3: the bindings learned from this peer were
        /// retained (marked stale) because the failure was unexpected
        /// and the peer advertised graceful restart. The embedder must
        /// keep the dataplane state for this peer's LSPs; they are
        /// either refreshed when the session recovers or withdrawn via
        /// a later `MappingWithdrawn` when the stale window expires.
        graceful: bool,
    },
    /// The embedder must close this connection.
    CloseConnection(u64),
    /// A label binding was learned from a peer.
    MappingLearned {
        peer_id: LdpId,
        prefix: Prefix,
        label: GenericLabel,
    },
    /// A peer withdrew bindings.
    MappingWithdrawn {
        peer_id: LdpId,
        prefixes: Vec<Prefix>,
    },
    /// A peer released one of our advertised bindings.
    MappingReleased {
        peer_id: LdpId,
        prefix: Prefix,
    },
    AddressReceived {
        peer_id: LdpId,
        addresses: AddressList,
    },
    NotificationReceived {
        peer_id: LdpId,
        status: Status,
    },
    /// A message the engine passes through for logging (U=1 unknowns).
    UnknownMessage {
        peer_id: LdpId,
        message: RawMessage,
    },
    /// A queued outbound message was dropped because its encoded form
    /// cannot fit any conforming PDU: it is longer than the session's
    /// negotiated Max PDU Length allows a PDU to be, and LDP defines
    /// no message fragmentation (RFC 5036 section 3.5.3 - a PDU longer than
    /// the negotiated maximum is a fatal error at the receiver, so
    /// emitting one would trade a single undeliverable message for
    /// the whole session). `conn` names the connection the message
    /// was bound for, the same key [`EngineEvent::CloseConnection`]
    /// carries; the embedder logs the drop and investigates the
    /// producer that built an oversized message (an Address list or
    /// a Label Mapping with a long Path Vector against a small
    /// negotiated cap).
    MessageDiscarded {
        conn: u64,
        message_type: u16,
        len: usize,
        max_pdu_len: u16,
    },
    /// RFC 5036 section 3.5.6: the peer withdrew previously advertised
    /// interface addresses. The engine keeps no per-peer address
    /// database (the section 3.5.6 receiver-side state is the embedder's
    /// responsibility - see `EngineEvent::AddressReceived` for the
    /// symmetric advertise path), so the event surfaces the withdraw
    /// verbatim and the embedder updates its own address table. The
    /// `addresses` list is the wire `Address List TLV` value as
    /// decoded by the session layer.
    AddressWithdrawn {
        peer_id: LdpId,
        addresses: AddressList,
    },
    /// RFC 5036 section 3.5.9: the peer aborted an outstanding Label
    /// Request. The engine does not yet track its own outstanding
    /// Label Requests (the section 3.5.9 receiver-side rules - cancel the
    /// matching outgoing Label Request; if a Label Mapping was
    /// already received for the aborted FEC, send a Label Release -
    /// are the embedder's job) so the event surfaces the abort with
    /// the wire's `message_id`, the original Label Request's
    /// `request_message_id` and the prefixes the abort targets, so
    /// the embedder can match it against its outstanding-request
    /// table. A FEC the engine does not recognise is still surfaced
    /// -- the embedder may track requests the engine never saw
    /// announced (e.g. ones it issued itself and is waiting on).
    LabelAbortReceived {
        peer_id: LdpId,
        message_id: u32,
        request_message_id: crate::tlv::LabelRequestMessageId,
        prefixes: alloc::vec::Vec<Prefix>,
    },
    /// Transit allocation (section 3.5.7.1.1): the engine allocated (or
    /// refreshed) the local label for a FEC learned from peers and
    /// re-advertised it upstream. `in_label` is the locally allocated
    /// label, `next_hop` the current next hop's transport address and
    /// `out_label` that peer's advertised label. The embedder mirrors
    /// the swap into the dataplane when one is attached.
    TransitSwapChanged {
        prefix: Prefix,
        in_label: GenericLabel,
        next_hop: IpAddr,
        out_label: GenericLabel,
    },
    /// Transit allocation: the last peer advertising the FEC went
    /// away - the upstream advertisement was withdrawn (Label
    /// Withdraw sent) and the local label released. The embedder must
    /// remove the swap (and any ingress state for the FEC).
    TransitSwapRemoved {
        prefix: Prefix,
        in_label: GenericLabel,
    },
    /// Transit allocation: the configured label range could not serve
    /// a new transit FEC; the binding was kept but no LSP is set up
    /// for it.
    TransitLabelExhausted {
        prefix: Prefix,
    },
}

/// Per-FEC transit state: the downstream bindings as received from
/// every peer plus the selected next hop.
///
/// Next-hop selection without an IGP view: the **first** peer that
/// advertised the FEC wins - bindings propagate outward from the
/// egress, so the first binding a transit LSR sees is causally the one
/// closest to the egress along the live LSP (an upstream
/// re-advertisement always arrives later).
///
/// When that peer's binding goes away, the fallback considers only
/// **non-reflected** bindings: peers whose mapping arrived before the
/// local label was allocated. A binding that arrived *after* our own
/// allocation is a reflection of our own advertisement (we taught it
/// to that peer and it echoed its allocation back) - falling back to
/// it would point the LSP upstream and loop the mapping exchange. If
/// no non-reflected binding remains, the transit LSP is torn down
/// (label released, upstream withdrawn, reflected bindings released).
#[derive(Debug, Default)]
struct TransitFec {
    bindings: BTreeMap<LdpId, PeerBinding>,
    nh: Option<LdpId>,
    /// Engine receive sequence at which the local label was allocated.
    allocated_seq: Option<u64>,
}

/// RFC 3478 section 3.3: bindings retained for a peer whose session failed
/// unexpectedly. The FECs remain in the LIB (and in the transit state)
/// so the dataplane keeps forwarding; this entry only carries the
/// bookkeeping: which FECs are stale and when to give up waiting.
#[derive(Debug)]
struct GrStaleState {
    fecs: BTreeSet<FecKey>,
    deadline: Instant,
}

/// RFC 3478 section 3.3: a recovered session whose peer preserved its
/// forwarding state. Stale FECs are un-marked as their mappings
/// re-arrive; the leftovers are deleted at the deadline.
#[derive(Debug)]
struct GrRecoveryState {
    fecs: BTreeSet<FecKey>,
    deadline: Instant,
}

/// A session plus the connection it rides on, with the RFC 7552
/// context needed for per-family behavior: which address family the
/// transport rides on and whether the peer advertised the Dual-Stack
/// capability (a peer without it is a legacy single-stack LSR per
/// section 7 - IPv6 bindings must not be sent to it).
struct LdpSessionState {
    session: crate::session::LdpSession,
    conn: u64,
    /// The session's transport rides on IPv6 (else IPv4).
    af_v6: bool,
    /// The peer advertised the RFC 7552 section 6.1.1 Dual-Stack capability
    /// in its Hellos.
    peer_dual_stack: bool,
    /// When the session was registered (the Init arrived, or the
    /// active connection came up). Anchors the section 2.5.3 establishment
    /// window: a session still pre-Operational after
    /// [`ESTABLISHMENT_TIMEOUT`] is torn down instead of holding the
    /// transport forever.
    since: Instant,
}

/// One LDP speaker engine.
pub struct LdpEngine {
    cfg: LdpEngineConfig,
    discovery: LdpDiscovery,
    sessions: BTreeMap<LdpId, LdpSessionState>,
    /// Passive-role connections that have not decoded their first PDU
    /// yet (the peer is unknown until the Initialization arrives,
    /// section 2.5.3), remembering which address family the accepted socket
    /// rides on (RFC 7552 section 7.1 address-distribution rules).
    awaiting_init: BTreeMap<u64, (crate::session::LdpSession, bool, Option<Instant>)>,
    /// Active-role establishments awaiting a successful connect.
    pending_connect: Vec<LdpId>,
    /// Peers found noncompliant with RFC 7552 section 6.1.1 (both address
    /// families of Hellos, no Dual-Stack capability): no session is
    /// ever established with them, and the verdict is reported once.
    noncompliant_peers: Vec<LdpId>,
    lib: LabelMappingStore,
    /// Transit-LSR downstream state (RFC 5036 section 3.5.7.1.1): FEC -> the
    /// per-peer bindings as received plus the selected next hop. The
    /// engine allocates one local label per FEC with at least one
    /// downstream binding and re-advertises it upstream. Kept even when
    /// `transit_allocation` is off (then always empty - the hooks gate
    /// on the flag).
    transit: BTreeMap<Prefix, TransitFec>,
    /// The transit label allocator (platform-wide independent-control
    /// label space).
    transit_allocator: crate::transit::TransitAllocator,
    /// Per-connection TCP input accumulation.
    in_bufs: BTreeMap<u64, Vec<u8>>,
    /// Per-connection TCP output.
    out_bufs: BTreeMap<u64, Vec<u8>>,
    /// Scratch buffer reused to encode outgoing PDUs (grown on demand).
    enc_scratch: Vec<u8>,
    /// Monotonic receive-order counter for transit bookkeeping (see
    /// `TransitFec`).
    transit_seq: u64,
    /// RFC 3478 section 3.3 stale bindings per peer whose session failed
    /// unexpectedly: the FECs stay in the LIB (and the transit state
    /// stays) until the reconnect window expires or the session
    /// recovers.
    gr_stale: BTreeMap<LdpId, GrStaleState>,
    /// RFC 3478 section 3.3 recovery: the peer's session was re-established
    /// within the reconnect window and it preserved its forwarding
    /// state. The stale FECs are refreshed by the peer's
    /// re-advertisements; whatever is still stale when the recovery
    /// window expires is deleted.
    gr_recovering: BTreeMap<LdpId, GrRecoveryState>,
    /// RFC 5036 section 2.5.3 establishment backoff: peers whose
    /// Initialization message was NAK'd, with the exponential retry
    /// state. The first retry waits no less than 15 seconds and the
    /// delays double up to 2 minutes (the values FRR ldpd's
    /// `nbr_start_idtimer` runs with `INIT_DELAY_TMR` / `MAX_DELAY_TMR`).
    establish_backoff: BTreeMap<LdpId, EstablishBackoff>,
    out_udp: Vec<(IpAddr, Vec<u8>)>,
    events: VecDeque<EngineEvent>,
    codec: LdpCodec,
    next_message_id: u32,
}

/// The section 2.5.3 session-establishment backoff for one peer: how many
/// NAK'd attempts precede this one (the delay doubles per attempt, so
/// the first retry after a NAK waits 15 s, then 30 s, then 60 s, then
/// 120 s for every further attempt) and the instant the next transport
/// establishment attempt may leave.
#[derive(Debug, Clone, Copy)]
struct EstablishBackoff {
    attempts: u32,
    ready: Instant,
}

impl EstablishBackoff {
    /// The section 2.5.3 schedule: 15 s after the first NAK, doubling per
    /// attempt, capped at the 2-minute maximum.
    fn next_delay(attempts: u32) -> u64 {
        match attempts {
            0 => 15,
            1 => 30,
            2 => 60,
            _ => 120,
        }
    }
}

impl LdpEngine {
    pub fn new(cfg: LdpEngineConfig) -> Self {
        let discovery = LdpDiscovery::new(LdpDiscoveryConfig {
            local_id: cfg.local_id,
            transport_addr: cfg.transport_addr,
            transport_addr_v6: cfg.transport_addr_v6,
            prefer_ipv6: cfg.prefer_ipv6,
            link_hello_hold: cfg.link_hello_hold,
            targeted_hello_hold: cfg.targeted_hello_hold,
            targeted_peers: cfg.targeted_peers.clone(),
            accept_targeted: cfg.accept_targeted,
        });
        let transit_allocator = crate::transit::TransitAllocator::new(
            cfg.label_min,
            cfg.label_max,
            &cfg.reserved_labels,
        );
        Self {
            cfg,
            discovery,
            sessions: BTreeMap::new(),
            awaiting_init: BTreeMap::new(),
            pending_connect: Vec::new(),
            noncompliant_peers: Vec::new(),
            lib: LabelMappingStore::new(),
            transit: BTreeMap::new(),
            transit_allocator,
            in_bufs: BTreeMap::new(),
            out_bufs: BTreeMap::new(),
            enc_scratch: Vec::new(),
            transit_seq: 0,
            gr_stale: BTreeMap::new(),
            gr_recovering: BTreeMap::new(),
            establish_backoff: BTreeMap::new(),
            out_udp: Vec::new(),
            events: VecDeque::new(),
            codec: LdpCodec,
            next_message_id: 1,
        }
    }

    pub fn config(&self) -> &LdpEngineConfig {
        &self.cfg
    }

    /// The label information base (read-only view).
    pub fn lib(&self) -> &LabelMappingStore {
        &self.lib
    }

    /// The locally allocated transit label for a FEC, when the engine
    /// allocated one (section 3.5.7.1.1 transit allocation).
    pub fn transit_label_of(&self, prefix: &Prefix) -> Option<GenericLabel> {
        self.transit_allocator.label_of(prefix)
    }

    /// Number of FECs currently holding a transit label.
    pub fn transit_label_count(&self) -> usize {
        self.transit_allocator.allocated_count()
    }

    /// The current transit next hop for a FEC and its advertised
    /// label, when transit state exists for it.
    pub fn transit_next_hop(&self, prefix: &Prefix) -> Option<(LdpId, GenericLabel)> {
        let fec = self.transit.get(prefix)?;
        let nh = fec.nh?;
        Some((nh, fec.bindings.get(&nh)?.label))
    }

    /// The live adjacencies.
    pub fn adjacencies(&self) -> &[HelloAdjacency] {
        self.discovery.adjacencies()
    }

    pub fn session_state(&self, peer: LdpId) -> Option<SessionState> {
        self.sessions.get(&peer).map(|s| s.session.state())
    }

    /// The label advertisement discipline the session with `peer`
    /// negotiated (section 3.5.3 A-bit resolution): Downstream Unsolicited or
    /// Downstream On Demand. An embedder driving the DoD requester
    /// side - the upstream LSR requests label mappings as needed
    /// (section 3.5.7.1.3) - reads this to learn which of its sessions
    /// expect requests instead of arrivals. `None` before the
    /// handshake completes.
    pub fn session_advertisement(&self, peer: LdpId) -> Option<crate::pdu::AdvertisementMode> {
        self.sessions
            .get(&peer)
            .and_then(|st| st.session.negotiated())
            .map(|n| n.advertisement)
    }

    // ------------------------------------------------------------------
    // Input
    // ------------------------------------------------------------------

    /// Feed a received UDP datagram (Hellos only on the LDP UDP port).
    pub fn feed_udp(&mut self, now: Instant, from: IpAddr, datagram: &[u8]) {
        let mut read = ReadBuf::new(datagram);
        // A datagram carries at most one PDU; decode and ignore the rest.
        if let Ok(Some(pdu)) = self.codec.decode(&mut read) {
            // Self-Hello protection: a datagram carrying our own LDP
            // Identifier is our own Hello echoed back (multicast loop,
            // a miswired shared host, ...). An adjacency with our own
            // label space is meaningless - drop it before discovery
            // state is created.
            if pdu.sender == self.cfg.local_id {
                return;
            }
            for msg in &pdu.messages {
                if let LdpMessage::Hello(hello) = msg {
                    let events = self.discovery.feed_hello(now, &pdu, hello, from);
                    self.absorb_discovery_events(events, now);
                }
            }
            // A new adjacency may enable session establishment.
            self.establish_sessions(now);
        }
    }

    fn absorb_discovery_events(&mut self, events: Vec<DiscoveryEvent>, now: Instant) {
        for ev in events {
            match ev {
                DiscoveryEvent::AdjacencyUp(a) => {
                    // RFC 7552 section 6.1.1 rules 3a/3b: a legacy peer -
                    // one whose Hellos carry no Dual-Stack capability -
                    // whose session rides one family and then shows a
                    // Hello from the other family "at any time during
                    // the life of the session" is a noncompliant
                    // dual-stack LSR: the established session is reset
                    // with a fatal Dual-Stack Noncompliance notification
                    // (0x00000033), and the peer lands where rule 3c
                    // leaves it - both families of Hellos, no session.
                    // The arriving Hello is a valid Hello (the
                    // adjacency stands); the violation is the family
                    // mix under an established session.
                    let violation = a.dual_stack.is_none()
                        && matches!(
                            self.sessions.get(&a.peer_id),
                            Some(st) if !st.peer_dual_stack
                                && st.af_v6 != matches!(a.source, IpAddr::V6(_))
                        );
                    if violation {
                        if let Some(mut st) = self.sessions.remove(&a.peer_id) {
                            let conn = st.conn;
                            let max_pdu_len = Self::effective_max_pdu(&st.session);
                            st.session.enqueue_notification(Status {
                                code: StatusCode::DUAL_STACK_NONCOMPLIANCE,
                                message_id: 0,
                                message_type: 0,
                            });
                            let down_events = st.session.shutdown(now);
                            let outgoing = st.session.drain_outgoing();
                            self.absorb_session_events(now, a.peer_id, conn, down_events);
                            self.encode_outgoing(conn, outgoing, max_pdu_len);
                            // The absorb above already ran the full
                            // purge (bindings + transit FECs).
                            self.events.push_back(EngineEvent::CloseConnection(conn));
                        }
                        // Rule 3c's verdict: no session is established
                        // with this peer until its Hellos drop back to
                        // one family.
                        self.noncompliant_peers.push(a.peer_id);
                        self.pending_connect.retain(|p| *p != a.peer_id);
                    }
                    self.events.push_back(EngineEvent::AdjacencyUp(a));
                }
                DiscoveryEvent::AdjacencyDown {
                    peer_id,
                    kind,
                    source,
                } => {
                    self.events.push_back(EngineEvent::AdjacencyDown {
                        peer_id,
                        kind,
                        source,
                    });
                    // Losing the last adjacency for a label space tears
                    // the session down (section 3.5.2.1 "Maintaining Hello
                    // Adjacencies").
                    if self.discovery.adjacency_for_peer(peer_id).is_none() {
                        self.noncompliant_peers.retain(|p| *p != peer_id);
                        // A peer that went away entirely ends any
                        // section 2.5.3 establishment backoff it carried - the
                        // next adjacency is a fresh peer situation, and
                        // the RFC's throttle exists to protect a peer
                        // still saying "no" on a live adjacency.
                        self.establish_backoff.remove(&peer_id);
                        if let Some(st) = self.sessions.remove(&peer_id) {
                            let conn = st.conn;
                            let mut session = st.session;
                            let max_pdu_len = Self::effective_max_pdu(&session);
                            let down_events = session.shutdown(now);
                            let outgoing = session.drain_outgoing();
                            self.absorb_session_events(now, peer_id, conn, down_events);
                            self.encode_outgoing(conn, outgoing, max_pdu_len);
                            // The absorb above already ran the full
                            // purge (bindings + transit FECs).
                        }
                        self.pending_connect.retain(|p| *p != peer_id);
                    }
                }
                DiscoveryEvent::TargetedHelloRequested { source, peer_id } => {
                    self.events
                        .push_back(EngineEvent::TargetedHelloRequested { source, peer_id });
                }
                DiscoveryEvent::HelloDiscarded {
                    peer_id,
                    source,
                    reason,
                } => {
                    // RFC 7552 section 6.1.1 rule 1: a preference mismatch on
                    // a peer with an established session sends a fatal
                    // Transport Connection Mismatch notification and
                    // resets the session.
                    if reason == "dual-stack transport preference mismatch" {
                        if let Some(st) = self.sessions.remove(&peer_id) {
                            let conn = st.conn;
                            let mut session = st.session;
                            let max_pdu_len = Self::effective_max_pdu(&session);
                            session.enqueue_notification(Status {
                                code: StatusCode::TRANSPORT_CONNECTION_MISMATCH,
                                message_id: 0,
                                message_type: 0,
                            });
                            let down_events = session.shutdown(now);
                            let outgoing = session.drain_outgoing();
                            self.absorb_session_events(now, peer_id, conn, down_events);
                            self.encode_outgoing(conn, outgoing, max_pdu_len);
                            // The absorb above already ran the full
                            // purge (bindings + transit FECs).
                            self.events.push_back(EngineEvent::CloseConnection(conn));
                        }
                    }
                    self.events.push_back(EngineEvent::HelloDiscarded {
                        peer_id,
                        source,
                        reason,
                    });
                }
            }
        }
    }

    /// Run the section 2.5.2 role decision for adjacencies without sessions.
    /// With RFC 7552, a dual-stack peer heard in both address families
    /// gets exactly one session (section 6.1 rule 7): the transport family is
    /// the section 6.1.1 preference (which both sides must agree on), the
    /// section 2.5.2 comparison runs within that family, and a peer heard in
    /// both families without the Dual-Stack capability is noncompliant
    /// (section 6.1.1 rule 3c) and gets no session at all.
    fn establish_sessions(&mut self, now: Instant) {
        // One decision per peer, not per adjacency.
        let mut peers: Vec<LdpId> = Vec::new();
        for adj in self.discovery.adjacencies() {
            if !peers.contains(&adj.peer_id) {
                peers.push(adj.peer_id);
            }
        }
        for peer_id in peers {
            if self.sessions.contains_key(&peer_id)
                || self.pending_connect.contains(&peer_id)
                || self.noncompliant_peers.contains(&peer_id)
            {
                continue;
            }
            // RFC 5036 section 2.5.3: "An LSR MUST throttle its session setup
            // retry attempts with an exponential backoff in situations
            // where Initialization messages are being NAK'd." A peer
            // whose Initialization was rejected stays off the dial
            // until its backoff expires; the Hello cadence keeps
            // re-running this decision, so no timer is needed.
            if self
                .establish_backoff
                .get(&peer_id)
                .is_some_and(|b| now < b.ready)
            {
                continue;
            }
            let adjacencies: Vec<HelloAdjacency> = self
                .discovery
                .adjacencies()
                .iter()
                .filter(|a| a.peer_id == peer_id)
                .cloned()
                .collect();
            let has_v4 = adjacencies
                .iter()
                .any(|a| matches!(a.source, IpAddr::V4(_)));
            let has_v6 = adjacencies
                .iter()
                .any(|a| matches!(a.source, IpAddr::V6(_)));
            // section 6.1.1: the capability must be uniform (section 2.5.5
            // matching Hellos: either all carry it with the same TR or none
            // do).
            let caps: Vec<Option<TransportPreference>> =
                adjacencies.iter().map(|a| a.dual_stack).collect();
            if caps.iter().any(|c| c.is_some()) && caps.iter().any(|c| c.is_none()) {
                self.events.push_back(EngineEvent::HelloDiscarded {
                    peer_id,
                    source: adjacencies[0].source,
                    reason: "inconsistent Dual-Stack capability across Hellos",
                });
                continue;
            }
            // The transport family for the section 2.5.2 decision.
            let prefer_v6 = self.cfg.prefer_ipv6;
            let local_dual = self.cfg.transport_addr_v6.is_some();
            let use_v6 = if has_v4 && has_v6 {
                if local_dual {
                    if caps[0].is_none() {
                        // section 6.1.1 rule 3c: both families, no
                        // capability - noncompliant neighbor.
                        self.noncompliant_peers.push(peer_id);
                        self.events.push_back(EngineEvent::HelloDiscarded {
                            peer_id,
                            source: adjacencies[0].source,
                            reason: "dual-stack noncompliance (both AFs, no capability)",
                        });
                        continue;
                    }
                    prefer_v6
                } else {
                    // Single-stack local speaker: only its own family
                    // is enabled (the embedder filters Hellos).
                    self.cfg.transport_addr_v6.is_some() && prefer_v6
                }
            } else {
                has_v6
            };
            let adj = adjacencies
                .iter()
                .find(|a| matches!(a.source, IpAddr::V6(_)) == use_v6)
                .cloned();
            let Some(adj) = adj else {
                continue;
            };
            // The role comparison runs within the chosen family: the
            // local transport address of that family vs the peer's
            // advertised one (RFC 7552 section 6.1.1 rule 2a/2b). A
            // single-stack IPv6 speaker keeps its address in the
            // primary field.
            let Some(local) = self.discovery.local_transport(use_v6) else {
                continue;
            };
            match role_for(&local, &adj.transport_addr) {
                Some(SessionRole::Active) => {
                    self.pending_connect.push(peer_id);
                    self.events.push_back(EngineEvent::EstablishTransport {
                        peer_id,
                        transport_addr: adj.transport_addr,
                    });
                }
                Some(SessionRole::Passive) => {
                    // Wait for the peer to connect; on_accepted handles
                    // the rest.
                }
                None => {}
            }
        }
    }

    /// An active-role TCP connection succeeded.
    pub fn on_connected(&mut self, now: Instant, conn: u64, peer_id: LdpId) {
        self.pending_connect.retain(|p| *p != peer_id);
        if self.sessions.contains_key(&peer_id) {
            // Already have a session (collision); the embedder should
            // close this extra connection.
            self.events.push_back(EngineEvent::CloseConnection(conn));
            return;
        }
        // The chosen adjacency's family (the establish_sessions
        // decision) tells which transport the connection rides on.
        let (af_v6, peer_dual_stack) = self
            .discovery
            .adjacency_for_peer(peer_id)
            .map(|a| (matches!(a.source, IpAddr::V6(_)), a.dual_stack.is_some()))
            .unwrap_or((false, false));
        let session = crate::session::LdpSession::new(SessionConfig {
            local_id: self.cfg.local_id,
            role: SessionRole::Active,
            peer: Some(peer_id),
            keepalive_time: self.cfg.keepalive_time,
            max_pdu_len: self.cfg.max_pdu_len,
            advertisement: self.cfg.advertisement,
            supports_downstream_unsolicited: true,
            supports_downstream_on_demand: true,
            loop_detection: self.cfg.loop_detection,
            path_vector_limit: self.cfg.path_vector_limit,
            graceful_restart: self.gr_advise(),
        });
        self.register_session(peer_id, conn, session, af_v6, peer_dual_stack, now);
    }

    /// An active-role TCP connection attempt failed. The peer returns
    /// to "awaiting transport": the next Hello re-runs the section 2.5.2 role
    /// decision and re-emits [`EngineEvent::EstablishTransport`], so an
    /// embedder that surfaces connect errors through this method gets
    /// natural reconnect-on-hello behavior instead of a stuck peer.
    pub fn on_connect_failed(&mut self, peer_id: LdpId) {
        self.pending_connect.retain(|p| *p != peer_id);
    }

    /// A passive-role connection was accepted. The peer is unknown
    /// until its Initialization arrives (section 2.5.3); `local_addr` is the
    /// local endpoint of the accepted socket and fixes the session's
    /// address family for the RFC 7552 section 7.1 rules.
    pub fn on_accepted(&mut self, conn: u64, local_addr: IpAddr) {
        let af_v6 = matches!(local_addr, IpAddr::V6(_));
        let session = crate::session::LdpSession::new(SessionConfig {
            local_id: self.cfg.local_id,
            role: SessionRole::Passive,
            peer: None,
            keepalive_time: self.cfg.keepalive_time,
            max_pdu_len: self.cfg.max_pdu_len,
            advertisement: self.cfg.advertisement,
            supports_downstream_unsolicited: true,
            supports_downstream_on_demand: true,
            loop_detection: self.cfg.loop_detection,
            path_vector_limit: self.cfg.path_vector_limit,
            graceful_restart: self.gr_advise(),
        });
        self.awaiting_init.insert(conn, (session, af_v6, None));
        self.in_bufs.entry(conn).or_default();
        self.out_bufs.entry(conn).or_default();
    }

    /// Feed TCP stream bytes received on a connection.
    pub fn feed_tcp(&mut self, now: Instant, conn: u64, bytes: &[u8]) {
        {
            let buf = self.in_bufs.entry(conn).or_default();
            buf.extend_from_slice(bytes);
        }
        self.pump_connection(now, conn);
    }

    /// The embedder observed a connection close (peer FIN/RST).
    pub fn on_closed(&mut self, now: Instant, conn: u64) {
        self.in_bufs.remove(&conn);
        self.out_bufs.remove(&conn);
        let peer = self
            .sessions
            .iter()
            .find(|(_, st)| st.conn == conn)
            .map(|(k, _)| *k);
        if let Some(peer_id) = peer {
            // Route the failure through the shared SessionDown path so
            // RFC 3478 retention applies here too.
            let mut events = Vec::new();
            if let Some(st) = self.sessions.get_mut(&peer_id) {
                st.session.transport_closed(&mut events);
            }
            let down = self.absorb_session_events(now, peer_id, conn, events);
            if down {
                if let Some(mut st) = self.sessions.remove(&peer_id) {
                    let max_pdu_len = Self::effective_max_pdu(&st.session);
                    self.encode_outgoing(conn, st.session.drain_outgoing(), max_pdu_len);
                }
            }
            return;
        }
        // Awaiting-init connection: no session was established.
        self.awaiting_init.remove(&conn);
    }

    fn pump_connection(&mut self, now: Instant, conn: u64) {
        let mut buf = self.in_bufs.remove(&conn).unwrap_or_default();
        loop {
            if buf.is_empty() {
                break;
            }
            let mut read = ReadBuf::new(&buf);
            match self.codec.decode(&mut read) {
                Ok(Some(pdu)) => {
                    let consumed = read.position();
                    buf.drain(..consumed);
                    // The PDU length field excludes the 4-octet
                    // Version+Length header (section 3.2).
                    self.handle_session_pdu(now, conn, pdu, consumed - 4);
                }
                Ok(None) => break,
                Err(e) => {
                    // RFC 5036 section 3.5.1.2.1 / section 3.5.1.2.2: a
                    // malformed PDU or message on a session connection is a
                    // fatal error answered with the matching status code before
                    // the close - never a bare disconnect (the same failures in
                    // the Discovery mechanism are silently discarded, which
                    // `feed_udp` does).
                    let code = crate::message::framing_status_code(&e);
                    let bound = self
                        .sessions
                        .iter()
                        .find(|(_, st)| st.conn == conn)
                        .map(|(k, _)| *k);
                    match bound {
                        Some(peer) => {
                            let max_pdu_len = self
                                .sessions
                                .get(&peer)
                                .map(|st| Self::effective_max_pdu(&st.session))
                                .unwrap_or(crate::pdu::DEFAULT_MAX_PDU_LEN);
                            let outgoing = match self.sessions.get_mut(&peer) {
                                Some(st) => {
                                    st.session.enqueue_notification(Status {
                                        code,
                                        message_id: 0,
                                        message_type: 0,
                                    });
                                    st.session.drain_outgoing()
                                }
                                None => Vec::new(),
                            };
                            self.encode_outgoing(conn, outgoing, max_pdu_len);
                            self.sessions.remove(&peer);
                            self.events.push_back(EngineEvent::CloseConnection(conn));
                            self.events.push_back(EngineEvent::SessionDown {
                                peer_id: peer,
                                reason: SessionDownReason::ProtocolError,
                                graceful: false,
                            });
                            self.purge_peer_state(peer);
                        }
                        None => {
                            // A connection still awaiting its first
                            // PDU (the passive session holding it is
                            // in `awaiting_init`): it answers with the
                            // notification, then the connection drops
                            // - no session ever came up, so no
                            // SessionDown event follows.
                            if let Some((mut session, _, _)) = self.awaiting_init.remove(&conn) {
                                session.enqueue_notification(Status {
                                    code,
                                    message_id: 0,
                                    message_type: 0,
                                });
                                let max_pdu_len = Self::effective_max_pdu(&session);
                                self.encode_outgoing(conn, session.drain_outgoing(), max_pdu_len);
                            }
                            self.events.push_back(EngineEvent::CloseConnection(conn));
                        }
                    }
                    return;
                }
            }
        }
        self.in_bufs.insert(conn, buf);
    }

    fn handle_session_pdu(&mut self, now: Instant, conn: u64, pdu: LdpPdu, pdu_len: usize) {
        // Passive sessions waiting for their first PDU: bind the peer.
        if let Some((session, af_v6, _)) = self.awaiting_init.remove(&conn) {
            // section 2.5.3: the passive LSR matches the sender's label space
            // against a Hello adjacency; without one, reject.
            if self.discovery.adjacency_for_peer(pdu.sender).is_none() {
                let reject = LdpPdu {
                    defects: Vec::new(),
                    version: 1,
                    sender: self.cfg.local_id,
                    messages: vec![LdpMessage::Notification(NotificationMsg {
                        message_id: self.alloc_id(),
                        status: Status {
                            code: StatusCode::SESSION_REJECTED_NO_HELLO,
                            message_id: 0,
                            message_type: MessageType::Initialization as u16,
                        },
                        unknown_tlvs: Vec::new(),
                    })],
                };
                let bytes = self.encode_pdu(&reject);
                self.out_bufs
                    .entry(conn)
                    .or_default()
                    .extend_from_slice(&bytes);
                self.events.push_back(EngineEvent::CloseConnection(conn));
                return;
            }
            let peer = pdu.sender;
            if self.sessions.contains_key(&peer) {
                // Session collision: refuse the duplicate connection.
                self.events.push_back(EngineEvent::CloseConnection(conn));
                return;
            }
            // RFC 5036 section 2.5.2: the transport-address comparison assigns
            // the dial role deterministically - the LSR with the
            // higher transport address dials. An incoming connection
            // whose family-matching adjacency makes this LSR the
            // active role was dialled out of turn: refusing it keeps
            // the session on the connection the address comparison
            // picks. Without the check, a peer that dials despite its
            // passive assignment could land its connection while this
            // LSR's own dial-out is still pending - and `on_connected`
            // would then close ours, leaving the session on the
            // connection the role assignment did not pick. FRR's
            // `session_accept` applies the same guard ("protection
            // against buggy implementations": it closes an accepted
            // connection whenever the role decision says this LSR
            // dials). A peer heard in one family connecting from the
            // other, or an address pair the comparison cannot order,
            // leaves the check silent - the adjacency-match and
            // duplicate guards above remain the verdict.
            let dialled_out_of_turn = self
                .discovery
                .adjacencies()
                .iter()
                .find(|a| a.peer_id == peer && matches!(a.source, IpAddr::V6(_)) == af_v6)
                .and_then(|adj| {
                    let local = self.discovery.local_transport(af_v6)?;
                    role_for(&local, &adj.transport_addr)
                })
                .is_some_and(|role| role == SessionRole::Active);
            if dialled_out_of_turn {
                self.events.push_back(EngineEvent::ConnectionRejected {
                    peer_id: peer,
                    conn,
                    reason: "the RFC 5036 section 2.5.2 transport-address comparison \
                             assigns this LSR the active role",
                });
                self.events.push_back(EngineEvent::CloseConnection(conn));
                return;
            }
            let peer_dual_stack = self
                .discovery
                .adjacency_for_peer(peer)
                .map(|a| a.dual_stack.is_some())
                .unwrap_or(false);
            self.register_session(peer, conn, session, af_v6, peer_dual_stack, now);
        }

        // RFC 5036 section 2.5.3: a TCP connection carries exactly one LDP
        // session - the one established over it. Route the PDU by the
        // CONNECTION it arrived on, not by the sender LDP-ID the PDU
        // header claims: routing by the claimed sender let a peer on
        // connection 1 feed PDUs stamped with peer 2's LDP-ID into
        // peer 2's session - label mappings and withdraws injected
        // into the wrong LIB, with the responses flushed to peer 2's
        // real connection (section 2.5.3: PDUs on a connection belong to the
        // session the connection was established for). A PDU whose
        // sender does not match the session bound to this connection
        // is a fatal protocol error: answer Bad LDP Identifier
        // (section 3.9, E=1) on this connection and take the bound session
        // down. A PDU arriving on a connection with no session - and
        // not awaiting Init, which the block above consumed - has no
        // session context to answer with; close the connection.
        let bound = self
            .sessions
            .iter()
            .find(|(_, st)| st.conn == conn)
            .map(|(k, _)| *k);
        match bound {
            Some(bound_peer) if bound_peer != pdu.sender => {
                let outgoing = self
                    .sessions
                    .get_mut(&bound_peer)
                    .map(|st| {
                        st.session.enqueue_notification(Status {
                            code: StatusCode::BAD_LDP_IDENTIFIER,
                            message_id: 0,
                            message_type: 0,
                        });
                        st.session.drain_outgoing()
                    })
                    .unwrap_or_default();
                self.encode_outgoing(conn, outgoing, crate::pdu::DEFAULT_MAX_PDU_LEN);
                self.sessions.remove(&bound_peer);
                self.events.push_back(EngineEvent::CloseConnection(conn));
                self.events.push_back(EngineEvent::SessionDown {
                    peer_id: bound_peer,
                    reason: SessionDownReason::ProtocolError,
                    graceful: false,
                });
                self.purge_peer_state(bound_peer);
                return;
            }
            Some(_) => {}
            None => {
                self.events.push_back(EngineEvent::CloseConnection(conn));
                return;
            }
        }

        let peer = pdu.sender;
        // RFC 5036 section 3.5.3: a PDU longer than the negotiated Max PDU
        // Length is a fatal error - answer with a Bad PDU Length
        // Notification and take the session down (cf. FRR's
        // S_BAD_PDU_LEN path). Before negotiation the 4096 default
        // applies.
        let pdu_max = self
            .sessions
            .get(&peer)
            .map(|st| Self::effective_max_pdu(&st.session) as usize);
        if let Some(max) = pdu_max {
            if pdu_len > max {
                let outgoing = match self.sessions.get_mut(&peer) {
                    Some(st) => {
                        st.session.enqueue_notification(Status {
                            code: StatusCode::BAD_PDU_LENGTH,
                            message_id: 0,
                            message_type: 0,
                        });
                        st.session.drain_outgoing()
                    }
                    None => Vec::new(),
                };
                self.encode_outgoing(conn, outgoing, max as u16);
                self.sessions.remove(&peer);
                self.events.push_back(EngineEvent::CloseConnection(conn));
                self.events.push_back(EngineEvent::SessionDown {
                    peer_id: peer,
                    reason: SessionDownReason::ProtocolError,
                    graceful: false,
                });
                self.purge_peer_state(peer);
                return;
            }
        }
        if let Some(st) = self.sessions.get_mut(&peer) {
            // section 3.5.1.2.1: each message the codec skipped for a missing
            // mandatory parameter is answered with a Missing Message
            // Parameters notification, in-flow - the session stays up
            // and the PDU's remaining messages process normally.
            for defect in &pdu.defects {
                st.session.enqueue_notification(Status {
                    code: StatusCode::MISSING_MESSAGE_PARAMETERS,
                    message_id: defect.message_id,
                    message_type: defect.message_type,
                });
            }
            let events = st.session.feed_pdu(&pdu, now);
            let conn = st.conn;
            let down = self.absorb_session_events(now, peer, conn, events);
            if down {
                if let Some(mut st) = self.sessions.remove(&peer) {
                    let max_pdu_len = Self::effective_max_pdu(&st.session);
                    self.encode_outgoing(conn, st.session.drain_outgoing(), max_pdu_len);
                }
            } else {
                self.flush_session(peer, conn);
            }
        }
    }

    fn register_session(
        &mut self,
        peer: LdpId,
        conn: u64,
        mut session: crate::session::LdpSession,
        af_v6: bool,
        peer_dual_stack: bool,
        now: Instant,
    ) {
        let events = session.start(now);
        self.sessions.insert(
            peer,
            LdpSessionState {
                session,
                conn,
                af_v6,
                peer_dual_stack,
                since: now,
            },
        );
        self.in_bufs.entry(conn).or_default();
        self.out_bufs.entry(conn).or_default();
        let down = self.absorb_session_events(now, peer, conn, events);
        if down {
            if let Some(mut st) = self.sessions.remove(&peer) {
                let max_pdu_len = Self::effective_max_pdu(&st.session);
                self.encode_outgoing(conn, st.session.drain_outgoing(), max_pdu_len);
            }
        } else {
            self.flush_session(peer, conn);
        }
    }

    fn absorb_session_events(
        &mut self,
        now: Instant,
        peer: LdpId,
        conn: u64,
        events: Vec<SessionEvent>,
    ) -> bool {
        let mut down = false;
        for ev in events {
            match ev {
                SessionEvent::SessionUp(params) => {
                    // section 2.5.3: a session that reached OPERATIONAL ends
                    // any establishment backoff the peer carried.
                    self.establish_backoff.remove(&peer);
                    self.events.push_back(EngineEvent::SessionUp {
                        peer_id: peer,
                        conn,
                        params,
                    });
                    self.gr_on_session_up(now, peer, params.peer_graceful_restart);
                    // section 3.5.5.1: advertise interface addresses before any
                    // Label Mapping. RFC 7552 section 7.1 scopes the set per
                    // peer: with the Dual-Stack capability both
                    // families flow; without it the session carries
                    // only addresses of its own transport family (a
                    // legacy IPv4-only peer must never receive IPv6
                    // addresses).
                    //
                    // An Address List TLV is single-family (RFC 5036
                    // section 3.4.3): a dual-stack session therefore sends one
                    // Address message per family - the transport family
                    // first. A single mixed-family message was either
                    // encoded with AF=2 followed by raw 4-octet IPv4
                    // bodies (IPv6-first - illegal on the wire) or
                    // dropped wholesale by the encoder (IPv4-first).
                    if !self.cfg.interface_addresses.is_empty() {
                        let (af_v6, peer_dual_stack) = match self.sessions.get(&peer) {
                            Some(st) => (st.af_v6, st.peer_dual_stack),
                            None => (false, false),
                        };
                        let (mut v4, mut v6): (Vec<IpAddr>, Vec<IpAddr>) = Default::default();
                        for a in &self.cfg.interface_addresses {
                            let allowed = match a {
                                IpAddr::V6(_) => af_v6 || peer_dual_stack,
                                IpAddr::V4(_) => !af_v6 || peer_dual_stack,
                            };
                            if !allowed {
                                continue;
                            }
                            if a.is_ipv6() {
                                v6.push(*a);
                            } else {
                                v4.push(*a);
                            }
                        }
                        let lists: Vec<Vec<IpAddr>> =
                            if af_v6 { vec![v6, v4] } else { vec![v4, v6] };
                        for addresses in lists {
                            if addresses.is_empty() {
                                continue;
                            }
                            if let Some(st) = self.sessions.get_mut(&peer) {
                                st.session.send_address_message(AddressList { addresses });
                            }
                        }
                    }
                    // section 3.5.7.1.1 (DU): after a session is established,
                    // advertise the transit bindings the peer has not
                    // seen yet - a session negotiated Downstream On
                    // Demand asks instead (section 3.5.7.1.3: the upstream LSR
                    // is responsible for requesting label mappings) and
                    // is answered by the request path. Locally
                    // configured bindings are the embedder's business
                    // (the daemon re-pushes them on SessionUp; the
                    // per-session gate in `advertise_mapping` keeps
                    // them off DoD sessions); the engine owns the
                    // transit half.
                    if self.cfg.transit_allocation
                        && !self.transit.is_empty()
                        && self
                            .sessions
                            .get(&peer)
                            .is_some_and(unsolicited_advertisements_allowed)
                    {
                        let (af_v6, peer_dual_stack) = match self.sessions.get(&peer) {
                            Some(st) => (st.af_v6, st.peer_dual_stack),
                            None => (false, false),
                        };
                        let entries: Vec<(Prefix, LdpId, PeerBinding)> = self
                            .transit
                            .iter()
                            .filter_map(|(prefix, fec)| {
                                let nh = fec.nh?;
                                Some((*prefix, nh, fec.bindings.get(&nh)?.clone()))
                            })
                            .collect();
                        for (prefix, nh, nhb) in entries {
                            // RFC 7552 section 7: no IPv6 FECs to legacy peers.
                            if prefix.addr.is_ipv6() && !(af_v6 || peer_dual_stack) {
                                continue;
                            }
                            let Some(local) = self.transit_allocator.label_of(&prefix) else {
                                continue;
                            };
                            match self.transit_advertised_attributes(&nhb) {
                                TransitAttributes::Attach {
                                    hop_count,
                                    path_vector,
                                } => {
                                    if let Some(st) = self.sessions.get_mut(&peer) {
                                        // Inline `alloc_id`: `st` holds a mutable
                                        // borrow of the session, so the counter
                                        // must be bumped through disjoint field
                                        // access.
                                        let message_id = self.next_message_id;
                                        self.next_message_id += 1;
                                        st.session.send_label_mapping(LabelMappingMsg {
                                            message_id,
                                            fec: crate::tlv::Fec::prefix(prefix),
                                            label: local,
                                            hop_count,
                                            path_vector,
                                            request_message_id: None,
                                            unknown_tlvs: Vec::new(),
                                        });
                                    }
                                }
                                // section A.1.1.2.3: the hop count cannot be
                                // propagated - skip this FEC.
                                TransitAttributes::HopCountCeiling => continue,
                                // section 3.5.3 PVLim: the FEC is judged looped
                                // - release the binding toward its transit
                                // source and move on.
                                TransitAttributes::LoopDetected => {
                                    self.fec_loop_detected(
                                        nh,
                                        prefix,
                                        nhb.label,
                                        0,
                                        PV_LIMIT_REASON,
                                    );
                                }
                            }
                        }
                    }
                }
                SessionEvent::SessionDown(reason) => {
                    down = true;
                    self.events.push_back(EngineEvent::CloseConnection(conn));
                    let peer_gr = self
                        .sessions
                        .get(&peer)
                        .and_then(|st| st.session.negotiated())
                        .and_then(|n| n.peer_graceful_restart);
                    // RFC 5036 section 2.5.3: an Initialization NAK'd by a
                    // fatal Notification while the session was OPENSENT
                    // (the active role awaiting the peer's acceptance)
                    // throttles the next transport-establishment attempt
                    // with the exponential backoff - any fatal verdict,
                    // a Shutdown included (FRR ldpd's notification.c
                    // arms `nbr_start_idtimer` for every fatal code).
                    // Every other failure keeps its old cadence - the
                    // Hello-driven re-dial.
                    if self.sessions.get(&peer).is_some_and(|st| {
                        st.session.last_down_state() == Some(crate::session::SessionState::OpenSent)
                    }) {
                        let attempts = self
                            .establish_backoff
                            .remove(&peer)
                            .map(|b| b.attempts)
                            .unwrap_or(0);
                        let delay = EstablishBackoff::next_delay(attempts);
                        let ready = Instant::from_millis(now.as_millis() + delay * 1000);
                        self.establish_backoff.insert(
                            peer,
                            EstablishBackoff {
                                attempts: attempts + 1,
                                ready,
                            },
                        );
                        self.events.push_back(EngineEvent::EstablishmentBackoff {
                            peer_id: peer,
                            retry_ms: delay * 1000,
                        });
                    }
                    // RFC 3478 section 3.3: retain the bindings (marked
                    // stale) for an unexpected failure of a
                    // graceful-restart-capable peer. A deliberate
                    // Shutdown, a local shutdown, or a pre-operational
                    // error purges as before.
                    if self.gr_should_retain(reason, peer_gr) {
                        let fecs: BTreeSet<FecKey> =
                            self.lib.bindings_from(peer).map(|(k, _)| *k).collect();
                        let window = (peer_gr.map(|g| g.reconnect_ms as u64).unwrap_or(0))
                            .min(self.cfg.gr_neighbor_liveness_ms);
                        let deadline = Instant::from_millis(now.as_millis() + window);
                        self.gr_stale.insert(peer, GrStaleState { fecs, deadline });
                        self.gr_recovering.remove(&peer);
                        self.events.push_back(EngineEvent::SessionDown {
                            peer_id: peer,
                            reason,
                            graceful: true,
                        });
                    } else {
                        self.events.push_back(EngineEvent::SessionDown {
                            peer_id: peer,
                            reason,
                            graceful: false,
                        });
                        self.purge_peer_state(peer);
                    }
                }
                SessionEvent::NotificationReceived(status) => {
                    self.events.push_back(EngineEvent::NotificationReceived {
                        peer_id: peer,
                        status,
                    });
                }
                SessionEvent::AddressReceived(addresses) => {
                    self.events.push_back(EngineEvent::AddressReceived {
                        peer_id: peer,
                        addresses,
                    });
                }
                SessionEvent::AddressWithdrawReceived(addresses) => {
                    // RFC 5036 section 3.5.6: the peer withdrew interface
                    // addresses. The engine keeps no per-peer
                    // address database (the advertise path surfaces
                    // `EngineEvent::AddressReceived` for the embedder
                    // to record), so forward the withdraw verbatim
                    // - the embedder's address table is the source of
                    // truth for any FIB resolution that uses the
                    // advertised addresses. Previously this branch was
                    // a silent no-op, so the embedder never learned
                    // about a withdraw and kept stale addresses.
                    self.events.push_back(EngineEvent::AddressWithdrawn {
                        peer_id: peer,
                        addresses,
                    });
                }
                SessionEvent::LabelMappingReceived(m) => {
                    // RFC 5036 section 3.4.5.1.2 + A.2.6: check the received
                    // attributes when Loop Detection is configured. On a
                    // loop: stop using the label, reject the mapping by
                    // releasing it with a Loop Detected Status TLV, and
                    // never install it.
                    let reason =
                        self.check_received_attributes(m.hop_count, m.path_vector.as_ref());
                    if let Some(reason) = reason {
                        for el in &m.fec.elements {
                            if let crate::tlv::FecElement::Prefix(p) = el {
                                self.fec_loop_detected(peer, *p, m.label, m.message_id, reason);
                            }
                        }
                    } else {
                        for el in &m.fec.elements {
                            if let crate::tlv::FecElement::Prefix(p) = el {
                                let key = FecKey::new(*p);
                                if self.lib.learn(peer, key, m.label) {
                                    self.transit_on_learn(
                                        peer,
                                        *p,
                                        m.label,
                                        m.hop_count.map(|h| h.0),
                                        m.path_vector.as_ref().map(|pv| pv.0.as_slice()),
                                        m.message_id,
                                    );
                                    // The mapping surfaces as learned only if
                                    // the transit preparation kept it - a
                                    // section 3.5.3 PVLim verdict inside judged
                                    // the FEC looped and unlearned it, and the
                                    // LoopDetected event already tells the
                                    // embedder that story.
                                    if self.lib.label_from(peer, &key).is_some() {
                                        self.events.push_back(EngineEvent::MappingLearned {
                                            peer_id: peer,
                                            prefix: *p,
                                            label: m.label,
                                        });
                                    }
                                }
                                // RFC 3478 section 3.3 (b)/(c): a mapping
                                // received during recovery refreshes
                                // the stale entry.
                                self.gr_on_mapping_received(peer, *p);
                            }
                        }
                    }
                }
                SessionEvent::LabelRequestReceived(m) => {
                    // RFC 5036 section 3.4.5.1.1 + A.2.6: a looping Label
                    // Request is answered with a Loop Detected
                    // Notification and dropped - no mapping, no
                    // propagation.
                    let reason =
                        self.check_received_attributes(m.hop_count, m.path_vector.as_ref());
                    if let Some(reason) = reason {
                        if let Some(st) = self.sessions.get_mut(&peer) {
                            st.session.enqueue_notification(crate::tlv::Status {
                                code: StatusCode::LOOP_DETECTED,
                                message_id: m.message_id,
                                message_type: MessageType::LabelRequest as u16,
                            });
                        }
                        for el in &m.fec.elements {
                            if let crate::tlv::FecElement::Prefix(p) = el {
                                self.events.push_back(EngineEvent::LoopDetected {
                                    peer_id: peer,
                                    prefix: *p,
                                    reason,
                                });
                            }
                        }
                    } else {
                        // DU-mode answer: map when we advertise the FEC,
                        // No Route otherwise (section 3.5.8.1). Transit FECs
                        // answer with the locally allocated label and
                        // the section 3.4.4.1 propagated hop count. A transit
                        // FEC whose propagation a section 3.5.3 PVLim verdict
                        // judges looped answers Loop Detected - no
                        // mapping for a FEC the local LSR treats as
                        // looped - and the binding is released toward
                        // its transit source.
                        for el in &m.fec.elements {
                            if let crate::tlv::FecElement::Prefix(p) = el {
                                let key = FecKey::new(*p);
                                let message_id = self.alloc_id();
                                let (transit, looped) = if self.cfg.transit_allocation {
                                    match self.transit.get(p).and_then(|fec| {
                                        let nh = fec.nh?;
                                        let binding = fec.bindings.get(&nh)?.clone();
                                        Some((nh, binding))
                                    }) {
                                        Some((nh, binding)) => {
                                            match self.transit_advertised_attributes(&binding) {
                                                TransitAttributes::Attach {
                                                    hop_count,
                                                    path_vector,
                                                } => (
                                                    self.transit_allocator.label_of(p).map(
                                                        |label| (label, hop_count, path_vector),
                                                    ),
                                                    None,
                                                ),
                                                TransitAttributes::LoopDetected => {
                                                    (None, Some((nh, binding.label)))
                                                }
                                                // section A.1.1.2.3: the hop
                                                // count cannot be propagated -
                                                // the transit arm yields no
                                                // answer; the egress/No Route
                                                // chain decides below.
                                                TransitAttributes::HopCountCeiling => (None, None),
                                            }
                                        }
                                        None => (None, None),
                                    }
                                } else {
                                    (None, None)
                                };
                                if let Some((nh, label)) = looped {
                                    if let Some(st) = self.sessions.get_mut(&peer) {
                                        st.session.enqueue_notification(Status {
                                            code: StatusCode::LOOP_DETECTED,
                                            message_id: m.message_id,
                                            message_type: MessageType::LabelRequest as u16,
                                        });
                                    }
                                    self.fec_loop_detected(
                                        nh,
                                        *p,
                                        label,
                                        m.message_id,
                                        PV_LIMIT_REASON,
                                    );
                                    continue;
                                }
                                if let Some(st) = self.sessions.get_mut(&peer) {
                                    if let Some((label, hop_count, path_vector)) = transit {
                                        st.session.send_label_mapping(LabelMappingMsg {
                                            message_id,
                                            fec: crate::tlv::Fec::prefix(*p),
                                            label,
                                            hop_count,
                                            path_vector,
                                            request_message_id: Some(
                                                crate::tlv::LabelRequestMessageId(m.message_id),
                                            ),
                                            unknown_tlvs: Vec::new(),
                                        });
                                    } else if let Some(label) = self.lib.advertised_label(&key) {
                                        st.session.send_label_mapping(LabelMappingMsg {
                                            message_id,
                                            fec: crate::tlv::Fec::prefix(*p),
                                            label,
                                            hop_count: Some(crate::tlv::HopCount(1)),
                                            path_vector: None,
                                            request_message_id: Some(
                                                crate::tlv::LabelRequestMessageId(m.message_id),
                                            ),
                                            unknown_tlvs: Vec::new(),
                                        });
                                    } else {
                                        st.session.enqueue_notification(Status {
                                            code: StatusCode::NO_ROUTE,
                                            message_id: m.message_id,
                                            message_type: MessageType::LabelRequest as u16,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                SessionEvent::LabelWithdrawReceived(m) => {
                    let mut prefixes = Vec::new();
                    if m.fec.is_wildcard() {
                        match m.label {
                            Some(label) => {
                                for key in self.lib.unlearn_by_label(peer, label) {
                                    prefixes.push(key.prefix);
                                }
                            }
                            None => {
                                for key in self.lib.unlearn_all_from(peer) {
                                    prefixes.push(key.prefix);
                                }
                            }
                        }
                    } else {
                        // RFC 5036 section 3.5.10.1: without a Label TLV the
                        // withdraw covers every label for the FEC; with
                        // one it covers only that label, so a stale
                        // withdraw must leave a re-advertised binding in
                        // place.
                        for el in &m.fec.elements {
                            if let crate::tlv::FecElement::Prefix(p) = el {
                                let key = FecKey::new(*p);
                                let removed = match m.label {
                                    Some(label) => self.lib.unlearn_if_label(peer, &key, label),
                                    None => self.lib.unlearn(peer, &key),
                                };
                                if removed.is_some() {
                                    prefixes.push(*p);
                                }
                            }
                        }
                    }
                    // section 3.5.10.1: a receiver of Label Withdraw MUST
                    // respond with Label Release.
                    let message_id = self.alloc_id();
                    if let Some(st) = self.sessions.get_mut(&peer) {
                        st.session.send_label_release(LabelReleaseMsg {
                            message_id,
                            fec: m.fec.clone(),
                            label: m.label,
                            status: None,
                            unknown_tlvs: Vec::new(),
                        });
                    }
                    if !prefixes.is_empty() {
                        self.events.push_back(EngineEvent::MappingWithdrawn {
                            peer_id: peer,
                            prefixes: prefixes.clone(),
                        });
                    }
                    // Transit bookkeeping for every withdrawn FEC.
                    for prefix in prefixes {
                        self.transit_on_unlearn(peer, prefix);
                    }
                }
                SessionEvent::LabelReleaseReceived(m) => {
                    // section 3.5.11.1: "If no Label TLV follows the FEC, all
                    // labels associated with the FEC are to be
                    // released." The advertised half of the LIB is one
                    // set shared by every peer (the reference model
                    // advertises each FEC to all peers), so a release
                    // surfaces as one `MappingReleased` event per FEC
                    // - the embedder reclaims the label; the binding
                    // other peers still hold is not removed here.
                    if m.fec.is_wildcard() {
                        // Wildcard FEC (section 3.5.11.1): with a Label TLV,
                        // the peer releases that label for every FEC
                        // it is bound to; without one, it releases all
                        // label mappings previously learned from us.
                        let released: Vec<Prefix> = match m.label {
                            Some(label) => self
                                .lib
                                .advertised_bindings()
                                .filter(|(_, advertised)| **advertised == label)
                                .map(|(key, _)| key.prefix)
                                .collect(),
                            None => self
                                .lib
                                .advertised_bindings()
                                .map(|(key, _)| key.prefix)
                                .collect(),
                        };
                        for prefix in released {
                            self.events.push_back(EngineEvent::MappingReleased {
                                peer_id: peer,
                                prefix,
                            });
                        }
                    } else {
                        for el in &m.fec.elements {
                            if let crate::tlv::FecElement::Prefix(p) = el {
                                self.events.push_back(EngineEvent::MappingReleased {
                                    peer_id: peer,
                                    prefix: *p,
                                });
                            }
                        }
                    }
                }
                SessionEvent::LabelAbortReceived(m) => {
                    // RFC 5036 section 3.5.9: the peer aborted an outstanding
                    // Label Request. The engine does not yet track its
                    // own outstanding Label Requests, so it cannot cancel
                    // the matching outgoing request or release a label
                    // mapping that may have already arrived - those
                    // section 3.5.9 receiver-side actions stay the embedder's
                    // job. Forward the abort (wire `message_id`, the
                    // original Label Request's `request_message_id`
                    // and the prefixes the abort targets) so the
                    // embedder can match it against its own
                    // outstanding-request table. Previously this branch
                    // was a silent no-op, so an abort from the peer was
                    // invisible to the embedder and the embedder kept
                    // waiting on a request that would never complete.
                    let prefixes: alloc::vec::Vec<Prefix> = m
                        .fec
                        .elements
                        .iter()
                        .filter_map(|el| match el {
                            crate::tlv::FecElement::Prefix(p) => Some(*p),
                            _ => None,
                        })
                        .collect();
                    self.events.push_back(EngineEvent::LabelAbortReceived {
                        peer_id: peer,
                        message_id: m.message_id,
                        request_message_id: m.request_message_id,
                        prefixes,
                    });
                }
                SessionEvent::UnknownMessage(raw) => {
                    self.events.push_back(EngineEvent::UnknownMessage {
                        peer_id: peer,
                        message: raw,
                    });
                }
            }
        }
        down
    }

    // ------------------------------------------------------------------
    // Timers
    // ------------------------------------------------------------------

    /// Milliseconds from `now` until the earliest timer the engine
    /// services fires: discovery (adjacency expiry, the targeted
    /// Hello cadence), the per-session keepalives, the section 2.5.3
    /// establishment windows, the awaiting-init closes and the
    /// RFC 3478 reconnect/recovery deadlines. An accepted connection
    /// not yet stamped is due immediately (the next tick stamps it).
    /// `None` when nothing is scheduled; a value already elapsed is
    /// reported as 0. The daemon's event loop sleeps until this
    /// deadline instead of waking on a fixed cadence.
    pub fn next_timer_ms(&self, now: Instant) -> Option<u64> {
        let mut next: Option<u64> = self.discovery.next_timer_ms(now);
        let fold = |due: u64, next: &mut Option<u64>| {
            *next = Some(next.map_or(due, |n: u64| n.min(due)));
        };
        for st in self.sessions.values() {
            if !st.session.is_operational() {
                // The section 2.5.3 establishment window anchor.
                fold(
                    st.since
                        .checked_add(ESTABLISHMENT_TIMEOUT)
                        .map(|d| d.saturating_sub(now).as_millis())
                        .unwrap_or(0),
                    &mut next,
                );
            }
            if let Some(due) = st.session.next_timer_ms(now) {
                fold(due, &mut next);
            }
        }
        for (_, _, stamped) in self.awaiting_init.values() {
            let due = match stamped {
                // Not yet stamped: the next tick stamps it.
                None => 0,
                Some(t) => t
                    .checked_add(ESTABLISHMENT_TIMEOUT)
                    .map(|d| d.saturating_sub(now).as_millis())
                    .unwrap_or(0),
            };
            fold(due, &mut next);
        }
        for st in self.gr_stale.values() {
            fold(st.deadline.saturating_sub(now).as_millis(), &mut next);
        }
        for st in self.gr_recovering.values() {
            fold(st.deadline.saturating_sub(now).as_millis(), &mut next);
        }
        next
    }

    pub fn tick(&mut self, now: Instant) {
        // RFC 3478: reconnect/recovery window expiry.
        self.gr_tick(now);
        // Discovery: adjacency expiry + hello scheduling.
        let events = self.discovery.tick(now);
        self.absorb_discovery_events(events, now);
        let hello_out = self.discovery.drain_outgoing();
        for OutgoingHello { dest, message } in hello_out {
            let pdu = LdpPdu {
                defects: Vec::new(),
                version: 1,
                sender: self.cfg.local_id,
                messages: vec![message],
            };
            let bytes = self.encode_pdu(&pdu);
            self.out_udp.push((dest, bytes));
        }
        // Sessions: keepalive timers + the section 2.5.3 establishment window.
        let peers: Vec<LdpId> = self.sessions.keys().copied().collect();
        for peer in peers {
            let (events, conn) = match self.sessions.get_mut(&peer) {
                Some(st) => (st.session.tick(now), st.conn),
                None => continue,
            };
            let down = self.absorb_session_events(now, peer, conn, events);
            if down {
                if let Some(mut st) = self.sessions.remove(&peer) {
                    let max_pdu_len = Self::effective_max_pdu(&st.session);
                    self.encode_outgoing(conn, st.session.drain_outgoing(), max_pdu_len);
                }
            } else {
                self.flush_session(peer, conn);
            }
        }
        // The section 2.5.3 establishment window (see
        // [`ESTABLISHMENT_TIMEOUT`]): a registered session still short of
        // Operational, and an accepted connection whose peer never sent an
        // Initialization, are torn down here. `LdpSession::tick` only services
        // Operational sessions, so nothing below covers the handshake phase on
        // its own.
        let stuck: Vec<(LdpId, u64)> = self
            .sessions
            .iter()
            .filter(|(_, st)| {
                !st.session.is_operational()
                    && now.saturating_sub(st.since) >= ESTABLISHMENT_TIMEOUT
            })
            .map(|(k, st)| (*k, st.conn))
            .collect();
        for (peer, conn) in stuck {
            if let Some(st) = self.sessions.get_mut(&peer) {
                let events = st.session.shutdown(now);
                let down = self.absorb_session_events(now, peer, conn, events);
                if down {
                    if let Some(mut st) = self.sessions.remove(&peer) {
                        let max_pdu_len = Self::effective_max_pdu(&st.session);
                        self.encode_outgoing(conn, st.session.drain_outgoing(), max_pdu_len);
                    }
                } else {
                    self.flush_session(peer, conn);
                }
            }
        }
        // Awaiting-init connections: stamp the first tick that saw the
        // connection (`on_accepted` has no engine clock) and close the
        // ones whose peer never sent an Initialization within the
        // window - each holds a session struct plus the connection's
        // buffer entries for as long as the embedder keeps the socket.
        let conns: Vec<u64> = self.awaiting_init.keys().copied().collect();
        for conn in conns {
            if let Some((_, _, stamped)) = self.awaiting_init.get_mut(&conn) {
                if stamped.is_none() {
                    *stamped = Some(now);
                    continue;
                }
            }
            let expired = match self.awaiting_init.get(&conn) {
                Some((_, _, Some(t))) => now.saturating_sub(*t) >= ESTABLISHMENT_TIMEOUT,
                _ => false,
            };
            if expired {
                self.awaiting_init.remove(&conn);
                self.in_bufs.remove(&conn);
                self.out_bufs.remove(&conn);
                self.events.push_back(EngineEvent::CloseConnection(conn));
            }
        }
    }

    // ------------------------------------------------------------------
    // Local label distribution (DU, independent control)
    // ------------------------------------------------------------------

    /// Advertise a local FEC-label binding to every operational peer
    /// that accepts unsolicited advertisements - a session negotiated
    /// Downstream On Demand receives mappings only as answers to its
    /// Label Requests (section 3.5.7.1.3: "an LSR operating in Downstream on
    /// Demand mode SHOULD NOT be expected to send unsolicited mapping
    /// advertisements") - and answers them through the section 3.5.8.1
    /// request path.
    pub fn advertise_mapping(&mut self, prefix: Prefix, label: GenericLabel) {
        // section 3.4.1.1: a prefix FEC carries no host bits on the wire (the
        // codec clears the padding in both directions) - normalize so
        // state keyed by this FEC matches what peers send back.
        let prefix = normalize_fec(prefix);
        let key = FecKey::new(prefix);
        self.lib.advertise(key, label);
        let peers: Vec<LdpId> = self
            .sessions
            .iter()
            .filter(|(_, st)| st.session.is_operational())
            .filter(|(_, st)| unsolicited_advertisements_allowed(st))
            // RFC 7552 section 7: an LSR MUST NOT send IPv6 bindings to a
            // legacy peer (an IPv4-transport session whose peer never
            // advertised the Dual-Stack capability).
            .filter(|(_, st)| !prefix.addr.is_ipv6() || st.af_v6 || st.peer_dual_stack)
            .map(|(k, _)| *k)
            .collect();
        for peer in peers {
            let message_id = self.alloc_id();
            if let Some(st) = self.sessions.get_mut(&peer) {
                st.session.send_label_mapping(LabelMappingMsg {
                    message_id,
                    fec: crate::tlv::Fec::prefix(prefix),
                    label,
                    hop_count: Some(crate::tlv::HopCount(1)),
                    path_vector: None,
                    request_message_id: None,
                    unknown_tlvs: Vec::new(),
                });
            }
            self.flush_session(peer, peer_conn_of(&self.sessions, peer));
        }
    }

    /// Withdraw a previously advertised binding from every peer.
    pub fn withdraw_mapping(&mut self, prefix: Prefix) {
        let prefix = normalize_fec(prefix);
        let key = FecKey::new(prefix);
        if self.lib.withdraw_advertised(&key).is_none() {
            return;
        }
        self.send_withdraw_all(prefix);
    }

    /// Reserve an embedder binding's label out of the transit label
    /// space - the runtime twin of the `reserved_labels` config
    /// [`LdpEngine::new`] consumes (a binding added after startup
    /// must be excluded from future allocation exactly as one
    /// present at startup is, or the same incoming label serves two
    /// FECs and their pop and swap state overwrite each other).
    ///
    /// A free label is reserved directly - that is the common case a
    /// reload-added binding hits (a value no live transit FEC holds),
    /// and the exact collision the API exists to prevent: without
    /// the reservation the allocator would later hand the same value
    /// to a transit FEC. A live transit allocation holding the value
    /// is displaced: the upstream advertisement is withdrawn, the
    /// FEC re-allocates a fresh label and re-advertises (the RFC
    /// 5036 section 3.5.7.1.1 label-change flow), and the swap event pair
    /// tells the embedder to move its dataplane state. A range that
    /// cannot re-serve the FEC tears it down instead, the
    /// `transit_on_unlearn` shape. Returns the displaced FEC, if any,
    /// for the log.
    pub fn reserve_binding_label(&mut self, label: GenericLabel) -> Option<Prefix> {
        // A value no live allocation holds: reserve it and be done -
        // nothing to displace, nothing to re-advertise.
        let Some(prefix) = self.transit_allocator.holder_of(label.0) else {
            self.transit_allocator.reserve(label.0);
            return None;
        };
        let old = self
            .transit_allocator
            .release(&prefix)
            .expect("holder_of answered an allocated FEC");
        self.transit_allocator.reserve(label.0);
        let nh = self.transit.get(&prefix).and_then(|fec| fec.nh);
        let Some(nh) = nh else {
            // No downstream binding (a race with a teardown that
            // had not reached the allocator yet): nothing was
            // advertised, so the release is the whole teardown.
            self.transit.remove(&prefix);
            self.events.push_back(EngineEvent::TransitSwapRemoved {
                prefix,
                in_label: old,
            });
            return Some(prefix);
        };
        match self.transit_allocator.allocate(prefix) {
            Some(fresh) => {
                self.withdraw_transit_mapping(prefix);
                if let Some(binding) = self
                    .transit
                    .get(&prefix)
                    .and_then(|fec| fec.bindings.get(&nh).cloned())
                {
                    let message_id = self.alloc_id();
                    self.advertise_transit(prefix, fresh, nh, &binding, message_id);
                }
                if let Some(next_hop) = self.peer_reach_addr(nh) {
                    // The embedder's swap route moves to the fresh
                    // in-label: the removal event clears the old one,
                    // this event installs the new.
                    self.events.push_back(EngineEvent::TransitSwapRemoved {
                        prefix,
                        in_label: old,
                    });
                    let out_label = self
                        .transit
                        .get(&prefix)
                        .and_then(|fec| fec.bindings.get(&nh))
                        .map(|b| b.label);
                    if let Some(out_label) = out_label {
                        self.events.push_back(EngineEvent::TransitSwapChanged {
                            prefix,
                            in_label: fresh,
                            next_hop,
                            out_label,
                        });
                    }
                }
                Some(prefix)
            }
            None => {
                // The range cannot re-serve the displaced FEC: the
                // teardown shape - withdraw upstream, drop the FEC,
                // release the reflected bindings.
                let reflected: Vec<(LdpId, GenericLabel)> = self
                    .transit
                    .get(&prefix)
                    .map(|fec| fec.bindings.iter().map(|(&id, b)| (id, b.label)).collect())
                    .unwrap_or_default();
                self.transit.remove(&prefix);
                self.withdraw_transit_mapping(prefix);
                for (id, out_label) in reflected {
                    if self.lib.unlearn(id, &FecKey::new(prefix)).is_some() {
                        let message_id = self.alloc_id();
                        if let Some(st) = self.sessions.get_mut(&id) {
                            st.session.send_label_release(LabelReleaseMsg {
                                message_id,
                                fec: crate::tlv::Fec::prefix(prefix),
                                label: Some(out_label),
                                status: None,
                                unknown_tlvs: Vec::new(),
                            });
                        }
                        self.flush_session(id, peer_conn_of(&self.sessions, id));
                    }
                }
                self.events
                    .push_back(EngineEvent::TransitLabelExhausted { prefix });
                self.events.push_back(EngineEvent::TransitSwapRemoved {
                    prefix,
                    in_label: old,
                });
                Some(prefix)
            }
        }
    }

    /// Label Withdraw for a FEC to every operational peer, without
    /// consulting the advertised LIB half - the transit teardown path
    /// (a transit allocation is engine state, not an embedder
    /// advertisement, so `withdraw_mapping` would early-return).
    fn withdraw_transit_mapping(&mut self, prefix: Prefix) {
        self.send_withdraw_all(normalize_fec(prefix));
    }

    /// The message flow of both withdraw flavors.
    fn send_withdraw_all(&mut self, prefix: Prefix) {
        let peers: Vec<LdpId> = self
            .sessions
            .iter()
            .filter(|(_, st)| st.session.is_operational())
            .map(|(k, _)| *k)
            .collect();
        for peer in peers {
            let message_id = self.alloc_id();
            if let Some(st) = self.sessions.get_mut(&peer) {
                st.session.send_label_withdraw(LabelWithdrawMsg {
                    message_id,
                    fec: crate::tlv::Fec::prefix(prefix),
                    label: None,
                    unknown_tlvs: Vec::new(),
                });
            }
            self.flush_session(peer, peer_conn_of(&self.sessions, peer));
        }
    }

    // ------------------------------------------------------------------
    // Transit-LSR label allocation (RFC 5036 section 3.5.7.1.1)
    // ------------------------------------------------------------------

    /// The advertised attributes for a transit mapping propagated from
    /// the next hop's binding: the section 3.4.4.1 incremented hop count
    /// (unknown stays unknown; 0 on the wire means unknown) and - when
    /// Loop Detection is configured - the section A.2.6.4 Path Vector extended
    /// with our own LSR Id (a received mapping without a Path Vector
    /// gets a length-1 vector with just our Id). See
    /// [`TransitAttributes`] for the two ways the propagation can fail.
    fn transit_advertised_attributes(&self, binding: &PeerBinding) -> TransitAttributes {
        let hop_count = match binding.hop_count {
            None | Some(0) => None,
            // Cannot increment past the wire maximum - do not
            // propagate (section A.1.1.2.3: the LSR MUST NOT advertise the
            // FEC with a hop count over the maximum).
            Some(255) => return TransitAttributes::HopCountCeiling,
            Some(h) => Some(crate::tlv::HopCount(h + 1)),
        };
        let path_vector = if self.cfg.loop_detection {
            let mut pv = binding.path_vector.clone();
            // section 3.5.3 PVLim: appending our own LSR Id onto a vector
            // already at the limit would put limit+1 on the wire -
            // the receiving LSR judges that vector as a loop under its
            // own section 3.5.3 rule. The local verdict comes first: behave
            // as if a loop had been detected for the FEC.
            if pv.len() >= self.cfg.path_vector_limit as usize {
                return TransitAttributes::LoopDetected;
            }
            pv.push(u32::from_be_bytes(self.cfg.local_id.lsr_id));
            Some(crate::tlv::PathVector(pv))
        } else {
            None
        };
        TransitAttributes::Attach {
            hop_count,
            path_vector,
        }
    }

    /// Transit bookkeeping after a new or changed binding for `prefix`
    /// arrived from `peer` (the LIB already recorded it). Allocates
    /// the local label on first sight, re-advertises upstream per
    /// section 3.5.7.1.1 (#5a first mapping, #5c attribute change, #3 next-hop
    /// change with Loop Detection) and surfaces the dataplane swap
    /// state to the embedder. `message_id` is the mapping's wire
    /// message id, referenced by a section 3.5.3 PVLim loop verdict's
    /// release.
    fn transit_on_learn(
        &mut self,
        peer: LdpId,
        prefix: Prefix,
        label: GenericLabel,
        hop_count: Option<u8>,
        path_vector: Option<&[u32]>,
        message_id: u32,
    ) {
        if !self.cfg.transit_allocation {
            return;
        }
        // FECs we already advertise are egress FECs (local bindings) -
        // no transit allocation for them.
        if self.lib.advertised_label(&FecKey::new(prefix)).is_some() {
            return;
        }
        self.transit_seq += 1;
        let seq = self.transit_seq;
        let binding = PeerBinding {
            label,
            hop_count,
            path_vector: path_vector.unwrap_or_default().to_vec(),
            received_seq: seq,
        };
        let (prev_nh, prev_nh_binding) = {
            let fec = self.transit.entry(prefix).or_default();
            let prev_nh = fec.nh;
            let prev_nh_binding = prev_nh.and_then(|nh| fec.bindings.get(&nh)).cloned();
            let same_attrs = prev_nh_binding
                .as_ref()
                .map(|old| old.same_wire_attrs(&binding))
                .unwrap_or(false);
            fec.bindings.insert(peer, binding);
            // section 3.5.7.1.1 next-hop model: the first peer that advertised
            // the FEC becomes (and stays) the next hop.
            if fec.nh.is_none() {
                fec.nh = Some(peer);
            }
            (prev_nh, if same_attrs { prev_nh_binding } else { None })
        };
        let is_first = prev_nh.is_none();
        let nh = match self.transit.get(&prefix).and_then(|fec| fec.nh) {
            Some(nh) => nh,
            None => return,
        };
        let nh_binding = match self
            .transit
            .get(&prefix)
            .and_then(|fec| fec.bindings.get(&nh))
        {
            Some(b) => b.clone(),
            None => return,
        };
        // Allocate the local label (idempotent) or give up on the FEC.
        let local = if let Some(l) = self.transit_allocator.label_of(&prefix) {
            l
        } else {
            match self.transit_allocator.allocate(prefix) {
                Some(l) => {
                    if let Some(fec) = self.transit.get_mut(&prefix) {
                        fec.allocated_seq = Some(seq);
                    }
                    l
                }
                None => {
                    self.transit.remove(&prefix);
                    self.events
                        .push_back(EngineEvent::TransitLabelExhausted { prefix });
                    return;
                }
            }
        };
        // section 3.5.7.1.1 #5a (first mapping from the downstream next hop)
        // and #5c (the next hop's attributes changed): re-advertise.
        // `prev_nh_binding` was nulled above exactly when the next
        // hop's wire attributes changed.
        let nh_binding_changed = prev_nh_binding.is_none();
        if is_first || nh_binding_changed {
            self.advertise_transit(prefix, local, peer, &nh_binding, message_id);
        }
        // Dataplane swap state: new FEC, or the next hop's label (or
        // identity) changed. A section 3.5.3 PVLim verdict inside the
        // advertisement path tears the FEC down - no swap state for
        // a FEC just judged looped.
        if !self.transit.contains_key(&prefix) {
            return;
        }
        if is_first || (peer == nh && nh_binding_changed) {
            if let Some(next_hop) = self.peer_reach_addr(nh) {
                self.events.push_back(EngineEvent::TransitSwapChanged {
                    prefix,
                    in_label: local,
                    next_hop,
                    out_label: nh_binding.label,
                });
            }
        }
    }

    /// Transit bookkeeping after the binding for `prefix` from `peer`
    /// went away (withdraw, release-on-loop, session teardown).
    /// Re-selects the next hop or - when this was the last downstream
    /// binding - withdraws the upstream advertisement and releases the
    /// local label.
    fn transit_on_unlearn(&mut self, peer: LdpId, prefix: Prefix) {
        if !self.cfg.transit_allocation {
            return;
        }
        let Some(fec) = self.transit.get_mut(&prefix) else {
            return;
        };
        if fec.bindings.remove(&peer).is_none() {
            return;
        }
        let was_nh = fec.nh == Some(peer);
        if was_nh {
            // The next hop's binding is gone. Fall back to the lowest
            // LDP Id among the *non-reflected* remaining peers (their
            // mapping predates our own allocation - see `TransitFec`).
            let allocated_seq = fec.allocated_seq.unwrap_or(u64::MAX);
            fec.nh = fec
                .bindings
                .iter()
                .find(|(_, b)| b.received_seq < allocated_seq)
                .map(|(&id, _)| id);
        }
        let Some(nh) = fec.nh else {
            // No usable downstream binding remains: undo the whole
            // transit LSP - release the local label, withdraw the
            // upstream advertisement, and release the reflected
            // bindings we no longer trust as next-hop candidates.
            let reflected: Vec<(LdpId, GenericLabel)> = self
                .transit
                .get(&prefix)
                .map(|fec| fec.bindings.iter().map(|(&id, b)| (id, b.label)).collect())
                .unwrap_or_default();
            self.transit.remove(&prefix);
            if let Some(in_label) = self.transit_allocator.release(&prefix) {
                self.withdraw_transit_mapping(prefix);
                for (id, label) in reflected {
                    if self.lib.unlearn(id, &FecKey::new(prefix)).is_some() {
                        let message_id = self.alloc_id();
                        if let Some(st) = self.sessions.get_mut(&id) {
                            st.session.send_label_release(LabelReleaseMsg {
                                message_id,
                                fec: crate::tlv::Fec::prefix(prefix),
                                label: Some(label),
                                status: None,
                                unknown_tlvs: Vec::new(),
                            });
                        }
                        self.flush_session(id, peer_conn_of(&self.sessions, id));
                    }
                }
                self.events
                    .push_back(EngineEvent::TransitSwapRemoved { prefix, in_label });
            }
            return;
        };
        let Some(local) = self.transit_allocator.label_of(&prefix) else {
            return;
        };
        let nh_binding = match self
            .transit
            .get(&prefix)
            .and_then(|fec| fec.bindings.get(&nh))
        {
            Some(b) => b.clone(),
            None => return,
        };
        // The next hop moved to a different peer: its attributes are
        // what we now advertise upstream (section 3.5.7.1.1 #5c/#3).
        if was_nh {
            self.advertise_transit(prefix, local, nh, &nh_binding, 0);
            // The advertisement path may have torn the FEC down - a
            // section 3.5.3 PVLim loop verdict releases the binding and
            // cascades - in which case no swap state remains.
            if !self.transit.contains_key(&prefix) {
                return;
            }
            if let Some(next_hop) = self.peer_reach_addr(nh) {
                self.events.push_back(EngineEvent::TransitSwapChanged {
                    prefix,
                    in_label: local,
                    next_hop,
                    out_label: nh_binding.label,
                });
            }
        }
    }

    /// Treat the FEC as looped toward `source`, the peer the binding was
    /// learned from (section 3.4.5.1.2's loop verdict): stop using the label -
    /// unlearn the mapping and unsplice the transit state - answer with
    /// a Label Release carrying the Loop Detected Status TLV, and
    /// surface the verdict. The RFC 5036 section 3.5.3 PVLim rule ("the LSR
    /// will behave as if a loop had been detected for the FEC in
    /// question") and the section 2.8 receive-side checks both land here.
    fn fec_loop_detected(
        &mut self,
        source: LdpId,
        prefix: Prefix,
        label: GenericLabel,
        message_id: u32,
        reason: &'static str,
    ) {
        let key = FecKey::new(prefix);
        // section 3.4.5.1.2 step 3: unsplice the LSP - drop the mapping
        // learned for this FEC.
        if self.lib.unlearn(source, &key).is_some() {
            self.transit_on_unlearn(source, prefix);
        }
        let release_id = self.alloc_id();
        if let Some(st) = self.sessions.get_mut(&source) {
            st.session
                .send_label_release(crate::message::LabelReleaseMsg {
                    message_id: release_id,
                    fec: crate::tlv::Fec::prefix(prefix),
                    label: Some(label),
                    status: Some(crate::tlv::Status {
                        code: StatusCode::LOOP_DETECTED,
                        message_id,
                        message_type: MessageType::LabelMapping as u16,
                    }),
                    unknown_tlvs: Vec::new(),
                });
        }
        self.flush_session(source, peer_conn_of(&self.sessions, source));
        self.events.push_back(EngineEvent::LoopDetected {
            peer_id: source,
            prefix,
            reason,
        });
    }

    /// Advertise a transit label for `prefix` to every operational
    /// peer that accepts unsolicited advertisements - a DoD session
    /// asks (section 3.5.7.1.3) and is answered by the request path - with
    /// the section 3.4.4.1/A.2.6 propagated attributes. `source` is the
    /// peer the propagated binding was learned from and `message_id`
    /// the wire message that carried it: a section 3.5.3 PVLim breach during
    /// the preparation behaves as if a loop had been detected for the
    /// FEC - the binding is released toward its source with the Loop
    /// Detected verdict, unlearned, and surfaced.
    fn advertise_transit(
        &mut self,
        prefix: Prefix,
        local: GenericLabel,
        source: LdpId,
        nh: &PeerBinding,
        message_id: u32,
    ) {
        let (hop_count, path_vector) = match self.transit_advertised_attributes(nh) {
            TransitAttributes::Attach {
                hop_count,
                path_vector,
            } => (hop_count, path_vector),
            TransitAttributes::LoopDetected => {
                self.fec_loop_detected(source, prefix, nh.label, message_id, PV_LIMIT_REASON);
                return;
            }
            // section A.1.1.2.3: the hop count cannot be propagated - stop
            // here, silently.
            TransitAttributes::HopCountCeiling => return,
        };
        let peers: Vec<LdpId> = self
            .sessions
            .iter()
            .filter(|(_, st)| st.session.is_operational())
            .filter(|(_, st)| unsolicited_advertisements_allowed(st))
            // RFC 7552 section 7: an LSR MUST NOT send IPv6 bindings to a
            // legacy peer (an IPv4-transport session whose peer never
            // advertised the Dual-Stack capability).
            .filter(|(_, st)| !prefix.addr.is_ipv6() || st.af_v6 || st.peer_dual_stack)
            .map(|(k, _)| *k)
            .collect();
        for peer in peers {
            let message_id = self.alloc_id();
            if let Some(st) = self.sessions.get_mut(&peer) {
                st.session.send_label_mapping(LabelMappingMsg {
                    message_id,
                    fec: crate::tlv::Fec::prefix(prefix),
                    label: local,
                    hop_count,
                    path_vector: path_vector.clone(),
                    request_message_id: None,
                    unknown_tlvs: Vec::new(),
                });
            }
            self.flush_session(peer, peer_conn_of(&self.sessions, peer));
        }
    }

    /// Whether the bindings of a failed session are retained (RFC
    /// 3478 section 3.3): the peer advertised the FT Session TLV and the
    /// failure was unexpected. A deliberate Shutdown means the peer is
    /// going away on purpose; local shutdowns and pre-operational
    /// errors are never covered.
    fn gr_should_retain(
        &self,
        reason: SessionDownReason,
        peer_gr: Option<crate::tlv::FtSessionParams>,
    ) -> bool {
        let unexpected = matches!(
            reason,
            SessionDownReason::TransportClosed | SessionDownReason::KeepAliveExpired
        );
        unexpected && self.cfg.graceful_restart && peer_gr.is_some()
    }

    /// The session with `peer` is operational again while its bindings
    /// are retained (RFC 3478 section 3.3): the peer's fresh Recovery Time
    /// decides between recovery (keep the stale bindings for
    /// min(recovery, Maximum Recovery Time) and let the peer's
    /// re-advertisements refresh them) and immediate deletion (zero
    /// Recovery Time - the peer did not preserve its forwarding
    /// state).
    fn gr_on_session_up(
        &mut self,
        now: Instant,
        peer: LdpId,
        peer_gr: Option<crate::tlv::FtSessionParams>,
    ) {
        let Some(stale) = self.gr_stale.remove(&peer) else {
            // Bindings for the peer were purged while the session was
            // down (the reconnect window expired) - or there never
            // were any: normal (re)learning applies.
            self.gr_recovering.remove(&peer);
            return;
        };
        let recovery_ms = peer_gr.map(|g| g.recovery_ms as u64).unwrap_or(0);
        if recovery_ms == 0 {
            // section 3.3: "the LSR SHOULD immediately delete all the stale
            // label-FEC bindings received from that neighbor" - the
            // peer did not preserve its forwarding state. Surface the
            // withdrawals so the embedder reverts the dataplane; the
            // peer's fresh re-advertisements re-learn everything.
            let prefixes = self.gr_purge_stale(peer, stale.fecs);
            if !prefixes.is_empty() {
                self.events.push_back(EngineEvent::MappingWithdrawn {
                    peer_id: peer,
                    prefixes,
                });
            }
            self.gr_recovering.remove(&peer);
            return;
        }
        let window = recovery_ms.min(self.cfg.gr_max_recovery_ms);
        let deadline = Instant::from_millis(now.as_millis() + window);
        self.gr_recovering.insert(
            peer,
            GrRecoveryState {
                fecs: stale.fecs,
                deadline,
            },
        );
    }

    /// A mapping arrived from a peer in recovery: refresh the stale
    /// entry (section 3.3 (b)/(c)) - the LIB update already happened.
    fn gr_on_mapping_received(&mut self, peer: LdpId, prefix: Prefix) {
        if let Some(rec) = self.gr_recovering.get_mut(&peer) {
            rec.fecs.remove(&FecKey::new(prefix));
        }
        // A fresh mapping from a session that just re-established
        // while the stale set is still pending is treated the same
        // way once recovery starts (the SessionUp handler moves the
        // whole set).
    }

    /// Expire the RFC 3478 timers: reconnect windows of peers that
    /// never came back, and recovery windows of peers that did not
    /// refresh every binding in time. Returns the purge events.
    fn gr_tick(&mut self, now: Instant) {
        let now_ms = now.as_millis();
        let expired_reconnect: Vec<LdpId> = self
            .gr_stale
            .iter()
            .filter(|(_, st)| st.deadline.as_millis() <= now_ms)
            .map(|(k, _)| *k)
            .collect();
        for peer in expired_reconnect {
            let stale = self.gr_stale.remove(&peer).expect("just checked");
            let prefixes = self.gr_purge_stale(peer, stale.fecs);
            if !prefixes.is_empty() {
                self.events.push_back(EngineEvent::MappingWithdrawn {
                    peer_id: peer,
                    prefixes,
                });
            }
        }
        let expired_recovery: Vec<LdpId> = self
            .gr_recovering
            .iter()
            .filter(|(_, st)| st.deadline.as_millis() <= now_ms)
            .map(|(k, _)| *k)
            .collect();
        for peer in expired_recovery {
            let rec = self.gr_recovering.remove(&peer).expect("just checked");
            let prefixes = self.gr_purge_stale(peer, rec.fecs);
            if !prefixes.is_empty() {
                self.events.push_back(EngineEvent::MappingWithdrawn {
                    peer_id: peer,
                    prefixes,
                });
            }
        }
    }

    /// Remove `fecs` from a peer's LIB and transit state (the
    /// dataplane mirror goes away with the MappingWithdrawn events the
    /// caller emits).
    fn gr_purge_stale(&mut self, peer: LdpId, fecs: BTreeSet<FecKey>) -> Vec<Prefix> {
        let mut prefixes = Vec::new();
        for fec in fecs {
            if self.lib.unlearn(peer, &fec).is_some() {
                prefixes.push(fec.prefix);
            }
        }
        for prefix in prefixes.clone() {
            self.transit_on_unlearn(peer, prefix);
        }
        prefixes
    }

    /// Purge every trace of `peer` after a non-retaining teardown: the
    /// LIB bindings, the graceful-restart bookkeeping and the FEC
    /// bookkeeping for every transit prefix. Every deliberate
    /// teardown path funnels here so a session can never die with a
    /// binding, a data-plane swap or a local label left behind
    /// (section 3.5.7.1.1: a lost downstream binding needs the next-hop
    /// re-selection and, on the last one, the upstream withdrawal).
    fn purge_peer_state(&mut self, peer: LdpId) {
        self.gr_stale.remove(&peer);
        self.gr_recovering.remove(&peer);
        self.lib.unlearn_peer(peer);
        let prefixes: Vec<Prefix> = self.transit.keys().copied().collect();
        for prefix in prefixes {
            self.transit_on_unlearn(peer, prefix);
        }
    }

    /// The FT Session TLV timers to advertise (RFC 3478 section 2), when
    /// graceful restart is configured.
    fn gr_advise(&self) -> Option<crate::session::GrAdvise> {
        if !self.cfg.graceful_restart {
            return None;
        }
        Some(crate::session::GrAdvise {
            reconnect_ms: self.cfg.gr_reconnect_ms,
            recovery_ms: self.cfg.gr_recovery_ms,
        })
    }

    /// The address the data plane toward `peer` is sent to. For a Link
    /// adjacency that is the Hello source - the directly connected
    /// neighbor itself, which is the LSP next hop: label mappings
    /// follow the hop-by-hop route (RFC 5036 section 2.6.1.2), and the
    /// labeled frame must leave toward the LSR that advertised the
    /// label. The peer's *transport* address would only coincide with
    /// it when the peer puts its interface address in the Transport
    /// Address TLV; a loopback transport (the FRR `mpls ldp router-id
    /// lo` convention) is not an LSP next hop and, not being on-link,
    /// is rejected as a gateway by the kernel's MPLS/IP route install.
    /// For a Targeted adjacency the peer is remote by definition: its
    /// transport address is the right target and the embedder resolves
    /// it against the routing table.
    fn peer_reach_addr(&self, peer: LdpId) -> Option<IpAddr> {
        let adjs = self.discovery.adjacencies();
        let adj = adjs
            .iter()
            .find(|a| a.peer_id == peer && a.kind == DiscoveryKind::Link)
            .or_else(|| adjs.iter().find(|a| a.peer_id == peer))?;
        Some(match adj.kind {
            DiscoveryKind::Link => adj.source,
            DiscoveryKind::Targeted => adj.transport_addr,
        })
    }

    /// Queue a link Hello (basic discovery, RFC 5036 section 3.5.2) to `dest`.
    ///
    /// The engine schedules *targeted* Hellos itself, but link Hellos
    /// are interface-scoped: the embedder owns the interfaces, so it
    /// calls this on its discovery cadence (at most one Hello per
    /// hold-time third, section 3.5.2.1) per attached link and transmits the
    /// drained datagram with an IP TTL of 1. `dest` is the link's
    /// all-routers multicast group (224.0.0.2 / ff02::2) or a unicast
    /// address for testing.
    pub fn send_link_hello(&mut self, dest: IpAddr) {
        // Per-family transport TLV + the RFC 7552 Dual-Stack
        // capability on dual-stack speakers; None = no local address
        // in the destination family (skip - e.g. an IPv6 multicast
        // Hello from a single-stack IPv4 speaker).
        if let Some(message) = self.discovery.build_hello(&dest, false) {
            let pdu = LdpPdu {
                defects: Vec::new(),
                version: LDP_VERSION,
                sender: self.cfg.local_id,
                messages: vec![LdpMessage::Hello(message)],
            };
            let bytes = self.encode_pdu(&pdu);
            self.out_udp.push((dest, bytes));
        }
    }

    /// Send a targeted Shutdown to one peer and tear the session down.
    pub fn shutdown_peer(&mut self, now: Instant, peer: LdpId) {
        if let Some(st) = self.sessions.remove(&peer) {
            let conn = st.conn;
            let mut session = st.session;
            let max_pdu_len = Self::effective_max_pdu(&session);
            let down_events = session.shutdown(now);
            let outgoing = session.drain_outgoing();
            self.absorb_session_events(now, peer, conn, down_events);
            self.encode_outgoing(conn, outgoing, max_pdu_len);
            self.events.push_back(EngineEvent::CloseConnection(conn));
            // The absorb above already ran the full purge (bindings
            // + transit FECs).
        }
    }

    // ------------------------------------------------------------------
    // Output
    // ------------------------------------------------------------------

    /// Drain outbound UDP datagrams (dest, bytes).
    pub fn drain_udp(&mut self) -> Vec<(IpAddr, Vec<u8>)> {
        core::mem::take(&mut self.out_udp)
    }

    /// Drain outbound TCP bytes for one connection.
    pub fn drain_tcp(&mut self, conn: u64) -> Vec<u8> {
        self.out_bufs.remove(&conn).unwrap_or_default()
    }

    /// Drain every pending TCP payload (conn, bytes).
    pub fn drain_tcp_all(&mut self) -> Vec<(u64, Vec<u8>)> {
        let conns: Vec<u64> = self.out_bufs.keys().copied().collect();
        let mut out = Vec::new();
        for c in conns {
            if let Some(b) = self.out_bufs.remove(&c) {
                if !b.is_empty() {
                    out.push((c, b));
                }
            }
        }
        out
    }

    /// Take the queued events.
    pub fn take_events(&mut self) -> Vec<EngineEvent> {
        self.events.drain(..).collect()
    }

    /// Take at most `cap` queued events, in queue order. Events beyond
    /// `cap` stay queued at the front, order preserved, so a caller
    /// draining into a bounded buffer loses nothing: repeated calls
    /// with `cap = 1` deliver every event in the order the engine
    /// queued them.
    pub fn take_events_up_to(&mut self, cap: usize) -> Vec<EngineEvent> {
        let n = self.events.len().min(cap);
        self.events.drain(..n).collect()
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_message_id;
        self.next_message_id = self.next_message_id.wrapping_add(1);
        id
    }

    /// Move queued session messages onto the connection's output
    /// buffer, wrapped in PDUs.
    fn flush_session(&mut self, peer: LdpId, conn: u64) {
        let (max_pdu_len, outgoing) = match self.sessions.get_mut(&peer) {
            Some(st) => {
                let max_pdu_len = Self::effective_max_pdu(&st.session);
                (max_pdu_len, st.session.drain_outgoing())
            }
            None => return,
        };
        self.encode_outgoing(conn, outgoing, max_pdu_len);
    }

    /// Encode drained session messages onto a connection, wrapped in
    /// PDUs and split so no PDU exceeds `max_pdu_len` (section 3.5.3 - a PDU
    /// longer than the negotiated Max PDU Length is a fatal error at
    /// the receiver).
    fn encode_outgoing(&mut self, conn: u64, outgoing: Vec<LdpMessage>, max_pdu_len: u16) {
        if outgoing.is_empty() {
            return;
        }
        // The PDU length field counts the 6-octet LDP Identifier plus
        // the messages (section 3.2).
        let max_body = (max_pdu_len as usize).saturating_sub(6);
        let mut scratch = core::mem::take(&mut self.enc_scratch);
        let mut pdus: Vec<Vec<u8>> = Vec::new();
        let mut cur: Vec<u8> = Vec::new();
        let mut body = 0usize; // message octets packed into `cur`
        for msg in outgoing {
            let n = encode_message_scratched(&mut scratch, &msg);
            if n == 0 {
                continue;
            }
            if n > max_body {
                // section 3.5.3: a PDU longer than the negotiated Max PDU
                // Length is a fatal error at the receiver, and LDP
                // has no message fragmentation - a message that
                // cannot fit a whole PDU never goes out. The packing
                // below would otherwise have sent it as a single
                // over-limit PDU (the `!cur.is_empty()` close guard
                // lets an empty PDU grow past the cap), and the peer
                // would have torn the session down for it.
                self.events.push_back(EngineEvent::MessageDiscarded {
                    conn,
                    message_type: msg.message_type(),
                    len: n,
                    max_pdu_len,
                });
                continue;
            }
            if body + n > max_body && !cur.is_empty() {
                close_pdu(&mut cur, body);
                pdus.push(core::mem::take(&mut cur));
                body = 0;
            }
            if cur.is_empty() {
                // PDU header: Version, length placeholder, sender LDP
                // Id - mirroring `LdpCodec::encode` (section 3.2).
                cur.extend_from_slice(&crate::pdu::LDP_VERSION.to_be_bytes());
                cur.extend_from_slice(&[0u8, 0u8]);
                cur.extend_from_slice(&self.cfg.local_id.as_bytes());
            }
            cur.extend_from_slice(&scratch[..n]);
            body += n;
        }
        if !cur.is_empty() {
            close_pdu(&mut cur, body);
            pdus.push(cur);
        }
        self.enc_scratch = scratch;
        let out = self.out_bufs.entry(conn).or_default();
        for pdu in pdus {
            out.extend_from_slice(&pdu);
        }
    }

    fn encode_pdu(&mut self, pdu: &LdpPdu) -> Vec<u8> {
        let mut scratch = core::mem::take(&mut self.enc_scratch);
        scratch.clear();
        scratch.resize(scratch.capacity().max(4096), 0);
        let mut w = WriteBuf::new(&mut scratch);
        let _ = self.codec.encode(pdu, &mut w);
        let bytes = Vec::from(w.written());
        self.enc_scratch = scratch;
        bytes
    }

    /// The effective outbound PDU cap for a session: the negotiated
    /// Max PDU Length once known, the 4096 default otherwise (section 3.5.3).
    fn effective_max_pdu(session: &crate::session::LdpSession) -> u16 {
        session
            .negotiated()
            .map(|n| n.max_pdu_len)
            .unwrap_or(crate::pdu::DEFAULT_MAX_PDU_LEN)
    }

    /// RFC 5036 A.2.6 `Check_Received_Attributes` (section 3.4.4.1 / section
    /// 2.8): when Loop Detection is configured, a received Label Mapping or
    /// Label Request carrying a Hop Count over `hop_count_limit` (a value of 0
    /// means unknown and is never enforced), or a Path Vector containing our
    /// own LSR Id or longer than `path_vector_limit`, has traversed a loop.
    /// Returns the reason for the event log when the message must be rejected,
    /// `None` when it may be processed (also `None` when Loop Detection is off
    /// -- the TLVs are then informational only).
    fn check_received_attributes(
        &self,
        hop_count: Option<crate::tlv::HopCount>,
        path_vector: Option<&crate::tlv::PathVector>,
    ) -> Option<&'static str> {
        if !self.cfg.loop_detection {
            return None;
        }
        let own = u32::from_be_bytes(self.cfg.local_id.lsr_id);
        if let Some(hc) = hop_count {
            // section 3.4.4.1: a count of 0 is "unknown" - incrementing and
            // enforcing it would reject every mapping; the RFC treats
            // only known values over the maximum as a loop.
            if hc.0 != 0 && hc.0 > self.cfg.hop_count_limit {
                return Some("hop count exceeds the configured maximum");
            }
        }
        if let Some(pv) = path_vector {
            if pv.0.contains(&own) {
                return Some("path vector contains the local LSR Id");
            }
            if pv.0.len() > self.cfg.path_vector_limit as usize {
                return Some("path vector exceeds the maximum allowable length");
            }
        }
        None
    }
}

fn peer_conn_of(sessions: &BTreeMap<LdpId, LdpSessionState>, peer: LdpId) -> u64 {
    sessions.get(&peer).map(|st| st.conn).unwrap_or(0)
}

/// section 3.5.3 advertisement-discipline resolution and section 3.5.7.1.3's
/// rule: unsolicited label mappings ride only a session negotiated Downstream
/// Unsolicited. A session negotiated Downstream On Demand must not be sent
/// unsolicited mappings - the upstream peer requests and the section 3.5.8.1
/// answer path serves it. A session not yet negotiated is never a mapping
/// destination (nothing sends below OPERATIONAL), so the default is permissive.
fn unsolicited_advertisements_allowed(st: &LdpSessionState) -> bool {
    st.session
        .negotiated()
        .map(|n| n.advertisement != crate::pdu::AdvertisementMode::DownstreamOnDemand)
        .unwrap_or(true)
}

/// The wire form of a prefix FEC (section 3.4.1.1): host bits beyond the
/// prefix length are padding, so the codec layer keeps them off the
/// wire in both directions. Normalize locally so state keyed by the
/// FEC matches what the peers send back regardless of the spelling an
/// embedder handed in.
fn normalize_fec(prefix: Prefix) -> Prefix {
    prefix.normalized()
}

/// Encode one message into `scratch` and return its wire size
/// (message header + body). The scratch grows by doubling until the
/// message fits; 0 means the message cannot fit any LDP message
/// bounds (u16 length field) and is dropped.
fn encode_message_scratched(scratch: &mut Vec<u8>, msg: &LdpMessage) -> usize {
    loop {
        scratch.clear();
        let cap = scratch.capacity().max(1024);
        scratch.resize(cap, 0);
        let mut w = WriteBuf::new(scratch);
        match crate::message::encode_message(msg, &mut w) {
            Ok(n) => return n,
            Err(_) if cap < 65_540 => scratch.reserve_exact(cap * 2),
            Err(_) => return 0,
        }
    }
}

/// Patch the PDU length field: 6-octet LDP Id plus the packed body.
fn close_pdu(cur: &mut [u8], body: usize) {
    let pdu_len = 6u32 + body as u32;
    if let Some(slot) = cur.get_mut(2..4) {
        slot.copy_from_slice(&(pdu_len as u16).to_be_bytes());
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::pdu::DEFAULT_LINK_HELLO_HOLD;
    use crate::tlv::TransportAddress;
    use lr_core::buf::ReadBuf;
    use lr_core::codec::Decoder;

    #[test]
    fn reserve_binding_label_reserves_a_free_label() {
        // The reload twin of the startup `reserved_labels` seeding,
        // for the common shape a reload-added binding hits: a label
        // no live transit FEC holds. The reservation must actually
        // land in the allocator - before the fix the `holder_of`
        // lookup failed, the `?` returned early, and the value stayed
        // available for a later transit allocation: one incoming
        // label, two FECs.
        let local = LdpId::new([3, 3, 3, 3], 0);
        let mut cfg = LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 3]));
        cfg.label_min = 16;
        cfg.label_max = 64;
        let mut engine = LdpEngine::new(cfg);
        // Label 16 is free: nothing is displaced, the call reserves.
        assert_eq!(engine.reserve_binding_label(GenericLabel(16)), None);
        // The value never serves a transit FEC afterwards: the first
        // allocation walks past it to 17, and the allocator's public
        // view reports the reservation as used.
        let p1 = Prefix::new_v4([10, 1, 0, 0], 24);
        let first = engine
            .transit_allocator
            .allocate(p1)
            .expect("range holds labels");
        assert_eq!(
            first,
            GenericLabel(17),
            "label 16 was reserved for the binding"
        );
    }

    #[test]
    fn a_message_that_cannot_fit_a_pdu_is_dropped_not_sent() {
        // RFC 5036 section 3.5.3: a PDU longer than the negotiated Max PDU
        // Length is a fatal error at the receiver, and LDP defines no
        // message fragmentation - a single message whose encoded form
        // exceeds the PDU body budget must never go out. The old
        // packing only closed a PDU on overflow when one was already
        // open (the `!cur.is_empty()` guard), so an oversized first
        // message rode out as a single over-limit PDU and the peer
        // tore the session down. Red on main: the message went on the
        // wire and no event fired.
        let local = LdpId::new([1, 1, 1, 1], 0);
        let mut engine = LdpEngine::new(LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 1])));
        // 300 IPv4 addresses ~ 1.2 kB of Address List TLV - far past
        // the 250-octet body a 256-octet negotiated cap allows.
        let addresses = (1..=300u32)
            .map(|i| IpAddr::V4([10, 0, (i >> 8) as u8, (i & 0xff) as u8]))
            .collect();
        let msg = LdpMessage::Address(crate::message::AddressMsg {
            message_id: 1,
            addresses: AddressList { addresses },
            unknown_tlvs: Vec::new(),
        });
        engine.encode_outgoing(7, vec![msg], 256);
        let events = engine.take_events();
        assert!(
            matches!(
                events.as_slice(),
                [EngineEvent::MessageDiscarded {
                    conn: 7,
                    message_type,
                    len: 1200..,
                    max_pdu_len: 256,
                }] if *message_type == MessageType::Address as u16
            ),
            "the drop is reported with the shape that decided it, got {events:?}"
        );
        // Nothing went on the wire: no PDU the peer would reject.
        assert!(
            engine.out_bufs.get(&7).is_none_or(|v| v.is_empty()),
            "an over-limit PDU must not reach the connection buffer"
        );
    }

    #[test]
    fn a_fitting_message_still_reaches_the_wire_under_a_small_cap() {
        // The guard against over-dropping: a message that fits the
        // negotiated cap packs normally, PDU header and all.
        let local = LdpId::new([1, 1, 1, 1], 0);
        let mut engine = LdpEngine::new(LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 1])));
        let addresses = vec![IpAddr::V4([10, 0, 0, 1]), IpAddr::V4([10, 0, 0, 2])];
        let msg = LdpMessage::Address(crate::message::AddressMsg {
            message_id: 1,
            addresses: AddressList { addresses },
            unknown_tlvs: Vec::new(),
        });
        engine.encode_outgoing(7, vec![msg], 256);
        assert!(
            engine
                .take_events()
                .iter()
                .all(|e| !matches!(e, EngineEvent::MessageDiscarded { .. })),
            "a fitting message reports no discard"
        );
        let wire = engine.out_bufs.get(&7).expect("the PDU was queued");
        // PDU header: version(2) | length(2) | LDP Id(6). The length
        // field counts everything after itself (section 3.2), so the buffer
        // is four octets longer; it must stay inside the cap.
        let len = u16::from_be_bytes([wire[2], wire[3]]);
        assert_eq!(wire[..2], LDP_VERSION.to_be_bytes());
        assert!(len <= 256, "PDU length {len} must respect the cap");
        assert_eq!(wire.len(), usize::from(len) + 4);
    }

    #[test]
    fn link_hello_encodes_discovery_parameters() {
        let local = LdpId::new([1, 1, 1, 1], 0);
        let mut cfg = LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 1]));
        cfg.link_hello_hold = 15;
        let mut engine = LdpEngine::new(cfg);

        // Queue a link Hello to the all-routers multicast group and
        // decode what the embedder would transmit.
        engine.send_link_hello(IpAddr::V4([224, 0, 0, 2]));
        let out = engine.drain_udp();
        assert_eq!(out.len(), 1);
        let (dest, bytes) = &out[0];
        assert_eq!(*dest, IpAddr::V4([224, 0, 0, 2]));

        let mut read = ReadBuf::new(bytes);
        let pdu = LdpCodec.decode(&mut read).unwrap().unwrap();
        assert_eq!(pdu.sender, local);
        assert_eq!(pdu.messages.len(), 1);
        match &pdu.messages[0] {
            LdpMessage::Hello(hello) => {
                assert!(!hello.params.targeted, "a link Hello is not targeted");
                assert!(!hello.params.request_targeted);
                assert_eq!(hello.params.hold_time, DEFAULT_LINK_HELLO_HOLD);
                assert_eq!(
                    hello.transport_addr,
                    Some(TransportAddress(IpAddr::V4([10, 0, 0, 1]))),
                    "the Hello advertises the session transport address"
                );
            }
            other => panic!("expected a Hello, got {other:?}"),
        }
        // The drained queue is empty afterwards.
        assert!(engine.drain_udp().is_empty());
    }

    #[test]
    fn loop_check_gates_on_local_configuration() {
        // RFC 5036 section 2.8: the local configuration governs enforcement
        // (A.2.6 "Is Loop Detection configured on LSR?") - the D bit
        // is not negotiated.
        let local = LdpId::new([2, 2, 2, 2], 0);
        let mut cfg = LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 2]));
        cfg.loop_detection = true;
        cfg.hop_count_limit = 32;
        cfg.path_vector_limit = 32;
        let engine = LdpEngine::new(cfg);

        let own_pv = crate::tlv::PathVector(Vec::from([0x0202_0202]));
        let other_pv = crate::tlv::PathVector(Vec::from([0x0101_0101]));
        let long_pv = crate::tlv::PathVector(Vec::from([0x0a0a_0a0a; 33]));

        // Hop Count: over the limit is a loop; 0 is "unknown" (section 3.4.4.1)
        // and never enforced; within the limit is fine.
        assert_eq!(
            engine.check_received_attributes(Some(crate::tlv::HopCount(33)), None),
            Some("hop count exceeds the configured maximum")
        );
        assert_eq!(
            engine.check_received_attributes(Some(crate::tlv::HopCount(0)), None),
            None
        );
        assert_eq!(
            engine.check_received_attributes(Some(crate::tlv::HopCount(32)), None),
            None
        );

        // Path Vector: containing our own LSR Id or exceeding the
        // maximum length is a loop; another LSR's Id is fine.
        assert_eq!(
            engine.check_received_attributes(None, Some(&own_pv)),
            Some("path vector contains the local LSR Id")
        );
        assert_eq!(
            engine.check_received_attributes(None, Some(&long_pv)),
            Some("path vector exceeds the maximum allowable length")
        );
        assert_eq!(
            engine.check_received_attributes(None, Some(&other_pv)),
            None
        );

        // No attributes at all: nothing to reject.
        assert_eq!(engine.check_received_attributes(None, None), None);

        // With Loop Detection off, the same looping attributes are
        // informational only (section 2.8: "MUST if configured").
        let plain = LdpEngine::new(LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 2])));
        assert_eq!(
            plain.check_received_attributes(Some(crate::tlv::HopCount(255)), Some(&own_pv)),
            None
        );
    }

    #[test]
    fn self_hello_is_ignored() {
        let local = LdpId::new([1, 1, 1, 1], 0);
        let mut cfg = LdpEngineConfig::new(local, IpAddr::V4([127, 0, 0, 1]));
        cfg.targeted_peers = Vec::from([IpAddr::V4([127, 0, 0, 2])]);
        let mut engine = LdpEngine::new(cfg);

        // Take one of our own outgoing Hellos and feed it back as if a
        // loop or miswired host echoed it: no adjacency may form with
        // our own label space.
        engine.tick(Instant::from_millis(0));
        let echoed: Vec<(IpAddr, Vec<u8>)> = engine.drain_udp();
        assert!(!echoed.is_empty());
        for (_, bytes) in echoed {
            engine.feed_udp(Instant::from_millis(1), IpAddr::V4([127, 0, 0, 1]), &bytes);
        }
        assert!(
            engine.adjacencies().is_empty(),
            "own Hellos must not create adjacencies"
        );
        assert!(engine.take_events().is_empty());
    }

    // Regression for the two `SessionEvent` arms the engine used to silently
    // drop: `AddressWithdrawReceived` and `LabelAbortReceived` (RFC 5036
    // section 3.5.6 / section 3.5.9). The engine itself owns no per-peer
    // address database and no outstanding-Label-Request table, so the only
    // correct action is to forward the event to the embedder so the section
    // 3.5.6 / section 3.5.9 receiver-side bookkeeping can run there. The tests
    // call `absorb_session_events` directly - the e2e wire harness in
    // `tests/session_e2e.rs` covers the end-to-end path.
    fn engine_for_unit_test() -> LdpEngine {
        let local = LdpId::new([3, 3, 3, 3], 0);
        let cfg = LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 3]));
        LdpEngine::new(cfg)
    }

    #[test]
    fn address_withdraw_surfaces_engine_event() {
        let mut engine = engine_for_unit_test();
        let peer = LdpId::new([4, 4, 4, 4], 0);
        // section 3.5.6 withdraw: the peer previously advertised 10.0.0.1 and
        // 10.0.0.2 (via an Address message that arrived earlier); now
        // it withdraws both. The engine surfaces the verbatim list so
        // the embedder can drop them from its per-peer table.
        let addresses = AddressList {
            addresses: alloc::vec::Vec::from([
                IpAddr::V4([10, 0, 0, 1]),
                IpAddr::V4([10, 0, 0, 2]),
            ]),
        };
        let down = engine.absorb_session_events(
            Instant::from_millis(0),
            peer,
            1,
            alloc::vec::Vec::from([SessionEvent::AddressWithdrawReceived(addresses.clone())]),
        );
        assert!(!down, "a withdraw is not a session-down trigger");
        let events = engine.take_events();
        let withdraw = events
            .iter()
            .find(|e| matches!(e, EngineEvent::AddressWithdrawn { .. }))
            .expect("AddressWithdrawReceived must surface as AddressWithdrawn");
        match withdraw {
            EngineEvent::AddressWithdrawn {
                peer_id,
                addresses: got,
            } => {
                assert_eq!(*peer_id, peer);
                assert_eq!(*got, addresses);
            }
            other => panic!("expected AddressWithdrawn, got {other:?}"),
        }
    }

    #[test]
    fn label_abort_surfaces_engine_event_with_request_message_id() {
        let mut engine = engine_for_unit_test();
        let peer = LdpId::new([4, 4, 4, 4], 0);
        // section 3.5.9 abort: the peer aborted the Label Request whose
        // `message_id` was 0x0001_1111, targeting 10.10.0.0/24 and
        // 10.20.0.0/24. The engine surfaces the abort with both the
        // wire's own `message_id` and the original Label Request's
        // `request_message_id` so the embedder can match it against
        // its own outstanding-request table.
        let msg = crate::message::LabelAbortMsg {
            message_id: 0x0002_2222,
            fec: crate::tlv::Fec {
                elements: alloc::vec::Vec::from([
                    crate::tlv::FecElement::Prefix(Prefix::new_v4([10, 10, 0, 0], 24)),
                    crate::tlv::FecElement::Prefix(Prefix::new_v4([10, 20, 0, 0], 24)),
                ]),
            },
            request_message_id: crate::tlv::LabelRequestMessageId(0x0001_1111),
            unknown_tlvs: alloc::vec::Vec::new(),
        };
        let down = engine.absorb_session_events(
            Instant::from_millis(0),
            peer,
            1,
            alloc::vec::Vec::from([SessionEvent::LabelAbortReceived(msg)]),
        );
        assert!(!down, "an abort is not a session-down trigger");
        let events = engine.take_events();
        let abort = events
            .iter()
            .find(|e| matches!(e, EngineEvent::LabelAbortReceived { .. }))
            .expect("LabelAbortReceived must surface as a LabelAbortReceived event");
        match abort {
            EngineEvent::LabelAbortReceived {
                peer_id,
                message_id,
                request_message_id,
                prefixes,
            } => {
                assert_eq!(*peer_id, peer);
                assert_eq!(*message_id, 0x0002_2222);
                assert_eq!(
                    *request_message_id,
                    crate::tlv::LabelRequestMessageId(0x0001_1111)
                );
                assert_eq!(
                    *prefixes,
                    alloc::vec::Vec::from([
                        Prefix::new_v4([10, 10, 0, 0], 24),
                        Prefix::new_v4([10, 20, 0, 0], 24),
                    ])
                );
            }
            other => panic!("expected LabelAbortReceived, got {other:?}"),
        }
    }

    #[test]
    fn label_abort_with_wildcard_fec_surfaces_empty_prefix_list() {
        // section 3.5.9: a Wildcard FEC abort targets every FEC the peer
        // ever requested from us. The engine does not (yet) track
        // outgoing requests, so the event surfaces with an empty
        // `prefixes` list and the embedder walks its own table to
        // find every outstanding request it has for the aborting peer.
        let mut engine = engine_for_unit_test();
        let peer = LdpId::new([4, 4, 4, 4], 0);
        let msg = crate::message::LabelAbortMsg {
            message_id: 0x0003_3333,
            fec: crate::tlv::Fec::wildcard(),
            request_message_id: crate::tlv::LabelRequestMessageId(0x0001_1111),
            unknown_tlvs: alloc::vec::Vec::new(),
        };
        engine.absorb_session_events(
            Instant::from_millis(0),
            peer,
            1,
            alloc::vec::Vec::from([SessionEvent::LabelAbortReceived(msg)]),
        );
        let events = engine.take_events();
        match events
            .iter()
            .find(|e| matches!(e, EngineEvent::LabelAbortReceived { .. }))
            .expect("wildcard abort must still surface as LabelAbortReceived")
        {
            EngineEvent::LabelAbortReceived {
                peer_id,
                message_id,
                request_message_id,
                prefixes,
            } => {
                assert_eq!(*peer_id, peer);
                assert_eq!(*message_id, 0x0003_3333);
                assert_eq!(
                    *request_message_id,
                    crate::tlv::LabelRequestMessageId(0x0001_1111)
                );
                assert!(
                    prefixes.is_empty(),
                    "a Wildcard FEC contributes no Prefix elements"
                );
            }
            other => panic!("expected LabelAbortReceived, got {other:?}"),
        }
    }

    /// RFC 5036 section 3.5.10.1: a Label Withdraw carrying a Label TLV
    /// withdraws only the named label. A stale withdraw for a label
    /// that was superseded by a re-advertisement must not remove the
    /// live binding, and only the matching withdraw is surfaced.
    #[test]
    fn labelled_withdraw_only_removes_the_matching_binding() {
        let mut engine = engine_for_unit_test();
        let peer = LdpId::new([4, 4, 4, 4], 0);
        let prefix = Prefix::new_v4([10, 30, 0, 0], 24);
        let key = FecKey::new(prefix);
        assert!(engine.lib.learn(peer, key, GenericLabel(100)));

        let withdraw = |label: Option<GenericLabel>| {
            SessionEvent::LabelWithdrawReceived(LabelWithdrawMsg {
                message_id: 1,
                fec: crate::tlv::Fec::prefix(prefix),
                label,
                unknown_tlvs: alloc::vec::Vec::new(),
            })
        };

        // The peer re-advertised 101; a withdraw for the old 100 is
        // stale and must leave the binding alone.
        assert!(engine.lib.learn(peer, key, GenericLabel(101)));
        engine.absorb_session_events(
            Instant::from_millis(0),
            peer,
            1,
            alloc::vec::Vec::from([withdraw(Some(GenericLabel(100)))]),
        );
        assert_eq!(engine.lib.label_from(peer, &key), Some(GenericLabel(101)));
        assert!(
            !engine
                .take_events()
                .iter()
                .any(|e| matches!(e, EngineEvent::MappingWithdrawn { .. })),
            "a stale labelled withdraw must not surface MappingWithdrawn"
        );

        // The matching withdraw removes the binding and surfaces it.
        engine.absorb_session_events(
            Instant::from_millis(1),
            peer,
            1,
            alloc::vec::Vec::from([withdraw(Some(GenericLabel(101)))]),
        );
        assert_eq!(engine.lib.label_from(peer, &key), None);
        assert!(engine.take_events().iter().any(|e| matches!(
            e,
            EngineEvent::MappingWithdrawn { prefixes, .. } if prefixes == &alloc::vec::Vec::from([prefix])
        )));

        // Without a Label TLV the withdraw covers every label for the
        // FEC, even one bound after the withdraw was queued.
        assert!(engine.lib.learn(peer, key, GenericLabel(102)));
        engine.absorb_session_events(
            Instant::from_millis(2),
            peer,
            1,
            alloc::vec::Vec::from([withdraw(None)]),
        );
        assert_eq!(engine.lib.label_from(peer, &key), None);
    }

    /// `take_events_up_to(cap)` must leave the events beyond `cap`
    /// queued at the front, order preserved - a caller draining into a
    /// bounded buffer polls with a small `cap` and loses nothing.
    #[test]
    fn take_events_up_to_keeps_the_rest_queued_in_order() {
        let mut engine = engine_for_unit_test();
        let peer = LdpId::new([4, 4, 4, 4], 0);
        let withdraw = SessionEvent::AddressWithdrawReceived(AddressList {
            addresses: alloc::vec::Vec::from([IpAddr::V4([10, 0, 0, 1])]),
        });
        for _ in 0..3 {
            engine.absorb_session_events(
                Instant::from_millis(0),
                peer,
                1,
                alloc::vec::Vec::from([withdraw.clone()]),
            );
        }
        assert_eq!(engine.take_events_up_to(2).len(), 2);
        // Only one event is left: `cap` larger than the queue drains it.
        let rest = engine.take_events_up_to(4);
        assert_eq!(rest.len(), 1);
        // And the queue is empty afterwards.
        assert!(engine.take_events().is_empty());
    }

    /// A quiet engine reports the targeted-Hello cadence as its
    /// earliest deadline: a configured target starts unstamped, so
    /// the first tick is due immediately, and after that tick the
    /// next deadline is one cadence (hold/3) out.
    #[test]
    fn next_timer_ms_tracks_the_targeted_hello_cadence() {
        let local = LdpId::new([5, 5, 5, 5], 0);
        let mut cfg = LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 5]));
        cfg.targeted_hello_hold = 9; // cadence = 3000 ms
        cfg.targeted_peers = alloc::vec::Vec::from([IpAddr::V4([10, 0, 0, 6])]);
        let mut engine = LdpEngine::new(cfg);

        // The unstamped target is due now.
        assert_eq!(engine.next_timer_ms(Instant::from_millis(0)), Some(0));

        // The tick originates the Hello and stamps the target: the
        // next deadline is the full cadence away (minus elapsed time).
        engine.tick(Instant::from_millis(0));
        let _ = engine.drain_udp();
        assert_eq!(engine.next_timer_ms(Instant::from_millis(0)), Some(3000));
        assert_eq!(engine.next_timer_ms(Instant::from_millis(1000)), Some(2000));

        // No targets and no adjacencies: nothing is scheduled.
        let mut plain = LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 5]));
        plain.targeted_hello_hold = 9;
        let quiet = LdpEngine::new(plain);
        assert_eq!(quiet.next_timer_ms(Instant::from_millis(0)), None);
    }

    /// An adjacency's hold-time expiry is part of the deadline set:
    /// a peer whose Hellos stop must expire exactly at `last_seen`
    /// plus the negotiated hold time (section 3.5.2.1), so the event loop
    /// wakes for it instead of waiting out its sleep cap.
    #[test]
    fn next_timer_ms_tracks_adjacency_expiry() {
        use crate::message::HelloMsg;
        use crate::tlv::HelloParams;

        let local = LdpId::new([5, 5, 5, 5], 0);
        let mut cfg = LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 5]));
        cfg.targeted_hello_hold = 9;
        cfg.link_hello_hold = 15;
        cfg.targeted_peers = alloc::vec::Vec::from([IpAddr::V4([10, 0, 0, 7])]);
        let mut engine = LdpEngine::new(cfg);

        // A link Hello from a peer at t=1000 negotiating a 6 s hold.
        let hello = LdpMessage::Hello(HelloMsg {
            message_id: 1,
            params: HelloParams {
                targeted: false,
                request_targeted: false,
                hold_time: 6,
            },
            transport_addr: None,
            transport_addr_v6: None,
            config_seq: None,
            dual_stack: None,
            unknown_tlvs: alloc::vec::Vec::new(),
        });
        let peer = LdpId::new([6, 6, 6, 6], 0);
        let pdu = LdpPdu {
            defects: Vec::new(),
            version: 1,
            sender: peer,
            messages: alloc::vec::Vec::from([hello]),
        };
        let mut buf = alloc::vec![0u8; 4096];
        let written = {
            use lr_core::codec::Encoder;
            let mut w = lr_core::buf::WriteBuf::new(&mut buf);
            LdpCodec.encode(&pdu, &mut w).unwrap();
            w.written().len()
        };
        buf.truncate(written);
        engine.feed_udp(Instant::from_millis(1000), IpAddr::V4([10, 0, 0, 6]), &buf);
        let _ = engine.take_events();

        // The adjacency expires at 1000 + 6000; the targeted cadence
        // (3000 ms, stamped at t=1000) dominates until its own next
        // due time; from t=3500 the targeted Hello is 500 ms out and
        // the adjacency 3500 ms.
        engine.tick(Instant::from_millis(1000));
        let _ = engine.drain_udp();
        assert_eq!(engine.next_timer_ms(Instant::from_millis(1000)), Some(3000));
        assert_eq!(engine.next_timer_ms(Instant::from_millis(3500)), Some(500));
        // Elapsed past every deadline: due now.
        assert_eq!(engine.next_timer_ms(Instant::from_millis(8000)), Some(0));
    }
    /// RFC 5036 section 2.5.3: "An LSR MUST throttle its session setup retry
    /// attempts with an exponential backoff in situations where
    /// Initialization messages are being NAK'd. ... The session
    /// establishment setup attempt following a NAK'd Initialization
    /// message MUST be delayed no less than 15 seconds, and subsequent
    /// delays MUST grow to a maximum delay of no less than 2 minutes."
    /// The schedule is FRR ldpd's (`nbr_start_idtimer` over
    /// `INIT_DELAY_TMR`/`MAX_DELAY_TMR`): 15 s, 30 s, 60 s, then 120 s
    /// for every further attempt.
    #[test]
    fn establish_backoff_schedule_matches_the_rfc_floor() {
        assert_eq!(EstablishBackoff::next_delay(0), 15);
        assert_eq!(EstablishBackoff::next_delay(1), 30);
        assert_eq!(EstablishBackoff::next_delay(2), 60);
        assert_eq!(EstablishBackoff::next_delay(3), 120);
        assert_eq!(EstablishBackoff::next_delay(9), 120);
    }

    /// A NAK'd Initialization throttles the re-dial: while the backoff
    /// window is open the Hello cadence re-runs the section 2.5.2 decision but
    /// no `EstablishTransport` is emitted, the window doubles per NAK,
    /// and a session that reaches OPERATIONAL clears the throttle.
    #[test]
    fn init_rejection_backs_off_the_next_dial() {
        use crate::message::{HelloMsg, NotificationMsg};
        use crate::tlv::{HelloParams, Status};

        // The speaker under test owns the higher transport address, so
        // the section 2.5.2 role decision makes it the active (dialing) side.
        let local = LdpId::new([9, 9, 9, 9], 0);
        let peer = LdpId::new([1, 1, 1, 1], 0);
        let local_addr = IpAddr::V4([10, 0, 0, 9]);
        let peer_addr = IpAddr::V4([10, 0, 0, 2]);
        let mut cfg = LdpEngineConfig::new(local, local_addr);
        cfg.targeted_peers = alloc::vec::Vec::from([peer_addr]);
        cfg.accept_targeted = true;
        cfg.keepalive_time = 2;
        cfg.targeted_hello_hold = 9;
        let mut engine = LdpEngine::new(cfg);

        // A targeted Hello from the peer establishes the adjacency; the
        // engine immediately dials (section 2.5.2: the higher address is ours).
        let hello = LdpMessage::Hello(HelloMsg {
            message_id: 1,
            params: HelloParams {
                targeted: true,
                request_targeted: false,
                hold_time: 9,
            },
            transport_addr: Some(crate::tlv::TransportAddress(peer_addr)),
            transport_addr_v6: None,
            config_seq: None,
            dual_stack: None,
            unknown_tlvs: alloc::vec::Vec::new(),
        });
        let hello_bytes = encode_pdu_bytes(LdpPdu {
            defects: Vec::new(),
            version: 1,
            sender: peer,
            messages: alloc::vec::Vec::from([hello]),
        });
        engine.feed_udp(Instant::from_millis(0), peer_addr, &hello_bytes);
        let events = engine.take_events();
        assert!(
            events.iter().any(
                |e| matches!(e, EngineEvent::EstablishTransport { peer_id, .. } if *peer_id == peer)
            ),
            "the adjacency arms the first dial"
        );

        // The dial succeeds: the session sits in OPENSENT while its
        // Initialization is outstanding.
        engine.on_connected(Instant::from_millis(0), 1, peer);
        assert_eq!(
            engine.session_state(peer),
            Some(crate::session::SessionState::OpenSent)
        );
        let _ = engine.take_events();

        // The peer NAKs the Initialization (section 2.5.3: an Error
        // Notification while the session is OPENSENT).
        let nak = LdpMessage::Notification(NotificationMsg {
            message_id: 7,
            status: Status {
                code: StatusCode::SESSION_REJECTED_PARAMETERS_ADV_MODE,
                message_id: 1,
                message_type: 0,
            },
            unknown_tlvs: alloc::vec::Vec::new(),
        });
        let nak_bytes = encode_pdu_bytes(LdpPdu {
            defects: Vec::new(),
            version: 1,
            sender: peer,
            messages: alloc::vec::Vec::from([nak]),
        });
        engine.feed_tcp(Instant::from_millis(0), 1, &nak_bytes);
        let events = engine.take_events();
        assert!(events.iter().any(|e| matches!(
            e,
            EngineEvent::SessionDown {
                peer_id,
                reason: SessionDownReason::PeerNotification(code),
                ..
            } if *peer_id == peer && *code == StatusCode::SESSION_REJECTED_PARAMETERS_ADV_MODE
        )));
        assert!(
            events
                .iter()
                .any(|e| matches!(e, EngineEvent::CloseConnection(_))),
            "the rejected session's transport closes"
        );
        let backoff = events
            .iter()
            .find_map(|e| match e {
                EngineEvent::EstablishmentBackoff { retry_ms, .. } => Some(*retry_ms),
                _ => None,
            })
            .expect("the NAK must arm the establishment backoff");
        assert_eq!(backoff, 15_000, "the first retry waits 15 s");

        // While the 15 s window is open, the peer's Hellos keep the
        // adjacency alive and re-run the establishment decision - but
        // no new EstablishTransport may leave.
        for t in [2_000u64, 5_000, 10_000, 14_999] {
            engine.feed_udp(Instant::from_millis(t), peer_addr, &hello_bytes);
            let events = engine.take_events();
            assert!(
                !events.iter().any(|e| matches!(
                    e,
                    EngineEvent::EstablishTransport { peer_id, .. } if *peer_id == peer
                )),
                "no dial at t={t} - the backoff window is open"
            );
        }
        // Past the window the next Hello re-arms the dial.
        engine.feed_udp(Instant::from_millis(15_000), peer_addr, &hello_bytes);
        let events = engine.take_events();
        assert!(
            events.iter().any(
                |e| matches!(e, EngineEvent::EstablishTransport { peer_id, .. } if *peer_id == peer)
            ),
            "the backoff expires and the dial returns"
        );

        // A second NAK doubles the window: the next retry waits 30 s.
        engine.on_connected(Instant::from_millis(15_000), 2, peer);
        let _ = engine.take_events();
        engine.feed_tcp(Instant::from_millis(16_000), 2, &nak_bytes);
        let events = engine.take_events();
        assert!(events
            .iter()
            .any(|e| matches!(e, EngineEvent::EstablishmentBackoff { retry_ms, .. } if *retry_ms == 30_000)));

        // A session that reaches OPERATIONAL clears the throttle
        // (FRR's `nbr->idtimer_cnt = 0` on session operational): the
        // 30 s window from the second NAK expires at t=46 s, the dial
        // returns, and the peer's acceptable Initialization plus the
        // KeepAlive that completes the handshake bring the session up.
        engine.feed_udp(Instant::from_millis(46_000), peer_addr, &hello_bytes);
        let events = engine.take_events();
        assert!(
            events.iter().any(
                |e| matches!(e, EngineEvent::EstablishTransport { peer_id, .. } if *peer_id == peer)
            ),
            "the doubled window expires and the dial returns"
        );
        engine.on_connected(Instant::from_millis(46_000), 3, peer);
        let _ = engine.take_events();
        let init = LdpMessage::Initialization(crate::message::InitMsg {
            message_id: 2,
            params: crate::tlv::SessionParams {
                protocol_version: 1,
                keepalive_time: 2,
                advertisement: crate::pdu::AdvertisementMode::DownstreamUnsolicited,
                loop_detection: false,
                path_vector_limit: 0,
                max_pdu_len: crate::pdu::DEFAULT_MAX_PDU_LEN,
                receiver: local,
            },
            ft_session: None,
            unknown_tlvs: alloc::vec::Vec::new(),
        });
        let ka = LdpMessage::KeepAlive(crate::message::KeepAliveMsg { message_id: 3 });
        engine.feed_tcp(
            Instant::from_millis(47_000),
            3,
            &encode_pdu_bytes(LdpPdu {
                defects: Vec::new(),
                version: 1,
                sender: peer,
                messages: alloc::vec::Vec::from([init, ka]),
            }),
        );
        let events = engine.take_events();
        assert!(events.iter().any(|e| matches!(
            e,
            EngineEvent::SessionUp { peer_id, .. } if *peer_id == peer
        )));
        assert!(
            engine.establish_backoff.is_empty(),
            "OPERATIONAL clears the throttle"
        );

        // With the throttle gone, take the session down with a
        // transport close instead - a non-NAK failure keeps the old
        // cadence (the Hello-driven re-dial, no backoff armed).
        engine.on_closed(Instant::from_millis(48_000), 3);
        let _ = engine.take_events();
        engine.feed_udp(Instant::from_millis(49_000), peer_addr, &hello_bytes);
        let events = engine.take_events();
        assert!(
            events.iter().any(
                |e| matches!(e, EngineEvent::EstablishTransport { peer_id, .. } if *peer_id == peer)
            ),
            "a transport close is not a NAK - the next Hello re-dials"
        );
        assert!(
            engine.establish_backoff.is_empty(),
            "a transport close arms no backoff"
        );
    }

    /// RFC 5036 section 2.5.2: the transport-address comparison assigns the
    /// dial role, and the accepting side enforces it. A speaker whose
    /// address is the higher one (it dials) refuses an incoming
    /// connection from the peer with `ConnectionRejected` - before
    /// the fix the out-of-turn connection was accepted as the first
    /// session, and a mid-flight dial of ours would then be closed by
    /// `on_connected`, leaving the session on the connection the
    /// address comparison did not pick.
    #[test]
    fn passive_accept_refuses_a_dial_the_role_comparison_assigns_to_us() {
        use crate::message::{HelloMsg, InitMsg, KeepAliveMsg};
        use crate::tlv::{HelloParams, SessionParams};

        // The speaker under test owns the higher transport address, so
        // the section 2.5.2 role decision makes it the active (dialing) side.
        let local = LdpId::new([9, 9, 9, 9], 0);
        let peer = LdpId::new([1, 1, 1, 1], 0);
        let local_addr = IpAddr::V4([10, 0, 0, 9]);
        let peer_addr = IpAddr::V4([10, 0, 0, 2]);
        let mut cfg = LdpEngineConfig::new(local, local_addr);
        cfg.accept_targeted = true;
        cfg.targeted_hello_hold = 9;
        let mut engine = LdpEngine::new(cfg);

        // The peer's Hello establishes the adjacency; the engine dials
        // (section 2.5.2: the higher address is ours) - the role the refused
        // connection must not displace.
        let hello = LdpMessage::Hello(HelloMsg {
            message_id: 1,
            params: HelloParams {
                targeted: true,
                request_targeted: false,
                hold_time: 9,
            },
            transport_addr: Some(TransportAddress(peer_addr)),
            transport_addr_v6: None,
            config_seq: None,
            dual_stack: None,
            unknown_tlvs: alloc::vec::Vec::new(),
        });
        let hello_bytes = encode_pdu_bytes(LdpPdu {
            defects: Vec::new(),
            version: 1,
            sender: peer,
            messages: alloc::vec::Vec::from([hello]),
        });
        engine.feed_udp(Instant::from_millis(0), peer_addr, &hello_bytes);
        let events = engine.take_events();
        assert!(
            events.iter().any(
                |e| matches!(e, EngineEvent::EstablishTransport { peer_id, .. } if *peer_id == peer)
            ),
            "the adjacency arms our dial - the comparison makes us active"
        );

        // The peer dials anyway: a connection is accepted on our
        // listener and its Initialization arrives. The engine must
        // refuse it before a session exists.
        engine.on_accepted(1, local_addr);
        let init = LdpMessage::Initialization(InitMsg {
            message_id: 2,
            params: SessionParams {
                protocol_version: 1,
                keepalive_time: 2,
                advertisement: crate::pdu::AdvertisementMode::DownstreamUnsolicited,
                loop_detection: false,
                path_vector_limit: 0,
                max_pdu_len: crate::pdu::DEFAULT_MAX_PDU_LEN,
                receiver: local,
            },
            ft_session: None,
            unknown_tlvs: alloc::vec::Vec::new(),
        });
        let ka = LdpMessage::KeepAlive(KeepAliveMsg { message_id: 3 });
        engine.feed_tcp(
            Instant::from_millis(1_000),
            1,
            &encode_pdu_bytes(LdpPdu {
                defects: Vec::new(),
                version: 1,
                sender: peer,
                messages: alloc::vec::Vec::from([init, ka]),
            }),
        );
        let events = engine.take_events();
        assert!(
            events.iter().any(
                |e| matches!(e, EngineEvent::ConnectionRejected { peer_id, .. } if *peer_id == peer)
            ),
            "the out-of-turn dial is diagnosed"
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, EngineEvent::CloseConnection(1))),
            "the refused connection closes"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, EngineEvent::SessionUp { .. })),
            "no session rides the out-of-turn connection"
        );
        assert_eq!(
            engine.session_state(peer),
            None,
            "the peer stays session-less until our own dial completes"
        );
    }

    /// The twin of the refusal test: a speaker whose transport
    /// address is the lower one (the peer dials) accepts the peer's
    /// connection - the section 2.5.2 guard must not refuse an in-turn dial.
    #[test]
    fn passive_accept_takes_the_in_turn_dial() {
        use crate::message::{HelloMsg, InitMsg, KeepAliveMsg};
        use crate::tlv::{HelloParams, SessionParams};

        let local = LdpId::new([1, 1, 1, 1], 0);
        let peer = LdpId::new([9, 9, 9, 9], 0);
        let local_addr = IpAddr::V4([10, 0, 0, 2]);
        let peer_addr = IpAddr::V4([10, 0, 0, 9]);
        let mut cfg = LdpEngineConfig::new(local, local_addr);
        cfg.accept_targeted = true;
        cfg.targeted_hello_hold = 9;
        let mut engine = LdpEngine::new(cfg);

        let hello = LdpMessage::Hello(HelloMsg {
            message_id: 1,
            params: HelloParams {
                targeted: true,
                request_targeted: false,
                hold_time: 9,
            },
            transport_addr: Some(TransportAddress(peer_addr)),
            transport_addr_v6: None,
            config_seq: None,
            dual_stack: None,
            unknown_tlvs: alloc::vec::Vec::new(),
        });
        let hello_bytes = encode_pdu_bytes(LdpPdu {
            defects: Vec::new(),
            version: 1,
            sender: peer,
            messages: alloc::vec::Vec::from([hello]),
        });
        engine.feed_udp(Instant::from_millis(0), peer_addr, &hello_bytes);
        let events = engine.take_events();
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, EngineEvent::EstablishTransport { .. })),
            "the lower address waits - the peer dials"
        );

        engine.on_accepted(1, local_addr);
        let init = LdpMessage::Initialization(InitMsg {
            message_id: 2,
            params: SessionParams {
                protocol_version: 1,
                keepalive_time: 2,
                advertisement: crate::pdu::AdvertisementMode::DownstreamUnsolicited,
                loop_detection: false,
                path_vector_limit: 0,
                max_pdu_len: crate::pdu::DEFAULT_MAX_PDU_LEN,
                receiver: local,
            },
            ft_session: None,
            unknown_tlvs: alloc::vec::Vec::new(),
        });
        let ka = LdpMessage::KeepAlive(KeepAliveMsg { message_id: 3 });
        engine.feed_tcp(
            Instant::from_millis(1_000),
            1,
            &encode_pdu_bytes(LdpPdu {
                defects: Vec::new(),
                version: 1,
                sender: peer,
                messages: alloc::vec::Vec::from([init, ka]),
            }),
        );
        let events = engine.take_events();
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, EngineEvent::ConnectionRejected { .. })),
            "an in-turn dial is never refused"
        );
        assert!(events.iter().any(|e| matches!(
            e,
            EngineEvent::SessionUp { peer_id, .. } if *peer_id == peer
        )));
    }

    /// Encode one PDU into fresh bytes (test helper).
    fn encode_pdu_bytes(pdu: LdpPdu) -> Vec<u8> {
        let mut buf = alloc::vec![0u8; 4096];
        let written = {
            use lr_core::codec::Encoder;
            let mut w = lr_core::buf::WriteBuf::new(&mut buf);
            LdpCodec.encode(&pdu, &mut w).unwrap();
            w.written().len()
        };
        buf.truncate(written);
        buf
    }
}

/// section 3.5.1.2 on a connection that never got its first PDU: the
/// awaiting-init passive session answers the fatal Notification
/// before the connection drops, with no SessionDown event - no
/// session ever came up.
#[test]
fn framing_error_before_init_still_answers_the_notification() {
    let local = LdpId::new([3, 3, 3, 3], 0);
    let mut engine = LdpEngine::new(LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 3])));
    // A passive-role connection was accepted and is waiting for the
    // peer's first PDU (section 2.5.3).
    engine.on_accepted(1, IpAddr::V4([10, 0, 0, 4]));

    // A PDU with an unsupported protocol version.
    let mut rogue: Vec<u8> = Vec::new();
    rogue.extend_from_slice(&7u16.to_be_bytes()); // Version
    rogue.extend_from_slice(&10u16.to_be_bytes()); // PDU Length
    rogue.extend_from_slice(&[1, 1, 1, 1]); // sender LSR Id
    rogue.extend_from_slice(&0u16.to_be_bytes()); // label space
    rogue.extend_from_slice(&0x0201u16.to_be_bytes()); // KeepAlive
    rogue.extend_from_slice(&4u16.to_be_bytes());
    rogue.extend_from_slice(&1u32.to_be_bytes());
    engine.feed_tcp(Instant::from_millis(0), 1, &rogue);

    let events = engine.take_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, EngineEvent::CloseConnection(1))),
        "the malformed connection closes"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, EngineEvent::SessionDown { .. })),
        "no session ever came up - no SessionDown event"
    );
    // The fatal Bad Protocol Version Notification was queued for
    // the connection before the close: section 3.5.1.2.1 requires it.
    let out = engine.drain_tcp(1);
    let mut read = ReadBuf::new(&out);
    match engine_codec_decode(&mut read) {
        Ok(Some(pdu)) => {
            assert_eq!(pdu.messages.len(), 1);
            match &pdu.messages[0] {
                LdpMessage::Notification(n) => {
                    assert_eq!(n.status.code, StatusCode::BAD_PROTOCOL_VERSION)
                }
                other => panic!("expected the Notification, got {other:?}"),
            }
        }
        other => panic!("the answer PDU must decode, got {other:?}"),
    }
}

/// The engine's codec, reachable from the test module.
#[cfg(test)]
fn engine_codec_decode<'a>(
    read: &mut lr_core::buf::ReadBuf<'a>,
) -> Result<Option<LdpPdu>, lr_core::error::ParseError> {
    use lr_core::codec::Decoder;
    LdpCodec.decode(read)
}

/// The three ways a transit propagation can resolve (section 3.4.4.1 /
/// section 3.5.3 PVLim / section A.1.1.2.3).
#[test]
fn transit_attributes_classify_the_propagation_outcomes() {
    let local = LdpId::new([2, 2, 2, 2], 0);
    let mut cfg = LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 2]));
    cfg.loop_detection = true;
    cfg.path_vector_limit = 4;
    let engine = LdpEngine::new(cfg);

    // A plain binding propagates with the incremented hop count and
    // the local LSR Id appended.
    let plain = PeerBinding {
        label: GenericLabel(16),
        hop_count: Some(3),
        path_vector: alloc::vec::Vec::from([0x0101_0101, 0x0303_0303]),
        received_seq: 1,
    };
    match engine.transit_advertised_attributes(&plain) {
        TransitAttributes::Attach {
            hop_count: Some(crate::tlv::HopCount(4)),
            path_vector: Some(pv),
        } => {
            assert_eq!(
                pv.0,
                alloc::vec::Vec::from([0x0101_0101, 0x0303_0303, 0x0202_0202])
            );
        }
        other => panic!("expected Attach, got {other:?}"),
    }

    // The wire hop-count maximum cannot be incremented past - the
    // section A.1.1.2.3 silent ceiling.
    let at_ceiling = PeerBinding {
        hop_count: Some(255),
        path_vector: Vec::new(),
        ..plain.clone()
    };
    assert_eq!(
        engine.transit_advertised_attributes(&at_ceiling),
        TransitAttributes::HopCountCeiling
    );

    // A Path Vector at the configured limit: appending the local
    // LSR Id would exceed it - section 3.5.3 says behave as if a loop had
    // been detected for the FEC.
    let at_limit = PeerBinding {
        hop_count: Some(1),
        path_vector: alloc::vec::Vec::from([0x0101_0101, 0x0303_0303, 0x0404_0404, 0x0505_0505]),
        ..plain
    };
    assert_eq!(
        engine.transit_advertised_attributes(&at_limit),
        TransitAttributes::LoopDetected
    );

    // Without Loop Detection the same vector carries nothing - no
    // verdict, just the hop count.
    let plain_cfg = LdpEngineConfig::new(local, IpAddr::V4([10, 0, 0, 2]));
    let plain_engine = LdpEngine::new(plain_cfg);
    match plain_engine.transit_advertised_attributes(&at_limit) {
        TransitAttributes::Attach {
            hop_count: Some(crate::tlv::HopCount(2)),
            path_vector: None,
        } => {}
        other => panic!("expected Attach without a Path Vector, got {other:?}"),
    }
}

#[cfg(all(test, feature = "std"))]
mod release_defect_tests {
    use super::*;
    use crate::message::{InitMsg, KeepAliveMsg, LabelReleaseMsg, LdpMessage, LdpPdu};
    use crate::pdu::MessageType;
    use crate::tlv::{Fec, GenericLabel, StatusCode, TransportAddress};
    use lr_core::addr::Prefix;
    use lr_core::buf::{ReadBuf, WriteBuf};
    use lr_core::codec::{Decoder, Encoder};

    fn encode_test_pdu(pdu: LdpPdu) -> Vec<u8> {
        let mut buf = [0u8; 8192];
        let mut w = WriteBuf::new(&mut buf);
        let n = LdpCodec.encode(&pdu, &mut w).unwrap();
        buf[..n].to_vec()
    }

    /// Drive one engine from an adjacency to an OPERATIONAL session the
    /// way the active role does: the Hello arms the dial, the connection
    /// comes up, the peer's Initialization and KeepAlive land.
    fn engine_with_operational_session() -> (LdpEngine, LdpId) {
        let local = LdpId::new([9, 9, 9, 9], 0);
        let peer = LdpId::new([1, 1, 1, 1], 0);
        let peer_addr = IpAddr::V4([10, 0, 0, 2]);
        let mut cfg = LdpEngineConfig::new(local, peer_addr);
        cfg.accept_targeted = true;
        let mut engine = LdpEngine::new(cfg);

        let hello = LdpMessage::Hello(crate::message::HelloMsg {
            message_id: 1,
            params: crate::tlv::HelloParams {
                targeted: true,
                request_targeted: false,
                hold_time: 9,
            },
            transport_addr: Some(TransportAddress(peer_addr)),
            transport_addr_v6: None,
            config_seq: None,
            dual_stack: None,
            unknown_tlvs: Vec::new(),
        });
        engine.feed_udp(
            Instant::from_millis(0),
            peer_addr,
            &encode_test_pdu(LdpPdu {
                defects: Vec::new(),
                version: 1,
                sender: peer,
                messages: Vec::from([hello]),
            }),
        );
        let _ = engine.take_events();
        engine.on_connected(Instant::from_millis(0), 1, peer);
        let _ = engine.take_events();

        let init = LdpMessage::Initialization(InitMsg {
            message_id: 2,
            params: crate::tlv::SessionParams {
                protocol_version: 1,
                keepalive_time: 30,
                advertisement: crate::pdu::AdvertisementMode::DownstreamUnsolicited,
                loop_detection: false,
                path_vector_limit: 0,
                max_pdu_len: crate::pdu::DEFAULT_MAX_PDU_LEN,
                receiver: local,
            },
            ft_session: None,
            unknown_tlvs: Vec::new(),
        });
        let ka = LdpMessage::KeepAlive(KeepAliveMsg { message_id: 3 });
        engine.feed_tcp(
            Instant::from_millis(1_000),
            1,
            &encode_test_pdu(LdpPdu {
                defects: Vec::new(),
                version: 1,
                sender: peer,
                messages: Vec::from([init, ka]),
            }),
        );
        let _ = engine.take_events();
        let _ = engine.drain_tcp(1);
        assert_eq!(
            engine.session_state(peer),
            Some(crate::session::SessionState::Operational)
        );
        (engine, peer)
    }

    /// RFC 5036 section 3.5.11.1: a wildcard Label Release without a Label
    /// TLV releases all bindings previously learned from us - one
    /// `MappingReleased` per advertised FEC; with a Label TLV it
    /// releases that label for every FEC it is bound to.
    #[test]
    fn wildcard_label_release_reports_the_advertised_bindings() {
        let (mut engine, peer) = engine_with_operational_session();
        let p1 = Prefix::new_v4([10, 1, 0, 0], 24);
        let p2 = Prefix::new_v4([10, 2, 0, 0], 24);
        let p3 = Prefix::new_v4([10, 3, 0, 0], 24);
        engine.advertise_mapping(p1, GenericLabel(100));
        engine.advertise_mapping(p2, GenericLabel(100));
        engine.advertise_mapping(p3, GenericLabel(101));
        let _ = engine.take_events();
        let _ = engine.drain_tcp(1);

        // Without a Label TLV: every advertised binding is released.
        let release_all = LabelReleaseMsg {
            message_id: 10,
            fec: Fec::wildcard(),
            label: None,
            status: None,
            unknown_tlvs: Vec::new(),
        };
        engine.feed_tcp(
            Instant::from_millis(2_000),
            1,
            &encode_test_pdu(LdpPdu {
                defects: Vec::new(),
                version: 1,
                sender: peer,
                messages: Vec::from([LdpMessage::LabelRelease(release_all)]),
            }),
        );
        let events = engine.take_events();
        for prefix in [p1, p2, p3] {
            assert!(
                events.iter().any(|e| matches!(
                    e,
                    EngineEvent::MappingReleased { prefix: q, peer_id } if *q == prefix && *peer_id == peer
                )),
                "the wildcard release covers {prefix}: {events:?}"
            );
        }

        // With a Label TLV: only the FECs bound to that label.
        engine.advertise_mapping(p1, GenericLabel(100));
        engine.advertise_mapping(p2, GenericLabel(100));
        engine.advertise_mapping(p3, GenericLabel(101));
        let _ = engine.take_events();
        let _ = engine.drain_tcp(1);
        let release_label = LabelReleaseMsg {
            message_id: 11,
            fec: Fec::wildcard(),
            label: Some(GenericLabel(100)),
            status: None,
            unknown_tlvs: Vec::new(),
        };
        engine.feed_tcp(
            Instant::from_millis(3_000),
            1,
            &encode_test_pdu(LdpPdu {
                defects: Vec::new(),
                version: 1,
                sender: peer,
                messages: Vec::from([LdpMessage::LabelRelease(release_label)]),
            }),
        );
        let events = engine.take_events();
        assert!(events.iter().any(|e| matches!(
            e,
            EngineEvent::MappingReleased { prefix: q, .. } if *q == p1
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            EngineEvent::MappingReleased { prefix: q, .. } if *q == p2
        )));
        assert!(
            !events.iter().any(|e| matches!(
                e,
                EngineEvent::MappingReleased { prefix: q, .. } if *q == p3
            )),
            "the label-scoped release does not cover the 101 binding"
        );
    }

    /// RFC 5036 section 3.5.1.2.1: a message missing a mandatory parameter
    /// is a non-fatal error - the session answers with a Missing
    /// Message Parameters notification in-flow and stays up. Before
    /// the defect path existed the same PDU tore the session down
    /// with Malformed TLV Value.
    #[test]
    fn defective_message_answers_a_notification_and_keeps_the_session() {
        let (mut engine, peer) = engine_with_operational_session();
        // Hand-build one PDU: an Address message carrying only its
        // Message ID (no Address List TLV - section 3.5.5's mandatory
        // parameter), then a well-formed KeepAlive.
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&0x0300u16.to_be_bytes());
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&55u32.to_be_bytes());
        body.extend_from_slice(&0x0201u16.to_be_bytes());
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&56u32.to_be_bytes());
        let mut pdu_bytes: Vec<u8> = Vec::new();
        pdu_bytes.extend_from_slice(&1u16.to_be_bytes());
        pdu_bytes.extend_from_slice(&(6 + body.len() as u16).to_be_bytes());
        pdu_bytes.extend_from_slice(&[1, 1, 1, 1, 0, 0]);
        pdu_bytes.extend_from_slice(&body);
        engine.feed_tcp(Instant::from_millis(2_000), 1, &pdu_bytes);
        let events = engine.take_events();
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, EngineEvent::SessionDown { .. })),
            "the defective message must not take the session down"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, EngineEvent::CloseConnection(_))),
            "the connection stays open"
        );
        assert_eq!(
            engine.session_state(peer),
            Some(crate::session::SessionState::Operational)
        );

        // The answer is the section 3.5.1.2.1 notification, naming the
        // message. (0x0300 is the Address message type.)
        let drained = engine.drain_tcp(1);
        let mut r = ReadBuf::new(&drained);
        let mut found = false;
        while let Ok(Some(pdu)) = LdpCodec.decode(&mut r) {
            for msg in &pdu.messages {
                if let LdpMessage::Notification(n) = msg {
                    if n.status.code == StatusCode::MISSING_MESSAGE_PARAMETERS {
                        assert_eq!(n.status.message_id, 55);
                        assert_eq!(n.status.message_type, MessageType::Address as u16);
                        found = true;
                    }
                }
            }
        }
        assert!(
            found,
            "the Missing Message Parameters notification is on the wire"
        );
    }
}
