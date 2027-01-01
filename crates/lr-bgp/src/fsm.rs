//! BGP peer FSM (RFC 4271 section 8).
//!
//! Implements the 6-state peer state machine:
//! `Idle -> Connect -> Active -> OpenSent -> OpenConfirm -> Established`.
//!
//! The FSM is event-driven. Events are passed to [`BgpPeer::step`] which
//! returns a list of [`BgpAction`]s for the embedder to dispatch (send bytes,
//! arm/cancel timers, install/withdraw routes, etc.).
//!
//! Inbound bytes are pushed via [`BgpPeer::feed_bytes`] which decodes them and
//! feeds the resulting [`BgpMessage`]s into the FSM. Outbound bytes are
//! drained via [`BgpPeer::drain_outgoing`].

use core::fmt;

use crate::capabilities::Capability;
use crate::codec::BgpCodec;
use crate::error::{BgpCeaseSubcode, BgpError, BgpErrorCode, BgpNotification};
use crate::extensions::asn4;
use crate::extensions::bfd_strict_mode::BfdState;
use crate::extensions::extended_next_hop::ExtNextHopTuple;
use crate::message::{keepalive::Keepalive, open::Open, update::Update, BgpMessage};
use crate::path::{AttrType, PathAttrFlags, PathAttribute, PathAttributes};
use crate::peer::PeerConfig;
use crate::role::otc::Otc;
use crate::role::PeerRole;

use lr_core::addr::{Asn, RouterId};
use lr_core::attr::Attributes;
use lr_core::buf::WriteBuf;
use lr_core::codec::Encoder;
use lr_core::error::ParseError;
use lr_core::fsm::{Action, StateId, StateMachine, TimerId, TimerSpec};
use lr_core::nlri::NlriFamily;
use lr_core::rib::{Preference, Protocol, Route, RouteKey, RouteOrigin};

/// BGP peer state (RFC 4271 section 8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BgpState {
    Idle = 1,
    Connect = 2,
    Active = 3,
    OpenSent = 4,
    OpenConfirm = 5,
    Established = 6,
}

impl BgpState {
    pub fn name(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Connect => "Connect",
            Self::Active => "Active",
            Self::OpenSent => "OpenSent",
            Self::OpenConfirm => "OpenConfirm",
            Self::Established => "Established",
        }
    }

    pub fn state_id(self) -> StateId {
        self as u8 as u32
    }
}

impl fmt::Display for BgpState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// BGP FSM event (RFC 4271 section 8.1, section 8.2).
#[derive(Debug, Clone)]
pub enum BgpEvent {
    ManualStart,
    ManualStop,
    TransportOpen,
    TransportFatal,
    TransportClose,
    Message(BgpMessage),
    /// An UPDATE whose path-attribute list carried a framing error
    /// that RFC 7606 section 4 answers with treat-as-withdraw: the codec
    /// salvaged the message (the Withdrawn Routes section, the
    /// attributes parsed before the defect, and the NLRI located
    /// through the declared lengths) instead of resetting the
    /// session. In Established every route the message advertises is
    /// withdrawn (RFC 7606 section 2) and the session stays up; outside
    /// Established the event is the state violation any unsolicited
    /// UPDATE is.
    TreatAsWithdraw(Box<crate::message::update::Update>, &'static str),
    ParseError(BgpNotification),
    TimerConnectRetry,
    TimerHoldExpired,
    TimerKeepalive,
    TimerIdleHold,
    /// BFD liveness changed for a session with BFD configured
    /// (draft-ietf-idr-bgp-bfd-strict-mode-19 section 4). The FSM holds the
    /// OpenConfirm transition while strict-mode is negotiated and the
    /// state is Down, and a Down in OpenConfirm/Established tears the
    /// session down with Cease / BFD Down (6/10).
    Bfd(BfdState),
    /// The BfdHoldTimer expired while waiting for BFD to come Up
    /// (draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.3.3). Applies only
    /// when the negotiated BGP hold time is zero.
    TimerBfdHoldExpired,
}

/// BGP FSM action - what the embedder must do in response to an event.
#[derive(Debug, Clone)]
pub enum BgpAction {
    Send(Vec<u8>),
    SetTimer(TimerId, TimerSpec),
    CancelTimer(TimerId),
    Close,
    InstallRoute(lr_core::rib::Route),
    /// Withdraw a route from the local RIB. `path_id` is the RFC 7911
    /// Add-Path identifier of the withdrawn path (0 = single-path mode).
    WithdrawRoute {
        key: lr_core::rib::RouteKey,
        path_id: u32,
    },
    /// A negotiated peer requested that this family be re-advertised
    /// (RFC 2918 ROUTE-REFRESH, `subtype = 0`). Emitted only when
    /// the route-refresh capability is negotiated.
    RouteRefreshRequested(lr_core::nlri::NlriFamily),
    /// Beginning-of-RIB marker received for an address family (RFC
    /// 7313 section 3.2, `subtype = 1`). Emitted only when both speakers
    /// advertised the Enhanced Route Refresh capability; a BoRR from
    /// a peer that did not negotiate the capability is silently
    /// dropped per RFC 7313 section 3.2 ("an implementation that does not
    /// recognise a subtype must silently ignore the message"). The
    /// embedder can use the marker to pre-mark the session's
    /// routes as "expected to be replaced" and correlate the
    /// matching [`EndOfRib`] / EoRR with the routes the peer
    /// actually refreshed - purging the rest.
    ///
    /// Note: the existing [`EndOfRib`] action is reused for the
    /// EoRR marker (`subtype = 2`) because RFC 7313 section 3.3 says the
    /// EoRR is treated as the End-of-RIB marker (RFC 4724 section 4) for
    /// the family. The router's `on_end_of_rib` runs the same
    /// stale-route purge it runs for the implicit EoR marker.
    BeginOfRouteRefresh(lr_core::nlri::NlriFamily),
    /// End-of-RIB marker received for an address family (RFC 4724 section 4).
    /// Emitted for an empty UPDATE (IPv4 unicast) or an UPDATE whose only
    /// content is an empty MP_UNREACH_NLRI (other families), and - when
    /// the Enhanced Route Refresh capability (RFC 7313) is negotiated -
    /// for an explicit EoRR message (`subtype = 2`). RFC 7313 section 3.3 says
    /// the EoRR is treated as the End-of-RIB marker, so the same action
    /// runs the same helper in the router.
    EndOfRib(lr_core::nlri::NlriFamily),
    /// RFC 5291 section 4/section 6: the peer sent ORF entries in a
    /// ROUTE-REFRESH. Emitted only when both speakers advertised the ORF
    /// capability and the entries are for an `<AFI/SAFI, ORF-Type>` this
    /// speaker advertised as willing to receive. Entries for types the peer is
    /// not allowed to send are dropped in the FSM before the action is emitted
    /// (`lists` is never empty).
    OrfReceived {
        family: lr_core::nlri::NlriFamily,
        when: crate::message::OrfWhenToRefresh,
        lists: Vec<crate::message::OrfList>,
    },
    Emit(lr_core::event::Event),
    None,
}

/// Per-peer BGP message counters (FRR `show bgp neighbor` "Message
/// statistics" parity): OPEN / UPDATE / NOTIFICATION / KEEPALIVE /
/// ROUTE-REFRESH, each direction separately.
///
/// The counters are **monotonic for the lifetime of the
/// [`BgpPeer`]** - a session re-establishment (`reset()` + fresh
/// OPEN handshake) does not zero them, matching FRR's per-neighbor
/// counters that survive flaps. Only constructing a new peer starts
/// from zero.
///
/// Counting is at the wire boundary, not the FSM boundary: every
/// message encoded onto the outbound buffer counts as sent (whether
/// or not the embedder drains and transmits those bytes), and every
/// message decoded from fed input counts as received (even one the
/// FSM discards as a state violation) - the same accounting FRR's
/// per-neighbor counters use.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerMessageStats {
    /// OPEN messages sent / received.
    pub open_sent: u64,
    pub open_received: u64,
    /// UPDATE messages sent / received (advertisements, withdrawals
    /// and End-of-RIB markers alike - each is one UPDATE PDU).
    pub update_sent: u64,
    pub update_received: u64,
    /// NOTIFICATION messages sent / received.
    pub notification_sent: u64,
    pub notification_received: u64,
    /// KEEPALIVE messages sent / received.
    pub keepalive_sent: u64,
    pub keepalive_received: u64,
    /// ROUTE-REFRESH messages sent / received (RFC 2918 / RFC 7313,
    /// including the BoRR/EoRR demarcation PDUs).
    pub route_refresh_sent: u64,
    pub route_refresh_received: u64,
}

impl PeerMessageStats {
    /// Account one decoded inbound message.
    fn count_received(&mut self, msg: &BgpMessage) {
        match msg {
            BgpMessage::Open(_) => self.open_received += 1,
            BgpMessage::Update(_) => self.update_received += 1,
            BgpMessage::Notification(_) => self.notification_received += 1,
            BgpMessage::Keepalive(_) => self.keepalive_received += 1,
            BgpMessage::RouteRefresh(_) => self.route_refresh_received += 1,
        }
    }

    /// Account one encoded outbound message.
    fn count_sent(&mut self, msg: &BgpMessage) {
        match msg {
            BgpMessage::Open(_) => self.open_sent += 1,
            BgpMessage::Update(_) => self.update_sent += 1,
            BgpMessage::Notification(_) => self.notification_sent += 1,
            BgpMessage::Keepalive(_) => self.keepalive_sent += 1,
            BgpMessage::RouteRefresh(_) => self.route_refresh_sent += 1,
        }
    }
}

/// BGP peer FSM. Owns codec, peer state, and timers.
pub struct BgpPeer {
    pub(crate) cfg: PeerConfig,
    pub(crate) codec: BgpCodec,
    state: BgpState,
    /// The exact wire PDU of the OPEN this FSM last transmitted
    /// (RFC 7854 section 4.10: a BMP Peer Up message carries "the
    /// full OPEN message transmitted"). Captured in
    /// [`Self::enqueue_open`] from the bytes appended to `out_buf`;
    /// cleared by [`Self::reset`].
    sent_open_wire: Option<Vec<u8>>,
    /// The exact wire PDU of the NOTIFICATION this FSM last sent
    /// (RFC 7854 section 4.9: the Peer Down reason-1 data is "a BGP
    /// PDU carrying the NOTIFICATION that would have been sent to
    /// the peer"). Captured in [`Self::send_msg`]; cleared by
    /// [`Self::reset`]. A NOTIFICATION send always precedes this
    /// FSM's close, so the capture doubles as the "the local end
    /// closed with a notification" classification.
    sent_notification_wire: Option<Vec<u8>>,
    negotiated_hold_time: u16,
    peer_bgp_id: Option<RouterId>,
    peer_as: Option<Asn>,
    peer_capabilities: Vec<Capability>,
    /// RFC 7911 families on which this speaker transmits Add-Path
    /// (negotiated at OPEN: the peer advertised Receive).
    add_path_tx: Vec<NlriFamily>,
    /// RFC 7911 families on which this speaker receives Add-Path
    /// (negotiated at OPEN: the peer advertised Send).
    add_path_rx: Vec<NlriFamily>,
    /// RFC 4724 section 4.1 recovery window: the families whose
    /// End-of-RIB re-advertisement has not finished since the
    /// speaker restarted with
    /// [`PeerConfig::graceful_restart_state`] set. Non-empty means
    /// the session is still recovering - an OPEN built now carries
    /// the R bit (section 3) so the peer retains our routes; once a
    /// family's marker goes out ([`Self::send_end_of_rib_for`]) the
    /// family leaves the set, and a re-established session after the
    /// last one stops announcing the restart. Survives
    /// [`Self::reset`]: the recovery spans transport incarnations
    /// until the initial dump completes.
    pub(crate) restart_pending_families: Vec<NlriFamily>,
    /// RFC 5549 Extended Next-Hop tuples negotiated with the peer
    /// (intersection of our advertised tuples and the peer's). Empty when
    /// the capability was not advertised by either side.
    extended_next_hop: Vec<ExtNextHopTuple>,
    /// draft-ietf-idr-bgp-bfd-strict-mode-19: the BFD liveness last
    /// reported by the embedder. `None` means BFD is not configured for
    /// the session (the draft's `BfdEnabled` is false). The value
    /// survives [`BgpPeer::reset`] - BFD belongs to the transport
    /// incarnation, not the BGP handshake.
    bfd_state: Option<BfdState>,
    /// Whether the reported BFD liveness was ever `Up` - the liveness
    /// source has demonstrated it works, so a later Down is a
    /// *failure* of a working probe rather than a probe that never
    /// came up. Survives [`BgpPeer::reset`] like [`Self::bfd_state`]
    /// (the BFD session is continuous across BGP incarnations). The
    /// Established entry check distinguishes the two: section 8.7.2 must not
    /// let a session sit Established over a probe that just failed,
    /// but section 8.6.2 lets a non-strict handshake complete while BFD is
    /// Down and never came up - the draft's event-driven reading
    /// (and FRR: only an Up->Down transition on an established peer
    /// tears the session).
    bfd_was_up: bool,
    /// Whether both speakers advertised the BFD Strict-Mode capability
    /// (the draft's `BfdStrictNegotiated`). Recomputed at each OPEN.
    bfd_strict_negotiated: bool,
    /// True while the OPEN exchange is complete but the FSM is waiting
    /// for BFD to leave Down before sending KEEPALIVE (the draft's
    /// `OpenSentBfdUpPending` sub-state).
    bfd_pending: bool,
    /// Latched when the FSM queued Cease / BFD Down (6/10) for a BFD
    /// Down teardown. The router uses it to classify the close and to
    /// skip graceful-restart retention: the peer's forwarding path is
    /// gone, so keeping its routes would blackhole traffic.
    bfd_down_teardown: bool,
    /// Exchange plane (feature `exchange-plane`): the
    /// local configuration advertised in OPEN, when enabled.
    #[cfg(feature = "exchange-plane")]
    exchange_plane: Option<crate::extensions::exchange_plane::ExchangePlaneConfig>,
    /// Exchange plane: the negotiation result - `Some`
    /// only when both OPENs carried the capability with the same
    /// version and a non-empty key intersection
    /// (`docs/research/EXCHANGE-PLANE.md` section 3).
    #[cfg(feature = "exchange-plane")]
    exchange_plane_session: Option<crate::extensions::exchange_plane::ExchangePlaneSession>,
    /// Exchange plane: the per-sender monotonic record
    /// sequence (design section 6) - strictly increasing across every record
    /// set this session sends.
    #[cfg(feature = "exchange-plane")]
    exchange_plane_sequence: u32,
    /// Exchange plane: inbound replay protection
    /// (design section 6) - highest accepted sequence per key id, bound to
    /// the current session instance's OPEN nonce.
    #[cfg(feature = "exchange-plane")]
    exchange_plane_replay: crate::extensions::exchange_plane::ReplayTracker,
    /// Exchange plane: the OPEN nonce in effect for the
    /// current session instance - the configured nonce mixed with the
    /// per-OPEN counter. The nonce is a session-instance tag (it
    /// travels in the clear), so uniqueness across instances is what
    /// matters for replay protection; mixing the OPEN counter delivers
    /// that without an RNG in the no-std FSM.
    #[cfg(feature = "exchange-plane")]
    exchange_plane_open_nonce: [u8; 8],
    /// Exchange plane: how many OPENs this FSM sent
    /// (session instances).
    #[cfg(feature = "exchange-plane")]
    exchange_plane_open_count: u32,
    pub(crate) out_buf: Vec<u8>,
    /// Reusable encode scratch, sized to the negotiated message
    /// ceiling. Every outbound message encodes here first and
    /// `out_buf` copies the written prefix - the scratch bytes are
    /// fully overwritten by each encode (the encoder writes every
    /// byte it exposes, reserving and back-patching the length
    /// field), so no zeroing between messages. The previous shape
    /// allocated a fresh ceiling-sized zeroed `Vec` per message -
    /// every KEEPALIVE on every session paid a 4 KiB allocation and
    /// fill.
    encode_scratch: Vec<u8>,
    /// Per-type message counters (FRR "Message statistics" parity).
    /// Lives beside the FSM state so `reset()` (a re-establishment)
    /// leaves it untouched - see [`PeerMessageStats`].
    msg_stats: PeerMessageStats,
    hold_remaining: u64,
    keepalive_remaining: u64,
    established: bool,
    /// Latched when a Cease / Connection Collision Resolution NOTIFICATION (RFC
    /// 4486 subcode 7) arrives from the peer: the peer's section 6.8 resolver
    /// decided against this transport. Cleared by [`BgpPeer::reset`] (the next
    /// transport incarnation) - embedders read it after a session drops to tell
    /// a collision loss from every other Idle cause.
    received_cease_collision: bool,
    /// Latched when ANY NOTIFICATION arrives from the peer: the peer told
    /// us the session is going down deliberately (RFC 4486) - the helper
    /// semantics differ from a silent transport death (BIRD parity: no
    /// stale-route retention after a NOTIFICATION, the peer announced it
    /// is not coming back). Cleared by [`BgpPeer::reset`].
    received_notification: bool,
    /// The NOTIFICATION this speaker last sent, latched at
    /// [`Self::send_msg`] so a close the FSM itself initiated can name
    /// its RFC 4271 section 4.5 cause (error code, subcode and the diagnostic
    /// Data field) on the operator surfaces - `show sessions`
    /// classification and the log - without a packet capture. Cleared
    /// by [`BgpPeer::reset`]; `None` while no NOTIFICATION was sent in
    /// this session incarnation.
    sent_notification: Option<SentNotification>,
    /// Routes the RFC 9234 section 5 egress rule withheld on this session: a
    /// configured role refused a route that already carried OTC
    /// (`advertise_with_originator` counts each). Monotonic across
    /// re-establishment like [`Self::message_stats`] - it is pure
    /// accounting, and the router surfaces it as a once-per-session
    /// notice instead of a per-route log line. A role-less session
    /// never counts: without a configured role the section 5 procedure does
    /// not apply.
    pub(crate) otc_withheld: u64,
}

/// The NOTIFICATION the FSM last queued for the peer: the wire codes
/// plus the Data field decoded as the diagnostic text the close paths
/// attach (`malformed MP_REACH_NLRI NLRI`, ...). Empty `reason` when the
/// NOTIFICATION carried no data (a hold-timer expiry, a Cease).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentNotification {
    /// RFC 4271 section 4.5 Error Code (1 Message Header Error ... 6 Cease).
    pub code: u8,
    /// RFC 4271 section 4.5 Error Subcode for `code`.
    pub subcode: u8,
    /// The Data field as text, when the sender attached a diagnostic.
    pub reason: String,
}

/// Timer IDs used by BgpPeer.
pub mod timer_ids {
    use lr_core::fsm::TimerId;
    pub const CONNECT_RETRY: TimerId = TimerId(1);
    pub const HOLD: TimerId = TimerId(2);
    pub const KEEPALIVE: TimerId = TimerId(3);
    pub const IDLE_HOLD: TimerId = TimerId(4);
    /// draft-ietf-idr-bgp-bfd-strict-mode-19 section 3 `BfdHoldTimer`: bounds
    /// the wait for BFD Up when the negotiated BGP hold time is zero.
    pub const BFD_HOLD: TimerId = TimerId(5);
}

/// ConnectRetryTimer interval (RFC 4271 section 8.2.1.1 suggests 120
/// seconds; embedders that want a different cadence re-arm the timer
/// themselves). Every arm that arms or re-arms CONNECT_RETRY uses
/// this constant, so the sites cannot drift.
pub(crate) const CONNECT_RETRY_MS: u64 = 5_000;

/// RFC 4271 section 8.2.1.5 + section 10.2: on entering OpenSent the local
/// system "sets the HoldTimer to a large value"; the suggested value is four
/// minutes. The negotiated value re-arms HOLD when the OPEN arrives and the FSM
/// transitions to OpenConfirm.
const OPEN_SENT_HOLD_MS: u64 = 4 * 60 * 1000;

/// RFC 4271 section 4.5 Error Subcode for the Finite State Machine Error
/// (Error Code 5): the subcode names the state the FSM was in when
/// the unexpected message arrived - 1 OpenSent, 2 OpenConfirm,
/// 3 Established. FRR's `bgp_fsm_error_subcode` maps the same way
/// (`BGP_NOTIFY_FSM_ERR_SUBCODE_OPENSENT/OPENCONFIRM/ESTABLISHED`).
/// Subcode 0 (Unspecific) stays for the states the RFC leaves
/// unnamed - an unsolicited message can only arrive once a session
/// is being negotiated, so in practice every site below names a
/// state.
fn fsm_error_subcode(state: BgpState) -> u8 {
    match state {
        BgpState::OpenSent => 1,
        BgpState::OpenConfirm => 2,
        BgpState::Established => 3,
        _ => 0,
    }
}

impl BgpPeer {
    pub fn new(cfg: PeerConfig) -> Self {
        let codec = BgpCodec::new().with_asn4(cfg.asn4);
        let restart_pending_families = if cfg.graceful_restart_state {
            crate::extensions::graceful_restart::advertised_families(&cfg)
        } else {
            Vec::new()
        };
        Self {
            cfg,
            codec,
            state: BgpState::Idle,
            sent_open_wire: None,
            sent_notification_wire: None,
            negotiated_hold_time: 0,
            peer_bgp_id: None,
            peer_as: None,
            peer_capabilities: Vec::new(),
            add_path_tx: Vec::new(),
            add_path_rx: Vec::new(),
            extended_next_hop: Vec::new(),
            restart_pending_families,
            bfd_state: None,
            bfd_was_up: false,
            bfd_strict_negotiated: false,
            bfd_pending: false,
            bfd_down_teardown: false,
            #[cfg(feature = "exchange-plane")]
            exchange_plane: None,
            #[cfg(feature = "exchange-plane")]
            exchange_plane_session: None,
            #[cfg(feature = "exchange-plane")]
            exchange_plane_sequence: 0,
            #[cfg(feature = "exchange-plane")]
            exchange_plane_replay: crate::extensions::exchange_plane::ReplayTracker::new(),
            #[cfg(feature = "exchange-plane")]
            exchange_plane_open_nonce: [0u8; 8],
            #[cfg(feature = "exchange-plane")]
            exchange_plane_open_count: 0,
            out_buf: Vec::new(),
            encode_scratch: Vec::new(),
            msg_stats: PeerMessageStats::default(),
            hold_remaining: 0,
            keepalive_remaining: 0,
            established: false,
            received_cease_collision: false,
            received_notification: false,
            sent_notification: None,
            otc_withheld: 0,
        }
    }

    /// Per-type message counters for this peer (FRR `show bgp neighbor`
    /// "Message statistics" parity). Monotonic across re-establishment;
    /// see [`PeerMessageStats`].
    pub fn message_stats(&self) -> &PeerMessageStats {
        &self.msg_stats
    }

    /// How many routes the RFC 9234 section 5 egress rule withheld on this
    /// session (see the field's doc). The counter survives
    /// [`Self::reset`].
    pub fn otc_withheld(&self) -> u64 {
        self.otc_withheld
    }

    pub fn state(&self) -> BgpState {
        self.state
    }
    pub fn is_established(&self) -> bool {
        self.established
    }
    pub fn peer_bgp_id(&self) -> Option<RouterId> {
        self.peer_bgp_id
    }
    pub fn peer_as(&self) -> Option<Asn> {
        self.peer_as
    }
    pub fn negotiated_hold_time(&self) -> u16 {
        self.negotiated_hold_time
    }
    pub fn config(&self) -> &PeerConfig {
        &self.cfg
    }

    /// Mutable config access for pre-establishment tuning (e.g. enabling
    /// Add-Path). Changing identity or capability settings after the
    /// session establishes has no effect until it re-establishes.
    pub fn config_mut(&mut self) -> &mut PeerConfig {
        &mut self.cfg
    }

    /// Whether RFC 7911 Add-Path NLRI framing is active outbound for
    /// `family` (we may advertise multiple paths, each identified by a
    /// path identifier).
    pub fn add_path_tx_for(&self, family: NlriFamily) -> bool {
        self.add_path_tx.contains(&family)
    }

    /// Whether RFC 7911 Add-Path NLRI framing is active inbound for
    /// `family` (the peer may advertise multiple paths to us).
    pub fn add_path_rx_for(&self, family: NlriFamily) -> bool {
        self.add_path_rx.contains(&family)
    }

    /// Whether Add-Path was negotiated in either direction.
    pub fn add_path_negotiated(&self) -> bool {
        !self.add_path_tx.is_empty() || !self.add_path_rx.is_empty()
    }

    /// Whether an UPDATE may carry routes of `family` on this session.
    /// Both directions consult the same gate: advertisement egress
    /// ([`crate::advertise`](crate::advertise)) and UPDATE ingress
    /// (MP_REACH_NLRI processing). IPv4 unicast follows the FRR
    /// `bgp default ipv4-unicast` posture
    /// ([`PeerConfig::ipv4_unicast_active`]): the legacy family needs
    /// no Multiprotocol capability, so no peer-capability check
    /// applies. Every other family requires BOTH speakers to have
    /// enabled it - the family in the local
    /// [`mp_families`](crate::peer::PeerConfig::mp_families) and the
    /// corresponding Multiprotocol capability in the peer's OPEN
    /// (RFC 4760 section 8: "To have a bi-directional exchange of routing
    /// information for a particular <AFI, SAFI> ..., each such speaker
    /// MUST advertise to the other ... the capability to support that
    /// particular <AFI, SAFI> route"). BIRD discards routes a family
    /// without a channel advertises; FRR ignores them with a log.
    pub fn update_family_active(&self, family: NlriFamily) -> bool {
        if family == NlriFamily::IPV4_UNICAST {
            self.cfg.ipv4_unicast_active()
        } else {
            self.cfg.mp_families.contains(&family)
                && self
                    .peer_capabilities
                    .iter()
                    .any(|cap| cap.as_multiprotocol() == Some((family.afi, family.safi)))
        }
    }

    /// The peer's PATHS-LIMIT receive limit for `family`
    /// (draft-ietf-idr-addpath-paths-limit-00 section 3): the maximum number
    /// of Add-Path paths this speaker may send for one prefix.
    /// `None` when the peer advertised no non-zero limit or Add-Path
    /// transmit is not negotiated for the family (the draft's
    /// mandatory gating).
    pub fn paths_limit_tx_for(&self, family: NlriFamily) -> Option<u16> {
        if !self.add_path_tx_for(family) {
            return None;
        }
        crate::extensions::paths_limit::peer_limit(&self.peer_capabilities, family)
    }

    /// The locally configured PATHS-LIMIT receive limit for `family`:
    /// the maximum number of Add-Path paths this speaker accepts for
    /// one prefix. `None` when unset or Add-Path receive is not
    /// negotiated for the family.
    pub fn paths_limit_rx_for(&self, family: NlriFamily) -> Option<u16> {
        if !self.add_path_rx_for(family) {
            return None;
        }
        crate::extensions::paths_limit::local_limit(&self.cfg, family)
    }

    /// RFC 5549 tuples negotiated with the peer (intersection of our
    /// advertised tuples and the peer's). Empty when neither side
    /// advertised the capability.
    pub fn negotiated_extended_next_hop(&self) -> &[ExtNextHopTuple] {
        &self.extended_next_hop
    }

    /// True when `(nlri_afi, nlri_safi, nexthop_afi)` is in the
    /// negotiated set - i.e. we may emit IPv6 next-hops for IPv4 NLRI on
    /// this session.
    pub fn extended_next_hop_for(&self, nlri_afi: u16, nlri_safi: u8, nexthop_afi: u16) -> bool {
        crate::extensions::extended_next_hop::supports(
            &self.extended_next_hop,
            nlri_afi,
            nlri_safi,
            nexthop_afi,
        )
    }

    /// Exchange plane (feature `exchange-plane`):
    /// enable the plane for this session. The capability is advertised
    /// in the next OPEN; the plane activates only when the peer
    /// advertises it too (design section 3). Off by default.
    #[cfg(feature = "exchange-plane")]
    pub fn set_exchange_plane(
        &mut self,
        cfg: crate::extensions::exchange_plane::ExchangePlaneConfig,
    ) {
        self.exchange_plane = Some(cfg);
    }

    /// Exchange plane: the negotiation result.
    /// `Some` only after OPEN when both speakers advertised the
    /// capability and the key intersection is non-empty.
    #[cfg(feature = "exchange-plane")]
    pub fn exchange_plane_session(
        &self,
    ) -> Option<&crate::extensions::exchange_plane::ExchangePlaneSession> {
        self.exchange_plane_session.as_ref()
    }

    /// Whether both speakers negotiated the RFC 2918 route-refresh
    /// capability. ORF (RFC 5291 section 6) requires ROUTE-REFRESH support, so
    /// a configured ORF capability also demands and implies it.
    pub fn route_refresh_negotiated(&self) -> bool {
        (self.cfg.route_refresh || !self.cfg.orf.is_empty())
            && self
                .peer_capabilities
                .iter()
                .any(|cap| cap.code == crate::capabilities::CapabilityCode::RouteRefresh)
    }

    /// Peer-advertised RFC 4724 restart time, when graceful restart was
    /// negotiated. The caller retains stale routes no longer than this limit.
    ///
    /// Returns `None` when either side did not advertise the RFC 4724
    /// capability, or when the peer's value is malformed - the retention
    /// deadline in `lr-router` then defaults to zero (no retention).
    /// Delegates the local-knob + peer-capability check to
    /// [`crate::extensions::graceful_restart::negotiated`] and the
    /// peer-time decode to
    /// [`crate::extensions::graceful_restart::peer_restart_time`].
    pub fn negotiated_graceful_restart_time(&self) -> Option<u16> {
        if !crate::extensions::graceful_restart::negotiated(&self.cfg, &self.peer_capabilities) {
            return None;
        }
        crate::extensions::graceful_restart::peer_restart_time(&self.peer_capabilities)
    }

    /// Whether both speakers exchanged the RFC 9494 Long-Lived Graceful
    /// Restart capability *and* the RFC 4724 GR capability. Per section 4.5 an
    /// LLGR capability received without GR is ignored.
    ///
    /// Delegates the GR-half of the negotiation to
    /// [`crate::extensions::graceful_restart::peer_offered`] for
    /// parity with the asn4 / enhanced_rr / long_lived helpers.
    pub fn llgr_negotiated(&self) -> bool {
        if !self.cfg.long_lived || !self.cfg.graceful_restart {
            return false;
        }
        let peer_gr = crate::extensions::graceful_restart::peer_offered(&self.peer_capabilities);
        let peer_llgr = self
            .peer_capabilities
            .iter()
            .any(|cap| cap.code == crate::capabilities::CapabilityCode::LongLivedGracefulRestart);
        peer_gr && peer_llgr
    }

    /// Peer-advertised Long-Lived Stale Time for one address family
    /// (RFC 9494 section 4.2): the extra retention window that begins after the
    /// RFC 4724 restart time elapses. Families the peer did not list are
    /// deemed zero (section 4.2); `None` means LLGR is not usable at all.
    pub fn negotiated_llgr_stale_time(&self, family: NlriFamily) -> Option<u32> {
        if !self.llgr_negotiated() {
            return None;
        }
        Some(
            self.peer_capabilities
                .iter()
                .filter_map(crate::capabilities::Capability::as_long_lived_gr)
                .flatten()
                .find(|(afi, safi, _, _)| *afi == family.afi && *safi == family.safi)
                .map(|(_, _, _, llst)| llst)
                .unwrap_or(0),
        )
    }

    /// Address families for which the peer advertised a nonzero LLGR
    /// stale time (RFC 9494 section 4.2) and which are enabled locally. This
    /// includes legacy IPv4 unicast when the session also uses MP-BGP.
    pub fn negotiated_llgr_families(&self) -> Vec<(NlriFamily, u32)> {
        if !self.llgr_negotiated() {
            return Vec::new();
        }
        let ipv4_active = self.cfg.ipv4_unicast_active();
        self.peer_capabilities
            .iter()
            .filter_map(crate::capabilities::Capability::as_long_lived_gr)
            .flatten()
            .filter_map(|(afi, safi, _, llst)| {
                let family = NlriFamily { afi, safi };
                let active = if family == NlriFamily::IPV4_UNICAST {
                    ipv4_active
                } else {
                    self.cfg.mp_families.contains(&family)
                };
                (llst > 0 && active).then_some((family, llst))
            })
            .collect()
    }

    /// Whether both speakers advertised the Link-Local Next Hop
    /// capability (draft-ietf-idr-linklocal-capability-06 section 2), so a
    /// 16-octet fe80::/10 next hop may be sent and accepted.
    pub fn link_local_negotiated(&self) -> bool {
        crate::extensions::link_local_next_hop::negotiated(&self.cfg, &self.peer_capabilities)
    }

    /// Whether the session transport is itself IPv6 link-local - the
    /// local address (and therefore the peer, since link-local
    /// addresses are on-link only per RFC 4291 section 2.5.6) is an fe80::/10
    /// IPv6 address. RFC 2545 section 3 already permits a link-local
    /// next-hop on a directly-attached session without any capability,
    /// so the codec accepts an LL-only next-hop in that case; the
    /// draft-ietf-idr-linklocal-capability-06 opt-in only gates the
    /// case where the transport is NOT link-local (e.g. a global IPv6
    /// transport or a tunnel) and the next-hop still is.
    pub fn transport_is_link_local(&self) -> bool {
        matches!(
            self.cfg.local_address,
            Some(lr_core::addr::IpAddr::V6(b))
                if crate::extensions::link_local_next_hop::is_link_local(&b)
        )
    }

    /// Whether an LL-only MP_REACH next-hop may be accepted on this
    /// session: either the Link-Local Next Hop capability was
    /// negotiated (the draft's opt-in), or the transport itself is
    /// link-local (RFC 2545 section 3's directly-attached session).
    pub fn link_local_next_hop_allowed(&self) -> bool {
        self.link_local_negotiated() || self.transport_is_link_local()
    }

    /// Whether the codec currently accepts and emits RFC 8654 Extended
    /// Messages (both speakers advertised capability code 6).
    pub fn codec_extended_message_active(&self) -> bool {
        self.codec.extended_message_active()
    }

    /// The peer's FQDN/hostname capability value
    /// (draft-walton-bgp-hostname-capability-02), as `(hostname,
    /// domain)`. `None` when the peer did not advertise the capability
    /// or its value is malformed.
    pub fn peer_fqdn(&self) -> Option<(String, String)> {
        crate::extensions::fqdn::peer_fqdn(&self.peer_capabilities)
    }

    /// The peer's Software Version capability value
    /// (draft-abraitis-bgp-version-capability-18). `None` when the peer
    /// did not advertise it or its value is malformed.
    pub fn peer_software_version(&self) -> Option<String> {
        crate::extensions::software_version::peer_software_version(&self.peer_capabilities)
    }

    pub fn enhanced_route_refresh_negotiated(&self) -> bool {
        self.route_refresh_negotiated()
            && self.cfg.enhanced_rr
            && self.peer_capabilities.iter().any(|cap| {
                cap.code == crate::capabilities::CapabilityCode::EnhancedRouteRefresh
                    && cap.value.is_empty()
            })
    }

    /// Queue an RFC 2918 ROUTE-REFRESH request for an address family.
    ///
    /// Returns `false` without writing bytes unless the session is established
    /// and both speakers advertised the capability in OPEN.
    pub fn request_route_refresh(&mut self, family: NlriFamily) -> bool {
        self.enqueue_route_refresh(crate::message::RouteRefresh::new(family))
    }

    fn enqueue_route_refresh(&mut self, refresh: crate::message::RouteRefresh) -> bool {
        if !self.is_established() || !self.route_refresh_negotiated() {
            return false;
        }
        self.send_msg(&BgpMessage::RouteRefresh(refresh))
    }

    /// Whether both speakers advertised the RFC 5291 ORF capability.
    pub fn orf_negotiated(&self) -> bool {
        crate::extensions::orf::negotiated(&self.cfg, &self.peer_capabilities)
    }

    /// Send RFC 5291 ORF entries in a ROUTE-REFRESH.
    ///
    /// Only lists for an `<AFI/SAFI, ORF-Type>` we advertised as willing
    /// to send (SEND or BOTH) and the peer advertised as willing to
    /// receive (RECEIVE or BOTH) are put on the wire (section 6). Returns
    /// `false` without writing bytes when the session is not
    /// established, ORF was not negotiated, or no list survives the
    /// filter.
    pub fn send_orf(
        &mut self,
        family: NlriFamily,
        when: crate::message::OrfWhenToRefresh,
        lists: &[crate::message::OrfList],
    ) -> bool {
        if !self.is_established() || !self.route_refresh_negotiated() {
            return false;
        }
        let Some(lists) = crate::extensions::orf::filter_outgoing(
            &self.cfg,
            &self.peer_capabilities,
            family,
            lists,
        ) else {
            return false;
        };
        self.send_msg(&BgpMessage::RouteRefresh(
            crate::message::RouteRefresh::with_orf(family, when, lists),
        ))
    }

    /// The peer's OPEN capabilities, in the order they were received.
    pub fn peer_capabilities(&self) -> &[Capability] {
        &self.peer_capabilities
    }

    /// Start an RFC 7313 enhanced-refresh response for an address family.
    pub fn begin_enhanced_route_refresh(&mut self, family: NlriFamily) -> bool {
        self.enhanced_route_refresh_negotiated()
            && self.enqueue_route_refresh(crate::message::RouteRefresh::begin_of_rib(family))
    }

    /// Finish an RFC 7313 enhanced-refresh response for an address family.
    pub fn end_enhanced_route_refresh(&mut self, family: NlriFamily) -> bool {
        self.enhanced_route_refresh_negotiated()
            && self.enqueue_route_refresh(crate::message::RouteRefresh::end_of_rib(family))
    }

    /// Push inbound bytes; decode and emit any actions for consumed messages. A
    /// protocol-level parse error is converted into the FSM's
    /// `BgpEvent::ParseError`, which sends the required NOTIFICATION and closes
    /// the session (RFC 4271 section 6) - the error is not surfaced to the
    /// embedder as a generic parse failure.
    pub fn feed_bytes(&mut self, bytes: &[u8]) -> Result<Vec<BgpAction>, ParseError> {
        let mut actions = Vec::new();
        let mut r = lr_core::buf::ReadBuf::new(bytes);
        loop {
            let before = r.position();
            match self.codec.decode_bgp(&mut r) {
                Ok(None) => break,
                Ok(Some(msg)) => {
                    // Wire-boundary accounting (FRR parity): count
                    // every decoded message, even one the FSM's
                    // current state then refuses.
                    self.msg_stats.count_received(&msg);
                    actions.extend(self.step(BgpEvent::Message(msg)));
                }
                Err(BgpError::Notification(n)) => {
                    // A well-formed NOTIFICATION from the peer: it
                    // decoded and counts at the wire boundary, even though
                    // the FSM surfaces it as a parse-level fatal event.
                    self.msg_stats.notification_received += 1;
                    actions.extend(self.step(BgpEvent::ParseError(n)));
                    break;
                }
                Err(BgpError::Truncated) => break,
                Err(BgpError::TreatAsWithdraw { update, reason, .. }) => {
                    // Wire-boundary accounting (FRR parity): the frame
                    // decoded far enough to be classified and salvaged.
                    self.msg_stats
                        .count_received(&BgpMessage::Update((*update).clone()));
                    // RFC 7606 section 4: a framing error inside the
                    // attribute list withdraws the message's routes but
                    // keeps the session. Parsing continues with the
                    // message after the defective frame - the codec
                    // already dropped it from the carryover.
                    actions.extend(self.step(BgpEvent::TreatAsWithdraw(update, reason)));
                }
                Err(BgpError::Codec(s)) => {
                    actions.extend(self.step(BgpEvent::ParseError(BgpNotification::new(
                        crate::error::BgpErrorCode::Update as u8,
                        crate::error::BgpUpdateErrorSubcode::MalformedAttributeList as u8,
                        s.into_bytes(),
                    ))));
                    break;
                }
            }
            if r.position() == before && r.remaining() > 0 {
                break;
            }
        }
        Ok(actions)
    }

    pub fn drain_outgoing(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.out_buf)
    }

    /// Encode one message onto the outbound buffer and account it in
    /// [`PeerMessageStats`]. Every egress message goes through this
    /// single choke point so the counters stay exact - including the
    /// End-of-RIB marker (an empty UPDATE) and the NOTIFICATION a
    /// parse error produces. Returns whether the encode succeeded.
    pub(crate) fn send_msg(&mut self, msg: &BgpMessage) -> bool {
        let out_before = self.out_buf.len();
        if !self.encode_onto_out_buf(msg) {
            return false;
        }
        self.msg_stats.count_sent(msg);
        if let BgpMessage::Notification(n) = msg {
            // Latch the cause for the close paths: the router
            // reads it when the FSM's Close action arrives and
            // surfaces the codes and diagnostic instead of a
            // generic "other".
            self.sent_notification = Some(SentNotification {
                code: n.error_code,
                subcode: n.error_subcode,
                reason: String::from_utf8_lossy(&n.data).into_owned(),
            });
            // RFC 7854 section 4.9 wire retention: the Peer Down
            // reason-1 data is the NOTIFICATION PDU itself - the
            // exact bytes appended to `out_buf`, not a rebuild.
            self.sent_notification_wire = Some(self.out_buf[out_before..].to_vec());
        }
        true
    }

    /// Encode one message into [`Self::encode_scratch`] and append it
    /// to `out_buf`. Every egress encode funnels through here - the
    /// scratch is reused across messages, so the steady state pays one
    /// copy of the message body instead of a ceiling-sized zeroed
    /// allocation per message.
    fn encode_onto_out_buf(&mut self, msg: &BgpMessage) -> bool {
        let ceiling = self.codec.max_len() as usize;
        if self.encode_scratch.len() < ceiling {
            self.encode_scratch.resize(ceiling, 0);
        }
        let Ok(n) = self
            .codec
            .encode(msg, &mut WriteBuf::new(&mut self.encode_scratch))
        else {
            return false;
        };
        self.out_buf.extend_from_slice(&self.encode_scratch[..n]);
        true
    }

    /// Build and queue the OPEN this session's configuration
    /// advertises. Returns `false` when the capability set cannot
    /// be carried on the wire - a capability whose value exceeds the
    /// one-octet length of RFC 5492 section 3. In that case nothing is sent:
    /// an OPEN silently missing the capability would bring the
    /// session up without the feature the operator configured (the
    /// negotiation would simply never include it), so the failure is
    /// loud instead - a Cease NOTIFICATION with the diagnostic in
    /// the Data field, and the caller closes without ever entering
    /// OpenSent.
    fn enqueue_open(&mut self) -> bool {
        // RFC 4271 section 4.2: "An implementation MUST reject Hold Time values
        // of one or two seconds" - every conformant peer refuses such an
        // OPEN, so proposing one can only produce a session that dies
        // with Unacceptable Hold Time the moment the OPEN lands. A local
        // configuration fault, not a peer fault: refuse to send it (the
        // same posture the oversized-capability check below takes) and
        // name the value in the Cease's Data field so the operator sees
        // the knob to fix. Zero, the Hold Timer off, and 3+ are the
        // proposable values; the daemon's config layer rejects 1-2
        // before a session is ever built - this is the library-side
        // guard for embedders that construct `PeerConfig` directly.
        if self.cfg.hold_time != 0 && self.cfg.hold_time < 3 {
            self.enqueue_notification_with_data(
                BgpErrorCode::Cease,
                BgpCeaseSubcode::OtherConfigurationChange as u8,
                format!(
                    "hold_time {} violates RFC 4271 section 4.2 (zero or at least 3 seconds)",
                    self.cfg.hold_time
                )
                .into_bytes(),
            );
            return false;
        }
        let mut caps: Vec<Capability> = Vec::new();
        // RFC 4893 / RFC 6793 4-byte AS capability: the local knob
        // (`cfg.asn4`) gates advertisement. The capability value is
        // the local AS (even when it fits in 2 bytes - RFC 6793 section 4.2.2
        // lets the peer use the 4-byte form). The helper centralises
        // the construction so a future change to the capability shape
        // lands in one place (mirrors `enhanced_rr::open_capability`
        // / `long_lived::open_capability`).
        if let Some(cap) = asn4::open_capability(&self.cfg) {
            caps.push(cap);
        }
        for fam in &self.cfg.mp_families {
            caps.push(Capability::multiprotocol(fam.afi, fam.safi));
        }
        // RFC 5291 section 6: a speaker that advertises ORF MUST support
        // ROUTE-REFRESH, so configuring ORF implies the capability even
        // when the explicit route-refresh knob is off.
        if self.cfg.route_refresh || !self.cfg.orf.is_empty() {
            caps.push(Capability::route_refresh());
        }
        if self.cfg.enhanced_rr {
            caps.push(Capability::enhanced_rr());
        }
        // RFC 4724 section 3: list the families whose state we can preserve -
        // the receiving speaker retains routes exactly for these
        // (section 4.2). The F bit is set: the library keeps Adj-RIB-In across
        // reconnects within the same process (the reference daemon).
        // The R bit carries the section 4.1 recovery state: a session whose
        // End-of-RIB re-advertisement is still pending (a restart with
        // forwarding preserved) announces the restart, a session that
        // finished its initial dump does not. The
        // `graceful_restart::open_capability_for` helper centralises the
        // construction (mirrors `asn4::open_capability` /
        // `enhanced_rr::open_capability` / `long_lived::open_capability`).
        let gr_restart_state = !self.restart_pending_families.is_empty();
        if let Some(gr) =
            crate::extensions::graceful_restart::open_capability_for(&self.cfg, gr_restart_state)
        {
            caps.push(gr);
        }
        // RFC 9494 section 4.1: LLGR is advertised alongside the GR capability.
        if let Some(llgr) = crate::extensions::long_lived::open_capability(&self.cfg) {
            caps.push(llgr);
        }
        // RFC 7911 section 4.4: offer to send and receive multiple paths for
        // every family this session speaks.
        let add_path_families = crate::extensions::addpath::advertised_families(&self.cfg);
        if !add_path_families.is_empty() {
            let tuples: Vec<(u16, u8, bool, bool)> = add_path_families
                .iter()
                .map(|f| (f.afi, f.safi, true, true))
                .collect();
            caps.push(Capability::add_path(&tuples));
        }
        // RFC 5549 section 4: advertise the Extended Next-Hop tuples configured
        // for this session (filtered to families the session speaks).
        let enh_tuples = crate::extensions::extended_next_hop::advertised_tuples(&self.cfg);
        if !enh_tuples.is_empty() {
            let raw: Vec<(u16, u8, u16)> = enh_tuples
                .iter()
                .map(|t| (t.nlri_afi, t.nlri_safi, t.nexthop_afi))
                .collect();
            caps.push(Capability::extended_next_hop(&raw));
        }
        // 2.x capability block: advertise each capability
        // the local config opted the session into. Each helper
        // returns `None` when the knob is off, so the OPEN only
        // carries capabilities the operator enabled - peers that do
        // not understand a code treat it as inert per RFC 5492 section 3.
        if let Some(cap) = crate::extensions::extended_message::open_capability(&self.cfg) {
            caps.push(cap);
        }
        if let Some(cap) = crate::extensions::bgp_role::open_capability(&self.cfg) {
            caps.push(cap);
        }
        if let Some(cap) = crate::extensions::fqdn::open_capability(&self.cfg) {
            caps.push(cap);
        }
        if let Some(cap) = crate::extensions::bfd_strict_mode::open_capability(&self.cfg) {
            caps.push(cap);
        }
        if let Some(cap) = crate::extensions::software_version::open_capability(&self.cfg) {
            caps.push(cap);
        }
        if let Some(cap) = crate::extensions::paths_limit::open_capability(&self.cfg) {
            caps.push(cap);
        }
        if let Some(cap) = crate::extensions::link_local_next_hop::open_capability(&self.cfg) {
            caps.push(cap);
        }
        if let Some(cap) = crate::extensions::orf::open_capability(&self.cfg) {
            caps.push(cap);
        }
        // Exchange plane: advertise when configured
        // (feature-gated; RFC 5492 section 3 makes the unknown capability
        // inert for peers without it). Each OPEN bumps the instance
        // counter and mixes it into the advertised nonce - a fresh
        // session instance gets a fresh nonce, which is what makes
        // cross-instance replay detectable (design section 6).
        #[cfg(feature = "exchange-plane")]
        if let Some(xp) = self.exchange_plane_for_open() {
            caps.push(xp.capability());
        }
        let param_value = match Capability::try_encode_set(&caps) {
            Ok(v) => v,
            Err(e) => {
                // A local configuration fault, not a peer fault: the
                // session refuses to come up rather than negotiate
                // without the capability (FRR answers its own
                // oversized-capability the same way - the session
                // cannot start). The Data field carries the diagnostic
                // so the operator sees which capability overflowed.
                self.enqueue_notification_with_data(
                    BgpErrorCode::Cease,
                    BgpCeaseSubcode::OtherConfigurationChange as u8,
                    format!(
                        "capability {} exceeds the RFC 5492 one-octet length",
                        e.code.to_u8()
                    )
                    .into_bytes(),
                );
                return false;
            }
        };
        let mut open = Open::new(self.cfg.local_as, self.cfg.hold_time, self.cfg.local_bgp_id);
        open.params.push(crate::message::open::OpenParam {
            param_type: crate::message::open::OpenParam::PARAM_TYPE_CAPABILITY,
            value: param_value,
        });
        // RFC 7854 section 4.10 wire retention: a BMP Peer Up message
        // carries the full OPEN this speaker transmitted, so record
        // the exact bytes leaving the FSM (the appended `out_buf`
        // slice, not a later re-encode).
        let out_before = self.out_buf.len();
        if self.encode_onto_out_buf(&BgpMessage::Open(open)) {
            self.msg_stats.open_sent += 1;
            self.sent_open_wire = Some(self.out_buf[out_before..].to_vec());
        }
        true
    }

    fn enqueue_keepalive(&mut self) {
        if self.encode_onto_out_buf(&BgpMessage::Keepalive(Keepalive)) {
            self.msg_stats.keepalive_sent += 1;
        }
    }

    /// Exchange plane (feature `exchange-plane`): the effective
    /// OPEN-time plane configuration - the configured nonce mixed with
    /// the OPEN instance counter. Returns a clone carrying the nonce
    /// this session instance advertises (used for both the capability
    /// value and the negotiation's local_nonce).
    #[cfg(feature = "exchange-plane")]
    fn exchange_plane_for_open(
        &mut self,
    ) -> Option<crate::extensions::exchange_plane::ExchangePlaneConfig> {
        self.exchange_plane_open_count = self.exchange_plane_open_count.wrapping_add(1);
        let mut nonce = self
            .exchange_plane
            .as_ref()
            .map(|c| c.nonce)
            .unwrap_or([0u8; 8]);
        // Mix the instance counter into the last four octets: an XOR of
        // a be-encoded counter is enough to make per-instance nonces
        // distinct (the nonce tags the session instance; it is not a
        // secret).
        let count = self.exchange_plane_open_count.to_be_bytes();
        for (i, b) in count.iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        self.exchange_plane_open_nonce = nonce;
        let mut cfg = self.exchange_plane.clone()?;
        cfg.nonce = nonce;
        Some(cfg)
    }

    /// Exchange plane ingress (feature `exchange-plane`): take over a received
    /// type-251 attribute. Returns the private record store attribute to ride
    /// the route bag (`None` = drop the records; the route's standard content
    /// always survives - design section 8 fail-open for route data).
    /// Verification order per design section 6: nonce echo, then the
    /// authentication tag, then the sequence window - the window advances only
    /// for a fully verified record, so an unauthenticated sender cannot freeze
    /// the record stream with a forged high sequence.
    ///
    /// `actions` collects `Event::Log` lines for verification failures
    /// so embedders can see tampering/replay attempts without the
    /// session being affected.
    #[cfg(feature = "exchange-plane")]
    pub(crate) fn consume_exchange_plane(
        &mut self,
        wire: Option<&crate::path::PathAttribute>,
        actions: &mut Vec<BgpAction>,
    ) -> Option<crate::path::PathAttribute> {
        use crate::extensions::exchange_plane as xp;

        let wire = wire?;
        let Some(session) = self.exchange_plane_session.as_ref() else {
            // Plane inactive on this session (not configured, or the
            // negotiation did not activate): the attribute is unknown
            // optional-transitive forwarding material - keep it in the
            // bag; the section 5.3 relay pass marks it Partial.
            return Some(wire.clone());
        };

        // Design section 7: a Partial-bit record is forwarding material - the
        // attribute crossed a non-lr speaker, so it is not consumed and
        // not verifiable here (the tag was computed against the last lr
        // hop's receiver nonce, not ours). Park the raw body so egress
        // can re-emit it byte-identically.
        if wire.flags.partial() {
            return Some(crate::path::PathAttribute::new(
                crate::path::PathAttrFlags::new().set_optional(true),
                AttrType::LrExchangePlaneRecords,
                xp::store_partial_raw(&wire.value),
            ));
        }

        let record = match xp::ExchangeRecord::decode(&wire.value) {
            Ok(r) => r,
            Err(e) => {
                actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
                    "exchange-plane: dropping malformed record set on session {}: {:?}",
                    self.cfg.peer_id, e
                ))));
                return None;
            }
        };
        // Design section 6 order: (1) the nonce echo must match our OPEN nonce
        // (a record captured from another session instance replays into
        // a dead corner); (2) the tag must verify under a negotiated key;
        // (3) the sequence window advances - only now, on a fully
        // verified record, because committing the window before the tag
        // check would let an unauthenticated sender park a huge sequence
        // in the tracker and starve every later legitimate record.
        if record.nonce_echo != session.local_nonce {
            actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
                "exchange-plane: dropped record with foreign-session nonce on session {}",
                self.cfg.peer_id
            ))));
            return None;
        }
        let Some(key) = session.keys.iter().find(|k| k.id == record.key_id) else {
            actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
                "exchange-plane: dropped record signed under unknown key id {} on session {}",
                record.key_id, self.cfg.peer_id
            ))));
            return None;
        };
        if !record.verify(key) {
            actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
                "exchange-plane: authentication tag mismatch on session {} (tampering?)",
                self.cfg.peer_id
            ))));
            return None;
        }
        if self.exchange_plane_replay.accept(
            record.key_id,
            record.sequence,
            &record.nonce_echo,
            &session.local_nonce,
        ) != xp::ReplayDecision::Accept
        {
            actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
                "exchange-plane: dropped stale sequence {} (replay?) on session {}",
                record.sequence, self.cfg.peer_id
            ))));
            return None;
        }
        Some(crate::path::PathAttribute::new(
            crate::path::PathAttrFlags::new().set_optional(true),
            AttrType::LrExchangePlaneRecords,
            xp::store_verified(&record),
        ))
    }

    /// Exchange plane egress (feature `exchange-plane`): attach the
    /// wire record-set attribute to an advertised route, or forward the
    /// route's existing type-251 attribute as-is when it carries
    /// forwarding material this session did not consume. Called after
    /// all the early-return egress gates, before the UPDATE is encoded.
    #[cfg(feature = "exchange-plane")]
    pub(crate) fn attach_exchange_plane(
        &mut self,
        attrs: &mut crate::path::PathAttributes,
        route: &Route,
    ) {
        use crate::extensions::exchange_plane as xp;

        // The private record store never leaves this speaker.
        let store = attrs.remove(AttrType::LrExchangePlaneRecords);

        // A wire attribute the session did not consume at ingress (the
        // plane was inactive then, or the peer is not an lr speaker) is
        // forwarding material: re-emit byte-identically and never stack
        // a second type-251 attribute on top (RFC 4271 section 6.3 duplicate
        // attribute check).
        if let Some(received) = attrs.remove(AttrType::Other(xp::ATTRIBUTE_TYPE)) {
            attrs.insert(received);
            return;
        }

        let (Some(local), Some(session)) = (&self.exchange_plane, &self.exchange_plane_session)
        else {
            return;
        };

        // Decode the parked record set (if any) so build_record_set can
        // forward the provenance chain with the scope decremented.
        let received = match store.as_ref().map(|a| xp::load_store(&a.value)) {
            Some(Some((xp::STORE_VERIFIED, payload))) => xp::ExchangeRecord::decode(payload).ok(),
            Some(Some((xp::STORE_PARTIAL_RAW, raw))) => {
                // Forwarding material from an inactive ingress: re-emit
                // with the Partial bit set (section 5.3).
                attrs.insert(crate::path::PathAttribute::new(
                    crate::path::PathAttrFlags::new()
                        .set_optional(true)
                        .set_transitive(true)
                        .set_partial(true),
                    AttrType::Other(xp::ATTRIBUTE_TYPE),
                    raw.to_vec(),
                ));
                return;
            }
            _ => None,
        };

        // The outbound sequence is per-session monotonic (design section 6); a
        // u32 counter exhausted means the plane stops attaching rather
        // than wrapping into replayed sequence space.
        let Some(sequence) = self.exchange_plane_sequence.checked_add(1) else {
            return;
        };
        let input = xp::EgressInput {
            local_as: self.cfg.local_as.as_u32(),
            locally_originated: route.origin.proto == 2,
            prefix: &route.key.prefix,
            received: received.as_ref(),
            peer_as: self.cfg.peer_as.as_u32(),
            // RFC 4271 section 9.1.2.2 step (e): the IGP metric from the local
            // decision point to the route's NEXT_HOP, read back from
            // the private `LrIgpMetric` tag the embedder attached when
            // it had access to the IGP RIB. `None` falls through to 0
            // in `build_record_set` (the documented "off" value for the
            // hint's `igp_cost`).
            igp_metric: attrs.igp_metric(),
            // Route-flap FoM (RFC 2439 section 4.1.2), read back from the
            // private `LrDampFom` tag the damping import hook
            // stamped when the prefix carried flap history. `None`
            // - damping off, or no history - falls through to 0 in
            // `build_record_set` (the documented "off" value).
            damp_fom: attrs.damp_fom(),
        };
        let Some(out) = xp::build_record_set(local, session, &input, sequence) else {
            return;
        };
        self.exchange_plane_sequence = sequence;
        attrs.insert(crate::path::PathAttribute::new(
            crate::path::PathAttrFlags::new()
                .set_optional(true)
                .set_transitive(true),
            AttrType::Other(xp::ATTRIBUTE_TYPE),
            out.record.encode(),
        ));
    }

    pub fn enqueue_notification(&mut self, code: BgpErrorCode, subcode: u8) {
        self.enqueue_notification_with_data(code, subcode, Vec::new());
    }

    /// Queue a NOTIFICATION with a Data field (RFC 4271 section 4.5). The
    /// router-side teardown paths whose subcode carries structured
    /// data - e.g. the PATHS-LIMIT "Maximum Number of Paths Reached"
    /// Cease (draft-ietf-idr-addpath-paths-limit-00 section 4 Figure 2) -
    /// use this; everything else keeps the empty-data
    /// [`Self::enqueue_notification`].
    pub fn enqueue_notification_with_data(
        &mut self,
        code: BgpErrorCode,
        subcode: u8,
        data: Vec<u8>,
    ) {
        let n = BgpNotification::new(code as u8, subcode, data);
        self.send_msg(&BgpMessage::Notification(n));
    }

    fn handle_open_in_opensent(&mut self, open: &Open) -> (BgpState, Vec<BgpAction>) {
        if open.version != 4 {
            // RFC 4271 section 6.2: Unsupported Version Number carries a
            // 2-octet Data field naming a locally supported version -
            // the highest one below the peer's bid, or the lowest
            // supported one when the peer bid below every supported
            // version. This speaker supports only version 4, so both
            // cases answer 4.
            self.enqueue_notification_with_data(BgpErrorCode::Open, 1, 4u16.to_be_bytes().to_vec());
            return (BgpState::Idle, vec![BgpAction::Close]);
        }
        let mut peer_as = open.my_as;
        let mut caps: Vec<Capability> = Vec::new();
        for p in &open.params {
            if p.param_type == crate::message::open::OpenParam::PARAM_TYPE_CAPABILITY {
                // A capability chain whose declared lengths overrun the
                // parameter's value is a malformed OPEN (RFC 4271 section 6.2)
                // - both references reject the session on it (FRR
                // `bgp_capability_parse` answers an Open Message Error
                // NOTIFICATION; BIRD `bgp_read_capabilities` treats a
                // bad capability as a protocol error). Tolerating it
                // truncated the chain at the corrupt TLV, silently
                // hiding that capability and every one behind it - a
                // corrupt Four-Octet-AS length downgraded the session
                // to 2-byte AS_PATH (RFC 6793 section 4.2.2).
                match Capability::decode_set(&p.value) {
                    Ok(decoded) => caps.extend(decoded),
                    Err(_) => {
                        // Subcode 0 (unspecific): no registered
                        // subcode names a malformed capability chain;
                        // FRR sends the same shape for it
                        // (`BGP_NOTIFY_OPEN_MALFORMED_ATTR`).
                        self.enqueue_notification(BgpErrorCode::Open, 0);
                        return (BgpState::Idle, vec![BgpAction::Close]);
                    }
                }
            } else {
                // RFC 4271 section 6.2: an Optional Parameter this speaker does
                // not recognize is an error, not something to drop on the
                // floor - the subcode is Unsupported Optional Parameter.
                // Both references reject the session on an unknown type
                // (FRR `bgp_open_option_parse`'s default arm, BIRD
                // `bgp_read_options`'s else arm), so a peer trying to
                // negotiate, say, OPEN authentication (parameter type 1)
                // gets an explicit refusal instead of a silent
                // authentication-less session.
                self.enqueue_notification(BgpErrorCode::Open, 4);
                return (BgpState::Idle, vec![BgpAction::Close]);
            }
        }
        // RFC 6793 section 4: the Four-Octet-AS capability value is
        // exactly 4 bytes. A malformed value (length != 4) is a
        // malformed OPEN, not a capability the session negotiates
        // around: the codec toggles the AS_PATH width on the
        // capability code alone, so accepting the malformed shape
        // switched the session to 4-byte AS_PATH while the AS number
        // itself could not be read back from the value. FRR rejects
        // the shape twice over (`bgp_capability_length_check`'s
        // per-code table and `bgp_capability_as4`'s own probe, both
        // answered with Open Message Error subcode 0) and BIRD's
        // `bgp_read_capabilities` case 65 does the same (`goto err`
        // with the default subcode 0).
        if caps.iter().any(|c| {
            c.code == crate::capabilities::CapabilityCode::FourOctetAs && c.value.len() != 4
        }) {
            self.enqueue_notification(BgpErrorCode::Open, 0);
            return (BgpState::Idle, vec![BgpAction::Close]);
        }
        // Dynamic AS4 negotiation (RFC 6793 section 4.2.2): 4-byte AS_PATH
        // encoding is only used when *both* speakers advertised the capability.
        // Our OPEN was already sent with the AS4 capability when configured; if
        // the peer did not offer it, downgrade both directions to the 2-byte
        // width for the lifetime of this session. The downgrade is applied to
        // the codec only - `cfg.asn4` keeps the configured value so a later
        // re-establishment re-negotiates fresh (RFC 6793 negotiation is
        // per-session).
        //
        // `asn4::negotiated` requires the local knob and any peer AS4
        // capability (the value is read separately via `asn4::peer_as4`,
        // which validates the length and falls back to the OPEN's 2-byte
        // field when the value is malformed). The helper centralises
        // the negotiation so a future change to the posture lands in
        // one place (mirrors `enhanced_rr::negotiated`).
        let session_asn4 = asn4::negotiated(&self.cfg, &caps);
        self.codec.set_asn4(session_asn4);
        // RFC 6793 section 4: when the peer's AS does not fit in 2 bytes,
        // the OPEN's 2-byte `My Autonomous System` field is set to
        // `AS_TRANS` (23456) and the real value rides the 4-byte AS
        // capability. `asn4::peer_as4` extracts that value (returns
        // `None` when the capability is absent or malformed, so the
        // 2-byte `peer_as` set above stays). The helper follows the
        // "first occurrence wins" rule on a duplicate, matching
        // RFC 6793 section 4's receiver-side prescription.
        if let Some(as4) = asn4::peer_as4(&caps) {
            peer_as = Asn(as4);
        }
        // RFC 5065 section 4: a member uses its Member-AS in every transaction
        // with a peer in the same confederation, so a confederation
        // session accepts any configured member AS but still rejects an
        // AS outside the confederation. The old check skipped the OPEN
        // identity check entirely whenever `confederation_member` was
        // set, which let an arbitrary peer impersonate a member.
        let confederation_peer = self.cfg.confederation_member
            && self
                .cfg
                .confederation
                .as_ref()
                .is_some_and(|confederation| confederation.contains(peer_as.0));
        if peer_as != self.cfg.peer_as && !confederation_peer {
            self.enqueue_notification(BgpErrorCode::Open, 2);
            return (BgpState::Idle, vec![BgpAction::Close]);
        }
        // RFC 4271 section 6.1 + RFC 6286 section 2.2: a BGP Identifier of
        // 0.0.0.0 is syntactically invalid, and the duplicate-with-local check
        // is AS-wide uniqueness - it only carries meaning on an iBGP session.
        // FRR gates the duplicate arm on `peer->sort == BGP_PEER_IBGP` and BIRD
        // on `p->is_internal`; a zero identifier is rejected on every session
        // kind (FRR sends the received ID as the NOTIFICATION data, BIRD the
        // same four bytes).
        if open.bgp_id.as_u32() == 0
            || (self.cfg.peer_role() == PeerRole::Ibgp && open.bgp_id == self.cfg.local_bgp_id)
        {
            self.enqueue_notification_with_data(
                BgpErrorCode::Open,
                3,
                open.bgp_id.to_v4_bytes().to_vec(),
            );
            return (BgpState::Idle, vec![BgpAction::Close]);
        }
        if open.hold_time != 0 && open.hold_time < 3 {
            self.enqueue_notification(BgpErrorCode::Open, 6);
            return (BgpState::Idle, vec![BgpAction::Close]);
        }
        // RFC 9234 section 4.2: on an eBGP session, reject the connection
        // with the Role Mismatch NOTIFICATION (OPEN error 2/11) when
        // the role pair is not complementary, the peer sent
        // conflicting role values, or local strict mode required the
        // peer's role and it was absent.
        if self.cfg.is_ebgp() {
            if let Err(subcode) = crate::extensions::bgp_role::validate(&self.cfg, &caps) {
                self.enqueue_notification(BgpErrorCode::Open, subcode);
                return (BgpState::Idle, vec![BgpAction::Close]);
            }
        }
        self.peer_bgp_id = Some(open.bgp_id);
        self.peer_as = Some(peer_as);
        self.peer_capabilities = caps;

        // RFC 7911 section 4.4: Add-Path works per address family and per
        // direction. We transmit multiple paths only where the peer
        // offered to receive them, and accept them only where the peer
        // offered to send. The codec switches NLRI framing accordingly.
        let peer_add_path: Vec<(u16, u8, bool, bool)> = self
            .peer_capabilities
            .iter()
            .filter_map(Capability::as_add_path)
            .flatten()
            .collect();
        let (tx, rx) = crate::extensions::addpath::negotiated_directions(&self.cfg, &peer_add_path);
        self.add_path_tx = tx;
        self.add_path_rx = rx;
        self.codec
            .set_add_path(self.add_path_tx.clone(), self.add_path_rx.clone());

        // RFC 8654 section 3: when both speakers advertised the Extended
        // Message capability, raise the codec's per-message length
        // ceiling from the RFC 4271 section 4.1 4096-octet limit to 65535
        // octets. The negotiation helper is the established
        // `advertised` / `peer_offered` / `negotiated` triple shape
        // - the codec gate is the consumer.
        let extended_message_negotiated =
            crate::extensions::extended_message::negotiated(&self.cfg, &self.peer_capabilities);
        self.codec.set_extended_message(extended_message_negotiated);

        // RFC 5549 section 4: Extended Next-Hop is usable only for tuples both
        // speakers advertised. Store the intersection; the egress path
        // consults it before rewriting an IPv4 NEXT_HOP to IPv6.
        let peer_enh: Vec<ExtNextHopTuple> = self
            .peer_capabilities
            .iter()
            .filter_map(|cap| cap.as_extended_next_hop())
            .flatten()
            .map(|(a, s, n)| ExtNextHopTuple::new(a, s, n))
            .collect();
        self.extended_next_hop =
            crate::extensions::extended_next_hop::negotiated_tuples(&self.cfg, &peer_enh);

        // Exchange plane: activate only when both sides
        // advertised the capability with the same version and a
        // non-empty key intersection (design section 3). Otherwise the plane
        // stays off - the session is unaffected either way. Each new
        // OPEN nonce is a fresh sequence space (design section 6): the replay
        // window and the outbound sequence counter reset with it.
        #[cfg(feature = "exchange-plane")]
        {
            // Negotiate against the nonce this session instance actually
            // advertised (the OPEN counter is mixed in - see
            // `exchange_plane_for_open`).
            let local = self.exchange_plane.as_ref().map(|c| {
                let mut l = c.clone();
                l.nonce = self.exchange_plane_open_nonce;
                l
            });
            self.exchange_plane_session = match local {
                Some(local) => self
                    .peer_capabilities
                    .iter()
                    .find_map(crate::extensions::exchange_plane::parse_capability)
                    .and_then(|peer_open| {
                        crate::extensions::exchange_plane::negotiate(&local, &peer_open)
                    }),
                None => None,
            };
            self.exchange_plane_replay.reset();
            self.exchange_plane_sequence = 0;
        }

        // RFC 4271 section 4.2: the Hold Timer is the smaller of our configured
        // hold time and the peer's. A zero received hold time disables
        // the hold timer entirely (section 8: "the HoldTimer and
        // KeepaliveTimer are not started") - we must not substitute our
        // own value.
        self.negotiated_hold_time = open.hold_time.min(self.cfg.hold_time);
        self.hold_remaining = (self.negotiated_hold_time as u64) * 1000;
        let keepalive = self.cfg.keepalive_interval();
        self.keepalive_remaining =
            u64::from(keepalive.min((self.negotiated_hold_time / 3).max(1))) * 1000;

        // draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.5: when BFD is
        // enabled and strict-mode was negotiated, the FSM must not send
        // KEEPALIVE or advance to OpenConfirm until BFD is Up (or
        // AdminDown, which the draft treats as an acceptable non-Down
        // state). An unknown BFD state is not Up.
        self.bfd_strict_negotiated =
            crate::extensions::bfd_strict_mode::negotiated(&self.cfg, &self.peer_capabilities);
        let bfd_gate = self.bfd_strict_negotiated
            && !self
                .bfd_state
                .map(BfdState::satisfies_gate)
                .unwrap_or(false);
        self.bfd_pending = bfd_gate;
        let mut actions = vec![];
        if bfd_gate {
            // section 8.5.1: no KEEPALIVE and no KeepaliveTimer while pending.
            // A non-zero BGP hold time bounds the wait; a zero hold time
            // would never expire, so the draft's BfdHoldTimer bounds it
            // instead (section 3, default 30 s).
            if self.negotiated_hold_time == 0 && self.cfg.bfd_hold_time > 0 {
                actions.push(BgpAction::SetTimer(
                    timer_ids::BFD_HOLD,
                    TimerSpec::once(u64::from(self.cfg.bfd_hold_time) * 1000),
                ));
            }
            return (BgpState::OpenSent, actions);
        }
        // RFC 4271 section 8 (OpenSent, "the local system: ... sends a
        // KEEPALIVE message ... changes its state to OpenConfirm"): the
        // OpenConfirm KEEPALIVE is sent unconditionally - only the HoldTimer
        // and KeepaliveTimer are conditional ("If the negotiated hold time
        // value is zero, then the HoldTimer and KeepaliveTimer are not
        // started"). Gating the KEEPALIVE itself on a non-zero hold time left
        // every hold-time-0 session stuck in OpenConfirm: the peer never
        // received the KEEPALIVE that completes the Established transition.
        self.enqueue_keepalive();
        // RFC 4271 section 8.2.1.5 armed a large-value HoldTimer on the
        // OpenSent entry to bound the OPEN wait. The negotiated value
        // now supersedes it - cancel unconditionally, then re-arm
        // only when the negotiated hold time is non-zero (section 4.4:
        // "If the negotiated Hold Time interval is zero, then
        // periodic KEEPALIVE messages MUST NOT be sent" and section 8:
        // "the HoldTimer and KeepaliveTimer are not started"). A
        // bare SetTimer would not replace the existing entry -
        // `TimerQueue::arm` is pure push - so a hold-time-0 session
        // would carry the four-minute OpenSent timer into Established
        // and be torn down by (Established, TimerHoldExpired) 240 s
        // after transport open, in direct violation of section 8.
        actions.push(BgpAction::CancelTimer(timer_ids::HOLD));
        if self.negotiated_hold_time > 0 {
            actions.push(BgpAction::SetTimer(
                timer_ids::HOLD,
                TimerSpec::once(self.hold_remaining),
            ));
            actions.push(BgpAction::SetTimer(
                timer_ids::KEEPALIVE,
                TimerSpec::once(self.keepalive_remaining),
            ));
        }
        (BgpState::OpenConfirm, actions)
    }

    /// Advance out of `OpenSentBfdUpPending` once BFD is no longer
    /// Down: send the KEEPALIVE the OPEN path deferred and start the
    /// negotiated timers (draft-ietf-idr-bgp-bfd-strict-mode-19
    /// section 8.5.1).
    fn leave_bfd_pending(&mut self) -> Vec<BgpAction> {
        self.bfd_pending = false;
        let mut actions = vec![BgpAction::CancelTimer(timer_ids::BFD_HOLD)];
        // RFC 4271 section 8 (OpenConfirm entry): the KEEPALIVE that completes
        // the Established transition is sent unconditionally - only the
        // HoldTimer and KeepaliveTimer are gated on a non-zero
        // negotiated hold time. The main OPEN path (above) stopped
        // gating the KEEPALIVE on hold-time-0 sessions for the same
        // reason; the BFD release path matched it.
        self.enqueue_keepalive();
        // Same rationale as the main OPEN path: the OpenSent
        // large-value HoldTimer (RFC 4271 section 8.2.1.5) is still armed
        // from the Connect/Active -> OpenSent transition - the BFD
        // pending wait happened under it. Cancel it unconditionally
        // and re-arm only for a non-zero negotiated hold time, or a
        // hold-time-0 session carries the four-minute timer into
        // Established and is torn down 240 s after transport open.
        actions.push(BgpAction::CancelTimer(timer_ids::HOLD));
        if self.negotiated_hold_time > 0 {
            actions.push(BgpAction::SetTimer(
                timer_ids::HOLD,
                TimerSpec::once(self.hold_remaining),
            ));
            actions.push(BgpAction::SetTimer(
                timer_ids::KEEPALIVE,
                TimerSpec::once(self.keepalive_remaining),
            ));
        }
        actions
    }

    /// Queue Cease / BFD Down (6/10) and latch the deliberate
    /// teardown (draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.5.2,
    /// section 8.6.2, section 8.7.2; the subcode is RFC 9384 section 4.1).
    fn bfd_down_close(&mut self) -> Vec<BgpAction> {
        self.enqueue_notification(BgpErrorCode::Cease, BgpCeaseSubcode::BfdDown as u8);
        self.bfd_down_teardown = true;
        self.bfd_pending = false;
        self.established = false;
        vec![
            BgpAction::CancelTimer(timer_ids::BFD_HOLD),
            BgpAction::Close,
        ]
    }

    /// Drive the FSM with an event; return actions to dispatch.
    pub fn step(&mut self, ev: BgpEvent) -> Vec<BgpAction> {
        let mut my_actions: Vec<BgpAction> = Vec::new();
        let new_state: BgpState = match (self.state, &ev) {
            (BgpState::Idle, BgpEvent::ManualStart) => {
                my_actions.push(BgpAction::SetTimer(
                    timer_ids::CONNECT_RETRY,
                    TimerSpec::once(CONNECT_RETRY_MS),
                ));
                BgpState::Connect
            }
            // RFC 4271 section 8.2.1 (Idle): the IdleHoldTimer expiry (Event
            // 13, one of the three damping events the state defines)
            // re-starts the session - same action set as a start event.
            // The RFC leaves the damping method to the implementation
            // ("the method of preventing persistent peer oscillation is
            // outside the scope of this document"), and both
            // references re-dial from Idle on a timer: FRR arms its
            // `t_start` in the Idle entry (bgp_timer_set) and BIRD
            // re-runs `bgp_active` off the proto event with the
            // startup-delay backoff. The FSM never arms IDLE_HOLD
            // itself - an embedder that wants the automated restart
            // arms it with its own backoff when a session lands in
            // Idle; one that manages restarts itself (the daemon's
            // connector thread does) never sees the arm fire. The
            // event must dispatch rather than fall into the `(s, _)`
            // fallthrough: the FFI exports
            // `lr_bgp_peer_step_timer_idle_hold` and the tutorial lists
            // `TimerIdleHold` among the events the FSM expects.
            (BgpState::Idle, BgpEvent::TimerIdleHold) => {
                my_actions.push(BgpAction::SetTimer(
                    timer_ids::CONNECT_RETRY,
                    TimerSpec::once(CONNECT_RETRY_MS),
                ));
                BgpState::Connect
            }
            (BgpState::Connect, BgpEvent::TransportOpen)
            | (BgpState::Active, BgpEvent::TransportOpen) => {
                if !self.enqueue_open() {
                    // The capability set cannot be carried: the Cease
                    // with the diagnostic is already queued; close the
                    // transport and stay out of OpenSent - the session
                    // never comes up without the capability the
                    // operator configured.
                    self.established = false;
                    my_actions.push(BgpAction::Close);
                    BgpState::Idle
                } else {
                    // RFC 4271 section 8.2.1.5: on entering OpenSent the local
                    // system "sets the HoldTimer to a large value" per
                    // section 10.2 (suggested 4 minutes). A peer that never
                    // replies with OPEN cannot strand the session in
                    // OpenSent forever; the HoldTimer firing drives
                    // (OpenSent, TimerHoldExpired) to a HoldTimerExpired
                    // NOTIFICATION (added below). The negotiated value
                    // re-arms HOLD once OPEN arrives.
                    my_actions.push(BgpAction::SetTimer(
                        timer_ids::HOLD,
                        TimerSpec::once(OPEN_SENT_HOLD_MS),
                    ));
                    BgpState::OpenSent
                }
            }
            // RFC 4271 section 8.2.4 (Connect): ConnectRetryTimer expiry
            // drops the stuck dial, restarts the timer and
            // re-initiates - the state stays Connect. section 8.2.5
            // (Active): the expiry restarts the timer and moves back
            // to Connect to dial again. Both arms MUST re-arm
            // CONNECT_RETRY: the old `(Connect, TimerConnectRetry)
            // => Active` arm emitted no actions and Active had no
            // arm at all, so the timer fired once per session and a
            // session driven purely through the FSM API (no
            // embedder-side dialer) sat in Active forever. The FSM
            // is transport-free - `TransportOpen` reports the
            // embedder's dial result - so the re-armed timer plus the
            // state move are the retry signal, the same contract
            // `bgp_reconnect`/`bgp_start` implement in FRR for these
            // two cells.
            (BgpState::Connect, BgpEvent::TimerConnectRetry) => {
                my_actions.push(BgpAction::SetTimer(
                    timer_ids::CONNECT_RETRY,
                    TimerSpec::once(CONNECT_RETRY_MS),
                ));
                BgpState::Connect
            }
            (BgpState::Active, BgpEvent::TimerConnectRetry) => {
                my_actions.push(BgpAction::SetTimer(
                    timer_ids::CONNECT_RETRY,
                    TimerSpec::once(CONNECT_RETRY_MS),
                ));
                BgpState::Connect
            }
            (BgpState::OpenSent, BgpEvent::Message(BgpMessage::Open(_))) => {
                // RFC 4271 section 8.2.2: an OPEN in OpenSent is the normal
                // transition - but only the first. A second one is a
                // duplicate of an already-processed OPEN, the same
                // Finite State Machine Error the OpenConfirm and
                // Established arms below raise. The only way to still
                // be in OpenSent after accepting an OPEN is the BFD
                // strict-mode gate holding the handshake
                // (draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.5.1), and
                // `bfd_pending` is set exactly for that hold - cleared
                // the moment the gate releases (leave_bfd_pending) or
                // tears the session down (bfd_down_close, reset), so
                // it is the precise duplicate marker: a teardown that
                // leaves `peer_bgp_id` set (bfd_down_close does not
                // clear it) must not poison the next incarnation's
                // first OPEN into an error. Re-running the normal arm
                // on a duplicate would redo the whole negotiation -
                // capabilities, timers, the exchange-plane replay
                // window - on a message the peer had no cause to
                // retransmit.
                if self.bfd_pending {
                    self.enqueue_notification(
                        BgpErrorCode::FsmError,
                        fsm_error_subcode(self.state),
                    );
                    self.established = false;
                    my_actions.push(BgpAction::Close);
                    BgpState::Idle
                } else {
                    let open = if let BgpEvent::Message(BgpMessage::Open(ref o)) = ev {
                        o.clone()
                    } else {
                        unreachable!()
                    };
                    let (s, a) = self.handle_open_in_opensent(&open);
                    my_actions.extend(a);
                    s
                }
            }
            (BgpState::OpenConfirm, BgpEvent::Message(BgpMessage::Keepalive(_))) => {
                // section 8.7.2 invariant, applied at the transition boundary:
                // an Established session must not exist while a *working* BFD
                // probe reports Down. A Down edge that arrived during the
                // handshake is only *recorded* by the section 8.3.2/section
                // 8.4.2/section 8.5/section 8.6.2 arms - OpenSent ignores it
                // outside the strict-mode pending gate and OpenConfirm ignores
                // it without the strict-mode negotiation - so without this
                // check the edge is consumed with no effect and the session
                // sits Established over a dead probe until the hold timer
                // expires (the fast-fail contract silently lost). The
                // `bfd_was_up` gate keeps section 8.6.2's letter for a probe
                // that never came up: a non-strict session may establish with
                // BFD Down and no Up behind it, and only a probe that failed
                // tears the transition down.
                if self.bfd_state == Some(BfdState::Down) && self.bfd_was_up {
                    my_actions.extend(self.bfd_down_close());
                    BgpState::Idle
                } else {
                    self.established = true;
                    my_actions.push(BgpAction::Emit(lr_core::event::Event::PeerStateChange {
                        session: self.cfg.peer_id,
                        peer_state: "Established",
                    }));
                    BgpState::Established
                }
            }
            (BgpState::Established, BgpEvent::Message(BgpMessage::Keepalive(_))) => {
                // RFC 4271 section 4.4: when the negotiated Hold Time is zero,
                // neither the Hold Timer nor the KeepaliveTimer is ever
                // armed - the session lives on transport alone. Re-arming
                // HOLD with a zero interval fires it on the next tick
                // (the timer treats 0 as "immediately"), tearing down
                // every hold-time-0 session after the first message.
                if self.negotiated_hold_time > 0 {
                    self.hold_remaining = (self.negotiated_hold_time as u64) * 1000;
                    my_actions.push(BgpAction::CancelTimer(timer_ids::HOLD));
                    my_actions.push(BgpAction::SetTimer(
                        timer_ids::HOLD,
                        TimerSpec::once(self.hold_remaining),
                    ));
                }
                BgpState::Established
            }
            (BgpState::Established, BgpEvent::Message(BgpMessage::RouteRefresh(refresh))) => {
                // RFC 2918 section 2 (Normal subtype) and RFC 7313 section 3.2
                // (BoRR/EoRR demarcation subtypes) dispatch through
                // this arm. The base route-refresh capability gates
                // every subtype (RFC 7313 section 1: enhanced refresh
                // extends RFC 2918, so the base capability is the
                // precondition); the Enhanced Route Refresh
                // capability additionally gates the demarcation
                // subtypes (RFC 7313 section 3.1: a speaker that did not
                // advertise the capability must not send BoRR/EoRR,
                // and a receiver that did not advertise it must
                // silently ignore them per section 3.2).
                use crate::message::RouteRefreshSubtype;
                if self.route_refresh_negotiated() {
                    // RFC 2918 section 4: "The <AFI, SAFI> carried in such a
                    // message should be one of the <AFI, SAFI> that the
                    // peer has advertised to the speaker at the session
                    // establishment time via capability advertisement."
                    // A refresh for a family the session does not carry
                    // (not enabled locally, or the peer never advertised
                    // the Multiprotocol capability) would ask the router
                    // to re-advertise an Adj-RIB-Out the egress gate
                    // refuses anyway - the request is ignored, the same
                    // way FRR ignores a refresh for an unconfigured AFI.
                    let family_carried = self.update_family_active(refresh.family);
                    if let Some(orf) = &refresh.orf {
                        // RFC 5291 section 4/section 6: an ORF ROUTE-REFRESH is
                        // not a plain refresh request - it carries entries the
                        // receiver applies to its Adj-RIB-Out. It is only valid
                        // when both speakers advertised the ORF capability and
                        // the peer is allowed to send this
                        // `<AFI/SAFI, ORF-Type>`; entries that fail that test
                        // are ignored (section 6).
                        if crate::extensions::orf::negotiated(&self.cfg, &self.peer_capabilities) {
                            let lists = crate::extensions::orf::filter_received(
                                &self.cfg,
                                &self.peer_capabilities,
                                refresh.family,
                                orf,
                            );
                            if !lists.is_empty() {
                                my_actions.push(BgpAction::OrfReceived {
                                    family: refresh.family,
                                    when: orf.when,
                                    lists,
                                });
                            }
                        }
                    } else {
                        match refresh.subtype {
                            RouteRefreshSubtype::Normal => {
                                if family_carried {
                                    my_actions
                                        .push(BgpAction::RouteRefreshRequested(refresh.family));
                                }
                            }
                            RouteRefreshSubtype::BeginOfRib => {
                                // RFC 7313 section 3.2: BoRR. Only surface when
                                // both speakers advertised the Enhanced
                                // Route Refresh capability; a peer that
                                // sends a BoRR without negotiating the
                                // capability is malformed and the receiver
                                // silently ignores per section 3.2. The family
                                // gate applies for the same RFC 2918 section 4
                                // reason as the Normal subtype.
                                if family_carried && self.enhanced_route_refresh_negotiated() {
                                    my_actions.push(BgpAction::BeginOfRouteRefresh(refresh.family));
                                }
                            }
                            RouteRefreshSubtype::EndOfRib => {
                                // RFC 7313 section 3.3: EoRR is treated as the
                                // End-of-RIB marker (RFC 4724 section 4) for
                                // the family, so the existing
                                // `BgpAction::EndOfRib` runs the same helper in
                                // the router (`on_end_of_rib`): the
                                // GR-retention purge for the family ends, and
                                // stale routes the peer did not refresh are
                                // removed. Only surface when the capability is
                                // negotiated; a peer that sends an EoRR without
                                // negotiating the capability is malformed
                                // (silently ignored per section 3.2). The
                                // family gate applies for the same RFC 2918
                                // section 4 reason as the Normal subtype.
                                if family_carried && self.enhanced_route_refresh_negotiated() {
                                    my_actions.push(BgpAction::EndOfRib(refresh.family));
                                }
                            }
                            RouteRefreshSubtype::Unknown => {
                                // RFC 7313 section 3.2: an unknown subtype MUST
                                // be silently ignored. No action emitted.
                            }
                        }
                    }
                }
                // When the base route-refresh capability was not
                // negotiated the message is a state violation but
                // RFC 4271 section 6 already covers it through the
                // negotiated capability gate; no action emitted and
                // stay Established (matching the previous behaviour
                // for the Normal subtype when the base capability
                // was off).
                BgpState::Established
            }
            (BgpState::Established, BgpEvent::Message(BgpMessage::Update(_))) => {
                let update = if let BgpEvent::Message(BgpMessage::Update(ref u)) = ev {
                    u.clone()
                } else {
                    unreachable!()
                };
                let (actions, fatal) = self.handle_update_in_established(&update, None);
                self.update_aftermath(actions, fatal, &mut my_actions)
            }
            (BgpState::Established, BgpEvent::TreatAsWithdraw(ref update, reason)) => {
                // RFC 7606 section 4: the codec salvaged a framing-defective
                // UPDATE. The message's own withdrawals and any
                // MP_UNREACH_NLRI in the parsed prefix are processed
                // like any UPDATE's, and every route the message
                // advertises - the plain NLRI plus a successfully
                // parsed MP_REACH_NLRI - is withdrawn (section 2); the session
                // stays up and the hold timer refreshes like any valid
                // message (RFC 4271 section 4.4).
                let (actions, fatal) = self.handle_update_in_established(update, Some(reason));
                self.update_aftermath(actions, fatal, &mut my_actions)
            }
            (BgpState::Established, BgpEvent::TimerKeepalive) => {
                // RFC 4271 section 4.4: "If the negotiated Hold Time interval
                // is zero, then periodic KEEPALIVE messages MUST NOT be
                // sent." A hold-time-0 session never arms this timer
                // on the Established entry (section 8 leaves both timers
                // stopped), so a firing here is a stale entry from an
                // earlier transport incarnation - the queue is a pure
                // push heap and the teardown paths cancel only HOLD.
                // Sending once would re-arm for
                // `keepalive_remaining` (1 s on a hold-0 negotiation)
                // and loop forever; cancel the stale entry instead.
                if self.negotiated_hold_time > 0 {
                    self.enqueue_keepalive();
                    my_actions.push(BgpAction::SetTimer(
                        timer_ids::KEEPALIVE,
                        TimerSpec::once(self.keepalive_remaining),
                    ));
                } else {
                    my_actions.push(BgpAction::CancelTimer(timer_ids::KEEPALIVE));
                }
                BgpState::Established
            }
            (BgpState::Established, BgpEvent::TimerHoldExpired) => {
                self.enqueue_notification(BgpErrorCode::HoldTimerExpired, 0);
                self.established = false;
                my_actions.push(BgpAction::Close);
                BgpState::Idle
            }
            // RFC 4271 section 8.2.2 (OpenSent) and section 8.2.3
            // (OpenConfirm): HoldTimer expiry in either state is a Hold Timer
            // Expired NOTIFICATION (Error Code 4, Subcode 0) followed by a
            // transition to Idle. Without these arms the (s,_) catch-all
            // swallowed the event and the session sat in OpenSent or
            // OpenConfirm forever, leaking the transport.
            (BgpState::OpenSent, BgpEvent::TimerHoldExpired)
            | (BgpState::OpenConfirm, BgpEvent::TimerHoldExpired) => {
                self.enqueue_notification(BgpErrorCode::HoldTimerExpired, 0);
                self.established = false;
                my_actions.push(BgpAction::Close);
                BgpState::Idle
            }
            // RFC 4271 section 8.2.3 (OpenConfirm): on KeepaliveTimer expiry
            // "sends a KEEPALIVE message, and restarts its
            // KeepaliveTimer" - the Established arm does exactly this,
            // and OpenConfirm must match for the timer to keep firing
            // until the peer's KEEPALIVE arrives. Otherwise a slow peer
            // would only ever receive one KEEPALIVE during OpenConfirm.
            (BgpState::OpenConfirm, BgpEvent::TimerKeepalive) => {
                self.enqueue_keepalive();
                if self.negotiated_hold_time > 0 {
                    my_actions.push(BgpAction::SetTimer(
                        timer_ids::KEEPALIVE,
                        TimerSpec::once(self.keepalive_remaining),
                    ));
                }
                BgpState::OpenConfirm
            }
            // draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.5: the OPEN
            // exchange is complete but the KEEPALIVE was withheld
            // because BFD was Down. Any non-Down state (Up, AdminDown,
            // Disabled) releases the pending transition.
            (BgpState::OpenSent, BgpEvent::Bfd(state)) => {
                self.note_bfd(*state);
                if self.bfd_pending && state.satisfies_gate() {
                    my_actions.extend(self.leave_bfd_pending());
                    BgpState::OpenConfirm
                } else {
                    BgpState::OpenSent
                }
            }
            // section 8.6.2: BFD Down tears an OpenConfirm session down only
            // when strict-mode was negotiated; the other BFD events are
            // ignored in this state.
            (BgpState::OpenConfirm, BgpEvent::Bfd(state)) => {
                self.note_bfd(*state);
                if *state == BfdState::Down && self.bfd_strict_negotiated {
                    my_actions.extend(self.bfd_down_close());
                    BgpState::Idle
                } else {
                    BgpState::OpenConfirm
                }
            }
            // section 8.7.2: BFD Down always tears an Established session
            // down with Cease / BFD Down. AdminDown, Disabled and Up
            // are ignored in this state (section 8.7.1).
            (BgpState::Established, BgpEvent::Bfd(state)) => {
                self.note_bfd(*state);
                if *state == BfdState::Down {
                    my_actions.extend(self.bfd_down_close());
                    BgpState::Idle
                } else {
                    BgpState::Established
                }
            }
            // section 8.3.2 / section 8.4.2: BFD Down is ignored in Connect and
            // Active. Idle only records the state for the next OPEN.
            (BgpState::Idle | BgpState::Connect | BgpState::Active, BgpEvent::Bfd(state)) => {
                self.note_bfd(*state);
                self.state
            }
            // section 8.3.3 / section 8.5.2: the BfdHoldTimer only bounds the
            // pending wait; elsewhere it is a stale timer.
            (_, BgpEvent::TimerBfdHoldExpired) => {
                if self.bfd_pending {
                    my_actions.extend(self.bfd_down_close());
                    BgpState::Idle
                } else {
                    self.state
                }
            }
            // RFC 4271 section 8.2.2 (OpenSent): the transport failing under
            // the OPEN wait (Event 18, TcpConnectionFails) closes the
            // connection, restarts the ConnectRetryTimer, keeps
            // listening and moves to Active - the listen-only state
            // whose ConnectRetryTimer expiry re-dials (section 8.2.5, the
            // Active arm above). This is the only transition into
            // Active in a FSM without the DelayOpen optional session
            // attribute (section 8.2.4's Connect Event-18 arm goes to Active
            // only when the DelayOpenTimer runs; without DelayOpen it
            // - and every other state's connection-lost event - goes
            // to Idle, Active through its dedicated section 8.2.3 arm below
            // and the rest through the catch-all).
            (BgpState::OpenSent, BgpEvent::TransportFatal | BgpEvent::TransportClose) => {
                self.established = false;
                my_actions.push(BgpAction::Close);
                my_actions.push(BgpAction::SetTimer(
                    timer_ids::CONNECT_RETRY,
                    TimerSpec::once(CONNECT_RETRY_MS),
                ));
                BgpState::Active
            }
            // RFC 4271 section 8.2.3 (Active): the transport failing while
            // the session listens (Event 18, TcpConnectionFails)
            // "restarts the ConnectRetryTimer (with the initial
            // value)" before releasing the session to Idle - the
            // action list is explicit. The restarted timer firing in
            // Idle changes nothing (section 8.2.1 ignores events 9-12
            // there), so the arm is bookkeeping for the embedder:
            // it marks the death as a retryable dial failure rather
            // than a session the operator stopped. The other states'
            // connection-lost events stay in the catch-all below -
            // section 8.2.2 (Connect) and section 8.2.5 (OpenConfirm) set the
            // ConnectRetryTimer to zero on their way to Idle, and
            // section 8.2.6 (Established) does the same.
            (BgpState::Active, BgpEvent::TransportFatal | BgpEvent::TransportClose) => {
                self.established = false;
                my_actions.push(BgpAction::Close);
                my_actions.push(BgpAction::SetTimer(
                    timer_ids::CONNECT_RETRY,
                    TimerSpec::once(CONNECT_RETRY_MS),
                ));
                BgpState::Idle
            }
            (_, BgpEvent::ManualStop)
            | (_, BgpEvent::TransportFatal)
            | (_, BgpEvent::TransportClose) => {
                self.established = false;
                my_actions.push(BgpAction::Close);
                BgpState::Idle
            }
            // RFC 4271 section 6.8: receiving a NOTIFICATION is always fatal to
            // the session - transition to Idle and let the embedder close
            // the transport. Without this arm a peer-initiated teardown
            // (hold-time expiry, ceasing, malformed UPDATE) would leave us
            // stuck in Established.
            (_, BgpEvent::Message(BgpMessage::Notification(n))) => {
                // RFC 4271 section 6.8 / RFC 4486: a Cease / Connection
                // Collision Resolution means the peer's resolver closed this
                // transport - latch it for the embedder's churn guard.
                self.received_notification = true;
                if n.error_code == BgpErrorCode::Cease as u8
                    && n.error_subcode == BgpCeaseSubcode::ConnectionCollision as u8
                {
                    self.received_cease_collision = true;
                }
                my_actions.push(BgpAction::Emit(lr_core::event::Event::PeerStateChange {
                    session: self.cfg.peer_id,
                    peer_state: "Idle (notification received)",
                }));
                my_actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
                    "peer sent NOTIFICATION code={} sub={} - closing session",
                    n.error_code, n.error_subcode
                ))));
                self.established = false;
                my_actions.push(BgpAction::Close);
                BgpState::Idle
            }
            (_, BgpEvent::ParseError(n)) => {
                let n = n.clone();
                self.send_msg(&BgpMessage::Notification(n));
                self.established = false;
                my_actions.push(BgpAction::Close);
                BgpState::Idle
            }
            // RFC 4271 section 8.2.2 (OpenSent) and section 8.2.3
            // (OpenConfirm): the only messages valid in these states are OPEN
            // (OpenSent), KEEPALIVE (OpenConfirm) and NOTIFICATION (handled by
            // the arm above). An UPDATE arriving before Established is a Finite
            // State Machine Error (Error Code 5, subcode naming the state - RFC
            // 4271 section 4.5): the peer is misbehaving - the session tears
            // down so the embedder can re-establish cleanly.
            (BgpState::OpenSent, BgpEvent::Message(BgpMessage::Update(_)))
            | (BgpState::OpenConfirm, BgpEvent::Message(BgpMessage::Update(_)))
            // A salvaged UPDATE (RFC 7606 section 4) is still an UPDATE:
            // before Established it is the same state violation the
            // plain form is, and the salvage verdict is moot.
            | (BgpState::OpenSent, BgpEvent::TreatAsWithdraw(_, _))
            | (BgpState::OpenConfirm, BgpEvent::TreatAsWithdraw(_, _)) => {
                self.enqueue_notification(BgpErrorCode::FsmError, fsm_error_subcode(self.state));
                self.established = false;
                my_actions.push(BgpAction::Close);
                BgpState::Idle
            }
            // RFC 4271 section 8.2.3 (OpenConfirm) and section 8.2.4
            // (Established): an OPEN message in either state is a duplicate of
            // the one already processed - a Finite State Machine Error.
            // OpenSent handles OPEN as the normal transition to OpenConfirm;
            // this arm covers the post-OpenSent case.
            (BgpState::OpenConfirm, BgpEvent::Message(BgpMessage::Open(_)))
            | (BgpState::Established, BgpEvent::Message(BgpMessage::Open(_))) => {
                self.enqueue_notification(BgpErrorCode::FsmError, fsm_error_subcode(self.state));
                self.established = false;
                my_actions.push(BgpAction::Close);
                BgpState::Idle
            }
            // RFC 4271 section 8.2.2 (OpenSent) accepts only OPEN and
            // NOTIFICATION; section 8.2.3 (OpenConfirm) accepts only KEEPALIVE
            // and NOTIFICATION. A KEEPALIVE in OpenSent (a peer that
            // skipped the OPEN exchange) or a ROUTE-REFRESH in either
            // state is a Finite State Machine Error (Error Code 5,
            // subcode naming the state - RFC 4271 section 4.5).
            // ROUTE-REFRESH is RFC 2918 section 2: "a BGP
            // speaker MUST NOT send a ROUTE-REFRESH message before the
            // BGP connection is in the Established state"; a peer that
            // ignores that rule tears the session down so the embedder
            // can re-establish cleanly. Without these arms the
            // catch-all `(s, _) => s` silently swallowed the
            // misbehaviour - the four-minute OpenSent HoldTimer or the
            // negotiated hold time was the only signal.
            //
            // Exception: draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.5.1
            // holds the FSM in OpenSentBfdUpPending until BFD is Up.
            // The peer has legitimately transitioned to OpenConfirm
            // (its own BFD is Up) and sends its KEEPALIVE on the
            // negotiated keepalive interval; the local FSM is still
            // gating on BFD and must not advance on the KEEPALIVE.
            // Swallow the KEEPALIVE while `bfd_pending` is true, as the
            // catch-all path does; once BFD releases the
            // handshake the OpenConfirm transition sends our own
            // KEEPALIVE and the next inbound KEEPALIVE (or UPDATE)
            // drives Established.
            (BgpState::OpenSent, BgpEvent::Message(BgpMessage::Keepalive(_))) => {
                if self.bfd_pending {
                    BgpState::OpenSent
                } else {
                    self.enqueue_notification(
                        BgpErrorCode::FsmError,
                        fsm_error_subcode(self.state),
                    );
                    self.established = false;
                    my_actions.push(BgpAction::Close);
                    BgpState::Idle
                }
            }
            (BgpState::OpenSent, BgpEvent::Message(BgpMessage::RouteRefresh(_)))
            | (BgpState::OpenConfirm, BgpEvent::Message(BgpMessage::RouteRefresh(_))) => {
                self.enqueue_notification(BgpErrorCode::FsmError, fsm_error_subcode(self.state));
                self.established = false;
                my_actions.push(BgpAction::Close);
                BgpState::Idle
            }
            (s, _) => s,
        };
        self.state = new_state;
        // Outbound bytes stay in out_buf; the embedder drains them via
        // drain_outgoing(). This keeps "actions emitted by step" purely
        // about timers/control.
        my_actions
    }

    /// Reset to Idle. Does not close transport - embedder handles that.
    pub fn reset(&mut self) {
        self.codec = BgpCodec::new().with_asn4(self.cfg.asn4);
        self.state = BgpState::Idle;
        self.established = false;
        // The RFC 7854 wire retention is per-incarnation: a fresh
        // OPEN exchange overwrites the captures anyway, but a session
        // that never re-opens must not keep reporting the previous
        // incarnation's PDUs. The received-side captures die with the
        // codec rebuild above.
        self.sent_open_wire = None;
        self.sent_notification_wire = None;
        self.peer_bgp_id = None;
        self.peer_as = None;
        self.peer_capabilities.clear();
        self.add_path_tx.clear();
        self.add_path_rx.clear();
        self.extended_next_hop.clear();
        self.out_buf.clear();
        self.hold_remaining = 0;
        self.keepalive_remaining = 0;
        self.negotiated_hold_time = 0;
        self.received_cease_collision = false;
        self.received_notification = false;
        self.sent_notification = None;
        self.bfd_strict_negotiated = false;
        self.bfd_pending = false;
        self.bfd_down_teardown = false;
        // `bfd_state` deliberately survives: BFD liveness belongs to
        // the transport incarnation, not the BGP handshake, and the
        // next OPEN must gate on the same value.
        // `restart_pending_families` survives too: the RFC 4724 section 4.1
        // recovery window spans transport incarnations - it closes
        // per family when the End-of-RIB re-advertisement goes out,
        // not when the connection drops.
    }

    /// Record the reported BFD liveness and latch the first `Up`:
    /// the Established entry check needs "a working probe that
    /// failed", not "a probe that never came up" (the field's doc
    /// above).
    fn note_bfd(&mut self, state: BfdState) {
        self.bfd_state = Some(state);
        if state == BfdState::Up {
            self.bfd_was_up = true;
        }
    }

    /// Report the BFD liveness for this session
    /// (draft-ietf-idr-bgp-bfd-strict-mode-19 section 4). `None` clears it
    /// (BFD not configured / disabled). Seeding the state before
    /// [`BgpPeer::step`] with `ManualStart` lets the OPEN-time gate
    /// see it; later transitions go through [`BgpEvent::Bfd`].
    pub fn set_bfd_state(&mut self, state: Option<BfdState>) {
        if let Some(state) = state {
            self.note_bfd(state);
        } else {
            self.bfd_state = None;
        }
    }

    /// The BFD liveness last reported by the embedder, or `None` when
    /// BFD is not configured for the session.
    pub fn bfd_state(&self) -> Option<BfdState> {
        self.bfd_state
    }

    /// Whether both speakers advertised the BFD Strict-Mode capability
    /// for the current session incarnation.
    pub fn bfd_strict_negotiated(&self) -> bool {
        self.bfd_strict_negotiated
    }

    /// True while the FSM is holding the KEEPALIVE and the OpenConfirm
    /// transition for BFD to come Up (the draft's
    /// `OpenSentBfdUpPending` sub-state).
    pub fn bfd_pending(&self) -> bool {
        self.bfd_pending
    }

    /// True when the last close was a BFD Down teardown (Cease 6/10
    /// queued). Cleared by [`BgpPeer::reset`].
    pub fn bfd_down_teardown(&self) -> bool {
        self.bfd_down_teardown
    }

    /// Whether a Cease / Connection Collision Resolution NOTIFICATION
    /// (RFC 4486 subcode 7) arrived since the last [`BgpPeer::reset`].
    /// The embedder combines this with the FSM going Idle to recognise a
    /// lost section 6.8 collision (as opposed to every other Idle cause) and
    /// stop hammering a peer that already holds a live session.
    pub fn received_cease_collision(&self) -> bool {
        self.received_cease_collision
    }

    /// Whether ANY NOTIFICATION arrived from the peer since the last
    /// [`BgpPeer::reset`]. RFC 4486 deaths are deliberate goodbyes - the
    /// helper must not retain the peer's routes (BIRD parity: retention
    /// follows silent transport deaths, not announced shutdowns).
    pub fn notification_received(&self) -> bool {
        self.received_notification
    }

    /// The exact wire PDU of the OPEN this FSM last transmitted, or
    /// `None` before the session sent one (RFC 7854 section 4.10: a
    /// BMP Peer Up message carries the full sent OPEN). Cleared by
    /// [`BgpPeer::reset`].
    pub fn sent_open_wire(&self) -> Option<&[u8]> {
        self.sent_open_wire.as_deref()
    }

    /// The exact wire PDU of the OPEN this session most recently
    /// received, or `None` before one arrived (RFC 7854 section 4.10:
    /// a BMP Peer Up message carries the full received OPEN). The
    /// capture lives on the codec, so it dies with the codec at
    /// [`BgpPeer::reset`] - one OPEN per incarnation.
    pub fn received_open_wire(&self) -> Option<&[u8]> {
        self.codec.wire_open()
    }

    /// The exact wire PDU of the NOTIFICATION this session most
    /// recently received, or `None` before one arrived (RFC 7854
    /// section 4.9: the Peer Down reason-3 data is the received
    /// NOTIFICATION PDU). Same lifetime as
    /// [`Self::received_open_wire`].
    pub fn received_notification_wire(&self) -> Option<&[u8]> {
        self.codec.wire_notification()
    }

    /// The exact wire PDU of the NOTIFICATION this session last sent,
    /// or `None` before one was sent (RFC 7854 section 4.9: the Peer
    /// Down reason-1 data is the NOTIFICATION PDU the local system
    /// sent to the peer). Cleared by [`BgpPeer::reset`].
    pub fn sent_notification_wire(&self) -> Option<&[u8]> {
        self.sent_notification_wire.as_deref()
    }

    /// The NOTIFICATION this speaker last sent in the current session
    /// incarnation, or `None` when none was. The close paths read it to
    /// classify an FSM-initiated teardown (hold-timer expiry, malformed
    /// UPDATE) and to log the diagnostic the NOTIFICATION carried.
    pub fn last_sent_notification(&self) -> Option<&SentNotification> {
        self.sent_notification.as_ref()
    }

    /// The Established tail shared by every UPDATE arrival - the
    /// plain form and the RFC 7606 section 4 salvaged form: on a fatal
    /// NOTIFICATION send it, close the transport and go Idle; on a
    /// processed message re-arm the hold timer (RFC 4271 section 4.4).
    fn update_aftermath(
        &mut self,
        actions: Vec<BgpAction>,
        fatal: Option<BgpNotification>,
        my_actions: &mut Vec<BgpAction>,
    ) -> BgpState {
        my_actions.extend(actions);
        if let Some(n) = fatal {
            // RFC 4271 section 6.3 as narrowed by RFC 7606 section 5.3: a
            // framing error the MP decoders found - send the
            // NOTIFICATION, close the transport, go Idle. The
            // hold timer is not re-armed for a dying session.
            self.send_msg(&BgpMessage::Notification(n));
            self.established = false;
            my_actions.push(BgpAction::Close);
            BgpState::Idle
        } else {
            // Feasibility: re-arm the hold timer - any valid message
            // refreshes it (RFC 4271 section 4.4), except when the negotiated
            // Hold Time is zero: section 4.4 leaves those sessions with no
            // hold timer at all, so arming a zero-interval timer
            // would fire it on the next tick and tear the session
            // down after the first UPDATE.
            if self.negotiated_hold_time > 0 {
                my_actions.push(BgpAction::CancelTimer(timer_ids::HOLD));
                my_actions.push(BgpAction::SetTimer(
                    timer_ids::HOLD,
                    TimerSpec::once((self.negotiated_hold_time as u64) * 1000),
                ));
            }
            BgpState::Established
        }
    }

    /// Extract routes from an inbound UPDATE (RFC 4271 section 9.1.1 "update
    /// filtering" stage-0: pure decode-to-route conversion, no policy).
    ///
    /// Withdrawals become [`BgpAction::WithdrawRoute`] and announcements
    /// become [`BgpAction::InstallRoute`] with the full path-attribute set
    /// carried in the route's attribute bag. The router layer (or a
    /// standalone embedder) then applies its import pipeline: safety net,
    /// import hooks, Adj-RIB-In, decision process.
    ///
    /// Conventions:
    /// - `RouteOrigin::peer` is this session's `peer_id`.
    /// - `RouteOrigin::proto` is `1` for iBGP-learned and `0` for
    ///   eBGP-learned routes (the convention consumed by
    ///   [`crate::best_path::BestPath`]).
    /// - `Preference::metric` carries the AS-path length so cross-protocol
    ///   merging has a comparable figure of merit.
    ///
    /// `defect` is `Some(reason)` when the codec salvaged this message
    /// from an RFC 7606 section 4 attribute-list framing error: the routes it
    /// advertises are withdrawn instead of installed, while the
    /// message's own withdrawals (the Withdrawn Routes section and any
    /// MP_UNREACH_NLRI in the parsed attribute prefix) are processed
    /// normally.
    fn handle_update_in_established(
        &mut self,
        u: &Update,
        defect: Option<&'static str>,
    ) -> (Vec<BgpAction>, Option<BgpNotification>) {
        let mut actions: Vec<BgpAction> = Vec::new();

        // --- End-of-RIB detection (RFC 4724 section 4) ---
        // An UPDATE with no withdrawn routes, no path attributes and no
        // NLRI is the EoR marker for <IPv4, Unicast>; for other families
        // the marker carries a lone, empty MP_UNREACH_NLRI attribute
        // (RFC 4724 section 4 + RFC 4760). Downstream (graceful restart, RFC
        // 9494 section 4.2) uses it to conclude table synchronization.
        if u.withdrawn.is_empty() && u.nlri.is_empty() {
            if let Some(attr) = u.attributes.get(AttrType::MpUnreachNlri) {
                // EoR marker = MP_UNREACH with just the 3-byte AFI/SAFI
                // prefix and no NLRI bytes. We do not need to fully decode
                // the (possibly labelled) NLRI - just check the length.
                if attr.value.len() == 3 && u.attributes.len() == 1 {
                    let fam = NlriFamily {
                        afi: u16::from_be_bytes([attr.value[0], attr.value[1]]),
                        safi: attr.value[2],
                    };
                    actions.push(BgpAction::EndOfRib(fam));
                }
            } else if u.attributes.is_empty() && self.cfg.ipv4_unicast_active() {
                // RFC 4724 section 4: an empty UPDATE is the End-of-RIB marker
                // for IPv4 unicast (the implicit family). Only emit it when
                // IPv4 unicast is active for this peer (FRR
                // `bgp default ipv4-unicast` semantics) - a peer that is not
                // activated for IPv4 unicast must not signal convergence for
                // it.
                actions.push(BgpAction::EndOfRib(NlriFamily::IPV4_UNICAST));
            }
        }

        let topo = self.cfg.compute_topology();
        // FRR `bgp_distance_apply` (bgpd/bgp_route.c) over
        // `lib/frrdistance.h`: a plain eBGP session's paths carry 20;
        // iBGP - and a confederation session, whose `peer_sort` grades
        // with the internal branch - carry 200. Without the split an
        // iBGP path outranks OSPF (110) and Babel (100) in a
        // cross-protocol comparison, the inverse of FRR in the common
        // "iBGP backup, OSPF primary" deployment.
        let admin_distance = if topo.role == PeerRole::Ebgp {
            lr_core::rib::BGP_ADMIN_DISTANCE_EBGP
        } else {
            lr_core::rib::BGP_ADMIN_DISTANCE_IBGP
        };
        let origin = RouteOrigin {
            // Convention (consumed by best_path / the safety net):
            // 0 = eBGP-learned, 1 = iBGP-learned.
            proto: u32::from(topo.role.is_internal()),
            peer: self.cfg.peer_id,
        };
        // draft-ietf-idr-linklocal-capability-06 section 3: a Link-Local-only
        // next hop is conformant when the capability was negotiated
        // (the draft's opt-in for a non-link-local transport) OR when
        // the transport itself is link-local (RFC 2545 section 3's
        // directly-attached session - a link-local next-hop is
        // resolvable there without any capability, the form BIRD and
        // FRR both accept on fe80:: sessions). Otherwise the receiver
        // treats the route as withdrawn (RFC 7606 section 2) rather than
        // installing an fe80:: next hop that no forwarding lookup can
        // resolve.
        let link_local_ok = self.link_local_next_hop_allowed();

        // --- Withdrawals, IPv4 legacy section ---
        // FRR `no bgp default ipv4-unicast`: a peer not activated
        // for IPv4 unicast must not have its legacy-section withdrawals
        // processed - silently drop them (the peer should not be sending
        // them in the first place, but we fail closed).
        if self.cfg.ipv4_unicast_active() {
            for w in &u.withdrawn {
                actions.push(BgpAction::WithdrawRoute {
                    key: RouteKey::new(w.prefix, NlriFamily::IPV4_UNICAST),
                    path_id: w.path_id,
                });
            }
        }

        // --- MP_UNREACH_NLRI withdrawals (RFC 4760 + RFC 8277) --- The plain
        // MP_UNREACH decoder assumes NLRI is `<plen><prefix>`; an RFC 8277
        // withdrawal is `<plen><compatibility><prefix>` and carries no label
        // stack (section 2.4). Dispatch on the family read from the first 3
        // bytes of the attribute value so labelled families go through the
        // labelled decoder only. A framing failure - an attribute shorter than
        // its AFI/SAFI header, or IPv4/IPv6 NLRI entries that do not parse -
        // leaves the NLRI unlocatable, so the session resets (RFC 7606 section
        // 5.3); a family the codec does not model keeps its old skip semantics.
        #[cfg(feature = "labeled_unicast")]
        if let Some(attr) = u.attributes.get(crate::path::AttrType::MpUnreachNlri) {
            if attr.value.len() < 3 {
                return (
                    actions,
                    Some(malformed_attribute_list(
                        "MP_UNREACH_NLRI shorter than its AFI/SAFI header",
                    )),
                );
            }
            let fam = NlriFamily {
                afi: u16::from_be_bytes([attr.value[0], attr.value[1]]),
                safi: attr.value[2],
            };
            let add_path = self.add_path_rx_for(fam);
            if fam.is_labeled_unicast() {
                match crate::path::decode_labeled_mp_unreach(&attr.value, add_path) {
                    Some((family, entries)) => {
                        for e in &entries {
                            actions.push(BgpAction::WithdrawRoute {
                                key: RouteKey::new(e.prefix, family),
                                path_id: e.path_id,
                            });
                        }
                    }
                    None => {
                        return (
                            actions,
                            Some(malformed_attribute_list(
                                "malformed labelled MP_UNREACH_NLRI",
                            )),
                        );
                    }
                }
            } else {
                match crate::path::MpUnreach::decode_ex(&attr.value, add_path) {
                    Some(mp) => {
                        for w in &mp.nlri {
                            actions.push(BgpAction::WithdrawRoute {
                                key: RouteKey::new(w.prefix, mp.family),
                                path_id: w.path_id,
                            });
                        }
                    }
                    None => {
                        if matches!(fam.afi, 1 | 2) {
                            return (
                                actions,
                                Some(malformed_attribute_list("malformed MP_UNREACH_NLRI NLRI")),
                            );
                        }
                        // A family the codec does not model: skipped.
                    }
                }
            }
        }
        #[cfg(not(feature = "labeled_unicast"))]
        if let Some(attr) = u.attributes.get(crate::path::AttrType::MpUnreachNlri) {
            if attr.value.len() < 3 {
                return (
                    actions,
                    Some(malformed_attribute_list(
                        "MP_UNREACH_NLRI shorter than its AFI/SAFI header",
                    )),
                );
            }
            let fam = NlriFamily {
                afi: u16::from_be_bytes([attr.value[0], attr.value[1]]),
                safi: attr.value[2],
            };
            if let Some(mp) =
                crate::path::MpUnreach::decode_ex(&attr.value, self.add_path_rx_for(fam))
            {
                for w in &mp.nlri {
                    actions.push(BgpAction::WithdrawRoute {
                        key: RouteKey::new(w.prefix, mp.family),
                        path_id: w.path_id,
                    });
                }
            } else if matches!(fam.afi, 1 | 2) && !fam.is_labeled_unicast() {
                return (
                    actions,
                    Some(malformed_attribute_list("malformed MP_UNREACH_NLRI NLRI")),
                );
            }
        }

        // --- MP_REACH_NLRI pre-decode (RFC 4760 + RFC 8277) ---
        // Decoded once here: the treat-as-withdraw walk below and the
        // announcement path at the end consume the same result. A
        // framing failure returns the NOTIFICATION that resets the
        // session (RFC 7606 section 5.3/section 7.11) - including on a salvaged
        // message: RFC 7606 section 3h applies the strongest approach, and a
        // defective MP_REACH_NLRI outranks the attribute-list defect.
        let mp_reach = match self.decode_mp_reach(u) {
            Ok(d) => d,
            Err(n) => return (actions, Some(n)),
        };

        // --- RFC 7606 section 4: a codec-salvaged framing defect --- The
        // attribute list could not be walked to its end, but the declared
        // lengths located the NLRI (the codec checked that at least one
        // reachable NLRI field exists, section 3j/section 5.2). Every route the
        // message advertises is withdrawn; the value-level validation below is
        // moot - the verdict is already the strongest an attribute can earn.
        if let Some(reason) = defect {
            actions.extend(self.treat_as_withdraw_actions(u, &mp_reach, reason));
            return (actions, None);
        }

        // --- Attribute validation (RFC 4271 section 6.3 / RFC 7606) ---
        // Flag conflicts, malformed values, unrecognized well-known
        // attributes and missing mandatory attributes are graded per
        // RFC 7606: the session survives, and either the defective
        // attributes are discarded or every route the message
        // advertises is withdrawn.
        let negotiated_asn4 = self.codec.asn4_active();
        let session = crate::update_error::UpdateSession {
            internal: topo.role.is_internal(),
            // RFC 5065 section 5.2: a neighboring member AS of the same
            // confederation may send LOCAL_PREF; the receive-side
            // validation accepts it through this flag.
            confederation: topo.role == PeerRole::ConfederationExternal,
            asn4: negotiated_asn4,
        };
        let discard = match crate::update_error::validate_update(u, &session) {
            crate::update_error::UpdateVerdict::Withdraw(reason) => {
                actions.extend(self.treat_as_withdraw_actions(u, &mp_reach, reason));
                return (actions, None);
            }
            crate::update_error::UpdateVerdict::Discard(list) => list,
        };

        // --- Announcements ---
        // A valid announcement needs at least ORIGIN, AS_PATH and NEXT_HOP
        // (RFC 4271 section 6.3); the validation above has already handled a
        // message that lacks them - every route it advertises was
        // withdrawn (RFC 7606 section 3d) and this code never runs for it.
        // The NEXT_HOP may live in the well-known attribute (IPv4) or in
        // MP_REACH_NLRI (RFC 4760 / RFC 8277); the per-family decoder
        // validated the body above.

        // Normalize the attribute bag: the route's internal AS_PATH is
        // always 4-byte-encoded (canonical form) so that downstream
        // consumers (best-path, safety net, egress) never have to guess the
        // wire width. AS4_PATH (RFC 6793 transition) is merged in per
        // section 4.2.3 (count comparison + leading-segment reconstruction) and
        // dropped.
        let mut normalized: PathAttributes = u.attributes.clone();
        // RFC 7606 section 2 "attribute discard": drop the attributes the
        // validation condemned (LOCAL_PREF / ORIGINATOR_ID /
        // CLUSTER_LIST from an external peer, a malformed AGGREGATOR,
        // ATOMIC_AGGREGATE with a body, a malformed AS4_PATH).
        for ty in discard {
            normalized.remove(ty);
        }

        // The codec maps a wire-received private code point to
        // `AttrType::Other(code)`, but the generic `Attributes` bag is
        // keyed by the raw byte: converting it back to `PathAttributes`
        // would revive the matching `Lr*` typed variant and let a peer
        // forge the IGP metric, the MPLS label stack or another private
        // field. Drop those attributes before the bag conversion. The
        // encoder strips the same code points, so nothing is forwarded.
        let forged_private: Vec<AttrType> = normalized
            .iter()
            .filter_map(|a| match a.attr_type {
                AttrType::Other(code) if crate::path::is_private_codepoint(code) => {
                    Some(a.attr_type)
                }
                _ => None,
            })
            .collect();
        for ty in forged_private {
            normalized.remove(ty);
        }

        // Route-reflection loop detection (RFC 4456 section 8). A route that
        // carries the local BGP Identifier as ORIGINATOR_ID, or a
        // CLUSTER_LIST that already contains the local cluster id,
        // has looped back and must not be installed. The routes the
        // UPDATE advertises are withdrawn instead, so a reflection
        // loop cannot keep a stale path alive.
        if normalized
            .originator_id()
            .is_some_and(|originator| originator.0 == self.cfg.local_bgp_id)
        {
            actions.extend(self.treat_as_withdraw_actions(
                u,
                &mp_reach,
                "ORIGINATOR_ID matches the local BGP Identifier (RFC 4456 section 8)",
            ));
            return (actions, None);
        }
        if self.cfg.route_reflector.enabled {
            let local_cluster = self
                .cfg
                .route_reflector
                .effective_cluster_id(self.cfg.local_bgp_id);
            let local_cluster = RouterId::from_v4(local_cluster.to_v4_bytes());
            if normalized
                .cluster_list()
                .is_some_and(|list| list.contains(local_cluster))
            {
                actions.extend(self.treat_as_withdraw_actions(
                    u,
                    &mp_reach,
                    "CLUSTER_LIST contains the local cluster id (RFC 4456 section 8)",
                ));
                return (actions, None);
            }
        }

        // OTC ingress (RFC 9234 section 5 rules 1-3). Rule 1: OTC from a
        // customer or an RS-client is a route leak. Rule 2: OTC from a
        // peer whose value is not the peer's own AS is a route leak.
        // A leak makes every route the message advertises ineligible
        // (section 3), handled the same way the reflection loop above is: the
        // advertised routes are withdrawn while the session stays up.
        // Rule 3: a route from a provider, a peer or an RS without OTC
        // is tagged with the remote AS, so downstream speakers see the
        // marking point. A session without a configured role (Unset)
        // passes every route unchanged.
        //
        // section 5's final paragraph scopes the procedures to the unicast
        // IPv4/IPv6 families - the family this UPDATE advertises in:
        // the MP_REACH family when it carries one, the legacy NLRI
        // field's IPv4 unicast otherwise. A labelled-unicast or
        // unsupported-family message never trips the rules. BIRD gates
        // the same way (`bgp_channel_is_role_applicable`) and so does
        // FRR (`bgp_check_role_applicability`).
        let otc_applies = match &mp_reach {
            MpReachDecoded::Plain(mp) => matches!(
                mp.family,
                NlriFamily::IPV4_UNICAST | NlriFamily::IPV6_UNICAST
            ),
            MpReachDecoded::Absent => true,
            MpReachDecoded::Unsupported => false,
            #[cfg(feature = "labeled_unicast")]
            MpReachDecoded::Labeled(..) => false,
        };
        let inbound_otc = normalized
            .get(AttrType::Otc)
            .and_then(|a| Otc::decode(&a.value));
        let otc_verdict =
            crate::role::otc::otc_on_receive(inbound_otc, self.cfg.otc_role, self.cfg.peer_as);
        if otc_applies {
            match otc_verdict {
                Err(crate::role::otc::OtcLeak) => {
                    actions.extend(self.treat_as_withdraw_actions(
                        u,
                        &mp_reach,
                        "OTC route leak on receipt (RFC 9234 section 5 ingress rules)",
                    ));
                    return (actions, None);
                }
                Ok(otc) => {
                    if otc.is_set() {
                        normalized.insert(PathAttribute::new(
                            PathAttrFlags::new().set_optional(true).set_transitive(true),
                            AttrType::Otc,
                            otc.encode().to_vec(),
                        ));
                    }
                }
            }
        }

        // Exchange plane ingress (feature `exchange-plane`): take over the wire
        // attribute (type 251) before the bag is normalized into route state.
        // When the plane is active on this session the records are verified
        // (nonce echo -> sequence -> tag, design section 6) and parked in the
        // private record store so the router can expose the scope-1 classes and
        // egress can re-sign the provenance chain (design section 7). When the
        // plane is inactive the attribute is left in the bag as unknown
        // optional-transitive forwarding material - the section 5.3 relay pass
        // below marks it Partial, exactly like any other attribute this session
        // does not understand.
        #[cfg(feature = "exchange-plane")]
        {
            let wire = normalized.remove(AttrType::Other(
                crate::extensions::exchange_plane::ATTRIBUTE_TYPE,
            ));
            if let Some(store) = self.consume_exchange_plane(wire.as_ref(), &mut actions) {
                normalized.insert(store);
            }
        }

        // RFC 4271 section 5.3 relay processing for unknown optional
        // attributes: a transitive attribute this speaker does not interpret is
        // forwarded with the Partial bit set; an optional NON-transitive
        // attribute is never propagated (locally significant to the peering).
        // Without this the bag would silently re-emit received unknown
        // attributes with their original flags.
        let unknown_non_transitive: Vec<AttrType> = normalized
            .iter_mut()
            .filter_map(|a| {
                if !matches!(a.attr_type, AttrType::Other(_)) {
                    return None;
                }
                if a.flags.transitive() {
                    a.flags = a.flags.set_partial(true);
                    None
                } else {
                    Some(a.attr_type)
                }
            })
            .collect();
        for t in unknown_non_transitive {
            normalized.remove(t);
        }

        let wire_path = normalized.as_path_wire(negotiated_asn4);
        // RFC 6793 section 4.1: between NEW speakers (the capability negotiated
        // both ways) AS4_PATH MUST NOT be carried, and one that arrives
        // anyway is discarded while processing continues. Only a session
        // that downgraded to the 2-byte width reconciles per section 4.2.3 -
        // there the AS4_PATH is the authoritative tail of the path.
        let as4 = if negotiated_asn4 {
            None
        } else {
            normalized.as4_path()
        };
        let canonical_path = match &wire_path {
            Some(w) => crate::path::as_path::reconcile_as4(w, as4.as_ref()),
            None => as4.unwrap_or_default(),
        };
        normalized.remove(AttrType::As4Path);
        if !canonical_path.segments.is_empty() {
            normalized.insert(PathAttribute::new(
                PathAttrFlags::new().set_transitive(true),
                AttrType::AsPath,
                canonical_path.encode_4(),
            ));
        }

        // RFC 6793 section 4.1/section 4.2.3: AGGREGATOR / AS4_AGGREGATOR
        // normalization. The canonical bag carries the aggregating
        // node once, as the four-octet AGGREGATOR (8-byte body) -
        // egress re-encodes it at the session's width, exactly the
        // shape the AS_PATH handling above established.
        if negotiated_asn4 {
            // section 4.1: between NEW speakers AS4_AGGREGATOR must not be
            // carried; one that arrives anyway is discarded while
            // processing continues.
            normalized.remove(AttrType::As4Aggregator);
        } else if let Some(as4_agg) = normalized.as4_aggregator() {
            // section 4.2.3, from an OLD speaker: when both attributes
            // arrive and the AGGREGATOR's AS is AS_TRANS, the
            // AS4_AGGREGATOR is the authoritative aggregating node;
            // otherwise the AS4_AGGREGATOR is ignored.
            let agg_is_as_trans = normalized
                .aggregator()
                .is_some_and(|a| a.asn.0 == crate::path::as_path::AS_TRANS);
            if agg_is_as_trans {
                normalized.insert(PathAttribute::new(
                    PathAttrFlags::new().set_optional(true).set_transitive(true),
                    AttrType::Aggregator,
                    as4_agg.encode_4().to_vec(),
                ));
            }
            normalized.remove(AttrType::As4Aggregator);
        }
        // Widen a 2-octet AGGREGATOR (the only spelling an OLD
        // speaker sends) to the canonical four-octet body.
        if let Some(agg) = normalized.aggregator() {
            if normalized
                .get(AttrType::Aggregator)
                .is_some_and(|a| a.value.len() == 6)
            {
                normalized.insert(PathAttribute::new(
                    PathAttrFlags::new().set_optional(true).set_transitive(true),
                    AttrType::Aggregator,
                    agg.encode_4().to_vec(),
                ));
            }
        }

        // RFC 5065 section 5: AS_CONFED_SEQUENCE / AS_CONFED_SET segments are
        // valid only between members of the same confederation. A peer
        // that is not a member of the local confederation (including the
        // no-confederation case) MUST NOT send them; receiving them is a
        // malformed AS_PATH, handled the RFC 7606 section 7.2 way: every route
        // the message advertises is withdrawn while the session stays
        // up, so the log is the operator's trace to the peer.
        let confed_peer = self
            .cfg
            .confederation
            .as_ref()
            .map(|c| c.contains(self.cfg.peer_as.0))
            .unwrap_or(false);
        if !confed_peer && canonical_path.has_confed() {
            actions.extend(self.treat_as_withdraw_actions(
                u,
                &mp_reach,
                "AS_PATH carries AS_CONFED_* segments from a non-confederation peer (RFC 5065 section 5)",
            ));
            return (actions, None);
        }

        // One conversion serves every NLRI the UPDATE advertises:
        // RFC 4271 section 4.3 packs one attribute set and a list of
        // destinations into each message, and every destination
        // describes a route carrying that same set. The per-NLRI
        // clone deep-copied the whole bag once per prefix, so a
        // full-table dump paid one bag per route where the wire
        // carries one per message; the shared bag clones as one
        // reference count bump and the router's import path takes
        // over from there (see `lr_core::attr::Attributes`).
        let shared: Attributes = normalized.clone().into();
        let announce = |prefix: lr_core::addr::Prefix,
                        family: NlriFamily,
                        path_id: u32,
                        next_hop: Option<lr_core::addr::IpAddr>,
                        actions: &mut Vec<BgpAction>| {
            let metric = canonical_path.length() as u32;
            let route = Route {
                key: RouteKey::new(prefix, family),
                origin,
                protocol: Protocol::Bgp,
                preference: Preference::new(admin_distance, metric),
                next_hop,
                attributes: shared.clone(),
                age_ms: 0, // stamped by the router when it imports
                path_id,
                tag: None,
            };
            actions.push(BgpAction::InstallRoute(route));
        };

        // IPv4 NLRI: NEXT_HOP from the well-known attribute.
        // FRR `no bgp default ipv4-unicast`: a peer not activated
        // for IPv4 unicast must not have its legacy-section NLRI installed
        // - silently drop the entries (the peer should not be sending
        // them, but failing closed is the safe posture).
        if !u.nlri.is_empty() && self.cfg.ipv4_unicast_active() {
            let nh = u.attributes.next_hop().map(|n| n.to_ip());
            for entry in &u.nlri {
                announce(
                    entry.prefix,
                    NlriFamily::IPV4_UNICAST,
                    entry.path_id,
                    nh,
                    &mut actions,
                );
            }
        }

        // MP_REACH_NLRI (RFC 4760 + RFC 8277): family + next-hop from the
        // attribute, decoded once above (`mp_reach`) - an RFC 7606 framing
        // failure has already reset the session, and a family the codec
        // does not model skips its routes here (with a log below, so the
        // skip is visible). For labelled families the NLRI carries a
        // label stack before the prefix; the route stores it under the
        // private `LrMplsLabelStack` attribute so egress can put it back
        // into the NLRI on re-advertisement.
        match &mp_reach {
            MpReachDecoded::Absent => {}
            MpReachDecoded::Unsupported => {
                // A family the codec does not model (AFI/SAFI outside
                // the decode set): the routes are skipped, and a log
                // names the family - an operator whose peer speaks e.g.
                // Flowspec on the same session sees why those routes
                // never reach the RIB.
                if let Some(attr) = u.attributes.get(AttrType::MpReachNlri) {
                    if attr.value.len() >= 3 {
                        actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
                            "bgp: peer {}: UPDATE for AFI {}/SAFI {} the codec \
                             does not model; routes skipped",
                            self.cfg.peer_as,
                            u16::from_be_bytes([attr.value[0], attr.value[1]]),
                            attr.value[2]
                        ))));
                    }
                }
            }
            MpReachDecoded::Plain(mp) => {
                // RFC 4760 section 8 ingress gate: the egress side refuses to
                // advertise a family the session does not carry
                // (`update_family_active`), and ingress consults the same
                // gate - a peer that never negotiated IPv6 must not have
                // its IPv6 routes injected into the RIB. BIRD discards
                // routes a family without a channel advertises; FRR
                // ignores them with a log. The routes are skipped (not
                // withdrawn: no route of an inactive family can have been
                // installed on this session), and a log names the family.
                if !self.update_family_active(mp.family) {
                    actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
                        "bgp: peer {}: UPDATE for family {}/{} the session does \
                         not carry (RFC 4760 section 8); {} route(s) skipped",
                        self.cfg.peer_as,
                        mp.family.afi,
                        mp.family.safi,
                        mp.nlri.len()
                    ))));
                    return (actions, None);
                }
                let nh = mp_next_hop_to_ip(&mp.next_hop);
                let link_local_only = matches!(mp.next_hop, crate::path::MpNextHop::V6LinkLocal(_));
                // RFC 8950 section 4: an IPv6 next hop for IPv4 unicast NLRI is
                // usable only when both speakers advertised the Extended
                // Next-Hop tuple (1, 1, 2) in OPEN. A peer that never
                // negotiated it must not have its IPv4 routes resolve over
                // an IPv6 address - every route the attribute advertises
                // is withdrawn while the session stays up (the RFC 7606
                // section 2 posture BIRD's "mismatched AF" WITHDRAW takes; the
                // codec accepts the wire form so inspection surfaces keep
                // working).
                let enh_ok = if mp.family == NlriFamily::IPV4_UNICAST
                    && matches!(
                        mp.next_hop,
                        crate::path::MpNextHop::V4OverV6(_)
                            | crate::path::MpNextHop::V6Global(_)
                            | crate::path::MpNextHop::V6LinkLocal(_)
                            | crate::path::MpNextHop::V6GlobalLinkLocal(..)
                    ) {
                    self.extended_next_hop_for(1, 1, 2)
                } else {
                    true
                };
                if !enh_ok {
                    actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
                        "bgp: peer {}: UPDATE treated as withdraw (RFC 7606): \
                         IPv6 next hop for IPv4 NLRI without the Extended \
                         Next-Hop capability (RFC 8950 section 4)",
                        self.cfg.peer_as
                    ))));
                }
                // RFC 4271 section 6.3: a next hop that is not a valid IPv4
                // host address (0.0.0.0/8, 224.0.0.0/4 - see
                // `is_martian_v4` for the set) is the Invalid NEXT_HOP
                // case RFC 7606 section 5.2(e) reclassifies to
                // treat-as-withdraw: every route the attribute
                // advertises is withdrawn while the session stays up.
                let martian = match &mp.next_hop {
                    crate::path::MpNextHop::V4(a) => crate::path::is_martian_v4(a),
                    _ => false,
                };
                if martian {
                    let crate::path::MpNextHop::V4(a) = &mp.next_hop else {
                        unreachable!("guarded by the match above");
                    };
                    actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
                        "bgp: peer {}: UPDATE treated as withdraw (RFC 7606): \
                         MP_REACH_NLRI next hop {} is not a valid IPv4 host \
                         address (RFC 4271 section 6.3)",
                        self.cfg.peer_as,
                        lr_core::addr::IpAddr::V4(*a),
                    ))));
                }
                for entry in &mp.nlri {
                    if martian || !enh_ok || (link_local_only && !link_local_ok) {
                        actions.push(BgpAction::WithdrawRoute {
                            key: RouteKey::new(entry.prefix, mp.family),
                            path_id: entry.path_id,
                        });
                        continue;
                    }
                    announce(entry.prefix, mp.family, entry.path_id, nh, &mut actions);
                }
            }
            #[cfg(feature = "labeled_unicast")]
            MpReachDecoded::Labeled(family, mp_nh, entries) => {
                // The same RFC 4760 section 8 ingress gate as the plain arm -
                // the labelled families (RFC 8277) are Multiprotocol
                // families and ride the same capability negotiation.
                if !self.update_family_active(*family) {
                    actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
                        "bgp: peer {}: UPDATE for family {}/{} the session does \
                         not carry (RFC 4760 section 8); {} route(s) skipped",
                        self.cfg.peer_as,
                        family.afi,
                        family.safi,
                        entries.len()
                    ))));
                    return (actions, None);
                }
                let nh = mp_next_hop_to_ip(mp_nh);
                let link_local_only = matches!(mp_nh, crate::path::MpNextHop::V6LinkLocal(_));
                // RFC 4271 section 6.3 via RFC 7606 section 5.2(e), the
                // labelled arm's twin of the plain arm's guard: a martian IPv4
                // next hop withdraws the message's routes.
                let martian = match mp_nh {
                    crate::path::MpNextHop::V4(a) => crate::path::is_martian_v4(a),
                    _ => false,
                };
                if martian {
                    let crate::path::MpNextHop::V4(a) = mp_nh else {
                        unreachable!("guarded by the match above");
                    };
                    actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
                        "bgp: peer {}: UPDATE treated as withdraw (RFC 7606): \
                         labelled MP_REACH_NLRI next hop {} is not a valid \
                         IPv4 host address (RFC 4271 section 6.3)",
                        self.cfg.peer_as,
                        lr_core::addr::IpAddr::V4(*a),
                    ))));
                }
                for e in entries {
                    if martian || (link_local_only && !link_local_ok) {
                        actions.push(BgpAction::WithdrawRoute {
                            key: RouteKey::new(e.prefix, *family),
                            path_id: e.path_id,
                        });
                        continue;
                    }
                    // RFC 8277: every entry carries its own label stack,
                    // so the shared bag forks per entry - one copy-on-write
                    // copy of the map, then the stack's attribute rides in
                    // the entry's own bag.
                    let mut attrs = shared.clone();
                    attrs.insert(lr_core::attr::Attribute {
                        tag: lr_core::attr::AttrTag(AttrType::LrMplsLabelStack.to_u8()),
                        flags: PathAttrFlags::new().set_optional(true).0,
                        value: e.label_stack.encode_4octet(),
                    });
                    let metric = canonical_path.length() as u32;
                    let route = Route {
                        key: RouteKey::new(e.prefix, *family),
                        origin,
                        protocol: Protocol::Bgp,
                        preference: Preference::new(admin_distance, metric),
                        next_hop: nh,
                        attributes: attrs,
                        age_ms: 0,
                        path_id: e.path_id,
                        tag: None,
                    };
                    actions.push(BgpAction::InstallRoute(route));
                }
            }
        }

        (actions, None)
    }

    /// Decode the MP_REACH_NLRI attribute (RFC 4760 section 3; RFC 8277 section
    /// 3 for the labelled families). `Err` carries the NOTIFICATION that resets
    /// the session: an attribute too short for its fixed AFI/SAFI/next-hop
    /// header, a next-hop length that runs past the attribute, or an IPv4/IPv6
    /// family whose NLRI entries do not parse all leave the NLRI unlocatable
    /// (RFC 7606 section 5.3, section 7.11).
    fn decode_mp_reach(&self, u: &Update) -> Result<MpReachDecoded, BgpNotification> {
        let Some(attr) = u.attributes.get(AttrType::MpReachNlri) else {
            return Ok(MpReachDecoded::Absent);
        };
        // RFC 7606 section 5.3: an MP_REACH_NLRI shorter than its fixed header
        // (2 AFI + 1 SAFI + 1 next-hop length + 1 reserved), or one whose
        // next-hop length runs past the end of the attribute, is
        // incorrect - session reset.
        if attr.value.len() < 5 || attr.value[3] as usize + 5 > attr.value.len() {
            return Err(malformed_attribute_list("MP_REACH_NLRI framing error"));
        }
        let family = NlriFamily {
            afi: u16::from_be_bytes([attr.value[0], attr.value[1]]),
            safi: attr.value[2],
        };
        let add_path = self.add_path_rx_for(family);
        #[cfg(feature = "labeled_unicast")]
        if family.is_labeled_unicast() {
            return match crate::path::decode_labeled_mp_reach(&attr.value, add_path) {
                Some((family, mp_nh, entries)) => {
                    Ok(MpReachDecoded::Labeled(family, mp_nh, entries))
                }
                None => Err(malformed_attribute_list("malformed labelled MP_REACH_NLRI")),
            };
        }
        match crate::path::MpReach::decode_ex(&attr.value, add_path) {
            Some(mp) => Ok(MpReachDecoded::Plain(mp)),
            None => {
                // A known address family whose NLRI did not parse is
                // malformed; an AFI the codec does not model is simply
                // unsupported and its routes are skipped.
                if matches!(family.afi, 1 | 2) && !family.is_labeled_unicast() {
                    Err(malformed_attribute_list("malformed MP_REACH_NLRI NLRI"))
                } else {
                    Ok(MpReachDecoded::Unsupported)
                }
            }
        }
    }

    /// An RFC 7606 section 2 "treat-as-withdraw" walk: every route the message
    /// advertises - the legacy IPv4 NLRI section and the MP_REACH_NLRI
    /// attribute alike - is withdrawn from the Adj-RIB-In while the
    /// session stays up. Withdrawals the message itself lists are
    /// processed by the caller before this runs. RFC 7606 section 6 asks for
    /// a log naming the defect; it rides the returned actions.
    fn treat_as_withdraw_actions(
        &self,
        u: &Update,
        mp_reach: &MpReachDecoded,
        reason: &str,
    ) -> Vec<BgpAction> {
        let mut actions = Vec::new();
        // FRR `no bgp default ipv4-unicast`: a peer not activated for
        // IPv4 unicast never had its legacy-section routes installed,
        // so there is nothing to withdraw.
        if self.cfg.ipv4_unicast_active() {
            for entry in &u.nlri {
                actions.push(BgpAction::WithdrawRoute {
                    key: RouteKey::new(entry.prefix, NlriFamily::IPV4_UNICAST),
                    path_id: entry.path_id,
                });
            }
        }
        match mp_reach {
            MpReachDecoded::Plain(mp) => {
                for entry in &mp.nlri {
                    actions.push(BgpAction::WithdrawRoute {
                        key: RouteKey::new(entry.prefix, mp.family),
                        path_id: entry.path_id,
                    });
                }
            }
            #[cfg(feature = "labeled_unicast")]
            MpReachDecoded::Labeled(family, _, entries) => {
                for entry in entries {
                    actions.push(BgpAction::WithdrawRoute {
                        key: RouteKey::new(entry.prefix, *family),
                        path_id: entry.path_id,
                    });
                }
            }
            MpReachDecoded::Absent | MpReachDecoded::Unsupported => {}
        }
        actions.push(BgpAction::Emit(lr_core::event::Event::Log(format!(
            "bgp: peer {}: UPDATE treated as withdraw (RFC 7606): {}",
            self.cfg.peer_as, reason
        ))));
        actions
    }
}

/// The MP_REACH_NLRI content of one UPDATE, decoded once for both the
/// treat-as-withdraw walk and the announcement path.
enum MpReachDecoded {
    /// No MP_REACH_NLRI attribute in the message.
    Absent,
    /// A family whose NLRI the codec does not model (BGP-LS AFI 16388,
    /// an unassigned AFI): the routes are skipped.
    Unsupported,
    Plain(crate::path::MpReach),
    #[cfg(feature = "labeled_unicast")]
    Labeled(
        NlriFamily,
        crate::path::MpNextHop,
        Vec<crate::path::LabeledNlri>,
    ),
}

/// The RFC 4271 section 6.3 Malformed Attribute List NOTIFICATION used for the
/// MP framing failures (RFC 7606 section 5.3): the attribute data a
/// treat-as-withdraw walk needs can no longer be located, so the
/// session resets. The reason text rides the Data field for
/// diagnostics.
fn malformed_attribute_list(reason: &str) -> BgpNotification {
    BgpNotification::new(
        BgpErrorCode::Update as u8,
        crate::error::BgpUpdateErrorSubcode::MalformedAttributeList as u8,
        reason.as_bytes().to_vec(),
    )
}

/// Convert an [`MpNextHop`] into the [`IpAddr`] carried by a route.
fn mp_next_hop_to_ip(nh: &crate::path::MpNextHop) -> Option<lr_core::addr::IpAddr> {
    match nh {
        crate::path::MpNextHop::V4(b) => Some(lr_core::addr::IpAddr::V4(*b)),
        crate::path::MpNextHop::V6Global(b)
        | crate::path::MpNextHop::V6LinkLocal(b)
        | crate::path::MpNextHop::V6GlobalLinkLocal(b, _)
        | crate::path::MpNextHop::V4OverV6(b) => Some(lr_core::addr::IpAddr::V6(*b)),
    }
}

impl StateMachine for BgpPeer {
    type State = BgpState;
    type Event = BgpEvent;
    fn state(&self) -> Self::State {
        self.state
    }
    fn step(&mut self, ev: Self::Event) -> Vec<Action> {
        // Reuse our own step() that returns BgpAction, then convert.
        let bgp_actions = BgpPeer::step(self, ev);
        bgp_actions
            .into_iter()
            .map(|a| match a {
                BgpAction::Send(b) => Action::Send(b),
                BgpAction::SetTimer(id, spec) => Action::SetTimer(id, spec),
                BgpAction::CancelTimer(id) => Action::CancelTimer(id),
                BgpAction::Close => Action::Close,
                BgpAction::Emit(ev) => Action::EmitEvent(ev),
                BgpAction::InstallRoute(r) => Action::InstallRoute(r),
                BgpAction::WithdrawRoute { key, path_id } => Action::WithdrawRoute { key, path_id },
                // RFC 2918 section 2 ROUTE-REFRESH: the daemon consumes this
                // through `BgpAction` directly (router-aware path) and
                // re-announces the requested family to the peer; a
                // trait-only embedder that drives `BgpPeer` through the
                // `StateMachine` trait would otherwise see `Action::None`
                // and silently lose the request. Surface it as a
                // structured `Event::RouteRefreshRequested` so the
                // trait-only embedder can react (log it, fan out to a
                // controller, etc.). The session id is `cfg.peer_id`,
                // matching what `BgpPeer::step()` populates for
                // `Event::PeerStateChange`.
                BgpAction::RouteRefreshRequested(family) => {
                    Action::EmitEvent(lr_core::event::Event::RouteRefreshRequested {
                        session: self.cfg.peer_id,
                        family,
                    })
                }
                // RFC 4724 section 4 End-of-RIB: same shape - the daemon
                // consumes `BgpAction::EndOfRib` directly to advance
                // retention tracking; a trait-only embedder would
                // otherwise see `Action::None`. Surface it as a structured
                // `Event::EndOfRib` so the trait-only embedder can
                // react.
                BgpAction::EndOfRib(family) => Action::EmitEvent(lr_core::event::Event::EndOfRib {
                    session: self.cfg.peer_id,
                    family,
                }),
                // RFC 7313 section 3.2 BoRR: same shape as the
                // RouteRefreshRequested / EndOfRib mappings - the
                // daemon consumes `BgpAction::BeginOfRouteRefresh`
                // directly (router-aware path); a trait-only
                // embedder that drives `BgpPeer` through the
                // `StateMachine` trait would otherwise see
                // `Action::None`. Surface it as a structured
                // `Event::BeginOfRouteRefresh` so a trait-only
                // embedder can react (pre-mark the session's routes
                // as "expected to be replaced" and correlate with
                // the matching `Event::EndOfRib`).
                BgpAction::BeginOfRouteRefresh(family) => {
                    Action::EmitEvent(lr_core::event::Event::BeginOfRouteRefresh {
                        session: self.cfg.peer_id,
                        family,
                    })
                }
                // RFC 5291 section 4 ORF entries carry `lr-bgp`-specific types
                // (`OrfList` / `AddressPrefixOrf`) that the small,
                // string-friendly `lr_core::event::Event` surface does
                // not model. Router-aware embedders (the daemon, the
                // `RouterInstance` path) consume `BgpAction::OrfReceived`
                // directly, exactly like `InstallRoute`; the trait-only
                // adapter drops the payload rather than inventing an
                // untyped event.
                BgpAction::OrfReceived { .. } => Action::None,
                BgpAction::None => Action::None,
            })
            .collect()
    }
    fn reset(&mut self) {
        BgpPeer::reset(self);
    }
}

#[cfg(test)]
#[path = "fsm_tests.rs"]
mod tests;
