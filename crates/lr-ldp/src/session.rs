//! LDP session state machine (RFC 5036 section 2.5.3 / section 2.5.4).
//!
//! One [`LdpSession`] drives a single TCP transport connection and the
//! label-space pair it serves. The five states from the section 2.5.4
//! initialization state transition table:
//!
//! ```text
//! NON_EXISTENT --(transport connection established)--> INITIALIZED
//! INITIALIZED --(active: transmit Initialization)--> OPENSENT
//! INITIALIZED --(passive: receive acceptable Init; send Init+KeepAlive)--> OPENREC
//! OPENSENT    --(receive acceptable Init; send KeepAlive)--> OPENREC
//! OPENREC     --(receive KeepAlive)--> OPERATIONAL
//! OPERATIONAL --(Shutdown or timeout)--> NON_EXISTENT
//! ```
//!
//! Any other message received before OPERATIONAL is answered with an
//! error Notification and tears the connection down, per the table.
//!
//! Parameter negotiation follows section 3.5.3: the KeepAlive Time is the
//! smaller of the two proposals (0 is rejected as
//! Session Rejected/Bad KeepAlive Time), the Max PDU Length is the
//! smaller of the two proposals (values of 255 or less mean the 4096
//! default), and a Downstream Unsolicited vs Downstream On Demand
//! disagreement resolves to Downstream Unsolicited (non-ATM rule) -
//! rejected with Session Rejected/Parameters Advertisement Mode when
//! the local speaker cannot support the resolved discipline.
//!
//! Like every module in this crate, the session performs no I/O: the
//! embedder drains [`LdpSession::drain_outgoing`] onto the TCP
//! connection and feeds decoded PDUs into [`LdpSession::feed_pdu`].

use crate::message::{InitMsg, KeepAliveMsg, LdpMessage, NotificationMsg, RawMessage};
use crate::pdu::{AdvertisementMode, LdpId, LDP_VERSION};
use crate::tlv::{AddressList, SessionParams, Status, StatusCode};
use alloc::vec::Vec;
use lr_core::time::{Duration, Instant};

/// The section 2.5.4 session states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    NonExistent,
    Initialized,
    OpenRec,
    OpenSent,
    Operational,
}

/// Whether the local speaker established the TCP connection (active)
/// or accepted it (passive), decided by the section 2.5.2 transport address
/// comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    Active,
    Passive,
}

/// Session parameters (RFC 5036 section 3.5.3 / section 2.5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConfig {
    /// The local label space for the session.
    pub local_id: LdpId,
    pub role: SessionRole,
    /// The peer's label space. Known up front for the active role
    /// (from the Hello adjacency); learned from the first PDU for the
    /// passive role.
    pub peer: Option<LdpId>,
    /// Proposed KeepAlive Time in seconds (section 3.5.3).
    pub keepalive_time: u16,
    /// Proposed Max PDU Length in octets.
    pub max_pdu_len: u16,
    /// Proposed label advertisement discipline.
    pub advertisement: AdvertisementMode,
    /// Whether the local speaker can operate Downstream Unsolicited.
    pub supports_downstream_unsolicited: bool,
    /// Whether the local speaker can operate Downstream On Demand.
    pub supports_downstream_on_demand: bool,
    /// Loop Detection (D-bit) proposal.
    pub loop_detection: bool,
    /// Path Vector Limit proposal; 0 when loop detection is off.
    pub path_vector_limit: u8,
    /// RFC 3478 section 2 graceful-restart advertisement: when `Some`, the
    /// Initialization message carries the FT Session TLV with the
    /// configured timers (the L flag is always set).
    pub graceful_restart: Option<GrAdvise>,
}

/// The FT Session TLV timers this speaker advertises (RFC 3478 section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrAdvise {
    /// FT Reconnect Timeout (ms): how long a peer should wait - and
    /// keep the forwarding state for our LSPs - when the session with
    /// us fails.
    pub reconnect_ms: u32,
    /// Recovery Time (ms): how long this speaker would keep its own
    /// preserved forwarding state after a restart. 0 = "not
    /// preserved" - peers delete their stale bindings for us as soon
    /// as the session is re-established (section 3.3).
    pub recovery_ms: u32,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            local_id: LdpId::default(),
            role: SessionRole::Passive,
            peer: None,
            keepalive_time: crate::pdu::DEFAULT_KEEPALIVE_TIME,
            max_pdu_len: crate::pdu::DEFAULT_MAX_PDU_LEN,
            advertisement: AdvertisementMode::DownstreamUnsolicited,
            supports_downstream_unsolicited: true,
            supports_downstream_on_demand: true,
            loop_detection: false,
            path_vector_limit: 0,
            graceful_restart: None,
        }
    }
}

/// The negotiated session parameters (section 3.5.3 rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiatedParams {
    pub keepalive_time: u16,
    pub max_pdu_len: u16,
    pub advertisement: AdvertisementMode,
    pub loop_detection: bool,
    pub peer_path_vector_limit: u8,
    /// The peer's FT Session TLV from its Initialization, when it sent
    /// one (RFC 3478 section 2). The Reconnect Timeout caps how long this
    /// speaker retains the peer's bindings after the session fails
    /// (section 3.3); the Recovery Time of a re-established session decides
    /// whether the stale bindings are kept (recovery) or deleted.
    pub peer_graceful_restart: Option<crate::tlv::FtSessionParams>,
}

/// Why a session went down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionDownReason {
    /// The peer sent a fatal Notification (Shutdown or other).
    PeerNotification(StatusCode),
    /// The KeepAlive Timer expired (section 3.5.1.2.3).
    KeepAliveExpired,
    /// The transport connection was closed by the embedder.
    TransportClosed,
    /// A protocol error before the session was operational.
    ProtocolError,
    /// Session parameter negotiation failed.
    ParameterMismatch,
    /// Local shutdown.
    LocalShutdown,
}

/// Events surfaced by the session state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// The session is fully operational (section 2.5.4 OPENREC -> OPERATIONAL).
    SessionUp(NegotiatedParams),
    SessionDown(SessionDownReason),
    /// A Notification was received in the OPERATIONAL state.
    NotificationReceived(Status),
    AddressReceived(AddressList),
    AddressWithdrawReceived(AddressList),
    LabelMappingReceived(crate::message::LabelMappingMsg),
    LabelRequestReceived(crate::message::LabelRequestMsg),
    LabelWithdrawReceived(crate::message::LabelWithdrawMsg),
    LabelReleaseReceived(crate::message::LabelReleaseMsg),
    LabelAbortReceived(crate::message::LabelAbortMsg),
    /// An unrecognized message arrived (U-bit handling per section 3.5).
    UnknownMessage(RawMessage),
}

/// An LDP session over one TCP connection.
pub struct LdpSession {
    cfg: SessionConfig,
    state: SessionState,
    peer: Option<LdpId>,
    negotiated: Option<NegotiatedParams>,
    next_message_id: u32,
    outgoing: Vec<LdpMessage>,
    last_rx: Option<Instant>,
    last_tx: Instant,
    /// Seconds between transmitted KeepAlives (negotiated/3).
    keepalive_send_interval: u64,
    down: bool,
    /// The state the FSM was in when the first down transition began
    /// (`None` until then). The section 2.5.3 establishment backoff arms on a
    /// rejected Initialization - a fatal Notification received while
    /// OPENSENT - so the down's originating state has to survive the
    /// transition into the session's events.
    down_from: Option<SessionState>,
}

impl LdpSession {
    /// Build a session. Call [`start`](Self::start) once the transport
    /// connection is established (section 2.5.4 NON_EXISTENT -> INITIALIZED).
    pub fn new(cfg: SessionConfig) -> Self {
        Self {
            cfg,
            state: SessionState::NonExistent,
            peer: None,
            negotiated: None,
            next_message_id: 1,
            outgoing: Vec::new(),
            last_rx: None,
            last_tx: Instant::ZERO,
            keepalive_send_interval: 0,
            down: false,
            down_from: None,
        }
    }

    /// The current section 2.5.4 state.
    pub fn state(&self) -> SessionState {
        self.state
    }

    /// The peer's label space, known once a PDU arrived (passive role)
    /// or from construction (active role).
    pub fn peer(&self) -> Option<LdpId> {
        self.peer
    }

    /// This speaker's LDP identifier - the value every PDU header this
    /// session emits carries as its sender (RFC 5036 section 3.1: the PDU
    /// header's LDP identifier is the sender's own, never the peer's).
    pub fn local_id(&self) -> LdpId {
        self.cfg.local_id
    }

    /// The negotiated parameters, valid once the session is up.
    pub fn negotiated(&self) -> Option<&NegotiatedParams> {
        self.negotiated.as_ref()
    }

    pub fn is_operational(&self) -> bool {
        self.state == SessionState::Operational
    }

    /// The section 2.5.4 state the FSM was in when the session went down
    /// (`None` while the session is still up or was never up). The
    /// establishment backoff (section 2.5.3) distinguishes a rejected
    /// Initialization - a down transition that began in OPENSENT -
    /// from every other failure.
    pub fn last_down_state(&self) -> Option<SessionState> {
        self.down_from
    }

    /// Begin session establishment (transport connection established).
    /// The active side transmits the Initialization message
    /// (section 2.5.3 step 2); the passive side waits for the peer's Init.
    pub fn start(&mut self, now: Instant) -> Vec<SessionEvent> {
        debug_assert_eq!(self.state, SessionState::NonExistent);
        self.state = SessionState::Initialized;
        if self.cfg.role == SessionRole::Active {
            let message_id = self.alloc_message_id();
            let init = LdpMessage::Initialization(InitMsg {
                message_id,
                params: SessionParams {
                    protocol_version: LDP_VERSION,
                    keepalive_time: self.cfg.keepalive_time,
                    advertisement: self.cfg.advertisement,
                    loop_detection: self.cfg.loop_detection,
                    path_vector_limit: self.cfg.path_vector_limit,
                    max_pdu_len: self.cfg.max_pdu_len,
                    // The receiver field identifies the *passive* LSR's
                    // label space (section 3.5.3).
                    receiver: self.cfg.peer.unwrap_or_default(),
                },
                ft_session: self
                    .cfg
                    .graceful_restart
                    .map(|gr| crate::tlv::FtSessionParams {
                        reconnect_ms: gr.reconnect_ms,
                        recovery_ms: gr.recovery_ms,
                    }),
                unknown_tlvs: Vec::new(),
            });
            self.outgoing.push(init);
            self.last_tx = now;
            // section 2.5.4: transmit Initialization (Active Role) -> OPENSENT.
            self.state = SessionState::OpenSent;
        }
        Vec::new()
    }

    /// Process one decoded PDU from the peer.
    pub fn feed_pdu(&mut self, pdu: &crate::message::LdpPdu, now: Instant) -> Vec<SessionEvent> {
        if self.down {
            return Vec::new();
        }
        if self.peer.is_none() {
            self.peer = Some(pdu.sender);
        }
        self.last_rx = Some(now);
        let mut events = Vec::new();
        for msg in &pdu.messages {
            // section 3.4.1: "Upon receipt of an unknown TLV, if U is clear
            // (=0), a notification MUST be returned to the message
            // originator and the entire message MUST be ignored." The
            // check precedes the state dispatch - the rule is
            // message-level and holds in every session state. A U=1
            // unknown TLV never reaches here: the decoder already
            // skipped it and processed the message normally.
            if msg.unknown_tlvs().iter().any(|t| !t.u_bit) {
                let message_id = self.alloc_message_id();
                self.outgoing
                    .push(LdpMessage::Notification(NotificationMsg {
                        message_id,
                        status: Status {
                            code: StatusCode::UNKNOWN_TLV,
                            message_id: msg.message_id(),
                            message_type: msg.message_type(),
                        },
                        unknown_tlvs: Vec::new(),
                    }));
                self.last_tx = now;
                continue;
            }
            match self.state {
                SessionState::NonExistent => break,
                SessionState::Initialized | SessionState::OpenSent => {
                    // section 2.5.4: "Receive Any other LDP msg" -> NAK +
                    // close. A Notification is not "any other message": section
                    // 3.5.1.1 makes a fatal one the peer's verdict on the
                    // session (an Error Notification during establishment is
                    // the section 2.5.3 rejection path - an echo of our own,
                    // not a NAK of a foreign message), and a non-fatal one is
                    // advisory information the receiver processes.
                    match msg {
                        LdpMessage::Initialization(init) => {
                            self.handle_init(init, now, &mut events);
                            if self.state == SessionState::NonExistent {
                                break;
                            }
                        }
                        LdpMessage::Notification(n) => {
                            self.handle_pre_operational_notification(n, now, &mut events);
                            if self.state == SessionState::NonExistent {
                                break;
                            }
                        }
                        _ => {
                            self.nak_and_down(
                                now,
                                StatusCode::SHUTDOWN,
                                msg.message_id(),
                                msg.message_type(),
                                &mut events,
                                SessionDownReason::ProtocolError,
                            );
                            break;
                        }
                    }
                }
                SessionState::OpenRec => {
                    // Only a KeepAlive completes the handshake. A
                    // Notification follows the same section 3.5.1.1 rule as
                    // above; everything else is a section 2.5.4 NAK.
                    match msg {
                        LdpMessage::KeepAlive(_) => {
                            // section 2.5.4: receive KeepAlive -> OPERATIONAL.
                            self.state = SessionState::Operational;
                            if let Some(n) = self.negotiated {
                                events.push(SessionEvent::SessionUp(n));
                                self.keepalive_send_interval =
                                    (n.keepalive_time as u64).max(1) * 1000 / 3;
                            }
                        }
                        LdpMessage::Notification(n) => {
                            self.handle_pre_operational_notification(n, now, &mut events);
                            if self.state == SessionState::NonExistent {
                                break;
                            }
                        }
                        _ => {
                            self.nak_and_down(
                                now,
                                StatusCode::SHUTDOWN,
                                msg.message_id(),
                                msg.message_type(),
                                &mut events,
                                SessionDownReason::ProtocolError,
                            );
                            break;
                        }
                    }
                }
                SessionState::Operational => {
                    self.handle_operational(msg, now, &mut events);
                }
            }
        }
        events
    }

    /// A Notification received while the handshake is still open
    /// (section 2.5.4 INITIALIZED / OPENSENT / OPENREC). A fatal one is the
    /// peer's verdict - section 3.5.1.1: terminate the session immediately by
    /// closing the connection; the one exception is a Shutdown during
    /// session initialization, which the same section answers with an
    /// echoed Shutdown before closing. A non-fatal one is advisory
    /// information: it surfaces as an event and the handshake stands.
    fn handle_pre_operational_notification(
        &mut self,
        n: &NotificationMsg,
        now: Instant,
        events: &mut Vec<SessionEvent>,
    ) {
        events.push(SessionEvent::NotificationReceived(n.status));
        if !n.status.code.is_fatal() {
            return;
        }
        if n.status.code == StatusCode::SHUTDOWN {
            // section 3.5.1.1: "When an LSR receives a Shutdown message during
            // session initialization, it SHOULD transmit a Shutdown
            // message and then close the transport connection."
            self.send_shutdown(now, StatusCode::SHUTDOWN);
        }
        self.transition_down(SessionDownReason::PeerNotification(n.status.code), events);
    }

    fn handle_init(&mut self, init: &InitMsg, now: Instant, events: &mut Vec<SessionEvent>) {
        let params = &init.params;
        // section 3.5.3: the receiver's label space must be ours (passive role
        // adjacency match; the active side checks it as a courtesy).
        if params.receiver != self.cfg.local_id {
            self.reject(
                now,
                StatusCode::SESSION_REJECTED_NO_HELLO,
                init.message_id,
                events,
            );
            return;
        }
        // Protocol version (section 3.5.3).
        if params.protocol_version != LDP_VERSION {
            self.reject(
                now,
                StatusCode::BAD_PROTOCOL_VERSION,
                init.message_id,
                events,
            );
            return;
        }
        // KeepAlive Time must be non-zero (section 3.5.3).
        if params.keepalive_time == 0 {
            self.reject(
                now,
                StatusCode::SESSION_REJECTED_BAD_KEEPALIVE_TIME,
                init.message_id,
                events,
            );
            return;
        }
        // Advertisement discipline resolution (section 3.5.3): disagreement
        // resolves to Downstream Unsolicited on non-ATM links.
        let resolved = if params.advertisement == self.cfg.advertisement {
            params.advertisement
        } else {
            AdvertisementMode::DownstreamUnsolicited
        };
        let supported = match resolved {
            AdvertisementMode::DownstreamUnsolicited => self.cfg.supports_downstream_unsolicited,
            AdvertisementMode::DownstreamOnDemand => self.cfg.supports_downstream_on_demand,
        };
        if !supported {
            self.reject(
                now,
                StatusCode::SESSION_REJECTED_PARAMETERS_ADV_MODE,
                init.message_id,
                events,
            );
            return;
        }
        // Max PDU Length: a value of 255 or less means the 4096 default
        // (section 3.5.3); the session value is the smaller of the proposals.
        let peer_max = if params.max_pdu_len <= 255 {
            crate::pdu::DEFAULT_MAX_PDU_LEN
        } else {
            params.max_pdu_len
        };
        let local_max = if self.cfg.max_pdu_len <= 255 {
            crate::pdu::DEFAULT_MAX_PDU_LEN
        } else {
            self.cfg.max_pdu_len
        };
        let negotiated = NegotiatedParams {
            keepalive_time: params.keepalive_time.min(self.cfg.keepalive_time),
            max_pdu_len: peer_max.min(local_max),
            advertisement: resolved,
            loop_detection: params.loop_detection && self.cfg.loop_detection,
            peer_path_vector_limit: params.path_vector_limit,
            peer_graceful_restart: init.ft_session,
        };
        self.negotiated = Some(negotiated);

        match self.cfg.role {
            SessionRole::Passive => {
                // section 2.5.4: receive acceptable Init (Passive Role);
                // transmit Initialization msg and KeepAlive msg.
                let reply = LdpMessage::Initialization(InitMsg {
                    message_id: self.alloc_message_id(),
                    params: SessionParams {
                        protocol_version: LDP_VERSION,
                        keepalive_time: self.cfg.keepalive_time,
                        advertisement: self.cfg.advertisement,
                        loop_detection: self.cfg.loop_detection,
                        path_vector_limit: self.cfg.path_vector_limit,
                        max_pdu_len: self.cfg.max_pdu_len,
                        receiver: self.peer.unwrap_or(params.receiver),
                    },
                    ft_session: self
                        .cfg
                        .graceful_restart
                        .map(|gr| crate::tlv::FtSessionParams {
                            reconnect_ms: gr.reconnect_ms,
                            recovery_ms: gr.recovery_ms,
                        }),
                    unknown_tlvs: Vec::new(),
                });
                self.outgoing.push(reply);
                let message_id = self.alloc_message_id();
                self.outgoing
                    .push(LdpMessage::KeepAlive(KeepAliveMsg { message_id }));
                self.last_tx = now;
                self.state = SessionState::OpenRec;
            }
            SessionRole::Active => {
                // section 2.5.4: receive acceptable Init (in OPENSENT);
                // transmit KeepAlive msg.
                let message_id = self.alloc_message_id();
                self.outgoing
                    .push(LdpMessage::KeepAlive(KeepAliveMsg { message_id }));
                self.last_tx = now;
                self.state = SessionState::OpenRec;
            }
        }
    }

    fn handle_operational(
        &mut self,
        msg: &LdpMessage,
        now: Instant,
        events: &mut Vec<SessionEvent>,
    ) {
        match msg {
            LdpMessage::KeepAlive(_) => { /* timer refresh happens in feed_pdu */ }
            LdpMessage::Notification(n) => {
                events.push(SessionEvent::NotificationReceived(n.status));
                if n.status.code.is_fatal() {
                    // section 3.5.1.2.4: a fatal notification tears the session
                    // down; echo a Shutdown unless it *is* one.
                    if n.status.code != StatusCode::SHUTDOWN {
                        self.send_shutdown(now, n.status.code);
                    }
                    self.transition_down(
                        SessionDownReason::PeerNotification(n.status.code),
                        events,
                    );
                }
            }
            LdpMessage::Address(m) => {
                events.push(SessionEvent::AddressReceived(m.addresses.clone()))
            }
            LdpMessage::AddressWithdraw(m) => {
                events.push(SessionEvent::AddressWithdrawReceived(m.addresses.clone()))
            }
            LdpMessage::LabelMapping(m) => {
                events.push(SessionEvent::LabelMappingReceived(m.clone()))
            }
            LdpMessage::LabelRequest(m) => {
                events.push(SessionEvent::LabelRequestReceived(m.clone()))
            }
            LdpMessage::LabelWithdraw(m) => {
                events.push(SessionEvent::LabelWithdrawReceived(m.clone()))
            }
            LdpMessage::LabelRelease(m) => {
                events.push(SessionEvent::LabelReleaseReceived(m.clone()))
            }
            LdpMessage::LabelAbortRequest(m) => {
                events.push(SessionEvent::LabelAbortReceived(m.clone()))
            }
            LdpMessage::Hello(_) => {
                // section 3.5.2: "MUST NOT be sent on a session TCP
                // connection"; ignore stray hellos rather than tearing the
                // session.
            }
            LdpMessage::Initialization(_) => {
                // A duplicate Init on an established session: section 2.5.4 has
                // no transition; treat as a protocol error.
                self.nak_and_down(
                    now,
                    StatusCode::BAD_MESSAGE_LENGTH,
                    msg.message_id(),
                    msg.message_type(),
                    events,
                    SessionDownReason::ProtocolError,
                );
            }
            LdpMessage::Unknown(raw) => {
                if raw.u_bit {
                    // section 3.5: silently ignored.
                    events.push(SessionEvent::UnknownMessage(raw.clone()));
                } else {
                    // U=0: notify the originator (section 3.5) and keep going.
                    let message_id = self.alloc_message_id();
                    self.outgoing
                        .push(LdpMessage::Notification(NotificationMsg {
                            message_id,
                            status: Status {
                                code: StatusCode::UNKNOWN_MESSAGE_TYPE,
                                message_id: raw.message_id,
                                message_type: raw.msg_type & 0x7fff,
                            },
                            unknown_tlvs: Vec::new(),
                        }));
                    self.last_tx = now;
                }
            }
        }
    }

    /// Milliseconds from `now` until the earliest timer this session
    /// services fires: the keepalive hold expiry (`last_rx` plus the
    /// negotiated keepalive, section 3.5.3) and the keepalive send cadence
    /// (`last_tx` plus negotiated/3). `None` while the session is not
    /// Operational - nothing ticks then. A value already elapsed is
    /// reported as 0 (due now). The embedder's event loop sleeps until
    /// this deadline instead of waking on a fixed cadence.
    pub fn next_timer_ms(&self, now: Instant) -> Option<u64> {
        if self.state != SessionState::Operational || self.down {
            return None;
        }
        let mut next: Option<u64> = None;
        let keepalive_ms = self
            .negotiated
            .map(|n| n.keepalive_time as u64 * 1000)
            .unwrap_or(0);
        if keepalive_ms > 0 {
            if let Some(last) = self.last_rx {
                let due = last
                    .checked_add(Duration::from_millis(keepalive_ms))
                    .map(|d| d.saturating_sub(now).as_millis())
                    .unwrap_or(0);
                next = Some(next.map_or(due, |n: u64| n.min(due)));
            }
        }
        if self.keepalive_send_interval > 0 {
            let due = self
                .last_tx
                .checked_add(Duration::from_millis(self.keepalive_send_interval))
                .map(|d| d.saturating_sub(now).as_millis())
                .unwrap_or(0);
            next = Some(next.map_or(due, |n: u64| n.min(due)));
        }
        next
    }

    /// Drive the KeepAlive timer. Resets on any PDU receipt (section 3.5.3)
    /// and transmits a KeepAlive when nothing has been sent for
    /// negotiated/3 seconds, the customary third-of-hold interval.
    pub fn tick(&mut self, now: Instant) -> Vec<SessionEvent> {
        let mut events = Vec::new();
        if self.state != SessionState::Operational || self.down {
            return events;
        }
        let keepalive_ms = self
            .negotiated
            .map(|n| n.keepalive_time as u64 * 1000)
            .unwrap_or(0);
        if keepalive_ms > 0 {
            if let Some(last) = self.last_rx {
                if now.saturating_sub(last).as_millis() >= keepalive_ms {
                    // section 3.5.1.2.3: send Shutdown + close.
                    self.send_shutdown(now, StatusCode::KEEPALIVE_TIMER_EXPIRED);
                    self.transition_down(SessionDownReason::KeepAliveExpired, &mut events);
                    return events;
                }
            }
        }
        if self.keepalive_send_interval > 0
            && now.saturating_sub(self.last_tx).as_millis() >= self.keepalive_send_interval
        {
            let message_id = self.alloc_message_id();
            self.outgoing
                .push(LdpMessage::KeepAlive(KeepAliveMsg { message_id }));
            self.last_tx = now;
        }
        events
    }

    /// The embedder closed the transport connection.
    pub fn transport_closed(&mut self, events: &mut Vec<SessionEvent>) {
        self.transition_down(SessionDownReason::TransportClosed, events);
    }

    /// Local shutdown: transmit a Shutdown notification (section 3.5.1.2.4)
    /// and take the session down.
    pub fn shutdown(&mut self, now: Instant) -> Vec<SessionEvent> {
        let mut events = Vec::new();
        self.send_shutdown(now, StatusCode::SHUTDOWN);
        self.transition_down(SessionDownReason::LocalShutdown, &mut events);
        events
    }

    /// Queue a Label Mapping for transmission (embedder-driven, DU).
    pub fn send_label_mapping(&mut self, message: crate::message::LabelMappingMsg) {
        self.outgoing.push(LdpMessage::LabelMapping(message));
    }

    pub fn send_label_withdraw(&mut self, message: crate::message::LabelWithdrawMsg) {
        self.outgoing.push(LdpMessage::LabelWithdraw(message));
    }

    pub fn send_label_request(&mut self, message: crate::message::LabelRequestMsg) {
        self.outgoing.push(LdpMessage::LabelRequest(message));
    }

    pub fn send_label_release(&mut self, message: crate::message::LabelReleaseMsg) {
        self.outgoing.push(LdpMessage::LabelRelease(message));
    }

    pub fn send_address_message(&mut self, addresses: AddressList) {
        let message_id = self.alloc_message_id();
        self.outgoing
            .push(LdpMessage::Address(crate::message::AddressMsg {
                message_id,
                addresses,
                unknown_tlvs: Vec::new(),
            }));
    }

    /// Queue a Notification carrying one Status TLV (used e.g. for the
    /// No Route answer to a Label Request, section 3.5.8.1).
    pub fn enqueue_notification(&mut self, status: Status) {
        let message_id = self.alloc_message_id();
        self.outgoing
            .push(LdpMessage::Notification(NotificationMsg {
                message_id,
                status,
                unknown_tlvs: Vec::new(),
            }));
    }

    /// Drain messages queued for the TCP connection.
    pub fn drain_outgoing(&mut self) -> Vec<LdpMessage> {
        core::mem::take(&mut self.outgoing)
    }

    fn alloc_message_id(&mut self) -> u32 {
        let id = self.next_message_id;
        self.next_message_id = self.next_message_id.wrapping_add(1);
        id
    }

    fn send_shutdown(&mut self, now: Instant, code: StatusCode) {
        let message_id = self.alloc_message_id();
        self.outgoing
            .push(LdpMessage::Notification(NotificationMsg {
                message_id,
                status: Status {
                    code,
                    message_id: 0,
                    message_type: 0,
                },
                unknown_tlvs: Vec::new(),
            }));
        self.last_tx = now;
    }

    fn reject(
        &mut self,
        now: Instant,
        code: StatusCode,
        reported_message_id: u32,
        events: &mut Vec<SessionEvent>,
    ) {
        let message_id = self.alloc_message_id();
        self.outgoing
            .push(LdpMessage::Notification(NotificationMsg {
                message_id,
                status: Status {
                    code,
                    message_id: reported_message_id,
                    message_type: crate::pdu::MessageType::Initialization as u16,
                },
                unknown_tlvs: Vec::new(),
            }));
        self.last_tx = now;
        self.transition_down(SessionDownReason::ParameterMismatch, events);
    }

    fn nak_and_down(
        &mut self,
        now: Instant,
        code: StatusCode,
        reported_message_id: u32,
        message_type: u16,
        events: &mut Vec<SessionEvent>,
        reason: SessionDownReason,
    ) {
        let message_id = self.alloc_message_id();
        self.outgoing
            .push(LdpMessage::Notification(NotificationMsg {
                message_id,
                status: Status {
                    code,
                    message_id: reported_message_id,
                    message_type,
                },
                unknown_tlvs: Vec::new(),
            }));
        self.last_tx = now;
        self.transition_down(reason, events);
    }

    fn transition_down(&mut self, reason: SessionDownReason, events: &mut Vec<SessionEvent>) {
        if !self.down {
            self.down = true;
            self.down_from = Some(self.state);
            self.state = SessionState::NonExistent;
            events.push(SessionEvent::SessionDown(reason));
        }
    }
}

/// The section 2.5.2 transport-address comparison. Returns `None` when the
/// addresses are in different families (incomparable - no session can
/// be established). Compares as unsigned integers with the earliest
/// byte as the most significant.
pub fn compare_transport_addrs(
    a: &crate::IpAddr,
    b: &crate::IpAddr,
) -> Option<core::cmp::Ordering> {
    use crate::IpAddr;
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => Some(x.cmp(y)),
        (IpAddr::V6(x), IpAddr::V6(y)) => Some(x.cmp(y)),
        _ => None,
    }
}

/// The section 2.5.2 role decision: the LSR with the higher transport address
/// plays the active role.
pub fn role_for(local: &crate::IpAddr, remote: &crate::IpAddr) -> Option<SessionRole> {
    match compare_transport_addrs(local, remote) {
        Some(core::cmp::Ordering::Greater) => Some(SessionRole::Active),
        Some(_) => Some(SessionRole::Passive),
        None => None,
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
