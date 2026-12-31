//! BFD session state machine (RFC 5880 section 6).
//!
//! Each session is uniquely identified by a 4-byte "discriminator" (the
//! *local* discriminator). The session progresses through four states:
//!
//! - `AdminDown` - operator forced-down; received packets are discarded.
//! - `Down` - link is down; packets are sent with `State=Down`.
//! - `Init` - the peer has spoken; we wait for confirmation.
//! - `Up` - link is up; both sides are exchanging packets.
//!
//! Transitions follow section 6.8.6 exactly. Two of them matter for
//! interoperability and were historically implemented wrong in many
//! stacks: receiving `Init` while `Down` goes **straight to `Up`**, and
//! receiving `Init` while `Init` also goes **straight to `Up`** -
//! otherwise two conforming peers deadlock in `Init` forever.
//!
//! Timing (sections 6.8.2-6.8.4):
//!
//! - Transmit interval = `max(DesiredMinTxInterval, RemoteMinRxInterval)`,
//!   jittered down by 0-25% (75-90% when the local detect multiplier is
//!   1, so a packet always arrives before the peer's detection timer
//!   expires). While the session is not `Up` the desired interval is
//!   floored at one second (section 6.8.3).
//! - Detection time = the *remote* system's Detect Mult x
//!   `max(RequiredMinRxInterval, RemoteDesiredMinTxInterval)`. The timer
//!   re-arms on every received (non-discarded) packet and only takes
//!   the session down from `Init` or `Up` (section 6.8.4).
//! - Interval changes while `Up` are confirmed with a Poll/Final
//!   sequence (section 6.5) carried on the regular periodic packets; increased
//!   TX / reduced RX values apply only after the peer's Final arrives
//!   (section 6.8.3).
//!
//! Reception applies the section 6.8.6 MUST-discard rules in order (version
//! and Length are enforced by the codec; this layer checks Detect Mult,
//! the Multipoint bit, Poll+Final together, the discriminators and the
//! Authentication bit).

use lr_core::buf::{ReadBuf, WriteBuf};
use lr_core::codec::{Decoder, Encoder};
use lr_core::fsm::{TimerId, TimerSpec};
use lr_core::time::Instant;
use lr_core::timer::TimerQueue;

use crate::auth::{AuthSection, AuthType};
#[cfg(feature = "keyed-auth")]
use crate::keyed_auth::BfdKeyedAuth;
use crate::packet::{BfdCodec, BfdPacket, Diagnostic, PacketFlags, State};

/// Session role: Active side probes with `your_disc=0`; Passive side
/// waits for the peer to fill it in (RFC 5880 section 6.1). Single-hop BFD
/// (RFC 5881 section 3) requires BOTH sides to take the Active role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SessionRole {
    /// Active: we initiate; we send with `your_disc=0` until we see a
    /// packet from the peer that contains our discriminator.
    #[default]
    Active,
    /// Passive: we wait for the peer's first packet before starting.
    Passive,
}

/// Per-session configuration. All intervals in microseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BfdConfig {
    /// Detection multiplier: how many peer packets may be missed
    /// before the session is declared down (section 6.8.4). Must be >= 1.
    pub detect_mult: u8,
    /// Minimum interval we would like to transmit at.
    pub desired_min_tx_interval: u32,
    /// Minimum interval we are prepared to receive at.
    pub required_min_rx_interval: u32,
    /// Minimum echo interval we are prepared to receive at (0 = the
    /// echo function is disabled; it is not used over multihop paths,
    /// RFC 5883 section 3).
    pub required_min_echo_interval: u32,
    /// Active or Passive role (see [`SessionRole`]).
    pub role: SessionRole,
    /// Optional Simple Password authentication key (RFC 5880 section 4.2).
    /// When set, outbound packets carry the auth section and inbound
    /// packets must carry a matching one. Keyed-hash authentication
    /// (RFC 5880 section 4.3 / section 4.4) is installed separately through
    /// [`BfdSession::set_keyed_auth`]; when both are configured the
    /// keyed-hash auth takes precedence on the wire (the auth type
    /// field selects one mechanism per packet, RFC 5880 section 6.7).
    pub auth_key: Option<crate::auth::AuthKey>,
}

impl Default for BfdConfig {
    fn default() -> Self {
        Self {
            detect_mult: 3,
            desired_min_tx_interval: 1_000_000,
            required_min_rx_interval: 1_000_000,
            required_min_echo_interval: 0,
            role: SessionRole::Active,
            auth_key: None,
        }
    }
}

/// While the session is not Up, the transmit interval must be at
/// least one second (RFC 5880 section 6.8.3).
const IDLE_TX_INTERVAL_US: u32 = 1_000_000;

/// Floor on the number of AdminDown Control packets sent after an
/// administrative shutdown (RFC 5880 section 6.8.16). The budget itself covers
/// a Detection Time; the floor is the loss-tolerance margin FRR uses
/// (`BFD_ADMIN_DOWN_TX_MIN`) so a few lost packets cannot hide the
/// transition from the peer.
const ADMIN_DOWN_TX_MIN: u32 = 5;

/// Session events surfaced by the FSM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BfdSessionEvent {
    /// Session state changed (with the diagnostic code explaining the
    /// transition, as it will be advertised to the peer).
    StateChanged {
        from: State,
        to: State,
        diag: Diagnostic,
    },
    /// The peer changed the diagnostic code it advertises.
    PeerDiagnostic(Diagnostic),
    /// Detection time expired - the link is down.
    Timeout,
    /// Auth check failed; the offending packet was discarded.
    AuthFailed,
    /// Outbound packet ready (bytes are pre-queued in `out_buf`).
    OutboundQueued,
}

/// Timer IDs used by [`BfdSession`].
pub mod timer_ids {
    use lr_core::fsm::TimerId;
    /// Periodic control packet transmission timer.
    pub const TX: TimerId = TimerId(1);
    /// Detection-time timer (fires when peer is silent for
    /// detect_mult x negotiated interval).
    pub const DETECT: TimerId = TimerId(2);
}

/// BFD session FSM. Owns the codec, state, timers, and outbound buffer.
///
/// The embedder drives time: pass the current [`Instant`] to every
/// call (packets included, so the detection timer is anchored to
/// packet arrival), then drain outbound bytes onto the wire.
pub struct BfdSession {
    cfg: BfdConfig,
    codec: BfdCodec,
    state: State,
    my_disc: u32,
    remote_disc: u32,
    /// Local diagnostic explaining the last transition (section 4.1).
    local_diag: Diagnostic,
    remote_state: State,
    remote_diag: Diagnostic,
    /// Peer's advertised detect multiplier (drives OUR detection time).
    remote_detect_mult: u8,
    /// Peer's advertised desired min tx interval (part of the
    /// detection-time calculation).
    remote_desired_tx: u32,
    /// Peer's advertised required min rx interval (caps our tx rate).
    remote_min_rx: u32,
    /// Peer's Demand bit.
    remote_demand: bool,
    /// Local Demand mode (section 6.6), installed via
    /// [`set_demand`](Self::set_demand). While active (both systems
    /// Up) the peer ceases its periodic transmission at our request,
    /// so the receive-based detection timer is suspended and
    /// liveness is verified by Poll Sequences instead (section 6.8.4).
    demand: bool,
    /// Active timer values (what cadence/detection we run at now).
    desired_min_tx: u32,
    required_min_rx: u32,
    /// Pending values advertised during a Poll sequence; applied when
    /// the peer's Final arrives (section 6.8.3).
    pending_tx: Option<u32>,
    pending_rx: Option<u32>,
    /// True while we are running a Poll sequence (P bit on our
    /// periodic packets, section 6.5).
    poll_active: bool,
    out_buf: Vec<u8>,
    last_peer_diag: Diagnostic,
    pending_events: Vec<BfdSessionEvent>,
    timers: TimerQueue,
    /// True when a TX timer entry is in the queue (the queue cannot
    /// answer "is id X armed" itself).
    tx_armed: bool,
    /// AdminDown transmit budget: the number of slow-rate Control
    /// packets still to send after an administrative shutdown (RFC
    /// 5880 section 6.8.16 - "BFD Control packets SHOULD be transmitted for
    /// at least a Detection Time after transitioning to AdminDown
    /// state in order to ensure that the remote system is aware of
    /// the state change"). Seeded on entering AdminDown, decremented
    /// per transmission, and cleared by `start` so a rapid
    /// shut/no-shut cannot leak stale state.
    admindown_tx_left: u32,
    /// Logical time of the last transmission, in ms (section 6.8.3: a
    /// reduced interval must apply immediately).
    last_tx_ms: u64,
    /// xorshift32 state for tx jitter (deterministic per session).
    rng: u32,
    started: bool,
    /// RFC 5880 section 4.3 / section 4.4 keyed-hash authentication state
    /// (Keyed MD5, Meticulous Keyed MD5, Keyed SHA1, Meticulous Keyed SHA1).
    /// Installed via [`BfdSession::set_keyed_auth`]; takes precedence over
    /// `cfg.auth_key` (Simple Password) when present. Absent without the
    /// `keyed-auth` feature: the digest computation is the feature's entire
    /// purpose, so a build without it has no way to sign or verify a keyed
    /// packet and does not expose the install path at all.
    #[cfg(feature = "keyed-auth")]
    keyed_auth: Option<BfdKeyedAuth>,
}

impl BfdSession {
    /// Allocate a session with a non-zero local discriminator.
    pub fn new(cfg: BfdConfig, my_disc: u32) -> Self {
        debug_assert!(my_disc != 0, "local discriminator must be non-zero");
        let desired_min_tx = cfg.desired_min_tx_interval.max(1);
        let required_min_rx = cfg.required_min_rx_interval.max(1);
        Self {
            cfg,
            codec: BfdCodec::new(),
            state: State::Down,
            my_disc: my_disc.max(1),
            remote_disc: 0,
            local_diag: Diagnostic::None,
            remote_state: State::Down,
            remote_diag: Diagnostic::None,
            remote_detect_mult: 0,
            remote_desired_tx: 0,
            remote_min_rx: 0,
            remote_demand: false,
            demand: false,
            desired_min_tx,
            required_min_rx,
            pending_tx: None,
            pending_rx: None,
            poll_active: false,
            out_buf: Vec::new(),
            last_peer_diag: Diagnostic::None,
            pending_events: Vec::new(),
            timers: TimerQueue::new(),
            tx_armed: false,
            admindown_tx_left: 0,
            last_tx_ms: 0,
            rng: my_disc.wrapping_mul(2_654_435_761) | 1,
            started: false,
            #[cfg(feature = "keyed-auth")]
            keyed_auth: None,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }
    /// True between [`start`](Self::start) and
    /// [`admin_down`](Self::admin_down) - a session that has not been
    /// started (or was operator-downed) ignores timers and packets.
    pub fn started_flag(&self) -> bool {
        self.started
    }
    pub fn is_up(&self) -> bool {
        self.state == State::Up
    }
    pub fn my_discriminator(&self) -> u32 {
        self.my_disc
    }
    pub fn remote_discriminator(&self) -> u32 {
        self.remote_disc
    }
    /// The diagnostic we advertise for the last transition.
    pub fn local_diag(&self) -> Diagnostic {
        self.local_diag
    }
    pub fn remote_diag(&self) -> Diagnostic {
        self.remote_diag
    }
    pub fn remote_state(&self) -> State {
        self.remote_state
    }
    pub fn remote_detect_mult(&self) -> u8 {
        self.remote_detect_mult
    }
    /// True while a Poll sequence is being transmitted (section 6.5).
    pub fn poll_active(&self) -> bool {
        self.poll_active
    }
    /// The transmit interval currently in force, in microseconds
    /// (before jitter) - `max(desired tx, remote required rx)` (section 6.8.7),
    /// floored at one second while not Up (section 6.8.3).
    pub fn tx_interval_us(&self) -> u32 {
        let base = if self.state == State::Up {
            self.desired_min_tx
        } else {
            self.desired_min_tx.max(IDLE_TX_INTERVAL_US)
        };
        base.max(self.remote_min_rx).max(1)
    }
    /// The detection time currently in force, in microseconds -
    /// remote detect multiplier x `max(required rx, remote desired tx)`
    /// (section 6.8.4, Asynchronous mode).
    pub fn detection_time_us(&self) -> u64 {
        let interval = self.required_min_rx.max(self.remote_desired_tx).max(1) as u64;
        self.remote_detect_mult.max(1) as u64 * interval
    }

    /// Local Demand mode's installed state (section 6.6) - the value the
    /// next packet's Demand (D) bit carries while both systems are
    /// Up. See [`set_demand`](Self::set_demand).
    pub fn demand(&self) -> bool {
        self.demand
    }

    /// RFC 5880 section 6.6's definition of "the local system has Demand
    /// mode active": `bfd.DemandMode` is 1, the session is Up and the
    /// remote system last reported Up. Only in this state did the
    /// peer cease its periodic transmission at our request.
    fn local_demand_active(&self) -> bool {
        self.demand && self.state == State::Up && self.remote_state == State::Up
    }

    /// The Demand-mode detection time, in microseconds - local detect
    /// multiplier x `max(desired tx, remote required rx)`, the agreed
    /// *local* transmit interval (section 6.8.4). It bounds a Poll Sequence:
    /// no Final within this window of the poll's first packet and the
    /// session is declared Down, because in Demand mode the peer's
    /// silence is not itself a failure signal.
    fn demand_detection_time_us(&self) -> u64 {
        let interval = self.desired_min_tx.max(self.remote_min_rx).max(1) as u64;
        self.cfg.detect_mult.max(1) as u64 * interval
    }

    /// Install or clear local Demand mode (section 6.6). Demand mode is
    /// requested by setting the Demand (D) bit in our Control
    /// packets; the peer receiving it ceases its periodic
    /// transmission, so while it is active our receive-based
    /// detection timer is suspended and liveness is verified by Poll
    /// Sequences instead (section 6.8.4 - the poll window runs on the local
    /// transmit interval).
    ///
    /// section 6.6: "When the transmitted value of the Demand (D) bit is to
    /// be changed, the transmitting system MUST initiate a Poll
    /// Sequence in conjunction with changing the bit" - both
    /// directions of this call poll while the session is Up, and the
    /// bit only rides the wire once both systems are Up (the RFC
    /// forbids setting it earlier). Clearing Demand mode also
    /// re-arms the Asynchronous detection timer immediately: the
    /// peer's periodic packets were suppressed and none will arrive
    /// to re-arm it, so waiting for one would leave the session
    /// unguarded. The peer learns of the clear through the poll's
    /// packets - a Poll Sequence is exempt from the transmission
    /// suppression our own D bit caused.
    pub fn set_demand(&mut self, now: Instant, demand: bool) -> Vec<BfdSessionEvent> {
        if self.demand == demand {
            return core::mem::take(&mut self.pending_events);
        }
        self.demand = demand;
        if self.state != State::Up {
            // The D bit never left the wire (it requires both systems
            // Up), so there is nothing to announce and no detection
            // posture to change.
            return core::mem::take(&mut self.pending_events);
        }
        // section 6.6: the bit change rides a Poll Sequence. While Demand
        // mode is being installed the poll doubles as the liveness
        // probe - arm the Demand-mode detection window so a peer
        // that cannot answer brings the session Down (the window
        // measures from this first P-bit packet, section 6.8.4).
        self.poll_active = true;
        if self.tx_allowed() {
            self.enqueue_packet(now, false);
            self.pending_events.push(BfdSessionEvent::OutboundQueued);
            self.arm_tx_timer(now);
        }
        if demand {
            let detect_ms = (self.demand_detection_time_us() / 1000).max(1);
            self.timers.cancel(timer_ids::DETECT);
            self.timers
                .arm(now, timer_ids::DETECT, TimerSpec::once(detect_ms));
        } else {
            // Restore Asynchronous detection without waiting for a
            // peer packet (the peer was silent at our request).
            let detect_ms = (self.detection_time_us() / 1000).max(1);
            self.timers.cancel(timer_ids::DETECT);
            self.timers
                .arm(now, timer_ids::DETECT, TimerSpec::once(detect_ms));
        }
        core::mem::take(&mut self.pending_events)
    }

    /// Push inbound bytes; decode packets; feed the FSM. Invalid
    /// packets are discarded (RFC 5880 section 6.8.6 MUST-discard rules);
    /// processing of the remainder of the buffer stops after one
    /// malformed packet (one BFD Control packet per datagram).
    pub fn feed_bytes(&mut self, now: Instant, bytes: &[u8]) -> Vec<BfdSessionEvent> {
        let mut events = Vec::new();
        let mut r = ReadBuf::new(bytes);
        loop {
            let start = r.position();
            match self.codec.decode(&mut r) {
                Ok(Some(pkt)) => {
                    let end = r.position();
                    let raw = &bytes[start..end];
                    let mut evs = self.on_packet(now, raw, pkt);
                    events.append(&mut evs);
                }
                Ok(None) | Err(_) => break,
            }
        }
        events
    }

    /// Drain outbound bytes.
    pub fn drain_outgoing(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.out_buf)
    }

    /// Drive the FSM forward in time. Emits `Timeout` (and takes the
    /// session to Down) when the detection time expires while the
    /// session is Init or Up (section 6.8.4).
    pub fn tick(&mut self, now: Instant) -> Vec<BfdSessionEvent> {
        let mut events = core::mem::take(&mut self.pending_events);
        let expired = self.timers.tick(now);
        for tid in expired {
            match tid {
                TimerId(id) if id == timer_ids::DETECT.0 => {
                    if self.state == State::Init || self.state == State::Up {
                        self.local_diag = Diagnostic::CtrlExpired;
                        self.transition(State::Down);
                        events.push(BfdSessionEvent::Timeout);
                        // Re-arm the (now idle-floored) cadence.
                        if self.tx_allowed() {
                            self.arm_tx_timer(now);
                        }
                    }
                }
                TimerId(id) if id == timer_ids::TX.0 => {
                    self.tx_armed = false;
                    if self.tx_allowed() {
                        self.enqueue_packet(now, false);
                        events.push(BfdSessionEvent::OutboundQueued);
                        if self.state == State::AdminDown {
                            // section 6.8.16: the shutdown window is bounded -
                            // once the budget is spent the session
                            // goes silent until `start` re-arms it.
                            self.admindown_tx_left = self.admindown_tx_left.saturating_sub(1);
                            if self.admindown_tx_left > 0 {
                                self.arm_tx_timer(now);
                            }
                        } else {
                            self.arm_tx_timer(now);
                        }
                    }
                }
                _ => {}
            }
        }
        events.append(&mut self.pending_events);
        events
    }

    /// Start the session (AdminDown -> Down, arm timers, send an
    /// initial control packet when we are allowed to transmit).
    pub fn start(&mut self, now: Instant) -> Vec<BfdSessionEvent> {
        if !self.started {
            self.started = true;
            // A leftover AdminDown transmit window from a rapid
            // shut/no-shut must not keep sending shutdown packets
            // into the recovered session (section 6.8.16 - the window is
            // owned by the shutdown state).
            self.admindown_tx_left = 0;
            self.transition(State::Down);
            if self.tx_allowed() {
                self.enqueue_packet(now, false);
                self.arm_tx_timer(now);
            }
        }
        core::mem::take(&mut self.pending_events)
    }

    /// Operator-down: force the session to AdminDown (section 6.8.16).
    /// The detection timer stops and received packets are discarded
    /// until `start` again. `started` resets so a later `start`
    /// actually re-arms the session - leaving it set made `start` a
    /// no-op and the session stayed wedged in AdminDown until it was
    /// destroyed and rebuilt.
    ///
    /// section 6.8.16: Control packets carrying the AdminDown state are
    /// transmitted for at least a Detection Time after the transition
    /// "in order to ensure that the remote system is aware of the
    /// state change" - a peer that only learns from a detect-time
    /// expiry cannot distinguish an administrative shutdown from a
    /// link failure. The window runs at the section 6.8.3 idle floor (one
    /// second) and covers the larger of the two directions'
    /// detection times (the peer's, computed from our multiplier
    /// over what the window packets advertise, and our own), with a
    /// five-packet loss margin. A session that was never started has
    /// no peer to notify and sends nothing.
    pub fn admin_down(&mut self, now: Instant) -> Vec<BfdSessionEvent> {
        let was_started = self.started;
        self.local_diag = Diagnostic::AdminDown;
        self.transition(State::AdminDown);
        self.timers.cancel_all();
        self.tx_armed = false;
        self.started = false;
        if was_started {
            // The peer's detection time for our packets: our detect
            // multiplier over what the window packets advertise
            // (section 6.8.4) - the idle-floored tx and the peer's required
            // rx. Our own detection time uses the multiplier the
            // peer advertises; cover both.
            let ours = self.cfg.detect_mult.max(1) as u64
                * self.advertised_tx().max(self.remote_min_rx).max(1) as u64;
            let detection = ours.max(self.detection_time_us());
            let cadence = self.tx_interval_us() as u64;
            let packets = detection.div_ceil(cadence) as u32;
            self.admindown_tx_left = packets.max(ADMIN_DOWN_TX_MIN);
            self.enqueue_packet(now, false);
            self.pending_events.push(BfdSessionEvent::OutboundQueued);
            self.admindown_tx_left = self.admindown_tx_left.saturating_sub(1);
            if self.admindown_tx_left > 0 {
                self.arm_tx_timer(now);
            }
        } else {
            self.admindown_tx_left = 0;
        }
        core::mem::take(&mut self.pending_events)
    }

    /// Install or clear keyed-hash authentication on this session (RFC 5880
    /// section 4.3 / section 4.4). When `Some(ka)` is installed, every
    /// subsequent outbound control packet carries the keyed-hash auth section
    /// with the shared key in the digest field, signed by the computed MD5/SHA1
    /// digest; every inbound packet is verified against the configured key and
    /// the anti-replay window. Passing `None` clears the keyed-hash auth and
    /// reverts to whatever Simple Password (if any) is configured on
    /// [`BfdConfig::auth_key`].
    ///
    /// The keyed-hash auth takes precedence over the Simple Password
    /// on the wire when both are configured - the auth section carries
    /// a single auth type per packet (RFC 5880 section 6.7). The precedence
    /// matters only at install time; on receive the session accepts
    /// whichever auth type matches the active configuration.
    ///
    /// Sequence-number state (`bfd.XmitAuthSeq`, `bfd.RcvAuthSeq`,
    /// `bfd.AuthSeqKnown`) is reset when a new `BfdKeyedAuth` is
    /// installed - installing a new key rotates the auth material, so
    /// the anti-replay window from the previous key must not carry
    /// over (RFC 5880 section 6.7.3 / section 6.7.4 implicit on key rollover).
    #[cfg(feature = "keyed-auth")]
    pub fn set_keyed_auth(&mut self, ka: Option<BfdKeyedAuth>) {
        self.keyed_auth = ka;
    }

    /// The installed keyed-hash auth state, if any. Returns `None`
    /// when the session has no keyed-hash auth installed (Simple
    /// Password auth is exposed through [`BfdConfig::auth_key`] via
    /// [`BfdSession::config`]).
    #[cfg(feature = "keyed-auth")]
    pub fn keyed_auth(&self) -> Option<&BfdKeyedAuth> {
        self.keyed_auth.as_ref()
    }

    /// Reference to the live [`BfdConfig`] the session was constructed
    /// with. The Simple Password auth key, when present, lives on
    /// `cfg.auth_key`; keyed-hash auth lives on the session itself via
    /// [`BfdSession::set_keyed_auth`].
    pub fn config(&self) -> &BfdConfig {
        &self.cfg
    }

    /// The earliest time the session's timer queue will fire, or `None`
    /// when no timer is armed. An embedder driving the session from an
    /// event loop uses this to compute the poll timeout: sleeping until
    /// this instant (or until a readable event, whichever comes first)
    /// keeps an idle session off the CPU without missing the next TX
    /// deadline or the detection-time expiry (section 6.8.4).
    ///
    /// The instant is in the same logical clock `tick` and `feed_bytes`
    /// consume - the embedder's monotonic milliseconds mapped to
    /// [`Instant`]. The queue stores absolute fire-at times, so the
    /// deadline is the queue's head, not `now + interval`.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.timers.next_fire()
    }

    /// Change timer parameters at runtime (section 6.8.3). While the session
    /// is Up an interval change is confirmed with a Poll sequence
    /// carried on the periodic packets (section 6.5); an increased TX
    /// interval / reduced RX interval takes effect only after the
    /// peer's Final, everything else applies immediately.
    ///
    /// The detect multiplier is not a negotiated interval: section 6.8.4
    /// derives the peer's detection time from the Detect Mult field
    /// of each received packet, so a new multiplier simply rides the
    /// next packet and never initiates a Poll sequence on its own.
    pub fn update_timers(
        &mut self,
        now: Instant,
        desired_min_tx: u32,
        required_min_rx: u32,
        detect_mult: u8,
    ) -> Vec<BfdSessionEvent> {
        let desired_min_tx = desired_min_tx.max(1);
        let required_min_rx = required_min_rx.max(1);
        let old_tx = self.desired_min_tx;
        let old_rx = self.required_min_rx;
        let live = self.state == State::Up && self.remote_disc != 0;
        self.cfg.detect_mult = detect_mult.max(1);

        // section 6.8.3: defer application of an increased tx interval / a
        // reduced rx interval until the poll completes; everything
        // else applies immediately.
        if live && desired_min_tx > old_tx {
            self.pending_tx = Some(desired_min_tx);
        } else {
            self.desired_min_tx = desired_min_tx;
            self.pending_tx = None;
        }
        if live && required_min_rx < old_rx {
            self.pending_rx = Some(required_min_rx);
        } else {
            self.required_min_rx = required_min_rx;
            self.pending_rx = None;
        }

        // section 6.8.3: a change to either interval MUST initiate a Poll
        // sequence (meaningful only with a live session).
        if live && (desired_min_tx != old_tx || required_min_rx != old_rx) {
            self.poll_active = true;
            // section 6.8.4 Demand mode: with the peer silent at our
            // request, this poll is the only liveness probe - arm the
            // Demand-mode detection window so a lost Final brings
            // the session Down instead of leaving the poll
            // outstanding forever. The window measures from the
            // poll's first P-bit packet, which the cadence below
            // sends now.
            if self.local_demand_active() {
                let detect_ms = (self.demand_detection_time_us() / 1000).max(1);
                self.timers.cancel(timer_ids::DETECT);
                self.timers
                    .arm(now, timer_ids::DETECT, TimerSpec::once(detect_ms));
            }
        } else if !live {
            self.poll_active = false;
        }

        // Re-arm the tx timer: a reduced interval must be honored
        // immediately (section 6.8.3).
        if self.tx_allowed() {
            self.arm_tx_timer(now);
        } else if self.tx_armed {
            self.timers.cancel(timer_ids::TX);
            self.tx_armed = false;
        }
        core::mem::take(&mut self.pending_events)
    }

    /// The desired min tx interval currently advertised in packets
    /// (the pending value while a poll runs; floored at one second
    /// while not Up, section 6.8.3).
    fn advertised_tx(&self) -> u32 {
        let v = self.pending_tx.unwrap_or(self.desired_min_tx);
        if self.state == State::Up {
            v
        } else {
            v.max(IDLE_TX_INTERVAL_US)
        }
    }

    /// The required min rx interval currently advertised in packets.
    fn advertised_rx(&self) -> u32 {
        self.pending_rx.unwrap_or(self.required_min_rx)
    }

    /// section 6.8.7: no transmission when Passive with no remote
    /// discriminator, when the remote demands silence, or when the
    /// remote cannot receive. section 6.8.16 is the one AdminDown exception:
    /// the shutdown transmit window is the only way packets leave
    /// that state, so it is budget-gated here.
    fn tx_allowed(&self) -> bool {
        if self.state == State::AdminDown {
            return self.admindown_tx_left > 0;
        }
        if self.cfg.role == SessionRole::Passive && self.remote_disc == 0 {
            return false;
        }
        if self.remote_demand
            && !self.poll_active
            && self.state == State::Up
            && self.remote_state == State::Up
        {
            return false;
        }
        if self.remote_min_rx == 0 && self.remote_disc != 0 {
            return false;
        }
        true
    }

    fn on_packet(
        &mut self,
        now: Instant,
        raw_bytes: &[u8],
        pkt: BfdPacket,
    ) -> Vec<BfdSessionEvent> {
        // --- section 6.8.6 MUST-discard rules, in order. ---
        // (Version and Length-field checks live in the codec.)
        if pkt.detect_mult == 0 {
            return Vec::new();
        }
        if pkt.flags.contains(PacketFlags::MULTIPOINT) {
            return Vec::new();
        }
        // section 6.5: a packet MUST NOT have both Poll and Final set.
        if pkt.flags.contains(PacketFlags::POLL | PacketFlags::FINAL) {
            return Vec::new();
        }
        if pkt.my_discriminator == 0 {
            return Vec::new();
        }
        if pkt.your_discriminator != 0 && pkt.your_discriminator != self.my_disc {
            // Not addressed to us - the demultiplexer above us should
            // have routed it elsewhere; ignore defensively.
            return Vec::new();
        }
        if pkt.your_discriminator == 0 && pkt.state != State::Down && pkt.state != State::AdminDown
        {
            return Vec::new();
        }
        // Authentication (section 6.7): the A bit must match our config and,
        // when set, the section must validate. The keyed-hash types
        // (RFC 5880 section 4.3 / section 4.4) need the raw packet bytes to
        // recompute the digest; the Simple Password type compares the
        // parsed section only.
        if !self.check_auth(raw_bytes, &pkt) {
            return core::mem::take(&mut self.pending_events);
        }

        // --- Update remote state variables (section 6.8.6). ---
        self.remote_disc = pkt.my_discriminator;
        self.remote_state = pkt.state;
        self.remote_diag = pkt.diag;
        self.remote_demand = pkt.flags.contains(PacketFlags::DEMAND);
        let old_remote_min_rx = self.remote_min_rx;
        self.remote_min_rx = pkt.required_min_rx_interval;
        self.remote_desired_tx = pkt.desired_min_tx_interval;
        self.remote_detect_mult = pkt.detect_mult;

        if pkt.diag != self.last_peer_diag {
            self.last_peer_diag = pkt.diag;
            if pkt.diag != Diagnostic::None {
                self.pending_events
                    .push(BfdSessionEvent::PeerDiagnostic(pkt.diag));
            }
        }

        // --- Poll sequence bookkeeping (section 6.5, section 6.8.6). ---
        if self.poll_active && pkt.flags.contains(PacketFlags::FINAL) {
            self.poll_active = false;
            if let Some(tx) = self.pending_tx.take() {
                self.desired_min_tx = tx;
            }
            if let Some(rx) = self.pending_rx.take() {
                self.required_min_rx = rx;
            }
        }

        // section 6.8.6: the local-AdminDown discard sits here, after the
        // authentication check, the remote-state update and the poll
        // bookkeeping - the procedure MUST be followed "in the order
        // specified", and all three precede it. What must not run
        // while administratively down stays below: the state machine,
        // the detection timer, the transmit cadence.
        if self.state == State::AdminDown {
            return core::mem::take(&mut self.pending_events);
        }

        // --- State machine (section 6.8.6). ---
        let prev = self.state;
        if pkt.state == State::AdminDown {
            if self.state != State::Down {
                self.local_diag = Diagnostic::NeighborSignaled;
                self.transition(State::Down);
            }
        } else {
            let next = match self.state {
                State::Down => match pkt.state {
                    State::Down => Some(State::Init),
                    State::Init => Some(State::Up),
                    _ => None,
                },
                State::Init => match pkt.state {
                    State::Init | State::Up => Some(State::Up),
                    _ => None,
                },
                State::Up => {
                    if pkt.state == State::Down {
                        self.local_diag = Diagnostic::NeighborSignaled;
                        Some(State::Down)
                    } else {
                        None
                    }
                }
                State::AdminDown => None,
            };
            if let Some(next) = next {
                if next != State::Down {
                    // No diagnostic explains coming up (BIRD resets
                    // LocalDiag to 0 on up-transitions).
                    self.local_diag = Diagnostic::None;
                }
                self.transition(next);
            }
        }

        // --- Detection timer (section 6.8.4). The Asynchronous-mode rule:
        // every non-discarded packet re-arms it, anchored to arrival
        // time - replace any pending entry, the queue has no
        // re-schedule and a stale one would fire one detection-time
        // later and tear a healthy session down. The Demand-mode
        // rule: while local Demand mode is active the peer is silent
        // at our request, so the timer must not run at all - a
        // silent peer is not a failure signal. The one Demand-mode
        // deadline that exists bounds an outstanding Poll Sequence
        // (no Final within it and the session is Down), computed on
        // the local transmit interval per section 6.8.4's Demand-mode
        // formula and re-anchored to each received packet while the
        // poll runs (the peer in Demand mode speaks only to answer
        // polls, so those packets are the live proof the path
        // works). ---
        if self.local_demand_active() && !self.poll_active {
            self.timers.cancel(timer_ids::DETECT);
        } else {
            let window_us = if self.local_demand_active() {
                self.demand_detection_time_us()
            } else {
                self.detection_time_us()
            };
            let detect_ms = (window_us / 1000).max(1);
            self.timers.cancel(timer_ids::DETECT);
            self.timers
                .arm(now, timer_ids::DETECT, TimerSpec::once(detect_ms));
        }

        // --- Transmit cadence bookkeeping (section 6.8.7): recalculate when
        // the peer's required rx changed; (re)start the timer when
        // transmission just became allowed or the session state (and
        // with it the idle floor) changed. ---
        if self.tx_allowed() {
            if !self.tx_armed || prev != self.state || old_remote_min_rx != self.remote_min_rx {
                self.arm_tx_timer(now);
            }
        } else if self.tx_armed {
            self.timers.cancel(timer_ids::TX);
            self.tx_armed = false;
        }

        // --- Announce a state change immediately (section 6.8.7 SHOULD:
        // "transmit when the contents would differ"). ---
        if prev != self.state && self.tx_allowed() {
            self.enqueue_packet(now, false);
            self.pending_events.push(BfdSessionEvent::OutboundQueued);
        }

        // --- Respond to a Poll with Final "as soon as practicable" (section
        // 6.8.6, section 6.8.7), independent of the periodic timer. ---
        if pkt.flags.contains(PacketFlags::POLL) && self.state != State::AdminDown {
            self.enqueue_packet(now, true);
            self.pending_events.push(BfdSessionEvent::OutboundQueued);
        }
        core::mem::take(&mut self.pending_events)
    }

    /// section 6.7 A-bit / section validation. Returns false (and queues an
    /// `AuthFailed` event) when the packet must be discarded.
    ///
    /// The auth-type selection mirrors RFC 5880 section 6.7: a BFD Control
    /// packet carries exactly one auth section, so the receiver matches it
    /// against whichever auth surface is installed. The keyed-hash auth (RFC
    /// 5880 section 4.3 / section 4.4) takes precedence when installed via
    /// [`BfdSession::set_keyed_auth`]; otherwise the Simple Password auth from
    /// [`BfdConfig::auth_key`] is matched (RFC 5880 section 6.7.2). When
    /// neither is configured, any auth section on the wire is rejected (the
    /// section 6.7 contract: A-bit and config must agree).
    fn check_auth(&mut self, _raw_bytes: &[u8], pkt: &BfdPacket) -> bool {
        let mismatch = |events: &mut Vec<BfdSessionEvent>| {
            events.push(BfdSessionEvent::AuthFailed);
        };
        // Keyed-hash auth takes precedence when installed.
        #[cfg(feature = "keyed-auth")]
        if let Some(ka) = self.keyed_auth.as_mut() {
            let Some(section) = pkt.auth.as_ref() else {
                mismatch(&mut self.pending_events);
                return false;
            };
            // section 6.7.3 / section 6.7.4: discard when the auth type does
            // not match the configured keyed-hash type.
            if section.auth_type != ka.algorithm().auth_type() {
                mismatch(&mut self.pending_events);
                return false;
            }
            // section 6.7.3 / section 6.7.4: discard when the Auth Key ID does
            // not match the configured key.
            if section.key_id != ka.key_id() {
                mismatch(&mut self.pending_events);
                return false;
            }
            // Anti-replay + digest verification in one call. The
            // detect multiplier is the session's configured value
            // (the RFC bounds the window by *the local* Detect Mult).
            let detect_mult = self.cfg.detect_mult;
            if !ka.verify_inbound(_raw_bytes, section, detect_mult) {
                mismatch(&mut self.pending_events);
                return false;
            }
            return true;
        }
        // Simple Password auth (RFC 5880 section 6.7.2).
        match (&self.cfg.auth_key, &pkt.auth) {
            (None, None) => true,
            (None, Some(_)) => {
                // A set but authentication is not in use.
                mismatch(&mut self.pending_events);
                false
            }
            (Some(_), None) => {
                // A clear but authentication is in use.
                mismatch(&mut self.pending_events);
                false
            }
            (Some(key), Some(section)) => {
                // The password comparison runs in constant time - the
                // same posture the keyed-hash digests hold - so the
                // mismatch timing never narrows the candidate prefix.
                if section.auth_type != AuthType::SimplePassword
                    || section.key_id != key.key_id
                    || !lr_core::util::ct::constant_time_eq(&section.data, &key.data)
                {
                    mismatch(&mut self.pending_events);
                    false
                } else {
                    true
                }
            }
        }
    }

    fn transition(&mut self, to: State) {
        if to == self.state {
            return;
        }
        let from = self.state;
        self.state = to;
        if from == State::Up {
            // Leaving Up cancels any in-flight Poll sequence; the
            // active values re-negotiate with the next transition to
            // Up (section 6.5, section 6.8.3).
            self.poll_active = false;
            self.pending_tx = None;
            self.pending_rx = None;
        }
        self.pending_events.push(BfdSessionEvent::StateChanged {
            from,
            to,
            diag: self.local_diag,
        });
    }

    fn enqueue_packet(&mut self, now: Instant, final_bit: bool) {
        let mut flags = PacketFlags::empty();
        // section 6.8.7: a Final response clears P even during a local Poll
        // sequence.
        if final_bit {
            flags |= PacketFlags::FINAL;
        } else if self.poll_active {
            flags |= PacketFlags::POLL;
        }
        // section 6.6: the Demand (D) bit is only transmitted once both
        // systems perceive the session to be Up - the RFC forbids
        // setting it earlier.
        if self.local_demand_active() {
            flags |= PacketFlags::DEMAND;
        }
        // RFC 5880 section 6.7: the auth section carries one auth type per
        // packet. The keyed-hash auth (section 4.3 / section 4.4) takes
        // precedence over Simple Password (section 4.2) when installed; the
        // encode path produces the auth section with the shared key in the
        // digest field, then `sign_packet` overwrites the key with the computed
        // MD5/SHA1 digest in place.
        #[cfg(feature = "keyed-auth")]
        let keyed = self.keyed_auth.is_some();
        #[cfg(feature = "keyed-auth")]
        let auth = if let Some(ka) = self.keyed_auth.as_ref() {
            flags |= PacketFlags::AUTH;
            Some(ka.auth_section_for_tx())
        } else {
            self.cfg.auth_key.as_ref().map(|k| {
                flags |= PacketFlags::AUTH;
                AuthSection::simple_password(k.data.clone(), k.key_id)
            })
        };
        #[cfg(not(feature = "keyed-auth"))]
        let auth = self.cfg.auth_key.as_ref().map(|k| {
            flags |= PacketFlags::AUTH;
            AuthSection::simple_password(k.data.clone(), k.key_id)
        });
        let p = BfdPacket {
            diag: self.local_diag,
            state: self.state,
            flags,
            detect_mult: self.cfg.detect_mult.max(1),
            my_discriminator: self.my_disc,
            your_discriminator: self.remote_disc,
            desired_min_tx_interval: self.advertised_tx(),
            required_min_rx_interval: self.advertised_rx(),
            required_min_echo_interval: self.cfg.required_min_echo_interval,
            auth,
        };
        self.last_tx_ms = now.0;
        let mut buf = [0u8; 96];
        let mut w = WriteBuf::new(&mut buf);
        if self.codec.encode(&p, &mut w).is_ok() {
            let n = w.position();
            #[cfg(feature = "keyed-auth")]
            if keyed {
                if let Some(ka) = self.keyed_auth.as_mut() {
                    ka.sign_packet(&mut buf[..n]);
                    ka.advance_xmit_seq();
                }
            }
            self.out_buf.extend_from_slice(&buf[..n]);
        }
    }

    /// Arm the periodic transmission timer at the negotiated interval
    /// with per-packet jitter of 0-25% (section 6.8.7). With a local detect
    /// multiplier of 1 the interval is 75-90% of the negotiated value
    /// so the next packet always precedes the peer's detection time.
    /// A reduced interval is honored immediately: the next packet
    /// never waits longer than one new interval past the previous
    /// transmission (section 6.8.3).
    fn arm_tx_timer(&mut self, now: Instant) {
        if !self.tx_allowed() {
            self.timers.cancel(timer_ids::TX);
            self.tx_armed = false;
            return;
        }
        // Replace any pending TX entry (the queue has no
        // re-schedule; a stale entry would double the cadence).
        self.timers.cancel(timer_ids::TX);
        let base_us = self.tx_interval_us() as u64;
        // Deterministic xorshift32 jitter.
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 17;
        self.rng ^= self.rng << 5;
        let span: u64 = if self.cfg.detect_mult <= 1 { 15 } else { 25 };
        // detect_mult == 1: reduce by 10-25% (75-90% of the interval);
        // otherwise reduce by 0-25%.
        let jitter_pct = if self.cfg.detect_mult <= 1 {
            10 + (self.rng as u64 % (span + 1))
        } else {
            self.rng as u64 % (span + 1)
        };
        let interval_us = base_us - base_us * jitter_pct / 100;
        let interval_ms = (interval_us / 1000).max(1);
        let normal = now.0 + interval_ms;
        let deadline = self.last_tx_ms.saturating_add(interval_ms);
        let fire_at = normal.min(deadline.max(now.0));
        self.timers
            .arm(now, timer_ids::TX, TimerSpec::once(fire_at - now.0));
        self.tx_armed = true;
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
