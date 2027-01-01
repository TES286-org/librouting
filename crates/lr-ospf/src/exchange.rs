//! Database Description / LS-Request exchange (RFC 2328 section 7.2, sections
//! 10.3-10.8).
//!
//! The neighbor FSM reaches 2-Way, decides to adjoint (`AdjOk`), and
//! enters ExStart - from there the two routers must synchronize their
//! LSDBs before the adjacency counts as Full:
//!
//! 1. **Master election** (section 10.3): both sides emit an *initial* DBD
//!    (`I|M|MS`, empty, sequence picked by the sender). The router with
//!    the higher router-id becomes master; the slave adopts the
//!    master's sequence number and answers with `I=0, MS=0`.
//! 2. **Exchange**: DBD packets now carry pages of LSA headers. The
//!    master increments the sequence each round, the slave echoes it.
//!    Each side compares received headers against its LSDB and queues
//!    the LSAs it is missing (or that are newer) for the next phase.
//!    When both sides clear their More bits the exchange is done.
//! 3. **Loading**: LS-Request packets ask for the queued LSAs; the
//!    neighbor answers with LS-Updates. When the queue drains, the
//!    adjacency is Full.
//!
//! [`DbExchange`] is the embedder-side driver for one neighbor: it
//! consumes decoded packets plus a read-only LSDB view and produces
//! the packets to transmit. It carries no timers of its own - the
//! embedder's clock drives [`DbExchange::poll`] for retransmissions
//! (RxmtInterval), matching the poll-driven router design.
//!
//! MTU handling follows section 10.6: a DBD advertising an interface MTU
//! larger than ours is dropped. The interface MTU must be the *real*
//! one (BIRD enforces equality), which is why the daemon reads it off
//! the socket.

use crate::lsa::{Lsa, LsaHeader};
use crate::lsdb::{Lsdb, MIN_LS_ARRIVAL_MS};
use lr_core::fsm::{Action, StateMachine};

use crate::neighbor::{NeighborEvent, OspfNeighbor};
use crate::packet::{
    DbDescBody, LsAckBody, LsRequestBody, LsRequestEntry, LsUpdateBody, OspfBody, OspfHeader,
    OspfPacket, OspfPacketType, OspfVersion, OSPF_V3_OPTIONS_DEFAULT,
};

/// DBD flag bits (RFC 2328 section A.3.3): the Imms byte carries I at bit 2,
/// M at bit 1, MS at bit 0.
pub const DD_I: u8 = 0x04; // Initial
pub const DD_M: u8 = 0x02; // More
pub const DD_MS: u8 = 0x01; // Master/Slave

/// Fixed overhead of one LSA header.
const LSA_HEADER_LEN: usize = 20;

/// Fixed overhead of one LS-Request entry (RFC 2328 section A.3.4 /
/// RFC 5340 section A.3.4 - both versions spell it the same 12 bytes:
/// 2 reserved + 2 LS type + 4 Link State ID + 4 Advertising Router).
const LS_REQUEST_ENTRY_LEN: usize = 12;

/// v2 DBD overhead (RFC 2328 section A.3.1, section A.3.3): IPv4(20) + OSPFv2
/// header(24) plus DBD fixed body(8) = 52 bytes. This is the room a DBD packet
/// consumes before any LSA header is appended.
///
/// The value mirrors FRR's `ospf_packet_max` for v2:
/// `ifmtu - sizeof(struct ip) - OSPF_HEADER_SIZE - OSPF_DB_DESC_MIN_SIZE`,
/// with `OSPF_HEADER_SIZE = 24` and `OSPF_DB_DESC_MIN_SIZE = 8` per RFC 2328
/// section A.3.3 (`mtu(2) | options(1) | flags(1) | dd_seq(4)`).
pub const DD_OVERHEAD_V2: usize = 52;

/// v3 DBD overhead (RFC 5340 section A.3.1, section A.3.3): IPv6(40) + OSPFv3
/// header(16) plus DBD fixed body(12) = 68 bytes.
///
/// The DBD body grows from 8 to 12 bytes because RFC 5340 section A.3.3 carries
/// a 24-bit Options word plus two reserved bytes, the OSPF header shrinks
/// from 24 to 16 bytes (no authentication field), and the L3 header grows
/// from 20 (IPv4) to 40 (IPv6). Net: +16 bytes vs v2.
///
/// The value mirrors FRR's `ospf6_packet_max` for v3:
/// `ifmtu - sizeof(struct ip6_hdr)` returns the room for an OSPFv3 packet
/// (header + body); subtracting `OSPF6_HEADER_SIZE` (16) and the v3 DBD
/// fixed body (12) leaves the LSA-header payload room - i.e. the OSPFv3
/// DBD paging constant is `ifmtu - 40 - 16 - 12 = ifmtu - 68`.
pub const DD_OVERHEAD_V3: usize = 68;

/// Retransmit interval for the pending DBD / LS-Request (BIRD/FRR
/// default RxmtInterval).
pub const RXMT_INTERVAL_MS: u64 = 5_000;

/// Exchange phase - mirrors the neighbor FSM states ExStart..Full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Master/slave not yet negotiated.
    ExStart,
    /// Trading LSA headers in DBD pages.
    Exchange,
    /// Requesting the LSAs discovered during Exchange.
    Loading,
    /// Fully adjacent.
    Full,
}

impl Phase {
    pub fn name(self) -> &'static str {
        match self {
            Self::ExStart => "ExStart",
            Self::Exchange => "Exchange",
            Self::Loading => "Loading",
            Self::Full => "Full",
        }
    }
}

/// One exchange step's output: packets to transmit plus the LSAs that
/// arrived (the caller installs them into the LSDB and floods).
///
/// `#[non_exhaustive]` allows new fields (e.g. `actions`) to land on
/// `main` between releases without forcing every literal
/// `ExchangeStep { ... }` site to add the new field at every minor.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct ExchangeStep {
    /// Complete packets ready for the wire.
    pub outbound: Vec<OspfPacket>,
    /// LSAs received in an LS-Update (caller: install + flood).
    pub lsas: Vec<Lsa>,
    /// LSAs this step transmits as reliable floods - not LS-Request
    /// replies, which RFC 2328 section 10.7 keeps off the retransmission list.
    /// The caller MUST record every entry on the neighbor's Link state
    /// retransmission list (section 13.3 step 1(d): the LSA stays there until
    /// an LS-Acknowledgment clears it or the retransmission timer fires
    /// at `RxmtInterval`, section 13.6); the matching packets are in
    /// `outbound`. Today this is the Exchange-phase newer-instance
    /// answer of [`DbExchange::on_db_desc`]: a neighbor's Database
    /// Description page that lists an older instance is answered with
    /// our copy as a direct LS-Update, and without the retransmission
    /// list a single dropped packet left the two LSDBs out of sync
    /// until the 30-minute refresh ladder healed it.
    pub flooded: Vec<Lsa>,
    /// True on the transition into Full.
    pub newly_full: bool,
    /// Neighbor-FSM actions produced while processing this step (RFC 2328
    /// section 10.1 - the FSM emits `Action::EmitEvent(Event::PeerStateChange
    /// { .. })` on every transition, plus `Action::EmitEvent(Event::Log
    /// (..))` on restart / mismatch paths). The caller drains them into
    /// its own event queue so OSPF neighbor state transitions are
    /// observable to the embedder (the daemon's
    /// `RouterEvent::PeerStateChange` channel) - matching the BGP
    /// peer-state surface.
    pub actions: Vec<Action>,
}

/// The DBD/LSR exchange driver for one neighbor (RFC 2328 sections 10.3-10.8).
pub struct DbExchange {
    router_id: u32,
    area_id: u32,
    iface_mtu: u16,
    phase: Phase,
    /// Set at negotiation: true when we won the router-id comparison.
    master_role: bool,
    /// Master side: our current sequence. Slave side: the master's
    /// sequence we must echo.
    seq: u32,
    /// Whether the initial DBD has been sent for this negotiation
    /// round (restarts on sequence mismatch reset it).
    started: bool,
    /// Paging cursor over our LSDB headers.
    our_cursor: usize,
    /// True while we still have headers to send.
    our_more: bool,
    /// True while the peer signaled More on its last DBD.
    their_more: bool,
    /// LSAs to request in Loading (section 10.7 request list).
    lsr_queue: Vec<LsRequestEntry>,
    /// The page of LS-Request entries currently in flight - the last
    /// page `take_ls_request` (or the satisfaction-driven next-page arm
    /// in `on_ls_update`) sent. `on_ls_update` compares it against the
    /// queue to recognise a fully answered page and sends the next one
    /// immediately (the FRR `ospf_check_nbr_loading` / BIRD
    /// `lsrqi == SHEAD` rule); the retransmit path itself never replays
    /// it - it rebuilds from the live queue head, which has already
    /// dropped every answered entry.
    last_lsr: Option<LsRequestBody>,
    /// Last DBD sent, as (flags, sequence, headers) - the master
    /// retransmits until the slave echoes the sequence; the slave
    /// retransmits on duplicate master DBDs.
    last_dd: Option<(u8, u32, Vec<LsaHeader>)>,
    /// Last DBD received, as (I/M/MS flags, options, sequence).
    /// RFC 2328 section 10.6: the accepted packet's initialize(I), more (M)
    /// and master(MS) bits, Options field and DD sequence number are
    /// saved as the "last received Database Description packet"; a
    /// later packet identical in all of them is a **duplicate** -
    /// the master discards it, the slave repeats its last sent DBD
    /// (section 10.8). Matching against the last *received* packet, not our
    /// own transmission, is what makes the master's retransmitted
    /// page (MS bit set) a duplicate on the slave side and the
    /// slave's re-echo (MS bit clear) a duplicate on the master side.
    last_dd_rx: Option<(u8, u32, u32)>,
    last_dd_sent_ms: u64,
    last_lsr_sent_ms: u64,
    /// Protocol version the session speaks - v3 packets carry the
    /// 16-byte header (RFC 5340 section A.3.1) and 24-bit options.
    version: OspfVersion,
    /// The Options word DD packets advertise (v2: E|O; v3: V6|R|E).
    /// The E-bit follows the area's `ExternalRoutingCapability`
    /// (RFC 2328 section 10.8: set if and only if the attached area is not
    /// a stub area) - a caller that knows the area type overrides
    /// it via [`Self::with_options`].
    options: u32,
    /// Per-neighbor retransmit interval (RFC 2328 Appendix B
    /// `RxmtInterval`; BIRD `rxmtint` / FRR `retransmit-interval`).
    /// Defaults to [`RXMT_INTERVAL_MS`] (5 s, matching BIRD/FRR).
    /// The poll loop uses this field rather than the constant so a
    /// daemon that exposes a per-interface `rxmt_interval` knob can
    /// drive the wait without touching the codec.
    rxmt_interval_ms: u64,
    /// DBD/LSU paging overhead for the active version - v2 callers see
    /// [`DD_OVERHEAD_V2`] (52 bytes; IPv4 + OSPFv2 + DBD body), v3
    /// callers see [`DD_OVERHEAD_V3`] (68 bytes; IPv6 + OSPFv3 + DBD
    /// body). Cached at construction so the paging hot loop reads one
    /// field instead of branching on `version` per page. RFC 5340 section A.1
    /// forbids IPv6 fragmentation for OSPFv3, so an over-sized DBD is
    /// silently dropped on the wire - using the correct per-version
    /// overhead is what keeps the paging arithmetic inside the MTU.
    dd_overhead: usize,
    /// The OSPFv3 Instance ID this session's packets carry in the
    /// header slot RFC 5340 section A.3.1 names "Instance ID" (byte 14).
    /// The default 0 matches every interface that never configured an
    /// instance (RFC 5340 section 4.2.2: "Every interface is assigned an
    /// Instance ID. This should default to 0"). v2 leaves 0 in the
    /// slot - under v2 the same two bytes are the AuType field the
    /// authentication layer owns.
    instance_id: u8,
}

impl DbExchange {
    /// Create the driver. `iface_mtu` is clamped to at least
    /// [`DD_OVERHEAD_V2`] so the DBD/LSU paging arithmetic
    /// (`iface_mtu - DD_OVERHEAD_V2`) can never underflow for tiny MTUs.
    /// Equivalent to
    /// [`DbExchange::with_version`]`(rid, area, mtu, OspfVersion::V2)`.
    pub fn new(router_id: u32, area_id: u32, iface_mtu: u16) -> Self {
        Self::with_version(router_id, area_id, iface_mtu, OspfVersion::V2)
    }

    /// Create the driver for a specific protocol version. The v3 driver
    /// emits 16-byte-header packets and advertises the RFC 5340 section A.2
    /// V6|R|E option set; the v2 driver keeps the E|O (RFC 5250 section 3)
    /// set.
    ///
    /// The interface MTU clamp is version-aware: v2 clamps to
    /// [`DD_OVERHEAD_V2`] (52 bytes), v3 to [`DD_OVERHEAD_V3`] (68
    /// bytes). RFC 5340 section A.1 forbids IPv6 fragmentation for OSPFv3
    /// packets, so the v3 paging arithmetic must subtract the larger
    /// v3 overhead (IPv6 40 + OSPFv3 header 16 + DBD body 12 = 68)
    /// rather than the v2 one - a v3 driver that subtracted only 52
    /// bytes per page would emit DBDs that exceed the IPv6 MTU and get
    /// silently dropped on the wire.
    pub fn with_version(
        router_id: u32,
        area_id: u32,
        iface_mtu: u16,
        version: OspfVersion,
    ) -> Self {
        let dd_overhead = match version {
            OspfVersion::V2 => DD_OVERHEAD_V2,
            OspfVersion::V3 => DD_OVERHEAD_V3,
        };
        let iface_mtu = iface_mtu.max(dd_overhead as u16);
        Self {
            router_id,
            area_id,
            iface_mtu,
            phase: Phase::ExStart,
            master_role: false,
            seq: 0,
            started: false,
            our_cursor: 0,
            our_more: true,
            their_more: true,
            lsr_queue: Vec::new(),
            last_lsr: None,
            last_dd: None,
            last_dd_rx: None,
            last_dd_sent_ms: 0,
            last_lsr_sent_ms: 0,
            version,
            options: if version == OspfVersion::V3 {
                // RFC 5340 section A.2: V6 (0x01) | E (0x02) | R (0x10).
                OSPF_V3_OPTIONS_DEFAULT
            } else {
                0x02 | u32::from(crate::lsa::grace::OPTIONS_O_BIT)
            },
            rxmt_interval_ms: RXMT_INTERVAL_MS,
            dd_overhead,
            instance_id: 0,
        }
    }

    /// Override the OSPFv3 Instance ID carried in the header's byte 14
    /// (RFC 5340 section A.3.1). Only meaningful for a v3 driver; a v2 driver
    /// ignores the value (the slot is the authentication AuType under
    /// v2 and is written by the auth layer instead). A daemon that
    /// exposes a per-interface `instance_id` knob (FRR
    /// `ipv6 ospf6 instance-id`, BIRD `instance id`) calls this after
    /// construction so every packet the session emits - DD, LS-Request,
    /// LS-Update, LS-Ack - carries the operator's instance.
    pub fn with_instance_id(mut self, instance_id: u8) -> Self {
        if self.version == OspfVersion::V3 {
            self.instance_id = instance_id;
        }
        self
    }

    /// The OSPFv3 Instance ID this session's packets carry (0 for a
    /// v2 driver). The flooding path reads this when it rebuilds a
    /// per-session LS-Update outside this driver.
    pub fn instance_id(&self) -> u8 {
        self.instance_id
    }

    /// Override the per-neighbor retransmit interval (RFC 2328 Appendix
    /// B `RxmtInterval`). The default is [`RXMT_INTERVAL_MS`] (5 s);
    /// a daemon that exposes a per-interface `rxmt_interval` knob
    /// (BIRD `rxmtint`, FRR `retransmit-interval`) should call this
    /// after construction so the poll loop's wait uses the operator
    /// value. Values of 0 are clamped to 1 ms so the poll loop never
    /// busy-spins on a 0 ms `saturating_sub` floor.
    pub fn with_rxmt_interval(mut self, ms: u64) -> Self {
        self.rxmt_interval_ms = ms.max(1);
        self
    }

    /// Override the Options word DD packets advertise. The default
    /// carries the E-bit (v2 `E|O`, v3 `V6|E|R`); RFC 2328 section 10.8
    /// ties the DD E-bit to the attached area's
    /// `ExternalRoutingCapability` - "The E-bit should be set if and
    /// only if the attached network belongs to a non-stub area" -
    /// so a session in a stub area passes the E-bit-clear form
    /// (BIRD derives its DD Options from `oa->options` the same
    /// way, `dbdes.c`). An N-bit an NSSA Hello carries never rides
    /// a DD packet (the Hello-only role RFC 3101 section 2.1 gives it).
    pub fn with_options(mut self, options: u32) -> Self {
        self.options = options;
        self
    }

    /// Current retransmit interval in milliseconds.
    pub fn rxmt_interval_ms(&self) -> u64 {
        self.rxmt_interval_ms
    }

    /// The Options word DD packets advertise (the value the last
    /// [`Self::with_options`] call installed, or the construction
    /// default). A rebuild that wants to keep the negotiated
    /// options - the AdjOK demotion path in `lr-router` - reads
    /// this before constructing the replacement.
    pub fn options(&self) -> u32 {
        self.options
    }

    /// Current phase.
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// True once the adjacency reached Full.
    pub fn is_full(&self) -> bool {
        self.phase == Phase::Full
    }

    /// True once the initial DBD was sent for this round (restarted
    /// by a sequence mismatch).
    pub fn started(&self) -> bool {
        self.started
    }

    /// Reset for a fresh negotiation round (ExStart re-entry - section 10.9
    /// sequence-mismatch handling).
    pub fn restart(&mut self, seq: u32) {
        self.phase = Phase::ExStart;
        self.master_role = false;
        self.seq = seq;
        self.started = false;
        self.our_cursor = 0;
        self.our_more = true;
        self.their_more = true;
        self.lsr_queue.clear();
        self.last_lsr = None;
        self.last_dd = None;
        self.last_dd_rx = None;
    }

    /// Abandon the exchange after the adjacency demoted below ExStart
    /// (RFC 2328 section 10.2 `1-WayReceived` - the neighbour FSM dropped to
    /// Init). Clears the database summary cursor and the link state
    /// request queue, and drops the `started` flag so a later
    /// 2-Way -> ExStart transition emits a fresh initial DBD (section 10.3)
    /// rather than resuming the abandoned exchange. The duplicate
    /// DBD echo state goes too - a fresh negotiation re-learns it
    /// (section 10.6). Unlike [`DbExchange::restart`]` no sequence seed is
    /// taken: the neighbour FSM is below ExStart, so nothing echoes
    /// until a new negotiation picks its own sequence (section 10.3).
    pub fn abandon(&mut self) {
        self.phase = Phase::ExStart;
        self.master_role = false;
        self.started = false;
        self.our_cursor = 0;
        self.our_more = true;
        self.their_more = true;
        self.lsr_queue.clear();
        self.last_lsr = None;
        self.last_dd = None;
        self.last_dd_rx = None;
    }

    /// The initial DBD: I|M|MS set, empty, sequence chosen by us
    /// (section 10.3). Idempotent per negotiation round.
    pub fn initial_db_desc(&mut self, seq: u32, now_ms: u64) -> OspfPacket {
        if !self.started {
            self.seq = seq;
            self.started = true;
        }
        let pkt = self.db_desc_packet(DD_I | DD_M | DD_MS, self.seq, Vec::new());
        self.last_dd = Some((DD_I | DD_M | DD_MS, self.seq, Vec::new()));
        self.last_dd_sent_ms = now_ms;
        pkt
    }

    /// Process one received DBD (section 10.6). `peer_rid` is the sender's
    /// router-id (from the OSPF header); `lsdb` is our area database
    /// for header comparison. Steps the neighbor FSM on the
    /// negotiation transitions.
    ///
    /// Duplicate handling follows section 10.6 exactly: a packet identical
    /// to the last one received from the peer (I/M/MS bits, Options,
    /// DD sequence) is a duplicate - the master discards it, the
    /// slave repeats the last DBD it had sent (section 10.8). The check runs
    /// in Exchange, Loading and Full, and runs *before* the
    /// MS-bit/sequence checks, so one lost echo (the peer's
    /// retransmission crossing our next expected sequence number)
    /// re-syncs the exchange instead of restarting it from ExStart.
    pub fn on_db_desc(
        &mut self,
        d: &DbDescBody,
        peer_rid: u32,
        lsdb: &Lsdb,
        neighbor: &mut OspfNeighbor,
        now_ms: u64,
    ) -> ExchangeStep {
        let mut step = ExchangeStep::default();
        // section 10.6: the MTU in a received DBD must not exceed ours (BIRD
        // enforces equality; we accept anything not larger).
        if d.mtu > self.iface_mtu {
            return step;
        }
        let is_initial = d.flags & (DD_I | DD_M | DD_MS) == (DD_I | DD_M | DD_MS);
        match self.phase {
            Phase::ExStart => {
                if is_initial && d.lsa_headers.is_empty() && peer_rid > self.router_id {
                    // We are the slave (section 10.3): adopt the master's
                    // sequence and answer with our first data DBD.
                    // Negotiation counts as "started" - a Hello driving
                    // the FSM to ExStart later must not emit a stale
                    // initial DBD into an established conversation.
                    self.started = true;
                    self.master_role = false;
                    self.seq = d.dd_seq;
                    self.note_dd_rx(d);
                    self.phase = Phase::Exchange;
                    step.actions
                        .extend(neighbor.step(NeighborEvent::NegotiationDone));
                    let (headers, more) = self.next_our_chunk(lsdb);
                    let flags = DD_M * u8::from(more);
                    let pkt = self.db_desc_packet(flags, self.seq, headers.clone());
                    self.remember_dd(flags, self.seq, headers, now_ms);
                    step.outbound.push(pkt);
                } else if !is_initial
                    && d.flags & DD_I == 0
                    && d.flags & DD_MS == 0
                    && peer_rid < self.router_id
                    && d.dd_seq == self.seq
                {
                    // We are the master: the slave echoed our initial
                    // sequence. Process its headers, bump the sequence
                    // and send our first data DBD.
                    self.started = true;
                    self.master_role = true;
                    self.note_dd_rx(d);
                    self.phase = Phase::Exchange;
                    step.actions
                        .extend(neighbor.step(NeighborEvent::NegotiationDone));
                    self.process_their_headers(&d.lsa_headers, lsdb, &mut step, now_ms);
                    self.seq = self.seq.wrapping_add(1);
                    self.send_master_db_desc(lsdb, &mut step, now_ms);
                }
                // Anything else in ExStart is the peer's initial from a
                // lower id (ignored - we wait for its echo) or noise.
            }
            Phase::Exchange => {
                // section 10.6: duplicates are handled before the MS/I/options/
                // sequence checks - the master discards them, the
                // slave repeats its last sent DBD (section 10.8).
                if self.is_duplicate_dd(d) {
                    self.repeat_last_dd(&mut step, now_ms);
                    return step;
                }
                let imms_ok = d.flags & DD_MS == if self.is_master() { 0 } else { DD_MS };
                if d.flags & DD_I != 0 || !imms_ok {
                    // Restart the adjacency (section 10.9): I-bit or MS-bit
                    // mismatch is a sequence-number-mismatch event.
                    self.sequence_mismatch(neighbor, now_ms, &mut step);
                    return step;
                }
                // section 10.6: the neighbor's Options field must stay constant
                // across the exchange - a change means its optional
                // capabilities changed, and section 10.8 requires the
                // Database Exchange to restart from ExStart.
                if let Some((_, rx_options, _)) = self.last_dd_rx {
                    if d.options != rx_options {
                        self.sequence_mismatch(neighbor, now_ms, &mut step);
                        return step;
                    }
                }
                if self.is_master() {
                    // The slave's echo must carry our sequence.
                    if d.dd_seq != self.seq {
                        self.sequence_mismatch(neighbor, now_ms, &mut step);
                        return step;
                    }
                    self.note_dd_rx(d);
                    self.their_more = d.flags & DD_M != 0;
                    self.process_their_headers(&d.lsa_headers, lsdb, &mut step, now_ms);
                    if !self.our_more && !self.their_more {
                        self.finish_exchange(neighbor, &mut step, now_ms);
                        return step;
                    }
                    self.seq = self.seq.wrapping_add(1);
                    self.send_master_db_desc(lsdb, &mut step, now_ms);
                } else {
                    // Slave: the master's packet must advance the
                    // sequence by exactly one.
                    if d.dd_seq != self.seq.wrapping_add(1) {
                        self.sequence_mismatch(neighbor, now_ms, &mut step);
                        return step;
                    }
                    self.note_dd_rx(d);
                    self.seq = d.dd_seq;
                    self.their_more = d.flags & DD_M != 0;
                    self.process_their_headers(&d.lsa_headers, lsdb, &mut step, now_ms);
                    let (headers, more) = self.next_our_chunk(lsdb);
                    let flags = DD_M * u8::from(more);
                    let pkt = self.db_desc_packet(flags, self.seq, headers.clone());
                    self.remember_dd(flags, self.seq, headers, now_ms);
                    step.outbound.push(pkt);
                    if !more && !self.their_more {
                        self.finish_exchange(neighbor, &mut step, now_ms);
                    }
                }
            }
            Phase::Loading | Phase::Full => {
                // section 10.6: the only DBD legal here is a duplicate of the
                // last received one (I/M/MS bits, Options and sequence
                // - matched against the last packet *received*, not
                // our own last transmission). The master discards
                // duplicates; the slave repeats its last sent DBD
                // (section 10.8). Anything else is a SeqNumberMismatch.
                if self.is_duplicate_dd(d) {
                    self.repeat_last_dd(&mut step, now_ms);
                    return step;
                }
                self.sequence_mismatch(neighbor, now_ms, &mut step);
            }
        }
        step
    }

    /// Process one received LS-Request (section 10.7): answer with an LSU
    /// carrying the requested LSAs. Unknown LSAs are a BadLsa event
    /// (the adjacency restarts).
    pub fn on_ls_request(
        &mut self,
        body: &LsRequestBody,
        lsdb: &Lsdb,
        neighbor: &mut OspfNeighbor,
        now_ms: u64,
    ) -> ExchangeStep {
        let mut step = ExchangeStep::default();
        if self.phase == Phase::ExStart {
            return step; // section 10.7: ignore below Exchange
        }
        let mut lsas: Vec<Lsa> = Vec::new();
        for entry in &body.entries {
            let key = crate::lsa::LsaKey {
                ls_type: entry.ls_type,
                link_state_id: entry.ls_id,
                advertising_router: entry.adv_router,
            };
            match lsdb.get(&key) {
                Some(entry) => lsas.push(entry.lsa.clone()),
                None => {
                    // section 10.7: an LSA we cannot supply restarts the
                    // adjacency.
                    self.sequence_mismatch(neighbor, now_ms, &mut step);
                    return step;
                }
            }
        }
        // Page the answer: one LSU per MTU-sized batch. The MTU is
        // clamped at construction, so this cannot underflow. The
        // paging uses the version-aware `dd_overhead` (v2: 52, v3:
        // 68) which is the DBD overhead; for LSU the true overhead is
        // slightly smaller (the LSU body's 4-byte `lsa_count` field
        // vs the DBD body's 8/12 bytes), so subtracting the DBD
        // overhead is conservative - it under-fills the LSU by 4 (v2)
        // or 8 (v3) bytes per page, never over-fills. This keeps the
        // arithmetic in lockstep with the DBD paging and avoids a
        // second per-version constant for the LSU.
        let max_bytes = self.iface_mtu as usize - self.dd_overhead;
        let mut batch: Vec<Lsa> = Vec::new();
        let mut batch_bytes = 0usize;
        for lsa in lsas {
            let len = lsa.header.length as usize;
            if !batch.is_empty() && batch_bytes + len > max_bytes {
                step.outbound
                    .push(self.ls_update_packet(std::mem::take(&mut batch)));
                batch_bytes = 0;
            }
            batch_bytes += len;
            batch.push(lsa);
        }
        if !batch.is_empty() {
            step.outbound.push(self.ls_update_packet(batch));
        }
        step
    }

    /// Process one received LS-Update: the LSAs go to the caller for
    /// LSDB install/flooding, the request queue drops satisfied
    /// entries, and a direct LSAck acknowledges the receipt (section 13.7 -
    /// always acking is valid and keeps retransmitters quiet). The ack
    /// is paged to the interface MTU like every other packet: a batch
    /// larger than one page (an oversized or fed-through LSU) leaves
    /// as several acks, never one that RFC 5340 section A.1 would drop whole
    /// on the v3 wire.
    ///
    /// section 13 step (1) runs first: an LSA whose Fletcher checksum does
    /// not verify is discarded before anything else - it is not
    /// acked, it does not satisfy the request queue, and the caller
    /// never sees it. Discarding without acking is the RFC's own
    /// shape (a corrupted instance cannot be acknowledged, so the
    /// sender's retransmit ladder runs and eventually resets the
    /// adjacency); each drop surfaces as a `Log` action so the
    /// embedder can count it.
    ///
    /// section 13 step (5)(a) runs next, against the LSDB the caller
    /// passes: a *more recent* instance whose database copy was
    /// installed less than [`MIN_LS_ARRIVAL_MS`] ago is discarded
    /// without acknowledgment - the sender's retransmit ladder
    /// re-delivers it after `RxmtInterval`, by which time the
    /// throttle window has passed, so the instance eventually
    /// installs instead of racing a flapping originator through
    /// SPF and re-flood on every arrival (the DoS-resilience the
    /// constant exists for; BIRD applies the same gate to the
    /// self-originated takeback path, FRR exempts only a stored
    /// self-originated initial-sequence instance for quick
    /// resynchronization - a copy lr cannot hold, its LSDBs start
    /// empty at boot, so the uniform gate is the BIRD shape). A
    /// first instance (no stored copy) and a duplicate or older
    /// instance never touch the throttle.
    pub fn on_ls_update(
        &mut self,
        lsas: &[Lsa],
        lsdb: &Lsdb,
        neighbor: &mut OspfNeighbor,
        now_ms: u64,
    ) -> ExchangeStep {
        let mut step = ExchangeStep::default();
        let mut valid = Vec::with_capacity(lsas.len());
        for lsa in lsas {
            if !lsa.checksum_ok() {
                step.actions
                    .push(Action::EmitEvent(lr_core::event::Event::Log(format!(
                        "OSPF LSA type {} id {:#010x} adv {:#010x} seq {:#010x} discarded: \
                         LS checksum invalid (RFC 2328 section 13(1))",
                        lsa.header.ls_type,
                        lsa.header.link_state_id,
                        lsa.header.advertising_router,
                        lsa.header.ls_sequence_number
                    ))));
                continue;
            }
            valid.push(lsa.clone());
        }
        // section 13 step (5)(a), in the order the RFC places it: the
        // throttle only reaches an instance that *is* more recent
        // than the stored copy, so the section 13.1 comparison runs
        // with the stored instance's age as of now (the age it has
        // attained locally, not the age its header carried at
        // install).
        let mut accepted = Vec::with_capacity(valid.len());
        for lsa in valid {
            if let Some(entry) = lsdb.get(&lsa.key()) {
                let stored_age = crate::lsdb::effective_age_secs(entry, now_ms);
                let more_recent =
                    crate::lsdb::compare_lsa_instances(&lsa.header, &entry.lsa.header, stored_age)
                        == std::cmp::Ordering::Greater;
                if more_recent && now_ms.saturating_sub(entry.installed_ms) < MIN_LS_ARRIVAL_MS {
                    step.actions
                        .push(Action::EmitEvent(lr_core::event::Event::Log(format!(
                            "OSPF LSA type {} id {:#010x} adv {:#010x} seq {:#010x} discarded: \
                             more recent than the installed copy within MinLSArrival \
                             (RFC 2328 section 13(5)(a))",
                            lsa.header.ls_type,
                            lsa.header.link_state_id,
                            lsa.header.advertising_router,
                            lsa.header.ls_sequence_number
                        ))));
                    continue;
                }
            }
            accepted.push(lsa);
        }
        let valid = accepted;
        let lsas = &valid;
        if self.phase == Phase::ExStart {
            // Not yet exchanging: still ack (harmless) and hand the
            // LSAs over - early flooding data is legal to process.
            self.push_paged_acks(lsas.iter().map(|l| l.header).collect(), &mut step);
            step.lsas = valid;
            return step;
        }
        let mut satisfied = false;
        for lsa in lsas {
            let before = self.lsr_queue.len();
            self.lsr_queue.retain(|e| {
                !(e.ls_type == lsa.header.ls_type
                    && e.ls_id == lsa.header.link_state_id
                    && e.adv_router == lsa.header.advertising_router)
            });
            satisfied |= self.lsr_queue.len() != before;
        }
        self.push_paged_acks(lsas.iter().map(|l| l.header).collect(), &mut step);
        if satisfied && self.lsr_queue.is_empty() && self.phase == Phase::Loading {
            self.phase = Phase::Full;
            step.actions
                .extend(neighbor.step(NeighborEvent::ExchangeDone)); // Loading -> Full
            step.newly_full = true;
        } else if self.phase == Phase::Loading
            && !self.lsr_queue.is_empty()
            && self
                .last_lsr
                .as_ref()
                .is_some_and(|sent| !sent.entries.iter().any(|e| self.queue_still_requests(e)))
        {
            // RFC 2328 section 10.9: "When the neighbor responds to these
            // requests with the proper Link State Update packet(s),
            // the Link state request list is truncated and a new Link
            // State Request packet is sent." The page in flight is
            // fully answered and the queue still has entries, so that
            // new packet goes out now - a large LSDB then pages at
            // LSU-answer speed rather than one page per retransmit
            // (FRR's `ospf_check_nbr_loading` zero-delay event and
            // BIRD's `lsrqi == SHEAD` re-send are the same rule). The
            // retransmit timer keeps its earlier stamp: a poll that
            // fires early re-sends the head page once, which section 10.9's
            // "at most one Link State Request packet outstanding"
            // still permits.
            let body = self.lsr_body_from_queue();
            self.last_lsr = Some(body.clone());
            step.outbound.push(self.ls_request_packet(body));
        }
        step.lsas = valid;
        step
    }

    /// Periodic retransmission (RxmtInterval): the master repeats its
    /// pending DBD, both sides repeat a pending LS-Request until the
    /// answer arrives. The wait uses [`self.rxmt_interval_ms`] so a
    /// per-neighbor override (BIRD `rxmtint` / FRR
    /// `retransmit-interval`) takes effect without touching the
    /// codec; the default is [`RXMT_INTERVAL_MS`] (5 s).
    pub fn poll(&mut self, now_ms: u64) -> Vec<OspfPacket> {
        let mut out = Vec::new();
        if now_ms.saturating_sub(self.last_dd_sent_ms) >= self.rxmt_interval_ms {
            if let Some((flags, seq, headers)) = &self.last_dd {
                // Master DBDs repeat until the slave echoes the
                // sequence; slave DBDs repeat on duplicate master
                // packets (sent from on_db_desc) but a stuck master
                // benefits from the slave repeating too (BIRD accepts
                // duplicates in Exchange/Loading).
                //
                // ExStart retransmits the initial DBD (I|M|MS): RFC 2328
                // section 10.3/section 10.8 have the master repeat Database
                // Descriptions at RxmtInterval until the sequence
                // numbers are agreed, and BIRD's `dbdes_timer_hook`
                // (proto/ospf/neighbor.c) resends in NEIGHBOR_EXSTART
                // for both roles. Without the retry, one lost initial
                // DBD - or one dropped by a peer whose section 10.4 DR/BDR
                // gate had not opened yet - deadlocks the adjacency:
                // both sides wait in ExStart for the other's initial
                // while Hellos keep the neighbor alive, and the session
                // never reaches Full.
                if self.phase == Phase::ExStart || self.phase == Phase::Exchange {
                    let pkt = self.db_desc_packet(*flags, *seq, headers.clone());
                    out.push(pkt);
                    self.last_dd_sent_ms = now_ms;
                }
            }
        }
        if self.phase == Phase::Loading
            && !self.lsr_queue.is_empty()
            && now_ms.saturating_sub(self.last_lsr_sent_ms) >= self.rxmt_interval_ms
        {
            // RFC 2328 section 10.9: "LSAs on the Link state request list
            // that have been requested, but not yet received, are
            // packaged into Link State Request packets for
            // retransmission at intervals of RxmtInterval." Rebuild
            // from the live queue head rather than replaying a
            // remembered packet: entries an LS-Update already
            // satisfied have left the queue, so the retransmission
            // asks for exactly the still-outstanding head page -
            // what FRR's `ospf_make_ls_req` / BIRD's
            // `ospf_send_lsreq` build.
            let body = self.lsr_body_from_queue();
            self.last_lsr_sent_ms = now_ms;
            out.push(self.ls_request_packet(body));
        }
        out
    }

    /// Build the LS-Request packet for the current queue head
    /// (Loading). The packet carries at most one MTU-bounded page of
    /// the queue - a larger LSR is silently dropped whole on the v3
    /// wire (RFC 5340 section A.1 forbids IPv6 fragmentation) and breaks the
    /// 16-bit packet length on v2 past 65535 bytes, so the queue
    /// drains page by page: this sends the head page, the answers'
    /// LS-Updates shrink the queue (`on_ls_update` sends the next
    /// page the moment the in-flight one is fully answered), and the
    /// poll loop retransmits the head at RxmtInterval until then.
    pub fn take_ls_request(&mut self, now_ms: u64) -> Option<OspfPacket> {
        if self.lsr_queue.is_empty() {
            return None;
        }
        let body = self.lsr_body_from_queue();
        self.last_lsr = Some(body.clone());
        self.last_lsr_sent_ms = now_ms;
        Some(self.ls_request_packet(body))
    }

    /// True while LSAs are still queued for the Loading phase.
    pub fn pending_requests(&self) -> usize {
        self.lsr_queue.len()
    }

    // ----- internals -----

    /// The negotiated role (valid from Exchange onward).
    fn is_master(&self) -> bool {
        self.master_role
    }

    /// RFC 2328 section 10.6 duplicate rule: two consecutive DBDs received
    /// from the neighbor with identical I/M/MS bits, Options field
    /// and DD sequence number make the second a duplicate. The first
    /// of the pair must have been *accepted* - a packet the driver
    /// dropped (MTU, ExStart noise) never became the reference.
    fn is_duplicate_dd(&self, d: &DbDescBody) -> bool {
        match self.last_dd_rx {
            Some((flags, options, seq)) => {
                d.flags == flags && d.options == options && d.dd_seq == seq
            }
            None => false,
        }
    }

    /// section 10.6/section 10.8 duplicate response: the master discards the
    /// duplicate; the slave repeats the last DBD it had sent. The
    /// repetition resets `last_dd_sent_ms` so the poll loop's own
    /// RxmtInterval retransmission is measured from this send.
    fn repeat_last_dd(&mut self, step: &mut ExchangeStep, now_ms: u64) {
        if self.is_master() {
            return;
        }
        if let Some((flags, seq, headers)) = self.last_dd.clone() {
            step.outbound.push(self.db_desc_packet(flags, seq, headers));
            self.last_dd_sent_ms = now_ms;
        }
    }

    /// Record the section 10.6 "last received Database Description packet"
    /// fields: I/M/MS bits, Options, DD sequence number.
    fn note_dd_rx(&mut self, d: &DbDescBody) {
        self.last_dd_rx = Some((d.flags, d.options, d.dd_seq));
    }

    fn process_their_headers(
        &mut self,
        headers: &[LsaHeader],
        lsdb: &Lsdb,
        step: &mut ExchangeStep,
        now_ms: u64,
    ) {
        for h in headers {
            let key = crate::lsa::LsaKey {
                ls_type: h.ls_type,
                link_state_id: h.link_state_id,
                advertising_router: h.advertising_router,
            };
            let have = lsdb.get(&key);
            let relation = have.as_ref().map(|ours| {
                // section 13.1: the Database Exchange comparison uses the
                // same full rule as the receive-install path - the
                // stored instance compares at its age NOW, aged
                // locally since install, not at the age its header
                // carried at install time.
                crate::lsdb::compare_lsa_instances(
                    h,
                    &ours.lsa.header,
                    crate::lsdb::effective_age_secs(ours, now_ms),
                )
            });
            // section 10.5: request when we have no copy or ours is older
            // (the listed instance is the more recent one).
            let need = relation.is_none() || relation == Some(std::cmp::Ordering::Greater);
            if need {
                let entry = LsRequestEntry {
                    ls_type: h.ls_type,
                    ls_id: h.link_state_id,
                    adv_router: h.advertising_router,
                };
                if !self.lsr_queue.contains(&entry) {
                    self.lsr_queue.push(entry);
                }
            } else if let Some(ours) = have {
                // We have an equal or newer instance: flood our copy
                // back when strictly newer so the neighbor converges;
                // an equal instance needs nothing. The LSA joins
                // `flooded` so the caller records it on this neighbor's
                // Link state retransmission list (section 13.3 step 1(d)) - a
                // fire-and-forget send healed only through the 30-minute
                // refresh ladder when the packet was dropped.
                if relation == Some(std::cmp::Ordering::Less) {
                    let lsa = ours.lsa.clone();
                    step.outbound.push(self.ls_update_packet(vec![lsa.clone()]));
                    step.flooded.push(lsa);
                }
            }
        }
    }

    /// The next page of our LSA headers (`our_cursor` walks the LSDB).
    fn next_our_chunk(&mut self, lsdb: &Lsdb) -> (Vec<LsaHeader>, bool) {
        // Saturating so a degenerate MTU can never underflow (the MTU is
        // also clamped at construction). The overhead is version-aware
        // (v2: 52, v3: 68), cached in `self.dd_overhead` at construction.
        let per_page =
            ((self.iface_mtu as usize).saturating_sub(self.dd_overhead) / LSA_HEADER_LEN).max(1);
        let mut headers = Vec::with_capacity(per_page);
        let mut iter = lsdb.headers().into_iter().skip(self.our_cursor);
        for h in iter.by_ref().take(per_page) {
            headers.push(h);
        }
        let consumed = headers.len();
        self.our_cursor += consumed;
        self.our_more = self.our_cursor < lsdb.len();
        (headers, self.our_more)
    }

    fn finish_exchange(
        &mut self,
        neighbor: &mut OspfNeighbor,
        step: &mut ExchangeStep,
        now_ms: u64,
    ) {
        step.actions
            .extend(neighbor.step(NeighborEvent::ExchangeDone)); // Exchange -> Loading
        if self.lsr_queue.is_empty() {
            self.phase = Phase::Full;
            step.actions
                .extend(neighbor.step(NeighborEvent::ExchangeDone)); // Loading -> Full
            step.newly_full = true;
        } else {
            self.phase = Phase::Loading;
            if let Some(pkt) = self.take_ls_request(now_ms) {
                step.outbound.push(pkt);
            }
        }
    }

    fn sequence_mismatch(
        &mut self,
        neighbor: &mut OspfNeighbor,
        now_ms: u64,
        step: &mut ExchangeStep,
    ) {
        step.actions
            .extend(neighbor.step(NeighborEvent::SeqMismatch)); // >=ExStart -> ExStart
        self.restart(self.seq.wrapping_add(1));
        step.outbound.push(self.initial_db_desc(self.seq, now_ms));
    }

    fn remember_dd(&mut self, flags: u8, seq: u32, headers: Vec<LsaHeader>, now_ms: u64) {
        self.last_dd = Some((flags, seq, headers));
        self.last_dd_sent_ms = now_ms;
    }

    fn send_master_db_desc(&mut self, lsdb: &Lsdb, step: &mut ExchangeStep, now_ms: u64) {
        let (headers, more) = self.next_our_chunk(lsdb);
        let flags = DD_MS | (DD_M * u8::from(more));
        let pkt = self.db_desc_packet(flags, self.seq, headers.clone());
        self.remember_dd(flags, self.seq, headers, now_ms);
        step.outbound.push(pkt);
    }

    /// The head page of the request list - every entry the MTU leaves
    /// room for, starting at the oldest outstanding one. RFC 2328
    /// section 10.9 / RFC 5340 section A.5: the LS-Request packet must fit the
    /// interface MTU; the budget uses the version-aware
    /// `dd_overhead` (v2: 52, v3: 68 - IP + OSPF header + DBD body),
    /// which over-subtracts the LSR's true overhead (IP + OSPF header
    /// only) by the DBD body's 8/12 bytes - the same conservative
    /// under-fill the LSU answer path documents. FRR's
    /// `ospf_make_ls_req` and BIRD's `ospf_send_lsreq` page by the
    /// same bound.
    fn lsr_body_from_queue(&self) -> LsRequestBody {
        LsRequestBody {
            entries: self
                .lsr_queue
                .iter()
                .take(self.lsr_entries_per_page())
                .cloned()
                .collect(),
        }
    }

    /// How many LS-Request entries one MTU-bounded page carries.
    fn lsr_entries_per_page(&self) -> usize {
        ((self.iface_mtu as usize).saturating_sub(self.dd_overhead) / LS_REQUEST_ENTRY_LEN).max(1)
    }

    /// How many LSA headers one MTU-bounded LS-Ack packet carries -
    /// the same conservative budget the LSR and LSU pages use.
    fn ls_ack_headers_per_page(&self) -> usize {
        ((self.iface_mtu as usize).saturating_sub(self.dd_overhead) / LSA_HEADER_LEN).max(1)
    }

    /// Whether the request queue still holds `e` (an entry of a page
    /// previously sent). Satisfied entries leave the queue through
    /// `on_ls_update`'s retain.
    fn queue_still_requests(&self, e: &LsRequestEntry) -> bool {
        self.lsr_queue
            .iter()
            .any(|q| q.ls_type == e.ls_type && q.ls_id == e.ls_id && q.adv_router == e.adv_router)
    }

    /// Push one MTU-bounded LS-Ack per page of `headers` (section 13.7).
    /// A batch larger than one page leaves as several acks - a single
    /// oversized ack would be dropped whole on the v3 wire (RFC 5340
    /// section A.1) and re-requested forever.
    fn push_paged_acks(&self, headers: Vec<LsaHeader>, step: &mut ExchangeStep) {
        let per_page = self.ls_ack_headers_per_page();
        if headers.is_empty() {
            return;
        }
        let mut page: Vec<LsaHeader> = Vec::with_capacity(per_page);
        for h in headers {
            if page.len() == per_page {
                step.outbound
                    .push(self.ls_ack_packet(std::mem::take(&mut page)));
                page.reserve(per_page.saturating_sub(page.len()));
            }
            page.push(h);
        }
        if !page.is_empty() {
            step.outbound.push(self.ls_ack_packet(page));
        }
    }

    // ----- packet constructors -----

    fn base_header(&self, kind: OspfPacketType) -> OspfHeader {
        OspfHeader {
            version: self.version as u8,
            kind: kind as u8,
            length: 0,
            router_id: self.router_id,
            area_id: self.area_id,
            checksum: 0,
            // v3: the Instance ID (RFC 5340 section A.3.1 byte 14); v2: the
            // AuType slot stays 0 until the authentication layer
            // writes it.
            au_type_or_instance: match self.version {
                OspfVersion::V3 => u16::from(self.instance_id),
                OspfVersion::V2 => 0,
            },
            auth_data: 0,
        }
    }

    fn db_desc_packet(&self, flags: u8, seq: u32, headers: Vec<LsaHeader>) -> OspfPacket {
        OspfPacket {
            header: self.base_header(OspfPacketType::DatabaseDescription),
            body: OspfBody::DbDesc(DbDescBody {
                mtu: self.iface_mtu,
                // v2: E-bit (normal area) plus the RFC 5250 section 3 O-bit -
                // this router originates and floods Opaque-LSAs (the
                // RFC 3623/5187 Grace-LSA), so DD packets must announce
                // opaque capability. Peers gate opaque flooding on this
                // bit - BIRD captures it from DD packets only
                // (proto/ospf/dbdes.c: n->options = rcv_options) and
                // skips neighbours without it when retransmitting
                // opaque LSAs (lsa_is_acceptable, lsupd.c); FRR's
                // ospf_gr.c likewise refuses to originate a Grace-LSA
                // without OSPF_OPAQUE_CAPABLE. RFC 5250 section 3: the bit is
                // meaningful in DD packets only - Hellos keep the
                // plain E-bit. v3: the V6|R|E set (see `with_version`).
                options: self.options,
                flags,
                dd_seq: seq,
                lsa_headers: headers,
            }),
        }
    }

    fn ls_request_packet(&self, body: LsRequestBody) -> OspfPacket {
        OspfPacket {
            header: self.base_header(OspfPacketType::LinkStateRequest),
            body: OspfBody::LsRequest(body),
        }
    }

    fn ls_update_packet(&self, lsas: Vec<Lsa>) -> OspfPacket {
        OspfPacket {
            header: self.base_header(OspfPacketType::LinkStateUpdate),
            body: OspfBody::LsUpdate(LsUpdateBody {
                lsa_count: lsas.len() as u32,
                lsas,
            }),
        }
    }

    fn ls_ack_packet(&self, headers: Vec<LsaHeader>) -> OspfPacket {
        OspfPacket {
            header: self.base_header(OspfPacketType::LinkStateAck),
            body: OspfBody::LsAck(LsAckBody {
                lsa_headers: headers,
            }),
        }
    }
}

#[cfg(test)]
#[path = "exchange_tests.rs"]
mod exchange_tests;
