//! Cross-crate events emitted by the router to its embedder.
//!
//! [`Event`] is intentionally small and string-friendly so that the FFI can
//! expose it without leaking Rust types.

use crate::addr::Prefix;
use crate::fsm::TimerId;
use crate::nlri::NlriFamily;
use crate::rib::{Route, RouteKey};
#[cfg(not(feature = "std"))]
extern crate alloc;

#[cfg(not(feature = "std"))]
use alloc::string::String;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

/// Router event surfaced to the embedder.
///
/// `#[non_exhaustive]` allows new event variants (e.g.
/// `RouteRefreshRequested`, `EndOfRib`, `OspfNeighborReset`) to land
/// on `main` between releases without forcing every `match Event { ... }`
/// site to grow a new arm at every minor. Embedders that exhaustively
/// match must add a `_ => {}` arm to stay source-compatible.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Event {
    /// Peer / neighbor state changed. `peer_state` is a short string like
    /// `"Established"` or `"Full"` or `"2-Way"`.
    PeerStateChange {
        session: u64,
        peer_state: &'static str,
    },
    /// A route was installed into Loc-RIB.
    RouteInstalled(Route),
    /// A route was withdrawn from Loc-RIB.
    RouteWithdrawn(RouteKey),
    /// A timer fired (rare at this level - usually FSMs consume their own).
    TimerFired(TimerId),
    /// Bytes are ready to be sent on a session's transport.
    SendBytes { session: u64, bytes: Vec<u8> },
    /// A protocol error occurred on a session.
    ProtocolError { session: u64, message: String },
    /// A free-form log line (for diagnostics).
    Log(String),
    /// A prefix was advertised.
    PrefixAdvertised(Prefix),
    /// A prefix was retracted.
    PrefixRetracted(Prefix),
    /// A negotiated peer requested that this family be re-advertised
    /// (BGP ROUTE-REFRESH, RFC 2918 section 2). Surfaced when a BGP FSM
    /// running under the generic [`crate::fsm::StateMachine`] trait
    /// adapter emits [`lr_bgp::fsm::BgpAction::RouteRefreshRequested`];
    /// router-aware embedders that consume `BgpAction` directly (the
    /// daemon) handle the action through that path and never see this
    /// event. The trait-only adapter maps `BgpAction::RouteRefreshRequested`
    /// here so a trait-only embedder can react to the request instead of
    /// losing it to `Action::None`.
    RouteRefreshRequested { session: u64, family: NlriFamily },
    /// Beginning-of-RIB marker received for an address family (RFC
    /// 7313 section 3.2, BGP enhanced route refresh). The peer is about to
    /// start sending the refreshed table. Surfaced when a BGP FSM
    /// running under the generic [`crate::fsm::StateMachine`] trait
    /// adapter emits
    /// [`lr_bgp::fsm::BgpAction::BeginOfRouteRefresh`]; router-aware
    /// embedders that consume `BgpAction` directly (the daemon) handle
    /// the action through that path and never see this event. The
    /// trait-only adapter maps `BgpAction::BeginOfRouteRefresh` here
    /// so a trait-only embedder can react to the demarcation marker -
    /// pre-mark the session's routes as "expected to be replaced" and
    /// correlate with the matching [`EndOfRib`] / EoRR.
    ///
    /// Only emitted when both speakers advertised the Enhanced Route
    /// Refresh capability (RFC 7313 section 3.1); a peer that sends a BoRR
    /// without negotiating the capability is silently ignored per
    /// RFC 7313 section 3.2.
    BeginOfRouteRefresh { session: u64, family: NlriFamily },
    /// End-of-RIB marker received for an address family (RFC 4724 section 4
    /// for BGP graceful restart). Emitted for an empty UPDATE
    /// (IPv4 unicast) or an UPDATE whose only content is an empty
    /// MP_UNREACH_NLRI (other families). Surfaced when a BGP FSM
    /// running under the generic [`crate::fsm::StateMachine`] trait
    /// adapter emits [`lr_bgp::fsm::BgpAction::EndOfRib`]; router-aware
    /// embedders that consume `BgpAction` directly (the daemon) handle
    /// the action through that path and never see this event. The
    /// trait-only adapter maps `BgpAction::EndOfRib` here so a
    /// trait-only embedder can react to the marker instead of losing
    /// it to `Action::None`.
    EndOfRib { session: u64, family: NlriFamily },
    /// An OSPF neighbour was reset by an unrecoverable FSM event (RFC 2328
    /// section 10.6 / section 10.9 / section 13.7). Surfaced by the OSPF
    /// neighbour FSM in [`lr_ospf::neighbor`] when one of the three "hard
    /// reset" events fires (`Kill`, `SeqMismatch`, `BadLsa`); the router
    /// instance (`lr_router::DefaultRouter`) consumes the event to record the
    /// cause into the session's
    /// [`lr_router::session::SessionStats::last_error`] using the dedicated
    /// [`SessionErrorKind::OspfKill`] / [`SessionErrorKind::OspfSeqMismatch`] /
    /// [`SessionErrorKind::OspfBadLsa`] variants, so `show sessions` /
    /// `lrctl session <h>` reports the RFC 2328 reason rather than the generic
    /// `Other`. The FSM does not know its session handle; the router
    /// substitutes the live handle when surfacing the event (matching
    /// `Event::PeerStateChange`).
    ///
    /// The structured variant lets embedders (and the daemon's
    /// session-stats surface) count and classify OSPF resets without
    /// parsing a free-form [`Event::Log`] line. The router also
    /// synthesises a `RouterEvent::Log` line, so the operator-visible
    /// log stream is unchanged.
    OspfNeighborReset {
        /// The advertising router's OSPF Router ID (the LSA header
        /// field the FSM keys on, RFC 2328 section A.3.1).
        router_id: u32,
        /// Which RFC 2328 reset kind fired.
        kind: OspfNeighborResetKind,
    },
}

/// The cause of an OSPF neighbour reset (RFC 2328 section 10.6 / section 10.9 /
/// section 13.7). Surfaced through [`Event::OspfNeighborReset`]; mapped to
/// the matching [`SessionErrorKind`] (lr_router) variant by the
/// router instance.
///
/// `#[non_exhaustive]` allows new variants (e.g. for OSPFv3-specific
/// reset causes) to land on `main` between releases without forcing
/// every `match OspfNeighborResetKind { ... }` site to grow a new arm
/// at every minor. Embedders that exhaustively match must add a
/// `_ => {}` arm to stay source-compatible.
///
/// [`SessionErrorKind`]: lr_router::session::SessionErrorKind
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[repr(u8)]
pub enum OspfNeighborResetKind {
    /// RFC 2328 section 10.6 / section 10.1 - adjacency killed (inactivity
    /// timer expiry, Hello parameter mismatch, manual reset). The OSPF
    /// equivalent of BGP `NotificationReceived`: the peer was reachable but the
    /// adjacency cannot come up because of a mismatch the FSM does not recover
    /// from. The neighbour returns to `Down`.
    Kill = 0,
    /// RFC 2328 section 10.9 / Fig. 12 - DBD sequence mismatch in the
    /// exchange states. The exchange FSM restarts the adjacency
    /// negotiation from `ExStart`; the neighbour stays alive. The
    /// restart counter lives in
    /// [`SessionStats::state_transitions`](lr_router::session::SessionStats);
    /// `last_error` records the most recent mismatch rather than
    /// counting every restart.
    SeqMismatch = 1,
    /// RFC 2328 section 13.7 / section A.3 - a malformed or inconsistent LSA
    /// was received in an LS-Update or LS-Request (Bad LSA event). The peer is
    /// reset; the offending LSA is dropped from the LSDB and the adjacency
    /// re-floods from `ExStart`.
    BadLsa = 2,
    /// RFC 2328 section 10.2 - `1-WayReceived`: a Hello arrived whose
    /// neighbour list omits us, so the neighbour no longer reports
    /// two-way communication. Every state from 2-Way up demotes to
    /// `Init`; the exchange driver and the retransmission list are
    /// cleared, and the adjacency re-forms through a fresh exchange
    /// once the peer lists us again. The neighbour stays alive
    /// (its Hellos still arrive), which is what separates this
    /// from `Kill`.
    OneWay = 3,
}
