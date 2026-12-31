//! Babel protocol runtime types for the router instance.
//!
//! These types live in a sibling module so [`super::DefaultRouter`] stays
//! readable. Every field is `pub(super)` so the parent module (and its
//! test submodules) can access them without qualification. The `impl`
//! block lives here too - Rust allows impl blocks for a type in any
//! module within the same crate.

use std::collections::BTreeMap;

use lr_babel::{
    dest_of, BabelCodec, BabelFrame, BabelNeighbor, BabelRoute, BabelRouteCache, ClaimDecision,
    PeerRoute, RouteDest, SeqnoRequest, DEFAULT_RXCOST,
};
use lr_core::addr::{IpAddr, Prefix};
use lr_core::nlri::NlriFamily;
use lr_core::rib::{Protocol, Route, RouteKey, RouteOrigin};

/// A foreign Seqno Request (RFC 8966 section 4.6.11) deferred from a Babel
/// runtime to the router's cross-session pass ([`DefaultRouter`]):
/// everything the section 3.8.1.2 answer/forward decision needs. The runtime
/// owns only one interface's route cache; the decision is node-wide.
pub(super) struct ForeignSeqnoRequest {
    /// The neighbour that sent the request - a forwarded request must
    /// pick a next hop that is not the requesting node.
    pub(super) requester: IpAddr,
    /// The request's destination and optional source prefix, resolved
    /// onto the route cache's `RouteDest` shape (the same resolution
    /// [`BabelRuntime::apply_update`] applies to an Update TLV).
    pub(super) dest: RouteDest,
    /// The decoded request TLV: the answer condition reads
    /// `(router_id, seqno)`, the forward re-encodes with the hop count
    /// decremented.
    pub(super) request: SeqnoRequest,
}

/// Resolve a request TLV's address fields onto the route cache's
/// destination shape: AE 1/4 are IPv4 (RFC 9229 section 2.4 carries v4 over
/// v6), AE 2 is IPv6, and the RFC 9079 Source Prefix sub-TLV names the
/// source. The decoder already bounded every Plen by its family and
/// refused AE 3, so the octet caps here are a defensive backstop, not
/// the gate. `None` on an AE or prefix shape this router cannot
/// resolve - the request is ignored.
pub(super) fn resolve_request_dest(
    ae: u8,
    prefix_len: u8,
    prefix: &[u8],
    src_prefix_len: u8,
    src_prefix: &[u8],
) -> Option<RouteDest> {
    let dest = match ae {
        1 | 4 => {
            if prefix_len > 32 || prefix.len() > 4 {
                return None;
            }
            let mut a = [0u8; 4];
            a[..prefix.len()].copy_from_slice(prefix);
            Prefix::new_v4(a, prefix_len)
        }
        2 => {
            if prefix_len > 128 || prefix.len() > 16 {
                return None;
            }
            let mut a = [0u8; 16];
            a[..prefix.len()].copy_from_slice(prefix);
            Prefix::new_v6(a, prefix_len)
        }
        _ => return None,
    }
    .normalized();
    let src = if src_prefix_len > 0 {
        // The source prefix follows the destination's family (RFC 9079
        // section 2; the decoder already rejected a family mismatch and a
        // Source Plen beyond the family width).
        match dest.addr {
            IpAddr::V4(_) if src_prefix_len <= 32 && src_prefix.len() <= 4 => {
                let mut s = [0u8; 4];
                s[..src_prefix.len()].copy_from_slice(src_prefix);
                Some(Prefix::new_v4(s, src_prefix_len).normalized())
            }
            IpAddr::V6(_) if src_prefix_len <= 128 && src_prefix.len() <= 16 => {
                let mut s = [0u8; 16];
                s[..src_prefix.len()].copy_from_slice(src_prefix);
                Some(Prefix::new_v6(s, src_prefix_len).normalized())
            }
            _ => return None,
        }
    } else {
        None
    };
    Some((dest, src))
}

/// One neighbour on a Babel interface.
///
/// BIRD (`struct babel_neighbor`) and FRR (`struct neighbour`) key neighbour
/// state by the source address of incoming datagrams. An interface normally
/// has several neighbours, each with its own cost, Router-Id and next hops.
/// Keeping one of each for the whole interface made the last datagram heard
/// decide every route's metric and next hop - the "last announcement wins"
/// symptom.
#[derive(Debug, Clone)]
pub(super) struct PeerState {
    pub(super) neighbor: BabelNeighbor,
    /// The router-id the neighbour last advertised through a Router-Id
    /// TLV or an Update carrying the Router-Id flag. Kept across
    /// packets (BIRD keeps it on the neighbour); a packet's own
    /// Update TLVs still prefer the packet-scoped value the flag or
    /// TLV established earlier in that same packet (RFC 8966 section 4.6.9).
    pub(super) router_id: [u8; 8],
    /// Whether `router_id` was ever established by a Router-Id TLV or
    /// an R-flag Update - distinguishes a real zero router-id from the
    /// `[0; 8]` initial state, so a finite-metric Update with no
    /// router-id source anywhere is ignored (RFC 8966 section 4.6.9: "if
    /// there is no suitable TLV, then this update is ignored").
    pub(super) router_id_seen: bool,
    pub(super) next_hop_v4: Option<IpAddr>,
    pub(super) next_hop_v6: Option<IpAddr>,
    /// Set once a Hello or IHU arrived. BIRD ignores Updates from a source
    /// it has not heard from (`babel_find_neighbor` returning NULL).
    pub(super) announced: bool,
}

impl PeerState {
    fn new(address: IpAddr, now_ms: u64, nominal_rxcost: u16) -> Self {
        let mut neighbor = BabelNeighbor::new(address, now_ms);
        neighbor.set_configured_rxcost(nominal_rxcost);
        Self {
            neighbor,
            router_id: [0; 8],
            router_id_seen: false,
            next_hop_v4: None,
            next_hop_v6: None,
            announced: false,
        }
    }
}

/// Babel protocol runtime for one adjacency: neighbour table + route cache.
pub(super) struct BabelRuntime {
    /// Per-source-address state. `BabelNeighbor::address` is the neighbour's
    /// source address here, not our local address.
    pub(super) peers: BTreeMap<IpAddr, PeerState>,
    /// Last neighbour heard. The daemon uses it for the outgoing BABEL-RTT
    /// echo and egress pinning; route selection uses `peers` instead.
    pub(super) neighbor: BabelNeighbor,
    /// Source address of the datagram currently being processed, set by
    /// `babel_note_peer` on the receive path. `None` for direct embedders
    /// that drive the runtime without a transport.
    pub(super) current_peer: Option<IpAddr>,
    /// Per-neighbour routes and best-path selection (RFC 8966 section 3.5).
    pub(super) routes: BabelRouteCache,
    /// Selected neighbour per destination, used to keep the incumbent on a
    /// metric tie (BIRD `babel_select_route`).
    pub(super) selected: BTreeMap<RouteDest, IpAddr>,
    /// Per-session packet decoder. Each feed is one UDP datagram and
    /// decodes through `decode_datagram` (RFC 8966 section 4: one packet per
    /// datagram) - no state spans feeds, so one peer's partial bytes
    /// can never leak into another datagram's decode.
    pub(super) codec: BabelCodec,
    /// Reception-side link-cost ramp (RFC 8966 section A.2.4): the RTT penalty
    /// bounds applied on top of the IHU-learned txcost when an Update's
    /// advertised metric is folded into the local route metric. Set by
    /// the embedder through [`RouterApi::set_babel_link_cost_params`];
    /// `rtt_cost` 0 (babeld's default) keeps the feature off.
    pub(super) rtt_min_us: u32,
    pub(super) rtt_max_us: u32,
    pub(super) rtt_cost: u16,
    /// The interface's nominal receive cost C (RFC 8966 section A.2.1) the
    /// per-neighbour rxcost takes while the Hello history passes the
    /// k-out-of-j selection - the reception-side twin of the `rxcost`
    /// value the daemon's IHUs advertise. Babeld's `ifp->cost` / BIRD's
    /// `cf->rxcost`; rides [`RouterApi::set_babel_link_cost_params`] so
    /// an embedder or a reload retunes both sides together.
    pub(super) nominal_rxcost: u16,
    /// Router-id of this speaker. Updates echoing it back (a peer
    /// re-advertising our own claims) are ignored - BIRD's
    /// `babel_handle_update` guard.
    pub(super) own_router_id: Option<[u8; 8]>,
    /// The interface's own addresses - every address bound for Babel on
    /// the session's interface. An IHU naming a different destination
    /// address is not for this node (RFC 8966 section 4.6.6: "Conceptually, an
    /// IHU is destined to a single neighbour") and is ignored, the way
    /// babeld's `interface_ll_address` gate and BIRD's destination
    /// check reject it. Empty for an embedder that never described the
    /// interface: the runtime then accepts every IHU, preserving the
    /// direct-embedding behaviour. Rides
    /// [`RouterApi::set_babel_local_addresses`].
    pub(super) locals: Vec<IpAddr>,
    /// A Route Request (RFC 8966 section 3.2.6) arrived - the embedder should
    /// trigger an immediate announcement. Set by any request (wildcard
    /// or specific); drained through
    /// [`RouterApi::babel_take_route_request`].
    pub(super) route_request: bool,
    /// A Seqno Request (RFC 8966 section 3.2.6.2) for *our own* router-id
    /// arrived - a peer holds a higher seqno than our fresh boot value
    /// (the classic restart-staleness recovery). Carries the seqno the
    /// peer asked for; the embedder bumps its announcement seqno by
    /// exactly one (RFC 8966 section 3.8.1.2: "A node MUST NOT increase its
    /// sequence number by more than 1 in reaction to a single seqno
    /// request") and re-announces; drained through
    /// [`RouterInstance::babel_take_own_seqno_request`].
    pub(super) own_seqno_request: Option<u16>,
    /// Acknowledgment Requests received (RFC 8966 section 3.3: "every Babel
    /// speaker MUST be able to reply to such a request"): one
    /// `(peer, opaque)` pair per AckReq TLV. The embedder answers each
    /// with an Acknowledgment TLV echoing the opaque value, sent
    /// unicast to the requesting peer before its interval elapses
    /// (section 4.6.3); drained through
    /// [`RouterInstance::babel_take_ack_requests`].
    pub(super) ack_requests: Vec<(IpAddr, u16)>,
    /// A Seqno Request (RFC 8966 section 4.6.11) naming a foreign router-id -
    /// the request names an origin we are not. The DefaultRouter's
    /// cross-session pass answers it (a satisfying route exists -
    /// section 3.8.1.2's first arm) or forwards it toward the next hop of a
    /// route we hold (hop count allowing). Drained from the runtime
    /// inside [`DefaultRouter::feed_input_at`]; never read by the
    /// embedder directly.
    pub(super) foreign_seqno_requests: Vec<ForeignSeqnoRequest>,
    /// Seqno Requests this router must forward unicast to a specific
    /// neighbour (RFC 8966 section 3.8.1.2): `(target neighbour, request with
    /// the hop count already decremented)`. Filled by the
    /// cross-session pass onto the session that owns the target
    /// neighbour; drained through
    /// [`RouterInstance::babel_take_seqno_forwards`].
    pub(super) seqno_forwards: Vec<(IpAddr, SeqnoRequest)>,
    /// Seqno Requests the router itself generated on an infeasible
    /// update (RFC 8966 section 3.8.2.2): `(sending neighbour, request asking
    /// the origin for fd.seqno + 1)`, each to send unicast to the
    /// neighbour that delivered the infeasible update - babeld's
    /// `send_unfeasible_request`, BIRD's
    /// `babel_generate_seqno_request` one-off arm. Drained through
    /// [`RouterInstance::babel_take_generated_seqno_requests`].
    pub(super) generated_seqno_requests: Vec<(IpAddr, SeqnoRequest)>,
    /// Routes previously published to Loc-RIB - used to compute deltas.
    pub(super) published: BTreeMap<RouteKey, Route>,
    /// Structured record of the withdrawal that happened during this
    /// frame's `apply_update` calls, consumed by `handle_frame`'s
    /// trailing `self.diff()` so the delta can be annotated with a
    /// precise, operator-actionable reason BEFORE it surfaces as a
    /// `RouterEvent::Log`. One record per withdrawal: a 29-route
    /// retraction frame names all 29 prefixes, and the wildcard
    /// branch (AE 0, metric 0xFFFF) records its own reason instead of
    /// falling back to "babel best-path displacement".
    pub(super) last_withdraw: LastWithdraw,
}

/// What kind of withdrawal happened in one Babel frame, set
/// incrementally by `apply_update` and rendered into a reason string
/// by `handle_frame` after `diff()` produces the delta.
#[derive(Default)]
pub(super) struct LastWithdraw {
    pub(super) kind: WithdrawKind,
    /// For a single per-prefix retraction, the prefix that was
    /// retracted - rendered into the reason so the operator can
    /// `grep` for the exact prefix. `None` for wildcard retractions
    /// (no single prefix to name) and for multi-prefix frames (the
    /// count is what matters, not one prefix).
    pub(super) first_prefix: Option<Prefix>,
}

#[derive(Default, PartialEq, Eq)]
pub(super) enum WithdrawKind {
    /// No retraction TLV seen this frame - any `delta.withdrawn` entries
    /// came from `diff()`'s best-path displacement.
    #[default]
    None,
    /// One or more per-prefix retractions (metric=infinity, AE != 0).
    PerPrefix,
    /// A wildcard retraction (AE 0, metric 0xFFFF - RFC 8966 section 4.6.9):
    /// the peer asked us to drop every route it taught us.
    Wildcard,
}

/// Result of one protocol-runtime step: routes to install into / withdraw
/// from Loc-RIB. The `withdraw_reason` is a human-readable string carried
/// on the first withdrawal's `RouterEvent::Log` so the operator can see
/// WHY a Babel route disappeared (expiry, explicit retraction, link-down,
/// or best-path displacement).
#[derive(Default)]
pub(super) struct RuntimeDelta {
    pub(super) installed: Vec<Route>,
    pub(super) withdrawn: Vec<RouteKey>,
    pub(super) withdraw_reason: String,
}

impl BabelRuntime {
    pub(super) fn new(local: IpAddr, now_ms: u64) -> Self {
        Self {
            peers: BTreeMap::new(),
            neighbor: BabelNeighbor::new(local, now_ms),
            current_peer: None,
            routes: BabelRouteCache::new(),
            selected: BTreeMap::new(),
            codec: BabelCodec::new(),
            rtt_min_us: 10_000,
            rtt_max_us: 120_000,
            rtt_cost: 0,
            nominal_rxcost: DEFAULT_RXCOST,
            own_router_id: None,
            locals: Vec::new(),
            route_request: false,
            own_seqno_request: None,
            ack_requests: Vec::new(),
            foreign_seqno_requests: Vec::new(),
            seqno_forwards: Vec::new(),
            generated_seqno_requests: Vec::new(),
            published: BTreeMap::new(),
            last_withdraw: LastWithdraw::default(),
        }
    }

    /// The transport noted the source address of an incoming datagram.
    /// Keep both the last-heard summary (RTT echo, egress pinning) and the
    /// per-neighbour state keyed by that address.
    pub(super) fn note_peer(&mut self, peer: IpAddr) {
        self.current_peer = Some(peer);
        self.neighbor.address = peer;
        let nominal = self.nominal_rxcost;
        self.peers
            .entry(peer)
            .or_insert_with(|| PeerState::new(peer, 0, nominal));
    }

    /// The k-out-of-j cost of one neighbour (RFC 8966 section 3.4.3): the
    /// txcost learned from the peer's IHU plus the measured-RTT penalty,
    /// gated on both reachability halves - "if the txcost is infinite,
    /// then the cost is infinite" and "if no Hello TLVs of either kind
    /// were received recently, then the cost is infinite" are two of the
    /// three conditions RFC 8966 section 3.4.3 lists as MUST (babeld's
    /// `neighbour_cost` rejects on `a >= INFINITY` then `b >= INFINITY`;
    /// BIRD's `babel_update_cost` seeds `txcost = BABEL_INFINITY` and
    /// breaks out when no Hello of the window was received). The third
    /// MUST - the cost is strictly positive - holds because a zero
    /// txcost (an IHU advertising `rxcost 0`) is clamped up to 1.
    fn effective_cost(
        neighbor: &BabelNeighbor,
        rtt_min_us: u32,
        rtt_max_us: u32,
        rtt_cost: u16,
        now_ms: u64,
    ) -> Option<u32> {
        if neighbor.txcost >= 0xffff {
            return None;
        }
        if neighbor.rxcost >= 0xffff {
            return None;
        }
        let rtt = u32::from(neighbor.rtt_cost(now_ms, rtt_min_us, rtt_max_us, rtt_cost));
        Some(neighbor.txcost.saturating_add(rtt).max(1))
    }

    /// Reception-side link cost toward `peer` (RFC 8966 section 3.4.3, babeld
    /// `neighbour_cost`, BIRD `babel_update_cost`): the txcost learned from
    /// that neighbour's IHU plus the measured-RTT penalty, `None` while
    /// either reachability half is down - no IHU yet (babeld treats such a
    /// neighbour's routes as unusable, cost INFINITY) or the Hello history
    /// failed the k-out-of-j selection (section A.2.1), so Updates from it are
    /// not accepted.
    pub(super) fn link_cost(&self, peer: IpAddr, now_ms: u64) -> Option<u32> {
        let state = self.peers.get(&peer)?;
        Self::effective_cost(
            &state.neighbor,
            self.rtt_min_us,
            self.rtt_max_us,
            self.rtt_cost,
            now_ms,
        )
    }

    /// Apply a link-cost flip of `peer` to its cached routes - the
    /// BIRD `babel_update_cost` tail that runs after every cost
    /// recompute: a finite cost re-points every route the neighbour
    /// taught (BIRD recomputes `r->metric = babel_compute_metric(...)`
    /// and reselects), an infinite cost marks them unreachable without
    /// evicting them (the cache entry keeps the advert so a brief link
    /// flap re-points without a full relearn; the route hold timer
    /// still bounds how long a dead entry lingers).
    fn apply_cost_flip(&mut self, peer: IpAddr, new_cost: Option<u32>) {
        match new_cost {
            Some(cost) => {
                self.routes.set_neighbor_cost(peer, cost);
            }
            None => {
                self.routes.mark_neighbor_unreachable(peer);
            }
        }
    }

    /// The source address the current frame belongs to.
    fn frame_peer(&self) -> IpAddr {
        self.current_peer.unwrap_or(self.neighbor.address)
    }

    /// Feed one decoded Babel frame; returns the Loc-RIB delta.
    pub(super) fn handle_frame(
        &mut self,
        frame: &BabelFrame,
        now_ms: u64,
        now_us: u32,
    ) -> RuntimeDelta {
        use lr_babel::message::{
            AckReq, DecodedUpdate, Hello, Ihu, NextHop, PrefixCache, RouteRequest,
            RouterId as RouterIdTlv, SeqnoRequest, Update,
        };
        use lr_babel::tlv::TlvType;

        let peer = self.frame_peer();
        // BIRD `babel_get_neighbor` / FRR `find_neighbour`: the first packet
        // from a source address creates the neighbour entry.
        if !self.peers.contains_key(&peer) {
            let mut state = PeerState::new(peer, now_ms, self.nominal_rxcost);
            if self.neighbor.address == peer {
                state.neighbor = self.neighbor.clone();
            }
            self.peers.insert(peer, state);
        }
        // RFC 8966 section 4.5.2 prefix-compression state - one per packet.
        // The router-id the packet establishes (a Router-Id TLV or an
        // R-flag Update) is the same packet-scoped state (section 4.6.9).
        let mut cache = PrefixCache::default();
        let mut packet_router_id: Option<[u8; 8]> = None;
        for tlv in &frame.body {
            match tlv.kind {
                TlvType::Hello => {
                    if let Some(h) = Hello::decode(&tlv.value) {
                        // RFC 8966 section 3.4.1: after receiving a Hello the
                        // node "recomputes the association's cost (Section
                        // 3.4.3) and runs the route selection procedure
                        // (Section 3.6)" - BIRD `babel_update_cost` runs on
                        // every Hello, not just every IHU. Without this arm a
                        // Hello history that recovered (rxcost back to finite
                        // after the k-out-of-j window refills) would leave the
                        // neighbour's routes at INFINITY until the peer's next
                        // IHU or a gc sweep.
                        let old_cost = self.link_cost(peer, now_ms);
                        {
                            let state = self.peers.get_mut(&peer).expect("peer inserted above");
                            match h.timestamp {
                                Some(ts) => state.neighbor.hello_timestamped(
                                    h.seqno,
                                    h.interval_cs,
                                    ts,
                                    now_ms,
                                    now_us,
                                ),
                                None => state.neighbor.hello(h.seqno, h.interval_cs, now_ms),
                            }
                            state.announced = true;
                        }
                        let new_cost = self.link_cost(peer, now_ms);
                        if old_cost != new_cost {
                            self.apply_cost_flip(peer, new_cost);
                        }
                    }
                }
                TlvType::Ihu => {
                    if let Some(ihu) = Ihu::decode(&tlv.value) {
                        // RFC 8966 section 4.6.6: an IHU names its destination
                        // - on a shared medium the sender aggregates IHUs for
                        // several neighbours into one multicast packet, and the
                        // one addressed to another router must not re-point OUR
                        // txcost. babeld's gate is
                        // `AE_WILDCARD || interface_ll_address(...)`; the
                        // wildcard (AE 0, `address == None`) applies to the
                        // link as a whole. With no interface description
                        // (`locals` empty - a direct embedder) every IHU is
                        // accepted, preserving the embedding surface.
                        if let Some(addr) = ihu.address {
                            if !self.locals.is_empty() && !self.locals.contains(&addr) {
                                continue;
                            }
                        }
                        let old_cost = self.link_cost(peer, now_ms);
                        let state = self.peers.get_mut(&peer).expect("peer inserted above");
                        match ihu.timestamp_echo {
                            Some((ts1, ts2)) => state.neighbor.ihu_echo(
                                ihu.rxcost,
                                ihu.interval_cs,
                                ts1,
                                ts2,
                                now_ms,
                            ),
                            None => state.neighbor.ihu(ihu.rxcost, ihu.interval_cs, now_ms),
                        }
                        state.announced = true;
                        // BIRD `babel_update_cost`: a cost change recomputes
                        // this neighbour's routes' metrics and reselects.
                        let new_cost = self.link_cost(peer, now_ms);
                        if old_cost != new_cost {
                            self.apply_cost_flip(peer, new_cost);
                        }
                    }
                }
                TlvType::RouterId => {
                    if let Some(rid) = RouterIdTlv::decode(&tlv.value) {
                        packet_router_id = Some(rid.id);
                        let state = self.peers.get_mut(&peer).expect("peer inserted above");
                        state.router_id = rid.id;
                        state.router_id_seen = true;
                    }
                }
                TlvType::NextHop => {
                    if let Some(nh) = NextHop::decode(&tlv.value) {
                        // Per-family next-hop state (RFC 8966 section 3.5.3)
                        // belongs to the neighbour that advertised it.
                        let state = self.peers.get_mut(&peer).expect("peer inserted above");
                        match nh.ae {
                            1 => state.next_hop_v4 = Some(nh.address),
                            _ => state.next_hop_v6 = Some(nh.address),
                        }
                    }
                }
                TlvType::Update => {
                    // RFC 8966 section 4.5: the compression state and the
                    // R-flag router-id advance BEFORE the
                    // mandatory-sub-TLV rule is applied - an Update
                    // ignored for an unknown mandatory sub-TLV (section 4.4.2)
                    // still leaves its parser state behind.
                    match cache.decode_update(&tlv.value) {
                        DecodedUpdate::Apply(u) => {
                            // section 4.6.9, the R (Router-Id) flag: the
                            // Update establishes a new default
                            // router-id for itself and the subsequent
                            // Update TLVs of the same packet -
                            // computed from the prefix, not carried
                            // in-band. babeld omits the Router-Id TLV
                            // and sets the flag exactly here; without
                            // this arm a [Router-Id TLV from A]
                            // [R-flag Update from B] packet attributed
                            // B's routes to A.
                            if u.flags & Update::FLAG_ROUTER_ID != 0 && u.ae != 0 {
                                if let Some(rid) = u.router_id_from_prefix() {
                                    packet_router_id = Some(rid);
                                    let state =
                                        self.peers.get_mut(&peer).expect("peer inserted above");
                                    state.router_id = rid;
                                    state.router_id_seen = true;
                                }
                            }
                            self.apply_update(&u, now_ms, peer, packet_router_id);
                        }
                        DecodedUpdate::Ignore { router_id } => {
                            // The Update carries an unknown mandatory
                            // sub-TLV: it is not applied, but section 4.5
                            // still updates the parser state from it -
                            // the R-flag router-id is parser state.
                            if let Some(rid) = router_id {
                                packet_router_id = Some(rid);
                                let state = self.peers.get_mut(&peer).expect("peer inserted above");
                                state.router_id = rid;
                                state.router_id_seen = true;
                            }
                        }
                        DecodedUpdate::Corrupt => {}
                        DecodedUpdate::Skip => {
                            // AE 3 (link-local IPv6) or an unknown AE:
                            // a destination this receiver does not
                            // apply, and one no parser state may be
                            // derived from - see the variant's doc.
                        }
                    }
                }
                TlvType::RouteRequest => {
                    // RFC 8966 section 3.2.6: answer any request (wildcard or
                    // specific) with the routes we announce.
                    if RouteRequest::decode(&tlv.value).is_some() {
                        self.route_request = true;
                    }
                }
                TlvType::SeqnoRequest => {
                    if let Some(req) = SeqnoRequest::decode(&tlv.value) {
                        // Every seqno request defers to the router's
                        // cross-session pass (RFC 8966 section 3.8.1.2): the
                        // answer condition reads the node-wide selected
                        // route, not this interface's cache, and a
                        // request we cannot satisfy is forwarded along
                        // a route learned on possibly another
                        // interface. A request whose address fields
                        // cannot be resolved onto a destination is
                        // ignored.
                        if let Some(dest) = resolve_request_dest(
                            req.ae,
                            req.prefix_len,
                            &req.prefix,
                            req.src_prefix_len,
                            &req.src_prefix,
                        ) {
                            self.foreign_seqno_requests.push(ForeignSeqnoRequest {
                                requester: peer,
                                dest,
                                request: req,
                            });
                        }
                    }
                }
                TlvType::AckReq => {
                    // RFC 8966 section 3.3: "every Babel speaker MUST be able
                    // to reply to such a request"; section 4.6.3: "The
                    // receiver MUST send an Acknowledgment TLV before
                    // this time has elapsed". Queue the opaque value
                    // for the transport, which answers unicast
                    // (section 4.6.4) - BIRD's babel_handle_ack_req does the
                    // same through babel_send_ack.
                    if let Some(req) = AckReq::decode(&tlv.value) {
                        self.ack_requests.push((peer, req.opaque));
                    }
                }
                _ => {}
            }
        }
        // Keep the last-heard summary in step with the neighbour just read
        // so the outgoing RTT echo and egress pinning see fresh state.
        if let Some(state) = self.peers.get(&peer) {
            self.neighbor = state.neighbor.clone();
        }
        let mut delta = self.diff();
        if !delta.withdrawn.is_empty() {
            let lw = std::mem::take(&mut self.last_withdraw);
            delta.withdraw_reason = match lw.kind {
                WithdrawKind::None => format!(
                    "babel best-path displacement ({} route(s) lost the best-path election)",
                    delta.withdrawn.len()
                ),
                WithdrawKind::PerPrefix => {
                    if delta.withdrawn.len() == 1 {
                        format!(
                            "babel peer retraction (metric=infinity) for {}",
                            lw.first_prefix
                                .expect("first_prefix is set on the first per-prefix retraction")
                        )
                    } else {
                        format!(
                            "babel peer retraction (metric=infinity) for {} route(s)",
                            delta.withdrawn.len()
                        )
                    }
                }
                WithdrawKind::Wildcard => format!(
                    "babel peer wildcard retraction (AE 0, metric=infinity) - {} route(s) flushed",
                    delta.withdrawn.len()
                ),
            };
        }
        delta
    }

    pub(super) fn apply_update(
        &mut self,
        u: &lr_babel::message::Update,
        now_ms: u64,
        peer: IpAddr,
        packet_rid: Option<[u8; 8]>,
    ) {
        // RFC 8966 section 4.6.9: with a finite metric the router-id of the
        // originating node comes from the Update's own R flag (the
        // packet-scoped `packet_rid`), else from the last Router-Id
        // TLV or R-flag Update this neighbour sent - whichever comes
        // last. Retractions do not need a router-id (the seqno,
        // router-id and next hop of a retraction are unused); a
        // finite-metric Update with no source at all is ignored.
        let (stored_rid, router_id_seen, peer_v4_nh, peer_v6_nh, announced) =
            match self.peers.get(&peer) {
                Some(state) => (
                    state.router_id,
                    state.router_id_seen,
                    state.next_hop_v4,
                    state.next_hop_v6,
                    state.announced,
                ),
                None => return,
            };
        let peer_rid = packet_rid.or(router_id_seen.then_some(stored_rid));
        if u.metric != 0xFFFF && peer_rid.is_none() {
            // "if there is no suitable TLV, then this update is
            // ignored" - babeld and BIRD both reject here too.
            return;
        }
        // A peer re-advertising our own claims back at us: ignore (BIRD's
        // `msg->router_id == p->router_id` guard).
        if let Some(own) = self.own_router_id {
            if u.metric != 0xffff && peer_rid == Some(own) {
                return;
            }
        }
        // BIRD ignores Updates from a source it has not heard from via a
        // Hello or IHU. Accepting them lets a silent node inject routes
        // with no measured link cost.
        if !announced {
            return;
        }
        // AE 0 = wildcard retraction; AE 1 = IPv4; AE 2 = IPv6;
        // AE 4 = IPv4-via-IPv6 (RFC 9229 section 2.4). AE 3 and unknown AEs
        // never reach here - `PrefixCache::decode_update` answers
        // `DecodedUpdate::Skip` for them. The Update has been through
        // `PrefixCache::expand`, so `prefix.len() == ceil(plen/8)`
        // always holds: an empty prefix means Plen=0 - the default
        // route, whose in-band octets are "(Plen/8 - Omitted) rounded
        // upwards" = 0 with "the remaining octets set to 0" (RFC 8966
        // section 4.6.9) - not a malformed Update. The length caps stay as a
        // defensive bound on the family width.
        let prefix = match u.ae {
            1 | 4 => {
                if u.prefix.len() > 4 {
                    return;
                }
                let mut addr = [0u8; 4];
                addr[..u.prefix.len()].copy_from_slice(&u.prefix);
                Prefix::new_v4(addr, u.prefix_len)
            }
            2 => {
                if u.prefix.len() > 16 {
                    return;
                }
                let mut addr = [0u8; 16];
                addr[..u.prefix.len()].copy_from_slice(&u.prefix);
                Prefix::new_v6(addr, u.prefix_len)
            }
            0 => {
                // RFC 8966 section 4.6.9: retract every route THIS neighbour
                // taught us (BIRD WALK_LIST(nbr->routes), FRR
                // retract_neighbour_routes). A shared table must not be
                // cleared - other neighbours' routes stay valid.
                if u.metric == 0xFFFF {
                    let removed = self.routes.retract_all(peer);
                    if !removed.is_empty() {
                        self.last_withdraw.kind = WithdrawKind::Wildcard;
                        self.last_withdraw.first_prefix = None;
                    }
                }
                return;
            }
            _ => return,
        }
        .normalized();
        // RFC 8966 section 4.6.9 clears the bits beyond Plen, so a padded
        // spelling and the canonical one are the same route: the RIB
        // key is built from the canonical form and a later retraction
        // of the canonical spelling withdraws it.
        let source = if u.src_prefix_len > 0 && !u.src_prefix.is_empty() {
            match u.ae {
                1 | 4 if u.src_prefix.len() <= 4 => {
                    let mut s = [0u8; 4];
                    s[..u.src_prefix.len()].copy_from_slice(&u.src_prefix);
                    Some(lr_babel::source::SourcePrefix::new(
                        Prefix::new_v4(s, u.src_prefix_len).normalized(),
                    ))
                }
                2 if u.src_prefix.len() <= 16 => {
                    let mut s = [0u8; 16];
                    s[..u.src_prefix.len()].copy_from_slice(&u.src_prefix);
                    Some(lr_babel::source::SourcePrefix::new(
                        Prefix::new_v6(s, u.src_prefix_len).normalized(),
                    ))
                }
                _ => None,
            }
        } else {
            None
        };
        let key = lr_babel::route::RouteKey {
            destination: prefix,
            source,
            // The retraction path matches on (destination, source,
            // neighbour) and never reads the router-id; the install
            // path always carries an established one (the guard above
            // rejected Updates without one).
            router_id: peer_rid.unwrap_or(stored_rid),
        };
        // metric 0xFFFF (infinity) -> retraction (RFC 8966 section 3.5.5). The
        // route is indexed by (destination, neighbour), so retracting one
        // neighbour cannot displace another's copy of the prefix.
        if u.metric == 0xFFFF {
            let removed = self
                .routes
                .retract((prefix, key.source.map(|s| s.prefix)), peer);
            if removed.is_some() && self.last_withdraw.kind != WithdrawKind::Wildcard {
                if self.last_withdraw.kind == WithdrawKind::None {
                    self.last_withdraw.first_prefix = Some(prefix);
                }
                self.last_withdraw.kind = WithdrawKind::PerPrefix;
            }
            return;
        }
        // Per-family next-hop resolution (RFC 8966 section 3.5.3): an AE 1
        // Update rides the AE 1 NextHop TLV (or its neighbour's own v4
        // address); AE 2/3 and AE 4 ride the v6 next hop (or the neighbour's
        // address).
        let peer_v4 = match peer {
            IpAddr::V4(_) => Some(peer),
            IpAddr::V6(_) => None,
        };
        let peer_v6 = match peer {
            IpAddr::V6(_) => Some(peer),
            IpAddr::V4(_) => None,
        };
        let nh = match u.ae {
            1 => match peer_v4_nh.or(peer_v4) {
                Some(nh) => nh,
                None => return,
            },
            _ => peer_v6_nh.or(peer_v6).unwrap_or(peer),
        };
        // The receiver folds THIS neighbour's link cost into the route
        // metric (babeld `route_metric + neighbour_cost`, BIRD
        // `babel_compute_metric`). Until its first IHU arrives the cost is
        // infinite and no Update from this neighbour is accepted.
        let Some(link) = self.link_cost(peer, now_ms) else {
            return;
        };
        let advert_metric = u32::from(u.metric);
        // RFC 8966 section 3.5.2: 0xFFFF is INFINITY and M(c, m) stays
        // INFINITY when either input is; never fold it down to a
        // finite 0xFFFE.
        let metric = advert_metric.saturating_add(link).min(0xffff);
        // RFC 8966 section 3.8.2.2 - dealing with unfeasible updates: an
        // infeasible update that would improve the route, or one from
        // the incumbent neighbour, asks the origin for a fresh seqno
        // through a unicast Seqno Request to the sender (babeld's
        // `send_unfeasible_request`, BIRD's
        // `babel_generate_seqno_request` one-off arm). The decision
        // runs BEFORE `routes.update` so the record the claim failed
        // against is read in the same state update() will see.
        let decision = self.routes.claim_decision(
            (prefix, key.source.as_ref().map(|s| s.prefix)),
            key.router_id,
            u.seqno,
            advert_metric,
            now_ms,
        );
        if let ClaimDecision::Infeasible { fd_seqno } = decision {
            self.consider_seqno_request(peer, &key, u.seqno, fd_seqno, metric, now_ms);
        }
        self.routes.update(PeerRoute {
            key,
            neighbor: peer,
            seqno: u.seqno,
            advert_metric,
            metric,
            next_hop: nh,
            feasible: false,
            interval_cs: u.interval_cs,
            last_seen_ms: now_ms,
        });
    }

    /// Decide whether an infeasible update generates a Seqno Request
    /// (RFC 8966 section 3.8.2.2) and queue it for the transport. The guards
    /// keep a peer that keeps re-sending a rejected claim from ringing
    /// the origin for marginal movements:
    ///
    /// - babeld's distance guard: a claim whose seqno sits more than
    ///   100 below the record's is "probably a source that lost its
    ///   seqno; let it time-out" - no request.
    /// - The improvement gate: a request goes out when the destination
    ///   has no selected route (BIRD's `!best` / babeld's `!route`),
    ///   when the sender IS the incumbent (BIRD's `r == best` - the
    ///   incumbent's own claim turned infeasible), when the selected
    ///   route is past 7/8 of its hold time (babeld's `force` =
    ///   `route_old`), or when the new metric beats the selected
    ///   route's by babeld's 512 hysteresis.
    fn consider_seqno_request(
        &mut self,
        peer: IpAddr,
        key: &lr_babel::route::RouteKey,
        seqno: u16,
        fd_seqno: u16,
        metric: u32,
        now_ms: u64,
    ) {
        // babeld's guard: a claim whose seqno sits more than 100 below
        // the record's is "probably a source that lost its seqno; let it
        // time-out" - no request.
        let distance = (fd_seqno as i16).wrapping_sub(seqno as i16);
        if distance > 100 {
            return;
        }
        // The improvement gate.
        let prefix = key.destination;
        let dest = (prefix, key.source.as_ref().map(|s| s.prefix));
        let incumbent = self.selected.get(&dest).copied();
        let incumbent_route = incumbent.and_then(|nb| self.routes.get(dest, nb).cloned());
        let improved = match incumbent_route.as_ref() {
            None => true, // no selected route - BIRD's `!best`
            Some(best) => {
                peer == best.neighbor // the sender is the incumbent
                    || metric + 512 <= best.metric // babeld's 512 hysteresis
                    // babeld's `force`: the selected route is near the
                    // end of its hold time (`route_old`).
                    || now_ms.saturating_sub(best.last_seen_ms)
                        > lr_babel::route::hold_ms(best.interval_cs) * 7 / 8
            }
        };
        if !improved {
            return;
        }
        // The wire prefix carries exactly ceil(Plen/8) octets (RFC 8966
        // section 4.1: the Address Encodings' omitted-octets form).
        let octets = |p: &Prefix| {
            let n = (p.prefix_len as usize).div_ceil(8);
            p.addr.octets()[..n].to_vec()
        };
        let ae = if prefix.is_ipv4() { 1 } else { 2 };
        self.generated_seqno_requests.push((
            peer,
            SeqnoRequest {
                ae,
                prefix_len: prefix.prefix_len,
                prefix: octets(&prefix),
                seqno: fd_seqno.wrapping_add(1),
                // babeld's `send_unicast_multihop_request` hop count
                // (BIRD's `babel_generate_seqno_request` uses
                // `BABEL_INITIAL_HOP_COUNT`, 255).
                hop_count: 127,
                router_id: key.router_id,
                src_prefix_len: key.source.as_ref().map_or(0, |s| s.prefix.prefix_len),
                src_prefix: key
                    .source
                    .as_ref()
                    .map_or(Vec::new(), |s| octets(&s.prefix)),
            },
        ));
    }

    /// One expiry sweep (RFC 8966 section 3.2.5): routes whose re-announcement
    /// hold time lapsed are dropped, Hellos whose 1.5x interval expiry
    /// passed are shifted out of the 16-bit history bitmask (BIRD
    /// `babel_expire_hello`), and neighbours whose IHU hold time lapsed
    /// get their txcost reset to INFINITY (RFC 8966 section 3.4.2, BIRD
    /// `babel_expire_ihu`). The Hello expiry degrades the neighbour's
    /// rxcost continuously - without it, lr's history stays frozen
    /// between Hellos and rxcost doesn't reflect packet loss until the
    /// next Hello's seqno gap reveals it. Returns the Loc-RIB delta:
    /// withdrawals from route expiry or from a link cost that flipped
    /// to INFINITY. `diff` consumes the published set as it computes
    /// the delta, so every delta it produces must be returned -
    /// dropping one would leave the Loc-RIB permanently behind the
    /// runtime's view.
    pub(super) fn gc(&mut self, now_ms: u64) -> RuntimeDelta {
        // Per-neighbour expiry pass, BIRD `babel_expire_neighbors`. Within one
        // sweep a cost can only degrade: the txcost only resets toward INFINITY
        // (section 3.4.2), the Hello expiry only lowers the k-out-of-j ratio
        // (section A.1), and the RTT read is time-based - so the only flip this
        // sweep propagates is finite->INFINITY; a recovery arrives with the
        // next Hello or IHU frame, whose handlers run the same comparison
        // (section 3.4.1/section 3.4.2 both mandate the recompute after
        // arrival).
        let mut link_changed = false;
        for (peer, state) in self.peers.iter_mut() {
            // The pre-expiry cost, read BEFORE the expiries mutate the
            // neighbour: the flip must compare the pre-expiry cost
            // against the post-expiry one (reading the post-expiry
            // state on both sides mislabels every transition).
            let was_usable = Self::effective_cost(
                &state.neighbor,
                self.rtt_min_us,
                self.rtt_max_us,
                self.rtt_cost,
                now_ms,
            )
            .is_some();
            let expired_hellos = state.neighbor.expire_hellos(now_ms);
            let expired_ihu = state.neighbor.expire_ihu(now_ms);
            if !expired_hellos && !expired_ihu {
                continue;
            }
            let now_usable = Self::effective_cost(
                &state.neighbor,
                self.rtt_min_us,
                self.rtt_max_us,
                self.rtt_cost,
                now_ms,
            )
            .is_some();
            if was_usable && !now_usable {
                // Neighbour became unreachable: mark its routes
                // INFINITY (they stay cached for the hold time, so a
                // recovered link re-points them without a relearn).
                self.routes.mark_neighbor_unreachable(*peer);
                link_changed = true;
            }
        }
        // Flush the neighbours whose Hello history is fully clear -
        // BIRD's `babel_expire_neighbors` calls `babel_flush_neighbor`
        // in the same place, and babeld's `check_neighbours` flushes
        // on `reach == 0`. Their routes stay cached for the hold time
        // (the churn rationale above) and age out through
        // `routes.expire`; a peer that speaks again re-creates its
        // entry on the next Hello. Without the flush the peer table
        // grew without bound - every source address that ever sent a
        // Hello kept a `PeerState` forever.
        let dead: Vec<IpAddr> = self
            .peers
            .iter()
            .filter(|(_, state)| state.neighbor.hello_map == 0)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in dead {
            self.peers.remove(&peer);
        }
        let expired = self.routes.expire(now_ms);
        if !expired.is_empty() || link_changed {
            let mut delta = self.diff();
            if !delta.withdrawn.is_empty() && delta.withdraw_reason.is_empty() {
                // Name the actual cause: route expiry when routes aged
                // out, a link-cost flip when the sweep marked the
                // neighbour unreachable instead.
                delta.withdraw_reason = if !expired.is_empty() {
                    format!(
                        "babel route hold time expired ({} route(s) aged out at {} ms)",
                        expired.len(),
                        now_ms
                    )
                } else {
                    format!(
                        "babel neighbour unreachable (link cost INFINITY at {} ms)",
                        now_ms
                    )
                };
            }
            // The whole delta travels - including install-only deltas
            // (a cost flip that re-points routes without withdrawing
            // them): `diff` already advanced the published set, so a
            // dropped install would never reappear.
            return delta;
        }
        RuntimeDelta::default()
    }

    /// Diff the current feasible best set against the previously published
    /// set: new/changed routes are installed, disappeared ones withdrawn.
    pub(super) fn diff(&mut self) -> RuntimeDelta {
        let best = self.routes.best_routes(&self.selected);
        let current: BTreeMap<RouteKey, Route> = best
            .iter()
            .map(|r| {
                let route = self.to_rib_route(r);
                (route.key.clone(), route)
            })
            .collect();
        let new_selected: BTreeMap<RouteDest, IpAddr> =
            best.iter().map(|r| (dest_of(&r.key), r.neighbor)).collect();
        let mut delta = RuntimeDelta {
            installed: Vec::new(),
            withdrawn: Vec::new(),
            withdraw_reason: String::new(),
        };
        for (k, r) in &current {
            match self.published.get(k) {
                Some(prev) if prev == r => {}
                _ => delta.installed.push(r.clone()),
            }
        }
        for k in self.published.keys() {
            if !current.contains_key(k) {
                delta.withdrawn.push(k.clone());
            }
        }
        self.published = current;
        self.selected = new_selected;
        delta
    }

    /// The per-neighbour best set for re-advertisement on other interfaces.
    pub(super) fn reachable_routes(&self) -> Vec<BabelRoute> {
        self.routes
            .best_routes(&self.selected)
            .into_iter()
            .map(|r| r.to_babel_route())
            .collect()
    }

    /// Next hops of last resort for the current neighbour's TLVs, used by
    /// the transport to pin egress interfaces.
    pub(super) fn egress_nexthops(&self) -> (Option<IpAddr>, Option<IpAddr>) {
        let peer = self.frame_peer();
        let state = self.peers.get(&peer);
        let peer_v4 = matches!(peer, IpAddr::V4(_)).then_some(peer);
        let peer_v6 = matches!(peer, IpAddr::V6(_)).then_some(peer);
        (
            state.and_then(|s| s.next_hop_v4).or(peer_v4),
            state.and_then(|s| s.next_hop_v6).or(peer_v6),
        )
    }

    fn to_rib_route(&self, r: &PeerRoute) -> Route {
        // The Loc-RIB key family follows the destination's address family.
        let family = match r.key.destination.addr {
            IpAddr::V4(_) => NlriFamily::IPV4_UNICAST,
            IpAddr::V6(_) => NlriFamily::IPV6_UNICAST,
        };
        let peer = self.peers.get(&r.neighbor);
        let peer_v4 = matches!(r.neighbor, IpAddr::V4(_)).then_some(r.neighbor);
        let peer_v6 = matches!(r.neighbor, IpAddr::V6(_)).then_some(r.neighbor);
        let nh_v4_default = peer
            .and_then(|s| s.next_hop_v4)
            .or(peer_v4)
            .unwrap_or(r.neighbor);
        let nh_v6_default = peer
            .and_then(|s| s.next_hop_v6)
            .or(peer_v6)
            .unwrap_or(r.neighbor);
        let next_hop = match r.next_hop {
            IpAddr::V4([0, 0, 0, 0]) => nh_v4_default,
            IpAddr::V6(b) if b == [0u8; 16] => nh_v6_default,
            other => other,
        };
        // The two private path-attribute tags let the filter DSL's
        // `babel.seqno` / `babel.router_id` fields surface the source's
        // sequence number and Router-ID inside the Loc-RIB only.
        let mut attributes = lr_core::attr::Attributes::new();
        attributes.insert(lr_core::attr::Attribute {
            tag: lr_core::attr::AttrTag::raw(lr_bgp::path::AttrType::LrBabelSeqno.to_u8()),
            flags: 0x80,
            value: (u32::from(r.seqno)).to_be_bytes().to_vec(),
        });
        attributes.insert(lr_core::attr::Attribute {
            tag: lr_core::attr::AttrTag::raw(lr_bgp::path::AttrType::LrBabelRouterId.to_u8()),
            flags: 0x80,
            value: u64::from_be_bytes(r.key.router_id).to_be_bytes().to_vec(),
        });
        Route {
            key: RouteKey::new(r.key.destination, family),
            origin: RouteOrigin {
                proto: 4, // Babel adjacency tag
                peer: u64::from(u32::from_be_bytes([
                    r.key.router_id[4],
                    r.key.router_id[5],
                    r.key.router_id[6],
                    r.key.router_id[7],
                ])),
            },
            protocol: Protocol::Babel,
            preference: lr_core::rib::Preference::new(
                Protocol::Babel.default_admin_distance(),
                r.metric,
            ),
            next_hop: Some(next_hop),
            attributes,
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local() -> IpAddr {
        IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
    }

    fn peer() -> IpAddr {
        IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
    }

    /// One datagram carrying a Hello, an IHU, and (optionally) more TLVs -
    /// the shape every babel test frame uses on the wire.
    fn frame(tlvs: Vec<lr_babel::tlv::Tlv>) -> BabelFrame {
        let mut f = BabelFrame::empty();
        f.body.push(lr_babel::tlv::Tlv::new(
            lr_babel::tlv::TlvType::Hello,
            lr_babel::message::Hello::new(1, 100).encode(),
        ));
        f.body.push(lr_babel::tlv::Tlv::new(
            lr_babel::tlv::TlvType::Ihu,
            lr_babel::message::Ihu::new(96, 300).encode(),
        ));
        f.body.extend(tlvs);
        f
    }

    /// A silent neighbour's PeerState is flushed once its Hello history is
    /// fully clear - BIRD's `babel_expire_neighbors` calls
    /// `babel_flush_neighbor` in the same place and babeld's
    /// `check_neighbours` flushes on `reach == 0`. Before the flush every
    /// source address that ever sent a Hello kept its `PeerState` forever:
    /// one entry per distinct spoofed source address, never collected.
    #[test]
    fn a_silent_neighbour_is_flushed_once_its_history_clears() {
        let mut rt = BabelRuntime::new(local(), 0);
        // The peer speaks: Hello + IHU at t=0 (interval 100 cs = 1 s,
        // Hello expiry at 1.5 s).
        rt.note_peer(peer());
        rt.handle_frame(&frame(Vec::new()), 0, 0);
        assert_eq!(rt.peers.len(), 1);
        assert_ne!(rt.peers[&peer()].neighbor.hello_map, 0);
        // One second in: nothing has expired, the peer stays.
        rt.gc(1_000);
        assert_eq!(rt.peers.len(), 1, "a live neighbour is not flushed");
        // The peer goes silent: 16 expiry sweeps (one per missed Hello
        // slot) clear the single bit the history holds.
        for t in (2_000..=20_000).step_by(1_000) {
            rt.gc(t);
        }
        assert!(
            rt.peers.is_empty(),
            "a neighbour whose Hello history is fully clear is flushed"
        );
    }

    /// A flushed neighbour that speaks again is re-created by its next
    /// frame - BIRD re-creates a neighbour on the next packet the same
    /// way, so the flush costs nothing beyond the state drop.
    #[test]
    fn a_flushed_neighbour_is_recreated_by_its_next_hello() {
        let mut rt = BabelRuntime::new(local(), 0);
        rt.note_peer(peer());
        rt.handle_frame(&frame(Vec::new()), 0, 0);
        for t in (2_000..=20_000).step_by(1_000) {
            rt.gc(t);
        }
        assert!(rt.peers.is_empty());
        // The peer returns at t=21 s: the first packet re-creates the
        // entry, and the Hello/IHU pair makes it usable again.
        rt.note_peer(peer());
        rt.handle_frame(&frame(Vec::new()), 21_000, 0);
        assert_eq!(rt.peers.len(), 1);
        assert!(rt.link_cost(peer(), 21_000).is_some());
    }
}
