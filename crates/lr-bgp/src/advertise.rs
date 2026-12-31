//! Egress UPDATE generation (RFC 4271 section 5 + RFC 4456 section 3 + RFC 9234
//! section 4).
//!
//! [`BgpPeer::advertise`] converts a Loc-RIB route back into a wire UPDATE,
//! applying the per-neighbor egress rules before encoding:
//!
//! | Topology            | AS_PATH            | NEXT_HOP         | LOCAL_PREF | MED / reflection attrs |
//! |---------------------|--------------------|------------------|------------|------------------------|
//! | eBGP                | prepend local AS   | next-hop-self*   | stripped   | MED + reflection attrs stripped (section 5) |
//! | route-server client | unchanged          | preserved        | stripped   | MED kept (transparent), reflection attrs stripped |
//! | confed-external     | AS_CONFED prepend  | next-hop-self*   | injected (RFC 5065 section 5.2) | MED kept (section 5.2), reflection attrs stripped |
//! | iBGP / confed-int   | unchanged          | preserved        | injected (default 100) | kept |
//! | RR client           | unchanged          | preserved        | preserved  | kept |
//!
//! MED, ORIGINATOR_ID and CLUSTER_LIST are optional non-transitive
//! (RFC 4271 section 5) and cross no AS boundary toward a plain eBGP peer -
//! [`BgpPeer::strip_non_transitive_egress`] applies that strip before
//! the caller's export policy, so a policy `set_med` still reaches the
//! wire.
//!
//! The well-known communities of RFC 1997 section 2 gate the advertisement
//! itself: NO_ADVERTISE withholds the route everywhere, NO_EXPORT
//! outside the local confederation, NO_EXPORT_SUBCONFED outside the
//! local member-AS.
//!
//! \* `next-hop-self`: rewritten to [`PeerConfig::local_address`] when
//! configured; otherwise preserved. The per-session
//! [`PeerConfig::next_hop_policy`] knob widens or narrows the
//! role-based default - see [`crate::peer::NextHopPolicy`].
//!
//! Route-Reflector reflection (RFC 4456): when advertising to an RR client
//! the speaker adds its ORIGINATOR_ID (if not present) and prepends its
//! cluster ID to CLUSTER_LIST so loops can be detected downstream.
//!
//! The function is pure w.r.t. the route: the caller-supplied `Route` is
//! never mutated. OTC (RFC 9234) marking is applied when the local role is
//! configured and the route has no OTC yet.

use crate::fsm::BgpPeer;
use crate::message::update::{Nlri, Update};
use crate::message::BgpMessage;
use crate::path::{
    AttrType, Community, ExtendedCommunity, LocalPref, MpNextHop, MpReach, PathAttrFlags,
    PathAttribute, PathAttributes,
};
use crate::role::otc::Otc;
use crate::role::PeerRole;

use lr_core::addr::{Prefix, RouterId};
use lr_core::nlri::NlriFamily;
use lr_core::rib::Route;

// ---------------------------------------------------------------------------
// Egress packing types
//
// [`BgpPeer::advertise_batch_with_originator`] runs the per-route egress
// transformation once per route and then groups the results: two routes
// share one RFC 4271 section 4.3 UPDATE exactly when the bytes their UPDATE
// would carry are identical, which is what the key below captures.
// ---------------------------------------------------------------------------

/// Which section of the UPDATE carries the NLRI - decided per route by
/// the family, the negotiated RFC 5549 posture and the next-hop, and
/// part of the packing key (the attribute section alone does not say).
#[derive(Clone, Debug)]
enum EgressForm {
    /// Legacy IPv4 unicast: prefixes in the trailing NLRI field, the
    /// next-hop in the well-known NEXT_HOP attribute (RFC 4271 section 4.3).
    LegacyV4,
    /// MP_REACH_NLRI (RFC 4760 section 3): prefixes inside the attribute,
    /// next-hop encoded per the wire form (the RFC 5549 V4OverV6 twin
    /// included).
    Mp(MpNextHop),
    /// RFC 8277 labelled unicast: like [`EgressForm::Mp`], but every
    /// NLRI entry embeds the route's label stack ahead of the prefix.
    #[cfg(feature = "labeled_unicast")]
    Labeled {
        next_hop: MpNextHop,
        stack: lr_mpls::LabelStack,
    },
}

/// The per-route output of the egress transformation: the UPDATE's
/// attribute section and NLRI form, before any NLRI is packed in.
#[derive(Clone, Debug)]
struct EgressParts {
    /// The transformed attribute bag (per-role rewrites applied,
    /// private tags removed, stale MP_REACH/MP_UNREACH dropped).
    attrs: PathAttributes,
    family: NlriFamily,
    form: EgressForm,
}

impl EgressParts {
    /// Bytes every UPDATE pays before its first NLRI entry: the
    /// 16-octet marker, the 2-octet length, the 1-octet type, the
    /// 2-octet withdrawn-routes length and the 2-octet total path
    /// attribute length (RFC 4271 section 4.1, section 4.3).
    const FIXED_MESSAGE_BYTES: usize = 23;

    /// The attribute section's wire length - the group key's encoded
    /// bytes, so the packer's arithmetic is exactly what the encoder
    /// will emit.
    fn key_attr_len(&self) -> usize {
        crate::codec::encode_attr_section(&self.attrs).len()
    }

    /// The fixed bytes a message of this form pays beyond the
    /// attribute section and the NLRI: the MP_REACH_NLRI attribute's
    /// own header (flags, type, length) and its fixed value prefix -
    /// AFI, SAFI, next-hop length, the next-hop itself and the
    /// reserved octet, five octets plus the next-hop (RFC 4760 section 3) -
    /// for the MP and labelled forms; zero for the legacy form,
    /// whose NLRI rides the trailing section. The attribute header is
    /// accounted at its 2-octet-length form (RFC 4271 section 4.3) - an
    /// upper bound that never undershoots a small message whose
    /// value would fit the 1-octet form.
    fn fixed_message_overhead(&self) -> usize {
        match &self.form {
            EgressForm::LegacyV4 => 0,
            EgressForm::Mp(nh) => 4 + 5 + nh.encode().len(),
            #[cfg(feature = "labeled_unicast")]
            EgressForm::Labeled { next_hop, .. } => 4 + 5 + next_hop.encode().len(),
        }
    }

    /// One NLRI entry's wire size under the given framing: the
    /// prefix-length octet plus the prefix octets, the RFC 7911 path
    /// identifier when Add-Path is active, and - for RFC 8277 labelled
    /// unicast - the 3-octet-per-label stack ahead of the prefix.
    fn nlri_wire_len(&self, entry: &Nlri, add_path: bool) -> usize {
        let mut size =
            if add_path { 4 } else { 0 } + 1 + (entry.prefix.prefix_len as usize).div_ceil(8);
        #[cfg(feature = "labeled_unicast")]
        if let EgressForm::Labeled { stack, .. } = &self.form {
            size += stack.len() * 3;
        }
        size
    }
}

/// The batch-packing key: everything an UPDATE would carry besides the
/// NLRI list itself. Equal keys mean byte-identical UPDATE bodies for
/// any NLRI list - the receiver cannot tell two packed entries apart
/// from two messages carrying the same pair.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct EgressGroupKey {
    /// The NLRI-carrying form (discriminant only; the payload below
    /// carries the wire inputs it embeds).
    kind: EgressFormKind,
    family: NlriFamily,
    /// MP forms: the wire next-hop bytes ([`MpNextHop::encode`]).
    next_hop: Vec<u8>,
    /// Labelled unicast: the label stack embedded in every NLRI entry.
    #[cfg(feature = "labeled_unicast")]
    stack: lr_mpls::LabelStack,
    /// The wire-encoded attribute section, under the encoder's own
    /// private-tag skip rule - equality here is equality of what the
    /// peer receives.
    attrs: Vec<u8>,
}

/// The form discriminant the group key hashes on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum EgressFormKind {
    LegacyV4,
    Mp,
    #[cfg(feature = "labeled_unicast")]
    Labeled,
}

impl EgressGroupKey {
    fn of(parts: &EgressParts) -> Self {
        let (kind, next_hop, stack) = match &parts.form {
            EgressForm::LegacyV4 => (EgressFormKind::LegacyV4, Vec::new(), None),
            EgressForm::Mp(nh) => (EgressFormKind::Mp, nh.encode(), None),
            #[cfg(feature = "labeled_unicast")]
            EgressForm::Labeled { next_hop, stack } => (
                EgressFormKind::Labeled,
                next_hop.encode(),
                Some(stack.clone()),
            ),
        };
        Self {
            kind,
            family: parts.family,
            next_hop,
            #[cfg(feature = "labeled_unicast")]
            stack: stack.unwrap_or_default(),
            attrs: crate::codec::encode_attr_section(&parts.attrs),
        }
    }
}

/// One packing group: the shared egress form and the route indices
/// that produced it.
struct EgressGroup {
    parts: EgressParts,
    routes: Vec<usize>,
}

impl BgpPeer {
    /// RFC 4760 section 8: both speakers advertise the MP address family.
    fn multiprotocol_family_active(&self, family: NlriFamily) -> bool {
        self.cfg.mp_families.contains(&family)
            && self
                .peer_capabilities()
                .iter()
                .any(|cap| cap.as_multiprotocol() == Some((family.afi, family.safi)))
    }

    /// RFC 8950 section 4: next-hop encoding does not enable an address family.
    fn ipv4_over_ipv6_active(&self) -> bool {
        self.extended_next_hop_for(1, 1, 2)
            && self.multiprotocol_family_active(NlriFamily::IPV4_UNICAST)
    }

    /// Advertise a route to this peer. Applies egress rules, encodes the
    /// UPDATE and appends it to the outbound buffer. Returns `false` (and
    /// sends nothing) when the route is not advertisable to this peer -
    /// e.g. an iBGP-learned route to a non-client iBGP peer.
    ///
    /// Equivalent to [`BgpPeer::advertise_with_originator`] with
    /// `originator_bgp_id = None` and `origin_is_rr_client = false`: when
    /// reflecting to an RR-client the ORIGINATOR_ID attribute falls back
    /// to the local speaker's BGP Identifier, and the route is assumed
    /// not to come from an RR client of this speaker. The router
    /// instance - which knows the source peer's BGP Identifier and
    /// client flag - should call
    /// [`BgpPeer::advertise_with_originator`] instead so the
    /// ORIGINATOR_ID carries the actual originator per RFC 4456 section 8 and
    /// the section 6 reflection rules see the client flag.
    pub fn advertise(&mut self, route: &Route) -> bool {
        self.advertise_with_originator(route, None, false)
    }

    /// Advertise a route to this peer with an explicit ORIGINATOR_ID source
    /// (RFC 4456 section 8) and RR-client origin flag (RFC 4456 section 6).
    /// Like [`BgpPeer::advertise`] but, when reflecting a route to an RR-client
    /// and the route does not already carry an ORIGINATOR_ID, stamps
    /// `originator_bgp_id` instead of the local speaker's BGP Identifier.
    ///
    /// Per RFC 4456 section 8 the ORIGINATOR_ID carries "the BGP Identifier of
    /// the originator of the route in the local AS" - i.e. the source
    /// router that originated the route into iBGP, NOT the route
    /// reflector's own identifier. The caller (typically the router
    /// instance) is responsible for supplying the source peer's BGP
    /// Identifier for an iBGP-learned route, or `None` for a locally
    /// originated route (in which case the local speaker is itself the
    /// originator and the local BGP Identifier is the correct value).
    ///
    /// `origin_is_rr_client` says the route was learned from a peer
    /// this speaker configured as an RR client, so RFC 4456 section 6 rule 2
    /// applies: the speaker reflects the route to its non-client iBGP
    /// peers as well as its clients.
    ///
    /// When `originator_bgp_id` is `None` the ORIGINATOR_ID falls back to
    /// the local speaker's BGP Identifier - preserving the historical
    /// [`BgpPeer::advertise`] behaviour for callers that have not yet
    /// been wired with the source-peer lookup. When the route already
    /// carries an ORIGINATOR_ID the existing value is preserved (RFC
    /// 4456 section 8: "A BGP speaker SHOULD NOT create an ORIGINATOR_ID
    /// attribute if one already exists").
    pub fn advertise_with_originator(
        &mut self,
        route: &Route,
        originator_bgp_id: Option<RouterId>,
        origin_is_rr_client: bool,
    ) -> bool {
        let Some(parts) = self.egress_parts(route, originator_bgp_id, origin_is_rr_client) else {
            return false;
        };
        let nlri = [Nlri::new(route.path_id, route.key.prefix)];
        self.send_egress_update(&parts, &nlri)
    }

    /// Advertise a batch of routes to this peer, packing
    /// attribute-sharing routes into shared UPDATEs per RFC 4271 section 4.3:
    /// an UPDATE's NLRI field carries a list of prefixes that all share
    /// the message's path attributes - the shape FRR's announce queue
    /// and BIRD's TX buffer already emit for a table dump. Routes whose
    /// egress attribute sections, address family, next-hop encoding
    /// and (for RFC 8277 labelled unicast) label stack are identical
    /// share one message, and each shared message is filled up to the
    /// session's message ceiling (RFC 4271 section 4.1 4096 octets, RFC 8654
    /// section 3 65535 with Extended Message) before the next one opens.
    ///
    /// Every route still runs the full [`Self::advertise`] egress
    /// pipeline individually - gates, per-role attribute transforms,
    /// RFC 7911 path identifiers - so a mixed batch produces exactly
    /// the wire content the per-route calls would, minus the redundant
    /// per-message headers.
    ///
    /// `originator_of` supplies the RFC 4456 section 8 ORIGINATOR_ID source
    /// and section 6 RR-client origin flag per route (the same inputs
    /// [`BgpPeer::advertise_with_originator`] takes), so a dump that
    /// mixes source sessions still stamps each route's real
    /// originator.
    ///
    /// Returns the indices into `routes` whose advertisement went out.
    /// A route gated out of egress - iBGP split horizon, the RFC 9234
    /// section 5 OTC role rule, RFC 8326 LLGR, the RFC 1997 section 2
    /// communities, no usable next-hop for the family - is not
    /// returned, and neither is a route whose UPDATE the codec refuses,
    /// so the caller records Adj-RIB-Out state for exactly the subset
    /// that reached the wire.
    pub fn advertise_batch_with_originator(
        &mut self,
        routes: &[Route],
        originator_of: impl Fn(&Route) -> (Option<RouterId>, bool),
    ) -> Vec<usize> {
        if !self.is_established() {
            return Vec::new();
        }
        // Groups keyed by the exact bytes an UPDATE would carry: the
        // wire-encoded attribute section plus the form inputs (family,
        // next-hop encoding, label stack) that frame the NLRI. Two
        // routes with one key produce byte-identical UPDATE bodies for
        // any NLRI list, so sharing a message is unobservable to the
        // receiver beyond the saved per-message headers.
        let mut groups: Vec<EgressGroup> = Vec::new();
        let mut index: std::collections::HashMap<EgressGroupKey, usize> =
            std::collections::HashMap::new();
        for (i, route) in routes.iter().enumerate() {
            let (originator, origin_is_rr_client) = originator_of(route);
            let Some(parts) = self.egress_parts(route, originator, origin_is_rr_client) else {
                continue;
            };
            let key = EgressGroupKey::of(&parts);
            match index.get(&key) {
                Some(&slot) => groups[slot].routes.push(i),
                None => {
                    index.insert(key, groups.len());
                    groups.push(EgressGroup {
                        parts,
                        routes: vec![i],
                    });
                }
            }
        }
        let mut announced: Vec<usize> = Vec::new();
        for group in &groups {
            // Pack the group's NLRI into messages that fit the
            // negotiated ceiling. The fixed cost every message pays is
            // the 19-octet header, the two section length fields, the
            // attribute section and (MP forms) the NLRI-carrying
            // attribute's own header and fixed value prefix; the
            // per-entry cost is the NLRI wire size under the session's
            // Add-Path framing.
            let family = group.parts.family;
            let add_path = self.add_path_tx_for(family);
            let ceiling = self.codec.max_len() as usize;
            let fixed = EgressParts::FIXED_MESSAGE_BYTES
                + group.parts.key_attr_len()
                + group.parts.fixed_message_overhead();
            let mut batch: Vec<Nlri> = Vec::new();
            let mut used = fixed;
            // `batch_from` tracks where the current batch starts in
            // `group.routes`, so the per-batch send result maps back
            // to exactly the routes that batch carried: a refused
            // batch (an attribute section the codec will not encode)
            // withholds its own routes, not the group's.
            let mut batch_from = 0;
            for (pos, &i) in group.routes.iter().enumerate() {
                let nlri = Nlri::new(routes[i].path_id, routes[i].key.prefix);
                let size = group.parts.nlri_wire_len(&nlri, add_path);
                if !batch.is_empty() && used + size > ceiling {
                    if self.send_egress_update(&group.parts, &batch) {
                        announced.extend_from_slice(&group.routes[batch_from..pos]);
                    }
                    batch.clear();
                    used = fixed;
                    batch_from = pos;
                }
                batch.push(nlri);
                used += size;
            }
            if !batch.is_empty() && self.send_egress_update(&group.parts, &batch) {
                announced.extend_from_slice(&group.routes[batch_from..]);
            }
        }
        announced
    }

    /// The per-route egress transformation of [`Self::advertise`]:
    /// every gate (split horizon, OTC, LLGR, communities, next-hop
    /// usability) and every per-role attribute rewrite, ending in the
    /// attribute section and NLRI form one UPDATE needs. `None` is the
    /// "do not advertise this route to this peer" answer. Split out of
    /// [`Self::advertise_with_originator`] so the batch packer can run
    /// the same transformation per route and then group the results.
    fn egress_parts(
        &mut self,
        route: &Route,
        originator_bgp_id: Option<RouterId>,
        origin_is_rr_client: bool,
    ) -> Option<EgressParts> {
        if !self.is_established() || !self.update_family_active(route.key.family) {
            return None;
        }
        let topo = self.cfg.compute_topology();

        // iBGP split-horizon (RFC 4271 section 10) with the RFC 4456 section 6
        // reflection carve-outs. A route learned from an iBGP peer is
        // re-advertised to another iBGP peer only when THIS speaker is
        // configured as a route reflector AND either the target is an
        // RR client (section 6 rule 1: non-client origins reflect to all
        // clients) or the route was learned FROM a client (section 6 rule 2:
        // client origins reflect to every iBGP peer, clients and
        // non-clients alike). A non-reflector never reflects - the old
        // gate keyed only on the target's `rr_client` flag, so a
        // non-RR speaker forwarded iBGP routes to a peer merely
        // labelled `route_reflector_client` and, because the stamp
        // gate below also required `enabled`, did so WITHOUT the
        // ORIGINATOR_ID/CLUSTER_LIST loop-detection attributes.
        let learned_internal =
            route.origin.proto == 1 && route.protocol == lr_core::rib::Protocol::Bgp;
        let reflector = self.cfg.route_reflector.enabled;
        if learned_internal
            && topo.role.is_internal()
            && !(reflector && (topo.rr_client || origin_is_rr_client))
        {
            return None;
        }

        // OTC (RFC 9234 section 5 egress rule 2): a route that already carries
        // an OTC attribute MUST NOT be propagated to Providers, Peers, or RSes
        // - it may go only to Customers and RS-clients. The rule is stated
        // relative to a configured role (section 4), so a session with no role
        // passes the route through with its OTC intact; the withhold only fires
        // when `topo.otc` names one of the upstream roles. Each withhold is
        // counted on the peer for the once-per-session notice the router
        // surfaces.
        //
        // section 5's final paragraph scopes both egress rules to the
        // unicast IPv4/IPv6 families - BIRD gates the same way
        // (`bgp_channel_is_role_applicable`) and so does FRR
        // (`bgp_check_role_applicability`). A labelled-unicast or
        // multicast route never trips the withhold, whatever its
        // attributes carry.
        let otc_applies = matches!(
            route.key.family,
            NlriFamily::IPV4_UNICAST | NlriFamily::IPV6_UNICAST
        );
        let mut attrs: PathAttributes = route.attributes.clone().into();
        let route_otc = attrs.get(AttrType::Otc).and_then(|a| Otc::decode(&a.value));
        if otc_applies
            && !crate::role::otc::otc_can_advertise(route_otc.unwrap_or(Otc(0)), topo.otc)
        {
            self.otc_withheld += 1;
            return None;
        }
        // RFC 9234 section 5 egress rule 1: a route advertised to a Customer,
        // a Peer, or an RS-Client (when this speaker is the RS) that
        // does not carry OTC yet is tagged with the local AS, so every
        // speaker downstream of the marking point keeps it inside the
        // customer cone. `topo.otc` is the local role relative to this
        // peer: Provider = the peer is our customer, Peer = a peer,
        // RouteServer = the peer is our RS client.
        //
        // The value follows section 5's confederation clause: an OTC added on
        // egress from the AS Confederation carries the Confederation
        // Identifier, never a Member-AS number. The marking point at
        // that boundary is a plain eBGP session, so a confederation
        // member advertising beyond the confederation stamps the
        // identifier; every other session type (iBGP and the member-to-
        // member sessions, where the procedures are not recommended)
        // stamps the configured local AS. BIRD computes the same value
        // as `public_as`.
        if otc_applies
            && !attrs.has_otc()
            && matches!(
                topo.otc,
                crate::role::OtcRole::Provider
                    | crate::role::OtcRole::Peer
                    | crate::role::OtcRole::RouteServer
            )
        {
            let marked_as = if topo.role == PeerRole::Ebgp {
                self.cfg
                    .confederation
                    .as_ref()
                    .and_then(|c| c.external_as())
                    .unwrap_or(self.cfg.local_as.0)
            } else {
                self.cfg.local_as.0
            };
            attrs.insert(PathAttribute::new(
                PathAttrFlags::new().set_optional(true).set_transitive(true),
                AttrType::Otc,
                Otc::new(marked_as).encode().to_vec(),
            ));
        }

        // RFC 9494 section 4.3: a long-lived stale route (LLGR_STALE) must not
        // be advertised to a neighbor that did not advertise the LLGR
        // capability. The community itself is passed through untouched for
        // neighbors that did - section 4.3 forbids stripping LLGR_STALE.
        if attrs.has_community(Community::LLGR_STALE) && !self.llgr_negotiated() {
            return None;
        }

        // --- Well-known communities (RFC 1997 section 2) ---
        // NO_ADVERTISE withholds the route from every peer. NO_EXPORT
        // withholds it outside the local confederation: a plain eBGP peer
        // or a route-server client, but never a confederation member.
        // NO_EXPORT_SUBCONFED withholds it outside the local member-AS:
        // eBGP peers, route-server clients and confederation-external
        // peers. BIRD enforces the same three gates in `bgp_export_ok`
        // and FRR in `bgp_community_filter`; NOPEER (RFC 3765, obsoleted
        // by RFC 9234's OTC) is enforced by neither and by nothing here.
        if attrs.has_community(Community::NO_ADVERTISE) {
            return None;
        }
        if attrs.has_community(Community::NO_EXPORT) && matches!(topo.role, PeerRole::Ebgp) {
            return None;
        }
        if attrs.has_community(Community::NO_EXPORT_SUBCONFED)
            && matches!(topo.role, PeerRole::Ebgp | PeerRole::ConfederationExternal)
        {
            return None;
        }

        // Exchange plane (feature `exchange-plane`): attach the
        // record-set attribute (or forward the received type-251
        // forwarding material) after every early-return egress gate -
        // only UPDATEs that actually go out carry records, and
        // withdrawals/EoR never do (design section 4: attached to NLRI-carrying
        // UPDATEs).
        #[cfg(feature = "exchange-plane")]
        self.attach_exchange_plane(&mut attrs, route);

        // --- AS_PATH ---
        // RFC 5065 section 4.1 governs confederation egress:
        //  (b) to a peer in another Member-AS (ConfederationExternal) the
        //      local AS is prepended as an AS_CONFED_SEQUENCE;
        //  (c)(1) to a peer outside the confederation every AS_CONFED_*
        //      segment is stripped first, and the confederation identifier (RFC
        //      5065 section 4) - not the private Member-AS - is prepended as an
        //      AS_SEQUENCE.
        // A route-server client keeps the AS_PATH untouched (RFC 7947 section
        // 2.1).
        let mut as_path = attrs.as_path().unwrap_or_default();
        if topo.role.prepends_as_path() && !topo.rs_client {
            match topo.role {
                PeerRole::ConfederationExternal => {
                    // section 4.1(b): record the local sub-AS in a confed
                    // segment that is invisible outside the confederation.
                    as_path.prepend_confed(self.cfg.local_as);
                }
                PeerRole::Ebgp => {
                    if let Some(confed) = &self.cfg.confederation {
                        // section 4.1(c)(1): confederation-private segments
                        // must not leak past the confederation boundary.
                        as_path.strip_confed();
                        // section 4: announce the confederation identifier.
                        let external = confed.external_as().unwrap_or(self.cfg.local_as.0);
                        as_path.prepend(lr_core::addr::Asn(external));
                    } else {
                        as_path.prepend(self.cfg.local_as);
                    }
                }
                // Ibgp / ConfederationInternal never prepend (the
                // `prepends_as_path` guard above is false for them, but
                // exhaustiveness keeps the match future-proof).
                _ => {}
            }
        }
        attrs.remove(AttrType::AsPath);
        attrs.remove(AttrType::As4Path);
        // RFC 6793 section 4.1/section 4.2.2: the wire width follows the
        // session's negotiated four-octet-AS state (computed at the OPEN
        // exchange), not the configured knob. A four-octet-capable speaker
        // paired with a two-octet-only peer downgrades to the 2-byte encoding -
        // the OLD speaker cannot parse a 4-byte AS_PATH, and the previous
        // knob-driven choice sent it anyway.
        let negotiated_asn4 = self.codec.asn4_active();
        attrs.insert(PathAttribute::new(
            PathAttrFlags::new().set_transitive(true),
            AttrType::AsPath,
            if negotiated_asn4 {
                as_path.encode_4()
            } else {
                as_path.encode_2()
            },
        ));
        if !negotiated_asn4 && !as_path.all_mappable() {
            // RFC 6793 section 4.2.2: toward an OLD speaker the AS4_PATH
            // carries the four-octet AS numbers the 2-byte AS_PATH
            // represents as AS_TRANS. It is sent exactly when the
            // path is not fully mappable, with the AS_CONFED_*
            // segments excluded.
            let as4 = as_path.without_confed_segments();
            if !as4.segments.is_empty() {
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_optional(true).set_transitive(true),
                    AttrType::As4Path,
                    as4.encode_4(),
                ));
            }
        }

        // --- AGGREGATOR (RFC 6793 section 4.1/section 4.2.2) ---
        // The bag carries the aggregating node once, as the canonical
        // four-octet AGGREGATOR (the ingress normalization and the
        // local aggregate origination both store that form). Egress
        // renders it at the session's AS width:
        //  - NEW speaker: the four-octet AGGREGATOR body; the
        //    AS4_AGGREGATOR is never carried between NEW speakers
        //    (section 4.1).
        //  - OLD speaker, mappable AS: the two-octet body, and the
        //    AS4_AGGREGATOR MUST NOT be sent (section 4.2.2).
        //  - OLD speaker, non-mappable AS: the two-octet body with
        //    AS_TRANS plus the AS4_AGGREGATOR carrying the
        //    four-octet value (section 4.2.2).
        attrs.remove(AttrType::As4Aggregator);
        if let Some(agg) = attrs.aggregator() {
            attrs.remove(AttrType::Aggregator);
            if negotiated_asn4 {
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_optional(true).set_transitive(true),
                    AttrType::Aggregator,
                    agg.encode_4().to_vec(),
                ));
            } else if agg.asn.0 <= 0xffff {
                let mut body = Vec::with_capacity(6);
                body.extend_from_slice(&(agg.asn.0 as u16).to_be_bytes());
                body.extend_from_slice(&agg.speaker);
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_optional(true).set_transitive(true),
                    AttrType::Aggregator,
                    body,
                ));
            } else {
                let mut body = Vec::with_capacity(6);
                body.extend_from_slice(&(crate::path::as_path::AS_TRANS as u16).to_be_bytes());
                body.extend_from_slice(&agg.speaker);
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_optional(true).set_transitive(true),
                    AttrType::Aggregator,
                    body,
                ));
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_optional(true).set_transitive(true),
                    AttrType::As4Aggregator,
                    agg.encode_4().to_vec(),
                ));
            }
        }

        // --- LOCAL_PREF: iBGP and the confederation interior
        // (RFC 4271 section 5.1.4 / section 9.1.2.2, RFC 5065 section 5.2) ---
        // LOCAL_PREF is well-known discretionary -> optional bit MUST be 0.
        // Peers such as BIRD/FRR validate well-known attribute flags and
        // reset the session on a malformed optional bit. RFC 5065 section 5.2
        // lifts the restriction against sending LOCAL_PREF to a peer in
        // a neighboring member AS of the same confederation, so the
        // attribute crosses that boundary too - the confederation-wide
        // metric propagates instead of degrading to per-member-AS
        // preferences the moment a route crosses a member-AS line.
        if matches!(
            topo.role,
            PeerRole::Ibgp | PeerRole::ConfederationInternal | PeerRole::ConfederationExternal
        ) {
            if attrs.local_pref().is_none() {
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_transitive(true),
                    AttrType::LocalPref,
                    LocalPref(100).encode().to_vec(),
                ));
            }
        } else {
            attrs.remove(AttrType::LocalPref);
        }
        // RFC 4271 section 5: the optional non-transitive reflection
        // attributes cross no AS boundary. BIRD's
        // `bgp_export_originator_id` / `bgp_export_cluster_list`
        // unset both toward every peer outside the local member-AS;
        // FRR's `subgroup_announce_check` clears them on every
        // non-iBGP->iBGP direction. A route-server client keeps
        // nothing either - RFC 7947 section 2.5 transparency covers
        // AS_PATH / NEXT_HOP / MED, not the reflection attributes
        // of a member-AS the client is not part of.
        if !matches!(topo.role, PeerRole::Ibgp | PeerRole::ConfederationInternal) {
            attrs.remove(AttrType::OriginatorId);
            attrs.remove(AttrType::ClusterList);
        }

        // --- NEXT_HOP ---
        // RFC 5549: when (1, 1, 2) is negotiated and our local source is
        // IPv6, IPv4 NLRI egress rewrites NEXT_HOP to a 16-byte IPv6
        // address. Without ENH the peer would reject the IPv6 next-hop,
        // so we fall back to the original IPv4 next-hop (or skip the
        // route if none exists).
        let mut next_hop = route
            .next_hop
            .or_else(|| attrs.next_hop().map(|n| n.to_ip()));
        // FRR `neighbor X next-hop-self [force]` / BIRD `next hop self`
        // / `next hop keep`: the per-session policy widens or narrows
        // the role-based rewrite. FRR's plain form stops short of the
        // iBGP-learned-to-iBGP case (`bgp_route.c`'s `ibgp_to_ibgp`);
        // `force` covers it, `preserve` disables every rewrite (the
        // `attribute-unchanged next-hop` / route-server posture).
        let ibgp_to_ibgp = learned_internal && topo.role.is_internal();
        let rewrite_next_hop = match self.cfg.next_hop_policy {
            crate::peer::NextHopPolicy::Preserve => false,
            crate::peer::NextHopPolicy::Role => topo.role.rewrites_next_hop() && !topo.rs_client,
            crate::peer::NextHopPolicy::SelfAddress => !ibgp_to_ibgp,
            crate::peer::NextHopPolicy::Force => true,
        };
        if rewrite_next_hop {
            if let Some(local) = self.cfg.local_address {
                let enh_ipv4_over_v6 =
                    route.key.family == NlriFamily::IPV4_UNICAST && self.ipv4_over_ipv6_active();
                match (local, route.key.family, enh_ipv4_over_v6) {
                    // IPv6 NLRI with an IPv6 local source: next-hop-self
                    // rewrites the MP_REACH next-hop to the local IPv6.
                    (lr_core::addr::IpAddr::V6(_), NlriFamily::IPV6_UNICAST, _) => {
                        next_hop = Some(local);
                    }
                    // IPv4 NLRI + ENH negotiated + IPv6 local source: the
                    // well-known NEXT_HOP attribute carries a 16-byte IPv6.
                    (lr_core::addr::IpAddr::V6(_), NlriFamily::IPV4_UNICAST, true) => {
                        attrs.remove(AttrType::NextHop);
                        attrs.insert(Self::next_hop_attr(local));
                        next_hop = Some(local);
                    }
                    // IPv4 NLRI + IPv4 local source: classic next-hop-self.
                    (lr_core::addr::IpAddr::V4(_), NlriFamily::IPV4_UNICAST, _) => {
                        attrs.remove(AttrType::NextHop);
                        attrs.insert(Self::next_hop_attr(local));
                        next_hop = Some(local);
                    }
                    // IPv4 NLRI + IPv6 local source without ENH: leave the
                    // route's IPv4 next-hop intact (or skip if none).
                    (lr_core::addr::IpAddr::V6(_), NlriFamily::IPV4_UNICAST, false) => {}
                    // IPv6 NLRI with an IPv4 local source: an IPv4 next-hop is
                    // invalid for AFI=2 MP_REACH (RFC 4760 section 3 requires
                    // 16/32-byte next-hops), so keep the route's original
                    // next-hop instead of rewriting it to the IPv4 source.
                    (lr_core::addr::IpAddr::V4(_), NlriFamily::IPV6_UNICAST, _) => {}
                    // Other MP-BGP families with a matching-family local
                    // source: rewrite the MP_REACH next-hop accordingly.
                    (lr_core::addr::IpAddr::V4(_), _, _) | (lr_core::addr::IpAddr::V6(_), _, _) => {
                        next_hop = Some(local);
                    }
                }
            }
        } else if next_hop.is_none() && route.origin.proto == 2 {
            // Locally originated route (proto 2) advertised to an
            // internal peer: egress preserves the route's NEXT_HOP
            // (RFC 4271 section 10), but a route with none would leave the
            // UPDATE without the mandatory NEXT_HOP attribute (section 6.3)
            // and the peer would discard it. Synthesize our own
            // address - section 5.1.3's "address of the router that should
            // be used as the next hop" for self-originated routes.
            if let Some(local) = self.cfg.local_address {
                match (local, route.key.family) {
                    (lr_core::addr::IpAddr::V4(_), NlriFamily::IPV4_UNICAST) => {
                        attrs.remove(AttrType::NextHop);
                        attrs.insert(Self::next_hop_attr(local));
                        next_hop = Some(local);
                    }
                    (lr_core::addr::IpAddr::V6(_), NlriFamily::IPV6_UNICAST) => {
                        next_hop = Some(local);
                    }
                    _ => {}
                }
            }
        }

        // --- Link-Local Next Hop (draft-ietf-idr-linklocal-capability-06) ---
        // A link-local-only next hop may cross only a directly attached
        // session - either one that negotiated the capability (section 4, the
        // draft's opt-in for a non-link-local transport), or one whose
        // transport is itself link-local (RFC 2545 section 3, where the peer is
        // by definition on the same link and the fe80:: next-hop is
        // resolvable without any capability - the form BIRD and FRR
        // both accept on fe80:: sessions). A route reflector must
        // rewrite it to its own address for clients that are not
        // provably on the originator's segment; without an interface
        // map, any third-party iBGP advertisement is rewritten or
        // withheld. When no next hop survives, the route is not
        // advertised (treat-as-withdraw).
        if let Some(lr_core::addr::IpAddr::V6(b)) = next_hop {
            if crate::extensions::link_local_next_hop::is_link_local(&b) {
                if !self.link_local_next_hop_allowed() {
                    return None;
                }
                if topo.rs_client || (topo.role.is_internal() && route.origin.proto != 2) {
                    match self.cfg.local_address {
                        Some(local @ lr_core::addr::IpAddr::V6(_)) => next_hop = Some(local),
                        _ => return None,
                    }
                }
            }
        }

        // --- Route-Reflector reflection attributes (RFC 4456 section 8) ---
        // ORIGINATOR_ID and CLUSTER_LIST are optional non-transitive
        // (RFC 4456 section 5): optional=1, transitive=0 -> 0x80.
        //
        // Gating: `route_reflector.enabled` says *this speaker* is
        // itself a route reflector - a non-reflector never stamps
        // (RFC 4456 section 3 makes reflection a per-speaker behaviour; no
        // cluster is defined for a non-reflector). Within a reflector,
        // the attributes ride every REFLECTED UPDATE: to a client
        // (section 6 rules 1 and 2), and - the case the old gate missed - to
        // a NON-client iBGP peer receiving a client's route (section 6 rule
        // 2), where section 8's "When an RR reflects a route, it MUST
        // prepend the local CLUSTER_ID to the CLUSTER_LIST" is the
        // downstream clusters' loop-detection input. An eBGP-learned
        // or locally-originated route to a non-client is a plain
        // advertisement, not a reflection, and stays unstamped.
        if self.cfg.route_reflector.enabled
            && topo.role.is_internal()
            && (topo.rr_client || learned_internal)
        {
            let cluster = self
                .cfg
                .route_reflector
                .effective_cluster_id(self.cfg.local_bgp_id);
            // ORIGINATOR_ID (RFC 4456 section 8): the BGP Identifier of the
            // originator of the route in the local AS - i.e. the source
            // router that originated the route into iBGP, NOT the
            // route reflector's own identifier. `originator_bgp_id`
            // (passed by the router instance, which tracks the source
            // peer's BGP Identifier) is the source-peer value; when the
            // caller has not wired that lookup, fall back to the local
            // speaker's BGP Identifier (the historical behaviour, and
            // the correct value for a locally-originated route where
            // the local speaker is itself the originator). An existing
            // ORIGINATOR_ID is preserved verbatim - RFC 4456 section 8: "A
            // BGP speaker SHOULD NOT create an ORIGINATOR_ID attribute
            // if one already exists".
            if attrs.get(AttrType::OriginatorId).is_none() {
                let originator = originator_bgp_id.unwrap_or(self.cfg.local_bgp_id);
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_optional(true),
                    AttrType::OriginatorId,
                    originator.to_v4_bytes().to_vec(),
                ));
            }
            // CLUSTER_LIST: prepend our cluster ID for loop detection.
            let mut list: Vec<u32> = attrs
                .get(AttrType::ClusterList)
                .map(|a| {
                    a.value
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                        .collect()
                })
                .unwrap_or_default();
            list.insert(0, cluster.0);
            let mut bytes = Vec::with_capacity(list.len() * 4);
            for c in &list {
                bytes.extend_from_slice(&c.to_be_bytes());
            }
            attrs.insert(PathAttribute::new(
                PathAttrFlags::new().set_optional(true),
                AttrType::ClusterList,
                bytes,
            ));
        }

        // --- NLRI form --- Which section of the UPDATE carries this family
        // decides what the message looks like and which routes may share it:
        // legacy IPv4 puts the prefixes in the trailing NLRI field, every other
        // family packs them inside MP_REACH_NLRI (RFC 4760 section 3), and RFC
        // 8277 labelled unicast embeds the label stack ahead of each prefix.
        // The stale MP_REACH/MP_UNREACH of a previous family form never rides
        // along (RFC 4760 section 3/section 4): a peer would otherwise receive
        // foreign-family NLRI in the same UPDATE.
        let family = route.key.family;
        attrs.remove(AttrType::MpReachNlri);
        attrs.remove(AttrType::MpUnreachNlri);

        #[cfg(feature = "labeled_unicast")]
        let labeled: Option<EgressForm> = if family.is_labeled_unicast() {
            // RFC 8277 labelled-unicast: the NLRI carries the label
            // stack before the prefix. Pull the stack from the route's
            // private `LrMplsLabelStack` attribute (set by the FSM on
            // receive or by `originate_labeled` on the local side).
            // Skip advertisement when the route carries no label stack
            // - a label-less labelled route is a consistency
            // violation, not something to send on the wire.
            let stack = attrs.label_stack()?;
            let nh = match next_hop {
                Some(lr_core::addr::IpAddr::V4(b)) => MpNextHop::V4(b),
                Some(lr_core::addr::IpAddr::V6(b))
                    if crate::extensions::link_local_next_hop::is_link_local(&b) =>
                {
                    MpNextHop::V6LinkLocal(b)
                }
                Some(lr_core::addr::IpAddr::V6(b)) => MpNextHop::V6Global(b),
                None => return None,
            };
            attrs.remove(AttrType::NextHop);
            attrs.remove(AttrType::LrMplsLabelStack); // never sent on wire
            Some(EgressForm::Labeled {
                next_hop: nh,
                stack,
            })
        } else {
            None
        };

        let form = if let Some(form) = labeled {
            form
        } else if family == NlriFamily::IPV4_UNICAST
            && matches!(next_hop, Some(lr_core::addr::IpAddr::V6(_)))
            && self.ipv4_over_ipv6_active()
        {
            // RFC 5549: when (1, 1, 2) is negotiated and the next-hop
            // is IPv6, IPv4 NLRI is carried by MP_REACH_NLRI
            // (AFI=1, SAFI=1) with a 16-byte IPv6 next-hop. BIRD 2.x
            // rejects a 16-byte well-known NEXT_HOP attribute even with
            // ENH negotiated, so MP_REACH is the interoperable form.
            // The guard above narrows `next_hop` to
            // `Some(IpAddr::V6(_))`; `let`-`else` makes the proof
            // local at the type level - no inline `match` whose `_`
            // arm can rot if the guard is ever refactored.
            let Some(lr_core::addr::IpAddr::V6(b)) = next_hop else {
                unreachable!("the guard narrowed next_hop to Some(V6)");
            };
            attrs.remove(AttrType::NextHop);
            EgressForm::Mp(MpNextHop::V4OverV6(b))
        } else if family == NlriFamily::IPV4_UNICAST {
            // RFC 4271 section 5.1.3: NEXT_HOP is four octets for IPv4 NLRI.
            // A 16-octet IPv6 next-hop is legal only with RFC 5549 /
            // RFC 8950 Extended Next-Hop (1,1,2) negotiated - that case
            // took the MP_REACH branch above. Without it we must not
            // emit a 16-octet well-known NEXT_HOP (BIRD and FRR reject
            // it), nor an UPDATE with no NEXT_HOP at all (RFC 4271
            // section 6.3). Withhold the route; the caller then skips the
            // Adj-RIB-Out entry.
            match next_hop {
                Some(lr_core::addr::IpAddr::V4(b)) => {
                    if attrs.get(AttrType::NextHop).is_none() {
                        attrs.insert(Self::next_hop_attr(lr_core::addr::IpAddr::V4(b)));
                    }
                    EgressForm::LegacyV4
                }
                Some(lr_core::addr::IpAddr::V6(_)) | None => return None,
            }
        } else {
            let nh = match next_hop {
                Some(lr_core::addr::IpAddr::V4(b)) => MpNextHop::V4(b),
                Some(lr_core::addr::IpAddr::V6(b))
                    if crate::extensions::link_local_next_hop::is_link_local(&b) =>
                {
                    MpNextHop::V6LinkLocal(b)
                }
                Some(lr_core::addr::IpAddr::V6(b)) => MpNextHop::V6Global(b),
                None => return None, // cannot encode MP_REACH without next-hop
            };
            EgressForm::Mp(nh)
        };

        Some(EgressParts {
            attrs,
            family,
            form,
        })
    }

    /// Build and queue the UPDATE one egress group produces for
    /// `nlri`: the transformed attribute section plus the packed NLRI
    /// in the form the family dictates. Returns whether the codec
    /// accepted the message - the caller records Adj-RIB-Out state
    /// only on success, so a refused message must not be mistaken for
    /// an advertisement.
    fn send_egress_update(&mut self, parts: &EgressParts, nlri: &[Nlri]) -> bool {
        let mut attrs = parts.attrs.clone();
        let mut update = Update::new();
        match &parts.form {
            EgressForm::LegacyV4 => {
                update.nlri = nlri.to_vec();
            }
            EgressForm::Mp(nh) => {
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_optional(true),
                    AttrType::MpReachNlri,
                    MpReach::new(parts.family, nh.clone(), nlri.to_vec())
                        .encode_ex(self.add_path_tx_for(parts.family)),
                ));
            }
            #[cfg(feature = "labeled_unicast")]
            EgressForm::Labeled { next_hop, stack } => {
                let entries: Vec<crate::path::LabeledNlri> = nlri
                    .iter()
                    .map(|n| {
                        crate::path::LabeledNlri::with_path_id(n.path_id, stack.clone(), n.prefix)
                    })
                    .collect();
                attrs.insert(PathAttribute::new(
                    PathAttrFlags::new().set_optional(true),
                    AttrType::MpReachNlri,
                    crate::path::encode_labeled_mp_reach(
                        parts.family,
                        next_hop,
                        &entries,
                        self.add_path_tx_for(parts.family),
                    ),
                ));
            }
        }
        update.attributes = attrs;
        // Return the encoder result: with the RFC 4271 4096-octet
        // ceiling an oversized UPDATE is refused (no silent truncation),
        // and the router must not record it in the Adj-RIB-Out.
        self.send_msg(&BgpMessage::Update(update))
    }

    /// Strip the optional non-transitive attributes a route may not
    /// carry across an AS boundary (RFC 4271 section 5) - the egress half of
    /// the attribute rules [`BgpPeer::advertise`] applies:
    ///
    /// * MULTI_EXIT_DISC toward a plain eBGP peer, unless the route is
    ///   locally originated (`RouteOrigin::proto == 2` - the MED a local
    ///   policy or a redistribute metric produced is this speaker's
    ///   own value, not a neighbour's).
    /// * ORIGINATOR_ID and CLUSTER_LIST toward every peer outside the
    ///   local member-AS (RFC 4456 section 5; kept toward iBGP and
    ///   confederation-internal peers - the attributes stay inside
    ///   the member-AS the reflection is defined for).
    /// * the non-transitive entries of the EXTENDED_COMMUNITIES
    ///   attribute (RFC 4360 section 6: a non-transitive extended community
    ///   is removed before crossing the AS boundary, but not when
    ///   crossing a confederation boundary). BIRD's
    ///   `bgp_export_ext_community` runs the same filter for
    ///   non-interior sessions, and FRR's `bgp_attr_adjust` strips
    ///   for every eBGP peer including locally originated routes.
    ///   When the filtered set comes back empty the attribute is
    ///   removed.
    /// * AIGP toward a plain eBGP peer (RFC 7311 section 3.3: AIGP_SESSION
    ///   defaults to disabled on every eBGP session outside the
    ///   local administrative domain, and the attribute MUST NOT be
    ///   sent where it is disabled). There is no per-session AIGP
    ///   knob, so the default is the whole policy - FRR strips the
    ///   same way unless the operator sets `neighbor X aigp`. iBGP
    ///   and confederation sessions keep the attribute (section 3.3
    ///   defaults those to enabled).
    ///
    /// A route-server client keeps its MED (RFC 7947 section 2.5 transparent
    /// exchange, as BIRD's `bgp_update_attrs` keeps it); a
    /// confederation peer keeps it under the RFC 5065 section 5.2 exception,
    /// while a plain eBGP peer loses it as FRR's `bgp_attr_adjust`
    /// does.
    ///
    /// Run this **before** the caller's export policy applies its sets:
    /// a route-map `set_med` toward an eBGP peer then reaches the wire,
    /// which is FRR's ordering ("Remove MED if its an EBGP peer - will
    /// get overwritten by route-maps"). The daemon's egress pipeline
    /// calls this on every candidate before the hook chain; embedders
    /// driving [`BgpPeer::advertise`] directly with their own policy run
    /// it at the equivalent position.
    pub fn strip_non_transitive_egress(&self, route: &mut Route) {
        let topo = self.cfg.compute_topology();
        // RFC 7311 section 3.3: the AIGP attribute MUST NOT be sent on an
        // eBGP session where AIGP_SESSION is disabled, and every
        // plain eBGP session defaults to disabled (FRR's
        // `AIGP_TRANSMIT_ALLOWED` without `neighbor X aigp`). The
        // confederation roles default to enabled and keep it.
        if topo.role == PeerRole::Ebgp {
            route
                .attributes
                .remove(lr_core::attr::AttrTag(AttrType::Aigp.to_u8()));
        }
        if matches!(topo.role, PeerRole::Ebgp) && !topo.rs_client && route.origin.proto != 2 {
            route
                .attributes
                .remove(lr_core::attr::AttrTag(AttrType::MultiExitDisc.to_u8()));
        }
        if !matches!(topo.role, PeerRole::Ibgp | PeerRole::ConfederationInternal) {
            route
                .attributes
                .remove(lr_core::attr::AttrTag(AttrType::OriginatorId.to_u8()));
            route
                .attributes
                .remove(lr_core::attr::AttrTag(AttrType::ClusterList.to_u8()));
            let tag = lr_core::attr::AttrTag(AttrType::ExtendedCommunities.to_u8());
            if let Some(attr) = route
                .attributes
                .get(tag)
                .map(lr_core::attr::Attribute::from)
            {
                let kept: Vec<ExtendedCommunity> = ExtendedCommunity::decode_set(&attr.value)
                    .into_iter()
                    .filter(|c| c.is_transitive())
                    .collect();
                if kept.len() * 8 == attr.value.len() {
                    // Nothing to strip: the set already holds only
                    // transitive communities.
                } else if kept.is_empty() {
                    route.attributes.remove(tag);
                } else {
                    let flags = attr.flags;
                    route.attributes.insert(lr_core::attr::Attribute {
                        tag,
                        flags,
                        value: ExtendedCommunity::encode_set(&kept),
                    });
                }
            }
        }
    }

    /// True when the well-known communities of RFC 1997 section 2 permit
    /// advertising `route` toward this peer: NO_ADVERTISE withholds the
    /// route everywhere, NO_EXPORT outside the local confederation,
    /// NO_EXPORT_SUBCONFED outside the local member-AS. The egress
    /// pipeline consults this where the Adj-RIB-Out desired-set is
    /// built, so a route that gains one of the communities is
    /// withdrawn, not merely skipped; `advertise` re-checks it as the
    /// choke point for callers that bypass the pipeline.
    ///
    /// Reads the raw COMMUNITIES attribute - no typed-view conversion,
    /// since the desired-set consults this once per candidate per
    /// re-selection.
    pub fn community_egress_permits(&self, route: &Route) -> bool {
        let topo = self.cfg.compute_topology();
        let role_gates = |comm: u32| -> bool {
            if comm == Community::NO_ADVERTISE.0 {
                return false;
            }
            if comm == Community::NO_EXPORT.0 && matches!(topo.role, PeerRole::Ebgp) {
                return false;
            }
            if comm == Community::NO_EXPORT_SUBCONFED.0
                && matches!(topo.role, PeerRole::Ebgp | PeerRole::ConfederationExternal)
            {
                return false;
            }
            true
        };
        match route
            .attributes
            .get(lr_core::attr::AttrTag(AttrType::Communities.to_u8()))
        {
            None => true,
            Some(a) => a
                .value
                .as_chunks::<4>()
                .0
                .iter()
                .all(|c| role_gates(u32::from_be_bytes([c[0], c[1], c[2], c[3]]))),
        }
    }

    /// Withdraw prefixes previously advertised to this peer (single-path
    /// mode: the entries carry no RFC 7911 path identifier).
    pub fn withdraw(&mut self, prefixes: &[Prefix], family: NlriFamily) {
        let entries: Vec<Nlri> = prefixes.iter().map(|p| Nlri::plain(*p)).collect();
        self.withdraw_paths(&entries, family);
    }

    /// Withdraw specific paths previously advertised to this peer. Each
    /// entry carries the RFC 7911 path identifier it was advertised under
    /// (0 in single-path mode, where the identifier is simply not encoded).
    pub fn withdraw_paths(&mut self, entries: &[Nlri], family: NlriFamily) {
        if !self.is_established() || !self.update_family_active(family) {
            return;
        }
        let mut update = Update::new();

        // RFC 8277 section 2.4 labelled-unicast withdrawals go through the
        // labelled MP_UNREACH encoder. Their NLRI carries a 3-octet
        // Compatibility field in place of the label stack, so no label
        // needs to be synthesised: only the prefix and path identifier
        // identify the binding.
        #[cfg(feature = "labeled_unicast")]
        if family.is_labeled_unicast() {
            let labelled: Vec<crate::path::LabeledNlri> = entries
                .iter()
                .map(|e| {
                    crate::path::LabeledNlri::with_path_id(
                        e.path_id,
                        lr_mpls::LabelStack::new(),
                        e.prefix,
                    )
                })
                .collect();
            let mp = crate::path::encode_labeled_mp_unreach(
                family,
                &labelled,
                self.add_path_tx_for(family),
            );
            update.attributes.insert(PathAttribute::new(
                PathAttrFlags::new().set_optional(true),
                AttrType::MpUnreachNlri,
                mp,
            ));
            self.send_msg(&BgpMessage::Update(update));
            return;
        }

        // RFC 5549: IPv4 NLRI advertised via MP_REACH must also be withdrawn
        // via MP_UNREACH (the legacy `withdrawn` field would not match the
        // original MP_REACH advertisement for a peer that tracks routes by
        // the MP-BGP family).
        let enh_ipv4_over_v6 = family == NlriFamily::IPV4_UNICAST && self.ipv4_over_ipv6_active();
        match family {
            NlriFamily::IPV4_UNICAST if !enh_ipv4_over_v6 => {
                update.withdrawn.extend_from_slice(entries)
            }
            _ => {
                let mp = crate::path::MpUnreach::new(family, entries.to_vec());
                update.attributes.insert(PathAttribute::new(
                    PathAttrFlags::new().set_optional(true),
                    AttrType::MpUnreachNlri,
                    mp.encode_ex(self.add_path_tx_for(family)),
                ));
            }
        }
        self.send_msg(&BgpMessage::Update(update));
    }

    /// Send the IPv4 unicast End-of-RIB marker (RFC 4724 section 2).
    pub fn send_end_of_rib(&mut self) {
        self.send_end_of_rib_for(NlriFamily::IPV4_UNICAST);
    }

    /// Queue the End-of-RIB marker for an active family after its
    /// initial table dump (RFC 4724 section section 2 and 4). IPv4 unicast uses
    /// an empty UPDATE. Other families use an empty MP_UNREACH_NLRI.
    /// The session must be Established and MP families must be
    /// configured locally and advertised in the peer's OPEN.
    /// Sending the marker also closes the family's section 4.1 recovery
    /// window - the re-advertisement finished, so a re-established
    /// session no longer carries the R bit.
    pub fn send_end_of_rib_for(&mut self, family: NlriFamily) {
        if !self.is_established() || !self.update_family_active(family) {
            return;
        }
        self.restart_pending_families.retain(|f| *f != family);
        let mut update = Update::new();
        if family != NlriFamily::IPV4_UNICAST {
            update.attributes.insert(PathAttribute::new(
                PathAttrFlags::new().set_optional(true),
                AttrType::MpUnreachNlri,
                crate::path::MpUnreach::new(family, Vec::new()).encode(),
            ));
        }
        self.send_msg(&BgpMessage::Update(update));
    }

    /// Advertise BGP-LS NLRIs to this peer (RFC 7752 section 3
    /// daemon wiring). The BGP-LS address family (AFI=16388, SAFI=71)
    /// carries opaque NLRI bytes - not the IP-prefix NLRIs the standard
    /// `advertise()` path consumes - so this method bypasses the
    /// `Route`/`RouteKey` model and assembles the MP_REACH_NLRI
    /// attribute bytes directly from each `BgpLsNlri::encode()`.
    ///
    /// The UPDATE carries the attributes RFC 4760 section 3 makes mandatory
    /// for any message that carries MP_REACH_NLRI - `ORIGIN` (IGP:
    /// BGP-LS routes are locally originated from the IGP), an
    /// `AS_PATH` shaped by the session role (empty toward an iBGP
    /// peer, the local AS prepended toward an eBGP peer, the
    /// RFC 5065 confederation rules between) and `LOCAL_PREF` on an
    /// iBGP exchange. A receiver enforces exactly this: this
    /// crate's `update_error` validator, FRR's `bgp_attr_check` and
    /// BIRD's `bgp_decode_attrs` all treat an MP_REACH without
    /// `ORIGIN`/`AS_PATH` as withdraw per RFC 7606 section 3d, so an UPDATE
    /// assembled without them is discarded by every real peer. No
    /// `NEXT_HOP` attribute applies: the BGP-LS specification does
    /// not define a next-hop, so the MP_REACH_NLRI next-hop field
    /// carries a zero length (the form BIRD's `bgp_ls` channel and
    /// FRR's `bgp_ls.c` accept).
    ///
    /// The NLRI set is fragmented into as many UPDATEs as the negotiated
    /// message ceiling (RFC 4271 section 4.1, RFC 8654 section 3 when Extended
    /// Message is active) needs - never truncated, never silently lost. Returns
    /// `false` (and sends nothing) when the session is not established, did not
    /// negotiate the BGP-LS family in OPEN, or one NLRI alone cannot fit a
    /// maximum-size message. Returns the encoder result otherwise: `false`
    /// without a partial send when an UPDATE fails to encode.
    #[cfg(feature = "bgp_ls")]
    pub fn advertise_bgpls(&mut self, added: &[crate::path::bgp_ls::BgpLsNlri]) -> bool {
        if !self.is_established() || added.is_empty() {
            return false;
        }
        if !self.multiprotocol_family_active(NlriFamily::BGP_LS) {
            return false;
        }
        let mandatory = self.bgpls_mandatory_attributes();
        self.send_bgpls_updates(BgplsEgressKind::Reach, added, &mandatory, None)
    }

    /// Withdraw BGP-LS NLRIs from this peer (RFC 7752 section 3
    /// daemon wiring). Mirror of [`advertise_bgpls`] for the
    /// MP_UNREACH_NLRI path - an RFC 4760 section 4 withdrawal carries no
    /// mandatory attributes, so the UPDATE holds only the
    /// MP_UNREACH_NLRI attribute. Like [`advertise_bgpls`] the NLRI
    /// set is fragmented to the negotiated message ceiling and the
    /// encoder result is propagated: `false` sends nothing. Returns
    /// `false` (and sends nothing) when the session is not
    /// established or did not negotiate the BGP-LS family in OPEN.
    #[cfg(feature = "bgp_ls")]
    pub fn withdraw_bgpls(&mut self, removed: &[crate::path::bgp_ls::BgpLsNlri]) -> bool {
        if !self.is_established() || removed.is_empty() {
            return false;
        }
        if !self.multiprotocol_family_active(NlriFamily::BGP_LS) {
            return false;
        }
        self.send_bgpls_updates(BgplsEgressKind::Unreach, removed, &[], None)
    }

    /// Advertise BGP-LS NLRIs with a BGP-LS Attribute (RFC 7752 section 3.3 +
    /// RFC 9514 sections 7-8). Like [`advertise_bgpls`] but the UPDATE also
    /// carries the BGP-LS Attribute (path attribute type 29) so the
    /// receiver learns the link-state metadata for each NLRI - e.g.
    /// the SRv6 Endpoint Behavior TLV that must accompany a
    /// projected SRv6 SID NLRI per RFC 9514 section 7.1.
    ///
    /// The attribute is optional + non-transitive (RFC 7752 section 3.3).
    /// A single `attr` value is attached to every NLRI in `added`
    /// -- the BGP-LS Attribute does not key on individual NLRIs but
    /// applies to the NLRI set in the same UPDATE. Callers that
    /// need per-NLRI attributes must split the call across multiple
    /// UPDATEs. Returns `false` (and sends nothing) when the
    /// session is not established, did not negotiate the BGP-LS
    /// family, the NLRI set is empty, the attribute value is empty,
    /// or its encoding does not fit a maximum-size message with
    /// even one NLRI.
    #[cfg(feature = "bgp_ls")]
    pub fn advertise_bgpls_with_attr(
        &mut self,
        added: &[crate::path::bgp_ls::BgpLsNlri],
        attr: &crate::path::bgp_ls_attr::BgpLsAttr,
    ) -> bool {
        if !self.is_established() || added.is_empty() || attr.is_empty() {
            return false;
        }
        if !self.multiprotocol_family_active(NlriFamily::BGP_LS) {
            return false;
        }
        let attr_value = match attr.encode() {
            Ok(v) => v,
            Err(_) => return false,
        };
        let mandatory = self.bgpls_mandatory_attributes();
        self.send_bgpls_updates(BgplsEgressKind::Reach, added, &mandatory, Some(&attr_value))
    }

    /// The mandatory UPDATE attributes every BGP-LS advertisement
    /// carries (RFC 4760 section 3): `ORIGIN`, `AS_PATH` and - on an iBGP
    /// exchange - `LOCAL_PREF`. Built with the same session-role
    /// rules the standard egress applies (`RFC 5065 section 4.1` for the
    /// confederation shapes, the negotiated AS width per RFC 6793
    /// section 4.2.2), so a BGP-LS UPDATE parses with the same validators
    /// every other family's UPDATE passes.
    #[cfg(feature = "bgp_ls")]
    fn bgpls_mandatory_attributes(&self) -> Vec<PathAttribute> {
        let topo = self.cfg.compute_topology();
        let mut attrs = Vec::new();
        // ORIGIN - well-known mandatory (RFC 4271 section 5.1.1). IGP: the
        // topology is collected from the interior protocol, the same
        // value the locally originated routes stamp.
        attrs.push(PathAttribute::new(
            PathAttrFlags::new().set_transitive(true),
            AttrType::Origin,
            vec![0], // IGP
        ));
        // AS_PATH - well-known mandatory. iBGP keeps it empty (RFC 4271 section
        // 4.3 allows a zero-length AS_PATH, RFC 7606 section 4); eBGP prepends
        // the local AS under the confederation rules the standard egress
        // applies.
        let mut as_path = crate::path::as_path::AsPath::default();
        if topo.role.prepends_as_path() && !topo.rs_client {
            match topo.role {
                PeerRole::ConfederationExternal => {
                    as_path.prepend_confed(self.cfg.local_as);
                }
                PeerRole::Ebgp => {
                    if let Some(confed) = &self.cfg.confederation {
                        let external = confed.external_as().unwrap_or(self.cfg.local_as.0);
                        as_path.prepend(lr_core::addr::Asn(external));
                    } else {
                        as_path.prepend(self.cfg.local_as);
                    }
                }
                // Ibgp / ConfederationInternal never prepend (the
                // `prepends_as_path` guard above is false for them,
                // but exhaustiveness keeps the match future-proof).
                _ => {}
            }
        }
        let negotiated_asn4 = self.codec.asn4_active();
        attrs.push(PathAttribute::new(
            PathAttrFlags::new().set_transitive(true),
            AttrType::AsPath,
            if negotiated_asn4 {
                as_path.encode_4()
            } else {
                as_path.encode_2()
            },
        ));
        if !negotiated_asn4 && !as_path.all_mappable() {
            // RFC 6793 section 4.2.2: toward an OLD speaker the AS4_PATH
            // carries the four-octet numbers the 2-byte AS_PATH
            // represents as AS_TRANS.
            let as4 = as_path.without_confed_segments();
            if !as4.segments.is_empty() {
                attrs.push(PathAttribute::new(
                    PathAttrFlags::new().set_optional(true).set_transitive(true),
                    AttrType::As4Path,
                    as4.encode_4(),
                ));
            }
        }
        // LOCAL_PREF - RFC 4760 section 3 requires it on iBGP exchanges;
        // the same default (100) the standard egress injects.
        if topo.role.is_internal() {
            attrs.push(PathAttribute::new(
                PathAttrFlags::new().set_transitive(true),
                AttrType::LocalPref,
                LocalPref(100).encode().to_vec(),
            ));
        }
        attrs
    }

    /// Send one BGP-LS NLRI set as one or more UPDATEs, each within
    /// the negotiated message ceiling. Planning is complete before
    /// the first byte is queued: when any NLRI cannot fit even a
    /// message of its own the call sends nothing, and the caller's
    /// `false` is a true all-or-nothing. The planned chunks are
    /// pre-sized, so every `send_msg` succeeds or the function
    /// returns `false` having queued only whole messages.
    #[cfg(feature = "bgp_ls")]
    fn send_bgpls_updates(
        &mut self,
        kind: BgplsEgressKind,
        nlris: &[crate::path::bgp_ls::BgpLsNlri],
        fixed_attrs: &[PathAttribute],
        ls_attr: Option<&[u8]>,
    ) -> bool {
        // RFC 4271 section 4.1: 19-octet header + the withdrawn-length and
        // total-attribute-length fields of section 4.3. The codec's own
        // ceiling reads the same two constants (RFC 8654 section 3 raises
        // the ceiling to 65535 only for OPEN and UPDATE).
        const HEADER_BYTES: usize = 19 + 2 + 2;
        let ceiling = if self.codec.extended_message_active() {
            65535
        } else {
            4096
        };
        let fixed = fixed_attrs
            .iter()
            .map(|a| attr_wire_len(a.value.len()))
            .sum::<usize>()
            + ls_attr.map(|v| attr_wire_len(v.len())).unwrap_or(0);
        let body_prefix = match kind {
            BgplsEgressKind::Reach => 5, // AFI(2) | SAFI(1) | NH-LEN(1) | reserved(1)
            BgplsEgressKind::Unreach => 3, // AFI(2) | SAFI(1)
        };
        // ---- Planning: greedy fixed-size chunks, nothing sent. ----
        let mut chunks: Vec<Vec<usize>> = Vec::new();
        let mut cur: Vec<usize> = Vec::new();
        let mut cur_body = body_prefix;
        for (i, nlri) in nlris.iter().enumerate() {
            let n = nlri.wire_len();
            let fits = |body: usize| HEADER_BYTES + fixed + attr_wire_len(body) + body <= ceiling;
            if !cur.is_empty() && !fits(cur_body + n) {
                chunks.push(std::mem::take(&mut cur));
                cur_body = body_prefix;
            }
            if !fits(cur_body + n) {
                // A single NLRI beyond a maximum-size message: the
                // caller cannot split an NLRI, so refuse the whole
                // call without having sent anything.
                return false;
            }
            cur.push(i);
            cur_body += n;
        }
        if !cur.is_empty() {
            chunks.push(cur);
        }
        // ---- Sending: each chunk is one pre-sized UPDATE. ----
        for group in &chunks {
            let set: Vec<&crate::path::bgp_ls::BgpLsNlri> =
                group.iter().map(|&i| &nlris[i]).collect();
            let mut update = Update::new();
            for a in fixed_attrs {
                update.attributes.insert(a.clone());
            }
            if let Some(value) = ls_attr {
                update.attributes.insert(PathAttribute::new(
                    // RFC 7752 section 3.3: optional + non-transitive.
                    PathAttrFlags::new().set_optional(true),
                    AttrType::BgpLsAttribute,
                    value.to_vec(),
                ));
            }
            update.attributes.insert(PathAttribute::new(
                PathAttrFlags::new().set_optional(true),
                match kind {
                    BgplsEgressKind::Reach => AttrType::MpReachNlri,
                    BgplsEgressKind::Unreach => AttrType::MpUnreachNlri,
                },
                match kind {
                    BgplsEgressKind::Reach => encode_bgpls_mp_reach(&set),
                    BgplsEgressKind::Unreach => encode_bgpls_mp_unreach(&set),
                },
            ));
            if !self.send_msg(&BgpMessage::Update(update)) {
                return false;
            }
        }
        true
    }

    fn next_hop_attr(ip: lr_core::addr::IpAddr) -> PathAttribute {
        use crate::path::NextHop;
        let nh = match ip {
            lr_core::addr::IpAddr::V4(b) => NextHop::from_v4(b),
            lr_core::addr::IpAddr::V6(b) => NextHop::from_v6(b),
        };
        PathAttribute::new(
            PathAttrFlags::new().set_transitive(true),
            AttrType::NextHop,
            nh.encode(),
        )
    }
}

/// Encode the MP_REACH_NLRI attribute body for a BGP-LS NLRI set
/// (RFC 4760 section 3 + RFC 7752 section 3.3). The body shape is:
///
/// ```text
///   AFI(2) | SAFI(1) | NH-LEN(1) | NH(0 for BGP-LS) | reserved(1)
///   | NLRI-stream (each NLRI: 4-byte header + value)
/// ```
///
/// BGP-LS does not define a next-hop - RFC 7752 section 3.3 leaves the
/// next-hop field empty. The encoder emits a zero-length next-hop,
/// matching BIRD's `bgp_ls` channel and FRR's `bgp_bgp_ls.c`.
///
/// Each NLRI is encoded via `BgpLsNlri::encode` into a per-NLRI
/// buffer of exactly `wire_len()` bytes (the codec round-trips
/// byte-for-byte - see the `bgp_ls_decode` fuzz target); a single
/// malformed NLRI is skipped rather than failing the whole UPDATE.
#[cfg(feature = "bgp_ls")]
fn encode_bgpls_mp_reach(nlris: &[&crate::path::bgp_ls::BgpLsNlri]) -> Vec<u8> {
    use lr_core::buf::WriteBuf;
    let mut body: Vec<u8> =
        Vec::with_capacity(8 + nlris.iter().map(|n| n.wire_len()).sum::<usize>());
    body.extend_from_slice(&NlriFamily::BGP_LS.afi.to_be_bytes());
    body.push(NlriFamily::BGP_LS.safi);
    body.push(0); // NH length = 0 (no next-hop for BGP-LS)
                  // No NH bytes.
    body.push(0); // reserved
    for nlri in nlris {
        let mut buf = vec![0u8; nlri.wire_len()];
        let mut w = WriteBuf::new(&mut buf);
        if nlri.encode(&mut w).is_err() {
            continue;
        }
        let n = w.position();
        body.extend_from_slice(&buf[..n]);
    }
    body
}

/// Encode the MP_UNREACH_NLRI attribute body for a BGP-LS NLRI set
/// (RFC 4760 section 4 + RFC 7752 section 3.3). The body shape is:
///
/// ```text
///   AFI(2) | SAFI(1) | NLRI-stream (each NLRI: 4-byte header + value)
/// ```
///
/// Like [`encode_bgpls_mp_reach`], each NLRI is encoded via
/// `BgpLsNlri::encode` into a per-NLRI buffer of exactly `wire_len()`
/// bytes; a single malformed NLRI is skipped.
#[cfg(feature = "bgp_ls")]
fn encode_bgpls_mp_unreach(nlris: &[&crate::path::bgp_ls::BgpLsNlri]) -> Vec<u8> {
    use lr_core::buf::WriteBuf;
    let mut body: Vec<u8> =
        Vec::with_capacity(3 + nlris.iter().map(|n| n.wire_len()).sum::<usize>());
    body.extend_from_slice(&NlriFamily::BGP_LS.afi.to_be_bytes());
    body.push(NlriFamily::BGP_LS.safi);
    for nlri in nlris {
        let mut buf = vec![0u8; nlri.wire_len()];
        let mut w = WriteBuf::new(&mut buf);
        if nlri.encode(&mut w).is_err() {
            continue;
        }
        let n = w.position();
        body.extend_from_slice(&buf[..n]);
    }
    body
}

/// The BGP-LS egress shapes: which multiprotocol attribute a chunked
/// UPDATE carries ([`BgpPeer::send_bgpls_updates`]).
#[cfg(feature = "bgp_ls")]
enum BgplsEgressKind {
    /// MP_REACH_NLRI (RFC 4760 section 3): AFI(2) | SAFI(1) | NH-LEN(1) |
    /// NH(0 for BGP-LS) | reserved(1) | NLRI-stream, and the
    /// RFC 4760 section 3 mandatory attribute set rides along.
    Reach,
    /// MP_UNREACH_NLRI (RFC 4760 section 4): AFI(2) | SAFI(1) | NLRI-stream;
    /// a withdrawal carries no mandatory attributes.
    Unreach,
}

/// One path attribute's encoded size on the wire (RFC 4271 section 4.3):
/// flags, type and a one- or two-octet length - two when the value
/// exceeds the one-octet length field, mirroring the extended-length
/// bit `encode_path_attribute` sets.
#[cfg(feature = "bgp_ls")]
fn attr_wire_len(value_len: usize) -> usize {
    value_len + 3 + usize::from(value_len > 255)
}

#[cfg(test)]
#[path = "advertise_tests.rs"]
mod tests;
