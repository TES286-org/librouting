//! The BGP-LS projection driver.
//!
//! [`BgplsDriver`] turns the OSPF link-state database (and the
//! daemon's own peer sessions, for Egress Peer Engineering) into the
//! BGP-LS NLRI set the BGP-LS address family advertises, republishing
//! a true diff whenever a tracked `topology_version` moves. Owned by
//! the ticker thread; one pass per 50 ms tick.

use std::collections::HashMap;

use lr_router::DefaultRouter;

use crate::Component;

/// BGP-LS projection driver (issue #60 daemon wiring + End.X
/// follow-up, plus the Egress Peer Engineering follow-up that
/// projects the daemon's BGP peer sessions). Owned by the ticker
/// thread; one pass per 50 ms tick polls each configured OSPF area's
/// `topology_version` against the cached value and, on change, runs
/// [`DefaultRouter::bgpls_republish`] to push an incremental
/// MP_REACH / MP_UNREACH UPDATE of the topology NLRIs (Node / Link /
/// Prefix + SRv6 End SID, each Link NLRI carrying its IGP Metric and
/// each metric-bearing Prefix NLRI its Prefix Metric in the BGP-LS
/// Attribute) to every BGP-LS session, and
/// [`DefaultRouter::bgpls_republish_end_x`] to push the End.X /
/// LAN End.X NLRIs paired with their BGP-LS Attribute (RFC 9514 section 7
/// SRv6 Endpoint Behavior) - one UPDATE per End.X NLRI since each
/// carries its own attribute.
///
/// After the area walk, the driver also polls the daemon's BGP
/// session identity hash ([`DefaultRouter::bgp_session_identity_hash`])
/// and, on change, runs [`DefaultRouter::bgpls_republish_epe`] to
/// push an incremental MP_REACH / MP_UNREACH UPDATE of the EPE Link
/// NLRI set (RFC 9086 section 3 + section 5 - one NLRI per Established BGP peer
/// session, paired with a BGP-LS Attribute carrying the PeerNode
/// SID) to every BGP-LS session. The EPE projection is router-wide
/// (not per-area) so it lives at the driver level, not in the
/// per-area cache.
///
/// `areas` is the configured subset (an empty list means "every area
/// the router holds"); `as_number` and `bgp_ls_id` are the BGP-LS
/// speaker identity from the `[bgp_ls]` config block. The per-area
/// cache holds the last `topology_version` seen and the last projected
/// NLRI set (topology pairs and End.X pairs separately) so the next pass
/// computes a true diff against the new projection (not a full
/// resend). The driver-level `epe_pairs` cache and `epe_session_hash`
/// mirror that for the EPE projection.
pub(crate) struct BgplsDriver {
    as_number: u32,
    bgp_ls_id: u32,
    /// RFC 9552 section 3.2 BGP-LS Instance-ID - carried in every emitted
    /// NLRI's `identifier` field, sourced from the operator's
    /// `[bgp_ls] instance_id` configuration. Defaults to 0 (the
    /// RFC 9552 section 3.2 single-instance recommendation).
    instance_id: u64,
    areas: Vec<u32>,
    cache: HashMap<u32, BgplsAreaCache>,
    /// Last projected EPE `(BgpLsNlri, BgpLsAttr)` pair set, so
    /// [`DefaultRouter::bgpls_republish_epe`] computes a true diff
    /// against it. Router-wide - the EPE projection is not per-area.
    epe_pairs: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )>,
    /// Last seen [`DefaultRouter::bgp_session_identity_hash`] value.
    /// The tick step re-projects the EPE NLRI set only when this
    /// changes - saves a per-tick full projection when the BGP
    /// session table is stable.
    epe_session_hash: u64,
    /// Last seen [`DefaultRouter::bgpls_session_set_hash`] value. A
    /// change - the first BGP-LS session coming up, a drop, a
    /// re-establishment - clears every cached baseline and forces
    /// the next pass to re-run every projection, so the newly
    /// established session receives the full topology instead of
    /// only the future deltas.
    bgpls_session_hash: u64,
    /// Whether the one-time PeerNode-SID placeholder caveat has been
    /// logged: the first EPE projection that emits sessions tells the
    /// operator the projected index is a per-session placeholder, not
    /// an allocated SRGB index - once per daemon lifetime.
    epe_placeholder_warned: bool,
}

/// Per-area BGP-LS driver cache. `version` is the last seen
/// `topology_version`; `nlri_pairs` is the last projected topology
/// pair set (Node / Link / Prefix + SRv6 End SID NLRIs, each with its
/// BGP-LS Attribute - empty for the NLRI kinds that carry no metric)
/// so [`DefaultRouter::bgpls_republish`] computes the delta against
/// it; `end_x_pairs` is the last projected End.X `(BgpLsNlri,
/// BgpLsAttr)` pair set so [`DefaultRouter::bgpls_republish_end_x`]
/// computes its own delta against it. The two caches are independent
/// -- the topology projection does not touch the End.X database, and
/// the End.X projection does not touch the LSA walk the topology
/// projection runs.
struct BgplsAreaCache {
    version: u64,
    /// The topology projection as `(BgpLsNlri, BgpLsAttr)` pairs -
    /// the NLRI plus its metric attribute (Link NLRIs carry the IGP
    /// Metric TLV, Prefix NLRIs the Prefix Metric TLV; Node and End
    /// SID NLRIs carry an empty attribute).
    nlri_pairs: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )>,
    end_x_pairs: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )>,
}

impl BgplsDriver {
    /// Build a driver from the daemon's `[bgp_ls]` config. The daemon
    /// passes the `effective_as_number` (resolving the `0`-inherit
    /// sentinel against `local_as` before constructing).
    pub(crate) fn new(cfg: &crate::daemon_config::BgpLsSpec, local_as: u32) -> Self {
        Self {
            as_number: cfg.effective_as_number(local_as),
            bgp_ls_id: cfg.bgp_ls_id,
            instance_id: cfg.bgp_ls_instance_id,
            areas: cfg.areas.clone(),
            cache: HashMap::new(),
            epe_pairs: Vec::new(),
            epe_session_hash: 0,
            bgpls_session_hash: 0,
            epe_placeholder_warned: false,
        }
    }

    /// One driver pass. Walks the configured area set (or every area
    /// the router holds when `areas` is empty), compares each area's
    /// `topology_version` against the cached value, and runs
    /// `bgpls_republish` (plain NLRIs) and `bgpls_republish_end_x`
    /// (End.X NLRIs with attribute) on change. After the area walk,
    /// polls the daemon's BGP session identity hash and runs
    /// `bgpls_republish_epe` (EPE Link NLRIs with PeerNode SID
    /// attribute) when it changes.
    pub(crate) fn tick(&mut self, router: &mut DefaultRouter) {
        // The BGP-LS session-set watch: a change means some session
        // must (re)receive the full projection - a fresh session has
        // no prior state on the wire to delta against, the same reason
        // an AFI/SAFI's Loc-RIB is dumped on session establishment.
        // Clear every cached baseline (the next pass's diff is the
        // whole set) and reset the cached versions so the pass runs
        // even though the areas' `topology_version` did not move.
        // `u64::MAX` is the "never seen" sentinel the cache seeds
        // with, so the per-area gate below sees a mismatch and runs.
        let bgpls_hash = router.bgpls_session_set_hash();
        if bgpls_hash != self.bgpls_session_hash {
            self.bgpls_session_hash = bgpls_hash;
            for cache in self.cache.values_mut() {
                cache.version = u64::MAX;
                cache.nlri_pairs.clear();
                cache.end_x_pairs.clear();
            }
            self.epe_pairs.clear();
        }
        // Snapshot the area set under the write lock we already hold.
        // An empty configured list means "every area the router holds"
        // - a router that learns areas dynamically does not need them
        // listed up front.
        let areas: Vec<u32> = if self.areas.is_empty() {
            router.ospf_area_ids().to_vec()
        } else {
            self.areas.clone()
        };
        for area_id in areas {
            let version = router.ospf_area_topology_version(area_id).unwrap_or(0);
            let known = self
                .cache
                .get(&area_id)
                .map(|c| c.version)
                .unwrap_or(u64::MAX);
            if known == version {
                continue;
            }
            // First time we see this area: seed the cache with the
            // current projection so the first change is a delta, not
            // the full set. The version is set to the current
            // `topology_version`, so a subsequent bump triggers a real
            // republish.
            let entry = self.cache.entry(area_id).or_insert_with(|| BgplsAreaCache {
                version,
                nlri_pairs: Vec::new(),
                end_x_pairs: Vec::new(),
            });
            let diff = router.bgpls_republish(
                area_id,
                self.as_number,
                self.bgp_ls_id,
                self.instance_id,
                &mut entry.nlri_pairs,
            );
            // The End.X projection is a no-op for OSPFv2 areas (the
            // Srv6Database is empty); running it unconditionally keeps
            // the daemon loop simple and lets the End.X projection
            // reuse the same topology_version bump the plain
            // projection already gated on.
            let x_diff = router.bgpls_republish_end_x(
                area_id,
                self.as_number,
                self.bgp_ls_id,
                self.instance_id,
                &mut entry.end_x_pairs,
            );
            entry.version = version;
            if !diff.added.is_empty()
                || !diff.removed.is_empty()
                || !diff.updated.is_empty()
                || !x_diff.added.is_empty()
                || !x_diff.removed.is_empty()
                || !x_diff.updated.is_empty()
            {
                log_info!(
                    Component::Bgp,
                    "bgp-ls republish area {}: +{} -{} ^{} ~{} | end.x +{} -{} ^{} ~{}",
                    area_id,
                    diff.added.len(),
                    diff.removed.len(),
                    diff.updated.len(),
                    diff.unchanged,
                    x_diff.added.len(),
                    x_diff.removed.len(),
                    x_diff.updated.len(),
                    x_diff.unchanged,
                );
            }
        }
        // EPE projection: poll the daemon's BGP session identity
        // hash and re-project on change. The EPE projection is
        // router-wide (one NLRI per Established BGP peer session),
        // so it does not fit in the per-area cache. The hash gate
        // keeps the per-tick cost negligible when the BGP session
        // table is stable.
        let session_hash = router.bgp_session_identity_hash();
        if session_hash == self.epe_session_hash {
            return;
        }
        let epe_diff = router.bgpls_republish_epe(
            self.as_number,
            self.bgp_ls_id,
            self.instance_id,
            &mut self.epe_pairs,
        );
        self.epe_session_hash = session_hash;
        if !epe_diff.added.is_empty()
            || !epe_diff.removed.is_empty()
            || !epe_diff.updated.is_empty()
        {
            log_info!(
                Component::Bgp,
                "bgp-ls epe republish: +{} -{} ^{} ~{}",
                epe_diff.added.len(),
                epe_diff.removed.len(),
                epe_diff.updated.len(),
                epe_diff.unchanged,
            );
        }
        // The first projection that emits EPE sessions says, once,
        // what those NLRIs carry: the PeerNode-SID is the session
        // handle reinterpreted as an SRGB index - a stable
        // placeholder no operator key replaces yet, so a controller
        // resolving it against the local SRGB gets a label that was
        // never allocated (docs/ROADMAP.md tracks the configuration
        // surface). One line, not one per republish.
        if !epe_diff.added.is_empty() && !self.epe_placeholder_warned {
            self.epe_placeholder_warned = true;
            log_warn!(
                Component::Bgp,
                "bgp-ls epe: PeerNode-SID is a per-session placeholder \
                 (SRGB index = the session handle; no configuration key \
                 allocates a real index yet) - do not steer onto it \
                 until the SID configuration surface lands \
                 (docs/ROADMAP.md)"
            );
        }
    }
}
