//! OSPF-specific `impl DefaultRouter` methods.
//!
//! These methods live in a sibling module so [`super::DefaultRouter`]'s
//! main impl block stays readable. Rust allows `impl Type` blocks in any
//! module within the same crate, and methods in a child module can access
//! private fields of the type - so NO field visibility changes are needed.

use super::*;

impl DefaultRouter {
    /// Flood `lsas` to every OSPF session of `area` except `exclude`
    /// (RFC 2328 section 13.3). Each LSA is also recorded on the receiving
    /// neighbor's [`LinkStateRetransmissionList`] (section 13.5) so the poll
    /// loop can retransmit any that go un-acked past `RxmtInterval`
    /// (section 13.6), and so the LS-Acknowledgment handler can drain them
    /// (section 13.7). The list replaces the previous fire-and-forget flood
    /// path, which silently lost LSAs on a single dropped LS-Update.
    pub(super) fn ospf_flood(&mut self, area_id: u32, lsas: &[Lsa], exclude: Option<u64>) {
        if lsas.is_empty() {
            return;
        }
        let now_ms = self.now_ms;
        for (handle, state) in self.sessions.iter_mut() {
            let SessionState::Ospf { runtime, conn, .. } = state else {
                continue;
            };
            if runtime.area_id != area_id || exclude == Some(*handle) {
                continue;
            }
            // section 13.5 step 5: record the LSA on this neighbor's
            // retransmission list BEFORE sending, so a fast ack that
            // races the packet egress can still find the entry on the
            // list and not trigger a stray-ack diagnostic. The
            // list keeps the most recently flooded instance per LSA
            // identity - overwriting the entry for a re-flood of the
            // same LSA is correct (section 13.3 step 4 - if the LSA is
            // already on the list, do not add a second instance; the
            // newer instance is the one we want to track).
            for lsa in lsas {
                runtime.retransmit.record_flood(lsa.clone(), now_ms);
            }
            let packet = ospf_ls_update(
                runtime.protocol,
                runtime.router_id,
                area_id,
                runtime.exchange.instance_id(),
                lsas.to_vec(),
            );
            if let Ok(mut bytes) = runtime.codec.encode_vec(&packet) {
                Self::finalize_ospf_v2_egress(runtime.protocol, &mut bytes);
                conn.put_output(&bytes);
            }
        }
    }

    /// Whether this router currently acts as an OSPF area border router
    /// for `protocol`: attached to the backbone plus at least one other
    /// area, all areas running that version (RFC 2328 section 12.4.3 for v2;
    /// RFC 5340 section 4.4.3.4 for v3). Stub/NSSA summaries, defaults,
    /// type-7 -> type-5 translation and the v3 inter-area/ASBR
    /// summaries all hinge on border-router status.
    pub(super) fn ospf_is_abr_for(&self, protocol: Protocol) -> bool {
        self.ospf_router_id.is_some()
            && self.ospf_areas.len() >= 2
            && self.ospf_areas.contains_key(&0)
            && self.ospf_areas.values().all(|a| a.protocol == protocol)
    }

    /// Whether this router currently acts as an OSPF area border router:
    /// attached to the backbone plus at least one other area, all v2
    /// (RFC 2328 section 12.4.3). Stub/NSSA summaries, defaults and type-7 ->
    /// type-5 translation all hinge on border-router status.
    pub(super) fn ospf_is_abr(&self) -> bool {
        self.ospf_is_abr_for(Protocol::Ospfv2)
    }

    /// Arm SPF-run pacing (RFC 2328 Appendix B's hold timer, in FRR's
    /// `timers throttle spf` adaptive shape). `delay_ms` is the delay
    /// from a quiet-window LSDB change to the run, `hold_ms` the
    /// interval that doubles per consecutive deferred run, and
    /// `max_hold_ms` its cap - all in milliseconds. A zero `hold_ms`
    /// disables pacing: every LSDB change recomputes inline, the
    /// default a fresh router ships with. The daemon arms
    /// `0 / 50 / 5000` (FRR's shipped defaults) at startup.
    ///
    /// Takes effect for every schedule decision after the call; a
    /// request already pending keeps its due time. Mid-run
    /// re-arming is the daemon's reload path.
    pub fn set_ospf_spf_throttle_ms(&mut self, delay_ms: u32, hold_ms: u32, max_hold_ms: u32) {
        self.ospf_spf_throttle
            .reconfigure(delay_ms, hold_ms, max_hold_ms);
    }

    /// The armed SPF-run pacing - `(delay, hold, max-hold)` in ms,
    /// the triple [`Self::set_ospf_spf_throttle_ms`] last installed.
    /// `(0, 0, 0)` is the fresh-router default: pacing off.
    pub fn ospf_spf_throttle_ms(&self) -> (u32, u32, u32) {
        (
            self.ospf_spf_throttle.delay_ms,
            self.ospf_spf_throttle.hold_ms,
            self.ospf_spf_throttle.max_hold_ms,
        )
    }

    /// The recompute chain every LSDB change eventually runs:
    /// re-evaluate the virtual links (RFC 2328 section 15 - a link coming
    /// up attaches the backbone and changes border-router status),
    /// re-run ABR summary origination (section 12.4.3) so inter-area
    /// knowledge propagates, refresh the NSSA type-7 -> type-5
    /// translations (RFC 3101 section 3.2) and finally rebuild the merged
    /// view.
    fn ospf_recompute_chain(&mut self) -> RuntimeDelta {
        self.ospf_eval_virtual_links();
        self.ospf_summarize_areas();
        self.ospf_translate_nssa();
        self.ospf_recompute()
    }

    /// Recompute the OSPF route table after any area LSDB changed.
    ///
    /// With pacing off (the library default) the chain runs inline
    /// and the delta is the caller's to apply - the historical
    /// contract every embedder and in-process test drives. With
    /// pacing armed, the chain runs when the throttle's decision
    /// says: a change outside every hold window still runs inline
    /// (an idle router converges immediately), a change inside one
    /// returns an empty delta and the pending run fires from
    /// [`super::DefaultRouter::tick`] at the due time - one merged
    /// chain per hold interval under an LSU burst, where the inline
    /// contract paid one per LSU packet. A pending request absorbs
    /// every change that arrives before it fires.
    pub(super) fn ospf_on_lsdb_change(&mut self) -> RuntimeDelta {
        match self.ospf_spf_throttle.request(self.now_ms) {
            Some(run_ms) => {
                self.ospf_spf_throttle.note_run(run_ms);
                self.ospf_recompute_chain()
            }
            None => RuntimeDelta::default(),
        }
    }

    /// Drain a pending SPF run whose due time [`Self::tick`]'s clock
    /// has reached, applying the delta the inline path would have
    /// applied. A no-op when nothing is pending or the due time is
    /// still ahead - `tick` calls this every pass.
    pub(super) fn ospf_spf_drain_due(&mut self) {
        let Some(due) = self.ospf_spf_throttle.pending_due_ms() else {
            return;
        };
        if self.now_ms < due {
            return;
        }
        self.ospf_spf_throttle.note_run(self.now_ms);
        let delta = self.ospf_recompute_chain();
        self.apply_runtime_delta(delta);
    }

    /// One area's computed route table: intra-area routes from SPF (RFC 2328
    /// section 16.1) merged with inter-area routes derived from summary-LSAs
    /// (section 16.2) and external routes from type-5 LSAs (section 16.4) or,
    /// in an NSSA, type-7 LSAs (RFC 3101 section 2.5). Intra-area paths win per
    /// prefix, then inter-area, then external (section 11) -
    /// `OspfTableEntry::beats` encodes the full order.
    ///
    /// Stub/NSSA areas (`kind`) never see type-5/type-4 LSAs (they are
    /// refused at install time - this filter is a second line of
    /// defence), `no_summary` areas only honour the default type-3
    /// summary, and the NSSA external calculation receives the
    /// border-router default-install rules of RFC 3101 section 2.5 step (3).
    pub(super) fn ospf_area_table(
        kind: &OspfAreaType,
        border_router: bool,
        router_id: u32,
        lsdb: &Lsdb,
        spf_result: &spf::SpfResult,
    ) -> BTreeMap<Prefix, OspfTableEntry> {
        let mut table: BTreeMap<Prefix, OspfTableEntry> = BTreeMap::new();
        for r in spf_result
            .stub_routes
            .iter()
            .chain(spf_result.transit_routes.iter())
        {
            // SPF visits vertices in order of increasing distance, so
            // the first entry for a given prefix has the lowest metric.
            // Use `or_insert_with` so a connected stub route (next_hop
            // = None, lowest metric) is NOT overwritten by a via-peer
            // route to the same prefix (next_hop = Some, higher metric).
            // Overwriting would install a gateway route for a directly
            // connected network, which the kernel FIB mirror then uses
            // to replace the connected route - breaking reachability to
            // the gateway itself and cascading ENETUNREACH on every
            // downstream route that points through it.
            table.entry(r.prefix).or_insert_with(|| {
                OspfTableEntry::intra(r.metric, r.next_hop.first().copied())
                    // RFC 2328 section A.4 `Advertising Router` field
                    // - the Router-LSA's advertising router for
                    // stub routes (the router that owns the stub
                    // network). SpfRoute carries it on the new
                    // `router_id` field; the policy DSL's
                    // `ospf.router_id` accessor surfaces it through
                    // the private `LrOspfRouterId` path attribute
                    // `ospf_recompute` attaches.
                    .with_router_id(r.router_id)
            });
        }
        for r in spf::summary_routes(lsdb, spf_result) {
            // `no_summary` areas must only ever derive the default from type-3
            // summaries (RFC 2328 section 12.4.3; RFC 3101 section 2.7). A /0
            // prefix is necessarily 0.0.0.0/0.
            if kind.no_summary() && r.prefix.prefix_len != 0 {
                continue;
            }
            table.entry(r.prefix).or_insert_with(|| {
                // RFC 2328 section 16.2: the next hop toward an inter-area
                // destination is the next hop toward the border router
                // that originated the winning summary-LSA - the
                // section 16.1 tree's first hop for that border router (the
                // ECMP set's first element).
                OspfTableEntry::inter(r.metric, r.border_router, r.next_hop.first().copied())
                    // RFC 2328 section A.4.3 - the summary-LSA's
                    // advertising router IS the ABR that
                    // originated it, the same value as the
                    // `border_router` argument above. SpfRoute
                    // carries it on the `router_id` field.
                    .with_router_id(r.router_id)
            });
        }
        match kind {
            OspfAreaType::Normal => {
                // `external_routes_excluding_self` resolves section 16.4 (6)
                // among competing type-5 candidates per prefix and skips
                // self-originated LSAs (section 16.4 (2)), so at most one
                // external candidate remains - it only fills prefixes
                // without an internal route.
                for r in external_routes_excluding_self(lsdb, spf_result, router_id) {
                    table.entry(r.prefix).or_insert_with(|| {
                        // RFC 2328 section 16.4: the next hop follows the
                        // internal leg - toward the ASBR (or the border router
                        // of a type-4 leg) with no forwarding address, toward
                        // the covering route's gateway with one (the FA itself
                        // when the covering route is connected). The
                        // `external_routes` resolution performs the FRR
                        // `ospf_ase_calculate_new_route` arithmetic.
                        OspfTableEntry::external(
                            r.metric,
                            r.metric_type,
                            r.asbr,
                            (r.forwarding_addr != 0)
                                .then(|| IpAddr::V4(r.forwarding_addr.to_be_bytes())),
                            r.internal_cost,
                            r.next_hop,
                        )
                        // RFC 2328 section A.4.5 bullet h: the v2 LSA body
                        // always carries a 4-byte tag field (zero is
                        // well-formed), so the OSPF route computation
                        // always surfaces it for type-5 externals -
                        // `Route::tag = Some(route_tag)` on the
                        // resulting RIB route, and the policy DSL's
                        // `ospf.tag` field reads it via the
                        // `lr_policy::ospf::tag` accessor.
                        .with_route_tag(Some(r.route_tag))
                        // RFC 2328 section A.4 - the AS-external-LSA's
                        // advertising router IS the ASBR (the same
                        // value as the `asbr` argument above). The
                        // OSPF route computation surfaces it through
                        // the private `LrOspfRouterId` path
                        // attribute so the policy DSL's
                        // `ospf.router_id` accessor can read it.
                        .with_router_id(Some(r.asbr))
                    });
                }
            }
            OspfAreaType::Nssa { .. } => {
                // RFC 3101 section 2.5: type-7 externals with the same section
                // 16.4 metric semantics (type-5 and type-7 metrics are directly
                // comparable).
                let opts = NssaCalcOpts {
                    border_router,
                    summaries_suppressed: kind.no_summary(),
                };
                for r in nssa_routes_excluding_self(lsdb, spf_result, opts, router_id) {
                    table.entry(r.prefix).or_insert_with(|| {
                        // RFC 3101 section 2.5: the type-7 next hop follows the
                        // same resolution as the type-5 path - toward
                        // the ASBR within the NSSA, or the covering
                        // route's gateway toward the forwarding address.
                        OspfTableEntry::external(
                            r.metric,
                            r.metric_type,
                            r.asbr,
                            (r.forwarding_addr != 0)
                                .then(|| IpAddr::V4(r.forwarding_addr.to_be_bytes())),
                            r.internal_cost,
                            r.next_hop,
                        )
                        // RFC 3101 section 2.3 / Appendix A: the type-7 LSA
                        // body is byte-identical to the type-5 body,
                        // so the v2 LSA tag is always present (zero
                        // is well-formed). The OSPF route computation
                        // surfaces it for type-7 externals the same
                        // way it does for type-5 externals above.
                        .with_route_tag(Some(r.route_tag))
                        // RFC 3101 section 3 - the type-7 LSA's advertising
                        // router IS the ASBR (the same value as the
                        // `asbr` argument above), mirroring the
                        // type-5 path. Surfaces it through the private
                        // `LrOspfRouterId` path attribute so the
                        // policy DSL's `ospf.router_id` accessor can
                        // read it.
                        .with_router_id(Some(r.asbr))
                    });
                }
            }
            OspfAreaType::Stub { .. } => {}
        }
        table
    }

    /// Refresh `ospf_v3_srv6_db_cache` for every attached OSPFv3 area
    /// whose LSDB version has moved past the cached value. After this
    /// returns, every OSPFv3 area in `self.ospf_areas` has an entry in
    /// `ospf_v3_srv6_db_cache` whose `0` element matches
    /// `area.lsdb.version()`. Detached areas (still cached but no
    /// longer in `ospf_areas`) are pruned.
    ///
    /// Cost: one `Srv6Database::from_lsdb` call per area whose LSDB
    /// changed since the last refresh. Areas whose `version` matches
    /// the cached value (the common case - a section 14.1 refresh re-writes
    /// the same body under a new sequence number; an SPF re-run sees
    /// the same LSDB; periodic ticks see the same LSDB) skip the
    /// O(LSDB) re-walk entirely.
    fn ospf_v3_refresh_srv6_db_cache(&mut self) {
        // Prune detached areas - keep only the area IDs still in
        // `ospf_areas`. `BTreeMap::retain` is O(N) on the cache size,
        // not on the LSDB, so it stays cheap even for a router with a
        // large area LSDB.
        self.ospf_v3_srv6_db_cache
            .retain(|id, _| self.ospf_areas.contains_key(id));
        // Collect the (id, version, projection) tuples for every
        // area whose cache is stale. The collection is the only step
        // that holds an immutable borrow of `ospf_areas`; the
        // subsequent `insert` loop releases it before any `&mut self`
        // access on the cache.
        let to_refresh: Vec<(u32, u64, lr_ospf::srv6db::Srv6Database)> = self
            .ospf_areas
            .iter()
            .filter(|(_, area)| area.protocol == Protocol::Ospfv3)
            .filter_map(|(id, area)| {
                let cached_version = self.ospf_v3_srv6_db_cache.get(id).map(|(v, _)| *v);
                let current = area.lsdb.version();
                // `None` (no entry yet) and `Some(v) if v != current`
                // both refresh; `Some(v) if v == current` skips. The
                // `!= Some(current)` form pins both arms in one
                // comparison.
                if cached_version != Some(current) {
                    let db = lr_ospf::srv6db::Srv6Database::from_lsdb(&area.lsdb);
                    Some((*id, current, db))
                } else {
                    None
                }
            })
            .collect();
        for (id, version, db) in to_refresh {
            self.ospf_v3_srv6_db_cache.insert(id, (version, db));
        }
    }

    /// Run the v3 SPF for `area_id` against `lsdb`, reusing the cached
    /// SRv6 database projection when `ospf_v3_refresh_srv6_db_cache`
    /// populated one for the area. A cache miss (an area not yet seen
    /// by the cache, or an area that was just attached) falls back to
    /// the no-cache path - the SPF still produces a correct result.
    /// The cache hit path is the common case and avoids the
    /// O(LSDB) `Srv6Database::from_lsdb` re-walk on every SPF run.
    fn ospf_v3_run_spf(&self, area_id: u32, lsdb: &Lsdb, router_id: u32) -> spf::SpfResultV3 {
        match self.ospf_v3_srv6_db_cache.get(&area_id) {
            Some((_, srv6)) => {
                if self.ospf_v3_extended_lsas {
                    spf::run_spf_v3_extended_with_srv6(lsdb, router_id, srv6)
                } else {
                    spf::run_spf_v3_with_srv6(lsdb, router_id, srv6)
                }
            }
            None => {
                // Cache miss: `ospf_v3_refresh_srv6_db_cache` should
                // have populated an entry for every attached v3 area,
                // but a code path that constructs an area without
                // refreshing the cache would land here. Fall back to
                // the no-cache path; the SPF result is correct, just
                // without the cache hit.
                if self.ospf_v3_extended_lsas {
                    spf::run_spf_v3_extended(lsdb, router_id)
                } else {
                    spf::run_spf_v3(lsdb, router_id)
                }
            }
        }
    }

    /// Rebuild the merged OSPF route table across all areas and diff it
    /// against the published set. Across areas: intra-area beats
    /// inter-area, then lowest metric, then lowest area ID (areas iterate
    /// in sorted order, so the first entry of a full tie wins -
    /// deterministic).
    pub(super) fn ospf_recompute(&mut self) -> RuntimeDelta {
        let Some(router_id) = self.ospf_router_id else {
            return self.ospf_diff_published(BTreeMap::new());
        };
        let abr = self.ospf_is_abr();
        // Refresh the per-area SRv6 database cache once for the whole
        // recompute so every v3 area's SPF run reuses the projection
        // `ospf_summarize_areas_v3` already paid for (or builds, on the
        // first call after a body-changing LSA install). The cache key
        // is `Lsdb::version`; a refresh tick that re-writes the same
        // body under a new sequence number does not invalidate it.
        self.ospf_v3_refresh_srv6_db_cache();
        // Best entry per prefix across areas.
        let mut global: BTreeMap<Prefix, (OspfTableEntry, u32, Protocol)> = BTreeMap::new();
        for (area_id, area) in &self.ospf_areas {
            if area.protocol == Protocol::Ospfv3 {
                // OSPFv3 area (RFC 5340): the intra-area calculation
                // runs over the v3 LSDB - intra-area prefixes plus,
                // with `ospf_srv6_receive` on, the RFC 9513 section 5 SRv6
                // locators; then the inter-area summaries (section 4.8.3,
                // 0x2003) and AS externals (section 4.8.5, 0x4005).
                //
                // The SRv6 database the section 5 locator attachment reads
                // comes from the per-area cache populated by
                // `ospf_v3_refresh_srv6_db_cache` above. The cache
                // hit path skips the O(LSDB) re-walk that
                // `Srv6Database::from_lsdb` would otherwise pay on
                // every SPF run.
                let spf3 = self.ospf_v3_run_spf(*area_id, &area.lsdb, router_id);
                let mut table: BTreeMap<Prefix, OspfTableEntry> = BTreeMap::new();
                for r in &spf3.routes {
                    table.entry(r.prefix).or_insert_with(|| {
                        OspfTableEntry::intra_v3(r.metric, r.next_hop.first().copied())
                            // RFC 5340 section A.4 - the v3 Intra-Area-Prefix
                            // LSA's referenced advertising router. For
                            // Router references this is the router's own
                            // Router-ID; for Network references it is
                            // the DR's Router-ID (the Network-LSA's
                            // advertising router). SpfRoute carries it
                            // on the new `router_id` field; the policy
                            // DSL's `ospf.router_id` accessor surfaces
                            // it through the private `LrOspfRouterId`
                            // path attribute `ospf_recompute` attaches.
                            .with_router_id(r.router_id)
                    });
                }
                if self.ospf_srv6_receive {
                    // RFC 9513 section 5: locators of supported algorithms
                    // install as forwarding entries. A prefix
                    // reachability advertisement covering the same
                    // prefix (the Intra-Area-Prefix routes above)
                    // MUST be preferred (section 5), so this only fills the
                    // gaps the IAP routes left.
                    for loc in &spf3.locators {
                        if !Self::ospf_srv6_algorithm_supported(loc.algorithm) {
                            continue;
                        }
                        table.entry(loc.prefix).or_insert_with(|| {
                            OspfTableEntry::intra_v3(loc.metric, loc.next_hop.first().copied())
                        });
                    }
                }
                // section 4.8.3: inter-area routes from 0x2003 summaries -
                // intra-area paths win per prefix (section 16.2 (b)), and
                // `no_summary` areas derive only the default (the same
                // rule the v2 area table applies).
                for r in if self.ospf_v3_extended_lsas {
                    spf::summary_routes_v3_extended(&area.lsdb, &spf3)
                } else {
                    spf::summary_routes_v3(&area.lsdb, &spf3)
                } {
                    if area.kind.no_summary() && r.prefix.prefix_len != 0 {
                        continue;
                    }
                    table.entry(r.prefix).or_insert_with(|| OspfTableEntry {
                        metric: r.metric,
                        kind: OspfKind::Inter {
                            border_router: r.border_router.unwrap_or(0),
                        },
                        label: None,
                        label_nh: None,
                        next_hop: r.next_hop.first().copied(),
                        // Inter-area summary routes (RFC 5340 section 4.8.3
                        // 0x2003 / RFC 8362 0xA023) carry no LSA tag
                        // - the summary body has no tag field.
                        route_tag: None,
                        // The inter-area-prefix-LSA's advertising
                        // router IS the ABR that originated it - the
                        // same value as the `border_router` field
                        // above. SpfRoute carries it on the new
                        // `router_id` field so the policy DSL's
                        // `ospf.router_id` accessor can surface it
                        // through the private `LrOspfRouterId` path
                        // attribute attached in `ospf_recompute`.
                        router_id: r.router_id,
                    });
                }
                // section 4.8.5: AS externals from 0x4005 -
                // `external_routes_v3` resolves the section 16.4 (6) preference
                // among candidates, and the entry only fills prefixes without
                // an internal or inter-area route (section 11 path preference).
                for r in if self.ospf_v3_extended_lsas {
                    lr_ospf::external::external_routes_v3_extended_excluding_self(
                        &area.lsdb, &spf3, router_id,
                    )
                } else {
                    lr_ospf::external::external_routes_v3_excluding_self(
                        &area.lsdb, &spf3, router_id,
                    )
                } {
                    table.entry(r.prefix).or_insert_with(|| OspfTableEntry {
                        metric: r.metric,
                        kind: OspfKind::External {
                            metric_type: r.metric_type,
                            asbr: r.asbr,
                            forwarding_addr: r.forwarding_addr,
                            internal_cost: r.internal_cost,
                        },
                        label: None,
                        label_nh: None,
                        next_hop: r.next_hop,
                        // RFC 5340 section A.4.7 T bit / RFC 8362 section 3.6
                        // External-Prefix sub-TLV 3 - the v3
                        // external route tag. `None` when the LSA
                        // carries no tag; `Some(t)` when it does.
                        // The route-computation loop below copies
                        // this through to `Route::tag` so the
                        // policy DSL's `ospf.tag` accessor surfaces
                        // it.
                        route_tag: r.route_tag,
                        // The AS-external-LSA's advertising router
                        // IS the ASBR - the same value as the
                        // `asbr` field above. The OSPF route
                        // computation surfaces it through the
                        // private `LrOspfRouterId` path attribute
                        // so the policy DSL's `ospf.router_id`
                        // accessor can read it.
                        router_id: Some(r.asbr),
                    });
                }
                // RFC 5340 section 4.4.3.6 + RFC 3101 section 2.5: type-7
                // externals from 0x2007 NSSA-LSAs (or 0xA027 E-Type-7-LSAs
                // under Extended-LSA mode). The v3 NSSA selection rules mirror
                // the v2 NSSA path: the FA must be covered by an intra-area
                // path of the NSSA itself (no summary cover) and the ASBR must
                // be reachable within the NSSA (no inter-area-router leg).
                // `NssaCalcOpts` carries the border-router /
                // summary-suppression flags so the section 2.5 step (3) [NSSA]
                // default-route install rules apply on the v3 side too. The
                // entry fills only prefixes the type-5 / internal / inter-area
                // paths did not - section 11 path preference.
                if area.kind.is_nssa() {
                    let opts = NssaCalcOpts {
                        border_router: self.ospf_is_abr_for(Protocol::Ospfv3),
                        summaries_suppressed: area.kind.no_summary(),
                    };
                    for r in if self.ospf_v3_extended_lsas {
                        lr_ospf::nssa::nssa_routes_v3_extended_excluding_self(
                            &area.lsdb, &spf3, opts, router_id,
                        )
                    } else {
                        lr_ospf::nssa::nssa_routes_v3_excluding_self(
                            &area.lsdb, &spf3, opts, router_id,
                        )
                    } {
                        table.entry(r.prefix).or_insert_with(|| OspfTableEntry {
                            metric: r.metric,
                            kind: OspfKind::External {
                                metric_type: r.metric_type,
                                asbr: r.asbr,
                                forwarding_addr: r.forwarding_addr,
                                internal_cost: r.internal_cost,
                            },
                            label: None,
                            label_nh: None,
                            next_hop: r.next_hop,
                            // RFC 3101 section 2.3 / RFC 8362 section 3.6 - the
                            // v3 type-7 route tag travels in the same
                            // T bit / External-Prefix sub-TLV 3 the
                            // type-5 path uses; the OSPF route
                            // computation surfaces it the same way.
                            route_tag: r.route_tag,
                            // The NSSA-LSA's advertising router IS
                            // the ASBR (the same value as the
                            // `asbr` field above). The OSPF route
                            // computation surfaces it through the
                            // private `LrOspfRouterId` path attribute
                            // so the policy DSL's `ospf.router_id`
                            // accessor can read it.
                            router_id: Some(r.asbr),
                        });
                    }
                }
                for (prefix, entry) in table {
                    let better = match global.get(&prefix) {
                        None => true,
                        Some((prev, prev_area, _)) => {
                            entry.beats_across_areas(*area_id, prev, *prev_area)
                        }
                    };
                    if better {
                        global.insert(prefix, (entry, *area_id, Protocol::Ospfv3));
                    }
                }
                continue;
            }
            let spf_result = spf::run_spf(&area.lsdb, router_id);
            let mut table =
                Self::ospf_area_table(&area.kind, abr, router_id, &area.lsdb, &spf_result);
            if self.ospf_sr_receive {
                // RFC 8665 reception: project the area's SR state and
                // attach the resolved labels to the routes they map
                // onto (fail-soft - an LSDB without SR LSAs yields an
                // empty database and changes nothing).
                let srdb = lr_ospf::srdb::SrDatabase::from_lsdb(&area.lsdb);
                Self::ospf_attach_sr_labels(&mut table, &srdb, &spf_result);
            }
            for (prefix, entry) in table {
                let better = match global.get(&prefix) {
                    None => true,
                    Some((prev, prev_area, _)) => {
                        entry.beats_across_areas(*area_id, prev, *prev_area)
                    }
                };
                if better {
                    global.insert(prefix, (entry, *area_id, area.protocol));
                }
            }
        }
        let current: BTreeMap<RouteKey, Route> = global
            .into_iter()
            .map(|(prefix, (entry, area_id, protocol))| {
                // OSPFv3 routes are IPv6 routes: the v3 SPF derives
                // IPv6 prefixes and link-local next hops, so they key
                // into the v6-unicast family (RFC 5340 section 3.1 - OSPF for
                // IPv6 installs IPv6 routes).
                let key = if protocol == Protocol::Ospfv3 {
                    RouteKey::new(prefix, NlriFamily::IPV6_UNICAST)
                } else {
                    RouteKey::new(prefix, NlriFamily::IPV4_UNICAST)
                };
                // RFC 5340 section 4.8.5: an OSPFv3 external route with a
                // forwarding address forwards traffic to that address,
                // not to the ASBR - the FA is a global IPv6 address the
                // kernel routes by itself, so it needs no gateway
                // resolution. The v2 form keeps the constructor's
                // `next_hop`: `external_routes` / `nssa_routes` already
                // resolved the section 16.4 internal leg there (the covering
                // route's gateway toward an off-link forwarding
                // address included).
                let mut next_hop = match (protocol, entry.kind) {
                    (
                        Protocol::Ospfv3,
                        OspfKind::External {
                            forwarding_addr: Some(fa),
                            ..
                        },
                    ) => Some(fa),
                    _ => entry.next_hop,
                };
                // RFC 8660 head end: an SR-labelled route enters the
                // LSP - the private LrMplsLabelStack attribute carries
                // the label to the kernel mirror (same channel the
                // RFC 8277 BGP-LU routes use), and the next hop is the
                // first hop toward the prefix-SID originator.
                let mut attributes = lr_core::attr::Attributes::new();
                if let (Some(label), Some(nh)) = (entry.label, entry.label_nh) {
                    let stack =
                        lr_mpls::LabelStack::from_labels([lr_mpls::Label::new_value(label)]);
                    let mut attrs = PathAttributes::new();
                    attrs.insert(PathAttribute::new(
                        PathAttrFlags::new().set_optional(true),
                        AttrType::LrMplsLabelStack,
                        stack.encode_4octet(),
                    ));
                    attributes = attrs.into();
                    next_hop = Some(nh);
                }
                // RFC 2328 section 16.4: a type-2 external route's
                // `preference.metric` IS the external metric (the
                // E-bit-set LSA value) - the metric the section 16.4 (6)
                // type-2 preference ranks against. Carry that same
                // value in the private `LrOspfMetric2` attribute so
                // the policy DSL's `ospf.metric2` field can surface
                // it distinctly from `ospf.metric1`. Only attached
                // for type-2 externals; intra-area, inter-area and
                // type-1 external OSPF routes carry no
                // `LrOspfMetric2` tag, so its absence is the marker
                // `has_metric2` consults. The BGP codec strips the
                // tag at encode so peers never see it; the value
                // layout is the 4-byte big-endian u32 the
                // `lr-policy::ospf::metric2` accessor reads.
                if let OspfKind::External {
                    metric_type: ExternalMetricType::Type2,
                    ..
                } = entry.kind
                {
                    attributes.insert(lr_core::attr::Attribute {
                        tag: lr_core::attr::AttrTag::raw(AttrType::LrOspfMetric2.to_u8()),
                        flags: 0x80, // optional, non-transitive
                        value: (entry.metric as u32).to_be_bytes().to_vec(),
                    });
                }
                // RFC 2328 section A.4 `Advertising Router` field / RFC 5340
                // section A.4 the same field on every v3 LSA - the OSPF
                // Router-ID of the router that originated the LSA the
                // route was computed from (the Router-LSA's
                // advertising router for intra-area stub routes; the
                // Network-LSA's advertising router - the DR - for
                // intra-area transit routes; the summary-LSA's
                // advertising router - the ABR - for inter-area
                // routes; the AS-external-LSA's advertising router -
                // the ASBR - for external routes). Carry the value in
                // the private `LrOspfRouterId` attribute so the policy
                // DSL's `ospf.router_id` field can surface it
                // (mirrors BIRD's `ospf_router_id` eattr). Attached
                // for every OSPF route where the OSPF route computation
                // populated `OspfTableEntry::router_id`; absent for
                // non-OSPF routes and synthetic test entries that
                // bypass the LSA path. The BGP codec strips the tag at
                // encode so peers never see it; the value layout is
                // the 4-byte big-endian u32 the
                // `lr-policy::ospf::router_id` accessor reads.
                if let Some(rid) = entry.router_id {
                    attributes.insert(lr_core::attr::Attribute {
                        tag: lr_core::attr::AttrTag::raw(AttrType::LrOspfRouterId.to_u8()),
                        flags: 0x80, // optional, non-transitive
                        value: rid.to_be_bytes().to_vec(),
                    });
                }
                let route = Route {
                    key: key.clone(),
                    origin: RouteOrigin {
                        proto: 3, // OSPF adjacency tag
                        peer: u64::from(area_id),
                    },
                    protocol,
                    preference: lr_core::rib::Preference::new(
                        protocol.default_admin_distance(),
                        entry.metric as u32,
                    ),
                    next_hop,
                    attributes,
                    age_ms: 0,
                    path_id: 0,
                    // RFC 2328 section A.4.5 bullet h / RFC 3101 section 2.3 /
                    // RFC 5340 section A.4.7 T bit / RFC 8362 section 3.6
                    // External-Prefix sub-TLV 3 - the external route
                    // tag the OSPF route computation surfaces for
                    // external routes. `None` for intra-area and
                    // inter-area routes (the LSA carries no tag for
                    // those); `Some(tag)` for external routes (the
                    // v2 form always carries a 4-byte tag, zero
                    // being well-formed; the v3 form carries a tag
                    // iff the T bit / sub-TLV is present). The policy
                    // DSL's `ospf.tag` accessor reads this via
                    // `lr_policy::ospf::tag`; the existing `SetTag`
                    // policy action overwrites it for the
                    // operator-side override.
                    tag: entry.route_tag,
                };
                (key, route)
            })
            .collect();
        self.ospf_diff_published(current)
    }

    /// Attach the RFC 8665 section 5 labels an SR database resolves for the
    /// table's prefixes. Only intra-area and inter-area entries are
    /// labelled: their paths follow the prefix-SID originator, while an
    /// external route forwards to the ASBR or the type-5 forwarding
    /// address - a different path than the one the SID encodes. The
    /// label plus its next hop ride the entry (see
    /// [`OspfTableEntry::label`]); the entry kind and metric are
    /// untouched, so route selection is unaffected.
    ///
    /// Prefixes without a direct Prefix-SID advertisement fall back to
    /// the SR Mapping Server's M-flagged ranges (RFC 8665 section 4, RFC 8661
    /// section 3.2.3): the LSP rides the prefix's *own* path, so the entry
    /// keeps the route's regular next hop and only the label is
    /// attached.
    pub(super) fn ospf_attach_sr_labels(
        table: &mut BTreeMap<Prefix, OspfTableEntry>,
        srdb: &lr_ospf::srdb::SrDatabase,
        spf: &spf::SpfResult,
    ) {
        for (prefix, entry) in table.iter_mut() {
            if !entry.is_intra() && !matches!(entry.kind, OspfKind::Inter { .. }) {
                continue;
            }
            if let Some((label, next_hop)) = srdb.label_for(prefix, spf) {
                entry.label = Some(label);
                entry.label_nh = Some(next_hop);
                continue;
            }
            if let Some(label) = srdb.mapping_label_for(prefix, spf) {
                // RFC 8661 section 3.2.2: install the mapping exactly as if
                // the prefix owner had advertised it - the LSP rides
                // the prefix's own path (intra: the SPF route's next
                // hop; inter: the path toward the advertising border
                // router), not the path toward the mapping server.
                let next_hop = match entry.kind {
                    OspfKind::Inter { border_router } => spf
                        .next_hops
                        .get(&spf::VertexId::Router(border_router))
                        .and_then(|v| v.first().copied()),
                    _ => spf
                        .stub_routes
                        .iter()
                        .chain(&spf.transit_routes)
                        .find(|r| r.prefix == *prefix)
                        .and_then(|r| r.next_hop.first().copied()),
                };
                entry.label = Some(label);
                entry.label_nh = next_hop;
            }
        }
    }

    /// Diff `current` against the published OSPF table and swap it in.
    pub(super) fn ospf_diff_published(
        &mut self,
        current: BTreeMap<RouteKey, Route>,
    ) -> RuntimeDelta {
        let mut delta = RuntimeDelta {
            installed: Vec::new(),
            withdrawn: Vec::new(),
            withdraw_reason: String::new(),
        };
        for (k, r) in &current {
            match self.ospf_published.get(k) {
                Some(prev) if prev == r => {}
                _ => delta.installed.push(r.clone()),
            }
        }
        for k in self.ospf_published.keys() {
            if !current.contains_key(k) {
                delta.withdrawn.push(k.clone());
            }
        }
        self.ospf_published = current;
        delta
    }

    /// ABR summary origination for both protocol planes (RFC 2328 section
    /// 12.4.3 / RFC 5340 section 4.4.3.4): each version's ABR machinery runs
    /// when every attached area speaks it, and its self-originated summaries
    /// are flushed when it does not (fail-closed - e.g. a mixed v2/v3 router
    /// acts as an ABR for neither version).
    pub(super) fn ospf_summarize_areas(&mut self) -> bool {
        let Some(router_id) = self.ospf_router_id else {
            return false;
        };
        let mut changed = false;
        // OSPFv2 plane: type-3 summaries, type-4 ASBR summaries, the
        // stub/NSSA defaults.
        if self.ospf_is_abr() {
            changed |= self.ospf_summarize_areas_v2(router_id);
        } else {
            // Not a functioning v2 ABR: flush every self-originated
            // summary (type-3) and summary-ASBR (type-4) LSA ...
            changed |= self.ospf_flush_self_lsa_types(router_id, |key| {
                key.ls_type == LsaTypeV2::SummaryIpLsa as u16
                    || key.ls_type == LsaTypeV2::SummaryAsbrLsa as u16
            });
            // ... and the ABR-injected NSSA defaults lose their
            // justification too (RFC 3101 section 2.4).
            changed |= self.ospf_nssa_defaults();
        }
        // OSPFv3 plane: 0x2003 inter-area-prefix and 0x2004 inter-area-router
        // summaries (RFC 5340 section 4.4.3.4/section 4.4.3.5).
        if self.ospf_is_abr_for(Protocol::Ospfv3) {
            changed |= self.ospf_summarize_areas_v3(router_id);
        } else {
            changed |= self.ospf_flush_self_lsa_types(router_id, |key| {
                key.ls_type == lr_ospf::lsa::v3::LS_TYPE_INTER_PREFIX
                    || key.ls_type == lr_ospf::lsa::v3::LS_TYPE_INTER_ROUTER
            });
            self.ospf_v3_summary_lsids.clear();
            // The v3 NSSA defaults lose their border-router
            // justification too (RFC 3101 section 2.4).
            changed |= self.ospf_nssa_defaults_v3();
        }
        changed
    }

    /// OSPFv2 ABR summary origination (RFC 2328 section 12.4.3). See
    /// [`Self::ospf_summarize_areas`] for the dispatch rules.
    pub(super) fn ospf_summarize_areas_v2(&mut self, router_id: u32) -> bool {
        // 1. Fresh per-area SPF results and route tables.
        let spf_results: BTreeMap<u32, spf::SpfResult> = self
            .ospf_areas
            .iter()
            .map(|(id, area)| (*id, spf::run_spf(&area.lsdb, router_id)))
            .collect();
        // RFC 3101 section 3.1 reachability cache: the union of every router ID
        // reachable from the local router through its regular (non-stubby,
        // non-NSSA) v2 areas' intra-area SPF. Stubby and NSSA areas are
        // excluded - they are not part of the AS's transit topology (RFC 2328
        // section 3.6; RFC 3101 section 3.1). The cache feeds
        // `ospf_translate_nssa`'s translator-election qualifier so a border
        // router visible in the NSSA's LSDB but unreachable across the regular
        // areas cannot steal the translator role from a reachable one.
        let mut reachable: HashSet<u32> = HashSet::new();
        reachable.insert(router_id);
        for (id, area) in &self.ospf_areas {
            if area.protocol != Protocol::Ospfv2 || area.kind.is_stubby() {
                continue;
            }
            if let Some(result) = spf_results.get(id) {
                for v in result.vertices.keys() {
                    if let spf::VertexId::Router(rid) = v {
                        reachable.insert(*rid);
                    }
                }
            }
        }
        self.ospf_as_reachable_routers = reachable;
        let tables: BTreeMap<u32, BTreeMap<Prefix, OspfTableEntry>> = self
            .ospf_areas
            .iter()
            .map(|(id, area)| {
                (
                    *id,
                    Self::ospf_area_table(
                        &area.kind,
                        true,
                        router_id,
                        &area.lsdb,
                        spf_results.get(id).unwrap(),
                    ),
                )
            })
            .collect();
        let backbone = tables.get(&0).cloned().unwrap_or_default();

        // 2. Per-target source sets, then diff against the self-originated
        //    type-3 LSAs already in the target LSDB.
        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        for (&target, table) in &tables {
            let kind = self
                .ospf_areas
                .get(&target)
                .map(|a| a.kind)
                .unwrap_or(OspfAreaType::Normal);
            // Sources: what the target should learn about the outside.
            let mut sources: BTreeMap<Prefix, u64> = if target == 0 {
                // Backbone: intra-area nets of every non-backbone area.
                let mut s = BTreeMap::new();
                for (id, t) in &tables {
                    if *id == 0 {
                        continue;
                    }
                    for (p, e) in t {
                        if e.is_intra() {
                            s.entry(*p)
                                .and_modify(|m: &mut u64| *m = (*m).min(e.metric))
                                .or_insert(e.metric);
                        }
                    }
                }
                s
            } else if kind.no_summary() {
                // Totally-stubby / totally-NSSA target: only the injected
                // default (RFC 2328 section 3.6; RFC 3101 section 2.7 switches
                // NSSAs to a type-3 default when summaries are suppressed).
                BTreeMap::new()
            } else {
                let mut s = BTreeMap::new();
                // (a) Backbone intra nets.
                for (p, e) in &backbone {
                    if e.is_intra() {
                        s.insert(*p, e.metric);
                    }
                }
                // (b) Inter-area routes other ABRs put into the backbone.
                //     External routes (section 16.4) are never summarized -
                //     they travel as type-5 LSAs at AS scope.
                for (p, e) in &backbone {
                    if !e.is_intra()
                        && !e.is_own_inter(router_id)
                        && !matches!(e.kind, OspfKind::External { .. })
                    {
                        s.insert(*p, e.metric);
                    }
                }
                // (c) Intra nets of the remaining non-backbone areas - the
                //     mirror of this router's own backbone summaries.
                for (id, t) in &tables {
                    if *id == 0 || *id == target {
                        continue;
                    }
                    for (p, e) in t {
                        if e.is_intra() {
                            s.entry(*p)
                                .and_modify(|m: &mut u64| *m = (*m).min(e.metric))
                                .or_insert(e.metric);
                        }
                    }
                }
                s
            };
            // Border-router default into stub/NSSA targets (RFC 2328 section
            // 3.6; RFC 3101 section 2.7): a type-3 summary default with the
            // configured metric. NSSAs with summaries imported carry the
            // default as a type-7 LSA instead (see `ospf_nssa_defaults`).
            if target != 0 {
                if let Some(metric) = kind.default_metric() {
                    if !kind.is_nssa() || kind.no_summary() {
                        sources.insert(Prefix::new_v4([0, 0, 0, 0], 0), u64::from(metric));
                    }
                }
            }
            // Loop guard: never summarize the target's own intra nets back
            // into the target (a stub area never carries an intra 0/0, so
            // the injected default survives the guard).
            for (p, e) in table {
                if e.is_intra() {
                    sources.remove(p);
                }
            }

            // 3. Existing self-originated summaries, keyed by LS-ID.
            let existing: BTreeMap<u32, Lsa> = self
                .ospf_areas
                .get(&target)
                .map(|area| {
                    area.lsdb
                        .iter()
                        .filter(|(key, _)| {
                            key.ls_type == LsaTypeV2::SummaryIpLsa as u16
                                && key.advertising_router == router_id
                        })
                        .map(|(key, entry)| (key.link_state_id, entry.lsa.clone()))
                        .collect()
                })
                .unwrap_or_default();

            let mut to_originate: Vec<Lsa> = Vec::new();
            let mut used_lsids: BTreeSet<u32> = BTreeSet::new();
            // RFC 2328 Appendix E: assign unique Link State IDs to the
            // batch so two destinations sharing the same network address
            // but different prefix lengths (e.g. 10.0.0.0/8 and
            // 10.0.0.0/16) do not collapse onto the same `(ls_type,
            // ls_id, advertising_router)` LSDB key. Less-specific keeps
            // the network address; more-specific is remapped to its
            // broadcast address. `assign_summary_lsa_ids` sorts the
            // destinations ascending by prefix length so the order is
            // correct regardless of the iteration order `sources`
            // happens to hand us.
            let destinations: Vec<SummaryDestination> = sources
                .iter()
                .map(|(prefix, metric)| SummaryDestination::new(*prefix, *metric as u32))
                .collect();
            let assigned = lr_ospf::abr::assign_summary_lsa_ids(&destinations, &existing);
            for (dest, ls_id) in assigned {
                let Some(ls_id) = ls_id else {
                    // Unsolvable LS-ID collision (RFC 2328 Appendix E):
                    // both the network and broadcast addresses are
                    // taken. Skip origination; the prior LSA stays.
                    continue;
                };
                let mask = prefix_len_to_mask(dest.prefix.prefix_len);
                used_lsids.insert(ls_id);
                let prev = existing.get(&ls_id);
                let unchanged = prev.is_some_and(|lsa| {
                    lr_ospf::lsa::decode_summary_lsa_body(&lsa.body).is_some_and(|body| {
                        body.network_mask == mask && body.tos0_metric() == Some(dest.metric)
                    })
                });
                if unchanged {
                    continue;
                }
                let prev_seq = prev.map(|lsa| lsa.header.ls_sequence_number);
                if let Some(lsa) =
                    lr_ospf::abr::originate_summary_lsa_with_id(router_id, ls_id, &dest, prev_seq)
                {
                    to_originate.push(lsa);
                }
            }
            // 4. Flush summaries whose destination disappeared.
            let mut to_flush: Vec<Lsa> = Vec::new();
            for (lsid, lsa) in &existing {
                if !used_lsids.contains(lsid) {
                    if let Some(flush) = flush_summary_lsa(lsa) {
                        to_flush.push(flush);
                    }
                }
            }

            if to_originate.is_empty() && to_flush.is_empty() {
                continue;
            }
            // 5. Install into the target LSDB and queue for flooding.
            //    Origination replaces (seq+1); MaxAge flush purges.
            let mut flooded = Vec::with_capacity(to_originate.len() + to_flush.len());
            if let Some(area) = self.ospf_areas.get_mut(&target) {
                for lsa in to_originate.into_iter().chain(to_flush) {
                    if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                        flooded.push(lsa);
                        changed = true;
                    }
                }
            }
            if !flooded.is_empty() {
                floods.push((target, flooded));
            }
        }
        for (area_id, lsas) in floods {
            self.ospf_flood(area_id, &lsas, None);
        }
        // RFC 3101 section 2.4: border-router type-7 defaults for NSSAs that
        // still import summaries.
        let nssa_default_changed = self.ospf_nssa_defaults();
        // section 12.4.3: summary-ASBR (type-4) origination for ASBRs that this
        // ABR can reach but the target area cannot (see the helper).
        self.ospf_summarize_asbrs(router_id, &spf_results) | changed | nssa_default_changed
    }

    /// OSPFv3 ABR summary origination (RFC 5340 section 4.4.3.4 and
    /// section 4.4.3.5) - the v3 mirror of [`Self::ospf_summarize_areas_v2`]:
    ///
    /// - 0x2003 inter-area-prefix-LSAs follow the v2 type-3 source
    ///   rules (into the backbone: every non-backbone area's
    ///   intra-area prefixes; into a non-backbone area: the backbone's
    ///   intra-area prefixes plus the inter-area routes other ABRs
    ///   summarized there; the target's own intra-area prefixes are
    ///   never summarized back; stubby targets receive the configured
    ///   default instead - a zero-length prefix, the v3 default form).
    /// - 0x2004 inter-area-router-LSAs advertise ASBRs (the
    ///   advertisers of 0x4005 LSAs) that are reachable through other
    ///   areas but not intra-area in the target, at the ABR's own cost
    ///   -- LS ID = the destination router ID.
    ///
    /// The 0x2003 LS ID carries no addressing semantics (section 4.4.3.4), so
    /// each prefix keeps a stable per-area LS ID: the previous
    /// instance's LS ID is reused when one exists, else the next free
    /// ID is allocated (FRR `ospf6_new_ls_id` parity).
    pub(super) fn ospf_summarize_areas_v3(&mut self, router_id: u32) -> bool {
        // 0. Refresh the per-area SRv6 database cache so every v3 area
        //    in the loop below reuses the projection this call paid for
        //    (or builds, on the first run after a body-changing LSA
        //    install). The cache key is `Lsdb::version`; a refresh
        //    tick that re-writes the same body under a new sequence
        //    number does not invalidate it.
        self.ospf_v3_refresh_srv6_db_cache();
        // 1. Fresh per-area v3 SPF results and route tables (the same
        //    merge the recompute uses: intra + inter, externals
        //    excluded from the sources).
        let spf_results: BTreeMap<u32, spf::SpfResultV3> = self
            .ospf_areas
            .iter()
            .filter(|(_, area)| area.protocol == Protocol::Ospfv3)
            .map(|(id, area)| (*id, self.ospf_v3_run_spf(*id, &area.lsdb, router_id)))
            .collect();
        let tables: BTreeMap<u32, BTreeMap<Prefix, OspfTableEntry>> = self
            .ospf_areas
            .iter()
            .filter(|(_, area)| area.protocol == Protocol::Ospfv3)
            .map(|(id, area)| {
                let spf3 = spf_results.get(id).expect("v3 spf result");
                let mut t: BTreeMap<Prefix, OspfTableEntry> = BTreeMap::new();
                for r in &spf3.routes {
                    t.entry(r.prefix).or_insert_with(|| {
                        OspfTableEntry::intra_v3(r.metric, r.next_hop.first().copied())
                            // RFC 5340 section A.4 - the v3 Intra-Area-Prefix
                            // LSA's referenced advertising router; the
                            // same value the global `ospf_recompute`
                            // path attaches. Surfaced here so the ABR
                            // summary origination below sees the same
                            // `OspfTableEntry::router_id` value the
                            // merged-table path would.
                            .with_router_id(r.router_id)
                    });
                }
                for r in if self.ospf_v3_extended_lsas {
                    spf::summary_routes_v3_extended(&area.lsdb, spf3)
                } else {
                    spf::summary_routes_v3(&area.lsdb, spf3)
                } {
                    if area.kind.no_summary() && r.prefix.prefix_len != 0 {
                        continue;
                    }
                    t.entry(r.prefix).or_insert_with(|| OspfTableEntry {
                        metric: r.metric,
                        kind: OspfKind::Inter {
                            border_router: r.border_router.unwrap_or(0),
                        },
                        label: None,
                        label_nh: None,
                        next_hop: r.next_hop.first().copied(),
                        // Inter-area summary routes (RFC 5340 section 4.8.3
                        // 0x2003 / RFC 8362 0xA023) carry no LSA tag -
                        // the summary body has no tag field.
                        route_tag: None,
                        // The inter-area-prefix-LSA's advertising
                        // router IS the ABR - the same value as the
                        // `border_router` field above. SpfRoute carries
                        // it on the new `router_id` field so the ABR
                        // summary origination code below can keep
                        // consulting `OspfTableEntry::router_id` for
                        // the originating ABR.
                        router_id: r.router_id,
                    });
                }
                (*id, t)
            })
            .collect();
        let backbone = tables.get(&0).cloned().unwrap_or_default();

        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        let areas: Vec<u32> = self.ospf_areas.keys().copied().collect();
        for &target in &areas {
            let Some(kind) = self
                .ospf_areas
                .get(&target)
                .filter(|a| a.protocol == Protocol::Ospfv3)
                .map(|a| a.kind)
            else {
                continue;
            };
            // Sources: what the target should learn about the outside.
            let mut sources: BTreeMap<Prefix, u64> = if target == 0 {
                let mut s = BTreeMap::new();
                for (id, t) in &tables {
                    if *id == 0 {
                        continue;
                    }
                    for (p, e) in t {
                        if e.is_intra() {
                            s.entry(*p)
                                .and_modify(|m: &mut u64| *m = (*m).min(e.metric))
                                .or_insert(e.metric);
                        }
                    }
                }
                s
            } else if kind.no_summary() {
                BTreeMap::new()
            } else {
                let mut s = BTreeMap::new();
                for (p, e) in &backbone {
                    if e.is_intra() {
                        s.insert(*p, e.metric);
                    }
                }
                for (p, e) in &backbone {
                    if !e.is_intra()
                        && !e.is_own_inter(router_id)
                        && !matches!(e.kind, OspfKind::External { .. })
                    {
                        s.insert(*p, e.metric);
                    }
                }
                for (id, t) in &tables {
                    if *id == 0 || *id == target {
                        continue;
                    }
                    for (p, e) in t {
                        if e.is_intra() {
                            s.entry(*p)
                                .and_modify(|m: &mut u64| *m = (*m).min(e.metric))
                                .or_insert(e.metric);
                        }
                    }
                }
                s
            };
            // Border-router default into stub/NSSA targets (RFC 2328 section
            // 3.6; RFC 3101 section 2.7): an inter-area-prefix default (the
            // zero-length prefix form of section 4.4.3.4) with the configured
            // metric. NSSAs that still import summaries carry the default as a
            // type-7 LSA instead (see `ospf_nssa_defaults_v3`).
            if target != 0 {
                if let Some(metric) = kind.default_metric() {
                    if !kind.is_nssa() || kind.no_summary() {
                        sources.insert(Prefix::new_v6([0u8; 16], 0), u64::from(metric));
                    }
                }
            }
            // Loop guard: never summarize the target's own intra-area
            // prefixes back into the target.
            if let Some(table) = tables.get(&target) {
                for (p, e) in table {
                    if e.is_intra() {
                        sources.remove(p);
                    }
                }
            }

            // Existing self-originated 0x2003s, keyed by LS ID.
            let existing: BTreeMap<u32, Lsa> = self
                .ospf_areas
                .get(&target)
                .map(|area| {
                    area.lsdb
                        .iter()
                        .filter(|(key, _)| {
                            key.ls_type == lr_ospf::lsa::v3::LS_TYPE_INTER_PREFIX
                                && key.advertising_router == router_id
                        })
                        .map(|(key, entry)| (key.link_state_id, entry.lsa.clone()))
                        .collect()
                })
                .unwrap_or_default();

            // Stable LS ID allocation: the router's mapping first,
            // else a previous instance advertising the same prefix,
            // else the lowest free ID.
            let area_map = self.ospf_v3_summary_lsids.entry(target).or_default();
            let mut used_lsids: BTreeSet<u32> = BTreeSet::new();
            let mut to_originate: Vec<Lsa> = Vec::new();
            for (prefix, metric) in &sources {
                // A remembered mapping only survives while nothing
                // else holds the slot: a flushed summary (MaxAge
                // purges at install) frees its id for the lowest-free
                // allocator to hand to a different prefix, and this
                // map keeps the stale mapping - re-using it would
                // collapse two prefixes onto one LSDB key
                // (RFC 5340 section A.4.5 keys an LSA by LS type, LS ID and
                // advertising router), where their LSAs overwrite
                // each other on every recompute. The slot must be
                // free, or hold an instance of this same prefix, and
                // no earlier prefix in this batch may have taken it.
                let remembered = area_map.get(prefix).copied().filter(|&id| {
                    !used_lsids.contains(&id)
                        && existing.get(&id).is_none_or(|lsa| {
                            lr_ospf::lsa::decode_v3_inter_area_prefix_body(&lsa.body)
                                .is_some_and(|b| b.to_prefix().as_ref() == Some(prefix))
                        })
                });
                let ls_id = match remembered {
                    Some(id) => id,
                    None => {
                        let reused = existing.iter().find_map(|(id, lsa)| {
                            if used_lsids.contains(id) {
                                return None;
                            }
                            lr_ospf::lsa::decode_v3_inter_area_prefix_body(&lsa.body)
                                .filter(|b| b.to_prefix().as_ref() == Some(prefix))
                                .map(|_| *id)
                        });
                        let id = reused.unwrap_or_else(|| {
                            (1u32..)
                                .find(|id| !existing.contains_key(id) && !used_lsids.contains(id))
                                .unwrap_or(0)
                        });
                        area_map.insert(*prefix, id);
                        id
                    }
                };
                used_lsids.insert(ls_id);
                let dest = SummaryDestination::new(*prefix, *metric as u32);
                let prev = existing.get(&ls_id);
                let unchanged = prev.is_some_and(|lsa| {
                    lr_ospf::lsa::decode_v3_inter_area_prefix_body(&lsa.body).is_some_and(|b| {
                        b.metric == dest.metric
                            && b.prefix_len == dest.prefix.prefix_len
                            && b.to_prefix().as_ref() == Some(prefix)
                    })
                });
                if unchanged {
                    continue;
                }
                let prev_seq = prev.map(|lsa| lsa.header.ls_sequence_number);
                if let Some(lsa) =
                    originate_v3_inter_area_prefix_lsa(router_id, ls_id, &dest, prev_seq)
                {
                    to_originate.push(lsa);
                }
            }
            // Flush summaries whose destination disappeared.
            let mut to_flush: Vec<Lsa> = Vec::new();
            for (lsid, lsa) in &existing {
                if !used_lsids.contains(lsid) {
                    if let Some(flush) = flush_summary_lsa(lsa) {
                        to_flush.push(flush);
                    }
                }
            }

            if to_originate.is_empty() && to_flush.is_empty() {
                continue;
            }
            let mut flooded = Vec::with_capacity(to_originate.len() + to_flush.len());
            if let Some(area) = self.ospf_areas.get_mut(&target) {
                for lsa in to_originate.into_iter().chain(to_flush) {
                    if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                        flooded.push(lsa);
                        changed = true;
                    }
                }
            }
            if !flooded.is_empty() {
                floods.push((target, flooded));
            }
        }
        for (area_id, lsas) in floods {
            self.ospf_flood(area_id, &lsas, None);
        }
        // RFC 3101 section 2.4: border-router type-7 defaults for v3 NSSAs
        // that still import summaries.
        let nssa_default_changed = self.ospf_nssa_defaults_v3();
        // section 4.4.3.5: 0x2004 inter-area-router summaries for ASBRs this
        // ABR can reach but the target area cannot.
        self.ospf_summarize_asbrs_v3(router_id, &spf_results) | changed | nssa_default_changed
    }

    /// RFC 5340 section 4.4.3.5 (the v3 type-4): for every ASBR - the
    /// advertisers of the 0x4005 LSAs present in the v3 LSDBs -
    /// originate into each attached v3 area an inter-area-router-LSA
    /// when the ASBR is intra-area reachable through one of the
    /// router's other areas but not through the target. The advertised
    /// metric is the ABR's own cost to the ASBR; the Options field
    /// mirrors the destination's Router-LSA options (section 4.4.3.5); the LS
    /// ID is the destination router ID. Stale self-originated 0x2004s
    /// whose ASBR lost reachability are flushed.
    pub(super) fn ospf_summarize_asbrs_v3(
        &mut self,
        router_id: u32,
        spf_results: &BTreeMap<u32, spf::SpfResultV3>,
    ) -> bool {
        // The v3 form of the E-bit derivation: the Router-LSA's leading
        // flags byte carries it per RFC 5340 section A.4.3, and the
        // RFC 8362 E-Router-LSA keeps it per section 4.1 - see
        // ospf_summarize_asbrs for the reference behaviour. The set is
        // the union over the v3 areas.
        let asbrs: BTreeSet<u32> = self
            .ospf_areas
            .values()
            .filter(|area| area.protocol == Protocol::Ospfv3)
            .flat_map(|area| area.lsdb.iter())
            .filter(|(key, entry)| {
                (key.ls_type == lr_ospf::lsa::v3::LS_TYPE_ROUTER
                    || key.ls_type == lr_ospf::lsa::LS_TYPE_E_ROUTER)
                    && entry
                        .lsa
                        .body
                        .first()
                        .is_some_and(|&bits| bits & lr_ospf::lsa::v3::ROUTER_BIT_E != 0)
            })
            .map(|(key, _)| key.advertising_router)
            .collect();

        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        let areas: Vec<u32> = self.ospf_areas.keys().copied().collect();
        for target in areas {
            let Some(target_kind) = self.ospf_areas.get(&target).map(|a| a.kind) else {
                continue;
            };
            let is_v3 = self
                .ospf_areas
                .get(&target)
                .is_some_and(|a| a.protocol == Protocol::Ospfv3);
            // Stale self-originated 0x2004s: flushed everywhere when the
            // target left the v3 plane or went stubby.
            if !is_v3 || target_kind.is_stubby() {
                let flushes: Vec<Lsa> = self
                    .ospf_areas
                    .get(&target)
                    .map(|area| {
                        area.lsdb
                            .iter()
                            .filter(|(key, _)| {
                                key.ls_type == lr_ospf::lsa::v3::LS_TYPE_INTER_ROUTER
                                    && key.advertising_router == router_id
                            })
                            .filter_map(|(_, entry)| flush_summary_lsa(&entry.lsa))
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some(area) = self.ospf_areas.get_mut(&target) {
                    for flush in flushes {
                        if area.lsdb.install(flush.clone(), self.now_ms).changed() {
                            floods.push((target, vec![flush]));
                            changed = true;
                        }
                    }
                }
                continue;
            }
            // Existing self-originated 0x2004s, keyed by destination
            // (the LS ID is the destination router ID).
            let existing: BTreeMap<u32, Lsa> = self
                .ospf_areas
                .get(&target)
                .map(|area| {
                    area.lsdb
                        .iter()
                        .filter(|(key, _)| {
                            key.ls_type == lr_ospf::lsa::v3::LS_TYPE_INTER_ROUTER
                                && key.advertising_router == router_id
                        })
                        .map(|(key, entry)| (key.link_state_id, entry.lsa.clone()))
                        .collect()
                })
                .unwrap_or_default();

            let mut to_originate: Vec<Lsa> = Vec::new();
            let mut to_flush: Vec<Lsa> = Vec::new();
            let mut used_lsids: BTreeSet<u32> = BTreeSet::new();
            for &asbr in &asbrs {
                if asbr == router_id {
                    continue;
                }
                let intra_here = spf_results
                    .get(&target)
                    .is_some_and(|r| r.vertices.contains_key(&spf::V3VertexId::Router(asbr)));
                if intra_here {
                    continue; // the target reaches the ASBR itself
                }
                let best: Option<(u64, u32)> = spf_results
                    .iter()
                    .filter(|(id, _)| **id != target)
                    .filter_map(|(_, r)| {
                        let d = r.vertices.get(&spf::V3VertexId::Router(asbr)).copied()?;
                        // The options the destination's own Router-LSA
                        // advertises (section 4.4.3.5).
                        let opts = r.router_options.get(&asbr).copied().unwrap_or(0);
                        Some((d, opts))
                    })
                    .min_by_key(|(d, _)| *d);
                let Some((cost, options)) = best else {
                    continue; // unreachable through us
                };
                used_lsids.insert(asbr);
                let prev = existing.get(&asbr);
                let unchanged = prev.is_some_and(|lsa| {
                    lr_ospf::lsa::v3::V3InterAreaRouterBody::decode(&lsa.body).is_some_and(|b| {
                        b.metric == cost.min(0x00ff_fffe) as u32 && b.options == options
                    })
                });
                if unchanged {
                    continue;
                }
                let prev_seq = prev.map(|lsa| lsa.header.ls_sequence_number);
                if let Some(lsa) = originate_v3_inter_area_router_lsa(
                    router_id,
                    asbr,
                    options,
                    asbr,
                    cost.min(0x00ff_fffe) as u32,
                    prev_seq,
                ) {
                    to_originate.push(lsa);
                }
            }
            for (lsid, lsa) in &existing {
                if !used_lsids.contains(lsid) {
                    if let Some(flush) = flush_summary_lsa(lsa) {
                        to_flush.push(flush);
                    }
                }
            }
            if to_originate.is_empty() && to_flush.is_empty() {
                continue;
            }
            let mut flooded = Vec::with_capacity(to_originate.len() + to_flush.len());
            if let Some(area) = self.ospf_areas.get_mut(&target) {
                for lsa in to_originate.into_iter().chain(to_flush) {
                    if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                        flooded.push(lsa);
                        changed = true;
                    }
                }
            }
            if !flooded.is_empty() {
                floods.push((target, flooded));
            }
        }
        for (area_id, lsas) in floods {
            self.ospf_flood(area_id, &lsas, None);
        }
        changed
    }

    /// MaxAge-flush every self-originated LSA whose key satisfies `pred`
    /// across all areas (RFC 2328 section 14.1). Returns whether any LSDB
    /// changed; flushes are flooded on their area.
    pub(super) fn ospf_flush_self_lsa_types(
        &mut self,
        router_id: u32,
        pred: impl Fn(&lr_ospf::lsa::LsaKey) -> bool,
    ) -> bool {
        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        let areas: Vec<u32> = self.ospf_areas.keys().copied().collect();
        for target in areas {
            let mut flushes = Vec::new();
            if let Some(area) = self.ospf_areas.get(&target) {
                for (key, entry) in area.lsdb.iter() {
                    if pred(key) && key.advertising_router == router_id {
                        if let Some(flush) = flush_summary_lsa(&entry.lsa) {
                            flushes.push(flush);
                        }
                    }
                }
            }
            if let Some(area) = self.ospf_areas.get_mut(&target) {
                for flush in flushes {
                    if area.lsdb.install(flush.clone(), self.now_ms).changed() {
                        floods.push((target, vec![flush]));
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

    /// RFC 3101 section 2.4/section 2.7: keep the border-router type-7 default
    /// (`0.0.0.0/0`, P-bit clear, zero forwarding address) in sync in
    /// every attached NSSA that imports summaries. Defaults for
    /// `no_summary` NSSAs and for non-ABR routers are flushed. A
    /// redistributed default (`ospf_redistribute` of `0.0.0.0/0`) takes
    /// precedence and suppresses the injected one. Returns whether any
    /// LSDB changed.
    pub(super) fn ospf_nssa_defaults(&mut self) -> bool {
        let Some(router_id) = self.ospf_router_id else {
            return false;
        };
        let abr = self.ospf_is_abr();
        let redistributed_default = self
            .ospf_externals
            .contains_key(&Prefix::new_v4([0, 0, 0, 0], 0));
        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        let areas: Vec<u32> = self.ospf_areas.keys().copied().collect();
        for target in areas {
            // One immutable pass: existing self type-7 default + policy.
            let Some((existing, desired, default_metric)) =
                self.ospf_areas.get(&target).and_then(|area| {
                    if area.protocol != Protocol::Ospfv2 {
                        return None;
                    }
                    let existing = area
                        .lsdb
                        .iter()
                        .find(|(key, _)| {
                            key.ls_type == LsaTypeV2::NssaExternalLsa as u16
                                && key.link_state_id == 0
                                && key.advertising_router == router_id
                        })
                        .map(|(_, entry)| entry.lsa.clone());
                    let desired = abr
                        && area.kind.is_nssa()
                        && !area.kind.no_summary()
                        && !redistributed_default;
                    Some((existing, desired, area.kind.default_metric().unwrap_or(1)))
                })
            else {
                continue;
            };
            if desired {
                let unchanged = existing.as_ref().is_some_and(|lsa| {
                    lr_ospf::lsa::decode_as_external_body(&lsa.body)
                        .is_some_and(|body| body.metric_value() == default_metric)
                });
                if unchanged {
                    continue;
                }
                let prev_seq = existing.as_ref().map(|lsa| lsa.header.ls_sequence_number);
                if let Some(lsa) = originate_nssa_default_lsa(
                    router_id,
                    &NssaDefault::new(default_metric),
                    prev_seq,
                ) {
                    if let Some(area) = self.ospf_areas.get_mut(&target) {
                        if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                            floods.push((target, vec![lsa]));
                            changed = true;
                        }
                    }
                }
            } else if let Some(lsa) = existing {
                if let Some(flush) = flush_nssa_lsa(&lsa) {
                    if let Some(area) = self.ospf_areas.get_mut(&target) {
                        if area.lsdb.install(flush.clone(), self.now_ms).changed() {
                            floods.push((target, vec![flush]));
                            changed = true;
                        }
                    }
                }
            }
        }
        for (area_id, lsas) in floods {
            self.ospf_flood(area_id, &lsas, None);
        }
        changed
    }

    /// The v3 twin of [`Self::ospf_nssa_defaults`]: keep the
    /// border-router type-7 default (`::/0`, P-bit clear, no
    /// forwarding address - RFC 3101 section 2.5 step (3)) in sync in every
    /// OSPFv3 NSSA that still imports summaries. Losing border-router
    /// status (or the area turning `no_summary`, or a redistributed
    /// `::/0` taking over) flushes the default. Called from
    /// [`Self::ospf_summarize_areas_v3`]'s ABR pass and from the
    /// not-a-v3-ABR cleanup path.
    pub(super) fn ospf_nssa_defaults_v3(&mut self) -> bool {
        let Some(router_id) = self.ospf_router_id else {
            return false;
        };
        let abr = self.ospf_is_abr_for(Protocol::Ospfv3);
        let redistributed_default = self
            .ospf_v3_externals
            .contains_key(&Prefix::new_v6([0u8; 16], 0));
        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        let areas: Vec<u32> = self.ospf_areas.keys().copied().collect();
        for target in areas {
            // One immutable pass: existing self type-7 default + policy.
            let Some((existing, desired, default_metric)) =
                self.ospf_areas.get(&target).and_then(|area| {
                    if area.protocol != Protocol::Ospfv3 {
                        return None;
                    }
                    let existing = area
                        .lsdb
                        .iter()
                        .find(|(key, _)| {
                            key.ls_type == lr_ospf::lsa::v3::LS_TYPE_NSSA
                                && key.link_state_id == 0
                                && key.advertising_router == router_id
                        })
                        .map(|(_, entry)| entry.lsa.clone());
                    let desired = abr
                        && area.kind.is_nssa()
                        && !area.kind.no_summary()
                        && !redistributed_default;
                    Some((existing, desired, area.kind.default_metric().unwrap_or(1)))
                })
            else {
                continue;
            };
            if desired {
                let unchanged = existing.as_ref().is_some_and(|lsa| {
                    lr_ospf::lsa::v3::V3AsExternalBody::decode(&lsa.body).is_some_and(|body| {
                        body.metric == default_metric && body.prefix.prefix_len == 0
                    })
                });
                if unchanged {
                    continue;
                }
                let prev_seq = existing.as_ref().map(|lsa| lsa.header.ls_sequence_number);
                // The type-7 default never carries the P-bit (section 2.5
                // step (3) - it exists to keep the NSSA's own default
                // internal, not to be translated) and no forwarding
                // address.
                let mut dest = lr_ospf::lsa::v3::V3ExternalDestination::new(
                    Prefix::new_v6([0u8; 16], 0),
                    default_metric,
                    false,
                );
                dest.route_tag = None;
                if let Some(lsa) = originate_v3_nssa_lsa(router_id, 0, &dest, false, prev_seq) {
                    if let Some(area) = self.ospf_areas.get_mut(&target) {
                        if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                            floods.push((target, vec![lsa]));
                            changed = true;
                        }
                    }
                }
            } else if let Some(lsa) = existing {
                if let Some(flush) = flush_nssa_lsa(&lsa) {
                    if let Some(area) = self.ospf_areas.get_mut(&target) {
                        if area.lsdb.install(flush.clone(), self.now_ms).changed() {
                            floods.push((target, vec![flush]));
                            changed = true;
                        }
                    }
                }
            }
        }
        for (area_id, lsas) in floods {
            self.ospf_flood(area_id, &lsas, None);
        }
        changed
    }

    /// RFC 2328 section 12.4.3 (type-4): for every ASBR - the advertisers of
    /// the type-5 LSAs present in the LSDB, which are synchronized across areas
    /// at AS scope - originate into each attached area a summary-ASBR-LSA when
    /// the ASBR is intra-area reachable through one of the router's other areas
    /// but not through the target. The advertised metric is the ABR's own cost
    /// to the ASBR. Existing self-originated type-4s whose ASBR lost
    /// reachability are flushed. Stub/NSSA targets never receive type-4s (RFC
    /// 2328 section 3.6, RFC 3101 section 2.1 - no type-5s live there, so ASBR
    /// locations are meaningless); stale ones are flushed.
    pub(super) fn ospf_summarize_asbrs(
        &mut self,
        router_id: u32,
        spf_results: &BTreeMap<u32, spf::SpfResult>,
    ) -> bool {
        // BIRD `spfa_process_rt` / FRR `ospf_abr_announce_network`:
        // a type-4 advertises the location of a router that claims ASBR
        // status - the Router-LSA E-bit (RFC 2328 section A.4.2), not
        // type-5 origination. A router that originates type-5s without
        // the bit is announcing it is not an ASBR: no type-4, and the
        // receiving side's section 16.4 gate (external_routes_mode)
        // drops its externals. The E-bit is per-area, since a
        // stub-attached ASBR clears it there, so the set is the union
        // over the v2 areas.
        let asbrs: BTreeSet<u32> = self
            .ospf_areas
            .values()
            .filter(|area| area.protocol == Protocol::Ospfv2)
            .flat_map(|area| area.lsdb.iter())
            .filter(|(key, entry)| {
                key.ls_type == LsaTypeV2::RouterLsa as u16
                    && key.link_state_id == key.advertising_router
                    && entry.lsa.body.len() >= 2
                    && lr_ospf::origination::RouterLsaFlags::from_word(u16::from_be_bytes([
                        entry.lsa.body[0],
                        entry.lsa.body[1],
                    ]))
                    .asbr
            })
            .map(|(key, _)| key.advertising_router)
            .collect();

        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        let areas: Vec<u32> = self.ospf_areas.keys().copied().collect();
        for target in areas {
            // Stub/NSSA areas refuse type-4s - flush any stale ones and
            // move on.
            if self
                .ospf_areas
                .get(&target)
                .is_some_and(|area| area.kind.is_stubby())
            {
                let flushes: Vec<Lsa> = self
                    .ospf_areas
                    .get(&target)
                    .map(|area| {
                        area.lsdb
                            .iter()
                            .filter(|(key, _)| {
                                key.ls_type == LsaTypeV2::SummaryAsbrLsa as u16
                                    && key.advertising_router == router_id
                            })
                            .filter_map(|(_, entry)| flush_summary_lsa(&entry.lsa))
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some(area) = self.ospf_areas.get_mut(&target) {
                    for flush in flushes {
                        if area.lsdb.install(flush.clone(), self.now_ms).changed() {
                            floods.push((target, vec![flush]));
                            changed = true;
                        }
                    }
                }
                continue;
            }
            // Existing self-originated type-4s, keyed by ASBR.
            let existing: BTreeMap<u32, Lsa> = self
                .ospf_areas
                .get(&target)
                .map(|area| {
                    area.lsdb
                        .iter()
                        .filter(|(key, _)| {
                            key.ls_type == LsaTypeV2::SummaryAsbrLsa as u16
                                && key.advertising_router == router_id
                        })
                        .map(|(key, entry)| (key.link_state_id, entry.lsa.clone()))
                        .collect()
                })
                .unwrap_or_default();

            let mut to_originate: Vec<Lsa> = Vec::new();
            let mut to_flush: Vec<Lsa> = Vec::new();
            let mut used_lsids: BTreeSet<u32> = BTreeSet::new();
            for &asbr in &asbrs {
                if asbr == router_id {
                    continue; // our own ASBR location is intra-area wherever we attach
                }
                let intra_here = spf_results
                    .get(&target)
                    .is_some_and(|r| r.vertices.contains_key(&spf::VertexId::Router(asbr)));
                if intra_here {
                    continue; // no type-4 needed
                }
                // The ABR's best cost to the ASBR across its other areas.
                let best: Option<u64> = spf_results
                    .iter()
                    .filter(|(id, _)| **id != target)
                    .filter_map(|(_, r)| r.vertices.get(&spf::VertexId::Router(asbr)))
                    .copied()
                    .min();
                let Some(cost) = best else {
                    continue; // unreachable through us - nothing to advertise
                };
                let dest =
                    lr_ospf::external::AsbrDestination::new(asbr, cost.min(0x00ff_fffe) as u32);
                used_lsids.insert(asbr);
                let prev = existing.get(&asbr);
                let unchanged = prev.is_some_and(|lsa| {
                    lr_ospf::lsa::decode_summary_lsa_body(&lsa.body)
                        .is_some_and(|b| b.tos0_metric() == Some(dest.metric))
                });
                if unchanged {
                    continue;
                }
                let prev_seq = prev.map(|lsa| lsa.header.ls_sequence_number);
                if let Some(lsa) = originate_summary_asbr_lsa(router_id, &dest, prev_seq) {
                    to_originate.push(lsa);
                }
            }
            // Flush type-4s whose ASBR no longer needs advertising.
            for (lsid, lsa) in &existing {
                if !used_lsids.contains(lsid) {
                    if let Some(flush) = flush_summary_lsa(lsa) {
                        to_flush.push(flush);
                    }
                }
            }
            if to_originate.is_empty() && to_flush.is_empty() {
                continue;
            }
            let mut flooded = Vec::with_capacity(to_originate.len() + to_flush.len());
            if let Some(area) = self.ospf_areas.get_mut(&target) {
                for lsa in to_originate.into_iter().chain(to_flush) {
                    if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                        flooded.push(lsa);
                        changed = true;
                    }
                }
            }
            if !flooded.is_empty() {
                floods.push((target, flooded));
            }
        }
        for (area_id, lsas) in floods {
            self.ospf_flood(area_id, &lsas, None);
        }
        changed
    }

    /// RFC 3101 section 3.2: refresh the type-7 -> type-5 translations this
    /// router maintains as a border router of its NSSAs.
    ///
    /// For every installed type-7 LSA in an attached NSSA that (a) is not
    /// the default, (b) carries the P-bit and (c) has a non-zero
    /// forwarding address (section 3.2 step (1)), the elected translator
    /// (section 3.1: highest router ID among the area's B-bit routers, Nt-bit
    /// wins) maintains a type-5 copy - same network, mask, metric type,
    /// metric, forwarding address and tag; itself as advertising router -
    /// into every attached *regular* area (AS scope). Translations whose
    /// source disappeared, lost its P-bit or forwarding address, or whose
    /// translator role was lost are MaxAge-flushed. A locally redistributed
    /// destination with the same prefix suppresses translation (the
    /// locally sourced type-5 wins, section 3.2 note).
    ///
    /// The LSAs themselves are originated and flushed by
    /// [`Self::ospf_refresh_type5s`], which assigns the link-state IDs for
    /// locals and translations together so the two never collide
    /// (RFC 2328 Appendix E).
    ///
    /// Returns whether any LSDB changed.
    pub(super) fn ospf_translate_nssa(&mut self) -> bool {
        let Some(router_id) = self.ospf_router_id else {
            return false;
        };
        let abr = self.ospf_is_abr();
        // Desired translations keyed by their source type-7.
        let mut desired: BTreeMap<(u32, u32, u32), ExternalDestination> = BTreeMap::new();
        if abr {
            for (area_id, area) in &self.ospf_areas {
                if !area.kind.is_nssa() || area.protocol != Protocol::Ospfv2 {
                    continue;
                }
                if !is_elected_translator_with_reachability(
                    &area.lsdb,
                    router_id,
                    Some(&self.ospf_as_reachable_routers),
                ) {
                    continue; // section 3.1: another border router translates
                }
                for (key, entry) in area.lsdb.iter() {
                    if key.ls_type != LsaTypeV2::NssaExternalLsa as u16 {
                        continue;
                    }
                    let Some(body) = lr_ospf::lsa::decode_as_external_body(&entry.lsa.body) else {
                        continue;
                    };
                    // section 3.2 step (1): defaults, P-bit-clear LSAs and
                    // zero-forwarding-address LSAs are not translated.
                    if entry.lsa.header.options & N_P_BIT == 0
                        || body.forwarding_addr == 0
                        || body.network_mask == 0
                    {
                        continue;
                    }
                    let prefix_len = lr_ospf::lsa::mask_to_prefix_len(body.network_mask);
                    let network = entry.lsa.header.link_state_id & body.network_mask;
                    let dest = ExternalDestination {
                        prefix: Prefix::new_v4(network.to_be_bytes(), prefix_len),
                        metric: body.metric_value(),
                        metric_type: ExternalMetricType::from_e_bit(body.external_type2()),
                        forwarding_addr: body.forwarding_addr,
                        route_tag: body.route_tag,
                        p_bit: false, // type-5s carry no P-bit
                    };
                    // Locally sourced type-5s are never supplanted: a local
                    // redistribution of the same prefix wins (section 3.2
                    // note) and the refresh flushes the old translation.
                    if self.ospf_externals.contains_key(&dest.prefix) {
                        continue;
                    }
                    desired.insert((*area_id, key.link_state_id, key.advertising_router), dest);
                }
            }
        }
        self.ospf_translations = desired;
        self.ospf_refresh_type5s()
    }

    /// Refresh every self-originated type-5 AS-external-LSA in the regular
    /// OSPFv2 areas: the locally redistributed destinations plus the
    /// type-7 -> type-5 translations (RFC 2328 section 12.4.3, RFC 3101
    /// section 3.2). One RFC 2328 Appendix E assignment per area covers
    /// the union, so a destination keeps its link-state ID across
    /// refreshes, overlapping prefixes (different lengths sharing one
    /// network address) receive distinct IDs, and every withdrawn or
    /// displaced instance is MaxAge-flushed. Stub areas carry no type-5s
    /// at all - stale self-originated ones there are flushed. Floods what
    /// changed. Returns whether any LSDB changed.
    pub(super) fn ospf_refresh_type5s(&mut self) -> bool {
        let Some(router_id) = self.ospf_router_id else {
            return false;
        };
        // The union of destinations this router sources type-5s for.
        // Locals win over a translation of the same prefix (RFC 3101
        // section 3.2 note - the suppression at desired-build time keeps
        // the map free of overlaps; the guard covers the transient
        // window between the two passes).
        let mut union: Vec<ExternalDestination> = self.ospf_externals.values().copied().collect();
        for dest in self.ospf_translations.values() {
            if !self.ospf_externals.contains_key(&dest.prefix) {
                union.push(*dest);
            }
        }
        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        let areas: Vec<u32> = self.ospf_areas.keys().copied().collect();
        for area_id in areas {
            let Some(area) = self.ospf_areas.get(&area_id) else {
                continue;
            };
            if area.protocol != Protocol::Ospfv2 {
                continue;
            }
            // Existing self-originated type-5s in this area, keyed by LS-ID.
            let existing: BTreeMap<u32, Lsa> = area
                .lsdb
                .iter()
                .filter(|(key, _)| {
                    key.ls_type == LsaTypeV2::AsExternalLsa as u16
                        && key.advertising_router == router_id
                })
                .map(|(key, entry)| (key.link_state_id, entry.lsa.clone()))
                .collect();
            if area.kind.is_stub() {
                // Stale self type-5s from a pre-conversion era are
                // flushed so they cannot linger in the LSDB.
                for lsa in existing.values() {
                    if let Some(flush) = flush_external_lsa(lsa) {
                        if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                            if area.lsdb.install(flush.clone(), self.now_ms).changed() {
                                floods.push((area_id, vec![flush]));
                                changed = true;
                            }
                        }
                    }
                }
                continue;
            }
            let assigned = assign_external_lsa_ids(&union, &existing);
            let mut used: BTreeSet<u32> = BTreeSet::new();
            for (dest, ls_id) in &assigned {
                let Some(ls_id) = ls_id else {
                    // Unsolvable LS-ID collision (RFC 2328 Appendix E):
                    // both the network and broadcast addresses are taken.
                    // Skip origination; the flush below reclaims the
                    // displaced instance's slot.
                    continue;
                };
                used.insert(*ls_id);
                let prev = existing.get(ls_id);
                let unchanged = prev.is_some_and(|lsa| {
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
                let prev_seq = prev.map(|lsa| lsa.header.ls_sequence_number);
                if let Some(lsa) = originate_external_lsa_with_id(router_id, *ls_id, dest, prev_seq)
                {
                    if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                        if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                            floods.push((area_id, vec![lsa]));
                            changed = true;
                        }
                    }
                }
            }
            // Flush the self-originated type-5s whose LS-ID left the
            // assigned set: a withdrawn destination, or an instance
            // displaced by the Appendix E remapping (its destination
            // reoriginated under a different ID above).
            for (lsid, lsa) in &existing {
                if !used.contains(lsid) {
                    if let Some(flush) = flush_external_lsa(lsa) {
                        if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                            if area.lsdb.install(flush.clone(), self.now_ms).changed() {
                                floods.push((area_id, vec![flush]));
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        for (area_id, lsas) in floods {
            self.ospf_flood(area_id, &lsas, None);
        }
        changed
    }

    /// Refresh the self-originated type-7 LSAs in every attached NSSA
    /// (RFC 3101 section 2.4): one RFC 2328 Appendix E assignment per
    /// area over the locally redistributed destinations - type-7s are
    /// area-scoped and carry local redistribution only (translations are
    /// type-5-only). The P-bit is forced clear when this border router
    /// also sources the type-5 into its regular areas, so no other
    /// border router translates a duplicate (section 2.4). Destinations
    /// whose P-bit would be set without a forwarding address are not
    /// originated at all (section 2.3). Floods what changed. Returns
    /// whether any LSDB changed.
    pub(super) fn ospf_originate_nssa_type7s(&mut self) -> bool {
        let Some(router_id) = self.ospf_router_id else {
            return false;
        };
        let sources_type5_too = self.ospf_is_abr()
            && self
                .ospf_areas
                .values()
                .any(|a| a.protocol == Protocol::Ospfv2 && !a.kind.is_stubby());
        let dests: Vec<ExternalDestination> = self
            .ospf_externals
            .values()
            .map(|dest| {
                let mut d = *dest;
                if sources_type5_too {
                    d.p_bit = false;
                }
                d
            })
            .collect();
        let mut changed = false;
        let mut floods: Vec<(u32, Vec<Lsa>)> = Vec::new();
        let areas: Vec<u32> = self.ospf_areas.keys().copied().collect();
        for area_id in areas {
            let Some(area) = self.ospf_areas.get(&area_id) else {
                continue;
            };
            if !area.kind.is_nssa() || area.protocol != Protocol::Ospfv2 {
                continue;
            }
            // Existing self-originated type-7s in this NSSA, keyed by LS-ID.
            let existing: BTreeMap<u32, Lsa> = area
                .lsdb
                .iter()
                .filter(|(key, _)| {
                    key.ls_type == LsaTypeV2::NssaExternalLsa as u16
                        && key.advertising_router == router_id
                })
                .map(|(key, entry)| (key.link_state_id, entry.lsa.clone()))
                .collect();
            let assigned = assign_external_lsa_ids(&dests, &existing);
            let mut used: BTreeSet<u32> = BTreeSet::new();
            for (dest, ls_id) in &assigned {
                let Some(ls_id) = ls_id else {
                    continue;
                };
                used.insert(*ls_id);
                let desired_p = dest.p_bit && dest.forwarding_addr != 0;
                let prev = existing.get(ls_id);
                let unchanged = prev.is_some_and(|lsa| {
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
                let prev_seq = prev.map(|lsa| lsa.header.ls_sequence_number);
                if let Some(lsa) = originate_nssa_lsa_with_id(router_id, *ls_id, dest, prev_seq) {
                    if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                        if area.lsdb.install(lsa.clone(), self.now_ms).changed() {
                            floods.push((area_id, vec![lsa]));
                            changed = true;
                        }
                    }
                }
            }
            // Flush the self-originated type-7s whose LS-ID left the
            // assigned set (withdrawn destination or displacement).
            for (lsid, lsa) in &existing {
                if !used.contains(lsid) {
                    if let Some(flush) = flush_nssa_lsa(lsa) {
                        if let Some(area) = self.ospf_areas.get_mut(&area_id) {
                            if area.lsdb.install(flush.clone(), self.now_ms).changed() {
                                floods.push((area_id, vec![flush]));
                                changed = true;
                            }
                        }
                    }
                }
            }
        }
        for (area_id, lsas) in floods {
            self.ospf_flood(area_id, &lsas, None);
        }
        changed
    }
}
