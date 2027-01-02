use super::*;
use crate::abr::{INITIAL_SEQUENCE_NUMBER, MAX_SEQUENCE_NUMBER};
use crate::lsdb::InstallOutcome;
use crate::spf::run_spf;

fn net(a: u32, len: u8) -> Prefix {
    Prefix::new_v4(a.to_be_bytes(), len)
}

/// The section A.4.2 E-bit word a conformant ASBR's Router-LSA carries,
/// matching `RouterLsaFlags { asbr: true, .. }.to_word()`. The fixtures
/// model routers that originate type-5 LSAs, and external-route
/// eligibility keys on the bit.
const ASBR_FLAGS: u16 = (crate::origination::RouterLsaFlags::E_BIT as u16) << 8;

#[test]
fn originate_external_type2_sets_e_bit() {
    let dest = ExternalDestination::new(net(0xc000_0200, 24), 100, ExternalMetricType::Type2);
    let lsa = originate_external_lsa(0x01020304, &dest, None).unwrap();
    assert_eq!(lsa.header.ls_type, LsaTypeV2::AsExternalLsa as u16);
    assert_eq!(lsa.header.link_state_id, 0xc000_0200);
    assert_eq!(lsa.header.advertising_router, 0x01020304);
    assert_eq!(lsa.header.ls_sequence_number, INITIAL_SEQUENCE_NUMBER);
    assert_eq!(lsa.header.length, 36); // 20 header + 16 body
    assert!(lsa.checksum_ok());
    let body = decode_as_external_body(&lsa.body).unwrap();
    assert!(body.external_type2());
    assert_eq!(body.metric_value(), 100);
    assert_eq!(body.network_mask, 0xffff_ff00);
    assert_eq!(body.forwarding_addr, 0);
    assert_eq!(body.route_tag, 0);
}

#[test]
fn originate_external_type1_and_forwarding_address() {
    let mut dest = ExternalDestination::new(net(0x0a000000, 8), 50, ExternalMetricType::Type1);
    dest.forwarding_addr = 0x0a0a0a01;
    dest.route_tag = 7;
    let lsa = originate_external_lsa(1, &dest, Some(0x80000005)).unwrap();
    assert_eq!(lsa.header.ls_sequence_number, 0x80000006);
    let body = decode_as_external_body(&lsa.body).unwrap();
    assert!(!body.external_type2());
    assert_eq!(body.metric_value(), 50);
    assert_eq!(body.forwarding_addr, 0x0a0a0a01);
    assert_eq!(body.route_tag, 7);
}

#[test]
fn originate_external_rejects_v6_and_sequence_exhaustion() {
    let v6 = Prefix::new_v6([0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 64);
    assert!(originate_external_lsa(
        1,
        &ExternalDestination::new(v6, 5, ExternalMetricType::Type1),
        None
    )
    .is_none());
    let dest = ExternalDestination::new(net(1, 32), 5, ExternalMetricType::Type1);
    assert!(originate_external_lsa(1, &dest, Some(MAX_SEQUENCE_NUMBER)).is_none());
}

#[test]
fn flush_external_ages_to_maxage() {
    let dest = ExternalDestination::new(net(0xc000_0200, 24), 10, ExternalMetricType::Type1);
    let lsa = originate_external_lsa(1, &dest, None).unwrap();
    let flush = flush_external_lsa(&lsa).unwrap();
    assert_eq!(flush.header.ls_age, crate::lsdb::MAX_AGE_SECS);
    // RFC 2328 section 14.1: the sequence number stays put on a flush.
    assert_eq!(
        flush.header.ls_sequence_number,
        lsa.header.ls_sequence_number
    );
    assert!(flush.checksum_ok());
}

#[test]
fn originate_summary_asbr_uses_router_id_as_ls_id() {
    let dest = AsbrDestination::new(0x09090909, 30);
    let lsa = originate_summary_asbr_lsa(0x01020304, &dest, None).unwrap();
    assert_eq!(lsa.header.ls_type, LsaTypeV2::SummaryAsbrLsa as u16);
    assert_eq!(lsa.header.link_state_id, 0x09090909);
    assert_eq!(lsa.header.length, 28); // 20 header + 8 body
    assert!(lsa.checksum_ok());
    let body = decode_summary_lsa_body(&lsa.body).unwrap();
    assert_eq!(body.network_mask, 0);
    assert_eq!(body.tos0_metric(), Some(30));
}

/// Topology: root R1 (router-id 1) - R2 (ASBR, router-id 2) with a
/// p2p link of metric 10, and R2 redistributes 198.51.100.0/24 as a
/// type-1 external with metric 5.
fn externals_with_asbr_reachable() -> Vec<ExternalRoute> {
    let mut lsdb = Lsdb::new();
    // R1's router-LSA: p2p link to R2, metric 10 + stub net.
    let mut r1 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: 1,
            advertising_router: 1,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 0,
        },
        body: crate::spf::encode_router_lsa_body(
            0,
            vec![crate::lsa::RouterLink {
                link_id: 2,
                link_data: 0,
                link_type: 1,
                tos: 0,
                metric: 10,
            }],
        ),
    };
    r1.finalize();
    assert_eq!(lsdb.install(r1, 0), InstallOutcome::New);
    // R2's router-LSA: link back to R1.
    let mut r2 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: 2,
            advertising_router: 2,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 0,
        },
        body: crate::spf::encode_router_lsa_body(
            ASBR_FLAGS,
            vec![crate::lsa::RouterLink {
                link_id: 1,
                link_data: 0,
                link_type: 1,
                tos: 0,
                metric: 10,
            }],
        ),
    };
    r2.finalize();
    assert_eq!(lsdb.install(r2, 0), InstallOutcome::New);
    // R2's external: 198.51.100.0/24 type-1 metric 5.
    let dest = ExternalDestination::new(net(0xc6336400, 24), 5, ExternalMetricType::Type1);
    let ext = originate_external_lsa(2, &dest, None).unwrap();
    assert_eq!(lsdb.install(ext, 0), InstallOutcome::New);
    let result = run_spf(&lsdb, 1);
    external_routes(&lsdb, &result)
}

#[test]
fn type1_external_adds_asbr_cost() {
    let routes = externals_with_asbr_reachable();
    assert_eq!(routes.len(), 1);
    let r = &routes[0];
    assert_eq!(r.prefix, net(0xc6336400, 24));
    assert_eq!(r.metric_type, ExternalMetricType::Type1);
    assert_eq!(r.metric, 15); // 10 to ASBR + 5 external
    assert_eq!(r.internal_cost, 10);
    assert_eq!(r.asbr, 2);
    assert_eq!(r.border_router, None);
    // `ExternalDestination::new` defaults `route_tag` to 0, so the
    // OSPF route computation surfaces the v2 LSA's zero tag (well-
    // formed per RFC 2328 section A.4.5). The resulting RIB `Route::tag`
    // is `Some(0)` - `ospf.tag` reads 0 and `defined(ospf.tag)` is
    // true (the LSA always carries the 4-byte tag field).
    assert_eq!(r.route_tag, 0);
}

#[test]
fn type1_external_carries_nonzero_route_tag() {
    // A type-1 external LSA with a non-zero external route tag (RFC
    // 2328 section A.4.5 bullet h) - the OSPF route computation surfaces
    // the tag through `ExternalRoute::route_tag` so the resulting
    // RIB `Route::tag` carries it and the policy DSL's `ospf.tag`
    // accessor reads the value. Mirrors the BIRD `ospf_tag` eattr.
    let mut lsdb = Lsdb::new();
    let mut r1 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: 1,
            advertising_router: 1,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 0,
        },
        body: crate::spf::encode_router_lsa_body(
            0,
            vec![crate::lsa::RouterLink {
                link_id: 2,
                link_data: 0,
                link_type: 1,
                tos: 0,
                metric: 10,
            }],
        ),
    };
    r1.finalize();
    lsdb.install(r1, 0);
    let mut r2 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: 2,
            advertising_router: 2,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 0,
        },
        body: crate::spf::encode_router_lsa_body(
            ASBR_FLAGS,
            vec![crate::lsa::RouterLink {
                link_id: 1,
                link_data: 0,
                link_type: 1,
                tos: 0,
                metric: 10,
            }],
        ),
    };
    r2.finalize();
    lsdb.install(r2, 0);
    let mut dest = ExternalDestination::new(net(0xc6336400, 24), 5, ExternalMetricType::Type1);
    dest.route_tag = 0xdead_beef;
    lsdb.install(originate_external_lsa(2, &dest, None).unwrap(), 0);
    let result = run_spf(&lsdb, 1);
    let routes = external_routes(&lsdb, &result);
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].route_tag, 0xdead_beef);
}

#[test]
fn type2_external_keeps_external_metric_only() {
    let mut lsdb = Lsdb::new();
    let mut r1 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: 1,
            advertising_router: 1,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 0,
        },
        body: crate::spf::encode_router_lsa_body(
            0,
            vec![crate::lsa::RouterLink {
                link_id: 2,
                link_data: 0,
                link_type: 1,
                tos: 0,
                metric: 10,
            }],
        ),
    };
    r1.finalize();
    lsdb.install(r1, 0);
    let mut r2 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: 2,
            advertising_router: 2,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 0,
        },
        body: crate::spf::encode_router_lsa_body(
            ASBR_FLAGS,
            vec![crate::lsa::RouterLink {
                link_id: 1,
                link_data: 0,
                link_type: 1,
                tos: 0,
                metric: 10,
            }],
        ),
    };
    r2.finalize();
    lsdb.install(r2, 0);
    let dest = ExternalDestination::new(net(0xc6336400, 24), 7, ExternalMetricType::Type2);
    lsdb.install(originate_external_lsa(2, &dest, None).unwrap(), 0);
    let result = run_spf(&lsdb, 1);
    let routes = external_routes(&lsdb, &result);
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].metric, 7);
    assert_eq!(routes[0].internal_cost, 10);
    // The v2 LSA body always carries a 4-byte tag field - the
    // `ExternalDestination::new` default of 0 surfaces here. Mirrors
    // the type-1 case.
    assert_eq!(routes[0].route_tag, 0);
}

#[test]
fn unreachable_asbr_is_skipped() {
    let mut lsdb = Lsdb::new();
    // Only the external LSA - its ASBR (router 9) has no router-LSA
    // here, so section 16.4 cannot locate it.
    let dest = ExternalDestination::new(net(0xc6336400, 24), 5, ExternalMetricType::Type1);
    lsdb.install(originate_external_lsa(9, &dest, None).unwrap(), 0);
    let result = run_spf(&lsdb, 1);
    assert!(external_routes(&lsdb, &result).is_empty());
}

#[test]
fn ls_infinity_external_is_skipped() {
    let mut lsdb = Lsdb::new();
    let dest =
        ExternalDestination::new(net(0xc6336400, 24), LS_INFINITY, ExternalMetricType::Type1);
    lsdb.install(originate_external_lsa(2, &dest, None).unwrap(), 0);
    let result = run_spf(&lsdb, 1);
    assert!(external_routes(&lsdb, &result).is_empty());
}

#[test]
fn type1_preferred_over_type2_and_asbr_leg_via_type4() {
    // R1 - (metric 4) - ABR(3) - type-4 says ASBR 9 reachable at 20.
    // Two externals for 203.0.113.0/24: type-2 metric 1 from ASBR 9
    // and type-1 metric 50 from ASBR 3 (reachable intra-area).
    let mut lsdb = Lsdb::new();
    let link = |adv: u32, to: u32, metric: u16, flags: u16| {
        let mut lsa = Lsa {
            header: LsaHeader {
                ls_age: 0,
                options: 0x02,
                ls_type: LsaTypeV2::RouterLsa as u16,
                link_state_id: adv,
                advertising_router: adv,
                ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
                ls_checksum: 0,
                length: 0,
            },
            body: crate::spf::encode_router_lsa_body(
                flags,
                vec![crate::lsa::RouterLink {
                    link_id: to,
                    link_data: 0,
                    link_type: 1,
                    tos: 0,
                    metric,
                }],
            ),
        };
        lsa.finalize();
        lsa
    };
    lsdb.install(link(1, 3, 4, 0), 0);
    // ABR 3 originates a type-1 external, so its Router-LSA carries the
    // ASBR bit; ASBR 9 has no Router-LSA here at all (its leg is the
    // type-4 below, which is the only shape the fall-through tests).
    lsdb.install(link(3, 1, 4, ASBR_FLAGS), 0);
    // ABR 3's type-4: ASBR 9 at metric 20.
    lsdb.install(
        originate_summary_asbr_lsa(3, &AsbrDestination::new(9, 20), None).unwrap(),
        0,
    );
    // ASBR 9's type-2 external (metric 1) and ASBR 3's type-1 (metric 50).
    lsdb.install(
        originate_external_lsa(
            9,
            &ExternalDestination::new(net(0xcb007100, 24), 1, ExternalMetricType::Type2),
            None,
        )
        .unwrap(),
        0,
    );
    lsdb.install(
        originate_external_lsa(
            3,
            &ExternalDestination::new(net(0xcb007100, 24), 50, ExternalMetricType::Type1),
            None,
        )
        .unwrap(),
        0,
    );
    let result = run_spf(&lsdb, 1);
    let routes = external_routes(&lsdb, &result);
    assert_eq!(routes.len(), 1);
    // Type 1 always beats type 2 (section 16.4 (6)): 4 + 50 = 54 < type-2's 1.
    assert_eq!(routes[0].metric_type, ExternalMetricType::Type1);
    assert_eq!(routes[0].metric, 54);
    assert_eq!(routes[0].asbr, 3);
}

#[test]
fn type2_ties_broken_by_internal_cost() {
    // ASBR 8 and ASBR 9 both advertise 198.51.100.0/24 type-2 metric
    // 5; ASBR 8 is nearer. The nearer one must win.
    let mut lsdb = Lsdb::new();
    let router_lsa = |adv: u32, links: Vec<(u32, u16)>| {
        let mut lsa = Lsa {
            header: LsaHeader {
                ls_age: 0,
                options: 0x02,
                ls_type: LsaTypeV2::RouterLsa as u16,
                link_state_id: adv,
                advertising_router: adv,
                ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
                ls_checksum: 0,
                length: 0,
            },
            body: crate::spf::encode_router_lsa_body(
                // Both non-root routers in this topology originate
                // type-5s; the root never does.
                if adv == 1 { 0 } else { ASBR_FLAGS },
                links
                    .into_iter()
                    .map(|(to, metric)| crate::lsa::RouterLink {
                        link_id: to,
                        link_data: 0,
                        link_type: 1,
                        tos: 0,
                        metric,
                    })
                    .collect(),
            ),
        };
        lsa.finalize();
        lsa
    };
    // One LSA per router, both links in router 1's body: two
    // same-key installs would collide on section 13.1's sequence-number
    // comparison, and which copy survived would depend on the
    // checksum tie-break rather than the test's topology.
    lsdb.install(router_lsa(1, vec![(8, 3), (9, 9)]), 0);
    lsdb.install(router_lsa(8, vec![(1, 3)]), 0);
    lsdb.install(router_lsa(9, vec![(1, 9)]), 0);
    for asbr in [8u32, 9u32] {
        lsdb.install(
            originate_external_lsa(
                asbr,
                &ExternalDestination::new(net(0xc6336400, 24), 5, ExternalMetricType::Type2),
                None,
            )
            .unwrap(),
            0,
        );
    }
    let result = run_spf(&lsdb, 1);
    let routes = external_routes(&lsdb, &result);
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].asbr, 8);
    assert_eq!(routes[0].internal_cost, 3);
}

#[test]
fn forwarding_address_must_be_covered() {
    // R1's stub network 10.1.0.0/16 (metric 2) covers the forwarding
    // address 10.1.7.7; an external via that FA is usable, one via an
    // uncovered FA is not.
    let mut lsdb = Lsdb::new();
    let mut r1 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: 1,
            advertising_router: 1,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 0,
        },
        body: crate::spf::encode_router_lsa_body(
            0,
            vec![crate::lsa::RouterLink {
                link_id: 0x0a010000,
                link_data: 0xffff0000,
                link_type: 3,
                tos: 0,
                metric: 2,
            }],
        ),
    };
    r1.finalize();
    lsdb.install(r1, 0);
    // ASBR 2 is a direct neighbor.
    let mut r2 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: 2,
            advertising_router: 2,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 0,
        },
        body: crate::spf::encode_router_lsa_body(
            ASBR_FLAGS,
            vec![crate::lsa::RouterLink {
                link_id: 1,
                link_data: 0,
                link_type: 1,
                tos: 0,
                metric: 6,
            }],
        ),
    };
    r2.finalize();
    lsdb.install(r2, 0);
    // Covering FA: 10.1.7.7 inside 10.1.0.0/16.
    let mut covered = ExternalDestination::new(net(0xc6336400, 24), 9, ExternalMetricType::Type2);
    covered.forwarding_addr = 0x0a010707;
    lsdb.install(originate_external_lsa(2, &covered, None).unwrap(), 0);
    // Uncovering FA: 10.99.0.1 outside every known prefix.
    let mut uncovered = ExternalDestination::new(net(0xc6336500, 24), 9, ExternalMetricType::Type2);
    uncovered.forwarding_addr = 0x0a630001;
    lsdb.install(originate_external_lsa(2, &uncovered, None).unwrap(), 0);
    let result = run_spf(&lsdb, 1);
    let routes = external_routes(&lsdb, &result);
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].prefix, net(0xc6336400, 24));
    assert_eq!(routes[0].forwarding_addr, 0x0a010707);
}

/// A p2p neighbour pair with real interface addresses in the Link
/// Data - the shape the section 16.1.1 (5) next-hop resolution needs. R1 is
/// the computing root; R2 is the ASBR at 10.0.0.2.
fn addressed_pair_lsdb() -> Lsdb {
    let mut lsdb = Lsdb::new();
    let root_link = crate::lsa::RouterLink {
        link_id: 2,
        link_data: 0x0a000001, // R1's address on the link
        link_type: 1,
        tos: 0,
        metric: 10,
    };
    let asbr_link = crate::lsa::RouterLink {
        link_id: 1,
        link_data: 0x0a000002, // R2's address on the link
        link_type: 1,
        tos: 0,
        metric: 10,
    };
    // The root is an ASBR in this fixture's scenarios too (it
    // redistributes alongside the peer - the exclude-self tests key on
    // that), so both Router-LSAs carry the section A.4.2 E bit.
    let mut r1 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: 1,
            advertising_router: 1,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 0,
        },
        body: crate::spf::encode_router_lsa_body(ASBR_FLAGS, vec![root_link]),
    };
    r1.finalize();
    lsdb.install(r1, 0);
    let mut r2 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: 2,
            advertising_router: 2,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 0,
        },
        body: crate::spf::encode_router_lsa_body(ASBR_FLAGS, vec![asbr_link]),
    };
    r2.finalize();
    lsdb.install(r2, 0);
    lsdb
}

#[test]
fn external_without_forwarding_address_inherits_the_asbr_first_hop() {
    // RFC 2328 section 16.4: with no forwarding address the packets go to
    // the ASBR - the route's next hop is the ASBR's address from the
    // section 16.1 tree, so the FIB install has a gateway instead of a
    // silent skip.
    let mut lsdb = addressed_pair_lsdb();
    let dest = ExternalDestination::new(net(0xc6336400, 24), 5, ExternalMetricType::Type1);
    lsdb.install(originate_external_lsa(2, &dest, None).unwrap(), 0);
    let result = run_spf(&lsdb, 1);
    let routes = external_routes(&lsdb, &result);
    assert_eq!(routes.len(), 1);
    assert_eq!(
        routes[0].next_hop,
        Some(IpAddr::V4([10, 0, 0, 2])),
        "the ASBR's own address is the first hop (section 16.4 (a))"
    );
}

#[test]
fn external_forwarding_address_through_a_routed_covering_uses_its_gateway() {
    // The FA 10.5.7.7 sits on R2's stub 10.5.0.0/16 - at R1 the
    // covering route runs through R2, so the next hop is R2's
    // address (the covering route's gateway), not the FA itself:
    // an off-link FA is not an on-link neighbour the kernel could
    // ARP for. This mirrors FRR's `ospf_ase_calculate_route`
    // resolution of the FA through its covering route.
    let mut lsdb = addressed_pair_lsdb();
    let asbr_link = crate::lsa::RouterLink {
        link_id: 1,
        link_data: 0x0a000002,
        link_type: 1,
        tos: 0,
        metric: 10,
    };
    let stub = crate::lsa::RouterLink {
        link_id: 0x0a050000,
        link_data: 0xffff0000,
        link_type: 3,
        tos: 0,
        metric: 3,
    };
    let mut r2 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: 2,
            advertising_router: 2,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 0,
        },
        body: crate::spf::encode_router_lsa_body(ASBR_FLAGS, vec![asbr_link, stub]),
    };
    r2.header.ls_sequence_number = INITIAL_SEQUENCE_NUMBER + 1;
    r2.finalize();
    assert_eq!(lsdb.install(r2, 0), InstallOutcome::Replaced);
    let mut dest = ExternalDestination::new(net(0xc6336400, 24), 9, ExternalMetricType::Type2);
    dest.forwarding_addr = 0x0a050707; // 10.5.7.7 - inside R2's stub
    lsdb.install(originate_external_lsa(2, &dest, None).unwrap(), 0);
    let result = run_spf(&lsdb, 1);
    let routes = external_routes(&lsdb, &result);
    assert_eq!(routes.len(), 1);
    assert_eq!(
        routes[0].next_hop,
        Some(IpAddr::V4([10, 0, 0, 2])),
        "the covering route's gateway is the first hop toward the FA (section 16.4 (c))"
    );
}

#[test]
fn external_forwarding_address_on_a_connected_covering_is_the_fa_itself() {
    // The FA covered by the root's own stub network has no covering
    // gateway to inherit - the FA is on-link, so it is its own next
    // hop (FRR's `ospf_ase_complete_direct_routes` fallback).
    let mut lsdb = addressed_pair_lsdb();
    let root_link = crate::lsa::RouterLink {
        link_id: 2,
        link_data: 0x0a000001,
        link_type: 1,
        tos: 0,
        metric: 10,
    };
    let stub = crate::lsa::RouterLink {
        link_id: 0x0a010000,
        link_data: 0xffff0000,
        link_type: 3,
        tos: 0,
        metric: 2,
    };
    let mut r1 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: 1,
            advertising_router: 1,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 0,
        },
        body: crate::spf::encode_router_lsa_body(0, vec![root_link, stub]),
    };
    r1.header.ls_sequence_number = INITIAL_SEQUENCE_NUMBER + 1;
    r1.finalize();
    assert_eq!(lsdb.install(r1, 0), InstallOutcome::Replaced);
    let mut dest = ExternalDestination::new(net(0xc6336400, 24), 9, ExternalMetricType::Type2);
    dest.forwarding_addr = 0x0a010707; // 10.1.7.7 - inside R1's own stub
    lsdb.install(originate_external_lsa(2, &dest, None).unwrap(), 0);
    let result = run_spf(&lsdb, 1);
    let routes = external_routes(&lsdb, &result);
    assert_eq!(routes.len(), 1);
    assert_eq!(
        routes[0].next_hop,
        Some(IpAddr::V4([10, 1, 7, 7])),
        "a connected covering route leaves the FA as its own on-link next hop"
    );
}

/// RFC 2328 section 16.4 (2): the local router's own type-5 LSAs are skipped
/// by `external_routes_excluding_self`; other ASBRs' LSAs still
/// install, and the legacy `external_routes` wrapper keeps its
/// historical unfiltered behaviour.
#[test]
fn external_routes_excluding_self_skips_only_the_local_asbr() {
    let mut lsdb = addressed_pair_lsdb();
    let peer_dest = ExternalDestination::new(net(0xc6336400, 24), 5, ExternalMetricType::Type1);
    lsdb.install(originate_external_lsa(2, &peer_dest, None).unwrap(), 0);
    let own_dest = ExternalDestination::new(net(0xcb007100, 24), 1, ExternalMetricType::Type2);
    lsdb.install(originate_external_lsa(1, &own_dest, None).unwrap(), 0);
    let result = run_spf(&lsdb, 1);

    assert_eq!(
        external_routes(&lsdb, &result).len(),
        2,
        "the legacy wrapper keeps both LSAs"
    );
    let filtered = external_routes_excluding_self(&lsdb, &result, 1);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].asbr, 2);
    assert_eq!(filtered[0].prefix, net(0xc6336400, 24));

    let other = external_routes_excluding_self(&lsdb, &result, 2);
    assert_eq!(other.len(), 1);
    assert_eq!(other[0].asbr, 1);
}

/// RFC 2328 section A.4.2 bit E: a type-5 LSA whose advertising
/// router's Router-LSA lacks the ASBR bit computes to nothing - the
/// router is announcing it is not an ASBR. BIRD's `ospf_ext_spf`
/// skips the entry (no `ORTA_ASBR`); FRR logs "Originating router is
/// not an ASBR" and returns. The reachable, E-flagged form is the
/// fixture every other test builds; this one strips the bit.
#[test]
fn type5_from_a_router_without_the_e_bit_is_skipped() {
    let mut lsdb = Lsdb::new();
    let router_lsa = |adv: u32, flags: u16, to: u32| {
        let mut lsa = Lsa {
            header: LsaHeader {
                ls_age: 0,
                options: 0x02,
                ls_type: LsaTypeV2::RouterLsa as u16,
                link_state_id: adv,
                advertising_router: adv,
                ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
                ls_checksum: 0,
                length: 0,
            },
            body: crate::spf::encode_router_lsa_body(
                flags,
                vec![crate::lsa::RouterLink {
                    link_id: to,
                    link_data: 0,
                    link_type: 1,
                    tos: 0,
                    metric: 10,
                }],
            ),
        };
        lsa.finalize();
        lsa
    };
    lsdb.install(router_lsa(1, 0, 2), 0);
    // R2 is reachable and originates a type-5, but its Router-LSA
    // does not claim ASBR status.
    lsdb.install(router_lsa(2, 0, 1), 0);
    lsdb.install(
        originate_external_lsa(
            2,
            &ExternalDestination::new(net(0xc6336400, 24), 5, ExternalMetricType::Type1),
            None,
        )
        .unwrap(),
        0,
    );
    let result = run_spf(&lsdb, 1);
    assert!(
        external_routes(&lsdb, &result).is_empty(),
        "a type-5 from a router that does not claim ASBR status computes to nothing"
    );
    // The same topology with the bit set installs - the gate is the
    // only difference.
    let mut lsdb2 = Lsdb::new();
    lsdb2.install(router_lsa(1, 0, 2), 0);
    lsdb2.install(router_lsa(2, ASBR_FLAGS, 1), 0);
    lsdb2.install(
        originate_external_lsa(
            2,
            &ExternalDestination::new(net(0xc6336400, 24), 5, ExternalMetricType::Type1),
            None,
        )
        .unwrap(),
        0,
    );
    let result = run_spf(&lsdb2, 1);
    let routes = external_routes(&lsdb2, &result);
    assert_eq!(routes.len(), 1, "the E-flagged form installs");
    assert_eq!(routes[0].asbr, 2);
}

/// A reachable router without the E bit still contributes nothing
/// itself, but a type-4 from an ABR keeps the external alive: the
/// inter-area leg is the ABR's claim about the ASBR, trusted the way
/// BIRD trusts the `ORTA_ASBR` a type-4 installs.
#[test]
fn type4_leg_survives_the_e_bit_gate_on_a_local_non_asbr() {
    let mut lsdb = Lsdb::new();
    let router_lsa = |adv: u32, flags: u16, to: u32| {
        let mut lsa = Lsa {
            header: LsaHeader {
                ls_age: 0,
                options: 0x02,
                ls_type: LsaTypeV2::RouterLsa as u16,
                link_state_id: adv,
                advertising_router: adv,
                ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
                ls_checksum: 0,
                length: 0,
            },
            body: crate::spf::encode_router_lsa_body(
                flags,
                vec![crate::lsa::RouterLink {
                    link_id: to,
                    link_data: 0,
                    link_type: 1,
                    tos: 0,
                    metric: 4,
                }],
            ),
        };
        lsa.finalize();
        lsa
    };
    lsdb.install(router_lsa(1, 0, 3), 0);
    lsdb.install(router_lsa(3, ASBR_FLAGS, 1), 0);
    // The type-4: ABR 3 says ASBR 9 is at 20. Router 9 has no
    // Router-LSA here (it lives in another area).
    lsdb.install(
        originate_summary_asbr_lsa(3, &AsbrDestination::new(9, 20), None).unwrap(),
        0,
    );
    lsdb.install(
        originate_external_lsa(
            9,
            &ExternalDestination::new(net(0xcb007100, 24), 1, ExternalMetricType::Type2),
            None,
        )
        .unwrap(),
        0,
    );
    let result = run_spf(&lsdb, 1);
    let routes = external_routes(&lsdb, &result);
    assert_eq!(routes.len(), 1, "the type-4 leg carries the external");
    assert_eq!(routes[0].asbr, 9);
    assert_eq!(routes[0].internal_cost, 24); // 4 to the ABR + 20 advertised
    assert_eq!(routes[0].border_router, Some(3));
}

#[test]
fn assign_external_lsa_ids_remaps_colliding_networks() {
    // Two redistributed destinations share the network address
    // 10.0.0.0 with different lengths: RFC 2328 Appendix E keeps the
    // network address on the /8 and remaps the /16 to its broadcast
    // address, so the two LSAs occupy distinct `(ls_type, ls_id,
    // advertising_router)` LSDB keys.
    let destinations = vec![
        ExternalDestination::new(net(0x0a000000, 16), 10, ExternalMetricType::Type2),
        ExternalDestination::new(net(0x0a000000, 8), 5, ExternalMetricType::Type1),
    ];
    let existing: BTreeMap<u32, Lsa> = BTreeMap::new();
    let assigned = assign_external_lsa_ids(&destinations, &existing);
    assert_eq!(assigned.len(), 2);
    for (dest, lsid) in &assigned {
        match dest.prefix.prefix_len {
            8 => assert_eq!(*lsid, Some(0x0a000000)),
            16 => assert_eq!(*lsid, Some(0x0a00ffff)),
            other => panic!("unexpected destination /{other}"),
        }
    }
    // The remapped /16 encodes under its assigned LS-ID with the body
    // mask carrying the real prefix length.
    let lsa = originate_external_lsa_with_id(1, 0x0a00ffff, &destinations[0], None).unwrap();
    assert_eq!(lsa.header.link_state_id, 0x0a00ffff);
    let body = decode_as_external_body(&lsa.body).unwrap();
    assert_eq!(body.network_mask, 0xffff_0000);
}

#[test]
fn assign_external_lsa_ids_unsolvable_returns_none() {
    // 10.0.0.0/8 already occupies the network address and
    // 10.0.255.255/32 the broadcast address - 10.0.0.0/16 cannot be
    // originated (RFC 2328 Appendix E: no automatic resolution).
    let mut existing: BTreeMap<u32, Lsa> = BTreeMap::new();
    existing.insert(
        0x0a000000u32,
        originate_external_lsa(
            1,
            &ExternalDestination::new(net(0x0a000000, 8), 5, ExternalMetricType::Type1),
            None,
        )
        .unwrap(),
    );
    existing.insert(
        0x0a00ffffu32,
        originate_external_lsa_with_id(
            1,
            0x0a00ffff,
            &ExternalDestination::new(net(0x0a00ffff, 32), 5, ExternalMetricType::Type1),
            None,
        )
        .unwrap(),
    );
    let destinations = vec![ExternalDestination::new(
        net(0x0a000000, 16),
        10,
        ExternalMetricType::Type2,
    )];
    let assigned = assign_external_lsa_ids(&destinations, &existing);
    assert_eq!(assigned.len(), 1);
    assert_eq!(assigned[0].1, None);
}

#[test]
fn assign_external_lsa_ids_remapped_refresh_is_a_fixed_point() {
    // The remapped pair refreshes in place: a prior instance must not
    // block its own re-derivation, so both keep their LS-IDs and the
    // assignment cannot drive a flush/reoriginate loop.
    let mut existing: BTreeMap<u32, Lsa> = BTreeMap::new();
    existing.insert(
        0x0a000000u32,
        originate_external_lsa(
            1,
            &ExternalDestination::new(net(0x0a000000, 8), 5, ExternalMetricType::Type1),
            None,
        )
        .unwrap(),
    );
    existing.insert(
        0x0a00ffffu32,
        originate_external_lsa_with_id(
            1,
            0x0a00ffff,
            &ExternalDestination::new(net(0x0a000000, 16), 10, ExternalMetricType::Type2),
            None,
        )
        .unwrap(),
    );
    let destinations = vec![
        ExternalDestination::new(net(0x0a000000, 8), 5, ExternalMetricType::Type1),
        ExternalDestination::new(net(0x0a000000, 16), 10, ExternalMetricType::Type2),
    ];
    let assigned = assign_external_lsa_ids(&destinations, &existing);
    for (dest, lsid) in &assigned {
        match dest.prefix.prefix_len {
            8 => assert_eq!(*lsid, Some(0x0a000000)),
            16 => assert_eq!(*lsid, Some(0x0a00ffff)),
            other => panic!("unexpected destination /{other}"),
        }
    }
}

#[test]
fn assign_external_lsa_ids_arrival_of_less_specific_displaces_the_prior() {
    // The "originate two LSAs at once" case: only the /16 exists
    // (installed at the network address), then the /8 arrives. The /8
    // takes the network address and the /16 moves to its broadcast
    // address - the prior instance's slot is re-derived, not held.
    let mut existing: BTreeMap<u32, Lsa> = BTreeMap::new();
    existing.insert(
        0x0a000000u32,
        originate_external_lsa(
            1,
            &ExternalDestination::new(net(0x0a000000, 16), 10, ExternalMetricType::Type2),
            None,
        )
        .unwrap(),
    );
    let destinations = vec![
        ExternalDestination::new(net(0x0a000000, 16), 10, ExternalMetricType::Type2),
        ExternalDestination::new(net(0x0a000000, 8), 5, ExternalMetricType::Type1),
    ];
    let assigned = assign_external_lsa_ids(&destinations, &existing);
    for (dest, lsid) in &assigned {
        match dest.prefix.prefix_len {
            8 => assert_eq!(*lsid, Some(0x0a000000)),
            16 => assert_eq!(*lsid, Some(0x0a00ffff)),
            other => panic!("unexpected destination /{other}"),
        }
    }
}

#[test]
fn originate_external_lsa_with_id_rejects_v6_and_exhaustion() {
    let v6 = Prefix::new_v6([0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 64);
    assert!(originate_external_lsa_with_id(
        1,
        1,
        &ExternalDestination::new(v6, 5, ExternalMetricType::Type1),
        None
    )
    .is_none());
    let dest = ExternalDestination::new(net(1, 32), 5, ExternalMetricType::Type1);
    assert!(originate_external_lsa_with_id(1, 1, &dest, Some(MAX_SEQUENCE_NUMBER)).is_none());
}
