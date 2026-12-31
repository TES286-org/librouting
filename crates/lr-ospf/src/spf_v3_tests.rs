use super::*;
use crate::lsa::v3::{
    originate_v3_intra_area_prefix_lsa, originate_v3_link_lsa, originate_v3_network_lsa,
    originate_v3_router_lsa, originate_v3_router_lsa_fragment, LINK_TYPE_POINTTOPOINT,
    LINK_TYPE_TRANSIT, LS_TYPE_ROUTER,
};

/// Two routers on a p2p link (interface ids 5 and 3), each with one
/// /64 on the link. r1 must learn r2's prefix via r2's link-local,
/// with our outgoing interface id 5.
#[test]
fn v3_p2p_two_routers_exchange_prefixes() {
    let mut db = Lsdb::new();
    let ll2 = fe80(2);
    let ll1 = fe80(1);
    // r1's Router-LSA: one p2p link to r2 (metric 10).
    db.install(
        originate_v3_router_lsa(
            0x0a00_0001,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 10,
                interface_id: 5,
                neighbor_interface_id: 3,
                neighbor_router_id: 0x0a00_0002,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    // r2's Router-LSA: the back-link.
    db.install(
        originate_v3_router_lsa(
            0x0a00_0002,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 10,
                interface_id: 3,
                neighbor_interface_id: 5,
                neighbor_router_id: 0x0a00_0001,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    // Link-LSAs: each router's link-local on the shared link, LS ID
    // = its interface id there.
    db.install(
        originate_v3_link_lsa(0x0a00_0001, 5, 1, 0x13, ll1, vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(0x0a00_0002, 3, 1, 0x13, ll2, vec![], None).unwrap(),
        0,
    );
    // Intra-Area-Prefix-LSAs: each router's own /64 (the addresses
    // of the link, NU/LA clear).
    let p1 = net64(1);
    let p2 = net64(2);
    db.install(
        originate_v3_intra_area_prefix_lsa(
            0x0a00_0001,
            1,
            LS_TYPE_ROUTER,
            0,
            0x0a00_0001,
            vec![p1.clone()],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_intra_area_prefix_lsa(
            0x0a00_0002,
            1,
            LS_TYPE_ROUTER,
            0,
            0x0a00_0002,
            vec![p2.clone()],
            None,
        )
        .unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, 0x0a00_0001);
    // r2 is reachable at cost 10 with r2's link-local as next hop
    // and our interface 5 as oif.
    let r2 = V3VertexId::Router(0x0a00_0002);
    assert_eq!(spf.vertices.get(&r2), Some(&10));
    let nh = spf
        .next_hops
        .get(&r2)
        .and_then(|v| v.first())
        .expect("next hop resolved");
    assert_eq!(nh.link_local, IpAddr::V6(ll2));
    assert_eq!(nh.interface_id, 5, "our p2p link's interface id");
    assert!(spf.adjacent_routers.contains(&0x0a00_0002));
    // Routes: r1's own prefix (connected, metric 0) and r2's prefix
    // (metric 10 via r2's link-local).
    let find = |p: &Prefix| {
        spf.routes
            .iter()
            .find(|r| r.prefix == *p)
            .cloned()
            .unwrap_or_else(|| panic!("route {} missing", p))
    };
    let own = find(&route_of(&p1));
    assert_eq!(own.metric, 0);
    assert!(own.next_hop.is_empty(), "own prefixes are connected");
    let remote = find(&route_of(&p2));
    assert_eq!(remote.metric, 10);
    assert_eq!(remote.next_hop.first().copied(), Some(IpAddr::V6(ll2)));
}

/// A three-router chain r1 - r2 - r3 (p2p): r1 must reach r3 through
/// r2's link-local (inherited next hop), at cost 20.
#[test]
fn v3_three_hop_chain_inherits_next_hop() {
    let mut db = Lsdb::new();
    let (r1, r2, r3) = (0x0a00_0001, 0x0a00_0002, 0x0a00_0003);
    let link = |metric: u16, ifid: u32, nifid: u32, nrid: u32| crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    db.install(
        originate_v3_router_lsa(r1, 0, 0x13, &[link(10, 5, 3, r2)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(r2, 0, 0x13, &[link(10, 3, 5, r1), link(10, 6, 7, r3)], None)
            .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(r3, 0, 0x13, &[link(10, 7, 6, r2)], None).unwrap(),
        0,
    );
    // Link-LSAs for every interface.
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 6, 1, 0x13, fe80(22), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r3, 7, 1, 0x13, fe80(3), vec![], None).unwrap(),
        0,
    );
    // r3's own /64.
    let p3 = net64(3);
    db.install(
        originate_v3_intra_area_prefix_lsa(r3, 1, LS_TYPE_ROUTER, 0, r3, vec![p3.clone()], None)
            .unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    let v3v = V3VertexId::Router(r3);
    assert_eq!(spf.vertices.get(&v3v), Some(&20), "10 + 10");
    let nh = spf
        .next_hops
        .get(&v3v)
        .and_then(|v| v.first())
        .expect("inherited next hop");
    assert_eq!(nh.link_local, IpAddr::V6(fe80(2)), "via r2");
    let route = spf
        .routes
        .iter()
        .find(|r| r.prefix == route_of(&p3))
        .expect("r3's prefix");
    assert_eq!(route.metric, 20);
    assert_eq!(route.next_hop.first().copied(), Some(IpAddr::V6(fe80(2))));
}

/// RFC 2328 section 16.1 (4) carried into RFC 5340 section 4.8: a vertex deeper
/// than an equal-cost parent inherits the parent's FULL next-hop set. r4 sits
/// two equal-cost paths (10+10) behind r2 and r3, so its set carries both
/// link-locals; r5 hangs off r4 alone and must inherit both - the
/// deep-inheritance path that first-entry truncation cut.
#[test]
fn v3_deep_vertex_inherits_the_full_parent_next_hop_set() {
    let mut db = Lsdb::new();
    let (r1, r2, r3, r4, r5) = (
        0x0a00_0001,
        0x0a00_0002,
        0x0a00_0003,
        0x0a00_0004,
        0x0a00_0005,
    );
    let link = |metric: u16, ifid: u32, nifid: u32, nrid: u32| crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    // r1: p2p to r2 (ifid 5<->3) and r3 (ifid 8<->3), both metric 10.
    db.install(
        originate_v3_router_lsa(r1, 0, 0x13, &[link(10, 5, 3, r2), link(10, 8, 3, r3)], None)
            .unwrap(),
        0,
    );
    // r2: toward r1 (ifid 3) and r4 (ifid 6<->1).
    db.install(
        originate_v3_router_lsa(r2, 0, 0x13, &[link(10, 3, 5, r1), link(10, 6, 1, r4)], None)
            .unwrap(),
        0,
    );
    // r3: toward r1 (ifid 3) and r4 (ifid 6<->2).
    db.install(
        originate_v3_router_lsa(r3, 0, 0x13, &[link(10, 3, 8, r1), link(10, 6, 2, r4)], None)
            .unwrap(),
        0,
    );
    // r4: back-links toward r2 and r3, plus the link toward r5.
    db.install(
        originate_v3_router_lsa(
            r4,
            0,
            0x13,
            &[link(10, 1, 6, r2), link(10, 2, 6, r3), link(5, 3, 1, r5)],
            None,
        )
        .unwrap(),
        0,
    );
    // r5: a p2p link back toward r4 and its own /64.
    db.install(
        originate_v3_router_lsa(r5, 0, 0x13, &[link(5, 1, 3, r4)], None).unwrap(),
        0,
    );
    // Link-LSAs for every interface above.
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 8, 1, 0x13, fe80(11), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r3, 3, 1, 0x13, fe80(3), vec![], None).unwrap(),
        0,
    );
    let p5 = net64(5);
    db.install(
        originate_v3_intra_area_prefix_lsa(r5, 1, LS_TYPE_ROUTER, 0, r5, vec![p5.clone()], None)
            .unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    // r4 is the equal-cost vertex: both link-locals.
    let r4_nhs = spf
        .next_hops
        .get(&V3VertexId::Router(r4))
        .expect("r4 reachable");
    assert_eq!(r4_nhs.len(), 2, "r4 carries both equal-cost next hops");
    // r5 is one more hop behind r4: the full inherited set.
    let r5_nhs = spf
        .next_hops
        .get(&V3VertexId::Router(r5))
        .expect("r5 reachable");
    assert_eq!(
        r5_nhs.len(),
        2,
        "v3 ECMP inheritance: r5 must inherit both of r4's next hops"
    );
    let lls: Vec<IpAddr> = r5_nhs.iter().map(|nh| nh.link_local).collect();
    assert!(lls.contains(&IpAddr::V6(fe80(2))), "via r2");
    assert!(lls.contains(&IpAddr::V6(fe80(3))), "via r3");
    // The Intra-Area-Prefix-LSA route behind r5 carries the set.
    let route = spf
        .routes
        .iter()
        .find(|r| r.prefix == route_of(&p5))
        .expect("r5's prefix");
    assert_eq!(route.next_hop.len(), 2, "the route inherits the full set");
}

/// A transit segment with an elected DR: the DR originates the
/// Network-LSA and the segment's Intra-Area-Prefix-LSA. A router on
/// the segment (r1) resolves the other member's (r3's) link-local
/// through the back-link, without a p2p adjacency.
#[test]
fn v3_transit_network_resolves_members() {
    let mut db = Lsdb::new();
    let (r1, r2, r3) = (0x0a00_0001, 0x0a00_0002, 0x0a00_0003);
    // r2 is the DR; its interface id on the segment is 9; r1's is 5,
    // r3's is 7. r1 and r3 are fully adjacent to r2 only.
    db.install(
        originate_v3_router_lsa(
            r1,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_TRANSIT,
                metric: 10,
                interface_id: 5,
                neighbor_interface_id: 9,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(
            r2,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_TRANSIT,
                metric: 10,
                interface_id: 9,
                neighbor_interface_id: 9,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(
            r3,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_TRANSIT,
                metric: 10,
                interface_id: 7,
                neighbor_interface_id: 9,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    // Network-LSA: DR r2, LS ID = its interface id 9, all three
    // attached.
    db.install(
        originate_v3_network_lsa(r2, 9, 0x13, &[r1, r2, r3], None).unwrap(),
        0,
    );
    // Link-LSAs on the segment.
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 9, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r3, 7, 1, 0x13, fe80(3), vec![], None).unwrap(),
        0,
    );
    // The segment's prefix, attached to the Network-LSA.
    let seg = net64(9);
    let seg_prefix = Prefix::new_v6(seg.addr, seg.prefix_len);
    db.install(
        originate_v3_intra_area_prefix_lsa(
            r2,
            1,
            crate::lsa::v3::LS_TYPE_NETWORK,
            9,
            r2,
            vec![seg.clone()],
            None,
        )
        .unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    // The network vertex: cost 10.
    let net = V3VertexId::Network(r2, 9);
    assert_eq!(spf.vertices.get(&net), Some(&10));
    // r2 and r3 ride the segment: both at cost 10, r3's link-local
    // resolved via its back-link transit entry (interface id 7 ->
    // Link-LSA 7).
    for (rid, ll) in [(r2, fe80(2)), (r3, fe80(3))] {
        let v = V3VertexId::Router(rid);
        assert_eq!(spf.vertices.get(&v), Some(&10));
        let nh = spf
            .next_hops
            .get(&v)
            .and_then(|v| v.first())
            .unwrap_or_else(|| panic!("nh for {rid}"));
        assert_eq!(nh.link_local, IpAddr::V6(ll));
        assert_eq!(nh.interface_id, 5, "our interface on the segment");
        assert!(spf.adjacent_routers.contains(&rid));
    }
    // The segment prefix is connected for r1 (directly attached).
    let route = spf.routes.iter().find(|r| r.prefix == seg_prefix).unwrap();
    assert_eq!(route.metric, 10);
    assert!(route.next_hop.is_empty());
}

/// RFC 2328 section 16.1 step (2)(b) through RFC 5340 section 4.8: an attached
/// router whose own Router-LSA carries no transit link back to the
/// network must not enter the tree through the network vertex. The
/// network->router relax used to admit every router the Network-LSA
/// listed, so a stale or forged Network-LSA placed an unreachable
/// router in the tree (and its Intra-Area-Prefix-LSA routes landed
/// on a nonexistent adjacency).
#[test]
fn v3_network_edge_requires_attached_router_backlink() {
    let mut db = Lsdb::new();
    let (r1, r2, r3) = (0x0a00_0001, 0x0a00_0002, 0x0a00_0003);
    // r2 is the DR (interface id 9); r1 rides the segment with a
    // transit link; r3's Router-LSA describes a p2p link elsewhere -
    // its transit link to the segment is missing.
    db.install(
        originate_v3_router_lsa(
            r1,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_TRANSIT,
                metric: 10,
                interface_id: 5,
                neighbor_interface_id: 9,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(
            r2,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_TRANSIT,
                metric: 10,
                interface_id: 9,
                neighbor_interface_id: 9,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(
            r3,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 10,
                interface_id: 7,
                neighbor_interface_id: 3,
                neighbor_router_id: 0x0a00_00ff,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    // The Network-LSA claims r3 is attached anyway.
    db.install(
        originate_v3_network_lsa(r2, 9, 0x13, &[r1, r2, r3], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 9, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    // A prefix hung off r3's router vertex - it must stay
    // unreachable, because r3 never enters the tree.
    let via_r3 = net64(3);
    let via_r3_prefix = Prefix::new_v6(via_r3.addr, via_r3.prefix_len);
    db.install(
        originate_v3_intra_area_prefix_lsa(
            r3,
            1,
            crate::lsa::v3::LS_TYPE_ROUTER,
            0,
            r3,
            vec![via_r3.clone()],
            None,
        )
        .unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    // r2 rides the segment as before.
    assert_eq!(spf.vertices.get(&V3VertexId::Router(r2)), Some(&10));
    // r3 is listed in the Network-LSA but has no backlink: it stays
    // out of the tree, out of the adjacency set and unreachable.
    assert_eq!(spf.vertices.get(&V3VertexId::Router(r3)), None);
    assert!(!spf.adjacent_routers.contains(&r3));
    let route = spf.routes.iter().find(|r| r.prefix == via_r3_prefix);
    assert!(
        route.is_none(),
        "a prefix behind a backlink-less router must not install"
    );
}

/// The same gate admits r3 once its Router-LSA carries the transit
/// link back - the mirror of `v3_transit_network_resolves_members`
/// with the backlink added, proving the rejection above is the
/// backlink's absence and not a construction artifact.
#[test]
fn v3_network_edge_relaxes_with_attached_router_backlink() {
    let mut db = Lsdb::new();
    let (r1, r2, r3) = (0x0a00_0001, 0x0a00_0002, 0x0a00_0003);
    db.install(
        originate_v3_router_lsa(
            r1,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_TRANSIT,
                metric: 10,
                interface_id: 5,
                neighbor_interface_id: 9,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(
            r2,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_TRANSIT,
                metric: 10,
                interface_id: 9,
                neighbor_interface_id: 9,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(
            r3,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_TRANSIT,
                metric: 10,
                interface_id: 7,
                neighbor_interface_id: 9,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_network_lsa(r2, 9, 0x13, &[r1, r2, r3], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 9, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r3, 7, 1, 0x13, fe80(3), vec![], None).unwrap(),
        0,
    );
    let via_r3 = net64(3);
    let via_r3_prefix = Prefix::new_v6(via_r3.addr, via_r3.prefix_len);
    db.install(
        originate_v3_intra_area_prefix_lsa(
            r3,
            1,
            crate::lsa::v3::LS_TYPE_ROUTER,
            0,
            r3,
            vec![via_r3.clone()],
            None,
        )
        .unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    assert_eq!(spf.vertices.get(&V3VertexId::Router(r3)), Some(&10));
    assert!(spf.adjacent_routers.contains(&r3));
    let route = spf
        .routes
        .iter()
        .find(|r| r.prefix == via_r3_prefix)
        .unwrap();
    assert_eq!(route.metric, 10);
    let nh = route.next_hop.first().unwrap();
    assert_eq!(nh, &IpAddr::V6(fe80(3)));
}

/// RFC 5340 section 4.8.1 excludes NU prefixes; LA interface addresses
/// remain reachable through their advertising router (section A.4.1).
#[test]
fn v3_la_prefixes_are_reachable_unless_nu_is_set() {
    let mut db = Lsdb::new();
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let link = crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: 5,
        neighbor_interface_id: 3,
        neighbor_router_id: r2,
    };
    db.install(
        originate_v3_router_lsa(r1, 0, 0x13, &[link], None).unwrap(),
        0,
    );
    let back = crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: 3,
        neighbor_interface_id: 5,
        neighbor_router_id: r1,
    };
    db.install(
        originate_v3_router_lsa(r2, 0, 0x13, &[back], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    // r2 advertises normal, NU, LA and LA+NU prefixes.
    let normal = net64(3);
    let mut nu = net64(4);
    nu.options = crate::lsa::v3::PREFIX_OPT_NU;
    let mut la = net64(5);
    la.prefix_len = 128;
    la.options = crate::lsa::v3::PREFIX_OPT_LA;
    let mut la_nu = net64(6);
    la_nu.prefix_len = 128;
    la_nu.options = crate::lsa::v3::PREFIX_OPT_LA | crate::lsa::v3::PREFIX_OPT_NU;
    db.install(
        originate_v3_intra_area_prefix_lsa(
            r2,
            1,
            LS_TYPE_ROUTER,
            0,
            r2,
            vec![normal.clone(), nu.clone(), la.clone(), la_nu.clone()],
            None,
        )
        .unwrap(),
        0,
    );
    for spf in [run_spf_v3(&db, r1), run_spf_v3_extended(&db, r1)] {
        assert!(spf.routes.iter().any(|r| r.prefix == route_of(&normal)));
        assert!(!spf.routes.iter().any(|r| r.prefix == route_of(&nu)));
        assert!(!spf.routes.iter().any(|r| r.prefix == route_of(&la_nu)));
        let host = spf
            .routes
            .iter()
            .find(|r| r.prefix == route_of(&la))
            .unwrap();
        assert_eq!(host.metric, 10);
        assert_eq!(host.next_hop.first().copied(), Some(IpAddr::V6(fe80(2))));
    }
}

/// A missing Link-LSA leaves the vertex reachable but without a
/// next hop - the route survives without a gateway.
#[test]
fn v3_missing_link_lsa_yields_no_next_hop() {
    let mut db = Lsdb::new();
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let link = crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: 5,
        neighbor_interface_id: 3,
        neighbor_router_id: r2,
    };
    db.install(
        originate_v3_router_lsa(r1, 0, 0x13, &[link], None).unwrap(),
        0,
    );
    let back = crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: 3,
        neighbor_interface_id: 5,
        neighbor_router_id: r1,
    };
    db.install(
        originate_v3_router_lsa(r2, 0, 0x13, &[back], None).unwrap(),
        0,
    );
    // Only r1's Link-LSA: r2's link-local is unknown.
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    let p2 = net64(2);
    db.install(
        originate_v3_intra_area_prefix_lsa(r2, 1, LS_TYPE_ROUTER, 0, r2, vec![p2.clone()], None)
            .unwrap(),
        0,
    );
    let spf = run_spf_v3(&db, r1);
    let v2v = V3VertexId::Router(r2);
    assert_eq!(spf.vertices.get(&v2v), Some(&10), "reachable");
    assert!(!spf.next_hops.contains_key(&v2v), "no Link-LSA, no nh");
    let route = spf
        .routes
        .iter()
        .find(|r| r.prefix == route_of(&p2))
        .unwrap();
    assert!(route.next_hop.is_empty());
}

fn route_of(p: &crate::lsa::v3::V3Prefix) -> Prefix {
    Prefix::new_v6(p.addr, p.prefix_len)
}

fn fe80(host: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 0xfe;
    a[1] = 0x80;
    a[15] = host;
    a
}

/// A /64 whose significant bits fit the 8 wire bytes: 2001:db8:0:hn::/64.
fn net64(host: u8) -> crate::lsa::v3::V3Prefix {
    let mut a = [0u8; 16];
    a[0] = 0x20;
    a[1] = 0x01;
    a[2] = 0x0d;
    a[3] = 0xb8;
    a[7] = host;
    crate::lsa::v3::V3Prefix {
        prefix_len: 64,
        options: 0,
        metric: 0,
        addr: a,
    }
}

/// RFC 9513 section 5: an SRv6 locator is reachable through its
/// advertising router. r2's locator becomes a locator route with
/// the p2p metric and r2's link-local first hop.
#[test]
fn v3_locator_route_follows_the_advertising_router() {
    use crate::lsa::srv6::{
        locator_route_type, originate_v3_srv6_locator_lsa, Srv6EndSidSubTlv, Srv6LocatorTlv,
        PREFIX_OPT_AC,
    };
    let mut db = Lsdb::new();
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let ll2 = fe80(2);
    db.install(
        originate_v3_router_lsa(
            r1,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 10,
                interface_id: 5,
                neighbor_interface_id: 3,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(
            r2,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 10,
                interface_id: 3,
                neighbor_interface_id: 5,
                neighbor_router_id: r1,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap(),
        0,
    );

    // r2's locator 2001:db8:1::/48 with one End SID.
    let mut prefix = [0u8; 16];
    prefix[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    let mut end_sid = [0u8; 16];
    end_sid[..6].copy_from_slice(&prefix[..6]);
    end_sid[15] = 1;
    let tlv = Srv6LocatorTlv {
        route_type: locator_route_type::INTRA_AREA,
        algorithm: 0,
        locator_len: 48,
        options: PREFIX_OPT_AC,
        metric: 0,
        prefix,
        end_sids: vec![Srv6EndSidSubTlv {
            flags: 0,
            behavior: 1,
            sid: end_sid,
            structure: None,
        }],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    db.install(
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&tlv), None).unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    assert_eq!(spf.locators.len(), 1, "the locator is the only route");
    let loc = &spf.locators[0];
    assert_eq!(loc.prefix, Prefix::new_v6(prefix, 48));
    assert_eq!(loc.algorithm, 0);
    assert_eq!(loc.metric, 10, "the router's p2p distance");
    assert_eq!(loc.next_hop.first().copied(), Some(IpAddr::V6(ll2)));
    assert_eq!(loc.advertising_router, r2);
}

/// The root's own locator is directly connected: metric 0 and no
/// first hop. Locators of routers unreachable from the root (no
/// Router-LSA) never become routes.
#[test]
fn v3_own_locator_connected_and_unreachable_locator_dropped() {
    use crate::lsa::srv6::{locator_route_type, originate_v3_srv6_locator_lsa, Srv6LocatorTlv};
    let mut db = Lsdb::new();
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let mk_tlv = |byte6: u8| {
        let mut prefix = [0u8; 16];
        prefix[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
        prefix[6] = byte6;
        Srv6LocatorTlv {
            route_type: locator_route_type::INTRA_AREA,
            algorithm: 0,
            locator_len: 56,
            options: 0,
            metric: 0,
            prefix,
            end_sids: vec![],
            fwd_addr: None,
            route_tag: None,
            ..Default::default()
        }
    };
    // r1's own locator.
    db.install(
        originate_v3_srv6_locator_lsa(r1, 0, &[mk_tlv(0)], None).unwrap(),
        0,
    );
    // r2's locator - but r2 has no Router-LSA, so it is
    // unreachable and section 5 installs nothing for it.
    db.install(
        originate_v3_srv6_locator_lsa(r2, 0, &[mk_tlv(1)], None).unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    assert_eq!(spf.locators.len(), 1, "r2's locator is unreachable");
    let loc = &spf.locators[0];
    assert_eq!(loc.advertising_router, r1);
    assert_eq!(loc.metric, 0);
    assert!(loc.next_hop.is_empty());
}

/// RFC 9513 section 5 - every supported route type produces a locator
/// route. The earlier slice computed only intra-area locators and
/// dropped the other route types; this test pins the contract that
/// inter-area, AS-external type 1 / 2, and NSSA type 1 / 2 are all
/// computed (the `v3_*_locator_*` tests below cover each route type's
/// metric and tie-break shape in detail).
///
/// The inter-area locator's reachability follows RFC 5340 section 4.8.3
/// (inter-area-prefix-LSA shape): a router that originates an SRv6
/// Locator TLV with route type 2 reports the locator's distance from
/// itself in the TLV metric. The receiving router adds that to its
/// SPF distance to the originator (the ABR), so a locator whose
/// originator is the root itself carries `metric = 0 + TLV.metric`
/// and an empty next hop (the root has no first hop toward itself).
#[test]
fn v3_inter_area_locator_computed_at_root_with_locator_metric() {
    use crate::lsa::srv6::{locator_route_type, originate_v3_srv6_locator_lsa, Srv6LocatorTlv};
    let mut db = Lsdb::new();
    let r1 = 0x0a00_0001;
    let mut prefix = [0u8; 16];
    prefix[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    let tlv = Srv6LocatorTlv {
        route_type: locator_route_type::INTER_AREA,
        algorithm: 0,
        locator_len: 48,
        options: 0,
        metric: 10,
        prefix,
        end_sids: vec![],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    db.install(
        originate_v3_srv6_locator_lsa(r1, 0, std::slice::from_ref(&tlv), None).unwrap(),
        0,
    );
    let spf = run_spf_v3(&db, r1);
    assert_eq!(spf.locators.len(), 1, "the inter-area locator is computed");
    let loc = &spf.locators[0];
    assert_eq!(loc.route_type, locator_route_type::INTER_AREA);
    assert_eq!(loc.metric, 10, "0 (root distance) + 10 (TLV metric)");
    assert_eq!(loc.internal_cost, 0, "the root is its own ABR");
    assert!(loc.next_hop.is_empty(), "no first hop toward the root");
    assert_eq!(loc.advertising_router, r1);
}

/// Inter-area locator reachability across a real p2p backbone (RFC 9513 section
/// 5 + RFC 5340 section 4.8.3): r2 is the ABR that originates the locator TLV
/// with route type 2 and a TLV metric of 5; r1 has an SPF distance of 10 to r2.
/// The computed locator carries `metric = 15`, `internal_cost = 10`, and r2's
/// link-local as the first hop - the same shape as a v3 inter-area-prefix route
/// derived from a 0x2003 LSA.
#[test]
fn v3_inter_area_locator_uses_abr_distance_plus_locator_metric() {
    use crate::lsa::srv6::{locator_route_type, originate_v3_srv6_locator_lsa, Srv6LocatorTlv};
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let (db, _ll1, ll2) = v3_p2p_lsdb(r1, r2, 5, 3, 10);
    let mut db = db;
    let mut prefix = [0u8; 16];
    prefix[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    let tlv = Srv6LocatorTlv {
        route_type: locator_route_type::INTER_AREA,
        algorithm: 0,
        locator_len: 48,
        options: 0,
        metric: 5,
        prefix,
        end_sids: vec![],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    db.install(
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&tlv), None).unwrap(),
        0,
    );
    let spf = run_spf_v3(&db, r1);
    assert_eq!(spf.locators.len(), 1);
    let loc = &spf.locators[0];
    assert_eq!(loc.route_type, locator_route_type::INTER_AREA);
    assert_eq!(loc.metric, 15, "10 (SPF to r2) + 5 (TLV metric)");
    assert_eq!(loc.internal_cost, 10);
    assert_eq!(loc.next_hop.first().copied(), Some(IpAddr::V6(ll2)));
    assert_eq!(loc.advertising_router, r2);
}

/// AS-external type-1 locator (RFC 9513 section 5 + RFC 2328 section 16.4
/// type-1): the TLV metric is added to the SPF distance to the ASBR, mirroring
/// the type-1 external route shape (`internal_cost + external_metric`).
#[test]
fn v3_external_type1_locator_uses_asbr_distance_plus_external_metric() {
    use crate::lsa::srv6::{locator_route_type, originate_v3_srv6_locator_lsa, Srv6LocatorTlv};
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let (db, _ll1, ll2) = v3_p2p_lsdb(r1, r2, 5, 3, 10);
    let mut db = db;
    let mut prefix = [0u8; 16];
    prefix[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02]);
    let tlv = Srv6LocatorTlv {
        route_type: locator_route_type::AS_EXTERNAL_1,
        algorithm: 0,
        locator_len: 48,
        options: 0,
        metric: 100,
        prefix,
        end_sids: vec![],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    db.install(
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&tlv), None).unwrap(),
        0,
    );
    let spf = run_spf_v3(&db, r1);
    assert_eq!(spf.locators.len(), 1);
    let loc = &spf.locators[0];
    assert_eq!(loc.route_type, locator_route_type::AS_EXTERNAL_1);
    assert_eq!(loc.metric, 110, "10 (SPF to ASBR) + 100 (external metric)");
    assert_eq!(loc.internal_cost, 10);
    assert_eq!(loc.next_hop.first().copied(), Some(IpAddr::V6(ll2)));
    assert_eq!(loc.advertising_router, r2);
}

/// AS-external type-2 locator (RFC 9513 section 5 + RFC 2328 section 16.4
/// type-2): the TLV metric is the primary metric (the external metric
/// dominates); the SPF distance to the ASBR is the section 16.4 (6)
/// tie-breaker, recorded in `internal_cost`.
#[test]
fn v3_external_type2_locator_metric_is_external_only() {
    use crate::lsa::srv6::{locator_route_type, originate_v3_srv6_locator_lsa, Srv6LocatorTlv};
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let (db, _ll1, ll2) = v3_p2p_lsdb(r1, r2, 5, 3, 10);
    let mut db = db;
    let mut prefix = [0u8; 16];
    prefix[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x03]);
    let tlv = Srv6LocatorTlv {
        route_type: locator_route_type::AS_EXTERNAL_2,
        algorithm: 0,
        locator_len: 48,
        options: 0,
        metric: 100,
        prefix,
        end_sids: vec![],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    db.install(
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&tlv), None).unwrap(),
        0,
    );
    let spf = run_spf_v3(&db, r1);
    assert_eq!(spf.locators.len(), 1);
    let loc = &spf.locators[0];
    assert_eq!(loc.route_type, locator_route_type::AS_EXTERNAL_2);
    assert_eq!(
        loc.metric, 100,
        "type-2: the external metric is the primary"
    );
    assert_eq!(
        loc.internal_cost, 10,
        "the SPF distance to the ASBR is the tie-breaker"
    );
    assert_eq!(loc.next_hop.first().copied(), Some(IpAddr::V6(ll2)));
    assert_eq!(loc.advertising_router, r2);
}

/// NSSA type-1 locator (RFC 9513 section 5 + RFC 3101 section 2.5): same metric
/// shape as AS-external type-1 (internal cost + TLV metric), but the
/// advertising router is an NSSA ASBR.
#[test]
fn v3_nssa_type1_locator_uses_asbr_distance_plus_external_metric() {
    use crate::lsa::srv6::{locator_route_type, originate_v3_srv6_locator_lsa, Srv6LocatorTlv};
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let (db, _ll1, ll2) = v3_p2p_lsdb(r1, r2, 5, 3, 10);
    let mut db = db;
    let mut prefix = [0u8; 16];
    prefix[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x04]);
    let tlv = Srv6LocatorTlv {
        route_type: locator_route_type::NSSA_1,
        algorithm: 0,
        locator_len: 48,
        options: 0,
        metric: 100,
        prefix,
        end_sids: vec![],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    db.install(
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&tlv), None).unwrap(),
        0,
    );
    let spf = run_spf_v3(&db, r1);
    assert_eq!(spf.locators.len(), 1);
    let loc = &spf.locators[0];
    assert_eq!(loc.route_type, locator_route_type::NSSA_1);
    assert_eq!(loc.metric, 110);
    assert_eq!(loc.internal_cost, 10);
    assert_eq!(loc.next_hop.first().copied(), Some(IpAddr::V6(ll2)));
    assert_eq!(loc.advertising_router, r2);
}

/// NSSA type-2 locator (RFC 9513 section 5 + RFC 3101 section 2.5): same metric
/// shape as AS-external type-2 (TLV metric as primary, internal cost
/// as tie-breaker).
#[test]
fn v3_nssa_type2_locator_metric_is_external_only() {
    use crate::lsa::srv6::{locator_route_type, originate_v3_srv6_locator_lsa, Srv6LocatorTlv};
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let (db, _ll1, ll2) = v3_p2p_lsdb(r1, r2, 5, 3, 10);
    let mut db = db;
    let mut prefix = [0u8; 16];
    prefix[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x05]);
    let tlv = Srv6LocatorTlv {
        route_type: locator_route_type::NSSA_2,
        algorithm: 0,
        locator_len: 48,
        options: 0,
        metric: 100,
        prefix,
        end_sids: vec![],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    db.install(
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&tlv), None).unwrap(),
        0,
    );
    let spf = run_spf_v3(&db, r1);
    assert_eq!(spf.locators.len(), 1);
    let loc = &spf.locators[0];
    assert_eq!(loc.route_type, locator_route_type::NSSA_2);
    assert_eq!(
        loc.metric, 100,
        "type-2: the external metric is the primary"
    );
    assert_eq!(loc.internal_cost, 10);
    assert_eq!(loc.next_hop.first().copied(), Some(IpAddr::V6(ll2)));
    assert_eq!(loc.advertising_router, r2);
}

/// An unreachable locator (TLV metric 0xFFFFFFFF) never becomes a
/// route regardless of route type - section 7.1 marks the TLV unreachable
/// and the SRv6 database projection drops it before this loop runs.
#[test]
fn v3_unreachable_locator_metric_drops_for_every_route_type() {
    use crate::lsa::srv6::{locator_route_type, originate_v3_srv6_locator_lsa, Srv6LocatorTlv};
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let (db, _ll1, _ll2) = v3_p2p_lsdb(r1, r2, 5, 3, 10);
    let mut db = db;
    let mk = |route_type: u8, byte6: u8| {
        let mut prefix = [0u8; 16];
        prefix[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
        prefix[6] = byte6;
        Srv6LocatorTlv {
            route_type,
            algorithm: 0,
            locator_len: 48,
            options: 0,
            metric: u32::MAX,
            prefix,
            end_sids: vec![],
            fwd_addr: None,
            route_tag: None,
            ..Default::default()
        }
    };
    for (rt, byte6) in [
        (locator_route_type::INTRA_AREA, 0u8),
        (locator_route_type::INTER_AREA, 1u8),
        (locator_route_type::AS_EXTERNAL_1, 2u8),
        (locator_route_type::AS_EXTERNAL_2, 3u8),
        (locator_route_type::NSSA_1, 4u8),
        (locator_route_type::NSSA_2, 5u8),
    ] {
        db.install(
            originate_v3_srv6_locator_lsa(
                r2,
                byte6 as u32,
                std::slice::from_ref(&mk(rt, byte6)),
                None,
            )
            .unwrap(),
            0,
        );
    }
    let spf = run_spf_v3(&db, r1);
    assert!(spf.locators.is_empty(), "all six locators are unreachable");
}

/// A locator whose advertising router is unreachable from the root
/// has no SPF distance, so the locator is skipped (no first hop, no
/// metric) regardless of route type. section 5 requires the advertising
/// router to be reachable before the locator can install.
#[test]
fn v3_locator_with_unreachable_advertising_router_dropped_for_every_route_type() {
    use crate::lsa::srv6::{locator_route_type, originate_v3_srv6_locator_lsa, Srv6LocatorTlv};
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    // LSDB with r1's Router-LSA only - r2 is advertised as a
    // neighbour, but r2's own Router-LSA is absent so SPF can never
    // relax through it and r2 stays unreachable.
    let mut db = Lsdb::new();
    db.install(
        originate_v3_router_lsa(
            r1,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 10,
                interface_id: 5,
                neighbor_interface_id: 3,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    let mk = |route_type: u8, byte6: u8| {
        let mut prefix = [0u8; 16];
        prefix[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
        prefix[6] = byte6;
        Srv6LocatorTlv {
            route_type,
            algorithm: 0,
            locator_len: 48,
            options: 0,
            metric: 5,
            prefix,
            end_sids: vec![],
            fwd_addr: None,
            route_tag: None,
            ..Default::default()
        }
    };
    for (rt, byte6) in [
        (locator_route_type::INTRA_AREA, 0u8),
        (locator_route_type::INTER_AREA, 1u8),
        (locator_route_type::AS_EXTERNAL_1, 2u8),
        (locator_route_type::AS_EXTERNAL_2, 3u8),
        (locator_route_type::NSSA_1, 4u8),
        (locator_route_type::NSSA_2, 5u8),
    ] {
        db.install(
            originate_v3_srv6_locator_lsa(
                r2,
                byte6 as u32,
                std::slice::from_ref(&mk(rt, byte6)),
                None,
            )
            .unwrap(),
            0,
        );
    }
    let spf = run_spf_v3(&db, r1);
    assert!(
        spf.locators.is_empty(),
        "r2 is unreachable; all six locators are skipped"
    );
}

/// r1 - r2 p2p backbone with both Router-LSAs, Link-LSAs and the
/// shared /64. Returns the LSDB and the routers' link-locals.
fn v3_p2p_lsdb(
    r1: u32,
    r2: u32,
    ifid1: u32,
    ifid2: u32,
    metric: u16,
) -> (Lsdb, [u8; 16], [u8; 16]) {
    let mut db = Lsdb::new();
    let mk = |_from: u32, from_if: u32, to_if: u32, to: u32| crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric,
        interface_id: from_if,
        neighbor_interface_id: to_if,
        neighbor_router_id: to,
    };
    db.install(
        originate_v3_router_lsa(r1, 0, 0x13, &[mk(r1, ifid1, ifid2, r2)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(r2, 0, 0x13, &[mk(r2, ifid2, ifid1, r1)], None).unwrap(),
        0,
    );
    let ll1 = fe80(1);
    let ll2 = fe80(2);
    db.install(
        originate_v3_link_lsa(r1, ifid1, 1, 0x13, ll1, vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, ifid2, 1, 0x13, ll2, vec![], None).unwrap(),
        0,
    );
    (db, ll1, ll2)
}

/// A 0x2003 inter-area-prefix-LSA body for `prefix` at `metric`.
fn inter_prefix_body(prefix: Prefix, metric: u32, options: u8) -> Vec<u8> {
    let mut body = vec![0u8];
    body.extend_from_slice(&metric.to_be_bytes()[1..4]);
    body.push(prefix.prefix_len);
    body.push(options);
    body.extend_from_slice(&0u16.to_be_bytes());
    let n = (prefix.prefix_len as usize).div_ceil(8);
    let padded = n.next_multiple_of(4);
    match prefix.addr {
        IpAddr::V6(b) => body.extend_from_slice(&b[..n.min(16)]),
        IpAddr::V4(b) => body.extend_from_slice(&b[..n.min(4)]),
    }
    body.resize(body.len() + (padded - n), 0);
    body
}

/// A finalized 0x2003 inter-area-prefix-LSA from `adv`.
fn inter_prefix_lsa(
    ls_id: u32,
    adv: u32,
    prefix: Prefix,
    metric: u32,
    options: u8,
) -> crate::lsa::Lsa {
    let mut lsa = crate::lsa::Lsa {
        header: crate::lsa::LsaHeader {
            ls_age: 0,
            options: 0,
            ls_type: LS_TYPE_INTER_PREFIX,
            link_state_id: ls_id,
            advertising_router: adv,
            ls_sequence_number: 0x8000_0001,
            ls_checksum: 0,
            length: 0,
        },
        body: inter_prefix_body(prefix, metric, options),
    };
    lsa.finalize();
    lsa
}

/// section 4.8.3: a 0x2003 from a reachable border router yields an
/// inter-area candidate with dist(border) + metric; LSInfinity and
/// NU-marked prefixes are skipped; unreachable border routers
/// contribute nothing.
#[test]
fn v3_inter_area_prefix_calc() {
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let (mut db, _ll1, ll2) = v3_p2p_lsdb(r1, r2, 5, 3, 10);
    let p_a = Prefix::new_v6(
        {
            let mut a = [0u8; 16];
            a[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 1]);
            a
        },
        48,
    );
    let p_nu = Prefix::new_v6(
        {
            let mut a = [0u8; 16];
            a[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 2]);
            a
        },
        48,
    );
    // r2's summaries: p_a at metric 7, p_nu NU-marked, and an
    // LSInfinity default.
    db.install(inter_prefix_lsa(1, r2, p_a, 7, 0), 0);
    db.install(inter_prefix_lsa(2, r2, p_nu, 7, PREFIX_OPT_NU), 0);
    db.install(
        inter_prefix_lsa(3, r2, Prefix::new_v6([0u8; 16], 0), 0x00ff_ffff, 0),
        0,
    );
    // A summary from a router with no Router-LSA: unreachable.
    db.install(inter_prefix_lsa(4, 0x0a00_0009, p_a, 1, 0), 0);

    let spf = run_spf_v3(&db, r1);
    let inter = summary_routes_v3(&db, &spf);
    assert_eq!(inter.len(), 1, "only p_a survives");
    let route = &inter[0];
    assert_eq!(route.prefix, p_a);
    assert_eq!(route.metric, 17, "dist(r2)=10 + metric 7");
    assert_eq!(route.border_router, Some(r2));
    assert_eq!(route.next_hop.first().copied(), Some(IpAddr::V6(ll2)));
}

/// Candidate selection for identical prefixes: the lowest metric
/// wins across border routers; an exact tie falls to the lower
/// border router ID; duplicate LSAs from one border router keep the
/// lowest metric.
#[test]
fn v3_inter_area_prefix_best_candidate_wins() {
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let mut db = Lsdb::new();
    let p = Prefix::new_v6(
        {
            let mut a = [0u8; 16];
            a[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 3]);
            a
        },
        48,
    );
    // r1 p2p-connects to r2, r4 and r5 (all metric 10) so all three
    // border routers are intra-area reachable.
    let r4 = 0x0a00_0004;
    let r5 = 0x0a00_0005;
    let mk_link = |ifid: u32, nifid: u32, nrid: u32| crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    let back = |ifid: u32, nifid: u32, nrid: u32| crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    db.install(
        originate_v3_router_lsa(
            r1,
            0,
            0x13,
            &[mk_link(5, 3, r2), mk_link(6, 8, r4), mk_link(7, 9, r5)],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(r2, 0, 0x13, &[back(3, 5, r1)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(r4, 0, 0x13, &[back(8, 6, r1)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(r5, 0, 0x13, &[back(9, 7, r1)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r4, 8, 1, 0x13, fe80(4), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r5, 9, 1, 0x13, fe80(5), vec![], None).unwrap(),
        0,
    );
    // Candidates: r2 metric 5 -> 15, r4 metric 1 -> 11 (wins on
    // metric), r5 metric 5 -> 15 (ties with r2 but r2's ID is
    // lower). r2's duplicate metric 9 LSA loses to its own metric 5.
    db.install(inter_prefix_lsa(10, r2, p, 5, 0), 0);
    db.install(inter_prefix_lsa(11, r2, p, 9, 0), 0);
    db.install(inter_prefix_lsa(12, r4, p, 1, 0), 0);
    db.install(inter_prefix_lsa(13, r5, p, 5, 0), 0);

    let spf = run_spf_v3(&db, r1);
    let inter = summary_routes_v3(&db, &spf);
    assert_eq!(inter.len(), 1);
    assert_eq!(inter[0].metric, 11, "r4's metric-1 candidate wins");
    assert_eq!(inter[0].border_router, Some(r4));
}

// ------------------------------------------------------------------
// RFC 8362 Extended-LSA reception
// ------------------------------------------------------------------

/// Helper: the p2p link descriptor for the E-Router-LSA.
fn e_link(metric: u16, ifid: u32, nifid: u32, nrid: u32) -> crate::lsa::ERouterLinkTlv {
    crate::lsa::ERouterLinkTlv {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
        sub_tlvs: Vec::new(),
    }
}

/// Helper: an Intra-Area-Prefix TLV around one prefix.
fn e_prefix_tlv(p: &crate::lsa::v3::V3Prefix) -> crate::lsa::EPrefixTlv {
    crate::lsa::EPrefixTlv {
        metric: 0,
        prefix: p.clone(),
        sub_tlvs: Vec::new(),
    }
}

/// RFC 8362 section 6.1: the same two-router p2p topology expressed
/// entirely in Extended LSAs (E-Router, E-Link, E-IAP referencing
/// the E-Router-LSA) computes the same vertices, next hops and
/// routes as the legacy encoding - the acceptance shape for the
/// E-LSA reception path.
#[test]
fn v3_e_lsa_topology_matches_legacy() {
    let r1 = 0x0a00_0001;
    let r2 = 0x0a00_0002;
    let ll1 = fe80(1);
    let ll2 = fe80(2);
    let p1 = net64(1);
    let p2 = net64(2);
    let mut legacy = Lsdb::new();
    legacy.install(
        originate_v3_router_lsa(
            r1,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 10,
                interface_id: 5,
                neighbor_interface_id: 3,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    legacy.install(
        originate_v3_router_lsa(
            r2,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 10,
                interface_id: 3,
                neighbor_interface_id: 5,
                neighbor_router_id: r1,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    legacy.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, ll1, vec![], None).unwrap(),
        0,
    );
    legacy.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap(),
        0,
    );
    legacy.install(
        originate_v3_intra_area_prefix_lsa(r1, 1, LS_TYPE_ROUTER, 0, r1, vec![p1.clone()], None)
            .unwrap(),
        0,
    );
    legacy.install(
        originate_v3_intra_area_prefix_lsa(r2, 1, LS_TYPE_ROUTER, 0, r2, vec![p2.clone()], None)
            .unwrap(),
        0,
    );
    let expect = run_spf_v3(&legacy, r1);

    let mut ext = Lsdb::new();
    ext.install(
        crate::lsa::originate_v3_e_router_lsa(r1, 0, 0x13, vec![e_link(10, 5, 3, r2)], None)
            .unwrap(),
        0,
    );
    ext.install(
        crate::lsa::originate_v3_e_router_lsa(r2, 0, 0x13, vec![e_link(10, 3, 5, r1)], None)
            .unwrap(),
        0,
    );
    ext.install(
        crate::lsa::originate_v3_e_link_lsa(r1, 5, 1, 0x13, ll1, vec![], None).unwrap(),
        0,
    );
    ext.install(
        crate::lsa::originate_v3_e_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap(),
        0,
    );
    // The E-IAP references the E-Router-LSA type (RFC 8362 section 4.8).
    ext.install(
        crate::lsa::originate_v3_e_intra_area_prefix_lsa(
            r1,
            1,
            crate::lsa::LS_TYPE_E_ROUTER,
            0,
            r1,
            vec![e_prefix_tlv(&p1)],
            None,
        )
        .unwrap(),
        0,
    );
    ext.install(
        crate::lsa::originate_v3_e_intra_area_prefix_lsa(
            r2,
            1,
            crate::lsa::LS_TYPE_E_ROUTER,
            0,
            r2,
            vec![e_prefix_tlv(&p2)],
            None,
        )
        .unwrap(),
        0,
    );

    let spf = run_spf_v3_extended(&ext, r1);
    assert_eq!(spf.vertices, expect.vertices);
    assert_eq!(spf.next_hops, expect.next_hops);
    assert_eq!(spf.adjacent_routers, expect.adjacent_routers);
    assert_eq!(spf.routes, expect.routes);
    // And the concrete acceptance: r2 at cost 10 through its
    // link-local, both prefixes present.
    assert_eq!(spf.vertices.get(&V3VertexId::Router(r2)), Some(&10));
    assert_eq!(
        spf.next_hops
            .get(&V3VertexId::Router(r2))
            .and_then(|v| v.first())
            .unwrap()
            .link_local,
        IpAddr::V6(ll2)
    );
    assert_eq!(spf.routes.len(), 2);
}

/// RFC 8362 section 6.1/section 6.2: in extended mode a speaker's E-Router-LSA
/// overrides its legacy Router-LSA; in legacy mode the E-LSAs take
/// no part in the calculation at all.
#[test]
fn v3_e_lsa_preference_and_legacy_ignoring() {
    let r1 = 0x0a00_0001;
    let r2 = 0x0a00_0002;
    let mut db = Lsdb::new();
    // r1 legacy only (root).
    db.install(
        originate_v3_router_lsa(
            r1,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 10,
                interface_id: 5,
                neighbor_interface_id: 3,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    // r2 BOTH forms: legacy says metric 10, E says metric 42.
    db.install(
        originate_v3_router_lsa(
            r2,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 10,
                interface_id: 3,
                neighbor_interface_id: 5,
                neighbor_router_id: r1,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        crate::lsa::originate_v3_e_router_lsa(r2, 0, 0x13, vec![e_link(42, 3, 5, r1)], None)
            .unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );

    // Extended mode: r2's E-Router-LSA wins - its back-link carries
    // metric 42, so r2's vertex distance stays 10 (r1's own link
    // metric) but the E form is what provided the back-link.
    let ext = run_spf_v3_extended(&db, r1);
    assert_eq!(ext.vertices.get(&V3VertexId::Router(r2)), Some(&10));
    assert!(ext.next_hops.contains_key(&V3VertexId::Router(r2)));

    // Legacy mode: the E-LSA is invisible - r2 still at 10 (the
    // legacy back-link provides bidirectionality).
    let legacy = run_spf_v3(&db, r1);
    assert_eq!(legacy.vertices.get(&V3VertexId::Router(r2)), Some(&10));

    // E-only topology under legacy mode: nothing but the root -
    // section 6.2's "stored, re-flooded, not used for the SPF".
    let mut e_only = Lsdb::new();
    e_only.install(
        crate::lsa::originate_v3_e_router_lsa(r2, 0, 0x13, vec![e_link(10, 3, 5, r1)], None)
            .unwrap(),
        0,
    );
    let none = run_spf_v3(&e_only, r1);
    assert!(
        none.vertices.is_empty(),
        "no vertex relaxes from an E-only topology in legacy mode"
    );
    assert!(none.routes.is_empty());
}

/// RFC 8362 section 4.3: an E-Inter-Area-Prefix-LSA from a reachable
/// border router contributes the inter-area route in extended mode
/// and is ignored in legacy mode.
#[test]
fn summary_routes_v3_e_inter_area_prefix() {
    let r1 = 0x0a00_0001;
    let r2 = 0x0a00_0002;
    let p = Prefix::new_v6(
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0],
        64,
    );
    let mut db = Lsdb::new();
    db.install(
        originate_v3_router_lsa(
            r1,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 5,
                interface_id: 1,
                neighbor_interface_id: 1,
                neighbor_router_id: r2,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(
            r2,
            0,
            0x13,
            &[crate::lsa::v3::V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 5,
                interface_id: 1,
                neighbor_interface_id: 1,
                neighbor_router_id: r1,
            }],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        crate::lsa::originate_v3_e_inter_area_prefix_lsa(r2, 1, 30, &p, None).unwrap(),
        0,
    );

    let spf = run_spf_v3_extended(&db, r1);
    let inter = summary_routes_v3_extended(&db, &spf);
    assert_eq!(inter.len(), 1);
    assert_eq!(inter[0].prefix, p);
    assert_eq!(inter[0].metric, 35, "dist(r2)=5 + summary metric 30");
    assert_eq!(inter[0].border_router, Some(r2));

    // Legacy mode ignores the 0xA023.
    let spf_legacy = run_spf_v3(&db, r1);
    assert!(summary_routes_v3(&db, &spf_legacy).is_empty());
}

/// RFC 5340 section 4.4.2: a router may originate multiple Router-LSAs per
/// area, disambiguated by the Link State ID (the fragment number 0, 1,
/// 2, ...). A receiver MUST merge all fragments of the same advertising
/// router into one virtual vertex - only the first fragment supplies
/// the bits/options; every subsequent fragment's link list is appended
/// to the merged vertex.
///
/// This test injects two Router-LSA fragments from r2: fragment 0
/// carries the back-link to r1, fragment 1 carries the forward link to
/// r3. Before the fix, only fragment 0 was visible to the SPF walk and
/// r3 was unreachable through r2 - the adjacency silently dropped, the
/// SPF tree lost everything beyond fragment 0.
#[test]
fn v3_fragmented_router_lsa_merges_links_across_fragments() {
    let mut db = Lsdb::new();
    let (r1, r2, r3) = (0x0a00_0001, 0x0a00_0002, 0x0a00_0003);
    let link = |metric: u16, ifid: u32, nifid: u32, nrid: u32| crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    // r1: single fragment with the link to r2.
    db.install(
        originate_v3_router_lsa(r1, 0, 0x13, &[link(10, 5, 3, r2)], None).unwrap(),
        0,
    );
    // r2: fragment 0 - back-link to r1.
    db.install(
        originate_v3_router_lsa_fragment(r2, 0, 0, 0x13, &[link(10, 3, 5, r1)], None).unwrap(),
        0,
    );
    // r2: fragment 1 - forward link to r3.
    db.install(
        originate_v3_router_lsa_fragment(r2, 1, 0, 0x13, &[link(10, 6, 7, r3)], None).unwrap(),
        0,
    );
    // r3: single fragment with the back-link to r2.
    db.install(
        originate_v3_router_lsa(r3, 0, 0x13, &[link(10, 7, 6, r2)], None).unwrap(),
        0,
    );
    // Link-LSAs for every interface.
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 6, 1, 0x13, fe80(22), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r3, 7, 1, 0x13, fe80(3), vec![], None).unwrap(),
        0,
    );
    // r3's own /64.
    let p3 = net64(3);
    db.install(
        originate_v3_intra_area_prefix_lsa(r3, 1, LS_TYPE_ROUTER, 0, r3, vec![p3.clone()], None)
            .unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    let v3v = V3VertexId::Router(r3);
    // r3 is reachable at 10 (r1->r2) + 10 (r2->r3) = 20 - only because
    // r2's two fragments were merged. Without the fix, the SPF walk
    // never sees r2's link to r3 and the assertion fails.
    assert_eq!(
        spf.vertices.get(&v3v),
        Some(&20),
        "r3 reachable through r2's fragment 1"
    );
    let nh = spf
        .next_hops
        .get(&v3v)
        .and_then(|v| v.first())
        .expect("inherited next hop survives the merge");
    assert_eq!(
        nh.link_local,
        IpAddr::V6(fe80(2)),
        "via r2's first interface"
    );
    let route = spf
        .routes
        .iter()
        .find(|r| r.prefix == route_of(&p3))
        .expect("r3's prefix becomes a route");
    assert_eq!(route.metric, 20);
    assert_eq!(route.next_hop.first().copied(), Some(IpAddr::V6(fe80(2))));
}

/// Fragment-1-only routers (a router whose fragment 0 was lost or never
/// originated) still appear in the SPF tree: the first fragment the
/// receiver sees supplies the bits/options, and the merged vertex has
/// the links that fragment carried. This pins the section 4.4.2 "first
/// fragment seen" rule (vs. "first fragment by Link State ID" - which
/// would be a stronger invariant the spec does not require).
#[test]
fn v3_fragmented_router_lsa_first_fragment_seen_supplies_bits_and_options() {
    let mut db = Lsdb::new();
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let link = |metric: u16, ifid: u32, nifid: u32, nrid: u32| crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    db.install(
        originate_v3_router_lsa(r1, 0, 0x13, &[link(10, 5, 3, r2)], None).unwrap(),
        0,
    );
    // r2's only fragment carries Link State ID 5 (a non-zero fragment
    // number is unusual but legal per section 4.4.2 - the receiver must merge
    // any fragment the router originates into the virtual vertex).
    db.install(
        originate_v3_router_lsa_fragment(r2, 5, 0, 0x13, &[link(10, 3, 5, r1)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    let v3v = V3VertexId::Router(r2);
    assert_eq!(spf.vertices.get(&v3v), Some(&10));
    // section 4.4.2 mandates the bits/options be identical across fragments
    // the router originates; the receiver takes the value from the
    // first fragment seen (here, fragment 5 - the only one).
    assert_eq!(
        spf.router_options.get(&r2).copied(),
        Some(0x13),
        "options come from the first fragment seen",
    );
    let nh = spf
        .next_hops
        .get(&v3v)
        .and_then(|v| v.first())
        .expect("next hop resolved");
    assert_eq!(nh.link_local, IpAddr::V6(fe80(2)));
}

/// A router that originates fragments out of order (fragment 1 first,
/// fragment 0 second) - the LSDB iteration order is ascending by
/// `LsaKey`, so the canonical walk still visits fragment 0 first. This
/// test pins the merge is order-stable: the bits/options come from
/// fragment 0 regardless of when `install` was called.
#[test]
fn v3_fragmented_router_lsa_merge_is_lsdb_order_stable() {
    let mut db = Lsdb::new();
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let link = |metric: u16, ifid: u32, nifid: u32, nrid: u32| crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    db.install(
        originate_v3_router_lsa(r1, 0, 0x13, &[link(10, 5, 3, r2)], None).unwrap(),
        0,
    );
    // Install fragment 1 BEFORE fragment 0 - Lsdb::iter visits by
    // ascending key, so the merge still starts from fragment 0.
    db.install(
        originate_v3_router_lsa_fragment(
            r2,
            1,
            0,
            0x11, // intentionally different - fragment 1 should not win
            &[link(15, 6, 7, 0x0a00_0003)],
            None,
        )
        .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa_fragment(r2, 0, 0, 0x13, &[link(10, 3, 5, r1)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    // section 4.4.2: bits/options come from the lowest-LS-ID fragment, not the
    // first-installed one. Without the LSDB-order stability, fragment 1
    // (installed first) would have leaked its 0x11 options into the
    // merged vertex.
    assert_eq!(
        spf.router_options.get(&r2).copied(),
        Some(0x13),
        "options come from the lowest-LS-ID fragment",
    );
    // r2 is reachable (the back-link in fragment 0).
    let v3v = V3VertexId::Router(r2);
    assert_eq!(spf.vertices.get(&v3v), Some(&10));
    let nh = spf
        .next_hops
        .get(&v3v)
        .and_then(|v| v.first())
        .expect("next hop resolved");
    assert_eq!(nh.link_local, IpAddr::V6(fe80(2)));
}

/// RFC 8362 section 4.1 (Extended-LSA mode): E-Router-LSAs inherit the same
/// fragmentation rule legacy Router-LSAs use (RFC 5340 section 4.4.2). The
/// receiver merges all E-Router-LSA fragments of the same advertising
/// router into one virtual vertex; the first fragment supplies the
/// bits/options, subsequent fragments append their Router-Link TLVs to
/// the merged body. Before the fix, only fragment 0 was visible to the
/// SPF walk - the E-Router-LSA pre-pass used a `BTreeSet::insert`
/// sentinel that silently dropped every fragment after the first.
#[test]
fn v3_extended_fragmented_e_router_lsa_merges_links_across_fragments() {
    let mut db = Lsdb::new();
    let (r1, r2, r3) = (0x0a00_0001, 0x0a00_0002, 0x0a00_0003);
    // r1: single E-Router-LSA fragment with the link to r2.
    db.install(
        crate::lsa::originate_v3_e_router_lsa(r1, 0, 0x13, vec![e_link(10, 5, 3, r2)], None)
            .unwrap(),
        0,
    );
    // r2: E-Router-LSA fragment 0 - back-link to r1.
    db.install(
        crate::lsa::originate_v3_e_router_lsa_fragment(
            r2,
            0,
            0,
            0x13,
            vec![e_link(10, 3, 5, r1)],
            None,
        )
        .unwrap(),
        0,
    );
    // r2: E-Router-LSA fragment 1 - forward link to r3.
    db.install(
        crate::lsa::originate_v3_e_router_lsa_fragment(
            r2,
            1,
            0,
            0x13,
            vec![e_link(10, 6, 7, r3)],
            None,
        )
        .unwrap(),
        0,
    );
    // r3: single E-Router-LSA fragment with the back-link to r2.
    db.install(
        crate::lsa::originate_v3_e_router_lsa(r3, 0, 0x13, vec![e_link(10, 7, 6, r2)], None)
            .unwrap(),
        0,
    );
    // E-Link-LSAs for every interface.
    db.install(
        crate::lsa::originate_v3_e_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        crate::lsa::originate_v3_e_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    db.install(
        crate::lsa::originate_v3_e_link_lsa(r2, 6, 1, 0x13, fe80(22), vec![], None).unwrap(),
        0,
    );
    db.install(
        crate::lsa::originate_v3_e_link_lsa(r3, 7, 1, 0x13, fe80(3), vec![], None).unwrap(),
        0,
    );
    // r3's own /64 via E-Intra-Area-Prefix-LSA referencing the E-Router-LSA.
    let p3 = net64(3);
    db.install(
        crate::lsa::originate_v3_e_intra_area_prefix_lsa(
            r3,
            1,
            crate::lsa::LS_TYPE_E_ROUTER,
            0,
            r3,
            vec![e_prefix_tlv(&p3)],
            None,
        )
        .unwrap(),
        0,
    );

    let spf = run_spf_v3_extended(&db, r1);
    let v3v = V3VertexId::Router(r3);
    // r3 is reachable at 10 (r1->r2) + 10 (r2->r3) = 20 - only because
    // r2's two E-Router-LSA fragments were merged. Without the fix, the
    // E-Router-LSA pre-pass silently dropped fragment 1 and r3 was
    // unreachable through r2.
    assert_eq!(
        spf.vertices.get(&v3v),
        Some(&20),
        "r3 reachable through r2's E-Router-LSA fragment 1",
    );
    let nh = spf
        .next_hops
        .get(&v3v)
        .and_then(|v| v.first())
        .expect("inherited next hop survives the merge");
    assert_eq!(
        nh.link_local,
        IpAddr::V6(fe80(2)),
        "via r2's first interface"
    );
    let route = spf
        .routes
        .iter()
        .find(|r| r.prefix == route_of(&p3))
        .expect("r3's prefix becomes a route");
    assert_eq!(route.metric, 20);
    assert_eq!(route.next_hop.first().copied(), Some(IpAddr::V6(fe80(2))));
}

// ---------------------------------------------------------------------------
// RFC 5340 section 4.8.1 Options-word gates (erratum 2078): the V6-bit drops
// the transit link into a router at relax time; the R-bit keeps the
// router on the tree as a destination but skips its links. Both bits
// live in the 24-bit Options word - the router-type byte carries only
// B/E/V/Nt.
// ---------------------------------------------------------------------------

/// A Router-LSA whose Options word carries no V6-bit is excluded from
/// the IPv6 calculation: the transit link into it is ignored
/// (RFC 5340 section A.2 "If this bit is clear, the router/link should be
/// excluded from IPv6 routing calculations", section 4.8.1 as corrected by
/// erratum 2078), so neither the router nor the prefixes behind it
/// become routes.
#[test]
fn v3_v6_bit_clear_router_is_excluded_from_the_ipv6_spf() {
    let mut db = Lsdb::new();
    let (r1, r2, r3) = (0x0a00_0001, 0x0a00_0002, 0x0a00_0003);
    let link = |metric: u16, ifid: u32, nifid: u32, nrid: u32| crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    db.install(
        originate_v3_router_lsa(r1, 0, 0x13, &[link(10, 5, 3, r2)], None).unwrap(),
        0,
    );
    // r2: 0x12 = R|E - V6 clear.
    db.install(
        originate_v3_router_lsa(r2, 0, 0x12, &[link(10, 3, 5, r1), link(10, 6, 7, r3)], None)
            .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(r3, 0, 0x13, &[link(10, 7, 6, r2)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    let p3 = net64(3);
    db.install(
        originate_v3_intra_area_prefix_lsa(r3, 1, LS_TYPE_ROUTER, 0, r3, vec![p3.clone()], None)
            .unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    assert!(
        !spf.vertices.contains_key(&V3VertexId::Router(r2)),
        "the V6-clear router never enters the tree"
    );
    assert!(
        spf.routes.iter().all(|r| r.prefix != route_of(&p3)),
        "prefixes behind a V6-clear router stay unreachable"
    );
}

/// A Router-LSA whose Options word carries no R-bit keeps the router
/// on the tree as a destination - the vertex, its distance and its
/// own prefixes stand - but the router's links are ignored, so no
/// destination behind it is reachable through it (RFC 5340 section 2.5 "an
/// OSPF speaker can participate in OSPF topology distribution without
/// being used to forward transit traffic", section 4.8.1 erratum 2078).
#[test]
fn v3_r_bit_clear_router_is_a_destination_but_not_transit() {
    let mut db = Lsdb::new();
    let (r1, r2, r3) = (0x0a00_0001, 0x0a00_0002, 0x0a00_0003);
    let link = |metric: u16, ifid: u32, nifid: u32, nrid: u32| crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    db.install(
        originate_v3_router_lsa(r1, 0, 0x13, &[link(10, 5, 3, r2)], None).unwrap(),
        0,
    );
    // r2: 0x03 = V6|E - R clear. Its own prefix must still resolve.
    db.install(
        originate_v3_router_lsa(r2, 0, 0x03, &[link(10, 3, 5, r1), link(10, 6, 7, r3)], None)
            .unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(r3, 0, 0x13, &[link(10, 7, 6, r2)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    let p2 = net64(2);
    let p3 = net64(3);
    db.install(
        originate_v3_intra_area_prefix_lsa(r2, 1, LS_TYPE_ROUTER, 0, r2, vec![p2.clone()], None)
            .unwrap(),
        0,
    );
    db.install(
        originate_v3_intra_area_prefix_lsa(r3, 1, LS_TYPE_ROUTER, 0, r3, vec![p3.clone()], None)
            .unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    // r2 itself: reachable destination, own prefix resolved.
    let v2v = V3VertexId::Router(r2);
    assert_eq!(
        spf.vertices.get(&v2v),
        Some(&10),
        "the R-clear router stays on the tree as a destination"
    );
    let route2 = spf
        .routes
        .iter()
        .find(|r| r.prefix == route_of(&p2))
        .expect("the R-clear router's own prefix stays reachable");
    assert_eq!(route2.next_hop.first().copied(), Some(IpAddr::V6(fe80(2))));
    // r3 behind r2: not reachable - r2's links were ignored.
    assert!(
        !spf.vertices.contains_key(&V3VertexId::Router(r3)),
        "nothing transits through an R-clear router"
    );
    assert!(
        spf.routes.iter().all(|r| r.prefix != route_of(&p3)),
        "prefixes behind an R-clear router stay unreachable"
    );
}

/// The root is exempt from both Options-word gates: the local
/// router's own V6/R bits never gate the calculation it originates
/// (RFC 5340 section 4.8.1 erratum 2078 - "other than the root"). A root
/// whose Router-LSA advertises neither bit still computes its
/// neighbors' routes.
#[test]
fn v3_root_options_bits_do_not_gate_its_own_calculation() {
    let mut db = Lsdb::new();
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    let link = |metric: u16, ifid: u32, nifid: u32, nrid: u32| crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    // The root advertises options 0 - neither V6 nor R.
    db.install(
        originate_v3_router_lsa(r1, 0, 0x00, &[link(10, 5, 3, r2)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(r2, 0, 0x13, &[link(10, 3, 5, r1)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    let p2 = net64(2);
    db.install(
        originate_v3_intra_area_prefix_lsa(r2, 1, LS_TYPE_ROUTER, 0, r2, vec![p2.clone()], None)
            .unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    let v2v = V3VertexId::Router(r2);
    assert_eq!(
        spf.vertices.get(&v2v),
        Some(&10),
        "the root's own bits never gate its calculation"
    );
    assert!(
        spf.routes.iter().any(|r| r.prefix == route_of(&p2)),
        "the neighbor's prefix still becomes a route"
    );
}

/// The network arm applies the same V6-bit candidate gate the p2p arm
/// does: a member of a transit segment whose Router-LSA carries no
/// V6 option is not relaxed into the tree through the Network-LSA.
#[test]
fn v3_network_edge_excludes_v6_bit_clear_member() {
    let mut db = Lsdb::new();
    let (r1, r2, r3) = (0x0a00_0001, 0x0a00_0002, 0x0a00_0003);
    let transit = |ifid: u32| crate::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_TRANSIT,
        metric: 10,
        interface_id: ifid,
        neighbor_interface_id: 9,
        neighbor_router_id: r2,
    };
    db.install(
        originate_v3_router_lsa(r1, 0, 0x13, &[transit(5)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_router_lsa(r2, 0, 0x13, &[transit(9)], None).unwrap(),
        0,
    );
    // r3 rides the segment with V6 clear (0x12 = R|E).
    db.install(
        originate_v3_router_lsa(r3, 0, 0x12, &[transit(7)], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_network_lsa(r2, 9, 0x13, &[r1, r2, r3], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 9, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r3, 7, 1, 0x13, fe80(3), vec![], None).unwrap(),
        0,
    );
    let p3 = net64(3);
    db.install(
        originate_v3_intra_area_prefix_lsa(r3, 1, LS_TYPE_ROUTER, 0, r3, vec![p3.clone()], None)
            .unwrap(),
        0,
    );

    let spf = run_spf_v3(&db, r1);
    assert_eq!(
        spf.vertices.get(&V3VertexId::Router(r2)),
        Some(&10),
        "the V6-capable DR rides the segment"
    );
    assert!(
        !spf.vertices.contains_key(&V3VertexId::Router(r3)),
        "the V6-clear member is not relaxed through the network"
    );
    assert!(
        spf.routes.iter().all(|r| r.prefix != route_of(&p3)),
        "the V6-clear member's prefix stays unreachable"
    );
}

/// The Extended-LSA mode (RFC 8362) applies the same gates: an
/// E-Router-LSA whose Options word carries no V6-bit excludes the
/// speaker from the IPv6 calculation, exactly as the legacy
/// Router-LSA does (RFC 8362 section 4.1 inherits the RFC 5340 section 4.8.1
/// semantics).
#[test]
fn v3_extended_e_router_v6_bit_clear_excludes_the_speaker() {
    let mut db = Lsdb::new();
    let (r1, r2) = (0x0a00_0001, 0x0a00_0002);
    db.install(
        crate::lsa::originate_v3_e_router_lsa(r1, 0, 0x13, vec![e_link(10, 5, 3, r2)], None)
            .unwrap(),
        0,
    );
    // r2: 0x12 = R|E - V6 clear.
    db.install(
        crate::lsa::originate_v3_e_router_lsa(r2, 0, 0x12, vec![e_link(10, 3, 5, r1)], None)
            .unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r1, 5, 1, 0x13, fe80(1), vec![], None).unwrap(),
        0,
    );
    db.install(
        originate_v3_link_lsa(r2, 3, 1, 0x13, fe80(2), vec![], None).unwrap(),
        0,
    );

    let spf = run_spf_v3_extended(&db, r1);
    assert!(
        !spf.vertices.contains_key(&V3VertexId::Router(r2)),
        "a V6-clear E-Router-LSA excludes the speaker in extended mode"
    );
}
