//! Unit tests for the OSPFv2/v3 LSDB -> BGP-LS projection.
//!
//! Every test builds a small LSDB with the project's own LSA
//! origination helpers (`lr_ospf::origination`,
//! `lr_ospf::abr`, `lr_ospf::external`, `lr_ospf::lsa::v3`), runs
//! the projection, and asserts:
//!
//! - The projection emits the expected NLRI variant (Node / Link /
//!   IPv4 Prefix / IPv6 Prefix) per LSA type.
//! - The Local Node Descriptor sub-TLVs carry the AS, BGP-LS ID,
//!   OSPF Area-ID and IGP Router-ID that the LSA's advertising
//!   router and the projection context pin (RFC 7752 section 3.2.1.4).
//! - The Link Descriptor TLVs pick the right sub-TLVs for the LSA
//!   version (IPv4 addresses for v2, Link Local/Remote IDs for v3).
//! - The Prefix Descriptor carries the OSPF Route Type TLV (264)
//!   and the IP Reachability Info TLV (265) with the expected
//!   prefix.
//! - AS-External LSAs carry an OSPF Area-ID sub-TLV of 0 per RFC
//!   7752 section 3.2.1.4.
//! - The projection round-trips through the codec byte-for-byte for
//!   every emitted NLRI.
//! - `diff_bgpls` returns the expected added/removed/unchanged
//!   sets across two projections.

use super::*;
use lr_bgp::path::bgp_ls::{
    BgpLsNlriVariant, LinkDescriptorSubTlv, NodeDescriptorSubTlv, PrefixDescriptorSubTlv,
    ProtocolId,
};
use lr_core::addr::Prefix;
use lr_core::rib::Protocol;
use lr_ospf::abr::{originate_summary_lsa, originate_v3_inter_area_prefix_lsa, SummaryDestination};
use lr_ospf::external::{originate_external_lsa, ExternalDestination, ExternalMetricType};
use lr_ospf::lsa::v3::{
    originate_v3_as_external_lsa, originate_v3_intra_area_prefix_lsa, originate_v3_network_lsa,
    originate_v3_router_lsa, V3ExternalDestination, V3Prefix, V3RouterLink,
};
use lr_ospf::lsa::{Lsa, LsaHeader};
use lr_ospf::lsdb::Lsdb;
use lr_ospf::origination::{
    originate_network_lsa, originate_router_lsa, RouterLsaFlags, RouterLsaLink,
};

/// Default context for tests: AS 64512, BGP-LS ID 0x100, area 0,
/// Instance-ID 0 (the RFC 9552 section 3.2 single-instance default).
const CTX_V2: OspfAreaBgplsContext = OspfAreaBgplsContext {
    as_number: 64512,
    bgp_ls_id: 0x100,
    area_id: 0,
    protocol: Protocol::Ospfv2,
    instance_id: 0,
};

const CTX_V3: OspfAreaBgplsContext = OspfAreaBgplsContext {
    as_number: 64512,
    bgp_ls_id: 0x100,
    area_id: 0,
    protocol: Protocol::Ospfv3,
    instance_id: 0,
};

fn install(db: &mut Lsdb, lsa: Lsa) {
    let _ = db.install(lsa, 0);
}

/// Find the first NLRI of a given variant in `nlris`.
fn first_variant(nlris: &[BgpLsNlri], pred: impl Fn(&BgpLsNlriVariant) -> bool) -> &BgpLsNlri {
    nlris
        .iter()
        .find(|n| pred(&n.variant))
        .expect("expected at least one matching NLRI")
}

fn count_variants(nlris: &[BgpLsNlri], pred: impl Fn(&BgpLsNlriVariant) -> bool) -> usize {
    nlris.iter().filter(|n| pred(&n.variant)).count()
}

/// Assert every NLRI in `nlris` round-trips byte-for-byte through
/// the codec - the codec's strict structural enforcement must accept
/// whatever the projection emits.
fn assert_all_round_trip(nlris: &[BgpLsNlri]) {
    for n in nlris {
        let mut v = vec![0u8; n.wire_len()];
        let mut buf = WriteBuf::new(&mut v);
        n.encode(&mut buf).expect("encode");
        let (back, used) = BgpLsNlri::decode(false, &v).expect("decode");
        assert_eq!(used, v.len(), "decode length matches encode length");
        assert_eq!(back, *n, "round-trip byte-for-byte");
    }
}

// ---------------------------------------------------------------------------
// OSPFv2 projection
// ---------------------------------------------------------------------------

#[test]
fn v2_router_lsa_emits_one_node_nlri_with_4_byte_igp_router_id() {
    let mut db = Lsdb::new();
    let lsa = originate_router_lsa(
        0x01020304,
        RouterLsaFlags::default(),
        &[RouterLsaLink::PointToPoint {
            neighbor: 0x05060708,
            local_addr: 0xc0a80101,
            metric: 10,
        }],
        None,
    )
    .unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    // One Node NLRI + one Link NLRI for the P2P link.
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Node(_))),
        1
    );
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Link(_))),
        1
    );
    assert_eq!(out.len(), 2);

    let node = first_variant(&out, |v| matches!(v, BgpLsNlriVariant::Node(_)));
    let BgpLsNlriVariant::Node(node_n) = &node.variant else {
        unreachable!()
    };
    assert_eq!(node_n.protocol_id, ProtocolId::Ospfv2);
    assert_eq!(node_n.identifier, 0);
    assert_eq!(node_n.local_node.as_number(), Some(64512));
    assert_eq!(node_n.local_node.bgp_ls_id(), Some(0x100));
    assert_eq!(node_n.local_node.ospf_area_id(), Some(0));
    assert_eq!(
        node_n.local_node.igp_router_id(),
        Some(&[0x01, 0x02, 0x03, 0x04][..])
    );
    assert_all_round_trip(&out);
}

#[test]
fn v2_router_lsa_p2p_link_emits_link_nlri_with_local_ipv4_iface() {
    let mut db = Lsdb::new();
    let lsa = originate_router_lsa(
        0x01020304,
        RouterLsaFlags::default(),
        &[RouterLsaLink::PointToPoint {
            neighbor: 0x05060708,
            local_addr: 0xc0a80101, // 192.168.1.1
            metric: 10,
        }],
        None,
    )
    .unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    let link = first_variant(&out, |v| matches!(v, BgpLsNlriVariant::Link(_)));
    let BgpLsNlriVariant::Link(link_n) = &link.variant else {
        unreachable!()
    };
    // Local node: the originating router (4-byte IGP Router-ID).
    assert_eq!(
        link_n.local_node.igp_router_id(),
        Some(&[0x01, 0x02, 0x03, 0x04][..])
    );
    // Remote node: the peer router (4-byte IGP Router-ID).
    assert_eq!(
        link_n.remote_node.igp_router_id(),
        Some(&[0x05, 0x06, 0x07, 0x08][..])
    );
    // Link Descriptor: IPv4 Interface Address (259) = local_addr.
    // IPv4 Neighbor Address (260) is omitted for P2P (RFC 7752 section 3.2.2).
    let mut iface = None;
    let mut neighbor = 0;
    for s in &link_n.link.sub_tlvs {
        if let LinkDescriptorSubTlv::Ipv4InterfaceAddress(a) = s {
            iface = Some(*a);
        }
        if let LinkDescriptorSubTlv::Ipv4NeighborAddress(_) = s {
            neighbor += 1;
        }
    }
    assert_eq!(iface, Some([0xc0, 0xa8, 0x01, 0x01]));
    assert_eq!(neighbor, 0, "P2P links do not carry IPv4 neighbor address");
    assert_all_round_trip(&out);
}

#[test]
fn v2_router_lsa_transit_link_emits_link_nlri_with_dr_pseudonode() {
    let mut db = Lsdb::new();
    // DR originates the Network-LSA: link_state_id = DR's interface IP.
    let dr = originate_network_lsa(
        0x05060708,  // dr_router_id
        0xc0a80a01,  // dr_addr (192.168.10.1)
        0xffff_ff00, // /24 mask
        &[0x05060708, 0x01020304],
        None,
    )
    .unwrap();
    install(&mut db, dr);
    // The other router has a transit link to the DR.
    let rtr = originate_router_lsa(
        0x01020304,
        RouterLsaFlags::default(),
        &[RouterLsaLink::Transit {
            dr_addr: 0xc0a80a01,    // the DR's interface IP - link_id
            local_addr: 0xc0a80a02, // 192.168.10.2 - link_data
            metric: 10,
        }],
        None,
    )
    .unwrap();
    install(&mut db, rtr);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    // The DR's Network-LSA produces one pseudonode Node NLRI; the
    // router's transit link produces one Link NLRI; the router's
    // Router-LSA produces one Node NLRI; the DR's own Router-LSA is
    // not in the LSDB (not originated above), so no Node NLRI for it.
    // Total: 2 Node + 1 Link = 3 NLRIs.
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Node(_))),
        2
    );
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Link(_))),
        1
    );

    let link = first_variant(&out, |v| matches!(v, BgpLsNlriVariant::Link(_)));
    let BgpLsNlriVariant::Link(link_n) = &link.variant else {
        unreachable!()
    };
    // Remote node is the DR pseudonode: 8-byte IGP Router-ID =
    // (dr_router_id, dr_addr).
    let igp = link_n.remote_node.igp_router_id().unwrap();
    assert_eq!(igp.len(), 8, "OSPFv2 pseudonode IGP Router-ID is 8 bytes");
    assert_eq!(&igp[..4], &[0x05, 0x06, 0x07, 0x08]);
    assert_eq!(&igp[4..], &[0xc0, 0xa8, 0x0a, 0x01]);

    // Link Descriptor: IPv4 interface + neighbor addresses.
    let mut iface = None;
    let mut neigh = None;
    for s in &link_n.link.sub_tlvs {
        if let LinkDescriptorSubTlv::Ipv4InterfaceAddress(a) = s {
            iface = Some(*a);
        }
        if let LinkDescriptorSubTlv::Ipv4NeighborAddress(a) = s {
            neigh = Some(*a);
        }
    }
    assert_eq!(iface, Some([0xc0, 0xa8, 0x0a, 0x02]));
    assert_eq!(neigh, Some([0xc0, 0xa8, 0x0a, 0x01]));
    assert_all_round_trip(&out);
}

#[test]
fn v2_router_lsa_transit_link_without_network_lsa_skips_link_nlri() {
    // When the DR has not originated its Network-LSA yet, the
    // transit link's remote node descriptor cannot be built. The
    // projection skips emitting the Link NLRI rather than
    // synthesising an unknown remote node.
    let mut db = Lsdb::new();
    let rtr = originate_router_lsa(
        0x01020304,
        RouterLsaFlags::default(),
        &[RouterLsaLink::Transit {
            dr_addr: 0xc0a80a01,
            local_addr: 0xc0a80a02,
            metric: 10,
        }],
        None,
    )
    .unwrap();
    install(&mut db, rtr);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Node(_))),
        1
    );
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Link(_))),
        0
    );
    assert_all_round_trip(&out);
}

#[test]
fn v2_stub_link_emits_intra_area_ipv4_prefix_nlri() {
    let mut db = Lsdb::new();
    let lsa = originate_router_lsa(
        0x01020304,
        RouterLsaFlags::default(),
        &[RouterLsaLink::Stub {
            network: 0xc0a80100, // 192.168.1.0
            mask: 0xffff_ff00,   // /24
            metric: 10,
        }],
        None,
    )
    .unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Node(_))),
        1
    );
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Ipv4Prefix(_))),
        1
    );

    let pfx = first_variant(&out, |v| matches!(v, BgpLsNlriVariant::Ipv4Prefix(_)));
    let BgpLsNlriVariant::Ipv4Prefix(pfx_n) = &pfx.variant else {
        unreachable!()
    };
    let mut route_type = None;
    let mut reach = None;
    for s in &pfx_n.prefix.sub_tlvs {
        match s {
            PrefixDescriptorSubTlv::OspfRouteType(t) => route_type = Some(*t),
            PrefixDescriptorSubTlv::IpReachabilityInfo {
                prefix_len,
                prefix_bytes,
            } => reach = Some((*prefix_len, prefix_bytes.clone())),
            _ => {}
        }
    }
    assert_eq!(route_type, Some(OspfRouteType::IntraArea));
    assert_eq!(reach, Some((24, vec![0xc0, 0xa8, 0x01, 0x00])));
    assert_all_round_trip(&out);
}

#[test]
fn v2_summary_lsa_emits_inter_area_ipv4_prefix_nlri() {
    let mut db = Lsdb::new();
    let dest = SummaryDestination::new(Prefix::new_v4([0xc0, 0xa8, 0x02, 0x00], 24), 100);
    let lsa = originate_summary_lsa(0x01020304, &dest, None).unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    assert_eq!(out.len(), 1);
    let BgpLsNlriVariant::Ipv4Prefix(pfx_n) = &out[0].variant else {
        panic!("expected an IPv4 Prefix NLRI")
    };
    let mut route_type = None;
    let mut reach = None;
    for s in &pfx_n.prefix.sub_tlvs {
        match s {
            PrefixDescriptorSubTlv::OspfRouteType(t) => route_type = Some(*t),
            PrefixDescriptorSubTlv::IpReachabilityInfo {
                prefix_len,
                prefix_bytes,
            } => reach = Some((*prefix_len, prefix_bytes.clone())),
            _ => {}
        }
    }
    assert_eq!(route_type, Some(OspfRouteType::InterArea));
    assert_eq!(reach, Some((24, vec![0xc0, 0xa8, 0x02, 0x00])));
    // Local node: ABR (4-byte IGP Router-ID), area ID = the projection's.
    assert_eq!(pfx_n.local_node.ospf_area_id(), Some(0));
    assert_eq!(
        pfx_n.local_node.igp_router_id(),
        Some(&[0x01, 0x02, 0x03, 0x04][..])
    );
    assert_all_round_trip(&out);
}

#[test]
fn v2_as_external_lsa_emits_external_ipv4_prefix_nlri_with_area_id_zero() {
    let mut db = Lsdb::new();
    let dest = ExternalDestination::new(
        Prefix::new_v4([0xc0, 0xa8, 0x03, 0x00], 24),
        100,
        ExternalMetricType::Type1,
    );
    let lsa = originate_external_lsa(0x01020304, &dest, None).unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    assert_eq!(out.len(), 1);
    let BgpLsNlriVariant::Ipv4Prefix(pfx_n) = &out[0].variant else {
        panic!("expected an IPv4 Prefix NLRI")
    };
    let mut route_type = None;
    let mut reach = None;
    for s in &pfx_n.prefix.sub_tlvs {
        match s {
            PrefixDescriptorSubTlv::OspfRouteType(t) => route_type = Some(*t),
            PrefixDescriptorSubTlv::IpReachabilityInfo {
                prefix_len,
                prefix_bytes,
            } => reach = Some((*prefix_len, prefix_bytes.clone())),
            _ => {}
        }
    }
    assert_eq!(route_type, Some(OspfRouteType::External1));
    assert_eq!(reach, Some((24, vec![0xc0, 0xa8, 0x03, 0x00])));
    // RFC 7752 section 3.2.1.4: OSPF Area-ID sub-TLV is 0 for AS-External
    // LSAs even when the projection context has a non-zero area ID.
    assert_eq!(pfx_n.local_node.ospf_area_id(), Some(0));
    assert_all_round_trip(&out);
}

#[test]
fn v2_as_external_lsa_type2_emits_external2_route_type() {
    let mut db = Lsdb::new();
    let dest = ExternalDestination::new(
        Prefix::new_v4([0xc0, 0xa8, 0x04, 0x00], 24),
        100,
        ExternalMetricType::Type2,
    );
    let lsa = originate_external_lsa(0x01020304, &dest, None).unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    let BgpLsNlriVariant::Ipv4Prefix(pfx_n) = &out[0].variant else {
        panic!()
    };
    let route_type = pfx_n.prefix.sub_tlvs.iter().find_map(|s| {
        if let PrefixDescriptorSubTlv::OspfRouteType(t) = s {
            Some(*t)
        } else {
            None
        }
    });
    assert_eq!(route_type, Some(OspfRouteType::External2));
}

#[test]
fn v2_network_lsa_emits_pseudonode_node_nlri() {
    let mut db = Lsdb::new();
    let lsa = originate_network_lsa(
        0x05060708, // DR Router ID
        0xc0a80a01, // DR's interface IP (link-state ID)
        0xffff_ff00,
        &[0x05060708, 0x01020304],
        None,
    )
    .unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    assert_eq!(out.len(), 1);
    let BgpLsNlriVariant::Node(node_n) = &out[0].variant else {
        panic!("expected a Node NLRI for the Network-LSA pseudonode")
    };
    let igp = node_n.local_node.igp_router_id().unwrap();
    assert_eq!(igp.len(), 8);
    assert_eq!(&igp[..4], &[0x05, 0x06, 0x07, 0x08]);
    assert_eq!(&igp[4..], &[0xc0, 0xa8, 0x0a, 0x01]);
    assert_all_round_trip(&out);
}

// ---------------------------------------------------------------------------
// OSPFv3 projection
// ---------------------------------------------------------------------------

fn v3_router_link_p2p(
    local_iface_id: u32,
    neighbor_iface_id: u32,
    neighbor_rid: u32,
) -> V3RouterLink {
    V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: local_iface_id,
        neighbor_interface_id: neighbor_iface_id,
        neighbor_router_id: neighbor_rid,
    }
}

fn v3_router_link_transit(local_iface_id: u32, dr_iface_id: u32, dr_rid: u32) -> V3RouterLink {
    V3RouterLink {
        link_type: LINK_TYPE_TRANSIT,
        metric: 10,
        interface_id: local_iface_id,
        neighbor_interface_id: dr_iface_id,
        neighbor_router_id: dr_rid,
    }
}

#[test]
fn v3_router_lsa_emits_node_nlri_with_4_byte_igp_router_id() {
    let mut db = Lsdb::new();
    let lsa = originate_v3_router_lsa(
        0x01020304,
        0,
        0,
        &[v3_router_link_p2p(1, 2, 0x05060708)],
        None,
    )
    .unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Node(_))),
        1
    );
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Link(_))),
        1
    );

    let node = first_variant(&out, |v| matches!(v, BgpLsNlriVariant::Node(_)));
    let BgpLsNlriVariant::Node(node_n) = &node.variant else {
        unreachable!()
    };
    assert_eq!(node_n.protocol_id, ProtocolId::Ospfv3);
    assert_eq!(node_n.identifier, 0);
    assert_eq!(node_n.local_node.as_number(), Some(64512));
    assert_eq!(node_n.local_node.bgp_ls_id(), Some(0x100));
    assert_eq!(node_n.local_node.ospf_area_id(), Some(0));
    assert_eq!(
        node_n.local_node.igp_router_id(),
        Some(&[0x01, 0x02, 0x03, 0x04][..])
    );
    assert_all_round_trip(&out);
}

#[test]
fn v3_p2p_link_emits_link_nlri_with_link_local_remote_id() {
    let mut db = Lsdb::new();
    let lsa = originate_v3_router_lsa(
        0x01020304,
        0,
        0,
        &[v3_router_link_p2p(1, 2, 0x05060708)],
        None,
    )
    .unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    let link = first_variant(&out, |v| matches!(v, BgpLsNlriVariant::Link(_)));
    let BgpLsNlriVariant::Link(link_n) = &link.variant else {
        unreachable!()
    };
    // Local node: the originating router (4-byte IGP Router-ID).
    assert_eq!(
        link_n.local_node.igp_router_id(),
        Some(&[0x01, 0x02, 0x03, 0x04][..])
    );
    // Remote node: the peer router (4-byte IGP Router-ID).
    assert_eq!(
        link_n.remote_node.igp_router_id(),
        Some(&[0x05, 0x06, 0x07, 0x08][..])
    );
    // Link Descriptor: Link Local/Remote ID (258) only - no IPv4
    // or IPv6 addresses on a v3 Router-LSA link.
    let mut lr = None;
    for s in &link_n.link.sub_tlvs {
        if let LinkDescriptorSubTlv::LinkLocalRemoteId { local, remote } = s {
            lr = Some((*local, *remote));
        }
    }
    assert_eq!(lr, Some((1, 2)));
    assert_all_round_trip(&out);
}

#[test]
fn v3_transit_link_emits_link_nlri_with_dr_pseudonode() {
    let mut db = Lsdb::new();
    // DR originates the Network-LSA: link_state_id = DR's Interface ID.
    let dr = originate_v3_network_lsa(
        0x05060708, // dr_router_id
        42,         // dr_interface_id
        0,
        &[0x05060708, 0x01020304],
        None,
    )
    .unwrap();
    install(&mut db, dr);
    // The other router has a transit link to the DR.
    let rtr = originate_v3_router_lsa(
        0x01020304,
        0,
        0,
        &[v3_router_link_transit(1, 42, 0x05060708)],
        None,
    )
    .unwrap();
    install(&mut db, rtr);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    // 2 Node NLRIs (router + pseudonode) + 1 Link NLRI.
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Node(_))),
        2
    );
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Link(_))),
        1
    );

    let link = first_variant(&out, |v| matches!(v, BgpLsNlriVariant::Link(_)));
    let BgpLsNlriVariant::Link(link_n) = &link.variant else {
        unreachable!()
    };
    // Remote node is the DR pseudonode: 8-byte IGP Router-ID =
    // (dr_router_id, dr_interface_id).
    let igp = link_n.remote_node.igp_router_id().unwrap();
    assert_eq!(igp.len(), 8, "OSPFv3 pseudonode IGP Router-ID is 8 bytes");
    assert_eq!(&igp[..4], &[0x05, 0x06, 0x07, 0x08]);
    assert_eq!(&igp[4..], &42u32.to_be_bytes());

    // Link Descriptor: Link Local/Remote ID with (1, 42).
    let mut lr = None;
    for s in &link_n.link.sub_tlvs {
        if let LinkDescriptorSubTlv::LinkLocalRemoteId { local, remote } = s {
            lr = Some((*local, *remote));
        }
    }
    assert_eq!(lr, Some((1, 42)));
    assert_all_round_trip(&out);
}

#[test]
fn v3_intra_area_prefix_lsa_emits_ipv6_prefix_nlris() {
    let mut db = Lsdb::new();
    let prefixes = vec![
        V3Prefix {
            prefix_len: 64,
            options: 0,
            metric: 0,
            addr: [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
            ],
        },
        V3Prefix {
            prefix_len: 64,
            options: 0,
            metric: 0,
            addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
        },
    ];
    let lsa = originate_v3_intra_area_prefix_lsa(
        0x01020304,                       // router_id (advertising router)
        1,                                // ls_id
        lr_ospf::lsa::v3::LS_TYPE_ROUTER, // ref_type - attached to a Router-LSA
        0,                                // ref_ls_id
        0x01020304,                       // ref_adv_router - same as advertising
        prefixes,
        None,
    )
    .unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Ipv6Prefix(_))),
        2
    );
    for n in &out {
        let BgpLsNlriVariant::Ipv6Prefix(pfx_n) = &n.variant else {
            continue;
        };
        let route_type = pfx_n.prefix.sub_tlvs.iter().find_map(|s| {
            if let PrefixDescriptorSubTlv::OspfRouteType(t) = s {
                Some(*t)
            } else {
                None
            }
        });
        assert_eq!(route_type, Some(OspfRouteType::IntraArea));
        // Local node: the referenced router (ref_type=ROUTER).
        assert_eq!(
            pfx_n.local_node.igp_router_id(),
            Some(&[0x01, 0x02, 0x03, 0x04][..])
        );
    }
    assert_all_round_trip(&out);
}

#[test]
fn v3_inter_area_prefix_lsa_emits_inter_area_ipv6_prefix_nlri() {
    let mut db = Lsdb::new();
    let dest = SummaryDestination::new(
        Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            64,
        ),
        100,
    );
    let lsa = originate_v3_inter_area_prefix_lsa(0x01020304, 1, &dest, None).unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    assert_eq!(out.len(), 1);
    let BgpLsNlriVariant::Ipv6Prefix(pfx_n) = &out[0].variant else {
        panic!("expected an IPv6 Prefix NLRI")
    };
    let route_type = pfx_n.prefix.sub_tlvs.iter().find_map(|s| {
        if let PrefixDescriptorSubTlv::OspfRouteType(t) = s {
            Some(*t)
        } else {
            None
        }
    });
    assert_eq!(route_type, Some(OspfRouteType::InterArea));
    assert_eq!(
        pfx_n.local_node.igp_router_id(),
        Some(&[0x01, 0x02, 0x03, 0x04][..])
    );
    assert_all_round_trip(&out);
}

#[test]
fn v3_as_external_lsa_emits_external_ipv6_prefix_nlri_with_area_id_zero() {
    let mut db = Lsdb::new();
    let dest = V3ExternalDestination::new(
        Prefix::new_v6(
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
            ],
            64,
        ),
        100,
        false,
    );
    let lsa = originate_v3_as_external_lsa(0x01020304, 1, &dest, None).unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    assert_eq!(out.len(), 1);
    let BgpLsNlriVariant::Ipv6Prefix(pfx_n) = &out[0].variant else {
        panic!("expected an IPv6 Prefix NLRI")
    };
    let route_type = pfx_n.prefix.sub_tlvs.iter().find_map(|s| {
        if let PrefixDescriptorSubTlv::OspfRouteType(t) = s {
            Some(*t)
        } else {
            None
        }
    });
    assert_eq!(route_type, Some(OspfRouteType::External1));
    // RFC 7752 section 3.2.1.4: OSPF Area-ID sub-TLV is 0 for AS-External
    // LSAs even when the projection context has a non-zero area ID.
    assert_eq!(pfx_n.local_node.ospf_area_id(), Some(0));
    assert_all_round_trip(&out);
}

#[test]
fn v3_as_external_lsa_type2_emits_external2_route_type() {
    let mut db = Lsdb::new();
    let dest = V3ExternalDestination::new(
        Prefix::new_v6(
            [
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
            ],
            64,
        ),
        100,
        true, // type2
    );
    let lsa = originate_v3_as_external_lsa(0x01020304, 1, &dest, None).unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    let BgpLsNlriVariant::Ipv6Prefix(pfx_n) = &out[0].variant else {
        panic!()
    };
    let route_type = pfx_n.prefix.sub_tlvs.iter().find_map(|s| {
        if let PrefixDescriptorSubTlv::OspfRouteType(t) = s {
            Some(*t)
        } else {
            None
        }
    });
    assert_eq!(route_type, Some(OspfRouteType::External2));
}

// ---------------------------------------------------------------------------
// OSPFv3 SRv6 SID NLRI projection (RFC 9513 reception -> RFC 9514 section 6)
// ---------------------------------------------------------------------------

use lr_ospf::lsa::srv6::{
    self, originate_v3_srv6_locator_lsa, originate_v3_srv6_ri_lsa, Srv6EndSidSubTlv,
    Srv6LocatorTlv, SRV6_CAP_O_FLAG,
};
use lr_ospf::lsa::{originate_v3_e_router_lsa, ERouterLinkTlv, LS_TYPE_E_ROUTER};

/// A /48 SRv6 locator 2001:db8:1::/48 used by the SRv6 projection
/// tests. The SIDs allocated from it are 2001:db8:0001::* (top 48
/// bits match the locator).
const SRV6_LOCATOR_PREFIX: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const SRV6_LOCATOR_LEN: u8 = 48;

/// A 16-byte SRv6 End SID that lives inside the test locator.
/// Locator bits 0..48 = 2001:db8:0001; the trailing 80 bits are the
/// function + argument.
fn srv6_sid_in_locator(low: u8) -> [u8; 16] {
    let mut s = [0u8; 16];
    s[..6].copy_from_slice(&SRV6_LOCATOR_PREFIX[..6]);
    s[15] = low;
    s
}

/// A 16-byte SRv6 End SID that lives OUTSIDE the test locator -
/// its top 48 bits disagree. The section 8 containment gate drops it.
fn srv6_sid_outside_locator(low: u8) -> [u8; 16] {
    let mut s = [0u8; 16];
    // Different top 48 bits: 2001:db8:0009:: instead of 0001::
    s[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x09]);
    s[15] = low;
    s
}

/// Build a SRv6 Locator TLV carrying `sids` (with End behavior = 1
/// -- End SID per RFC 8986 section 4.1, valid per RFC 9513 section 11 Table 1).
fn srv6_locator_tlv(sids: &[[u8; 16]], behavior: u16) -> Srv6LocatorTlv {
    Srv6LocatorTlv {
        route_type: srv6::locator_route_type::INTRA_AREA,
        algorithm: 0,
        locator_len: SRV6_LOCATOR_LEN,
        options: 0,
        metric: 0,
        prefix: SRV6_LOCATOR_PREFIX,
        end_sids: sids
            .iter()
            .map(|s| Srv6EndSidSubTlv {
                flags: 0,
                behavior,
                sid: *s,
                structure: None,
            })
            .collect(),
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    }
}

/// Build an SRv6-capable router: an RI LSA carrying the SRv6
/// Capabilities TLV (section 2) plus a Locator LSA carrying `tlvs`.
fn install_srv6_router(db: &mut Lsdb, router_id: u32, ri: bool, locators: &[Srv6LocatorTlv]) {
    if ri {
        install(
            db,
            originate_v3_srv6_ri_lsa(router_id, SRV6_CAP_O_FLAG, &[0], &[], None).unwrap(),
        );
    }
    for (i, tlv) in locators.iter().enumerate() {
        install(
            db,
            originate_v3_srv6_locator_lsa(router_id, i as u32, std::slice::from_ref(tlv), None)
                .unwrap(),
        );
    }
}

#[test]
fn srv6_end_sid_projects_to_one_nlri_with_local_node_and_518() {
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid = srv6_sid_in_locator(0x01);
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[sid], 1)]);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Srv6Sid(_))),
        1,
        "one End SID -> one SRv6 SID NLRI"
    );
    let n = first_variant(&out, |v| matches!(v, BgpLsNlriVariant::Srv6Sid(_)));
    let BgpLsNlriVariant::Srv6Sid(sid_n) = &n.variant else {
        unreachable!()
    };
    assert_eq!(sid_n.protocol_id, ProtocolId::Ospfv3);
    assert_eq!(sid_n.identifier, 0);
    // Local Node Descriptor: AS + BGP-LS ID + OSPF Area-ID + 4-byte
    // IGP Router-ID (the OSPFv3 non-pseudonode form, RFC 7752
    // section 3.2.1.4). The OSPFv3 SRv6 End SID lives per-router, not per-
    // pseudonode.
    assert_eq!(sid_n.local_node.as_number(), Some(64512));
    assert_eq!(sid_n.local_node.bgp_ls_id(), Some(0x100));
    assert_eq!(sid_n.local_node.ospf_area_id(), Some(0));
    assert_eq!(
        sid_n.local_node.igp_router_id(),
        Some(&[0x0a, 0x00, 0x00, 0x01][..])
    );
    // SRv6 SID Descriptor stream: exactly one TLV 518 (the 16-byte
    // SID) plus one TLV 263 (MT-ID = 0).
    assert_eq!(sid_n.srv6_sid.sid(), Some(sid));
    let tys: Vec<u16> = sid_n.srv6_sid.sub_tlvs.iter().map(|s| s.ty()).collect();
    assert_eq!(tys, vec![518, 263], "518 first, 263 second");
    assert_all_round_trip(&out);
}

#[test]
fn srv6_outside_locator_sid_does_not_project() {
    // section 8: a SID outside the covering locator is dropped by the
    // Srv6Database before the projection sees it. The locator
    // still projects nothing - its End SID list is empty.
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let outside = srv6_sid_outside_locator(0x02);
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[outside], 1)]);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Srv6Sid(_))),
        0,
        "SIDs outside the locator are filtered before projection"
    );
    assert_all_round_trip(&out);
}

#[test]
fn srv6_invalid_behavior_does_not_project() {
    // section 11: behaviors outside the End-SID set (e.g. End.X = 5) are
    // dropped. The locator still projects nothing.
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid = srv6_sid_in_locator(0x03);
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[sid], 5)]);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Srv6Sid(_))),
        0,
        "behaviors outside the End-SID set (section 11) are filtered"
    );
    assert_all_round_trip(&out);
}

#[test]
fn srv6_multiple_end_sids_each_emit_their_own_nlri() {
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid_a = srv6_sid_in_locator(0x10);
    let sid_b = srv6_sid_in_locator(0x20);
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[sid_a, sid_b], 1)]);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Srv6Sid(_))),
        2,
        "two End SIDs -> two NLRIs"
    );
    // Both NLRIs share the same Local Node Descriptor (the same
    // advertising router); only the SRv6 SID Information TLV value
    // differs.
    let mut sids = Vec::new();
    for n in &out {
        if let BgpLsNlriVariant::Srv6Sid(sid_n) = &n.variant {
            sids.push(sid_n.srv6_sid.sid().unwrap());
        }
    }
    sids.sort();
    assert_eq!(sids, vec![sid_a, sid_b]);
    assert_all_round_trip(&out);
}

#[test]
fn srv6_multiple_locators_each_emit_their_own_nlris() {
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid_a = srv6_sid_in_locator(0x10);
    let sid_b = srv6_sid_in_locator(0x20);
    // Two separate locator LSAs (different link_state_id) each
    // carrying one End SID. The SRv6 database dedupes by prefix -
    // the locators share the same prefix, so only the first wins.
    // Use distinct prefixes so both locators survive.
    let loc_a = srv6_locator_tlv(&[sid_a], 1);
    let mut loc_b = srv6_locator_tlv(&[sid_b], 1);
    loc_b.prefix = [
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    // Re-home sid_b under the second locator's prefix.
    let mut sid_b_homed = sid_b;
    sid_b_homed[..6].copy_from_slice(&loc_b.prefix[..6]);
    loc_b.end_sids[0].sid = sid_b_homed;
    install_srv6_router(&mut db, rid, true, &[loc_a, loc_b]);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Srv6Sid(_))),
        2,
        "two locators with one End SID each -> two NLRIs"
    );
    assert_all_round_trip(&out);
}

#[test]
fn srv6_locator_only_node_still_projects() {
    // A node with no RI LSA still projects its End SIDs - the
    // Srv6Database admits a node with locators even when its
    // capabilities are None (the section 7 LSA floods the locator without
    // the section 2 capability gate).
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid = srv6_sid_in_locator(0x30);
    install_srv6_router(&mut db, rid, false, &[srv6_locator_tlv(&[sid], 1)]);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Srv6Sid(_))),
        1,
        "a node without an RI LSA still emits its End SIDs"
    );
    assert_all_round_trip(&out);
}

#[test]
fn srv6_ospfv2_context_does_not_emit_srv6_nlris() {
    // SRv6 is OSPFv3-only per RFC 9513; the OSPFv2 path must not call
    // the SRv6 projection. Install a Locator LSA into an LSDB and
    // project with an OSPFv2 context - the SRv6 SID NLRI count must
    // stay 0 (the LSA is silently ignored by the v2 LSA match arm).
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid = srv6_sid_in_locator(0x40);
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[sid], 1)]);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Srv6Sid(_))),
        0,
        "OSPFv2 path does not project SRv6 NLRIs"
    );
    assert_all_round_trip(&out);
}

#[test]
fn srv6_multiple_routers_each_emit_their_own_nlris() {
    // Two routers each with one End SID. The projection emits two
    // NLRIs, one per router, distinguished by the Local Node
    // Descriptor's IGP Router-ID.
    let mut db = Lsdb::new();
    let rid_a = 0x0a00_0001;
    let rid_b = 0x0a00_0002;
    let sid_a = srv6_sid_in_locator(0x10);
    let sid_b = srv6_sid_in_locator(0x20);
    install_srv6_router(&mut db, rid_a, true, &[srv6_locator_tlv(&[sid_a], 1)]);
    install_srv6_router(&mut db, rid_b, true, &[srv6_locator_tlv(&[sid_b], 1)]);

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Srv6Sid(_))),
        2,
        "two routers -> two NLRIs"
    );
    let mut igps = Vec::new();
    for n in &out {
        if let BgpLsNlriVariant::Srv6Sid(sid_n) = &n.variant {
            igps.push(sid_n.local_node.igp_router_id().unwrap().to_vec());
        }
    }
    igps.sort();
    assert_eq!(
        igps,
        vec![vec![0x0a, 0x00, 0x00, 0x01], vec![0x0a, 0x00, 0x00, 0x02],]
    );
    assert_all_round_trip(&out);
}

#[test]
fn srv6_locator_with_e_router_lsa_does_not_double_project_sid() {
    // A router advertising both an E-Router-LSA (which the
    // Srv6Database consumes for End.X SIDs) and a Locator LSA (for
    // End SIDs). The projection must emit the End SID once; the
    // E-Router-LSA's End.X SIDs (which require the section 7 attribute
    // surface to be useful) are not projected.
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid = srv6_sid_in_locator(0x50);
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[sid], 1)]);
    // Install an E-Router-LSA so the Srv6Database sees the router
    // as a potential End.X source. The projection still emits only
    // the End SID.
    install(
        &mut db,
        originate_v3_e_router_lsa(
            rid,
            0,
            0,
            vec![ERouterLinkTlv {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 1,
                interface_id: 1,
                neighbor_interface_id: 2,
                neighbor_router_id: 0x0a00_0002,
                sub_tlvs: vec![],
            }],
            None,
        )
        .unwrap(),
    );

    let out = project_area_lsdb_to_bgpls(&db, &CTX_V3);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Srv6Sid(_))),
        1,
        "End.X SIDs are not projected without the section 7 attribute surface"
    );
    assert_all_round_trip(&out);
}

#[test]
fn srv6_empty_lsdb_emits_no_srv6_nlris() {
    let out = project_area_lsdb_to_bgpls(&Lsdb::new(), &CTX_V3);
    assert_eq!(
        count_variants(&out, |v| matches!(v, BgpLsNlriVariant::Srv6Sid(_))),
        0,
        "no SRv6 LSAs -> no SRv6 NLRIs"
    );
}

/// Sanity: the LSA type constant used by the SRv6 projection's
/// E-Router-LSA test matches the codec's constant - keeps the test
/// honest if the codec renames the constant.
#[test]
fn srv6_e_router_lsa_constant_matches_codec() {
    assert_eq!(LS_TYPE_E_ROUTER, 0xA021);
}

// ---------------------------------------------------------------------------
// OSPFv3 SRv6 End.X / LAN End.X projection with attribute (RFC 9513 section 9
// -> RFC 9514 section 6 NLRI + sections 7-8 attribute)
// ---------------------------------------------------------------------------

use lr_bgp::path::bgp_ls_attr::{
    self, BgpLsAttrTlv, Srv6EndpointBehavior, Srv6SidStructure as BgpLsSrv6SidStructure,
};
use lr_ospf::lsa::srv6::{Srv6EndXSidSubTlv, Srv6LanEndXSidSubTlv};

/// Build an E-Router-LSA for `router_id` carrying one p2p Router-Link
/// TLV whose sub-TLV region is `sub_tlvs`. Used by the End.X
/// projection tests to install End.X / LAN End.X sub-TLVs in one
/// place.
fn install_e_router_with_sub_tlvs(db: &mut Lsdb, router_id: u32, sub_tlvs: Vec<u8>) {
    install(
        db,
        originate_v3_e_router_lsa(
            router_id,
            0x04,
            0x13,
            vec![ERouterLinkTlv {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 10,
                interface_id: 5,
                neighbor_interface_id: 3,
                neighbor_router_id: 0x0a00_0002,
                sub_tlvs,
            }],
            None,
        )
        .unwrap(),
    );
}

/// Build the bytes for one End.X sub-TLV (section 9.1 p2p form).
fn end_x_sub_tlv(
    sid: [u8; 16],
    behavior: u16,
    structure: Option<lr_ospf::lsa::srv6::Srv6SidStructure>,
) -> Vec<u8> {
    let mut out = Vec::new();
    Srv6EndXSidSubTlv {
        flags: 0,
        behavior,
        algorithm: 0,
        weight: 0,
        sid,
        structure,
    }
    .encode(&mut out);
    out
}

/// Build the bytes for one LAN End.X sub-TLV (section 9.2 broadcast form).
fn lan_end_x_sub_tlv(
    sid: [u8; 16],
    behavior: u16,
    neighbor_router_id: u32,
    structure: Option<lr_ospf::lsa::srv6::Srv6SidStructure>,
) -> Vec<u8> {
    let mut out = Vec::new();
    Srv6LanEndXSidSubTlv {
        flags: 0,
        behavior,
        algorithm: 0,
        weight: 0,
        neighbor_router_id,
        sid,
        structure,
    }
    .encode(&mut out);
    out
}

/// Assert `pair`'s NLRI is an SRv6 SID NLRI carrying `sid` and the
/// Local Node Descriptor is `router_id` (4-byte IGP Router-ID). Used
/// by the End.X projection tests so they don't repeat the NLRI shape
/// assertion per test.
fn assert_end_x_nlri_shape(
    pair: &(BgpLsNlri, lr_bgp::path::bgp_ls_attr::BgpLsAttr),
    router_id: u32,
    sid: [u8; 16],
) {
    let BgpLsNlriVariant::Srv6Sid(n) = &pair.0.variant else {
        panic!("expected Srv6Sid NLRI, got {:?}", pair.0.variant);
    };
    assert_eq!(n.protocol_id, ProtocolId::Ospfv3);
    assert_eq!(n.identifier, 0);
    assert_eq!(
        n.local_node.igp_router_id(),
        Some(&router_id.to_be_bytes()[..])
    );
    assert_eq!(n.srv6_sid.sid(), Some(sid));
    let tys: Vec<u16> = n.srv6_sid.sub_tlvs.iter().map(|s| s.ty()).collect();
    assert_eq!(tys, vec![518, 263], "518 first (SID), 263 second (MT-ID 0)");
}

#[test]
fn srv6_end_x_projects_to_one_nlri_with_behavior_attribute() {
    // RFC 9514 section 7.1: the SRv6 Endpoint Behavior TLV is mandatory in
    // the BGP-LS Attribute of every SRv6 SID NLRI. The End.X projection
    // pairs the SRv6 SID NLRI with the section 7 attribute carrying the
    // End.X behavior (RFC 8986 section 5.1 code point 5).
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid = srv6_sid_in_locator(0x50);
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[], 1)]);
    install_e_router_with_sub_tlvs(&mut db, rid, end_x_sub_tlv(sid, 5, None));

    let out = project_v3_srv6_end_x_nlris(&db, &CTX_V3);
    assert_eq!(out.len(), 1, "one End.X SID -> one (NLRI, attr) pair");
    assert_end_x_nlri_shape(&out[0], rid, sid);

    let attr = &out[0].1;
    let endpoint = attr
        .find(bgp_ls_attr::tlv_type::SRV6_ENDPOINT_BEHAVIOR)
        .expect("section 7.1 SRv6 Endpoint Behavior TLV mandatory");
    let BgpLsAttrTlv::Srv6EndpointBehavior {
        behavior,
        flags,
        algorithm,
    } = endpoint
    else {
        panic!("expected Srv6EndpointBehavior TLV, got {endpoint:?}");
    };
    assert_eq!(*behavior, Srv6EndpointBehavior::EndX, "End.X behavior = 5");
    assert_eq!(*flags, 0);
    assert_eq!(*algorithm, 0);
    // No structure sub-TLV in this test -> no section 8 SRv6 SID Structure TLV.
    assert!(
        attr.find(bgp_ls_attr::tlv_type::SRV6_SID_STRUCTURE)
            .is_none(),
        "section 8 SRv6 SID Structure TLV absent when the OSPFv3 section 10 sub-TLV is absent"
    );
}

#[test]
fn srv6_end_x_with_structure_projects_sid_structure_tlv() {
    // RFC 9514 section 8: when the OSPFv3 End.X sub-TLV carries the section 10
    // SID Structure sub-TLV, the projection attaches the section 8 SRv6 SID
    // Structure TLV to the BGP-LS Attribute with the four length fields passed
    // through verbatim.
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid = srv6_sid_in_locator(0x51);
    let structure = lr_ospf::lsa::srv6::Srv6SidStructure {
        lb_len: 48,
        ln_len: 16,
        func_len: 16,
        arg_len: 0,
    };
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[], 1)]);
    install_e_router_with_sub_tlvs(&mut db, rid, end_x_sub_tlv(sid, 5, Some(structure)));

    let out = project_v3_srv6_end_x_nlris(&db, &CTX_V3);
    assert_eq!(out.len(), 1);
    let attr = &out[0].1;
    let s = attr
        .find(bgp_ls_attr::tlv_type::SRV6_SID_STRUCTURE)
        .expect("section 8 SRv6 SID Structure TLV present when section 10 sub-TLV is");
    let BgpLsAttrTlv::Srv6SidStructure(s) = s else {
        panic!("expected Srv6SidStructure TLV, got {s:?}");
    };
    assert_eq!(s.locator_block_len, 48);
    assert_eq!(s.locator_node_len, 16);
    assert_eq!(s.function_len, 16);
    assert_eq!(s.argument_len, 0);
    assert!(s.is_valid(), "section 8 sum-of-lengths <= 128");
}

#[test]
fn srv6_end_x_outside_locator_does_not_project() {
    // RFC 9513 section 9: an End.X SID not subsumed by a locator the same
    // router advertised with the matching algorithm is ignored by
    // the Srv6Database before the projection sees it.
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[], 1)]);
    let outside = srv6_sid_outside_locator(0x52);
    install_e_router_with_sub_tlvs(&mut db, rid, end_x_sub_tlv(outside, 5, None));

    let out = project_v3_srv6_end_x_nlris(&db, &CTX_V3);
    assert!(
        out.is_empty(),
        "End.X SIDs outside the locator are filtered"
    );
}

#[test]
fn srv6_end_x_and_lan_end_x_each_emit_their_own_pair() {
    // RFC 9513 section 9: the same SID value may serve several links and a
    // link may carry several SIDs (load-balancing). The projection
    // emits one pair per End.X / LAN End.X sub-TLV instance; the NLRI
    // carries the SID value, the attribute carries the behavior - the
    // neighbor association is implicit through the IGP graph the
    // controller builds from the Link NLRIs.
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid_a = srv6_sid_in_locator(0x60);
    let sid_b = srv6_sid_in_locator(0x61);
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[], 1)]);
    let mut sub_tlvs = Vec::new();
    sub_tlvs.extend(end_x_sub_tlv(sid_a, 5, None));
    sub_tlvs.extend(lan_end_x_sub_tlv(sid_b, 5, 0x0a00_0003, None));
    install_e_router_with_sub_tlvs(&mut db, rid, sub_tlvs);

    let out = project_v3_srv6_end_x_nlris(&db, &CTX_V3);
    assert_eq!(out.len(), 2, "one End.X + one LAN End.X -> two pairs");
    let mut sids: Vec<[u8; 16]> = out
        .iter()
        .map(|(n, _)| {
            let BgpLsNlriVariant::Srv6Sid(s) = &n.variant else {
                unreachable!()
            };
            s.srv6_sid.sid().unwrap()
        })
        .collect();
    sids.sort();
    assert_eq!(sids, vec![sid_a, sid_b]);
    // Each pair carries the section 7 attribute with End.X behavior.
    for (_n, a) in &out {
        let e = a
            .find(bgp_ls_attr::tlv_type::SRV6_ENDPOINT_BEHAVIOR)
            .expect("section 7.1 mandatory");
        let BgpLsAttrTlv::Srv6EndpointBehavior { behavior, .. } = e else {
            unreachable!()
        };
        assert_eq!(*behavior, Srv6EndpointBehavior::EndX);
    }
}

#[test]
fn srv6_end_x_unknown_behavior_round_trips_through_attribute() {
    // RFC 9514 section 7.1: the behavior value is a 16-bit code point. The
    // codec carries the raw value so unknown behaviors round-trip
    // byte-for-byte - the projection surfaces them through
    // `Srv6EndpointBehavior::Unknown(u16)` so a controller that
    // recognises a newer code point still learns the behavior.
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid = srv6_sid_in_locator(0x70);
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[], 1)]);
    install_e_router_with_sub_tlvs(&mut db, rid, end_x_sub_tlv(sid, 0xBEEF, None));

    let out = project_v3_srv6_end_x_nlris(&db, &CTX_V3);
    assert_eq!(out.len(), 1);
    let e = out[0]
        .1
        .find(bgp_ls_attr::tlv_type::SRV6_ENDPOINT_BEHAVIOR)
        .expect("section 7.1 mandatory");
    let BgpLsAttrTlv::Srv6EndpointBehavior { behavior, .. } = e else {
        unreachable!()
    };
    assert_eq!(*behavior, Srv6EndpointBehavior::Unknown(0xBEEF));
}

#[test]
fn srv6_end_x_empty_lsdb_emits_no_pairs() {
    let out = project_v3_srv6_end_x_nlris(&Lsdb::new(), &CTX_V3);
    assert!(out.is_empty(), "no SRv6 LSAs -> no End.X pairs");
}

#[test]
fn srv6_end_x_locator_only_emits_no_pairs() {
    // A router advertising only a Locator LSA (End SIDs) and no
    // E-Router-LSA -> no End.X SIDs -> no pairs.
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid = srv6_sid_in_locator(0x80);
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[sid], 1)]);
    let out = project_v3_srv6_end_x_nlris(&db, &CTX_V3);
    assert!(
        out.is_empty(),
        "End SIDs in the Locator LSA do not project to End.X pairs"
    );
}

#[test]
fn srv6_end_x_multiple_routers_each_emit_their_own_pairs() {
    let mut db = Lsdb::new();
    let rid_a = 0x0a00_0001;
    let rid_b = 0x0a00_0002;
    let sid_a = srv6_sid_in_locator(0x90);
    let sid_b = srv6_sid_in_locator(0x91);
    install_srv6_router(&mut db, rid_a, true, &[srv6_locator_tlv(&[], 1)]);
    install_srv6_router(&mut db, rid_b, true, &[srv6_locator_tlv(&[], 1)]);
    install_e_router_with_sub_tlvs(&mut db, rid_a, end_x_sub_tlv(sid_a, 5, None));
    install_e_router_with_sub_tlvs(&mut db, rid_b, end_x_sub_tlv(sid_b, 5, None));

    let out = project_v3_srv6_end_x_nlris(&db, &CTX_V3);
    assert_eq!(out.len(), 2, "two routers -> two pairs");
    let mut igps: Vec<Vec<u8>> = out
        .iter()
        .map(|(n, _)| {
            let BgpLsNlriVariant::Srv6Sid(s) = &n.variant else {
                unreachable!()
            };
            s.local_node.igp_router_id().unwrap().to_vec()
        })
        .collect();
    igps.sort();
    assert_eq!(
        igps,
        vec![rid_a.to_be_bytes().to_vec(), rid_b.to_be_bytes().to_vec()]
    );
}

// ---------------------------------------------------------------------------
// diff_bgpls_with_attrs
// ---------------------------------------------------------------------------

/// Build one `(BgpLsNlri, BgpLsAttr)` pair with a 16-byte SID derived
/// from `sid_low` and an attribute carrying just the section 7.1 SRv6
/// Endpoint Behavior TLV with `behavior`. Used by the
/// `diff_bgpls_with_attrs` tests so they don't repeat the projection
/// harness - the diff function operates on the pair shape, not on
/// how it was produced.
fn end_x_pair(
    router_id: u32,
    sid_low: u8,
    behavior: Srv6EndpointBehavior,
) -> (BgpLsNlri, lr_bgp::path::bgp_ls_attr::BgpLsAttr) {
    let sid = srv6_sid_in_locator(sid_low);
    let local_node = lr_bgp::path::bgp_ls::NodeDescriptor::new(vec![
        lr_bgp::path::bgp_ls::NodeDescriptorSubTlv::As(CTX_V3.as_number),
        lr_bgp::path::bgp_ls::NodeDescriptorSubTlv::BgpLsId(CTX_V3.bgp_ls_id),
        lr_bgp::path::bgp_ls::NodeDescriptorSubTlv::OspfAreaId(CTX_V3.area_id),
        lr_bgp::path::bgp_ls::NodeDescriptorSubTlv::IgpRouterId(router_id.to_be_bytes().to_vec()),
    ]);
    let nlri = BgpLsNlri {
        route_distinguisher: None,
        variant: BgpLsNlriVariant::Srv6Sid(Srv6SidNlri {
            protocol_id: ProtocolId::Ospfv3,
            identifier: 0,
            local_node,
            srv6_sid: Srv6SidDescriptor::new(vec![
                Srv6SidDescriptorSubTlv::Srv6SidInformation(sid),
                Srv6SidDescriptorSubTlv::MultiTopologyId(0u16.to_be_bytes().to_vec()),
            ]),
        }),
    };
    let attr =
        lr_bgp::path::bgp_ls_attr::BgpLsAttr::new(vec![BgpLsAttrTlv::Srv6EndpointBehavior {
            behavior,
            flags: 0,
            algorithm: 0,
        }]);
    (nlri, attr)
}

#[test]
fn diff_attrs_empty_to_one_adds_everything() {
    let one = end_x_pair(0x0a00_0001, 0x01, Srv6EndpointBehavior::EndX);
    let curr = [one.clone()];
    let d = diff_bgpls_with_attrs(&[], &curr);
    assert_eq!(d.added.len(), 1);
    assert_eq!(d.added[0], one);
    assert!(d.removed.is_empty());
    assert!(d.updated.is_empty());
    assert_eq!(d.unchanged, 0);
}

#[test]
fn diff_attrs_one_to_empty_removes_everything() {
    let one = end_x_pair(0x0a00_0001, 0x01, Srv6EndpointBehavior::EndX);
    let prev = [one.clone()];
    let d = diff_bgpls_with_attrs(&prev, &[]);
    assert!(d.added.is_empty());
    assert_eq!(d.removed.len(), 1);
    assert_eq!(d.removed[0], one.0);
    assert!(d.updated.is_empty());
    assert_eq!(d.unchanged, 0);
}

#[test]
fn diff_attrs_identical_projections_returns_only_unchanged() {
    let one = end_x_pair(0x0a00_0001, 0x01, Srv6EndpointBehavior::EndX);
    let prev = [one.clone()];
    let curr = [one];
    let d = diff_bgpls_with_attrs(&prev, &curr);
    assert!(d.added.is_empty());
    assert!(d.removed.is_empty());
    assert!(d.updated.is_empty());
    assert_eq!(d.unchanged, 1);
}

#[test]
fn diff_attrs_added_and_removed_when_nlri_set_changes() {
    let a = end_x_pair(0x0a00_0001, 0x01, Srv6EndpointBehavior::EndX);
    let b = end_x_pair(0x0a00_0002, 0x02, Srv6EndpointBehavior::EndX);
    let prev = [a.clone()];
    let curr = [b.clone()];
    let d = diff_bgpls_with_attrs(&prev, &curr);
    assert_eq!(d.added.len(), 1);
    assert_eq!(d.added[0], b);
    assert_eq!(d.removed.len(), 1);
    assert_eq!(d.removed[0], a.0);
    assert!(d.updated.is_empty());
    assert_eq!(d.unchanged, 0);
}

#[test]
fn diff_attrs_attribute_change_is_an_update_not_a_remove_add() {
    // RFC 4271 section 9.2.1.2: when the NLRI is unchanged and only the
    // attribute changes, BGP re-advertises the route with the new
    // attribute (no withdraw). The diff function surfaces this as
    // `updated`, not as a remove+add.
    let prev = end_x_pair(0x0a00_0001, 0x01, Srv6EndpointBehavior::EndX);
    let curr = end_x_pair(0x0a00_0001, 0x01, Srv6EndpointBehavior::EndXWithPsp);
    let prev_arr = [prev];
    let curr_arr = [curr.clone()];
    let d = diff_bgpls_with_attrs(&prev_arr, &curr_arr);
    assert!(d.added.is_empty());
    assert!(d.removed.is_empty());
    assert_eq!(d.updated.len(), 1);
    assert_eq!(d.updated[0], curr);
    assert_eq!(d.unchanged, 0);
}

#[test]
fn diff_attrs_structure_change_is_an_update() {
    // Adding the section 8 SRv6 SID Structure TLV changes the attribute
    // bytes - the NLRI (just the SID) is unchanged. The diff
    // surfaces this as `updated` (re-advertise with new attribute).
    let (n, _prev_attr) = end_x_pair(0x0a00_0001, 0x01, Srv6EndpointBehavior::EndX);
    let prev_attr =
        lr_bgp::path::bgp_ls_attr::BgpLsAttr::new(vec![BgpLsAttrTlv::Srv6EndpointBehavior {
            behavior: Srv6EndpointBehavior::EndX,
            flags: 0,
            algorithm: 0,
        }]);
    let curr_attr = lr_bgp::path::bgp_ls_attr::BgpLsAttr::new(vec![
        BgpLsAttrTlv::Srv6EndpointBehavior {
            behavior: Srv6EndpointBehavior::EndX,
            flags: 0,
            algorithm: 0,
        },
        BgpLsAttrTlv::Srv6SidStructure(BgpLsSrv6SidStructure {
            locator_block_len: 48,
            locator_node_len: 16,
            function_len: 16,
            argument_len: 0,
        }),
    ]);
    let d = diff_bgpls_with_attrs(&[(n.clone(), prev_attr)], &[(n, curr_attr.clone())]);
    assert!(d.added.is_empty());
    assert!(d.removed.is_empty());
    assert_eq!(d.updated.len(), 1);
    assert_eq!(d.updated[0].1, curr_attr);
    assert_eq!(d.unchanged, 0);
}

// ---------------------------------------------------------------------------
// diff_bgpls
// ---------------------------------------------------------------------------

#[test]
fn diff_empty_to_one_adds_everything() {
    let nlris = project_area_lsdb_to_bgpls(&Lsdb::new(), &CTX_V2);
    let d = diff_bgpls(&[], &nlris);
    assert_eq!(d.added, nlris);
    assert!(d.removed.is_empty());
    assert!(d.unchanged.is_empty());
}

#[test]
fn diff_one_to_empty_removes_everything() {
    let mut db = Lsdb::new();
    let lsa = originate_router_lsa(
        0x01020304,
        RouterLsaFlags::default(),
        &[RouterLsaLink::PointToPoint {
            neighbor: 0x05060708,
            local_addr: 0xc0a80101,
            metric: 10,
        }],
        None,
    )
    .unwrap();
    install(&mut db, lsa);
    let nlris = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    let d = diff_bgpls(&nlris, &[]);
    assert!(d.added.is_empty());
    assert_eq!(d.removed, nlris);
    assert!(d.unchanged.is_empty());
}

#[test]
fn diff_identical_projections_returns_only_unchanged() {
    let mut db = Lsdb::new();
    let lsa = originate_router_lsa(
        0x01020304,
        RouterLsaFlags::default(),
        &[RouterLsaLink::PointToPoint {
            neighbor: 0x05060708,
            local_addr: 0xc0a80101,
            metric: 10,
        }],
        None,
    )
    .unwrap();
    install(&mut db, lsa);
    let nlris = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    let d = diff_bgpls(&nlris, &nlris);
    assert!(d.added.is_empty());
    assert!(d.removed.is_empty());
    assert_eq!(d.unchanged.len(), nlris.len());
}

#[test]
fn diff_two_topologies_adds_and_removes_correctly() {
    // Two different router-LSAs: the projection of one has the
    // Node NLRI for router A; the projection of the other has the
    // Node NLRI for router B. The diff adds B's and removes A's.
    let mut db_a = Lsdb::new();
    install(
        &mut db_a,
        originate_router_lsa(
            0x01020304,
            RouterLsaFlags::default(),
            &[RouterLsaLink::PointToPoint {
                neighbor: 0x05060708,
                local_addr: 0xc0a80101,
                metric: 10,
            }],
            None,
        )
        .unwrap(),
    );
    let mut db_b = Lsdb::new();
    install(
        &mut db_b,
        originate_router_lsa(
            0x0a0b0c0d,
            RouterLsaFlags::default(),
            &[RouterLsaLink::PointToPoint {
                neighbor: 0x05060708,
                local_addr: 0xc0a80102,
                metric: 10,
            }],
            None,
        )
        .unwrap(),
    );
    let prev = project_area_lsdb_to_bgpls(&db_a, &CTX_V2);
    let curr = project_area_lsdb_to_bgpls(&db_b, &CTX_V2);
    let d = diff_bgpls(&prev, &curr);

    // Each projection has 1 Node + 1 Link = 2 NLRIs. The Node
    // NLRIs differ (different advertising router -> different IGP
    // Router-ID -> different bytes), and so do the Link NLRIs (the
    // local node + the IPv4 interface address differ).
    assert_eq!(d.added.len(), 2);
    assert_eq!(d.removed.len(), 2);
    assert!(d.unchanged.is_empty());
}

#[test]
fn diff_adds_new_router_when_router_lsa_appears() {
    // First projection: one router. Second projection: the same
    // router plus a new one. The diff should add the new router's
    // NLRIs and keep the existing ones unchanged.
    let mut db_a = Lsdb::new();
    install(
        &mut db_a,
        originate_router_lsa(
            0x01020304,
            RouterLsaFlags::default(),
            &[RouterLsaLink::PointToPoint {
                neighbor: 0x05060708,
                local_addr: 0xc0a80101,
                metric: 10,
            }],
            None,
        )
        .unwrap(),
    );
    let prev = project_area_lsdb_to_bgpls(&db_a, &CTX_V2);

    let mut db_b = db_a.clone_with_seq_bump(0);
    install(
        &mut db_b,
        originate_router_lsa(
            0x0a0b0c0d,
            RouterLsaFlags::default(),
            &[RouterLsaLink::PointToPoint {
                neighbor: 0x05060708,
                local_addr: 0xc0a80102,
                metric: 10,
            }],
            None,
        )
        .unwrap(),
    );
    let curr = project_area_lsdb_to_bgpls(&db_b, &CTX_V2);

    let d = diff_bgpls(&prev, &curr);
    assert_eq!(
        d.added.len(),
        2,
        "the new router contributes one Node + one Link NLRI"
    );
    assert!(d.removed.is_empty(), "no LSA was removed");
    assert_eq!(d.unchanged.len(), 2, "the existing router's NLRIs stay");
}

#[test]
fn diff_srv6_sid_appears_in_added_when_locator_lsa_arrives() {
    // Two projections of the same OSPFv3 area: the first has no
    // SRv6 LSAs; the second has one router with one End SID. The
    // diff adds the SRv6 SID NLRI; nothing is removed.
    let db_a = Lsdb::new();
    let prev = project_area_lsdb_to_bgpls(&db_a, &CTX_V3);

    let mut db_b = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid = srv6_sid_in_locator(0x10);
    install_srv6_router(&mut db_b, rid, true, &[srv6_locator_tlv(&[sid], 1)]);
    let curr = project_area_lsdb_to_bgpls(&db_b, &CTX_V3);

    let d = diff_bgpls(&prev, &curr);
    assert_eq!(
        d.added.len(),
        1,
        "one SRv6 SID NLRI is added when the locator LSA arrives"
    );
    assert!(d.removed.is_empty());
    assert!(d.unchanged.is_empty());
    // The added NLRI carries the End SID we installed.
    let added_sid = match &d.added[0].variant {
        BgpLsNlriVariant::Srv6Sid(sid_n) => sid_n.srv6_sid.sid(),
        _ => unreachable!(),
    };
    assert_eq!(added_sid, Some(sid));
}

#[test]
fn diff_srv6_sid_moves_to_removed_when_locator_lsa_disappears() {
    // First projection: one router with one End SID. Second
    // projection: the LSDB is empty. The diff removes the SRv6 SID
    // NLRI; nothing is added.
    let mut db_a = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid = srv6_sid_in_locator(0x10);
    install_srv6_router(&mut db_a, rid, true, &[srv6_locator_tlv(&[sid], 1)]);
    let prev = project_area_lsdb_to_bgpls(&db_a, &CTX_V3);

    let db_b = Lsdb::new();
    let curr = project_area_lsdb_to_bgpls(&db_b, &CTX_V3);

    let d = diff_bgpls(&prev, &curr);
    assert!(d.added.is_empty());
    assert_eq!(
        d.removed.len(),
        1,
        "the SRv6 SID NLRI is removed when the locator LSA disappears"
    );
    assert!(d.unchanged.is_empty());
}

#[test]
fn diff_srv6_sid_unchanged_when_projection_repeats() {
    // Two identical projections of the same LSDB: the SRv6 SID
    // NLRI stays unchanged.
    let mut db = Lsdb::new();
    let rid = 0x0a00_0001;
    let sid = srv6_sid_in_locator(0x10);
    install_srv6_router(&mut db, rid, true, &[srv6_locator_tlv(&[sid], 1)]);
    let nlris = project_area_lsdb_to_bgpls(&db, &CTX_V3);

    let d = diff_bgpls(&nlris, &nlris);
    assert!(d.added.is_empty());
    assert!(d.removed.is_empty());
    assert_eq!(
        d.unchanged.len(),
        nlris.len(),
        "identical projections keep every NLRI unchanged"
    );
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// A `Lsdb` test helper: clones the LSDB but bumps the sequence
/// watermark of every entry by `n` so a fresh install with the same
/// sequence number does not get rejected as a duplicate. We use
/// this when we want to add a new LSA on top of an existing LSDB
/// without re-originating the existing LSAs - install() pushes
/// directly into the BTreeMap, bypassing the watermark check.
trait LsdbTestExt {
    fn clone_with_seq_bump(&self, _n: u32) -> Self;
}

impl LsdbTestExt for Lsdb {
    fn clone_with_seq_bump(&self, _n: u32) -> Self {
        // The Lsdb's `install` accepts a new LSA if its sequence is
        // strictly newer than the watermark. Tests that need to
        // build a fresh LSDB on top of an existing one should clone
        // the original - `Lsdb::clone` is available since `Lsdb`
        // derives Clone only in test code; we add a manual clone
        // here via `iter` + `install` so the watermark is rebuilt.
        let mut new = Lsdb::new();
        for (_, entry) in self.iter() {
            let _ = new.install(entry.lsa.clone(), 0);
        }
        new
    }
}

/// Verify the projection emits exactly the Local Node Descriptor
/// sub-TLV set we expect (AS, BGP-LS ID, OSPF Area-ID, IGP Router-ID),
/// in ascending sub-TLV type order (RFC 7752 section 3.2.1.4 mandates it).
#[test]
fn node_descriptor_sub_tlv_order_is_ascending_by_type() {
    let mut db = Lsdb::new();
    install(
        &mut db,
        originate_router_lsa(
            0x01020304,
            RouterLsaFlags::default(),
            &[RouterLsaLink::PointToPoint {
                neighbor: 0x05060708,
                local_addr: 0xc0a80101,
                metric: 10,
            }],
            None,
        )
        .unwrap(),
    );
    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    let node = first_variant(&out, |v| matches!(v, BgpLsNlriVariant::Node(_)));
    let BgpLsNlriVariant::Node(node_n) = &node.variant else {
        unreachable!()
    };
    let tys: Vec<u16> = node_n.local_node.sub_tlvs.iter().map(|s| s.ty()).collect();
    assert_eq!(
        tys,
        vec![
            NodeDescriptorSubTlv::As(0).ty(),               // 512
            NodeDescriptorSubTlv::BgpLsId(0).ty(),          // 513
            NodeDescriptorSubTlv::OspfAreaId(0).ty(),       // 514
            NodeDescriptorSubTlv::IgpRouterId(vec![]).ty(), // 515
        ]
    );
}

/// Sanity: the empty LSDB projects to an empty NLRI set.
#[test]
fn empty_lsdb_projects_to_empty() {
    let out_v2 = project_area_lsdb_to_bgpls(&Lsdb::new(), &CTX_V2);
    let out_v3 = project_area_lsdb_to_bgpls(&Lsdb::new(), &CTX_V3);
    assert!(out_v2.is_empty());
    assert!(out_v3.is_empty());
}

/// The non-OSPF protocol context is a programming error; the
/// projection returns an empty NLRI set rather than panicking.
#[test]
fn non_ospf_protocol_context_yields_no_nlris() {
    let ctx = OspfAreaBgplsContext {
        as_number: 64512,
        bgp_ls_id: 0x100,
        area_id: 0,
        protocol: Protocol::Bgp,
        instance_id: 0,
    };
    let mut db = Lsdb::new();
    install(
        &mut db,
        originate_router_lsa(
            0x01020304,
            RouterLsaFlags::default(),
            &[RouterLsaLink::PointToPoint {
                neighbor: 0x05060708,
                local_addr: 0xc0a80101,
                metric: 10,
            }],
            None,
        )
        .unwrap(),
    );
    let out = project_area_lsdb_to_bgpls(&db, &ctx);
    assert!(out.is_empty());
}

/// A bare LSA with an unknown LSA type is silently skipped - the
/// projection does not synthesise Unknown NLRI for OSPF LSAs it
/// does not know how to model.
#[test]
fn unknown_lsa_type_is_silently_skipped() {
    let mut db = Lsdb::new();
    let lsa = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0,
            ls_type: 99, // not a known OSPFv2 type
            link_state_id: 0,
            advertising_router: 0,
            ls_sequence_number: 0x80000001,
            ls_checksum: 0,
            length: LsaHeader::LEN as u16,
        },
        body: vec![],
    };
    install(&mut db, lsa);
    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    assert!(out.is_empty());
}

/// RFC 9552 section 3.2: every emitted NLRI's `identifier` field carries the
/// BGP-LS Instance-ID from the projection context - the same value for
/// every NLRI produced by one IGP instance, distinct across IGP
/// domains. The previous implementation hardcoded `0` for every NLRI;
/// this test pins the propagation through every NLRI variant the v2
/// projection emits (Node, Link, IPv4 Prefix) so a non-zero
/// `instance_id` the daemon configures surfaces on the wire.
#[test]
fn instance_id_propagates_to_every_v2_nlri_variant() {
    let ctx = OspfAreaBgplsContext {
        as_number: 64512,
        bgp_ls_id: 0x100,
        area_id: 0,
        protocol: Protocol::Ospfv2,
        instance_id: 0x1122334455667788,
    };
    let mut db = Lsdb::new();
    // A Router-LSA with one transit-network link + one stub network
    // link exercises the Node, Link (transit), and IPv4 Prefix (stub)
    // NLRI variants.
    install(
        &mut db,
        originate_router_lsa(
            0x01020304,
            RouterLsaFlags::default(),
            &[
                RouterLsaLink::Transit {
                    dr_addr: 0xc0a80101, // DR's interface IP - must match Network-LSA's link_state_id
                    local_addr: 0xc0a80102,
                    metric: 10,
                },
                RouterLsaLink::Stub {
                    network: 0xcb007100, // 203.0.113.0
                    mask: 0xffff_ff00,   // /24
                    metric: 10,
                },
            ],
            None,
        )
        .unwrap(),
    );
    // A Network-LSA from the DR so the transit link's remote pseudonode
    // is known - the projection looks the DR up by `link_id` (the DR's
    // interface IP, which is the Network-LSA's `link_state_id`).
    install(
        &mut db,
        originate_network_lsa(0x05060708, 0xc0a80101, 0xffff_ff00, &[0x01020304], None).unwrap(),
    );
    let out = project_area_lsdb_to_bgpls(&db, &ctx);
    assert!(!out.is_empty(), "projection must emit NLRIs");
    // Every emitted NLRI carries the configured instance_id - none is
    // left at the previous hardcoded 0.
    for n in &out {
        let id = match &n.variant {
            BgpLsNlriVariant::Node(v) => v.identifier,
            BgpLsNlriVariant::Link(v) => v.identifier,
            BgpLsNlriVariant::Ipv4Prefix(v) => v.identifier,
            BgpLsNlriVariant::Ipv6Prefix(v) => v.identifier,
            BgpLsNlriVariant::Srv6Sid(v) => v.identifier,
            _ => continue,
        };
        assert_eq!(
            id, ctx.instance_id,
            "every NLRI variant must carry the projection context's instance_id; got {id:#x}"
        );
    }
    // Spot-check the variant mix: at least one Node, one Link, one
    // IPv4 Prefix NLRI is emitted by the LSAs above - the per-variant
    // assertion above would silently pass if the projection emitted no
    // NLRIs of a variant, so this gate keeps the test honest about the
    // coverage shape.
    let mut has_node = false;
    let mut has_link = false;
    let mut has_prefix = false;
    for n in &out {
        match &n.variant {
            BgpLsNlriVariant::Node(_) => has_node = true,
            BgpLsNlriVariant::Link(_) => has_link = true,
            BgpLsNlriVariant::Ipv4Prefix(_) => has_prefix = true,
            _ => {}
        }
    }
    assert!(has_node, "Router-LSA must produce a Node NLRI");
    assert!(
        has_link,
        "Router-LSA transit link + Network-LSA must produce a Link NLRI"
    );
    assert!(
        has_prefix,
        "Router-LSA stub link must produce an IPv4 Prefix NLRI"
    );
    // The NLRIs still round-trip through the codec byte-for-byte with
    // the non-zero instance_id - the codec must accept the value
    // verbatim (RFC 9552 section 3.2 says it is opaque to the receiver).
    assert_all_round_trip(&out);
}

/// v3 mirror of [`instance_id_propagates_to_every_v2_nlri_variant`]:
/// the v3 projection emits Node, Link (per p2p link) and IPv6 Prefix
/// NLRIs from a Router-LSA; the configured `instance_id` must surface
/// on every variant the v2 test covers.
#[test]
fn instance_id_propagates_to_every_v3_nlri_variant() {
    let ctx = OspfAreaBgplsContext {
        as_number: 64512,
        bgp_ls_id: 0x100,
        area_id: 0,
        protocol: Protocol::Ospfv3,
        instance_id: 0x1122334455667788,
    };
    let mut db = Lsdb::new();
    install(
        &mut db,
        originate_v3_router_lsa(
            0x01020304,
            0,
            0,
            &[V3RouterLink {
                link_type: LINK_TYPE_POINTTOPOINT,
                metric: 10,
                interface_id: 1,
                neighbor_interface_id: 2,
                neighbor_router_id: 0x05060708,
            }],
            None,
        )
        .unwrap(),
    );
    let out = project_area_lsdb_to_bgpls(&db, &ctx);
    assert!(!out.is_empty(), "projection must emit NLRIs");
    for n in &out {
        let id = match &n.variant {
            BgpLsNlriVariant::Node(v) => v.identifier,
            BgpLsNlriVariant::Link(v) => v.identifier,
            BgpLsNlriVariant::Ipv4Prefix(v) => v.identifier,
            BgpLsNlriVariant::Ipv6Prefix(v) => v.identifier,
            BgpLsNlriVariant::Srv6Sid(v) => v.identifier,
            _ => continue,
        };
        assert_eq!(
            id, ctx.instance_id,
            "v3 NLRI variant must carry the projection context's instance_id; got {id:#x}"
        );
    }
    assert_all_round_trip(&out);
}

/// The default `instance_id = 0` (the RFC 9552 section 3.2 single-instance
/// recommendation) is byte-identical to the previous hardcoded-0
/// behaviour - a regression gate so a future refactor that drops the
/// `ctx.instance_id` plumbing for the default-context path does not
/// silently change the wire form.
#[test]
fn default_instance_id_zero_matches_previous_hardcoded_zero() {
    let mut db = Lsdb::new();
    install(
        &mut db,
        originate_router_lsa(
            0x01020304,
            RouterLsaFlags::default(),
            &[RouterLsaLink::PointToPoint {
                neighbor: 0x05060708,
                local_addr: 0xc0a80101,
                metric: 10,
            }],
            None,
        )
        .unwrap(),
    );
    let out = project_area_lsdb_to_bgpls(&db, &CTX_V2);
    assert!(!out.is_empty());
    for n in &out {
        let id = match &n.variant {
            BgpLsNlriVariant::Node(v) => v.identifier,
            BgpLsNlriVariant::Link(v) => v.identifier,
            BgpLsNlriVariant::Ipv4Prefix(v) => v.identifier,
            BgpLsNlriVariant::Ipv6Prefix(v) => v.identifier,
            BgpLsNlriVariant::Srv6Sid(v) => v.identifier,
            _ => continue,
        };
        assert_eq!(id, 0, "default CTX_V2 keeps instance_id = 0");
    }
}

// ---------------------------------------------------------------------------
// BGP-LS Attribute (RFC 7752 section 3.3) - the metric TLVs
// ---------------------------------------------------------------------------

/// The paired projection: every Link NLRI carries the IGP Metric TLV (RFC 7752
/// section 3.3.2.4 - 2 octets for an OSPF link metric) with the Router-LSA
/// link's TOS-0 metric, the stub prefix its Prefix Metric (section 3.3.3.4),
/// and the Node NLRI an empty attribute (section 3.3 makes the attribute
/// optional). A controller reading the projection can compute weighted paths,
/// not just the topology shape.
#[test]
fn v2_pairs_carry_the_metric_attribute_tlvs() {
    let mut db = Lsdb::new();
    let lsa = originate_router_lsa(
        0x01020304,
        RouterLsaFlags::default(),
        &[
            RouterLsaLink::PointToPoint {
                neighbor: 0x05060708,
                local_addr: 0xc0a80101,
                metric: 10,
            },
            RouterLsaLink::Stub {
                network: 0xc0000200,
                mask: 0xffffff00,
                metric: 5,
            },
        ],
        None,
    )
    .unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls_with_attrs(&db, &CTX_V2);
    let link = out
        .iter()
        .find(|(n, _)| matches!(n.variant, BgpLsNlriVariant::Link(_)))
        .expect("the p2p link projects a Link NLRI");
    assert_eq!(
        link.1.tlvs,
        vec![BgpLsAttrTlv::IgpMetric(vec![0, 10])],
        "the link's IGP Metric TLV is 2 octets (RFC 7752 section 3.3.2.4)"
    );

    let stub = out
        .iter()
        .find(|(n, _)| matches!(n.variant, BgpLsNlriVariant::Ipv4Prefix(_)))
        .expect("the stub network projects a Prefix NLRI");
    assert_eq!(
        stub.1.tlvs,
        vec![BgpLsAttrTlv::PrefixMetric(5)],
        "the stub prefix carries its interface cost"
    );

    let node = out
        .iter()
        .find(|(n, _)| matches!(n.variant, BgpLsNlriVariant::Node(_)))
        .expect("the router projects a Node NLRI");
    assert!(
        node.1.is_empty(),
        "the Node NLRI carries no attribute (nothing to say)"
    );
}

/// A summary-LSA's TOS-0 metric reaches the Prefix Metric TLV.
#[test]
fn v2_summary_prefix_carries_the_prefix_metric() {
    let mut db = Lsdb::new();
    let lsa = originate_summary_lsa(
        0x01020304,
        &SummaryDestination::new(Prefix::new_v4([198, 51, 100, 0], 24), 42),
        None,
    )
    .unwrap();
    install(&mut db, lsa);

    let out = project_area_lsdb_to_bgpls_with_attrs(&db, &CTX_V2);
    let prefix = out
        .iter()
        .find(|(n, _)| matches!(n.variant, BgpLsNlriVariant::Ipv4Prefix(_)))
        .expect("the summary LSA projects a Prefix NLRI");
    assert_eq!(prefix.1.tlvs, vec![BgpLsAttrTlv::PrefixMetric(42)]);
}

/// The v3 link NLRIs carry the IGP Metric TLV from the Router-LSA's
/// (or E-Router-LSA's) link metric; the inter-area prefix its metric.
#[test]
fn v3_pairs_carry_the_metric_attribute_tlvs() {
    let mut db = Lsdb::new();
    let lsa = originate_v3_router_lsa(
        0x01020304,
        0,
        0,
        &[v3_router_link_p2p(1, 2, 0x05060708)],
        None,
    )
    .unwrap();
    install(&mut db, lsa);
    let summary = originate_v3_inter_area_prefix_lsa(
        0x01020304,
        1,
        &SummaryDestination::new(
            Prefix::new_v6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                64,
            ),
            30,
        ),
        None,
    )
    .unwrap();
    install(&mut db, summary);

    let out = project_area_lsdb_to_bgpls_with_attrs(&db, &CTX_V3);
    let link = out
        .iter()
        .find(|(n, _)| matches!(n.variant, BgpLsNlriVariant::Link(_)))
        .expect("the p2p link projects a Link NLRI");
    assert_eq!(link.1.tlvs, vec![BgpLsAttrTlv::IgpMetric(vec![0, 10])]);

    let prefix = out
        .iter()
        .find(|(n, _)| matches!(n.variant, BgpLsNlriVariant::Ipv6Prefix(_)))
        .expect("the inter-area prefix projects an IPv6 Prefix NLRI");
    assert_eq!(prefix.1.tlvs, vec![BgpLsAttrTlv::PrefixMetric(30)]);
}

/// A metric change updates the pair without touching the NLRI: the
/// diff reports it as `updated`, so the republish re-advertises the
/// NLRI with the new attribute instead of withdrawing and re-adding.
#[test]
fn a_metric_change_marks_the_pair_updated() {
    fn pairs(metric: u16) -> Vec<(BgpLsNlri, lr_bgp::path::bgp_ls_attr::BgpLsAttr)> {
        let mut db = Lsdb::new();
        let lsa = originate_router_lsa(
            0x01020304,
            RouterLsaFlags::default(),
            &[RouterLsaLink::PointToPoint {
                neighbor: 0x05060708,
                local_addr: 0xc0a80101,
                metric,
            }],
            None,
        )
        .unwrap();
        install(&mut db, lsa);
        project_area_lsdb_to_bgpls_with_attrs(&db, &CTX_V2)
    }

    let before = pairs(10);
    let after = pairs(20);
    let diff = diff_bgpls_with_attrs(&before, &after);
    assert_eq!(diff.added.len(), 0, "no new NLRI: {diff:?}");
    assert_eq!(diff.removed.len(), 0, "no withdrawn NLRI: {diff:?}");
    assert_eq!(diff.updated.len(), 1, "the metric moved: {diff:?}");
    assert_eq!(diff.unchanged, 1, "the Node NLRI did not move: {diff:?}");
    assert!(
        matches!(
            diff.updated[0].1.tlvs.as_slice(),
            [BgpLsAttrTlv::IgpMetric(m)] if m == &[0, 20]
        ),
        "the updated pair carries the new metric: {:?}",
        diff.updated[0].1.tlvs
    );
}
