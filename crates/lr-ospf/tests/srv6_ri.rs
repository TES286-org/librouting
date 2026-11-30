use std::net::Ipv6Addr;

use lr_ospf::lsa::srv6::{
    decode_v3_ri_tlvs, msd_type, originate_v3_srv6_ri_lsa, RI_TLV_NODE_MSD, SRV6_CAP_O_FLAG,
};
use lr_ospf::lsdb::Lsdb;
use lr_ospf::origination::finalize_v3_packet;
use lr_ospf::packet::{LsUpdateBody, OspfBody, OspfHeader, OspfPacket, OspfPacketType};
use lr_ospf::srv6db::Srv6Database;
use lr_ospf::OspfCodec;

#[test]
fn node_msd_survives_ri_origination_and_link_state_update() {
    let router = 0x0101_0101;
    let msds = [(msd_type::SRH_MAX_SL, 8)];
    let mut lsa = originate_v3_srv6_ri_lsa(router, SRV6_CAP_O_FLAG, &[0], &msds, None).unwrap();
    // Place a second Node MSD TLV immediately after the first. Both
    // must be readable on the wire, and only the first is projected.
    lsa.body
        .extend_from_slice(&[0, 12, 0, 2, msd_type::SRH_MAX_SL, 16, 0, 0]);
    lsa.finalize();
    let packet = OspfPacket {
        header: OspfHeader {
            version: 3,
            kind: OspfPacketType::LinkStateUpdate as u8,
            length: 0,
            router_id: router,
            area_id: 0,
            checksum: 0,
            au_type_or_instance: 0,
            auth_data: 0,
        },
        body: OspfBody::LsUpdate(LsUpdateBody {
            lsa_count: 1,
            lsas: vec![lsa],
        }),
    };
    let src = "fe80::1".parse::<Ipv6Addr>().unwrap().octets();
    let dst = "ff02::5".parse::<Ipv6Addr>().unwrap().octets();
    let mut wire = OspfCodec::v3().encode_vec(&packet).unwrap();
    assert!(finalize_v3_packet(&mut wire, &src, &dst));
    let received = OspfCodec::v3()
        .decode_slice_v3_with_checksum(&wire, &src, &dst)
        .unwrap()
        .unwrap();
    let OspfBody::LsUpdate(update) = received.body else {
        panic!("expected a Link State Update");
    };
    let [lsa]: [lr_ospf::lsa::Lsa; 1] = update.lsas.try_into().unwrap();
    assert!(lsa.checksum_ok());
    assert_eq!(usize::from(lsa.header.length) % 4, 0);
    let tlvs = decode_v3_ri_tlvs(&lsa.body).unwrap();
    assert_eq!(tlvs[2], (RI_TLV_NODE_MSD, vec![msd_type::SRH_MAX_SL, 8]));
    assert_eq!(tlvs[3], (RI_TLV_NODE_MSD, vec![msd_type::SRH_MAX_SL, 16]));

    let mut lsdb = Lsdb::new();
    lsdb.install(lsa, 0);
    let database = Srv6Database::from_lsdb(&lsdb);
    assert_eq!(database.node(router).unwrap().msds, msds);
}
