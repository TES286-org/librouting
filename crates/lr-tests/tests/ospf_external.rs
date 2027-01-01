//! End-to-end OSPF external-route tests (RFC 2328 section 12.4.3 / section
//! 16.4): type-5 AS-external-LSA origination, AS-scope flooding across an ABR,
//! type-4 summary-ASBR origination, the external route calculation at a remote
//! router, the forwarding-address next hop and the un-redistribute (MaxAge
//! flush) lifecycle.
//!
//! Topology: ASBR-Z (area 1) -- ABR-X (areas 0+1) -- BR-Y (area 0).

use lr_core::addr::{Prefix, RouterId};
use lr_core::rib::Protocol;
use lr_core::time::Instant;
use lr_ospf::external::{ExternalDestination, ExternalMetricType};
use lr_ospf::lsa::{Lsa, LsaHeader, LsaTypeV2};
use lr_ospf::lsdb::MIN_LS_ARRIVAL_MS;
use lr_ospf::packet::{LsUpdateBody, OspfBody, OspfHeader, OspfPacket, OspfPacketType};
use lr_router::{DefaultRouter, RouterInstance, SessionConfig, SessionHandle};

const X: u32 = 0x0101_0101; // ABR
const Y: u32 = 0x0303_0303; // backbone router
const Z: u32 = 0x0202_0202; // ASBR in area 1
const P2P: u8 = 1;
const STUB: u8 = 3;

// Each router's own interface address on a p2p link, carried as the
// Router-LSA Link Data (RFC 2328 section A.4.2) so the SPF resolves real
// first hops (section 16.1.1 (5) - a neighbour's address is the Link Data of
// the link it points back at us with).
const X_BB_IF: u32 = 0x0a00_0001; // ABR-X on the X-Y backbone link
const Y_BB_IF: u32 = 0x0a00_0002; // BR-Y on the X-Y backbone link
const X_A1_IF: u32 = 0x0a01_0101; // ABR-X on the X-Z area-1 link
const Z_A1_IF: u32 = 0x0a01_0102; // ASBR-Z on the X-Z area-1 link
                                  // A stub network behind ASBR-Z in area 1 - the prefix ABR-X summarizes
                                  // into the backbone so BR-Y sees an inter-area route.
const Z_STUB_NET: u32 = 0x0a09_0900;
const Z_STUB_MASK: u32 = 0xffff_ff00;

/// The [`router_lsa`] form carrying the section A.4.2 E bit (ASBR) -
/// the shape a redistributing router's own Router-LSA has.
fn asbr_router_lsa(rid: u32, links: Vec<(u32, u32, u8, u16)>) -> Lsa {
    let mut lsa = router_lsa(rid, links);
    lsa.body[0] = lr_ospf::origination::RouterLsaFlags::E_BIT;
    lsa.finalize();
    lsa
}

/// Router-LSA test constructor: `(link_id, link_data, link_type, metric)`.
/// The returned instance is finalized - a wire-faithful peer LSA,
/// which the RFC 2328 section 13(1) receive gate requires.
fn router_lsa(rid: u32, links: Vec<(u32, u32, u8, u16)>) -> Lsa {
    let mut body = Vec::new();
    body.extend_from_slice(&0u16.to_be_bytes()); // flags
    body.extend_from_slice(&(links.len() as u16).to_be_bytes());
    for (lid, ldata, ltype, metric) in links {
        body.extend_from_slice(&lid.to_be_bytes());
        body.extend_from_slice(&ldata.to_be_bytes());
        body.push(ltype);
        body.push(0); // tos
        body.extend_from_slice(&metric.to_be_bytes());
    }
    let mut lsa = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::RouterLsa as u16,
            link_state_id: rid,
            advertising_router: rid,
            ls_sequence_number: 0x8000_0001,
            ls_checksum: 0,
            length: 0,
        },
        body,
    };
    lsa.finalize();
    lsa
}

/// Encode one LS-Update carrying `lsas` as if sent by `sender` in `area`.
fn lsu(sender: u32, area: u32, lsas: Vec<Lsa>) -> Vec<u8> {
    let packet = OspfPacket {
        header: OspfHeader {
            version: 2,
            kind: OspfPacketType::LinkStateUpdate as u8,
            length: 0,
            router_id: sender,
            area_id: area,
            checksum: 0,
            au_type_or_instance: 0,
            auth_data: 0,
        },
        body: OspfBody::LsUpdate(LsUpdateBody {
            lsa_count: lsas.len() as u32,
            lsas,
        }),
    };
    let mut bytes = lr_ospf::codec::OspfCodec::v2()
        .encode_vec(&packet)
        .expect("encode LS-Update");
    // The codec zeroes the packet checksum; the router validates it on
    // receive (RFC 2328 section 8.2), so finalize before feeding.
    assert!(lr_ospf::origination::finalize_v2_packet(&mut bytes));
    bytes
}

/// The three-router topology with LSDBs primed to convergence before any
/// external is redistributed.
struct Topology {
    abr: DefaultRouter,
    abr_bb: SessionHandle,
    abr_a1: SessionHandle,
    br_y: DefaultRouter,
    y_bb: SessionHandle,
    asbr: DefaultRouter,
    z_a1: SessionHandle,
}

impl Topology {
    fn new() -> Self {
        let mut abr = DefaultRouter::new();
        let abr_bb = abr
            .add_session(SessionConfig::ospfv2(RouterId::from_u32(X), 0))
            .unwrap();
        let abr_a1 = abr
            .add_session(SessionConfig::ospfv2(RouterId::from_u32(X), 1))
            .unwrap();
        let mut br_y = DefaultRouter::new();
        let y_bb = br_y
            .add_session(SessionConfig::ospfv2(RouterId::from_u32(Y), 0))
            .unwrap();
        let mut asbr = DefaultRouter::new();
        let z_a1 = asbr
            .add_session(SessionConfig::ospfv2(RouterId::from_u32(Z), 1))
            .unwrap();

        // Self-origination of router-LSAs (the poll-driven model leaves
        // origination to the embedder), then cross-feeding so every LSDB
        // sees every LSA of its area.
        let x_bb = router_lsa(X, vec![(Y, X_BB_IF, P2P, 3)]);
        let x_a1 = router_lsa(X, vec![(Z, X_A1_IF, P2P, 5)]);
        let y_lsa = router_lsa(
            Y,
            vec![(X, Y_BB_IF, P2P, 3), (0x0a1e_1e00, 0xffff_ff00, STUB, 2)],
        );
        // ASBR-Z's Router-LSA carries the section A.4.2 E bit: the
        // external-eligibility gate keys on it (a redistributing router
        // that does not claim ASBR status has its type-5s dropped by
        // every conformant receiver).
        let z_lsa = asbr_router_lsa(
            Z,
            vec![(X, Z_A1_IF, P2P, 5), (Z_STUB_NET, Z_STUB_MASK, STUB, 10)],
        );

        br_y.feed_input(y_bb, &lsu(Y, 0, vec![y_lsa.clone()]))
            .unwrap();
        abr.feed_input(abr_bb, &lsu(X, 0, vec![x_bb.clone()]))
            .unwrap();
        abr.feed_input(abr_a1, &lsu(X, 1, vec![x_a1.clone()]))
            .unwrap();
        asbr.feed_input(z_a1, &lsu(Z, 1, vec![z_lsa.clone()]))
            .unwrap();
        // Cross-feed: X<->Y in area 0, X<->Z in area 1.
        br_y.feed_input(y_bb, &lsu(X, 0, vec![x_bb.clone()]))
            .unwrap();
        abr.feed_input(abr_bb, &lsu(Y, 0, vec![y_lsa.clone()]))
            .unwrap();
        asbr.feed_input(z_a1, &lsu(X, 1, vec![x_a1.clone()]))
            .unwrap();
        abr.feed_input(abr_a1, &lsu(Z, 1, vec![z_lsa.clone()]))
            .unwrap();

        let mut t = Self {
            abr,
            abr_bb,
            abr_a1,
            br_y,
            y_bb,
            asbr,
            z_a1,
        };
        t.pump();
        t
    }

    /// Advance every router's clock past the MinLSArrival window
    /// (RFC 2328 section 13 step (5)(a)): a re-fed more-recent
    /// instance - a flush, a re-origination - installs instead of
    /// being throttled, the spacing a real originator's own
    /// MinLSInterval gives the same instance.
    fn advance_past_min_ls_arrival(&mut self) {
        for r in [&mut self.abr, &mut self.br_y, &mut self.asbr] {
            r.tick(Instant(2 * MIN_LS_ARRIVAL_MS));
        }
    }

    /// Pump every wired link to quiescence (bounded).
    fn pump(&mut self) {
        for _ in 0..16 {
            let x_to_y = self.abr.drain_output(self.abr_bb);
            let y_to_x = self.br_y.drain_output(self.y_bb);
            let x_to_z = self.abr.drain_output(self.abr_a1);
            let z_to_x = self.asbr.drain_output(self.z_a1);
            let quiet =
                x_to_y.is_empty() && y_to_x.is_empty() && x_to_z.is_empty() && z_to_x.is_empty();
            if !x_to_y.is_empty() {
                self.br_y.feed_input(self.y_bb, &x_to_y).unwrap();
            }
            if !y_to_x.is_empty() {
                self.abr.feed_input(self.abr_bb, &y_to_x).unwrap();
            }
            if !x_to_z.is_empty() {
                self.asbr.feed_input(self.z_a1, &x_to_z).unwrap();
            }
            if !z_to_x.is_empty() {
                self.abr.feed_input(self.abr_a1, &z_to_x).unwrap();
            }
            if quiet {
                break;
            }
        }
    }
}

fn external_net() -> Prefix {
    Prefix::new_v4([198, 51, 100, 0], 24)
}

#[test]
fn ospf_external_propagates_as_scope_with_type4_asbr_leg() {
    let mut t = Topology::new();

    // ASBR-Z redistributes a type-2 external (metric 40).
    assert!(t.asbr.ospf_redistribute(ExternalDestination::new(
        external_net(),
        40,
        ExternalMetricType::Type2,
    )));
    t.pump();

    // BR-Y resolves the external through: type-5 (re-flooded by the ABR
    // at AS scope) + type-4 summary-ASBR (Z via X at metric 5; Y's cost
    // to X is 3 -> internal cost 8). Type-2 metric is the external one.
    let snap = t.br_y.rib_snapshot();
    let ext = snap
        .iter()
        .find(|rt| rt.key.prefix == external_net())
        .expect("external route reached BR-Y through the ABR");
    assert_eq!(ext.preference.metric, 40, "type-2 metric is external-only");
    assert_eq!(ext.protocol, Protocol::Ospfv2);
    assert_eq!(
        ext.next_hop,
        Some(lr_core::addr::IpAddr::V4([10, 0, 0, 1])),
        "no forwarding address: the next hop is the border router's \
         address on the type-4 leg toward the ASBR (section 16.4 (b))"
    );

    // The ABR itself also routes the external (Z intra-reachable in
    // area 1 at metric 5) - its next hop is the ASBR's own address on
    // the intra-area leg (section 16.4 (a)).
    let snap_x = t.abr.rib_snapshot();
    let ext_x = snap_x
        .iter()
        .find(|rt| rt.key.prefix == external_net())
        .expect("external route on the ABR");
    assert_eq!(ext_x.preference.metric, 40);
    assert_eq!(
        ext_x.next_hop,
        Some(lr_core::addr::IpAddr::V4([10, 1, 1, 2])),
        "the ABR's intra-area leg to the ASBR resolves the ASBR address"
    );

    // RFC 2328 section 16.4 (2): the ASBR ignores its own AS-external-LSA
    // in the route calculation. The redistributed source route (not
    // an OSPF copy) is what stays in the ASBR's RIB.
    let snap_z = t.asbr.rib_snapshot();
    assert!(
        !snap_z.iter().any(|rt| rt.key.prefix == external_net()),
        "the ASBR must not re-install its own external as an OSPF route"
    );
}

#[test]
fn ospf_external_type1_sums_internal_and_external_cost() {
    let mut t = Topology::new();
    assert!(t.asbr.ospf_redistribute(ExternalDestination::new(
        external_net(),
        40,
        ExternalMetricType::Type1,
    )));
    t.pump();

    // Type-1 at BR-Y: cost to ASBR (3 to X + 5 via type-4) + 40 = 48.
    let snap = t.br_y.rib_snapshot();
    let ext = snap
        .iter()
        .find(|rt| rt.key.prefix == external_net())
        .expect("type-1 external reached BR-Y");
    assert_eq!(ext.preference.metric, 48);
}

#[test]
fn ospf_external_forwarding_address_sets_next_hop() {
    let mut t = Topology::new();

    // Forwarding address inside BR-Y's intra-area stub 10.30.30.0/24 -
    // reachable at every computing router, so the external is usable and
    // the next hop becomes the forwarding address (section 16.4 (c)).
    let mut dest = ExternalDestination::new(external_net(), 40, ExternalMetricType::Type2);
    dest.forwarding_addr = 0x0a1e_1e01; // 10.30.30.1
    assert!(t.asbr.ospf_redistribute(dest));
    t.pump();

    let snap = t.br_y.rib_snapshot();
    let ext = snap
        .iter()
        .find(|rt| rt.key.prefix == external_net())
        .expect("external with reachable forwarding address");
    assert_eq!(
        ext.next_hop,
        Some(lr_core::addr::IpAddr::V4([10, 30, 30, 1])),
        "forwarding address is the next hop"
    );
}

#[test]
fn ospf_unredistribute_flushes_across_the_as() {
    let mut t = Topology::new();
    assert!(t.asbr.ospf_redistribute(ExternalDestination::new(
        external_net(),
        40,
        ExternalMetricType::Type2,
    )));
    t.pump();
    assert!(t
        .br_y
        .rib_snapshot()
        .iter()
        .any(|rt| rt.key.prefix == external_net()));

    // Withdraw: the ASBR MaxAge-flushes its type-5; the flush must
    // propagate through the ABR to BR-Y and the route must leave every
    // Loc-RIB. The flush is a more-recent instance of the type-5 the
    // first pump installed, so the clocks advance past MinLSArrival
    // first (RFC 2328 section 13 step (5)(a)).
    t.advance_past_min_ls_arrival();
    assert!(t.asbr.ospf_unredistribute(external_net()));
    t.pump();

    for (name, snap) in [
        ("BR-Y", t.br_y.rib_snapshot()),
        ("ABR-X", t.abr.rib_snapshot()),
        ("ASBR-Z", t.asbr.rib_snapshot()),
    ] {
        assert!(
            !snap.iter().any(|rt| rt.key.prefix == external_net()),
            "{name} still holds the flushed external"
        );
    }
}

#[test]
fn ospf_external_type1_preferred_over_type2() {
    let mut t = Topology::new();
    // Type-2 with a tiny metric from the ASBR...
    assert!(t.asbr.ospf_redistribute(ExternalDestination::new(
        external_net(),
        1,
        ExternalMetricType::Type2,
    )));
    // ...must lose to a type-1 from the same prefix advertised by the
    // ABR itself (section 16.4 (6)). ABR-X is an ASBR of its own now.
    assert!(t.abr.ospf_redistribute(ExternalDestination::new(
        external_net(),
        60,
        ExternalMetricType::Type1,
    )));
    // The ASBR flip re-originates X's Router-LSAs with the section
    // A.4.2 E bit (the daemon's own path re-originate does the same) -
    // without the bit, BR-Y's external computation drops X's type-5.
    let mut x_bb_asbr = asbr_router_lsa(X, vec![(Y, X_BB_IF, P2P, 3)]);
    let mut x_a1_asbr = asbr_router_lsa(X, vec![(Z, X_A1_IF, P2P, 5)]);
    // A re-origination advances the sequence space (RFC 2328 section
    // 13.1): the same sequence with a different body would leave the
    // install to the checksum tie-break.
    x_bb_asbr.header.ls_sequence_number = 0x8000_0002;
    x_a1_asbr.header.ls_sequence_number = 0x8000_0002;
    x_bb_asbr.finalize();
    x_a1_asbr.finalize();
    // The re-originated instances are more recent than the copies the
    // setup installed moments ago, so the clocks advance past
    // MinLSArrival first (RFC 2328 section 13 step (5)(a) discards one
    // of those inside the window); a real router's own re-origination
    // is MinLSInterval-spaced the same way.
    t.advance_past_min_ls_arrival();
    t.br_y
        .feed_input(t.y_bb, &lsu(X, 0, vec![x_bb_asbr.clone()]))
        .unwrap();
    t.asbr
        .feed_input(t.z_a1, &lsu(X, 1, vec![x_a1_asbr.clone()]))
        .unwrap();
    t.pump();

    // At BR-Y both type-5s are present; the type-1 wins despite its
    // larger metric: 3 (to X) + 60 = 63 < type-2's 1.
    let snap = t.br_y.rib_snapshot();
    let ext = snap
        .iter()
        .find(|rt| rt.key.prefix == external_net())
        .expect("external route present");
    assert_eq!(ext.preference.metric, 63, "type-1 must beat type-2");
}

#[test]
fn ospf_inter_area_route_carries_the_border_router_next_hop() {
    let t = Topology::new();

    // Z's stub behind the ABR: BR-Y reaches it through ABR-X's type-3
    // summary (section 16.2) - the route's next hop must be the border
    // router's address, not None. A `None` next hop never installs
    // into the kernel FIB, which turns every inter-area prefix into a
    // silent blackhole.
    let snap = t.br_y.rib_snapshot();
    let route = snap
        .iter()
        .find(|rt| rt.key.prefix == Prefix::new_v4([10, 9, 9, 0], 24))
        .expect("inter-area route reached BR-Y through the summary");
    assert_eq!(route.protocol, Protocol::Ospfv2);
    assert_eq!(
        route.preference.metric, 18,
        "3 (Y to X) + 15 (summary: 5 to Z + 10 to the stub)"
    );
    assert_eq!(
        route.next_hop,
        Some(lr_core::addr::IpAddr::V4([10, 0, 0, 1])),
        "the inter-area route forwards through the border router (section 16.2)"
    );
}
