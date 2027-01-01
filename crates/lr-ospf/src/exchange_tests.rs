//! Unit tests for the DBD/LSR exchange driver (RFC 2328 sections 10.3-10.8).
//!
//! The scenarios drive two `DbExchange` instances against each other
//! through a scripted packet pump - the same conversation BIRD runs,
//! with both role assignments exercised.

use super::*;
use crate::abr::INITIAL_SEQUENCE_NUMBER;
use crate::lsa::v3::{
    originate_v3_router_lsa, V3RouterLink, LINK_TYPE_POINTTOPOINT, LS_TYPE_ROUTER,
};
use crate::lsdb::{Lsdb, MIN_LS_ARRIVAL_MS};
use crate::neighbor::{NeighborState, OspfNeighbor};
use crate::origination::{originate_router_lsa, RouterLsaFlags, RouterLsaLink};
use crate::packet::OSPF_V3_OPTIONS_DEFAULT;

const US: u32 = 0x0a00_0001; // 10.0.0.1
const THEM: u32 = 0x0a00_0002; // 10.0.0.2 (higher - master by section 10.3)
const AREA: u32 = 0;
const MTU: u16 = 1500;
const NOW: u64 = 1_000;

fn neighbor(rid: u32) -> OspfNeighbor {
    OspfNeighbor::new(lr_core::addr::RouterId::from_u32(rid))
}

/// A neighbor already at ExStart - the state the runtime has reached via Hellos
/// when the DBD exchange begins (section 9.5.4 -> section 10.2 AdjOk).
fn neighbor_at_exstart(rid: u32) -> OspfNeighbor {
    let mut n = neighbor(rid);
    let hello = NeighborEvent::HelloSeen {
        dr: 0,
        bdr: 0,
        priority: 1,
    };
    n.step(hello.clone()); // Down -> Init
    n.step(hello); // Init -> 2-Way (we are listed)
    n.step(NeighborEvent::AdjOk { proceed: true }); // 2-Way -> ExStart
    assert_eq!(n.state, NeighborState::ExStart);
    n
}

fn exchange(rid: u32, lsdb: &Lsdb) -> DbExchange {
    let _ = lsdb;
    DbExchange::new(rid, AREA, MTU)
}

fn lsdb_with(router_id: u32, links: &[RouterLsaLink]) -> Lsdb {
    let mut lsdb = Lsdb::new();
    if let Some(lsa) = originate_router_lsa(router_id, RouterLsaFlags::default(), links, None) {
        lsdb.install(lsa, 0);
    }
    lsdb
}

#[test]
fn slave_negotiation_and_full_exchange_with_master() {
    // Two routers: THEM (higher id, master) with a Router-LSA, US
    // (slave) with a different Router-LSA. The scripted conversation:
    //   1. both send initial DBDs
    //   2. US (slave) adopts THEM's seq, answers with its headers
    //   3. THEM (master) bumps seq, sends its headers
    //   4. US echoes; both M=0 -> Loading
    //   5. US requests THEM's LSA (LSR); THEM answers LSU; US acks
    //   6. US reaches Full; THEM's queue (our LSA) is served back
    let our_lsdb = lsdb_with(
        US,
        &[RouterLsaLink::Stub {
            network: 0x0a0a_0a00,
            mask: 0xffff_ff00,
            metric: 10,
        }],
    );
    let their_lsdb = lsdb_with(
        THEM,
        &[RouterLsaLink::Stub {
            network: 0x0a0b_0b00,
            mask: 0xffff_ff00,
            metric: 20,
        }],
    );

    let mut us = exchange(US, &our_lsdb);
    let mut us_nbr = neighbor_at_exstart(US);
    let mut them = exchange(THEM, &their_lsdb);
    let mut them_nbr = neighbor_at_exstart(THEM);

    // 1. Initial DBDs cross.
    let us_init = us.initial_db_desc(US + 1, NOW);
    let them_init = them.initial_db_desc(THEM + 1, NOW);
    assert_eq!(
        body_db_desc(&us_init).flags,
        DD_I | DD_M | DD_MS,
        "initial DBD carries I|M|MS"
    );

    // 2. US receives THEM's initial -> slave, answers with headers.
    let step_us = us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);
    assert_eq!(step_us.outbound.len(), 1, "slave answers immediately");

    let answer = &step_us.outbound[0];
    let answer_dd = body_db_desc(answer);
    assert_eq!(answer_dd.flags & DD_MS, 0, "slave clears MS");
    assert_eq!(answer_dd.flags & DD_I, 0, "slave clears I");
    assert_eq!(
        answer_dd.dd_seq,
        body_db_desc(&them_init).dd_seq,
        "slave echoes master seq"
    );
    assert_eq!(
        answer_dd.lsa_headers.len(),
        1,
        "slave's first page carries its LSA header"
    );
    assert_eq!(us.phase(), Phase::Exchange);
    assert_eq!(us_nbr.state, NeighborState::Exchange);

    // 3. THEM receives US's initial (lower id) - ignored - then US's
    //    answer: master is negotiated, sends its own headers, seq+1.
    let step_noise = them.on_db_desc(body_db_desc(&us_init), US, &their_lsdb, &mut them_nbr, NOW);
    assert!(
        step_noise.outbound.is_empty(),
        "master ignores the slave's initial"
    );
    let step_them = them.on_db_desc(answer_dd, US, &their_lsdb, &mut them_nbr, NOW);
    assert_eq!(step_them.outbound.len(), 1);
    let master_dd = body_db_desc(&step_them.outbound[0]);
    assert_eq!(master_dd.flags & DD_MS, DD_MS, "master keeps MS");
    assert_eq!(
        master_dd.dd_seq,
        body_db_desc(&them_init).dd_seq + 1,
        "master bumps seq"
    );
    assert_eq!(master_dd.lsa_headers.len(), 1);
    assert_eq!(them.phase(), Phase::Exchange);
    assert_eq!(them_nbr.state, NeighborState::Exchange);

    // 4. US processes the master's page: queues THEIR LSA (missing),
    //    answers M=0 (no more of ours) and - the exchange now being
    //    complete on both sides - emits its LS-Request in the same step.
    let step_us = us.on_db_desc(master_dd, THEM, &our_lsdb, &mut us_nbr, NOW + 10);
    let slave_final = step_us
        .outbound
        .iter()
        .map(body_db_desc)
        .find(|d| d.flags & DD_MS == 0)
        .expect("slave echo DBD");
    assert_eq!(slave_final.flags & DD_M, 0, "slave done after one page");
    assert_eq!(
        slave_final.dd_seq, master_dd.dd_seq,
        "slave echoes the new seq"
    );
    assert_eq!(us.pending_requests(), 1, "their LSA is queued for Loading");
    assert_eq!(master_dd.flags & DD_M, 0, "master had exactly one page");
    assert_eq!(us.phase(), Phase::Loading, "slave enters Loading");
    assert_eq!(us_nbr.state, NeighborState::Loading);
    let us_lsr = step_us
        .outbound
        .iter()
        .find(|p| p.header.kind == OspfPacketType::LinkStateRequest as u8)
        .expect("slave emits its LSR at exchange completion");

    // 5. THEM receives the slave's final echo (M=0, same seq) -> both
    //    done -> THEM enters Loading and requests OUR LSA.
    let step_them = them.on_db_desc(slave_final, US, &their_lsdb, &mut them_nbr, NOW + 20);
    assert_eq!(them.phase(), Phase::Loading);
    assert_eq!(them_nbr.state, NeighborState::Loading);
    assert_eq!(step_them.outbound.len(), 1, "the LSR for our LSA");
    assert_eq!(
        step_them.outbound[0].header.kind,
        OspfPacketType::LinkStateRequest as u8
    );
    assert_eq!(them.pending_requests(), 1);

    // 6. THEM's own LSR (requesting OUR LSA) and OUR LSR (requesting
    //    THEIR LSA) cross; each side answers the other's request from
    //    its own LSDB.
    let them_lsreq = step_them.outbound[0].clone();
    assert_eq!(
        them_lsreq.header.kind,
        OspfPacketType::LinkStateRequest as u8
    );
    // THEM answers OUR lsr with its Router-LSA.
    let them_answer = them.on_ls_request(
        body_ls_request(us_lsr),
        &their_lsdb,
        &mut them_nbr,
        NOW + 30,
    );
    assert_eq!(them_answer.outbound.len(), 1);
    assert_eq!(
        them_answer.outbound[0].header.kind,
        OspfPacketType::LinkStateUpdate as u8
    );
    // US answers THEIR lsr with its Router-LSA.
    let us_answer = us.on_ls_request(
        body_ls_request(&them_lsreq),
        &our_lsdb,
        &mut us_nbr,
        NOW + 30,
    );
    assert_eq!(us_answer.outbound.len(), 1);
    assert_eq!(
        us_answer.outbound[0].header.kind,
        OspfPacketType::LinkStateUpdate as u8
    );

    // 7. US receives THEM's LS-Update: installs, acks, goes Full.
    let step_us = us.on_ls_update(
        body_ls_update(&them_answer.outbound[0]),
        &our_lsdb,
        &mut us_nbr,
        NOW + 40,
    );
    assert_eq!(step_us.lsas.len(), 1);
    assert!(step_us
        .outbound
        .iter()
        .any(|p| p.header.kind == OspfPacketType::LinkStateAck as u8));
    assert_eq!(us.phase(), Phase::Full);
    assert_eq!(us_nbr.state, NeighborState::Full);
    assert!(step_us.newly_full);

    // 8. THEM receives OUR LS-Update: installs, acks, goes Full.
    let step_them = them.on_ls_update(
        body_ls_update(&us_answer.outbound[0]),
        &their_lsdb,
        &mut them_nbr,
        NOW + 40,
    );
    assert_eq!(them.phase(), Phase::Full);
    assert_eq!(them_nbr.state, NeighborState::Full);
    assert!(step_them.newly_full);
}

/// RFC 2328 section 13.3 step 1(d): an LSA the driver transmits as a
/// reliable flood - the Exchange-phase answer to a Database
/// Description page that lists an older instance - is reported in
/// `ExchangeStep::flooded` so the caller records it on the
/// neighbor's Link state retransmission list. The LS-Request reply
/// path (section 10.7) must NOT report floods: "These LSAs should NOT be
/// placed on the Link state retransmission list".
#[test]
fn exchange_newer_lsa_answer_is_reported_as_a_flood() {
    // X is a third router; OUR database holds its newer instance
    // (seq 0x80000002), the peer's page lists the older one (seq
    // 0x80000001).
    let x = 0x0a00_0003;
    let mut our_lsdb = Lsdb::new();
    let ours_x = originate_router_lsa(
        x,
        RouterLsaFlags::default(),
        &[RouterLsaLink::Stub {
            network: 0x0c0c_0c00,
            mask: 0xffff_ff00,
            metric: 1,
        }],
        // prev_seq 0x8000_0001 - the instance originates at 0x8000_0002,
        // one newer than the peer's.
        Some(0x8000_0001),
    )
    .unwrap();
    our_lsdb.install(ours_x.clone(), 0);
    let mut their_lsdb = Lsdb::new();
    their_lsdb.install(
        originate_router_lsa(
            x,
            RouterLsaFlags::default(),
            &[RouterLsaLink::Stub {
                network: 0x0c0c_0c00,
                mask: 0xffff_ff00,
                metric: 1,
            }],
            None, // first instance - 0x8000_0001, one older than ours
        )
        .unwrap(),
        0,
    );

    let mut us = exchange(US, &our_lsdb);
    let mut us_nbr = neighbor_at_exstart(US);
    let mut them = exchange(THEM, &their_lsdb);
    let mut them_nbr = neighbor_at_exstart(THEM);

    // Negotiation: THEM (higher id) is master, US the slave.
    let them_init = them.initial_db_desc(THEM + 1, NOW);
    let step_us = us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);
    assert!(step_us.flooded.is_empty(), "negotiation floods nothing");
    let answer = body_db_desc(&step_us.outbound[0]).clone();
    let step_them = them.on_db_desc(&answer, US, &their_lsdb, &mut them_nbr, NOW);
    assert!(
        step_them.flooded.is_empty(),
        "the equal-instance page floods nothing"
    );

    // THEM's master page lists X at the older sequence - our answer
    // carries our newer instance as a reliable flood.
    let master_dd = body_db_desc(&step_them.outbound[0]).clone();
    let step_us = us.on_db_desc(&master_dd, THEM, &our_lsdb, &mut us_nbr, NOW + 10);
    assert_eq!(
        step_us.flooded.len(),
        1,
        "the newer-instance answer is one reported flood"
    );
    assert_eq!(step_us.flooded[0].header.ls_sequence_number, 0x8000_0002);
    assert_eq!(step_us.flooded[0].key(), ours_x.key());
    assert_eq!(
        step_us.flooded[0].header, ours_x.header,
        "the flood is exactly our database instance"
    );
    // The matching LS-Update is on the wire in the same step.
    let lsu = step_us
        .outbound
        .iter()
        .find(|p| p.header.kind == OspfPacketType::LinkStateUpdate as u8)
        .expect("the flood's LS-Update packet");
    assert_eq!(body_ls_update(lsu).len(), 1);

    // The LS-Request reply path must NOT report floods (section 10.7). THEMs
    // request our newer X; the answer carries the same instance but
    // no retransmission-list obligation.
    let request = LsRequestBody {
        entries: vec![LsRequestEntry {
            ls_type: 1,
            ls_id: x,
            adv_router: x,
        }],
    };
    let us_answer = us.on_ls_request(&request, &our_lsdb, &mut us_nbr, NOW + 20);
    assert_eq!(us_answer.outbound.len(), 1, "the reply LS-Update");
    assert!(
        us_answer.flooded.is_empty(),
        "an LS-Request reply never joins the retransmission list (section 10.7)"
    );
}

#[test]
fn master_role_when_peer_router_id_is_lower() {
    // Mirror of the main scenario from THEM's perspective: feed US's
    // initial into THEM after THEM sent its own - but here we test the
    // router whose id is HIGHER and receives a slave's initial first.
    let our_lsdb = lsdb_with(THEM, &[]);
    let their_lsdb = lsdb_with(US, &[]);
    let mut us = exchange(THEM, &our_lsdb); // "us" = higher id
    let mut us_nbr = neighbor(THEM);
    let mut them = exchange(US, &their_lsdb); // "them" = lower id
    let mut them_nbr = neighbor(US);

    let us_init = us.initial_db_desc(7, NOW);
    let them_init = them.initial_db_desc(9, NOW);

    // The lower-id router receives the higher-id router's initial and
    // becomes slave.
    let step = them.on_db_desc(
        body_db_desc(&us_init),
        THEM,
        &their_lsdb,
        &mut them_nbr,
        NOW,
    );
    let slave_answer = body_db_desc(&step.outbound[0]);
    assert_eq!(slave_answer.dd_seq, 7, "slave adopts master's seq");

    // The higher-id router ignores the slave's initial...
    let step = us.on_db_desc(body_db_desc(&them_init), US, &our_lsdb, &mut us_nbr, NOW);
    assert!(step.outbound.is_empty());
    // ...and negotiates on the echo.
    let step = us.on_db_desc(slave_answer, US, &our_lsdb, &mut us_nbr, NOW + 5);
    assert_eq!(us.phase(), Phase::Exchange);
    assert!(us.is_master());
    let master_dd = body_db_desc(&step.outbound[0]);
    assert_eq!(master_dd.dd_seq, 8, "master sequence advanced");
    assert_eq!(master_dd.flags & DD_MS, DD_MS);
}

#[test]
fn sequence_mismatch_restarts_negotiation() {
    let our_lsdb = lsdb_with(US, &[]);
    let their_lsdb = lsdb_with(THEM, &[]);
    let mut us = exchange(US, &their_lsdb);
    let mut us_nbr = neighbor_at_exstart(US);
    let mut them = exchange(THEM, &our_lsdb);

    // Negotiate to Exchange (slave).
    let them_init = them.initial_db_desc(5, NOW);
    let step = us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);
    assert_eq!(us.phase(), Phase::Exchange);

    // A master DBD with a WRONG sequence -> mismatch -> ExStart + a
    // fresh initial DBD.
    let mut bad = body_db_desc(&step.outbound[0]).clone();
    bad.dd_seq = 99;
    let step = us.on_db_desc(&bad, THEM, &our_lsdb, &mut us_nbr, NOW + 10);
    assert_eq!(us.phase(), Phase::ExStart);
    assert_eq!(us_nbr.state, NeighborState::ExStart);
    assert_eq!(step.outbound.len(), 1);
    assert_eq!(body_db_desc(&step.outbound[0]).flags, DD_I | DD_M | DD_MS);
}

#[test]
fn duplicate_master_db_desc_makes_slave_repeat_answer() {
    let our_lsdb = lsdb_with(US, &[]);
    let their_lsdb = lsdb_with(THEM, &[]);
    let mut us = exchange(US, &their_lsdb);
    let mut us_nbr = neighbor_at_exstart(US);
    let mut them = exchange(THEM, &our_lsdb);

    let them_init = them.initial_db_desc(5, NOW);
    let step = us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);
    let first = body_db_desc(&step.outbound[0]);
    // The master re-delivers the same initial (duplicate): the slave
    // repeats its answer (section 10.6 duplicate handling).
    let step = us.on_db_desc(
        body_db_desc(&them_init),
        THEM,
        &our_lsdb,
        &mut us_nbr,
        NOW + 10,
    );
    let _ = first;
    // THEM's initial re-delivered after negotiation is a duplicate by
    // I/M/MS bits + Options + sequence -> the slave repeats its answer,
    // and the repeated packet is the *echo* (no I bit, the master's
    // sequence) - not a fresh initial from a mismatch restart.
    assert_eq!(
        step.outbound.len(),
        1,
        "slave repeats its answer on duplicates"
    );
    let repeat = body_db_desc(&step.outbound[0]);
    assert_eq!(
        repeat.flags & DD_I,
        0,
        "the repeat is the echo, not an initial"
    );
    assert_eq!(repeat.flags & DD_MS, 0, "the slave keeps MS clear");
    assert_eq!(repeat.dd_seq, body_db_desc(&them_init).dd_seq);
    assert_eq!(us.phase(), Phase::Exchange, "no mismatch restart");
}

#[test]
fn exchange_duplicate_master_page_repeats_the_slave_echo() {
    // RFC 2328 section 10.6/section 10.8: the master retransmits its DBD page
    // when the slave's echo never arrives. The slave must recognize the
    // duplicate - same I/M/MS bits, Options and DD sequence as the last DBD
    // *received* - and repeat its own last DBD. Treating the duplicate as
    // a sequence mismatch (`seq + 1` expected, `seq` delivered) would
    // tear the adjacency back to ExStart on a single lost echo.
    let our_lsdb = lsdb_with(US, &[]);
    let their_lsdb = lsdb_with(THEM, &[]);
    let mut us = exchange(US, &their_lsdb);
    let mut us_nbr = neighbor_at_exstart(US);
    let mut them = exchange(THEM, &our_lsdb);

    // Negotiate: THEM (higher id) is the master, US answers at seq 5.
    let them_init = them.initial_db_desc(5, NOW);
    let step = us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);
    assert_eq!(step.outbound.len(), 1, "the slave answers the initial");
    assert_eq!(us.phase(), Phase::Exchange);

    // The master's first data page: M=1, one header, seq 6.
    let master_page = DbDescBody {
        mtu: MTU,
        options: body_db_desc(&them_init).options,
        flags: DD_MS | DD_M,
        dd_seq: 6,
        lsa_headers: vec![LsaHeader {
            ls_age: 1,
            options: 0x02,
            ls_type: 1,
            link_state_id: 0x0b00_0001,
            advertising_router: THEM,
            ls_sequence_number: 0x8000_0001,
            ls_checksum: 0,
            length: 36,
        }],
    };
    let step = us.on_db_desc(&master_page, THEM, &our_lsdb, &mut us_nbr, NOW + 10);
    assert_eq!(us.phase(), Phase::Exchange);
    let echo = body_db_desc(&step.outbound[0]).clone();
    assert_eq!(echo.dd_seq, 6, "the echo carries the master's seq");
    assert_eq!(echo.flags & DD_MS, 0);

    // The echo is lost on the master's side; the master repeats the
    // page verbatim. The duplicate must repeat the echo, not restart.
    let step = us.on_db_desc(&master_page, THEM, &our_lsdb, &mut us_nbr, NOW + 20);
    assert_eq!(
        us.phase(),
        Phase::Exchange,
        "a duplicate page must not restart the adjacency"
    );
    assert_eq!(us_nbr.state, NeighborState::Exchange);
    assert_eq!(step.outbound.len(), 1, "the slave repeats its echo");
    let repeat = body_db_desc(&step.outbound[0]);
    assert_eq!(repeat.flags, echo.flags);
    assert_eq!(repeat.dd_seq, echo.dd_seq);
    assert_eq!(
        repeat.lsa_headers.len(),
        echo.lsa_headers.len(),
        "the repeated page carries the same headers"
    );
    // The duplicate must not re-queue the page's LSA.
    assert_eq!(
        us.pending_requests(),
        1,
        "the header was queued exactly once"
    );
}

#[test]
fn exchange_duplicate_slave_echo_is_discarded_by_the_master() {
    // RFC 2328 section 10.6: in Exchange the master discards duplicate DBDs.
    // The slave's RxmtInterval poll repeats its pending echo while the
    // master's next page is in flight; the repeat arrives after the
    // master already advanced the sequence. Treating that as a `seq`
    // mismatch would restart from ExStart.
    let mtu = (DD_OVERHEAD_V2 + LSA_HEADER_LEN + 4) as u16;
    let mut them_lsdb = Lsdb::new();
    for i in 0..2u32 {
        let lsa = originate_router_lsa(
            THEM + i,
            RouterLsaFlags::default(),
            &[RouterLsaLink::Stub {
                network: i,
                mask: 0xffff_ff00,
                metric: 1,
            }],
            None,
        )
        .unwrap();
        them_lsdb.install(lsa, 0);
    }
    let our_lsdb = lsdb_with(US, &[]);
    let mut us = DbExchange::new(US, AREA, mtu);
    let mut us_nbr = neighbor_at_exstart(US);
    let mut them = DbExchange::new(THEM, AREA, mtu);
    let mut them_nbr = neighbor_at_exstart(THEM);

    // Negotiate: US (lower id) is the slave and answers at seq 7.
    let them_init = them.initial_db_desc(7, NOW);
    let step = us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);
    let us_answer = body_db_desc(&step.outbound[0]).clone();
    assert_eq!(us_answer.dd_seq, 7);

    // THEM negotiates on the echo and sends its first page (M=1: one
    // more page follows - one header fits per page at this MTU).
    let step = them.on_db_desc(&us_answer, US, &them_lsdb, &mut them_nbr, NOW);
    assert_eq!(them.phase(), Phase::Exchange);
    let master_page1 = body_db_desc(&step.outbound[0]).clone();
    assert_eq!(master_page1.dd_seq, 8);
    assert_eq!(
        master_page1.flags & DD_M,
        DD_M,
        "the master has a second page"
    );

    // US echoes page 1.
    let step = us.on_db_desc(&master_page1, THEM, &our_lsdb, &mut us_nbr, NOW + 10);
    let slave_echo = body_db_desc(&step.outbound[0]).clone();
    assert_eq!(slave_echo.dd_seq, 8);

    // THEM accepts the echo, sends its final page.
    let step = them.on_db_desc(&slave_echo, US, &them_lsdb, &mut them_nbr, NOW + 20);
    let master_page2 = body_db_desc(&step.outbound[0]).clone();
    assert_eq!(master_page2.dd_seq, 9);
    assert_eq!(master_page2.flags & DD_M, 0, "the master's last page");

    // The slave's poll repeats the echo of page 1 - a duplicate at
    // the master, which has already advanced to seq 9.
    let step = them.on_db_desc(&slave_echo, US, &them_lsdb, &mut them_nbr, NOW + 30);
    assert_eq!(
        them.phase(),
        Phase::Exchange,
        "a duplicate echo must not restart the adjacency"
    );
    assert_eq!(them_nbr.state, NeighborState::Exchange);
    assert!(
        step.outbound.is_empty(),
        "the master discards the duplicate silently"
    );

    // The adjacency is still alive: the exchange completes normally.
    let step = us.on_db_desc(&master_page2, THEM, &our_lsdb, &mut us_nbr, NOW + 40);
    let final_echo = body_db_desc(&step.outbound[0]).clone();
    assert_eq!(final_echo.dd_seq, 9);
    let _ = them.on_db_desc(&final_echo, US, &them_lsdb, &mut them_nbr, NOW + 50);
    assert_eq!(
        them.phase(),
        Phase::Loading,
        "the master finished the exchange"
    );
    assert_eq!(
        us.phase(),
        Phase::Loading,
        "the slave finished (both LSAs requested)"
    );
    assert_eq!(us.pending_requests(), 2);
}

#[test]
fn loading_duplicate_master_page_repeats_the_slave_final_echo() {
    // RFC 2328 section 10.6: in Loading/Full the only legal DBD is a
    // duplicate of the last one received. The master's retransmitted
    // final page carries the MS bit; the slave's own last DBD does
    // not. Comparing the incoming packet against the slave's own last
    // *transmission* would make the MS-bit difference turn every master
    // retransmission into a SeqNumberMismatch.
    let our_lsdb = lsdb_with(
        US,
        &[RouterLsaLink::Stub {
            network: 0x0a0a_0a00,
            mask: 0xffff_ff00,
            metric: 10,
        }],
    );
    let their_lsdb = lsdb_with(
        THEM,
        &[RouterLsaLink::Stub {
            network: 0x0a0b_0b00,
            mask: 0xffff_ff00,
            metric: 20,
        }],
    );
    let mut us = exchange(US, &their_lsdb);
    let mut us_nbr = neighbor_at_exstart(US);
    let mut them = exchange(THEM, &our_lsdb);
    let mut them_nbr = neighbor_at_exstart(THEM);

    // Negotiate and run the exchange to the slave's Loading.
    let them_init = them.initial_db_desc(THEM + 1, NOW);
    let step = us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);
    let answer = body_db_desc(&step.outbound[0]).clone();
    let step = them.on_db_desc(&answer, US, &their_lsdb, &mut them_nbr, NOW + 10);
    let master_final = body_db_desc(&step.outbound[0]).clone();
    assert_eq!(master_final.flags & DD_M, 0, "single-page master");
    let step = us.on_db_desc(&master_final, THEM, &our_lsdb, &mut us_nbr, NOW + 20);
    let slave_final = body_db_desc(&step.outbound[0]).clone();
    assert_eq!(us.phase(), Phase::Loading);
    assert_eq!(slave_final.dd_seq, master_final.dd_seq);

    // The slave's final echo is lost; the master repeats its final
    // page (MS bit set). The duplicate must repeat the echo.
    let step = us.on_db_desc(&master_final, THEM, &our_lsdb, &mut us_nbr, NOW + 30);
    assert_eq!(
        us.phase(),
        Phase::Loading,
        "a repeated final page must not restart the adjacency"
    );
    assert_eq!(us_nbr.state, NeighborState::Loading);
    assert_eq!(step.outbound.len(), 1, "the slave repeats its final echo");
    let repeat = body_db_desc(&step.outbound[0]);
    assert_eq!(repeat.dd_seq, slave_final.dd_seq);
    assert_eq!(repeat.flags, slave_final.flags);
}

#[test]
fn loading_master_discards_duplicate_slave_final_echo() {
    // The master's counterpart: the slave repeats its final echo (its
    // poll fired, or the master's LSU/LSR traffic delayed the
    // transition) after the master already reached Loading. The old
    // code compared against the master's own last transmission - the
    // flags could never match, so the adjacency restarted.
    let our_lsdb = lsdb_with(
        US,
        &[RouterLsaLink::Stub {
            network: 0x0a0a_0a00,
            mask: 0xffff_ff00,
            metric: 10,
        }],
    );
    let their_lsdb = lsdb_with(
        THEM,
        &[RouterLsaLink::Stub {
            network: 0x0a0b_0b00,
            mask: 0xffff_ff00,
            metric: 20,
        }],
    );
    let mut us = exchange(US, &their_lsdb);
    let mut us_nbr = neighbor_at_exstart(US);
    let mut them = exchange(THEM, &our_lsdb);
    let mut them_nbr = neighbor_at_exstart(THEM);

    let them_init = them.initial_db_desc(THEM + 1, NOW);
    let step = us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);
    let answer = body_db_desc(&step.outbound[0]).clone();
    let step = them.on_db_desc(&answer, US, &their_lsdb, &mut them_nbr, NOW + 10);
    let master_final = body_db_desc(&step.outbound[0]).clone();
    let step = us.on_db_desc(&master_final, THEM, &our_lsdb, &mut us_nbr, NOW + 20);
    let slave_final = body_db_desc(&step.outbound[0]).clone();
    let _ = them.on_db_desc(&slave_final, US, &their_lsdb, &mut them_nbr, NOW + 30);
    assert_eq!(them.phase(), Phase::Loading);

    // The slave's final echo crosses again - a duplicate at the
    // master in Loading. The master discards it.
    let step = them.on_db_desc(&slave_final, US, &their_lsdb, &mut them_nbr, NOW + 40);
    assert_eq!(
        them.phase(),
        Phase::Loading,
        "a duplicate echo must not restart the adjacency"
    );
    assert_eq!(them_nbr.state, NeighborState::Loading);
    assert!(
        step.outbound.is_empty(),
        "the master discards the duplicate silently"
    );
}

#[test]
fn options_change_mid_exchange_restarts_the_adjacency() {
    // RFC 2328 section 10.6: in Exchange, a packet whose Options field
    // differs from the one previously received from the neighbor is a
    // SeqNumberMismatch (section 10.8: a capability change restarts the
    // exchange).
    let our_lsdb = lsdb_with(US, &[]);
    let their_lsdb = lsdb_with(THEM, &[]);
    let mut us = exchange(US, &their_lsdb);
    let mut us_nbr = neighbor_at_exstart(US);
    let mut them = exchange(THEM, &our_lsdb);

    let them_init = them.initial_db_desc(5, NOW);
    let step = us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);
    assert_eq!(us.phase(), Phase::Exchange);

    // The master's next page advances the sequence correctly but
    // drops the O-bit from its Options.
    let mut changed = body_db_desc(&step.outbound[0]).clone();
    changed.flags = DD_MS | DD_M;
    changed.dd_seq = 6;
    changed.lsa_headers = vec![];
    changed.options = body_db_desc(&them_init).options ^ 0x40; // the v2 O-bit
    let step = us.on_db_desc(&changed, THEM, &our_lsdb, &mut us_nbr, NOW + 10);
    assert_eq!(
        us.phase(),
        Phase::ExStart,
        "an Options change restarts the exchange"
    );
    assert_eq!(us_nbr.state, NeighborState::ExStart);
    assert_eq!(
        step.outbound.len(),
        1,
        "a fresh initial DBD goes out for the new round"
    );
    assert_eq!(body_db_desc(&step.outbound[0]).flags, DD_I | DD_M | DD_MS);
}

#[test]
fn ls_request_for_unknown_lsa_restarts_adjacency() {
    let our_lsdb = lsdb_with(US, &[]);
    let mut us = exchange(US, &our_lsdb);
    let mut us_nbr = neighbor_at_exstart(US);
    // Force into Exchange.
    us.restart(1);
    let _ = us.initial_db_desc(1, NOW);
    let mut them = exchange(THEM, &our_lsdb);
    let them_init = them.initial_db_desc(3, NOW);
    us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);

    let req = LsRequestBody {
        entries: vec![LsRequestEntry {
            ls_type: 1,
            ls_id: 0xdead_beef,
            adv_router: 0x0a00_0042,
        }],
    };
    let step = us.on_ls_request(&req, &our_lsdb, &mut us_nbr, NOW + 10);
    assert_eq!(us.phase(), Phase::ExStart, "bad LSR restarts the exchange");
    assert_eq!(step.outbound.len(), 1, "a fresh initial DBD goes out");
}

#[test]
fn poll_retransmits_pending_master_db_desc() {
    let our_lsdb = lsdb_with(THEM, &[]);
    let their_lsdb = lsdb_with(US, &[]);
    let mut us = exchange(THEM, &our_lsdb);
    let mut us_nbr = neighbor(THEM);
    let mut them = exchange(US, &their_lsdb);
    let mut them_nbr = neighbor(US);

    let us_init = us.initial_db_desc(7, NOW);
    let step = them.on_db_desc(
        body_db_desc(&us_init),
        THEM,
        &their_lsdb,
        &mut them_nbr,
        NOW,
    );
    let answer = body_db_desc(&step.outbound[0]);
    let step = us.on_db_desc(answer, US, &our_lsdb, &mut us_nbr, NOW);
    let master_dd = body_db_desc(&step.outbound[0]);

    // Before RxmtInterval: nothing.
    assert!(us.poll(NOW + 1_000).is_empty());
    // After: the master repeats its pending DBD verbatim.
    let retrans = us.poll(NOW + RXMT_INTERVAL_MS + 1);
    assert_eq!(retrans.len(), 1);
    assert_eq!(body_db_desc(&retrans[0]), master_dd);
}

#[test]
fn with_rxmt_interval_overrides_poll_wait() {
    // RFC 2328 Appendix B `RxmtInterval` is per-neighbor: BIRD exposes
    // it as `rxmtint`, FRR as `retransmit-interval`. The constant
    // `RXMT_INTERVAL_MS` (5 s) is the BIRD/FRR default; a daemon that
    // surfaces a per-interface knob must be able to drive the wait
    // below the default without touching the codec.
    let our_lsdb = lsdb_with(THEM, &[]);
    let their_lsdb = lsdb_with(US, &[]);
    let mut us = DbExchange::with_version(THEM, AREA, MTU, OspfVersion::V2).with_rxmt_interval(500);
    let mut us_nbr = neighbor(THEM);
    let mut them = exchange(US, &their_lsdb);
    let mut them_nbr = neighbor(US);

    assert_eq!(us.rxmt_interval_ms(), 500);

    let us_init = us.initial_db_desc(7, NOW);
    let step = them.on_db_desc(
        body_db_desc(&us_init),
        THEM,
        &their_lsdb,
        &mut them_nbr,
        NOW,
    );
    let answer = body_db_desc(&step.outbound[0]);
    let step = us.on_db_desc(answer, US, &our_lsdb, &mut us_nbr, NOW);
    let master_dd = body_db_desc(&step.outbound[0]);

    // Below the 500 ms override: nothing.
    assert!(us.poll(NOW + 499).is_empty());
    // At 500 ms + 1: the master repeats its pending DBD. (With the
    // default 5 s `RXMT_INTERVAL_MS` this `NOW + 501` would be far
    // below the wait and the poll would return nothing - pinning the
    // override is what makes the test meaningful.)
    let retrans = us.poll(NOW + 501);
    assert_eq!(retrans.len(), 1);
    assert_eq!(body_db_desc(&retrans[0]), master_dd);
}

#[test]
fn with_rxmt_interval_clamps_zero_to_one_ms() {
    // A 0 ms override would otherwise let `saturating_sub(last, now)`
    // be 0 every tick, busy-spinning the poll loop on every pump.
    // The builder clamps to 1 ms so the wait is at least one tick.
    let ex = DbExchange::with_version(US, AREA, MTU, OspfVersion::V2).with_rxmt_interval(0);
    assert_eq!(ex.rxmt_interval_ms(), 1);
}

#[test]
fn poll_retransmits_initial_db_desc_in_exstart() {
    // The broadcast-segment deadlock (interop `ospf_broadcast.sh`
    // hangs): the master's initial DBD is lost - or dropped by a peer
    // whose section 10.4 DR/BDR gate has not opened yet - while the peer
    // later enters ExStart and sends its own initial, which the master
    // ignores by design (section 10.3: only the slave reacts to the master's
    // initial). Without an ExStart retransmission both sides wait
    // forever while Hellos keep the neighbor alive. BIRD's
    // `dbdes_timer_hook` resends in NEIGHBOR_EXSTART; so must `poll`.
    let our_lsdb = lsdb_with(THEM, &[]);
    let their_lsdb = lsdb_with(US, &[]);
    let mut master = exchange(THEM, &our_lsdb);
    let mut master_nbr = neighbor_at_exstart(US);
    let mut slave = exchange(US, &their_lsdb);
    let mut slave_nbr = neighbor_at_exstart(THEM);

    // 1. The master (higher router-id) sends its initial DBD ...
    let master_init = master.initial_db_desc(9, NOW);
    // ... and it is LOST on the wire (never fed to the slave).

    // 2. The slave enters ExStart later and sends its own initial ...
    let slave_init = slave.initial_db_desc(21, NOW + 500);
    // ... which the master correctly ignores (section 10.3: a master waits for
    // the slave's echo, not its initial).
    let step = master.on_db_desc(
        body_db_desc(&slave_init),
        US,
        &our_lsdb,
        &mut master_nbr,
        NOW + 500,
    );
    assert!(step.outbound.is_empty());
    assert_eq!(master.phase(), Phase::ExStart);

    // 3. Before RxmtInterval elapses: nothing repeats.
    assert!(master.poll(NOW + 500).is_empty());
    assert!(slave.poll(NOW + 500).is_empty());

    // 4. After RxmtInterval: the master repeats its initial DBD
    // verbatim.
    let retrans = master.poll(NOW + RXMT_INTERVAL_MS + 501);
    assert_eq!(retrans.len(), 1);
    assert_eq!(body_db_desc(&retrans[0]), body_db_desc(&master_init));

    // 5. The retransmitted initial reaches the slave: negotiation
    // proceeds, and the adjacency converges to Full.
    let step = slave.on_db_desc(
        body_db_desc(&retrans[0]),
        THEM,
        &their_lsdb,
        &mut slave_nbr,
        NOW + RXMT_INTERVAL_MS + 501,
    );
    assert!(!step.outbound.is_empty());
    let answer = body_db_desc(&step.outbound[0]);
    let step = master.on_db_desc(
        answer,
        US,
        &our_lsdb,
        &mut master_nbr,
        NOW + RXMT_INTERVAL_MS + 600,
    );
    assert!(!step.outbound.is_empty());
    assert_eq!(master.phase(), Phase::Exchange);
    assert_eq!(slave.phase(), Phase::Exchange);
    assert_eq!(master_nbr.state, NeighborState::Exchange);
    assert_eq!(slave_nbr.state, NeighborState::Exchange);
}

#[test]
fn slave_repeats_its_initial_db_desc_in_exstart() {
    // The slave's initial is also repeated in ExStart (BIRD resends
    // for both roles): a duplicate at the master is ignored, so the
    // repetition is safe - and it keeps the conversation alive when
    // the master has not yet consumed the slave's first answer.
    let our_lsdb = lsdb_with(US, &[]);
    let mut slave = exchange(US, &our_lsdb);

    let slave_init = slave.initial_db_desc(31, NOW);
    // Before RxmtInterval: nothing.
    assert!(slave.poll(NOW + 1_000).is_empty());
    // After: the slave repeats its pending initial verbatim.
    let retrans = slave.poll(NOW + RXMT_INTERVAL_MS + 1);
    assert_eq!(retrans.len(), 1);
    assert_eq!(body_db_desc(&retrans[0]), body_db_desc(&slave_init));
}

#[test]
fn header_paging_respects_mtu() {
    // A tiny MTU forces one LSA header per DBD page; an LSDB with
    // three LSAs therefore takes three slave pages.
    let mut lsdb = Lsdb::new();
    for i in 0..3u32 {
        let lsa = originate_router_lsa(
            0x0a00_0001 + i,
            RouterLsaFlags::default(),
            &[RouterLsaLink::Stub {
                network: i,
                mask: 0xffff_ff00,
                metric: 1,
            }],
            None,
        )
        .unwrap();
        lsdb.install(lsa, 0);
    }
    let mut ex = DbExchange::new(US, AREA, (DD_OVERHEAD_V2 + LSA_HEADER_LEN + 4) as u16);
    let mut nbr = neighbor_at_exstart(US);
    let mut them = DbExchange::new(THEM, AREA, (DD_OVERHEAD_V2 + LSA_HEADER_LEN + 4) as u16);

    // Negotiate: THEM (higher id) is master.
    let them_init = them.initial_db_desc(5, NOW);
    let step = ex.on_db_desc(body_db_desc(&them_init), THEM, &lsdb, &mut nbr, NOW);
    let mut pages: Vec<DbDescBody> = vec![body_db_desc(&step.outbound[0]).clone()];
    assert_eq!(pages[0].lsa_headers.len(), 1, "one header per page");
    assert_eq!(pages[0].flags & DD_M, DD_M, "more pages follow");

    // The master keeps advancing the sequence; every slave answer
    // carries the next single header. The crafted pages carry the
    // same Options as the master's initial - a real master (BIRD:
    // `ifa->oa->options`, dbdes.c) sends one constant Options value
    // for the whole exchange, and section 10.6 makes a mid-exchange change
    // a SeqNumberMismatch.
    let them_options = body_db_desc(&them_init).options;
    let mut seq = body_db_desc(&them_init).dd_seq;
    for round in 0..4 {
        // Hand-built master DBD: MS=1, M=1 (the master still has more
        // of its own), sequence advanced.
        seq = seq.wrapping_add(1);
        let master_dd = DbDescBody {
            mtu: (DD_OVERHEAD_V2 + LSA_HEADER_LEN + 4) as u16,
            options: them_options,
            flags: DD_MS | DD_M,
            dd_seq: seq,
            lsa_headers: vec![],
        };
        let step = ex.on_db_desc(&master_dd, THEM, &lsdb, &mut nbr, NOW + round as u64 * 10);
        let answer = step
            .outbound
            .iter()
            .map(body_db_desc)
            .find(|d| d.flags & DD_MS == 0)
            .expect("slave answer");
        pages.push(answer.clone());
        if answer.flags & DD_M == 0 {
            break;
        }
    }

    // Three headers total, one per page, M clear on the last.
    assert_eq!(pages.len(), 3, "three pages at one header each");
    let headers: usize = pages.iter().map(|p| p.lsa_headers.len()).sum();
    assert_eq!(headers, 3, "every LSA header paged exactly once");
    assert_eq!(
        pages.last().unwrap().flags & DD_M,
        0,
        "final page clears More"
    );
    // The sequences echo the master each round.
    assert_eq!(pages[2].dd_seq, seq);
}

// ===== OSPFv3 (RFC 5340) coverage =====
//
// `DbExchange::with_version(.., OspfVersion::V3)` exercises the v3
// path. The v3 wire shapes are exercised in `codec.rs`
// (`v3_dbdesc_uses_24bit_options_and_flags_at_offset_5`,
// `v3_ls_request_reserved_word_leads_16bit_type`,
// `v3_lsu_carries_full_16bit_lsa_type_on_the_wire`); these tests pin
// the *exchange driver's* v3-specific behaviour - the default
// Options set on the initial DBD, the version-aware paging overhead
// (v2: 52 bytes; v3: 68 bytes - IPv6 + OSPFv3 header + v3 DBD body),
// and a full master/slave negotiation that drives a v3 Router-LSA
// (LS type 0x2001) through the LSR/LSU/LSAck conversation to Full.

fn v3_exchange(rid: u32, lsdb: &Lsdb) -> DbExchange {
    let _ = lsdb;
    DbExchange::with_version(rid, AREA, MTU, OspfVersion::V3)
}

/// Originate a v3 Router-LSA (RFC 5340 section A.4.3, LS type 0x2001) for one
/// point-to-point link. The v3 Router-LSA body shape is `bits(1) |
/// options(3) | links` (no link-count field; descriptors run to the
/// end of the LSA). A regular IPv6 router sets no router-type bits -
/// the V6 and R capabilities ride the Options word
/// (`OSPF_V3_OPTIONS_DEFAULT`) - plus `ROUTER_BIT_E` if it originates
/// AS-external LSAs.
fn v3_lsdb_with(router_id: u32, links: &[V3RouterLink]) -> Lsdb {
    let mut lsdb = Lsdb::new();
    let bits = 0;
    let options = OSPF_V3_OPTIONS_DEFAULT;
    if let Some(lsa) = originate_v3_router_lsa(router_id, bits, options, links, None) {
        lsdb.install(lsa, 0);
    }
    lsdb
}

fn v3_p2p_link(metric: u16, neighbor_iface: u32, neighbor_rid: u32) -> V3RouterLink {
    V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric,
        interface_id: 1,
        neighbor_interface_id: neighbor_iface,
        neighbor_router_id: neighbor_rid,
    }
}

/// The v3 driver's initial DBD carries the RFC 5340 section A.2 default
/// Options set (V6 | E | R = 0x13), not the v2 E | O set. Without
/// this pin, a future regression that flipped the version check in
/// `with_version` would silently advertise v2 options on a v3 DBD,
/// which section A.4.1 forbids (the V6 bit is mandatory for IPv6 routing
/// participation; the R bit signals a router that contributes to
/// forwarding).
#[test]
fn v3_initial_db_desc_carries_v3_default_options() {
    let lsdb = Lsdb::new();
    let mut ex = v3_exchange(US, &lsdb);
    let init = ex.initial_db_desc(7, NOW);
    let dd = body_db_desc(&init);
    assert_eq!(
        dd.options, OSPF_V3_OPTIONS_DEFAULT,
        "v3 DBD advertises V6|R|E (RFC 5340 section A.2)"
    );
    assert_eq!(dd.options, 0x13, "V6(0x01) | E(0x02) | R(0x10) = 0x13");
    assert_eq!(
        dd.flags,
        DD_I | DD_M | DD_MS,
        "v3 initial DBD still carries I|M|MS (RFC 2328 section 10.3 unchanged by 5340)"
    );
}

/// The version-aware MTU clamp. v3's overhead is 68 bytes (IPv6 40 +
/// OSPFv3 header 16 + DBD body 12); the constructor's clamp must use
/// 68, not v2's 52. Without this pin a v3 driver constructed with
/// `iface_mtu = 60` would leave `mtu - overhead = 60 - 52 = 8` bytes
/// of headroom that does not actually exist on the wire (the real
/// headroom is `60 - 68 = -8`, i.e. the DBD body alone does not fit),
/// and `next_our_chunk` would return `1` header per page anyway
/// (the `.max(1)` floor) - silently emitting oversized DBDs.
#[test]
fn v3_with_version_clamps_iface_mtu_to_v3_overhead() {
    let ex = DbExchange::with_version(US, AREA, 60, OspfVersion::V3);
    assert_eq!(
        ex.iface_mtu, DD_OVERHEAD_V3 as u16,
        "v3 iface_mtu clamped to DD_OVERHEAD_V3 (68), not DD_OVERHEAD_V2 (52)"
    );
    // v2 keeps its 52-byte clamp.
    let ex_v2 = DbExchange::new(US, AREA, 50);
    assert_eq!(ex_v2.iface_mtu, DD_OVERHEAD_V2 as u16);
}

/// The v3 paging arithmetic uses the v3 overhead (68). The
/// `header_paging_respects_mtu` test pins the v2 case at
/// `DD_OVERHEAD_V2 + LSA_HEADER_LEN + 4` (one header per page); this
/// is the v3 mirror - `DD_OVERHEAD_V3 + LSA_HEADER_LEN + 4` (still
/// one header per page, but the arithmetic would yield TWO without
/// the version-aware overhead, since `92 - 52 = 40 = 2 * 20`).
///
/// Three v3 Router-LSAs (each 0x2001 with one point-to-point link)
/// drive three pages - one LSA header per page, M clear on the last.
#[test]
fn v3_header_paging_uses_v3_aware_overhead() {
    let mut lsdb = Lsdb::new();
    for i in 0..3u32 {
        let lsa = originate_v3_router_lsa(
            0x0a00_0001 + i,
            0,
            OSPF_V3_OPTIONS_DEFAULT,
            &[v3_p2p_link(1, 100 + i, 0x0a00_0001 + ((i + 1) % 3))],
            None,
        )
        .unwrap();
        lsdb.install(lsa, 0);
    }
    // MTU chosen so exactly one v3 LSA header fits: 68 (v3 overhead)
    // + 20 (one header) + 4 (spare) = 92. The paging arithmetic with
    // the correct overhead yields 1 header per page; with v2's 52 it
    // would yield 2 headers per page (40 bytes / 20 bytes).
    let mtu = (DD_OVERHEAD_V3 + LSA_HEADER_LEN + 4) as u16;
    let mut ex = DbExchange::with_version(US, AREA, mtu, OspfVersion::V3);
    let mut nbr = neighbor_at_exstart(US);
    let mut them = DbExchange::with_version(THEM, AREA, mtu, OspfVersion::V3);

    let them_init = them.initial_db_desc(5, NOW);
    let step = ex.on_db_desc(body_db_desc(&them_init), THEM, &lsdb, &mut nbr, NOW);
    let mut pages: Vec<DbDescBody> = vec![body_db_desc(&step.outbound[0]).clone()];
    assert_eq!(
        pages[0].lsa_headers.len(),
        1,
        "v3 paging yields one header per page (correct v3 overhead 68)"
    );
    assert_eq!(pages[0].flags & DD_M, DD_M, "more pages follow");

    // Master rounds: each advances the sequence and consumes one more
    // header from our LSDB.
    let mut seq = body_db_desc(&them_init).dd_seq;
    for round in 0..4 {
        seq = seq.wrapping_add(1);
        let master_dd = DbDescBody {
            mtu,
            // v3 default options on the master side too.
            options: OSPF_V3_OPTIONS_DEFAULT,
            flags: DD_MS | DD_M,
            dd_seq: seq,
            lsa_headers: vec![],
        };
        let step = ex.on_db_desc(&master_dd, THEM, &lsdb, &mut nbr, NOW + round as u64 * 10);
        let answer = step
            .outbound
            .iter()
            .map(body_db_desc)
            .find(|d| d.flags & DD_MS == 0)
            .expect("slave answer");
        pages.push(answer.clone());
        if answer.flags & DD_M == 0 {
            break;
        }
    }

    // Three headers total, one per page, M clear on the last - same
    // invariant as `header_paging_respects_mtu`, just with the v3
    // overhead.
    assert_eq!(pages.len(), 3, "three pages at one header each");
    let headers: usize = pages.iter().map(|p| p.lsa_headers.len()).sum();
    assert_eq!(headers, 3, "every v3 LSA header paged exactly once");
    assert_eq!(
        pages.last().unwrap().flags & DD_M,
        0,
        "final v3 page clears More"
    );
    // Each paged LSA header is a v3 Router-LSA (LS type 0x2001) -
    // pins that the v3 LSDB walk produces 16-bit ls_type values and
    // not v2's 8-bit `1`.
    for page in &pages {
        for h in &page.lsa_headers {
            assert_eq!(
                h.ls_type, LS_TYPE_ROUTER,
                "v3 LSA header carries 0x2001 (16-bit ls_type)"
            );
        }
    }
    assert_eq!(pages[2].dd_seq, seq);
}

/// Full v3 master/slave exchange - the v3 mirror of
/// `slave_negotiation_and_full_exchange_with_master`. Each side has
/// one v3 Router-LSA (LS type 0x2001) describing a point-to-point
/// link; the scripted conversation is identical to the v2 case
/// (initials cross -> slave answers -> master bumps seq and pages ->
/// both M=0 -> Loading -> LSR/LSU cross -> both Full). The v3-specific
/// assertions pin: (a) the DD Options word is V6|R|E on every DD we
/// send; (b) the LSR entry carries the 16-bit v3 LS type; (c) the
/// LSU round-trips the original v3 Router-LSA unchanged.
#[test]
fn v3_slave_negotiation_and_full_exchange_with_master() {
    let our_lsdb = v3_lsdb_with(US, &[v3_p2p_link(10, 0x0000_0001, THEM)]);
    let their_lsdb = v3_lsdb_with(THEM, &[v3_p2p_link(20, 0x0000_0002, US)]);

    let mut us = v3_exchange(US, &our_lsdb);
    let mut us_nbr = neighbor_at_exstart(US);
    let mut them = v3_exchange(THEM, &their_lsdb);
    let mut them_nbr = neighbor_at_exstart(THEM);

    // 1. Initial DBDs cross. Both advertise V6|R|E (RFC 5340 section A.2).
    let us_init = us.initial_db_desc(US + 1, NOW);
    let them_init = them.initial_db_desc(THEM + 1, NOW);
    assert_eq!(
        body_db_desc(&us_init).options,
        OSPF_V3_OPTIONS_DEFAULT,
        "US initial DBD carries V6|R|E"
    );
    assert_eq!(
        body_db_desc(&them_init).options,
        OSPF_V3_OPTIONS_DEFAULT,
        "THEM initial DBD carries V6|R|E"
    );
    assert_eq!(
        body_db_desc(&us_init).flags,
        DD_I | DD_M | DD_MS,
        "v3 initial DBD carries I|M|MS"
    );

    // 2. US receives THEM's initial (higher id) -> slave, answers with
    //    its own v3 Router-LSA header.
    let step_us = us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);
    assert_eq!(step_us.outbound.len(), 1);
    let answer = &step_us.outbound[0];
    let answer_dd = body_db_desc(answer);
    assert_eq!(answer_dd.flags & DD_MS, 0, "slave clears MS");
    assert_eq!(answer_dd.flags & DD_I, 0, "slave clears I");
    assert_eq!(answer_dd.dd_seq, body_db_desc(&them_init).dd_seq);
    assert_eq!(answer_dd.lsa_headers.len(), 1);
    assert_eq!(
        answer_dd.lsa_headers[0].ls_type, LS_TYPE_ROUTER,
        "v3 LSA header on the slave's answer carries LS type 0x2001"
    );
    assert_eq!(answer_dd.options, OSPF_V3_OPTIONS_DEFAULT);
    assert_eq!(us.phase(), Phase::Exchange);
    assert_eq!(us_nbr.state, NeighborState::Exchange);

    // 3. THEM receives US's initial (lower id, ignored) then US's
    //    answer -> master is negotiated, sends its own v3 headers,
    //    seq+1.
    let step_noise = them.on_db_desc(body_db_desc(&us_init), US, &their_lsdb, &mut them_nbr, NOW);
    assert!(step_noise.outbound.is_empty());
    let step_them = them.on_db_desc(answer_dd, US, &their_lsdb, &mut them_nbr, NOW);
    assert_eq!(step_them.outbound.len(), 1);
    let master_dd = body_db_desc(&step_them.outbound[0]);
    assert_eq!(master_dd.flags & DD_MS, DD_MS);
    assert_eq!(master_dd.dd_seq, body_db_desc(&them_init).dd_seq + 1);
    assert_eq!(master_dd.lsa_headers.len(), 1);
    assert_eq!(master_dd.options, OSPF_V3_OPTIONS_DEFAULT);
    assert_eq!(them.phase(), Phase::Exchange);
    assert_eq!(them_nbr.state, NeighborState::Exchange);

    // 4. US processes the master's page: queues THEIR LSA (missing),
    //    answers M=0 and emits its LSR (16-bit ls_type in the entry).
    let step_us = us.on_db_desc(master_dd, THEM, &our_lsdb, &mut us_nbr, NOW + 10);
    let slave_final = step_us
        .outbound
        .iter()
        .map(body_db_desc)
        .find(|d| d.flags & DD_MS == 0)
        .expect("slave echo DBD");
    assert_eq!(slave_final.flags & DD_M, 0);
    assert_eq!(slave_final.dd_seq, master_dd.dd_seq);
    assert_eq!(us.pending_requests(), 1);
    assert_eq!(us.phase(), Phase::Loading);
    assert_eq!(us_nbr.state, NeighborState::Loading);
    let us_lsr_pkt = step_us
        .outbound
        .iter()
        .find(|p| p.header.kind == OspfPacketType::LinkStateRequest as u8)
        .expect("slave emits its LSR at exchange completion");
    let us_lsr = body_ls_request(us_lsr_pkt);
    assert_eq!(us_lsr.entries.len(), 1);
    assert_eq!(
        us_lsr.entries[0].ls_type, LS_TYPE_ROUTER,
        "v3 LSR entry carries the 16-bit LS type 0x2001"
    );

    // 5. THEM receives the slave's final echo -> enters Loading, LSRs
    //    OUR LSA.
    let step_them = them.on_db_desc(slave_final, US, &their_lsdb, &mut them_nbr, NOW + 20);
    assert_eq!(them.phase(), Phase::Loading);
    assert_eq!(them_nbr.state, NeighborState::Loading);
    assert_eq!(step_them.outbound.len(), 1);
    assert_eq!(
        step_them.outbound[0].header.kind,
        OspfPacketType::LinkStateRequest as u8
    );
    assert_eq!(them.pending_requests(), 1);

    // 6. Cross-LRS round-trip: each side answers the other's request
    //    with its own v3 Router-LSA.
    let them_lsreq = step_them.outbound[0].clone();
    let them_answer = them.on_ls_request(
        body_ls_request(us_lsr_pkt),
        &their_lsdb,
        &mut them_nbr,
        NOW + 30,
    );
    assert_eq!(them_answer.outbound.len(), 1);
    assert_eq!(
        them_answer.outbound[0].header.kind,
        OspfPacketType::LinkStateUpdate as u8
    );
    let us_answer = us.on_ls_request(
        body_ls_request(&them_lsreq),
        &our_lsdb,
        &mut us_nbr,
        NOW + 30,
    );
    assert_eq!(us_answer.outbound.len(), 1);
    assert_eq!(
        us_answer.outbound[0].header.kind,
        OspfPacketType::LinkStateUpdate as u8
    );

    // 7. US receives THEM's LS-Update (their v3 Router-LSA), acks, Full.
    let step_us = us.on_ls_update(
        body_ls_update(&them_answer.outbound[0]),
        &our_lsdb,
        &mut us_nbr,
        NOW + 40,
    );
    assert_eq!(step_us.lsas.len(), 1);
    assert_eq!(
        step_us.lsas[0].header.ls_type, LS_TYPE_ROUTER,
        "v3 LS-Update carries a 0x2001 Router-LSA"
    );
    assert!(step_us
        .outbound
        .iter()
        .any(|p| p.header.kind == OspfPacketType::LinkStateAck as u8));
    assert_eq!(us.phase(), Phase::Full);
    assert_eq!(us_nbr.state, NeighborState::Full);
    assert!(step_us.newly_full);

    // 8. THEM receives OUR LS-Update, acks, Full.
    let step_them = them.on_ls_update(
        body_ls_update(&us_answer.outbound[0]),
        &their_lsdb,
        &mut them_nbr,
        NOW + 40,
    );
    assert_eq!(them.phase(), Phase::Full);
    assert_eq!(them_nbr.state, NeighborState::Full);
    assert!(step_them.newly_full);
}

// ----- helpers -----

fn body_db_desc(p: &OspfPacket) -> &DbDescBody {
    match &p.body {
        OspfBody::DbDesc(d) => d,
        other => panic!("expected DBD, got {other:?}"),
    }
}

fn body_ls_request(p: &OspfPacket) -> &LsRequestBody {
    match &p.body {
        OspfBody::LsRequest(r) => r,
        other => panic!("expected LS-Request, got {other:?}"),
    }
}

fn body_ls_update(p: &OspfPacket) -> &Vec<Lsa> {
    match &p.body {
        OspfBody::LsUpdate(u) => &u.lsas,
        other => panic!("expected LS-Update, got {other:?}"),
    }
}

// ----- MTU paging of the Loading-phase packets (RFC 2328 section 10.9 /
// RFC 5340 section A.1 / section A.5) -----

/// A synthetic Router-LSA header - the exchange driver only reads
/// `(ls_type, link_state_id, advertising_router)` when queueing
/// requests and matching answers, so the body never needs to decode.
fn header_i(i: u32) -> LsaHeader {
    LsaHeader {
        ls_age: 0,
        options: 0x02,
        ls_type: 1,
        link_state_id: i,
        advertising_router: THEM,
        ls_sequence_number: 0x8000_0001,
        ls_checksum: 0,
        length: 20,
    }
}

/// One LS-Request page at MTU 1500, v2: (1500 - 52) / 12 = 120
/// entries. One LS-Ack page: (1500 - 52) / 20 = 72 headers.
const LSR_PAGE: usize = (MTU as usize - DD_OVERHEAD_V2) / LS_REQUEST_ENTRY_LEN;
const LSACK_PAGE: usize = (MTU as usize - DD_OVERHEAD_V2) / LSA_HEADER_LEN;

/// Drive US (slave) into Loading with `total` queued requests by
/// having the master's final DBD page describe `total` LSAs US does
/// not hold. Returns the step that completed the exchange (its
/// outbound carries the slave's final echo plus the first LSR page).
fn slave_loading_with(total: usize) -> (DbExchange, OspfNeighbor, ExchangeStep) {
    let our_lsdb = lsdb_with(US, &[]);
    let their_lsdb = Lsdb::new();
    let mut us = exchange(US, &our_lsdb);
    let mut us_nbr = neighbor_at_exstart(US);
    let mut them = exchange(THEM, &their_lsdb);
    let mut them_nbr = neighbor_at_exstart(THEM);

    let _us_init = us.initial_db_desc(US + 1, NOW);
    let them_init = them.initial_db_desc(THEM + 1, NOW);
    let step_us = us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);
    let answer = body_db_desc(&step_us.outbound[0]).clone();
    let step_them = them.on_db_desc(&answer, US, &their_lsdb, &mut them_nbr, NOW);
    let master_dd = body_db_desc(&step_them.outbound[0]).clone();

    // The master's single page describes `total` LSAs at once - as if
    // several MTU-bounded pages had been concatenated; the driver
    // queues every header it does not hold.
    let mut big_master_dd = master_dd.clone();
    big_master_dd.lsa_headers = (0..total as u32).map(header_i).collect();
    let step = us.on_db_desc(&big_master_dd, THEM, &our_lsdb, &mut us_nbr, NOW + 10);
    assert_eq!(us.phase(), Phase::Loading);
    assert_eq!(us.pending_requests(), total);
    (us, us_nbr, step)
}

/// The LSAs whose headers a page carried, as `Lsa` values an
/// LS-Update could deliver. Every instance is finalized - a real
/// peer's LSU carries a valid section C.4 checksum, and the receive path
/// (section 13 step 1) discards an LSA whose checksum does not verify.
fn lsas_for(page: &LsRequestBody) -> Vec<Lsa> {
    page.entries
        .iter()
        .map(|e| {
            let mut lsa = Lsa {
                header: LsaHeader {
                    ls_age: 0,
                    options: 0x02,
                    ls_type: e.ls_type,
                    link_state_id: e.ls_id,
                    advertising_router: e.adv_router,
                    ls_sequence_number: 0x8000_0001,
                    ls_checksum: 0,
                    length: 20,
                },
                body: Vec::new(),
            };
            lsa.finalize();
            lsa
        })
        .collect()
}

fn body_ack(p: &OspfPacket) -> &LsAckBody {
    match &p.body {
        OspfBody::LsAck(a) => a,
        other => panic!("expected LS-Ack, got {other:?}"),
    }
}

#[test]
fn ls_request_pages_by_mtu_and_advances_as_answers_arrive() {
    // 300 queued requests at MTU 1500 must leave as three pages of
    // 120/120/60 entries - one LS-Request larger than the MTU would be
    // dropped whole on the v3 wire (RFC 5340 section A.1) and overflow the
    // 16-bit packet length on v2. The next page goes out the moment
    // the in-flight one is fully answered (the FRR
    // `ospf_check_nbr_loading` / BIRD `lsrqi == SHEAD` rule), not one
    // page per RxmtInterval.
    let total = 3 * LSR_PAGE - LSR_PAGE / 2; // 300
    let (mut us, mut us_nbr, step) = slave_loading_with(total);

    let first = step
        .outbound
        .iter()
        .find(|p| p.header.kind == OspfPacketType::LinkStateRequest as u8)
        .expect("the first LSR page leaves with the exchange completion");
    let page1 = body_ls_request(first);
    assert_eq!(page1.entries.len(), LSR_PAGE);

    // Answering page 1 hands the next page back in the same step.
    let step = us.on_ls_update(&lsas_for(page1), &Lsdb::new(), &mut us_nbr, NOW);
    let next = step
        .outbound
        .iter()
        .find(|p| p.header.kind == OspfPacketType::LinkStateRequest as u8)
        .expect("the next page leaves as soon as the in-flight one is answered");
    let page2 = body_ls_request(next);
    assert_eq!(page2.entries.len(), LSR_PAGE);
    assert_eq!(us.pending_requests(), total - LSR_PAGE);
    assert_eq!(us.phase(), Phase::Loading);

    // Page 2 answered -> the last, short page.
    let step = us.on_ls_update(&lsas_for(page2), &Lsdb::new(), &mut us_nbr, NOW);
    let next = step
        .outbound
        .iter()
        .find(|p| p.header.kind == OspfPacketType::LinkStateRequest as u8)
        .expect("the third page follows page two");
    let page3 = body_ls_request(next);
    assert_eq!(page3.entries.len(), total - 2 * LSR_PAGE);

    // The final answer empties the queue -> Full.
    let step = us.on_ls_update(&lsas_for(page3), &Lsdb::new(), &mut us_nbr, NOW);
    assert_eq!(us.pending_requests(), 0);
    assert_eq!(us.phase(), Phase::Full);
    assert!(step.newly_full);
    assert!(
        !step
            .outbound
            .iter()
            .any(|p| p.header.kind == OspfPacketType::LinkStateRequest as u8),
        "an empty queue owes no further page"
    );
}

#[test]
fn ls_request_retransmission_rebuilds_from_the_live_head() {
    // The retransmit arm re-sends the *outstanding* head page: the
    // entries an LS-Update already answered have left the queue, so
    // the retransmission asks for exactly those still missing - a
    // replay of a remembered packet would re-request answered LSAs
    // (FRR's `ospf_make_ls_req` / BIRD's `ospf_send_lsreq` rebuild
    // from the live list for the same reason).
    let total = LSR_PAGE + 30; // one full page plus a short tail
    let (mut us, _us_nbr, step) = slave_loading_with(total);
    let first = body_ls_request(
        step.outbound
            .iter()
            .find(|p| p.header.kind == OspfPacketType::LinkStateRequest as u8)
            .expect("the first LSR page"),
    )
    .clone();

    // Answer the first ten entries of the page - a partial answer
    // leaves the page in flight, so no next-page push happens; only
    // the retransmit timer speaks.
    let mut us_nbr = neighbor_at_exstart(US);
    let partial: Vec<Lsa> = lsas_for(&first).into_iter().take(10).collect();
    let step = us.on_ls_update(&partial, &Lsdb::new(), &mut us_nbr, NOW);
    assert!(
        !step
            .outbound
            .iter()
            .any(|p| p.header.kind == OspfPacketType::LinkStateRequest as u8),
        "a partially answered page is still in flight"
    );
    assert_eq!(us.pending_requests(), total - 10);

    let retrans = us.poll(NOW + 10 + us.rxmt_interval_ms());
    let page = retrans
        .iter()
        .find(|p| p.header.kind == OspfPacketType::LinkStateRequest as u8)
        .expect("the poll retransmits the head page");
    let body = body_ls_request(page);
    assert_eq!(body.entries.len(), LSR_PAGE);
    let answered: Vec<LsRequestEntry> = first.entries.into_iter().take(10).collect();
    assert!(
        !body.entries.iter().any(|e| answered
            .iter()
            .any(|a| a.ls_id == e.ls_id && a.ls_type == e.ls_type && a.adv_router == e.adv_router)),
        "the retransmission drops the answered entries"
    );
    assert!(
        body.entries
            .iter()
            .any(|e| e.ls_id == answered.len() as u32),
        "the page continues with the first unanswered entry"
    );
}

#[test]
fn ls_update_ack_pages_by_mtu() {
    // A 200-LSA batch acknowledges as three MTU-bounded acks - one
    // 200-header ack would never fit the wire (RFC 5340 section A.1 drops
    // it whole on v3; v2 would fragment).
    let total = 3 * LSACK_PAGE - 16; // 200
    let (mut us, mut us_nbr, _step) = slave_loading_with(LSR_PAGE);
    let batch: Vec<Lsa> = (0..total as u32)
        .map(|i| {
            let mut lsa = Lsa {
                header: header_i(i),
                body: Vec::new(),
            };
            lsa.finalize();
            lsa
        })
        .collect();
    let step = us.on_ls_update(&batch, &Lsdb::new(), &mut us_nbr, NOW);
    let acks: Vec<&OspfPacket> = step
        .outbound
        .iter()
        .filter(|p| p.header.kind == OspfPacketType::LinkStateAck as u8)
        .collect();
    assert_eq!(acks.len(), 3, "200 headers page as 72 + 72 + 56");
    assert_eq!(body_ack(acks[0]).lsa_headers.len(), LSACK_PAGE);
    assert_eq!(body_ack(acks[1]).lsa_headers.len(), LSACK_PAGE);
    assert_eq!(body_ack(acks[2]).lsa_headers.len(), total - 2 * LSACK_PAGE);
    // Every header is acknowledged exactly once across the pages.
    let mut seen: Vec<u32> = acks
        .iter()
        .flat_map(|p| body_ack(p).lsa_headers.iter().map(|h| h.link_state_id))
        .collect();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), total);
}

// ----- RFC 2328 section 13 step (1): the receive-side LS checksum gate -----

/// A finalized Router-LSA whose checksum was corrupted after the
/// fact - the wire form a bit flip or an injection produces.
fn corrupted_lsa(i: u32) -> Lsa {
    let mut lsa = Lsa {
        header: header_i(i),
        body: Vec::new(),
    };
    lsa.finalize();
    lsa.header.ls_checksum = lsa.header.ls_checksum.wrapping_add(1);
    lsa
}

#[test]
fn ls_update_discards_a_checksum_invalid_lsa() {
    // section 13 step (1): "Validate the LSA's LS checksum. If the checksum
    // turns out to be invalid, discard the LSA and get the next one
    // from the Link State Update packet." The corrupted instance is
    // not handed to the caller, is not acknowledged, and the drop is
    // named on the Log surface; the valid sibling in the same packet
    // is unaffected.
    let our_lsdb = lsdb_with(US, &[]);
    let mut us = exchange(US, &our_lsdb);
    let mut us_nbr = neighbor_at_exstart(US);
    us.restart(1);
    let _ = us.initial_db_desc(1, NOW);
    let mut them = exchange(THEM, &our_lsdb);
    let them_init = them.initial_db_desc(3, NOW);
    us.on_db_desc(body_db_desc(&them_init), THEM, &our_lsdb, &mut us_nbr, NOW);

    let mut good = Lsa {
        header: header_i(1),
        body: Vec::new(),
    };
    good.finalize();
    let bad = corrupted_lsa(2);
    assert!(!bad.checksum_ok());
    assert!(good.checksum_ok());

    let step = us.on_ls_update(&[good.clone(), bad.clone()], &Lsdb::new(), &mut us_nbr, NOW);
    assert_eq!(step.lsas.len(), 1, "the corrupted instance is discarded");
    assert_eq!(
        step.lsas[0].header.link_state_id, good.header.link_state_id,
        "the valid sibling instance survives"
    );
    let acked: Vec<u32> = step
        .outbound
        .iter()
        .flat_map(|p| body_ack(p).lsa_headers.iter().map(|h| h.link_state_id))
        .collect();
    assert!(
        !acked.contains(&bad.header.link_state_id),
        "a checksum-invalid LSA is never acknowledged"
    );
    assert!(
        acked.contains(&good.header.link_state_id),
        "the valid sibling is acknowledged normally"
    );
    assert!(
        step.actions.iter().any(|a| matches!(
            a,
            Action::EmitEvent(lr_core::event::Event::Log(msg))
                if msg.contains("LS checksum invalid")
        )),
        "the drop is observable on the Log action surface: {:?}",
        step.actions
    );
}

#[test]
fn newer_instance_within_min_ls_arrival_is_discarded_without_ack() {
    // RFC 2328 section 13 step (5)(a): a more-recent instance whose
    // database copy was installed less than MinLSArrival (Appendix B,
    // 1 second) ago is discarded *without* acknowledging it - BIRD's
    // section 13 (5a) gate in `bfs_handle_lsa` and FRR's
    // `ospf_flood` `min_ls_arrival` probe. The retransmit ladder
    // re-delivers the instance after RxmtInterval, by which time the
    // window has passed, so the second half of the test pins exactly
    // that recovery: the same answer installs once the window ends.
    let (mut us, mut us_nbr, step) = slave_loading_with(1);
    let first = step
        .outbound
        .iter()
        .find(|p| p.header.kind == OspfPacketType::LinkStateRequest as u8)
        .expect("the LSR page leaves with the exchange completion");
    let page = body_ls_request(first);

    // The stored copy: the same LSA identity at the initial sequence,
    // installed half a window ago - inside the throttle.
    let mut stored = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: page.entries[0].ls_type,
            link_state_id: page.entries[0].ls_id,
            advertising_router: page.entries[0].adv_router,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: 0,
            length: 20,
        },
        body: Vec::new(),
    };
    stored.finalize();
    let mut lsdb = Lsdb::new();
    lsdb.install(stored, NOW - MIN_LS_ARRIVAL_MS / 2);

    // The answer carries the next sequence - unambiguously more
    // recent than the stored copy (section 13.1 rule 1), so only the
    // MinLSArrival window can stand between it and the install.
    let mut answer = lsas_for(page);
    answer[0].header.ls_sequence_number = INITIAL_SEQUENCE_NUMBER + 1;
    answer[0].finalize();

    // Half a window after the install: discarded, not acked, queue
    // intact.
    let step = us.on_ls_update(&answer, &lsdb, &mut us_nbr, NOW);
    assert_eq!(
        step.lsas.len(),
        0,
        "the throttled instance never reaches the caller"
    );
    assert!(
        !step
            .outbound
            .iter()
            .any(|p| p.header.kind == OspfPacketType::LinkStateAck as u8),
        "a throttled instance is not acknowledged (section 13(5)(a))"
    );
    assert_eq!(us.pending_requests(), 1, "the queue is untouched");
    assert_eq!(us.phase(), Phase::Loading);
    assert!(
        step.actions.iter().any(|a| matches!(
            a,
            Action::EmitEvent(lr_core::event::Event::Log(msg))
                if msg.contains("MinLSArrival")
        )),
        "the drop is observable on the Log action surface: {:?}",
        step.actions
    );

    // One window later - past it: the same answer installs - handed
    // to the caller, acked, queue satisfied, Full.
    let step = us.on_ls_update(&answer, &lsdb, &mut us_nbr, NOW + MIN_LS_ARRIVAL_MS);
    assert_eq!(step.lsas.len(), 1);
    assert!(step
        .outbound
        .iter()
        .any(|p| p.header.kind == OspfPacketType::LinkStateAck as u8));
    assert_eq!(us.pending_requests(), 0);
    assert_eq!(us.phase(), Phase::Full);
    assert!(step.newly_full);
}

#[test]
fn ls_update_corrupt_answer_does_not_satisfy_the_request_queue() {
    // The peer answers our LS-Request with an instance whose checksum
    // does not verify. The request entry stays queued (section 13 step (1)
    // discards before the section 10.9 queue match), so the retransmit
    // ladder keeps asking and the adjacency does not advance to Full
    // on a corrupted answer.
    let total = LSR_PAGE;
    let (mut us, mut us_nbr, step) = slave_loading_with(total);
    let first = step
        .outbound
        .iter()
        .find(|p| p.header.kind == OspfPacketType::LinkStateRequest as u8)
        .expect("the first LSR page leaves with the exchange completion");
    let page = body_ls_request(first);

    // Answer every entry of the page, but corrupt the last one.
    let mut answers: Vec<Lsa> = page
        .entries
        .iter()
        .map(|e| {
            let mut lsa = Lsa {
                header: LsaHeader {
                    ls_age: 0,
                    options: 0x02,
                    ls_type: e.ls_type,
                    link_state_id: e.ls_id,
                    advertising_router: e.adv_router,
                    ls_sequence_number: 0x8000_0001,
                    ls_checksum: 0,
                    length: 20,
                },
                body: Vec::new(),
            };
            lsa.finalize();
            lsa
        })
        .collect();
    let last = answers.last_mut().expect("a non-empty page");
    last.header.ls_checksum = last.header.ls_checksum.wrapping_add(1);

    let step = us.on_ls_update(&answers, &Lsdb::new(), &mut us_nbr, NOW);
    assert_eq!(
        us.pending_requests(),
        1,
        "only the uncorrupted answers leave the queue"
    );
    assert_eq!(us.phase(), Phase::Loading, "a corrupted answer is no Full");
    assert!(
        !step.newly_full,
        "the adjacency must not advance on a corrupted answer"
    );
}

#[test]
fn v3_instance_id_rides_every_outbound_header() {
    // RFC 5340 section A.3.1: byte 14 of the v3 header is the Instance ID and
    // section 4.2.2 sends every interface's packets with it. A driver built
    // with the knob must carry it on every packet class the driver
    // encodes - DD, LS-Request, LS-Update, LS-Ack - and a v2 driver
    // must leave the slot alone (the auth layer owns it there).
    let lsdb = lsdb_with(US, &[]);
    let mut nbr = neighbor_at_exstart(US);
    let mut ex = DbExchange::with_version(US, AREA, MTU, OspfVersion::V3)
        .with_instance_id(7)
        .with_options(OSPF_V3_OPTIONS_DEFAULT);
    let dd = ex.initial_db_desc(5, NOW);
    assert_eq!(dd.header.au_type_or_instance, 7, "the DD carries it");

    let step = ex.on_db_desc(
        &DbDescBody {
            mtu: MTU,
            options: OSPF_V3_OPTIONS_DEFAULT,
            flags: DD_MS | DD_M | DD_I,
            dd_seq: 6,
            lsa_headers: vec![],
        },
        THEM,
        &lsdb,
        &mut nbr,
        NOW,
    );
    for p in &step.outbound {
        assert_eq!(
            p.header.au_type_or_instance, 7,
            "every answer the driver encodes carries it"
        );
    }
    assert_eq!(ex.instance_id(), 7);

    // The v2 driver ignores the knob: the slot is the AuType field
    // under v2 and stays 0 for the authentication layer to write.
    let mut v2 = DbExchange::new(US, AREA, MTU).with_instance_id(7);
    assert_eq!(v2.instance_id(), 0, "v2 has no Instance ID");
    let dd = v2.initial_db_desc(5, NOW);
    assert_eq!(dd.header.au_type_or_instance, 0);
}

#[test]
fn equal_sequence_is_resolved_by_checksum_in_exchange() {
    // RFC 2328 section 13.1 (the Database Exchange arm): a DBD page that
    // lists an instance at the SAME sequence number as the stored
    // copy but with a LARGER checksum describes the more recent
    // instance - it joins the LS-Request queue. A page listing a
    // SMALLER checksum than the stored copy is the older instance -
    // ours is flooded back so the neighbour converges.
    let lsa = |checksum: u16| Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: 1,
            link_state_id: THEM,
            advertising_router: THEM,
            ls_sequence_number: INITIAL_SEQUENCE_NUMBER,
            ls_checksum: checksum,
            length: LsaHeader::LEN as u16,
        },
        body: Vec::new(),
    };
    let mut lsdb = Lsdb::new();
    lsdb.install(lsa(0x0102), 0);

    let mut us = exchange(US, &lsdb);
    let larger = lsa(0x0304).header;
    let mut step = ExchangeStep::default();
    us.process_their_headers(&[larger], &lsdb, &mut step, NOW);
    assert_eq!(
        us.lsr_queue,
        vec![LsRequestEntry {
            ls_type: 1,
            ls_id: THEM,
            adv_router: THEM,
        }],
        "the larger-checksum instance is requested"
    );
    assert!(step.flooded.is_empty());

    // The smaller-checksum listing is the older instance: ours goes
    // back out as a reliable flood and nothing is requested.
    let mut us = exchange(US, &lsdb);
    let smaller = lsa(0x0001).header;
    let mut step = ExchangeStep::default();
    us.process_their_headers(&[smaller], &lsdb, &mut step, NOW);
    assert!(us.lsr_queue.is_empty());
    assert_eq!(step.flooded.len(), 1);
    assert_eq!(step.flooded[0].header.ls_checksum, 0x0102);
}
