//! `cargo bench -p lr-router --bench reselect_convergence` - measure
//! the decision-process cost of a full-table convergence: one eBGP
//! session delivering N prefixes in one UPDATE stream, the shape a
//! live session's initial table transfer takes (and the MRT-feed
//! replay drives through the same `feed_input`).
//!
//! Two scenarios:
//!
//! * `converge_plain` - no aggregates registered. Every imported
//!   route re-runs the decision process for its prefix; the dominant
//!   cost is the candidate collection for one prefix out of a table
//!   that grows to N routes.
//! * `converge_aggregate` - one `10.0.0.0/8` aggregate registered
//!   before the feed. Every import also runs the aggregate
//!   recompute, which has to find the more-specific routes that
//!   contribute to the aggregate.
//!
//! Each scale builds the advertisement stream once (the B speaker
//! originates the N prefixes and its UPDATE output is captured), then
//! every measurement wires a fresh A speaker, establishes the session
//! and feeds the whole stream in one call. The Loc-RIB length is
//! asserted once per setup so a broken decision process fails the
//! bench instead of measuring garbage.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use lr_core::addr::{Asn, Prefix, RouterId};
use lr_router::{DefaultRouter, RouterInstance, SessionConfig, SessionHandle};
use std::hint::black_box;

const CONVERGE_SCALES: [u32; 3] = [1_000, 4_000, 10_000];
const AGGREGATE_SCALES: [u32; 3] = [500, 1_000, 2_000];

/// One /24 inside 10.0.0.0/8 for prefix index `i` (65536 available).
fn prefix_at(i: u32) -> Prefix {
    Prefix::new_v4([10, (i >> 8) as u8, (i & 0xff) as u8, 0], 24)
}

/// Build the B speaker with `n` prefixes originated, plus its full
/// UPDATE output stream toward A - the initial table transfer A will
/// consume. B is established against a scratch A first so the stream
/// carries UPDATEs only (an OPEN arriving on an established session
/// is an FSM error, RFC 4271 section 6.2). The stream is deterministic, so
/// it is built once per scale and reused by every measurement.
fn advertisement_stream(n: u32) -> Vec<u8> {
    let (_scratch_a, _scratch_a_h, mut b, b_session) = established_pair();
    for i in 0..n {
        b.originate(
            prefix_at(i),
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 10])),
        );
    }
    let out = b.drain_output(b_session);
    assert!(!out.is_empty(), "the advertisement stream is not empty");
    out
}

/// Wire a fresh A speaker and establish the session with B. Returns
/// both routers and A's session handle - the OPEN/KEEPALIVE exchange
/// the establish dance needs.
fn established_pair() -> (DefaultRouter, SessionHandle, DefaultRouter, SessionHandle) {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(SessionConfig::bgp(
            Asn(64512),
            Asn(64513),
            RouterId::from_v4([10, 0, 0, 1]),
        ))
        .unwrap();
    let b_session = b
        .add_session(SessionConfig::bgp(
            Asn(64513),
            Asn(64512),
            RouterId::from_v4([10, 0, 0, 2]),
        ))
        .unwrap();
    a.start_session(a_session).unwrap();
    b.start_session(b_session).unwrap();
    let a_open = a.drain_output(a_session);
    let b_open = b.drain_output(b_session);
    a.feed_input(a_session, &b_open).unwrap();
    b.feed_input(b_session, &a_open).unwrap();
    let a_keepalive = a.drain_output(a_session);
    let b_keepalive = b.drain_output(b_session);
    a.feed_input(a_session, &b_keepalive).unwrap();
    b.feed_input(b_session, &a_keepalive).unwrap();
    (a, a_session, b, b_session)
}

fn bench_converge_plain(c: &mut Criterion) {
    let mut group = c.benchmark_group("reselect_converge_plain");
    group.sample_size(10);
    for &n in CONVERGE_SCALES.iter() {
        let stream = advertisement_stream(n);
        // Validate once per scale: every prefix lands in the Loc-RIB -
        // a broken decision process fails the bench instead of
        // measuring garbage.
        let (mut a, a_session, _b, _b_session) = established_pair();
        a.feed_input(a_session, &stream).unwrap();
        assert_eq!(a.rib_len(), n as usize, "every prefix lands");
        group.throughput(Throughput::Elements(n as u64));
        group.bench_with_input(
            BenchmarkId::from_parameter(format!("{n}_prefixes")),
            &stream,
            |b, stream| {
                b.iter_with_setup(established_pair, |(mut a, a_session, _b, _b_session)| {
                    a.feed_input(a_session, stream).unwrap();
                    black_box(a.rib_len());
                });
            },
        );
    }
    group.finish();
}

fn bench_converge_aggregate(c: &mut Criterion) {
    let mut group = c.benchmark_group("reselect_converge_aggregate");
    group.sample_size(10);
    for &n in AGGREGATE_SCALES.iter() {
        let stream = advertisement_stream(n);
        // Validate once per scale: the aggregate originates off the
        // first specific and every specific lands - a broken decision
        // process fails the bench instead of measuring garbage.
        let (mut a, a_session, _b, _b_session) = established_pair();
        a.add_aggregate(Prefix::new_v4([10, 0, 0, 0], 8));
        a.feed_input(a_session, &stream).unwrap();
        assert_eq!(
            a.rib_len(),
            n as usize + 1,
            "N specifics plus the aggregate"
        );
        group.throughput(Throughput::Elements(n as u64));
        group.bench_with_input(
            BenchmarkId::from_parameter(format!("{n}_prefixes")),
            &stream,
            |b, stream| {
                b.iter_with_setup(
                    || {
                        let (mut a, a_session, _b, _b_session) = established_pair();
                        a.add_aggregate(Prefix::new_v4([10, 0, 0, 0], 8));
                        (a, a_session)
                    },
                    |(mut a, a_session)| {
                        a.feed_input(a_session, stream).unwrap();
                        black_box(a.rib_len());
                    },
                );
            },
        );
    }
    group.finish();
}

fn bench_reannounce_plain(c: &mut Criterion) {
    let mut group = c.benchmark_group("reselect_reannounce_plain");
    group.sample_size(10);
    for &n in CONVERGE_SCALES.iter() {
        let stream = advertisement_stream(n);
        // Validate once per scale: the re-announcement pass re-enters
        // every prefix's decision process and lands exactly the table
        // the first pass built - a broken unchanged-path gate (a
        // spurious replacement per re-arrival) fails the bench
        // instead of measuring garbage.
        let (mut a, a_session, _b, _b_session) = established_pair();
        a.feed_input(a_session, &stream).unwrap();
        assert_eq!(a.rib_len(), n as usize);
        a.feed_input(a_session, &stream).unwrap();
        assert_eq!(a.rib_len(), n as usize, "the re-pass changes nothing");
        group.throughput(Throughput::Elements(n as u64));
        group.bench_with_input(
            BenchmarkId::from_parameter(format!("{n}_prefixes")),
            &stream,
            |b, stream| {
                b.iter_with_setup(
                    || {
                        // The steady state the pass runs against: the
                        // full table already installed.
                        let (mut a, a_session, _b, _b_session) = established_pair();
                        a.feed_input(a_session, stream).unwrap();
                        (a, a_session)
                    },
                    |(mut a, a_session)| {
                        a.feed_input(a_session, stream).unwrap();
                        black_box(a.rib_len());
                    },
                );
            },
        );
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_converge_plain,
    bench_converge_aggregate,
    bench_reannounce_plain
);
criterion_main!(benches);
