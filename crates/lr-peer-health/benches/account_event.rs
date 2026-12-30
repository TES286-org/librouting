//! `cargo bench -p lr-peer-health --bench account_event` — measure
//! the per-event and per-tick cost of the flap-suppression table.
//!
//! Three scales: 10 sessions (a small edge router), 100 (an IXP
//! edge), 1 000 (a route server). Each session is pre-trained with a
//! calm baseline, then:
//!
//! * `account_update` — one steady-state UPDATE event on a
//!   round-robin peer. The event path runs the state machine and
//!   refreshes the aggregate counters; before the per-tier census it
//!   also walked the whole session table twice per event.
//! * `tick` — one tick over every session. Before the census the
//!   tick walked the whole table once per session (quadratic in the
//!   session count) plus once at the end.
//!
//! The events stay below every window budget (one update per peer
//! per pass, spread far apart in event time), so no tier transition
//! fires and the measured cost is the steady-state bookkeeping, not
//! the escalation machinery.

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use lr_core::nlri::NlriFamily;
use lr_peer_health::{PeerHealthConfig, PeerHealthTable, RolloutMode};

fn trained_table(sessions: u64) -> PeerHealthTable {
    let mut cfg = PeerHealthConfig::default();
    cfg.rollout = RolloutMode::Full;
    let mut t = PeerHealthTable::new(cfg);
    // Seed each session with ten events a second apart — enough for a
    // baseline without approaching any window budget.
    for peer in 0..sessions {
        for i in 0..10u64 {
            t.account_update(peer, NlriFamily::IPV4_UNICAST, i * 1_000);
        }
    }
    t
}

fn bench_account_event(c: &mut Criterion) {
    for sessions in [10u64, 100, 1_000] {
        let mut group = c.benchmark_group(format!("account_update/{sessions}_sessions"));
        group.throughput(Throughput::Elements(1));
        let mut t = trained_table(sessions);
        // Event time advances a second per iteration; the peer
        // rotates so every session stays warm.
        let mut now_ms = 10_000u64;
        let mut next_peer = 0u64;
        group.bench_function("steady_state", |b| {
            b.iter(|| {
                now_ms += 1_000;
                next_peer = (next_peer + 1) % sessions;
                t.account_update(next_peer, NlriFamily::IPV4_UNICAST, now_ms)
            })
        });
        group.finish();
    }
}

fn bench_tick(c: &mut Criterion) {
    for sessions in [10u64, 100, 1_000] {
        let mut group = c.benchmark_group(format!("tick/{sessions}_sessions"));
        group.throughput(Throughput::Elements(sessions));
        let mut t = trained_table(sessions);
        let mut now_ms = 10_000u64;
        group.bench_function("full_sweep", |b| {
            b.iter(|| {
                now_ms += 5_000;
                t.tick(now_ms)
            })
        });
        group.finish();
    }
}

criterion_group!(
    benches,
    bench_account_event,
    bench_tick,
    bench_burst_account
);
criterion_main!(benches);

/// The churn shape the windows exist to observe: a full-table feed
/// lands one UPDATE event per route on the SAME session inside one
/// window — the vec the detection queries walk grows to the burst
/// size. The window queries used to scan it linearly (four scans per
/// event), which was quadratic in the burst size and made the table
/// its own bottleneck exactly during the churn it measures; the
/// sorted-vec queries make the per-event cost logarithmic.
fn bench_burst_account(c: &mut Criterion) {
    for burst in [10_000u64, 100_000, 1_000_000] {
        let mut group = c.benchmark_group(format!("burst/{burst}_events"));
        group.throughput(Throughput::Elements(burst));
        group.sampling_mode(criterion::SamplingMode::Flat);
        group.bench_function("single_session", |b| {
            b.iter(|| {
                let mut cfg = PeerHealthConfig::default();
                cfg.rollout = RolloutMode::Off;
                let mut t = PeerHealthTable::new(cfg);
                let mut now_ms = 100_000u64;
                for i in 0..burst {
                    // Same peer, same millisecond — the worst case for
                    // the window queries (nothing ages out mid-burst).
                    t.account_update(1, NlriFamily::IPV4_UNICAST, now_ms);
                    now_ms += i % 7; // sub-millisecond spread, in-order
                }
                let _ = t.tier(1, NlriFamily::IPV4_UNICAST);
            })
        });
        group.finish();
    }
}
