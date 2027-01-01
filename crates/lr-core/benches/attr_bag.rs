//! `cargo bench -p lr-core --bench attr_bag` - measure the attribute
//! bag's build, intern and read paths.
//!
//! Four benches cover the costs a full-table feed pays per UPDATE and
//! per distinct attribute set:
//!
//! * `build_seven`   - insert the seven attributes a typical Internet
//!   route carries (ORIGIN, AS_PATH, NEXT_HOP, MED, LOCAL_PREF,
//!   COMMUNITIES, AGGREGATOR). The per-UPDATE build cost on the
//!   receive path.
//! * `intern_miss`   - the first arrival of a distinct set: content
//!   hash, probe, miss, canonical registration. The steady state of
//!   a feed that keeps learning new prefixes.
//! * `intern_hit`    - a re-arrival of a set the table holds: content
//!   hash, probe, hit. The steady state of a converged table being
//!   re-announced.
//! * `read_local_pref` - the filter DSL's integer fast path: one
//!   `get_u32_be` against a seven-attribute bag, the read every
//!   import filter evaluation performs several of.
//!
//! The bag behind one set is a contiguous, tag-sorted buffer; these
//! benches are the guard that keeps it contiguous in cost as well as
//! in shape - a regression here is a regression on every route the
//! receive path touches.

use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use lr_core::attr::{intern::AttrInternTable, AttrTag, Attribute, Attributes};
use std::hint::black_box;

/// The LOCAL_PREF tag value BGP carries (RFC 4271 section 5.1.5, type 5).
const LOCAL_PREF: u8 = 5;

/// The seven attributes a typical Internet route carries, with the
/// sizes the RRC table shows for them. `distinct` varies LOCAL_PREF so
/// every set built is a different content - the shape a feed of
/// distinct routes produces.
fn seven_attributes(distinct: u32) -> Vec<Attribute> {
    vec![
        Attribute {
            tag: AttrTag(1),
            flags: 0x40,
            value: vec![0],
        },
        Attribute {
            tag: AttrTag(2),
            flags: 0x40,
            value: vec![
                0xFD, 0xE9, 0xFD, 0xEA, 0xFD, 0xEB, 0xFD, 0xEC, 0xFF, 0xFF, 0xFD, 0xF2, 0x00, 0x2A,
            ],
        },
        Attribute {
            tag: AttrTag(3),
            flags: 0x40,
            value: vec![198, 51, 100, 7],
        },
        Attribute {
            tag: AttrTag(4),
            flags: 0x80,
            value: vec![0, 0, 0, 50],
        },
        Attribute {
            tag: AttrTag(LOCAL_PREF),
            flags: 0x40,
            value: distinct.to_be_bytes().to_vec(),
        },
        Attribute {
            tag: AttrTag(8),
            flags: 0xC0,
            value: vec![0xFC, 0x00, 0x00, 0x01, 0xFC, 0x00, 0x00, 0x02],
        },
        Attribute {
            tag: AttrTag(7),
            flags: 0xC0,
            value: vec![0xFC, 0x00, 193, 0, 2, 1],
        },
    ]
}

/// Build one bag from the seven attributes - the shape the BGP
/// receive path produces per UPDATE.
fn build_seven(attrs: Vec<Attribute>) -> Attributes {
    let mut bag = Attributes::new();
    for a in attrs {
        bag.insert(a);
    }
    bag
}

fn bench_attr_bag(c: &mut Criterion) {
    c.bench_function("build_seven", |b| {
        b.iter_batched(
            || seven_attributes(1234),
            |attrs| black_box(build_seven(attrs)),
            BatchSize::SmallInput,
        )
    });

    let mut table = AttrInternTable::new();
    let mut held = Vec::new();
    for distinct in 0..4096u32 {
        let mut bag = build_seven(seven_attributes(distinct));
        held.push(table.intern(&mut bag));
    }

    c.bench_function("intern_hit", |b| {
        let mut n = 0u32;
        b.iter_batched(
            || {
                n = n.wrapping_add(1) % 4096;
                build_seven(seven_attributes(n))
            },
            |mut bag| black_box(table.intern(&mut bag)),
            BatchSize::SmallInput,
        )
    });

    c.bench_function("intern_miss", |b| {
        // Every iteration carries a content the table has never held
        // and no holder keeps it alive, so each intern pays the full
        // miss path: hash, probe, canonical registration.
        let mut n = 1u32 << 31;
        b.iter_batched(
            || {
                n = n.wrapping_add(1);
                build_seven(seven_attributes(n))
            },
            |mut bag| {
                let interned = table.intern(&mut bag);
                black_box(&interned);
            },
            BatchSize::SmallInput,
        )
    });

    let mut bag = build_seven(seven_attributes(100));
    bag = table.intern(&mut bag);
    c.bench_function("read_local_pref", |b| {
        b.iter(|| black_box(bag.get_u32_be(AttrTag(LOCAL_PREF))))
    });
}

criterion_group!(benches, bench_attr_bag);
criterion_main!(benches);
