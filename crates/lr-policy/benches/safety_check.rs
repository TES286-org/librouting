//! `cargo bench -p lr-policy --bench safety_check` - measure the
//! per-route cost of the safety net (`SafetyNet::check`), the gate
//! the daemon runs ahead of every imported route.
//!
//! The import-pipeline bench measures the DSL eval -> RIB pipeline;
//! this bench isolates the invariant gate that runs before it - the
//! surface the daemon pays on every UPDATE regardless of policy
//! shape. The route shape mirrors what the FSM hands the net after
//! normalization: ORIGIN, a 4-byte AS_PATH, NEXT_HOP, MED,
//! LOCAL_PREF and COMMUNITIES - the attribute set a typical
//! Internet route carries.
//!
//! Two shapes:
//! * `clean` - the happy path every well-formed route takes. All
//!   gates armed, no violation fires. The dominant cost in the
//!   daemon: a full-table feed runs it once per learned route.
//! * `as_loop` - the route's AS_PATH contains the local AS, so the
//!   loop gates run their counting walk and a violation is built
//!   (the rejection path formats the key).

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use lr_core::addr::{Asn, Prefix};
use lr_core::attr::{AttrTag, Attribute, Attributes};
use lr_core::nlri::NlriFamily;
use lr_core::rib::{Preference, Protocol, Route, RouteKey, RouteOrigin};
use lr_policy::safety::SafetyNet;

/// A 4-byte-encoded AS_SEQUENCE with `n` ASes.
fn as_path_value(ases: &[u32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + 4 * ases.len());
    v.push(2); // AS_SEQUENCE
    v.push(ases.len() as u8);
    for as_ in ases {
        v.extend_from_slice(&as_.to_be_bytes());
    }
    v
}

/// The attribute bag a post-normalization BGP route carries.
fn internet_route(i: u32) -> Route {
    let prefix = Prefix::new_v4([10, (i >> 8) as u8, (i & 0xff) as u8, 0], 24);
    let mut attrs = Attributes::new();
    attrs.insert(Attribute {
        tag: AttrTag::raw(1), // ORIGIN: IGP
        flags: 0x40,
        value: vec![0],
    });
    attrs.insert(Attribute {
        tag: AttrTag::raw(2), // AS_PATH, 4-byte canonical
        flags: 0x40,
        value: as_path_value(&[65001, 65002, 65003, 65004, 65005]),
    });
    attrs.insert(Attribute {
        tag: AttrTag::raw(3), // NEXT_HOP
        flags: 0x40,
        value: vec![1, 1, 1, 1],
    });
    attrs.insert(Attribute {
        tag: AttrTag::raw(4), // MED
        flags: 0x80,
        value: 30u32.to_be_bytes().to_vec(),
    });
    attrs.insert(Attribute {
        tag: AttrTag::raw(5), // LOCAL_PREF
        flags: 0x40,
        value: 150u32.to_be_bytes().to_vec(),
    });
    attrs.insert(Attribute {
        tag: AttrTag::raw(8), // COMMUNITIES
        flags: 0xc0,
        value: vec![0x00, 0x64, 0x00, 0x01],
    });
    Route {
        key: RouteKey::new(prefix, NlriFamily::IPV4_UNICAST),
        origin: RouteOrigin { proto: 0, peer: 1 },
        protocol: Protocol::Bgp,
        preference: Preference::new(20, 100),
        next_hop: Some(lr_core::addr::IpAddr::V4([1, 1, 1, 1])),
        attributes: attrs,
        age_ms: 0,
        path_id: 0,
        tag: None,
    }
}

/// The same route with the local AS inside the AS_PATH - the loop
/// gates fire and the rejection path runs.
fn looped_route(i: u32) -> Route {
    let mut r = internet_route(i);
    r.attributes.insert(Attribute {
        tag: AttrTag::raw(2),
        flags: 0x40,
        value: as_path_value(&[65001, 65002, 100, 65003, 100]),
    });
    r
}

fn bench_safety_check(c: &mut Criterion) {
    let net = SafetyNet::new(Asn(100));
    let clean: Vec<Route> = (0..10_000).map(internet_route).collect();
    let looped: Vec<Route> = (0..10_000).map(looped_route).collect();

    let mut group = c.benchmark_group("safety_check");
    for size in [100u32, 10_000u32] {
        group.throughput(Throughput::Elements(size as u64));
        group.bench_function(format!("clean/{size}"), |b| {
            b.iter(|| {
                for r in &clean[..size as usize] {
                    let _ = net.check(std::hint::black_box(r), true);
                }
            })
        });
        group.bench_function(format!("as_loop/{size}"), |b| {
            b.iter(|| {
                for r in &looped[..size as usize] {
                    let _ = net.check(std::hint::black_box(r), true);
                }
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench_safety_check);
criterion_main!(benches);
