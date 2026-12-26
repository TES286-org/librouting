//! The Adj-RIB-Out steady-state footprint, measured: populates N
//! prefixes with one advertised path each (the common case — a
//! pre-Add-Path peer, or an Add-Path peer's one-path prefixes) and
//! reports the process RSS delta per entry.
//!
//! Run with `cargo run --release -p lr-rib --example
//! adj_rib_out_footprint -- 200000`. The number is allocator- and
//! platform-dependent; compare two storage shapes on the same machine
//! rather than reading one measurement as an absolute.

use lr_core::addr::Prefix;
use lr_core::nlri::NlriFamily;
use lr_core::rib::{Preference, Protocol, Route, RouteKey, RouteOrigin};
use lr_rib::AdjRibOut;

fn page_rss_kb() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.trim_end_matches(" kB").trim().parse().unwrap();
        }
    }
    0
}

fn route_for(i: u32) -> Route {
    let a = (i >> 24) as u8;
    let b = (i >> 16) as u8;
    let c = (i >> 8) as u8;
    let d = i as u8;
    Route {
        key: RouteKey::new(Prefix::new_v4([a, b, c, d], 32), NlriFamily::IPV4_UNICAST),
        origin: RouteOrigin { proto: 0, peer: 1 },
        protocol: Protocol::Bgp,
        preference: Preference::new(20, 0),
        next_hop: None,
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    }
}

fn main() {
    let n: u32 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(100_000);
    let before = page_rss_kb();
    let mut rib = AdjRibOut::new();
    let dest = RouteOrigin { proto: 0, peer: 1 };
    for i in 0..n {
        let r = route_for(i);
        rib.advertise(dest, &r, 0);
    }
    let count = rib.len();
    let after = page_rss_kb();
    println!(
        "entries={count} rss_before={before}KB rss_after={after}KB delta={}KB per-entry={}B",
        after - before,
        (after - before) * 1024 / n as u64
    );
    std::mem::forget(rib);
}
