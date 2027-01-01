//! Babel metric helpers FFI (RFC 8966 section 3.1, section 3.4.2, section
//! A.2.4).
//!
//! Stateless. Mirrors the public Rust API of `lr_babel::metric`
//! (link cost, RTT penalty, route metric sum, the feasibility
//! condition) so an embedder can evaluate Babel's metric arithmetic
//! without going through the Rust compiler.
//!
//! Every entry point runs inside the crate's `catch_unwind` barrier
//! ([`crate::guarded`]): a panic returns the documented fallback and
//! sets the thread-local last-error string.

// The closure body passed to `guarded` is wrapped in a single `unsafe`
// block to mirror the `pub unsafe extern "C" fn` shape.
#![allow(unused_unsafe)]

use lr_babel::metric::{feasible, link_cost, route_metric, rtt_penalty};

use crate::guarded;

/// Compute the link cost from a peer's RX cost (RFC 8966 section 3.4.2).
#[no_mangle]
pub extern "C" fn lr_babel_link_cost(rxcost: u16) -> u32 {
    guarded(|| link_cost(rxcost), 0)
}

/// The RTT-based extra link cost (RFC 8966 section A.2.4, BABEL-RTT): a
/// linear ramp from 0 at `rtt_min_us` to `max_penalty` at
/// `rtt_max_us`, clamped at `max_penalty` above it.
/// `max_penalty == 0` disables the feature.
#[no_mangle]
pub extern "C" fn lr_babel_rtt_penalty(
    rtt_us: u32,
    rtt_min_us: u32,
    rtt_max_us: u32,
    max_penalty: u16,
) -> u16 {
    guarded(
        || rtt_penalty(rtt_us, rtt_min_us, rtt_max_us, max_penalty),
        0,
    )
}

/// Compute the total route metric: sum of link costs (RFC 8966 section 3.1).
///
/// Renamed from `lr_babel_route_metric` so the unqualified name is
/// free for the per-route field reader on `lr_babel_route_t` (the
/// `BabelRoute::metric` field). The two functions are semantically
/// distinct: this one computes a metric from a list of link costs;
/// the field reader reads the stored metric from a route handle.
///
/// # Safety
/// `link_metrics` must point to `count` readable `uint32_t` values.
#[no_mangle]
pub unsafe extern "C" fn lr_babel_route_metric_sum(link_metrics: *const u32, count: usize) -> u32 {
    guarded(
        || unsafe {
            if link_metrics.is_null() && count != 0 {
                return 0;
            }
            let slice: &[u32] = if count == 0 {
                &[]
            } else {
                unsafe { core::slice::from_raw_parts(link_metrics, count) }
            };
            route_metric(slice)
        },
        0,
    )
}

/// Feasibility condition (RFC 8966 section 3.2.2): a route is feasible iff
/// its (seqno, metric) pair is strictly better than the current
/// best-known feasible metric for the same source. Returns 1 when
/// feasible, 0 when not.
#[no_mangle]
pub extern "C" fn lr_babel_feasible(
    route_seqno: u16,
    route_metric: u32,
    feasible_seqno: u16,
    feasible_metric: u32,
) -> u8 {
    guarded(
        || feasible(route_seqno, route_metric, feasible_seqno, feasible_metric) as u8,
        0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_babel_link_cost() {
        assert_eq!(lr_babel_link_cost(100), 100);
        assert_eq!(lr_babel_link_cost(0), 0);
        assert_eq!(lr_babel_link_cost(0xffff), 0xffff);
    }

    #[test]
    fn ffi_babel_rtt_penalty_ramp() {
        assert_eq!(lr_babel_rtt_penalty(0, 10_000, 120_000, 96), 0);
        assert_eq!(lr_babel_rtt_penalty(10_000, 10_000, 120_000, 96), 0);
        assert_eq!(lr_babel_rtt_penalty(65_000, 10_000, 120_000, 96), 48);
        assert_eq!(lr_babel_rtt_penalty(120_000, 10_000, 120_000, 96), 96);
        assert_eq!(lr_babel_rtt_penalty(500_000, 10_000, 120_000, 96), 96);
        assert_eq!(lr_babel_rtt_penalty(500_000, 10_000, 120_000, 0), 0);
    }

    #[test]
    fn ffi_babel_route_metric_sum() {
        let metrics = [100u32, 200, 300];
        let total = unsafe { lr_babel_route_metric_sum(metrics.as_ptr(), 3) };
        assert_eq!(total, 600);
        let total = unsafe { lr_babel_route_metric_sum(std::ptr::null(), 0) };
        assert_eq!(total, 0);
        // RFC 8966 section 4.6.9: the wire metric is 16-bit and 0xFFFF
        // is the retraction sentinel, so a sum past INFINITY saturates
        // there instead of wrapping to a finite value an FFI consumer
        // would encode as a usable route.
        let metrics = [0xfffeu32, 2, 300];
        let total = unsafe { lr_babel_route_metric_sum(metrics.as_ptr(), 3) };
        assert_eq!(total, 0xffff);
    }

    #[test]
    fn ffi_babel_feasible() {
        // Newer seqno -> feasible.
        assert_eq!(lr_babel_feasible(10, 1000, 9, 100), 1);
        // Same seqno, lower metric -> feasible.
        assert_eq!(lr_babel_feasible(10, 50, 10, 100), 1);
        // Same seqno, equal metric -> not feasible.
        assert_eq!(lr_babel_feasible(10, 100, 10, 100), 0);
        // Older seqno -> not feasible.
        assert_eq!(lr_babel_feasible(9, 50, 10, 100), 0);
    }
}
