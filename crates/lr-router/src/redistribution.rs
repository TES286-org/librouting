//! Cross-protocol redistribution engine (BIRD `pipe` / FRR `redistribute`).
//!
//! A [`RedistributionPipe`] bridges routes from one protocol to another:
//! when a route enters the Loc-RIB from the source protocol, the pipe
//! re-originates it into the target protocol with an optional metric
//! override, protocol tag, and prefix-list filter.
//!
//! # Supported pipes
//!
//! | Source     | Target | Mechanism |
//! |-----------|--------|-----------|
//! | BGP       | OSPF   | `ospf_redistribute` (type-5 AS-external LSA) |
//! | BGP       | BGP    | `originate_family` (re-originate as locally originated) |
//! | OSPF      | BGP    | `originate_family` |
//! | Babel     | BGP    | `originate_family` |
//! | Connected | BGP    | `originate_family` |
//! | Static    | BGP    | `originate_family` |
//!
//! OSPF -> OSPF and Babel -> OSPF pipes are also supported via
//! `ospf_redistribute`.
//!
//! # Withdrawal propagation
//!
//! Both target planes track what their pipes produced so the
//! redistribution follows its source route out: the BGP copies live in
//! the router's `redistributed_bgp` map and drop when the source
//! contribution disappears, and the OSPF externals carry their source
//! attribution (`redistributed_ospf`) - when the source route leaves
//! the Loc-RIB (an empty ranking) or the feeding contribution
//! vanishes (a peer path withdrawal, an unoriginated network, a
//! removed static), the type-5/0x4005 LSAs the pipe originated are
//! MaxAge-flushed through `ospf_unredistribute`, and a pipe's removal
//! flushes the externals that pipe fed. A still-configured pipe from
//! another source protocol to the same target re-feeds the key when
//! its own contribution re-ranks the key.
//!
//! # Metric policy
//!
//! Each pipe can override the metric:
//! - `MetricPolicy::Inherit` - use the source route's metric.
//! - `MetricPolicy::Fixed(N)` - always advertise N.
//! - `MetricPolicy::Add(N)` - source metric + N (saturating at u32::MAX).
//!
//! # Example
//!
//! ```rust,no_run
//! use lr_router::{DefaultRouter, RedistributionPipe, MetricPolicy};
//! use lr_core::rib::Protocol;
//!
//! let mut r = DefaultRouter::new();
//! // Redistribute BGP routes into OSPF with metric 100.
//! r.add_redistribution_pipe(RedistributionPipe::new(
//!     Protocol::Bgp,
//!     Protocol::Ospfv2,
//! ).with_metric(MetricPolicy::Fixed(100)));
//! // Redistribute OSPF routes into BGP, inheriting the metric.
//! r.add_redistribution_pipe(RedistributionPipe::new(
//!     Protocol::Ospfv2,
//!     Protocol::Bgp,
//! ));
//! ```

use lr_core::rib::Protocol;

/// Metric transformation applied during redistribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MetricPolicy {
    /// Use the source route's metric unchanged.
    #[default]
    Inherit,
    /// Always advertise the given metric, regardless of the source.
    Fixed(u32),
    /// Add the given offset to the source metric (saturating at u32::MAX).
    Add(u32),
}

impl MetricPolicy {
    /// Apply the policy to a source metric.
    pub fn apply(self, source_metric: u32) -> u32 {
        match self {
            Self::Inherit => source_metric,
            Self::Fixed(m) => m,
            Self::Add(offset) => source_metric.saturating_add(offset),
        }
    }
}

/// One redistribution pipe: routes from `source` are re-originated into
/// `target` with the configured metric policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedistributionPipe {
    /// Source protocol whose Loc-RIB routes are exported.
    pub source: Protocol,
    /// Target protocol into which routes are re-originated.
    pub target: Protocol,
    /// Metric transformation.
    pub metric: MetricPolicy,
    /// Optional protocol tag (BGP community, OSPF route tag, etc.).
    ///
    /// Applied to the redistributed route's `tag` slot on every target
    /// protocol: BGP re-originated routes carry `Some(pipe.tag)` (zero
    /// collapses to `None` so the absence-of-tag and tag-zero cases stay
    /// distinct), and OSPF type-5 / type-7 externals copy `pipe.tag` straight
    /// into the LSA's 32-bit `external_route_tag` field (RFC 2328 section A.4.5
    /// / RFC 3101 section 2.4). The policy DSL's `ospf.tag` accessor surfaces
    /// the OSPF value; BGP routes do not yet have a `bgp.tag` accessor, but the
    /// field is still on the route so embedders can read it programmatically.
    pub tag: u32,
    /// Optional prefix-list filter - only routes matching the list are
    /// redistributed. `None` (empty vec) = accept all. The actual filtering
    /// is done by the caller (the router checks `matches` before
    /// re-originating). A route matches when its prefix is contained in
    /// one of these.
    ///
    /// The list stores [`Prefix`] values directly rather than the
    /// `(IpAddr, u8)` shape it used before. The two were semantically
    /// equivalent but the typed form is what every caller already has
    /// (the daemon parses a `Prefix`, the FFI builds one from
    /// `lr_prefix_t`), so the unstructured-tuple intermediate only
    /// existed at this seam.
    pub allow_prefixes: Vec<lr_core::addr::Prefix>,
}

impl RedistributionPipe {
    /// Create a new pipe from `source` to `target` with the default
    /// metric policy (inherit).
    pub fn new(source: Protocol, target: Protocol) -> Self {
        Self {
            source,
            target,
            metric: MetricPolicy::Inherit,
            tag: 0,
            allow_prefixes: Vec::new(),
        }
    }

    /// Set the metric policy.
    pub fn with_metric(mut self, metric: MetricPolicy) -> Self {
        self.metric = metric;
        self
    }

    /// Set the protocol tag.
    pub fn with_tag(mut self, tag: u32) -> Self {
        self.tag = tag;
        self
    }

    /// Restrict the pipe to a set of prefixes. A route matches when its
    /// network address falls within one of the listed prefixes.
    pub fn with_allow_prefixes(mut self, prefixes: Vec<lr_core::addr::Prefix>) -> Self {
        self.allow_prefixes = prefixes;
        self
    }

    /// True when `route_prefix` matches the pipe's allow-list (or when
    /// no allow-list is configured).
    ///
    /// Matching is bit-level containment, not byte-level: an allow prefix
    /// of `203.0.113.0/25` matches a route for `203.0.113.5/32` because the
    /// route's network address falls inside the /25 (the high 25 bits
    /// agree). Comparing whole bytes would reject a route whose host bits
    /// inside the allow prefix's partial last byte differ from the allow
    /// prefix's stored address.
    pub fn matches(&self, route_prefix: &lr_core::addr::Prefix) -> bool {
        if self.allow_prefixes.is_empty() {
            return true;
        }
        // Bit-level containment via `Prefix::contains_prefix`, which
        // masks both addresses down to `plen` bits and compares. This
        // is the same primitive the daemon's filter DSL uses for
        // `prefix-set` membership, so the import filter and the
        // redistribution pipe agree on what "within" means.
        self.allow_prefixes
            .iter()
            .any(|allow| allow.contains_prefix(route_prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_core::addr::Prefix;

    #[test]
    fn metric_inherit() {
        assert_eq!(MetricPolicy::Inherit.apply(42), 42);
    }

    #[test]
    fn metric_fixed() {
        assert_eq!(MetricPolicy::Fixed(100).apply(42), 100);
        assert_eq!(MetricPolicy::Fixed(0).apply(42), 0);
    }

    #[test]
    fn metric_add() {
        assert_eq!(MetricPolicy::Add(10).apply(42), 52);
        assert_eq!(MetricPolicy::Add(u32::MAX).apply(42), u32::MAX);
    }

    #[test]
    fn pipe_construction() {
        let p = RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2)
            .with_metric(MetricPolicy::Fixed(100))
            .with_tag(42);
        assert_eq!(p.source, Protocol::Bgp);
        assert_eq!(p.target, Protocol::Ospfv2);
        assert_eq!(p.metric, MetricPolicy::Fixed(100));
        assert_eq!(p.tag, 42);
    }

    #[test]
    fn matches_no_filter() {
        let p = RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2);
        let prefix = Prefix::new_v4([203, 0, 113, 0], 24);
        assert!(p.matches(&prefix));
    }

    #[test]
    fn matches_allow_list() {
        let p = RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2)
            .with_allow_prefixes(vec![Prefix::new_v4([203, 0, 113, 0], 24)]);
        // 203.0.113.0/24 -> matches
        assert!(p.matches(&Prefix::new_v4([203, 0, 113, 0], 24)));
        // 203.0.113.128/25 -> matches (within /24)
        assert!(p.matches(&Prefix::new_v4([203, 0, 113, 128], 25)));
        // 198.51.100.0/24 -> does not match
        assert!(!p.matches(&Prefix::new_v4([198, 51, 100, 0], 24)));
    }

    #[test]
    fn matches_ipv6() {
        let p = RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2).with_allow_prefixes(vec![
            Prefix::new_v6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                32,
            ),
        ]);
        // 2001:db8::/32 -> matches
        assert!(p.matches(&Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        )));
        // 2001:db9::/32 -> does not match
        assert!(!p.matches(&Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        )));
    }

    // Regression for the byte-prefix-vs-bit-prefix bug. Before the fix,
    // `matches()` compared `div_ceil(plen / 8)` whole bytes and silently
    // rejected routes whose host bits inside the allow prefix's partial
    // last byte differed from the allow prefix's stored address.
    #[test]
    fn matches_non_byte_boundary_v4() {
        // Allow 203.0.113.0/25 (covers 203.0.113.0 .. 203.0.113.127).
        let p = RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2)
            .with_allow_prefixes(vec![Prefix::new_v4([203, 0, 113, 0], 25)]);
        // 203.0.113.5/32 is inside the /25 - the high 25 bits agree.
        assert!(
            p.matches(&Prefix::new_v4([203, 0, 113, 5], 32)),
            "non-byte-boundary host inside the allow prefix must match"
        );
        // 203.0.113.0/25 itself matches.
        assert!(p.matches(&Prefix::new_v4([203, 0, 113, 0], 25)));
        // 203.0.113.128/25 is the other half of the /24 - outside the
        // /25 - must NOT match.
        assert!(!p.matches(&Prefix::new_v4([203, 0, 113, 128], 25)));
        // 203.0.113.200/32 is also outside the /25.
        assert!(!p.matches(&Prefix::new_v4([203, 0, 113, 200], 32)));
    }

    #[test]
    fn matches_non_byte_boundary_v6() {
        // Allow 2001:db8:0:8::/33. The /33 boundary is the high bit of
        // byte 4 (group 2 high byte): any address whose first 32 bits are
        // 2001:db8 and whose 33rd bit is 0 is inside. The 0x08 lives in
        // byte 7 (well below the /33 mask), so it is ignored.
        let p = RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2).with_allow_prefixes(vec![
            Prefix::new_v6(
                [
                    0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 0,
                ],
                33,
            ),
        ]);
        // 2001:db8:0:1::/64 is inside the /33 (byte 4 = 0x00, 33rd bit 0).
        assert!(p.matches(&Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 1,],
            64,
        )));
        // 2001:db8:0:80::/64 still has byte 4 = 0x00 (the 0x80 is in
        // byte 7, below the /33 boundary), so it is inside the /33.
        assert!(p.matches(&Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 1,],
            64,
        )));
        // 2001:db8:8000::/64 has byte 4 = 0x80 - 33rd bit set, outside
        // the /33 - must NOT match.
        assert!(!p.matches(&Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0x80, 0x00, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 1,],
            64,
        )));
    }

    #[test]
    fn matches_unnormalised_allow_address() {
        // The allow prefix's stored address may carry host bits (callers
        // pass `Prefix::addr` directly, which is not normalised to the
        // network address). Containment must still be computed against
        // the masked network.
        let p = RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2)
            .with_allow_prefixes(vec![Prefix::new_v4([203, 0, 113, 5], 25)]);
        // 203.0.113.5/25 normalises to 203.0.113.0/25, so 203.0.113.10/32
        // is inside it.
        assert!(p.matches(&Prefix::new_v4([203, 0, 113, 10], 32)));
        // 203.0.113.200/32 is outside the /25.
        assert!(!p.matches(&Prefix::new_v4([203, 0, 113, 200], 32)));
    }
}
