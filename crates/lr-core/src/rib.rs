//! RIB trait surface. The implementation lives in `lr-rib`.
//!
//! Definitions follow RFC 4271 section 9 (Adj-RIB-In, Adj-RIB-Out, Loc-RIB) and
//! add `RibMux` for cross-protocol merging by admin distance.

use crate::addr::Prefix;
use crate::nlri::NlriFamily;
#[cfg(not(feature = "std"))]
extern crate alloc;

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

/// Where a route came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouteOrigin {
    /// Protocol instance identifier (assigned by the router).
    pub proto: u32,
    /// Peer / neighbor identifier (assigned by the protocol instance).
    pub peer: u64,
}

/// The `RouteOrigin::peer` values that are not BGP session handles.
///
/// A router allocates session handles from a counter starting at 1, and
/// its egress gates compare a route's `origin.peer` against those handles
/// (the RFC 4271 section 9.1.3 split horizon: a route a session supplied is not
/// advertised back to it). A fabricator of synthetic routes - the MRT
/// feed loader, which stamps the dump's peer-index number onto each route
/// it builds - must therefore keep its identifiers out of that counter's
/// range: an index that happens to equal a live session's handle makes
/// the split horizon withhold the route from that session, silently. Any
/// peer value at or above this base is a synthetic origin; a daemon would
/// have to allocate 2^62 sessions before the two ranges could meet.
pub const SYNTHETIC_ORIGIN_BASE: u64 = 1 << 62;

/// Stable identifier for a route. Used as the RIB key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouteKey {
    pub prefix: Prefix,
    pub family: NlriFamily,
    /// Optional source-specific prefix.
    pub source: Option<Prefix>,
}

impl RouteKey {
    pub fn new(prefix: Prefix, family: NlriFamily) -> Self {
        Self {
            prefix,
            family,
            source: None,
        }
    }

    pub fn with_source(prefix: Prefix, family: NlriFamily, source: Prefix) -> Self {
        Self {
            prefix,
            family,
            source: Some(source),
        }
    }
}

/// Which protocol originated this route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Bgp,
    Ospfv2,
    Ospfv3,
    Babel,
    Static,
    Connected,
    Other(u16),
}

/// The BGP administrative-distance split FRR applies per route kind
/// (`bgpd/bgp_route.c` `bgp_distance_apply` over `lib/frrdistance.h`):
/// a route learned over a plain eBGP session carries 20; a route
/// learned over iBGP - or over a confederation session, which FRR's
/// `peer_sort` grades with the internal branch - carries 200; and a
/// locally originated route (`network`, aggregates, redistribution)
/// carries 200. [`Protocol::default_admin_distance`] answers the
/// eBGP value for [`Protocol::Bgp`], the single value FRR's zebra
/// route table registers for the protocol; the route-construction
/// sites apply this split so an iBGP-learned path no longer outranks
/// OSPF (110) or Babel (100) in a cross-protocol comparison.
pub const BGP_ADMIN_DISTANCE_EBGP: u32 = 20;
/// See [`BGP_ADMIN_DISTANCE_EBGP`]: iBGP-learned paths.
pub const BGP_ADMIN_DISTANCE_IBGP: u32 = 200;
/// See [`BGP_ADMIN_DISTANCE_EBGP`]: locally originated paths
/// (`network`, aggregates, redistributed copies).
pub const BGP_ADMIN_DISTANCE_LOCAL: u32 = 200;

impl Protocol {
    pub fn default_admin_distance(self) -> u32 {
        // FRR-style default distances (`lib/frrdistance.h`).
        match self {
            Self::Connected => 0,
            Self::Static => 1,
            // The eBGP arm of the BGP split - see
            // [`BGP_ADMIN_DISTANCE_EBGP`].
            Self::Bgp => BGP_ADMIN_DISTANCE_EBGP,
            Self::Ospfv2 | Self::Ospfv3 => 110,
            Self::Babel => 100,
            Self::Other(_) => 200,
        }
    }

    /// BIRD-style lowercase protocol name surfaced through the Filter
    /// DSL `proto` field and any cross-protocol comparison.
    ///
    /// Mirrors the names BIRD 2 uses in `filter` (`bgp`, `ospf`,
    /// `ospf3`, `babel`, `static`, `direct`). Routes from protocols
    /// BIRD does not model collapse to `"unknown"`.
    ///
    /// This is the canonical string form used by the Filter DSL
    /// (`proto == "bgp"`); the Rust `Debug` form is for diagnostics
    /// only and must not leak into the filter string surface.
    pub fn bird_name(self) -> &'static str {
        match self {
            Self::Bgp => "bgp",
            Self::Ospfv2 => "ospf",
            Self::Ospfv3 => "ospf3",
            Self::Babel => "babel",
            Self::Static => "static",
            Self::Connected => "direct",
            Self::Other(_) => "unknown",
        }
    }

    /// True when `name` selects this protocol in the `show route
    /// protocol <name>` filter: either the BIRD-style spelling
    /// ([`Protocol::bird_name`]) or the daemon's own spelling - the
    /// `proto=` value the `routes` line prints (`Bgp`, `Ospfv2`, ...).
    /// An operator who just read `proto=Bgp` off a `routes` dump can
    /// paste that token into the selector and get an answer instead
    /// of a silently empty view. `Other` routes answer the BIRD
    /// spelling only (`unknown`); their `Debug` form carries the
    /// protocol number and is not a stable selector.
    pub fn matches_selector(self, name: &str) -> bool {
        if self.bird_name() == name {
            return true;
        }
        matches!(
            (self, name),
            (Self::Bgp, "Bgp")
                | (Self::Ospfv2, "Ospfv2")
                | (Self::Ospfv3, "Ospfv3")
                | (Self::Babel, "Babel")
                | (Self::Static, "Static")
                | (Self::Connected, "Connected")
        )
    }
}

/// Admin preference (lower wins). Combines admin distance (left) and
/// intra-protocol metric (right).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Preference {
    pub admin_distance: u32,
    pub metric: u32,
}

impl Preference {
    pub const fn new(admin_distance: u32, metric: u32) -> Self {
        Self {
            admin_distance,
            metric,
        }
    }
}

/// A route entry. Concrete attribute payload is stored as bytes; the
/// per-protocol crate knows how to decode it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub key: RouteKey,
    pub origin: RouteOrigin,
    pub protocol: Protocol,
    pub preference: Preference,
    pub next_hop: Option<crate::addr::IpAddr>,
    pub attributes: crate::attr::Attributes,
    pub age_ms: u64,
    /// BGP Add-Path identifier (RFC 7911): distinguishes multiple paths
    /// to the same prefix advertised over one session. `0` means no
    /// add-path discrimination (the single-path default). On routes learned
    /// from a peer it is the peer's path identifier; on routes advertised
    /// by this speaker it is the identifier this speaker assigned for the
    /// egress session.
    pub path_id: u32,
    /// Operator-assigned route tag (RFC 4271 section 9.1.2 path attribute
    /// space; OSPF external/NSSA LSAs carry it as the 32-bit External Route Tag
    /// per RFC 2328 section A.4.5 / RFC 3101 section 2.3). `None` means no tag
    /// is attached. Set by the `SetTag` policy action and consulted by the OSPF
    /// external-LSA origination path; cross-protocol redistribution pipes also
    /// use this field to carry the source protocol's tag through.
    pub tag: Option<u32>,
}

impl Route {
    /// Whether `self` and `other` describe the same path: every field
    /// but `age_ms`, the arrival timestamp.
    ///
    /// The RIB differentials compare paths with this, so a re-arrival
    /// with unchanged attributes is a no-op - FRR's `bgp_update` takes
    /// the same shape: an unchanged route re-enters neither the
    /// decision-process events nor Adj-RIB-Out. `age_ms` is excluded
    /// because every re-import refreshes it (a soft reconfiguration,
    /// a live re-announcement of an unchanged route), so including it
    /// in the identity would make every unchanged re-arrival look like
    /// a change.
    ///
    /// `path_id` stays in the identity: a peer's Add-Path identifier
    /// (RFC 7911) distinguishes paths, and egress slot assignment
    /// happens on clones after this comparison.
    pub fn same_path(&self, other: &Route) -> bool {
        self.key == other.key
            && self.origin == other.origin
            && self.protocol == other.protocol
            && self.preference == other.preference
            && self.next_hop == other.next_hop
            && self.attributes == other.attributes
            && self.path_id == other.path_id
            && self.tag == other.tag
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The selector accepts the BIRD spelling and the daemon's own
    /// `proto=` spelling for every protocol the daemon can print, and
    /// nothing else: `BGP` is not a case-folded match (neither surface
    /// prints it), and `Other` routes answer the BIRD spelling only.
    #[test]
    fn protocol_selector_accepts_both_spelled_surfaces() {
        let table = [
            (Protocol::Bgp, "bgp", "Bgp"),
            (Protocol::Ospfv2, "ospf", "Ospfv2"),
            (Protocol::Ospfv3, "ospf3", "Ospfv3"),
            (Protocol::Babel, "babel", "Babel"),
            (Protocol::Static, "static", "Static"),
            (Protocol::Connected, "direct", "Connected"),
        ];
        for (proto, bird, daemon) in table {
            assert!(proto.matches_selector(bird), "{proto:?} / {bird}");
            assert!(proto.matches_selector(daemon), "{proto:?} / {daemon}");
            let upper = bird.to_uppercase();
            assert!(!proto.matches_selector(&upper), "{proto:?} / {upper}");
            // Every other protocol's spelling - either surface - must
            // not select this protocol's routes.
            for (other, other_bird, other_daemon) in table {
                if other == proto {
                    continue;
                }
                assert!(
                    !proto.matches_selector(other_bird),
                    "{proto:?} must not match {other:?}'s BIRD spelling"
                );
                assert!(
                    !proto.matches_selector(other_daemon),
                    "{proto:?} must not match {other:?}'s daemon spelling"
                );
            }
        }
        assert!(Protocol::Other(3).matches_selector("unknown"));
        assert!(!Protocol::Other(3).matches_selector("Other(3)"));
    }
}
