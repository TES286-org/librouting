//! Daemon-published protocol snapshots for the BIRD-style `show`
//! command family.
//!
//! The router's [`DefaultRouter`](lr_router::DefaultRouter) owns the
//! protocol state (neighbour FSMs, LSDBs, Babel route caches), but some
//! operational data lives only in the daemon: OSPF interface names and
//! timers, the Babel interface's kernel link state and next hops. The
//! daemons publish that slice here from their main-loop pass; `show`
//! joins it with the router's public inspection APIs.
//!
//! The registry is [`Arc`]-shared between the engine thread (writer)
//! and the runtime API thread (reader). Each snapshot is replaced
//! whole under a `Mutex`, so a reader never observes a half-updated
//! interface list.

use std::sync::Mutex;

/// OSPF interface state published by one daemon.
#[derive(Debug, Clone, Default)]
pub struct OspfIfaceView {
    /// Kernel interface name.
    pub name: String,
    /// Area ID.
    pub area: u32,
    /// Interface FSM state name (`DR`, `Backup`, `DR-Other`, `Waiting`,
    /// `PointToPoint`).
    pub state: String,
    /// Network type name (`broadcast` / `point-to-point`).
    pub network_type: String,
    /// Interface cost (RFC 2328 section A.2).
    pub cost: u16,
    /// Router priority.
    pub priority: u8,
    /// HelloInterval in seconds.
    pub hello_interval: u16,
    /// RouterDeadInterval in seconds.
    pub dead_interval: u32,
    /// RxmtInterval in milliseconds.
    pub rxmt_interval_ms: u64,
    /// Elected Designated Router.
    pub dr: u32,
    /// Elected Backup Designated Router.
    pub bdr: u32,
    /// Interface addresses (v2) or link-local / prefixes (v3).
    pub addresses: Vec<String>,
    /// Last Hello sent (ms on the daemon clock).
    pub last_hello_ms: u64,
    /// Neighbours heard on this interface.
    pub heard: Vec<OspfHeardView>,
}

/// One neighbour heard in a Hello on an OSPF interface.
#[derive(Debug, Clone, Default)]
pub struct OspfHeardView {
    /// Neighbour Router-ID.
    pub router_id: u32,
    /// Neighbour address on the segment (v2 IP / v3 link-local).
    pub address: String,
    /// Neighbour Router Priority.
    pub priority: u8,
    /// DR the neighbour claims.
    pub stated_dr: u32,
    /// BDR the neighbour claims.
    pub stated_bdr: u32,
    /// Last Hello heard (ms on the daemon clock).
    pub last_ms: u64,
    /// Whether the neighbour lists this router (state >= 2-Way).
    pub bidirectional: bool,
    /// The router session carrying this adjacency, when it exists.
    pub session: Option<u64>,
}

/// OSPF snapshot published by the v2 or v3 daemon.
#[derive(Debug, Clone, Default)]
pub struct OspfViews {
    /// False until the daemon publishes its first snapshot.
    pub present: bool,
    /// Protocol name (`ospf` or `ospf3`).
    pub protocol: &'static str,
    /// OSPF Router-ID.
    pub router_id: u32,
    /// Daemon clock at publication (ms); used for dead-time countdowns.
    pub now_ms: u64,
    /// Configured interfaces.
    pub interfaces: Vec<OspfIfaceView>,
}

/// Babel interface metadata published by the Babel daemon.
#[derive(Debug, Clone, Default)]
pub struct BabelIfaceView {
    /// Kernel interface name (empty on the manual single-socket path).
    pub name: String,
    /// The Babel session riding this interface.
    pub session: u64,
    /// Hello interval in milliseconds.
    pub hello_interval_ms: u64,
    /// Update interval in milliseconds.
    pub update_interval_ms: u64,
    /// Configured reception cost.
    pub rxcost: u16,
    /// RTT penalty ceiling (`0` = disabled).
    pub rtt_cost: u16,
    /// Whether the interface's link is up (the `check link` state).
    pub link_up: bool,
    /// Kernel interface index (`0` when unresolved).
    pub if_index: u32,
    /// Local source addresses on this interface.
    pub local_addresses: Vec<String>,
    /// Explicit IPv4 next-hop override.
    pub next_hop_v4: Option<String>,
    /// Explicit IPv6 next-hop override.
    pub next_hop_v6: Option<String>,
}

/// Babel snapshot published by the Babel daemon.
#[derive(Debug, Clone, Default)]
pub struct BabelViews {
    /// False until the daemon publishes its first snapshot.
    pub present: bool,
    /// Daemon clock at publication (ms).
    pub now_ms: u64,
    /// Configured interfaces.
    pub interfaces: Vec<BabelIfaceView>,
}

/// Shared, mutable protocol snapshots for the runtime API.
#[derive(Default)]
pub struct ProtoViews {
    ospf: Mutex<OspfViews>,
    babel: Mutex<BabelViews>,
}

impl ProtoViews {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the OSPF snapshot (v2 and v3 daemons both write here;
    /// a process runs one OSPF engine at a time).
    pub fn publish_ospf(&self, views: OspfViews) {
        *self.ospf.lock().unwrap() = views;
    }

    /// Read the latest OSPF snapshot.
    pub fn ospf(&self) -> OspfViews {
        self.ospf.lock().unwrap().clone()
    }

    /// Replace the Babel snapshot.
    pub fn publish_babel(&self, views: BabelViews) {
        *self.babel.lock().unwrap() = views;
    }

    /// Read the latest Babel snapshot.
    pub fn babel(&self) -> BabelViews {
        self.babel.lock().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_registry_reports_no_protocol() {
        let views = ProtoViews::new();
        assert!(!views.ospf().present);
        assert!(!views.babel().present);
        assert!(views.ospf().interfaces.is_empty());
        assert!(views.babel().interfaces.is_empty());
    }

    #[test]
    fn publish_replaces_the_whole_snapshot() {
        let views = ProtoViews::new();
        views.publish_ospf(OspfViews {
            present: true,
            protocol: "ospf",
            router_id: 0x0a00_0001,
            now_ms: 0,
            interfaces: vec![OspfIfaceView {
                name: "eth0".into(),
                area: 0,
                ..OspfIfaceView::default()
            }],
        });
        let first = views.ospf();
        assert!(first.present);
        assert_eq!(first.interfaces[0].name, "eth0");

        views.publish_ospf(OspfViews {
            present: true,
            protocol: "ospf",
            router_id: 0x0a00_0002,
            now_ms: 1,
            interfaces: Vec::new(),
        });
        let second = views.ospf();
        assert_eq!(second.router_id, 0x0a00_0002);
        assert!(second.interfaces.is_empty());
    }
}
