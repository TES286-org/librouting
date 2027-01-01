//! Layer-3 router instance.
//!
//! [`DefaultRouter`] ties together protocol sessions, the Loc-RIB, the policy
//! engine, and the timer queue. The embedder drives it via
//! [`DefaultRouter::tick`] + [`DefaultRouter::feed_input`] +
//! [`DefaultRouter::poll_events`].

pub mod connection;
pub mod event;
pub mod event_bus;
pub mod instance;
pub mod redistribution;
pub mod session;

pub use event::{EventSink, OspfGraceEvent, RouterEvent};
pub use event_bus::{EventBus, EventSubscriber};
pub use instance::{
    AggregateOptions, BabelNeighborInfo, BabelRouteInfo, DefaultRouter, OrfTxEntry,
    OspfNeighborInfo, PeerHealthLookup, RouterInstance,
};
pub use redistribution::{MetricPolicy, RedistributionPipe};
pub use session::{
    OspfAreaType, OspfNetworkType, Session, SessionConfig, SessionEndpoints, SessionErrorKind,
    SessionHandle, SessionKind, SessionStats, SessionSummary,
};
