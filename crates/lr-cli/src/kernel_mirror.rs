//! The kernel FIB mirror and the daemon's ticker thread.
//!
//! The Loc-RIB -> kernel FIB path runs on its own thread
//! ([`KernelMirrorThread`]) subscribed to the daemon's event bus, so
//! kernel route I/O (netlink writes, the IP Helper calls) never
//! happens under the router's writer lock. [`spawn_ticker`] is the
//! daemon's sole publisher of router events: it drives the router
//! clock every 50 ms, drains `poll_events` under the write lock, then
//! logs and publishes every event to the bus after releasing it.

use core::str::FromStr;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant as WallClock};

use lr_core::addr::{IpAddr, Prefix};
use lr_osroute::OsRouteTable;
use lr_router::{RouterEvent, RouterInstance};

use super::{log_event, BgplsDriver, Runtime};
use crate::daemon_config::DaemonConfig;
use crate::Component;

/// The kernel-mirror thread: the
/// Loc-RIB -> kernel FIB path runs on its own thread subscribed to the
/// daemon's [`EventBus`], so kernel route I/O (netlink writes, the
/// IP Helper calls) never happens under the router's writer lock -
/// before the wiring the ticker applied the mirror inline while
/// holding `router.write()`, and a slow kernel stalled every session
/// pump.
///
/// The thread drains the bus in receive order; a batch the publisher
/// published between two `recv`s applies in publish order (the bus is
/// per-subscriber FIFO). The daemon has one publisher - the ticker
/// that drains `poll_events` - except the OSPF standalone daemons,
/// whose main loops also drain and publish; there the two publishers
/// interleave only between their own batches, so per-key
/// install-then-withdraw order is preserved within a publisher and
/// keyed installs are idempotent across publishers (the kernel
/// replace semantics both BIRD and FRR rely on too).
///
/// [`EventBus::close`] is the exit signal: after the daemon's exit
/// path publishes its last events and closes the bus, the mirror
/// drains its queue, observes `Disconnected`, and exits -
/// [`KernelMirrorThread::close_and_join`] then returns, so the
/// daemon's main thread knows every accepted route event was applied
/// (the shutdown withdrawals included) before the process exits.
pub(crate) struct KernelMirrorThread {
    bus: lr_router::event_bus::EventBus,
    join: Mutex<Option<thread::JoinHandle<()>>>,
}

/// The ticker's drop-watch handoff to the mirror thread: set when the
/// bus's drop counter rose, cleared by the mirror when it runs the
/// full Loc-RIB vs FIB reconciliation. Relaxed ordering is enough -
/// the flag is a hint, not a lock: a set that lands after a check is
/// picked up by the next 50 ms idle pass, and a reconciliation that
/// races more drops simply runs again.
pub(crate) type ResyncFlag = Arc<std::sync::atomic::AtomicBool>;

impl KernelMirrorThread {
    /// Spawn the mirror thread. The subscription happens *before* the
    /// caller starts publishing (spawn the ticker right after this
    /// call, before anything that can produce router events) - the
    /// router accumulates its events in `pending_events` until
    /// `poll_events` drains them, so a subscriber that exists before
    /// the first drain misses nothing.
    fn spawn(
        bus: lr_router::event_bus::EventBus,
        install_kernel: bool,
        kernel_filter: Option<crate::daemon_policy::KernelFilter>,
        prefsrc: KernelPrefsrc,
        rib: Option<Arc<lr_rib::LocRib>>,
        resync_requested: ResyncFlag,
    ) -> Arc<Self> {
        let rx = bus.subscribe();
        let thread_bus = bus.clone();
        let handle = thread::Builder::new()
            .name("lr-kernel-mirror".into())
            .spawn(move || {
                let mut mirror = KernelMirror::new(install_kernel, kernel_filter, prefsrc);
                let mut last_retry = WallClock::now();
                loop {
                    match rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(ev) => mirror.apply(std::slice::from_ref(&ev)),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            if thread_bus.is_closed() {
                                // Drained and closed: exit. `recv_timeout`
                                // returns `Disconnected` (not `Timeout`)
                                // when the queue is empty and the senders
                                // are gone, so reaching here means the
                                // queue still held events at the last
                                // wake - loop once more.
                                continue;
                            }
                            // A drop the ticker observed asked for a full
                            // Loc-RIB vs FIB diff - run it once the
                            // queue is drained, so the reconciliation
                            // starts from the state every surviving
                            // event produced.
                            if resync_requested.swap(false, Ordering::Relaxed) {
                                if let Some(rib) = rib.as_ref() {
                                    log_info!(
                                        Component::Osroute,
                                        "mirror: event bus drops detected - \
                                         reconciling the kernel FIB against the Loc-RIB"
                                    );
                                    mirror.reconcile(rib);
                                }
                            }
                            // Deferred installs (next hop not in the FIB
                            // yet) are retried once a second - a BGP full
                            // table can race the IGP/Babel underlay.
                            if last_retry.elapsed() >= Duration::from_secs(1) {
                                mirror.retry_pending();
                                last_retry = WallClock::now();
                            }
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            // Queue drained and every sender dropped
                            // (`close`): exit.
                            break;
                        }
                    }
                }
            })
            .expect("spawn kernel mirror thread");
        Arc::new(Self {
            bus,
            join: Mutex::new(Some(handle)),
        })
    }

    /// Close the bus and wait for the mirror thread to drain its
    /// queue and exit. Idempotent. The daemon's exit path calls this
    /// after its last publish; returning means every accepted route
    /// event has been applied to the kernel.
    pub(crate) fn close_and_join(&self) {
        self.bus.close();
        if let Some(handle) = self.join.lock().unwrap().take() {
            let _ = handle.join();
        }
    }
}

/// The ticker thread: the daemon's sole publisher of router events.
/// Drives the router clock every 50 ms, drains `poll_events` under the
/// write lock, then logs and publishes every event to the
/// [`EventBus`] *after* releasing it. Keeping event consumption on
/// one thread preserves Loc-RIB ordering across concurrently pumped
/// sessions; publishing after the lock keeps the publisher's own
/// ordering intact while no consumer work (logging, kernel I/O on the
/// mirror thread) holds the writer lock. During shutdown it keeps
/// draining until the live session threads have flushed their close
/// NOTIFICATIONs, so withdrawal events (and their kernel route
/// deletions) are not lost.
///
/// The kernel mirror runs on its own subscribed thread
/// ([`KernelMirrorThread`]) - see its docs for the ordering and
/// shutdown contract.
///
/// When the BGP-LS slot holds a driver, the ticker additionally polls
/// each configured OSPF area's `topology_version` once per pass and
/// runs the BGP-LS projection's incremental republish driver on
/// change. The driver state (per-area `topology_version` cache and
/// the last projected NLRI set) lives inside the [`BgplsDriver`]
/// behind the shared `bgp_ls_slot` - the ticker polls the slot every
/// pass, so a speaker-identity reload that swaps the driver takes
/// effect at the next tick without restarting the ticker.
///
/// The caller owns the returned join handle and MUST join it at
/// shutdown before [`Runtime::shutdown_event_bus`] - the handle's
/// drop detaches the thread (same as before the bus wiring), but a
/// joined ticker guarantees the final drain (the
/// `flush_rib_for_shutdown` withdrawals) was published before the bus
/// closes.
pub(crate) fn spawn_ticker(
    rt: &Arc<Runtime>,
    cfg: &DaemonConfig,
    live: Arc<AtomicUsize>,
    bgp_ls_slot: Arc<Mutex<Option<BgplsDriver>>>,
) -> Result<thread::JoinHandle<()>, String> {
    // Compile the kernel FIB export policy before the mirror thread
    // starts: a bad filter name or body fails startup, like every
    // other filter wiring (BIRD refuses to start the kernel protocol
    // too). `Runtime::roa_store` is populated by the BGP path and
    // absent in OSPF/Babel-only daemons; an empty store keeps
    // `roa.state` deterministic there.
    let empty_roa;
    let roa = match rt.roa_store.as_ref() {
        Some(store) => store,
        None => {
            empty_roa = std::sync::Arc::new(lr_bgp::RoaStore::new());
            &empty_roa
        }
    };
    let kernel_filter = crate::daemon_policy::build_kernel_filter(cfg, roa)?;
    // Subscribe the mirror before the loop starts polling: the
    // router holds events in `pending_events` until the first
    // `poll_events`, so the mirror sees every event from the first
    // drain on. Stash the handle on the runtime so the daemon's exit
    // path can close the bus and join the mirror.
    // The preferred source (BIRD `krt_prefsrc`) the mirror stamps on
    // mirrored FIB rows: the daemon config's `local_address` /
    // `local_address_v6` - see [`KernelPrefsrc`].
    let prefsrc = KernelPrefsrc::from_config(cfg);
    // The shared Loc-RIB handle the mirror's reconciliation reads (the
    // same one the runtime API and metrics use - never the router's
    // writer lock) and the flag that asks for a reconciliation.
    let rib = rt.router.read().unwrap().rib_handle();
    let resync_requested: ResyncFlag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _ = rt.kernel_mirror.set(KernelMirrorThread::spawn(
        rt.event_bus.clone(),
        cfg.install_kernel,
        kernel_filter,
        prefsrc,
        Some(Arc::clone(&rib)),
        Arc::clone(&resync_requested),
    ));
    let rt = Arc::clone(rt);
    Ok(thread::Builder::new()
        .name("lr-ticker".into())
        .spawn(move || {
            let bgp_ls_slot = bgp_ls_slot;
            let start = WallClock::now();
            // The publisher's own view of its subscribers' health: the
            // drop counter only moves when a subscriber's queue was
            // full, and this watcher turns that into the log line an
            // operator reads before any scraper is configured.
            let mut drop_watcher = EventBusDropWatcher::new();
            let mut last_drops_seen = 0u64;
            loop {
                let shutting_down = !rt.running.load(Ordering::Relaxed);
                if shutting_down && live.load(Ordering::Relaxed) == 0 {
                    break;
                }
                let now_ms = start.elapsed().as_millis() as u64;
                let events = {
                    let mut r = rt.router.write().unwrap();
                    r.tick(lr_core::time::Instant(now_ms));
                    let events = r.poll_events();
                    // RFC 7752 BGP-LS projection driver (issue #60
                    // daemon wiring). After the router's tick has
                    // applied OSPF LSDB changes (the topology_version
                    // bump happens inside `tick` for timer-driven
                    // refresh and inside `feed_input` for network
                    // input), poll each configured area and republish
                    // the diff. Skip when no driver is configured (the
                    // common case: a BGP-only or Babel-only daemon).
                    // The driver lives behind the shared slot so a
                    // speaker-identity reload can swap it (a fresh
                    // driver re-projects every node descriptor with
                    // the fresh AS); the lock is held for the tick
                    // call only, never across an iteration boundary.
                    if let Some(driver) = bgp_ls_slot.lock().unwrap().as_mut() {
                        driver.tick(&mut r);
                    }
                    events
                };
                publish_and_log(&rt.event_bus, events);
                let dropped = rt.event_bus.dropped_total();
                drop_watcher.observe(dropped, rt.event_bus.published_total(), WallClock::now());
                // Drops mean the mirror lost installs or withdrawals:
                // ask for a full Loc-RIB vs FIB reconciliation, which
                // the mirror runs once it has drained what survived.
                // The ticker's own loop is the only other reader of
                // the counter, so the rise detection needs no lock.
                if dropped > last_drops_seen {
                    resync_requested.store(true, Ordering::Relaxed);
                }
                last_drops_seen = dropped;
                if shutting_down {
                    // Bounded shutdown cadence: the main thread exits the
                    // process after its grace period regardless.
                    thread::sleep(Duration::from_millis(10));
                } else {
                    thread::sleep(Duration::from_millis(50));
                }
            }
            // Final drain: the last events queued by closing sessions.
            {
                let mut r = rt.router.write().unwrap();
                // Shutdown withdrawal: everything this daemon installed
                // into the kernel FIB goes away with it (BIRD's krt does
                // the same on stop unless `persist` is configured;
                // babeld removes its routes at exit). Without this a
                // crashed or restarted daemon left stale babel/static
                // routes in the table - a silent blackhole after the
                // next restart re-adds only its own set.
                r.flush_rib_for_shutdown();
                let events = r.poll_events();
                drop(r);
                publish_and_log(&rt.event_bus, events);
            }
            // The bus stays open: the owning daemon mode closes it
            // (after any final publishes of its own) and joins the
            // mirror thread - see `Runtime::shutdown_event_bus`.
        })
        .expect("spawn ticker thread"))
}

/// Log one event and hand it to every bus subscriber. Called by the
/// threads that drain `poll_events` - the ticker (BGP/Babel and the
/// multi-protocol supervisor) and the OSPF main loops. Logging keeps
/// its place in the batch order; the publish is a bounded
/// `try_send` per subscriber, never blocking the publisher.
pub(crate) fn publish_and_log(bus: &lr_router::event_bus::EventBus, events: Vec<RouterEvent>) {
    for ev in events {
        log_event(&ev);
        bus.publish(ev);
    }
}

/// Minimum wall time between two event-bus drop logs while drops
/// continue. A stuck subscriber drops on every publish, so an
/// unlatched log line would repeat once per 50 ms ticker pass.
const BUS_DROP_LOG_INTERVAL: Duration = Duration::from_secs(30);

/// Turn the event bus's drop counter into a rate-limited log line.
///
/// `EventBus::publish` drops an event on a subscriber whose queue is
/// full and counts it in `dropped_total`, but nothing ever reads
/// that counter back unless a metrics scraper happens to be pointed
/// at the daemon. The daemon's one subscriber is the kernel-mirror
/// thread, so a rising counter means kernel route I/O stalled the
/// mirror long enough to lose events - the FIB the kernel holds
/// diverged from the Loc-RIB. The ticker arms the mirror's full
/// reconciliation on the same rise (see [`ResyncFlag`]), which
/// repairs the divergence once the mirror drains its queue; the log
/// line tells the operator why the mirror is about to re-apply the
/// whole table, and stays the place to look before configuring a
/// scraper.
///
/// The watcher remembers the last count it saw and the last time it
/// spoke: the first drop logs immediately, sustained drops speak at
/// most once per [`BUS_DROP_LOG_INTERVAL`], and a counter that holds
/// steady stays silent. `observe` takes the counters (and the clock)
/// as arguments so the tests can drive the cadence without sleeping.
pub(crate) struct EventBusDropWatcher {
    last_seen: u64,
    last_log: Option<WallClock>,
}

impl EventBusDropWatcher {
    pub(crate) fn new() -> Self {
        Self {
            last_seen: 0,
            last_log: None,
        }
    }

    /// Compare `dropped_total` against the last observed value and
    /// log a warning when new drops appeared. `published_total`
    /// rides along for context (a drop rate is meaningless without
    /// the publish rate). Returns `true` when a line was logged.
    pub(crate) fn observe(
        &mut self,
        dropped_total: u64,
        published_total: u64,
        now: WallClock,
    ) -> bool {
        if dropped_total == 0 || dropped_total == self.last_seen {
            return false;
        }
        if let Some(last_log) = self.last_log {
            if now.duration_since(last_log) < BUS_DROP_LOG_INTERVAL {
                // Drops continue but the log already spoke: track the
                // count and stay quiet. The next line comes either
                // after the interval or never, if the subscriber
                // caught up.
                self.last_seen = dropped_total;
                return false;
            }
        }
        self.last_seen = dropped_total;
        self.last_log = Some(now);
        log_warn!(
            crate::Component::Daemon,
            "event bus dropped {} publish(es) ({} published so far); a \
             subscriber is not keeping up - the kernel FIB mirror will \
             reconcile against the Loc-RIB to repair the missed changes",
            dropped_total,
            published_total
        );
        true
    }
}

impl Default for EventBusDropWatcher {
    fn default() -> Self {
        Self::new()
    }
}

/// The private `lr-bgp` attribute tag that carries an RFC 8277 label
/// stack through the Loc-RIB (never transmitted on the wire).
pub(crate) const LR_MPLS_LABEL_STACK_TAG: u8 = 255; // pinned to AttrType::LrMplsLabelStack by a test

/// Next-hop addresses learned from protocol traffic, mapped to the
/// outgoing interface index the protocol decided they egress
/// (the OSPFv3 daemon writes as it hears peers; the Babel transport
/// writes the peer's addresses and every NextHop TLV the peer
/// advertises; the kernel mirror reads at install time).
///
/// Two next-hop shapes need this registry, and plain `Route`s carry
/// no ifindex to serve either:
///
/// * a **link-local IPv6 gateway** is only routable *through* a
///   specific interface - Linux netlink refuses RTM_NEWROUTE with a
///   link-local RTA_GATEWAY and no RTA_OIF (EINVAL), and Windows'
///   `GetBestRoute2` cannot resolve an unscoped link-local at all;
/// * a **v4 next hop over v6 transport** (RFC 5549-shaped Babel: AE 1
///   Updates with a v4 NextHop TLV) is on-link on the *session's*
///   interface only - the kernel's own longest-prefix resolution can
///   land it on an unrelated adapter (the rc.4 Windows defect: an
///   APIPA 169.254.0.0/16 connected route on another NIC captured the
///   tunnel peer's next hop, every learned route egressed the wrong
///   adapter and the BGP sessions above them looped). babeld installs
///   kernel routes through `neigh->ifp` for exactly this reason; the
///   registry is lr's equivalent.
pub(crate) static NEXTHOP_OIFS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::BTreeMap<IpAddr, u32>>,
> = std::sync::OnceLock::new();

/// Record that `next_hop` egresses `if_index`. Overwrites a stale
/// mapping (a peer that changed its advertised next hop); inserting
/// a different interface for an address the protocol never re-announced
/// is the embedder's contract, not this map's.
pub(crate) fn register_nexthop_oif(next_hop: IpAddr, if_index: u32) {
    if if_index == 0 {
        return; // 0 means "unresolved" - never pin
    }
    if let Ok(mut m) = nexthop_oifs().lock() {
        m.insert(next_hop, if_index);
    }
}

/// The egress interface the protocols registered for `next_hop`, if
/// any. `0` (unresolved) when no protocol has claimed the address -
/// the mirror then leaves the choice to the kernel.
pub(crate) fn nexthop_oif(next_hop: &IpAddr) -> u32 {
    nexthop_oifs()
        .lock()
        .ok()
        .and_then(|m| m.get(next_hop).copied())
        .filter(|i| *i != 0)
        .unwrap_or(0)
}

pub(crate) fn nexthop_oifs() -> &'static std::sync::Mutex<std::collections::BTreeMap<IpAddr, u32>> {
    NEXTHOP_OIFS.get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
}

/// Linux loopback is always ifindex 1 inside a network namespace: the
/// loopback device registers at netns creation before any other device.
/// The LSP tail (pop, no via) needs that device for local delivery.
#[cfg(target_os = "linux")]
pub(crate) const LO_IF_INDEX: u32 = 1;

/// What the kernel dataplane should do for a Loc-RIB best route
/// (RFC 8277 BGP-LU -> Linux MPLS, W3-extra.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LspDecision {
    /// LSP **tail**: a locally originated labelled route carries the
    /// label remote peers use to reach the prefix - install the AF_MPLS
    /// pop route (in-label -> `lo`, local delivery; PHP-style tails
    /// originate implicit-null instead and never take this branch).
    PopLocal(lr_mpls::Label),
    /// LSP **head**: a peer-advertised labelled route - install the
    /// encap route pushing `stack` toward the BGP next hop, so locally
    /// generated / forwarded IP traffic enters the LSP.
    Push(lr_mpls::LabelStack),
    /// Nothing labelled: plain IP install (or nothing).
    Plain,
}

/// Classify a best route for the LSP mirror. Pure - no I/O.
///
/// The label stack rides the private `LrMplsLabelStack` attribute the
/// protocol layer attaches to BGP-LU routes (both originated and
/// received). An implicit-null top label (3, RFC 3032 section 2.1) means
/// penultimate-hop popping: the head must NOT push, plain forwarding is
/// correct. Received routes without a resolvable next hop are left
/// alone - there is nothing to point the encap route at.
pub(crate) fn lsp_decision(route: &lr_core::rib::Route) -> LspDecision {
    let Some(attr) = route
        .attributes
        .get(lr_core::attr::AttrTag(LR_MPLS_LABEL_STACK_TAG))
    else {
        return LspDecision::Plain;
    };
    let Ok(stack) = lr_mpls::LabelStack::decode_4octet(attr.value) else {
        return LspDecision::Plain;
    };
    let Some(top) = stack.labels().first() else {
        return LspDecision::Plain;
    };
    if top.value == lr_mpls::Label::IMPLICIT_NULL.value {
        return LspDecision::Plain; // PHP: forward unlabeled
    }
    if route.origin.proto == 2 {
        // Locally originated: this node is the LSP tail.
        return LspDecision::PopLocal(lr_mpls::Label::new_value(top.value));
    }
    if route.next_hop.is_some() {
        return LspDecision::Push(stack);
    }
    LspDecision::Plain
}

/// Mirrors Loc-RIB best routes into the kernel: the plain IP FIB (best
/// effort, failures retried on the next event) and - when the kernel
/// has MPLS routing enabled (Linux `mpls_router`) - the RFC 8277 LSP
/// endpoints for labelled routes: a pop route per locally originated
/// label (tail) and an encap route per received labelled prefix (head).
/// Withdrawals reverse both halves.
pub(crate) struct KernelMirror {
    pub(crate) ip_table:
        Option<Box<dyn lr_osroute::OsRouteTable<Error = lr_osroute::OsRouteError>>>,
    /// Prefixes the kernel itself owns - connected routes (`proto
    /// kernel` / `RouteProtocolLocal`), scanned once at connect. A
    /// learned route for the *exact* same prefix would atomically
    /// REPLACE the connected row (`NLM_F_REPLACE` / the IP Helper's
    /// delete+recreate), severing the link its own gateway resolves
    /// over - observed live: a peer re-advertising the link's subnet
    /// (`169.254.6.0/24 via 169.254.6.2`) replaced the on-link route
    /// and every later install failed with ENETUNREACH. BIRD and FRR
    /// keep the connected route because it wins preference 0; lr's
    /// Loc-RIB has no connected import, so the mirror refuses the
    /// install instead.
    pub(crate) connected: std::collections::HashSet<Prefix>,
    /// Compiled `[kernel] export_filter`, if any. A rejected route is
    /// never installed - the FIB half of BIRD's `protocol kernel {
    /// export filter ...; }`. Connected routes bypass it: they are the
    /// kernel's own rows and are skipped before this check.
    pub(crate) kernel_filter: Option<crate::daemon_policy::KernelFilter>,
    /// Preferred source (BIRD `krt_prefsrc`) stamped on the mirrored
    /// FIB rows - the per-family `local_address` / `local_address_v6`
    /// pair (see [`KernelPrefsrc`]). The mirror picks the entry by the
    /// FIB row's family.
    pub(crate) prefsrc: KernelPrefsrc,
    /// Plain IP prefixes this mirror actually installed. `RouteWithdrawn`
    /// carries only the key, and some Loc-RIB entries never reach the
    /// kernel on purpose (connected prefixes, filtered routes,
    /// aggregates without a gateway). Deleting unconditionally would
    /// remove a row this process does not own - including the kernel's
    /// connected row for a prefix whose Loc-RIB entry was replaced by
    /// a learned path.
    pub(crate) installed: std::collections::HashSet<Prefix>,
    /// Installs whose next hop had no FIB route yet (`ENETUNREACH`) -
    /// typically a BGP full table arriving before the IGP/Babel underlay
    /// has converged (or while the underlay is re-converging). The route
    /// is retried on the mirror thread's idle timer; a withdrawal drops
    /// the pending entry.
    pub(crate) pending: HashMap<Prefix, (IpAddr, lr_core::rib::Protocol)>,
    /// Locally originated in-labels currently installed, keyed by
    /// prefix - `RouteWithdrawn` carries only the key, so the tail half
    /// needs this side table to know which label to delete.
    #[cfg(target_os = "linux")]
    pub(crate) tails: HashMap<Prefix, lr_mpls::Label>,
    /// Received-label prefixes whose MPLS encap route this mirror
    /// installed, keyed by prefix - the head half of the LSP
    /// bookkeeping `tails` keeps for the tail half. `RouteWithdrawn`
    /// carries only the key, so the withdraw arm needs this side table
    /// to know which prefixes owe a `delete_encap_route` - the plain
    /// row was never installed for them (the install arm set
    /// `mirrored` and skipped it), so the `installed` set cannot
    /// cover them. Mutually exclusive with `installed` by construction:
    /// every install-success path clears the other set, so a best-path
    /// shape transition (labelled -> unlabelled or the reverse) cannot
    /// leave a stale marker that a later withdrawal turns into a
    /// spurious delete of the wrong shape.
    #[cfg(target_os = "linux")]
    pub(crate) heads: std::collections::HashSet<Prefix>,
    #[cfg(target_os = "linux")]
    pub(crate) mpls: Option<lr_osroute::mpls_route::MplsNetlink>,
}

/// The per-family preferred source (BIRD `krt_prefsrc`) the kernel
/// mirror stamps on the FIB rows it installs - the Linux `RTA_PREFSRC`
/// counterpart of the daemon config's `[bgp] local_address` and
/// `local_address_v6`. BIRD's `protocol kernel` sets
/// `krt_prefsrc = MAIN_V4` / `MAIN_V6` on every FIB-exported route via
/// its export filter; lr has no filter DSL for FIB attributes, so the
/// daemon applies its configured local addresses directly
/// ([`KernelPrefsrc::from_config`]).
///
/// `v4` is used for IPv4 rows (including the RFC 5549 shape - an IPv4
/// prefix over an IPv6 next hop), `v6` for IPv6 rows; an unset family
/// installs no preferred source and the kernel picks one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct KernelPrefsrc {
    pub v4: Option<IpAddr>,
    pub v6: Option<IpAddr>,
}

impl KernelPrefsrc {
    /// Parse the daemon config's `local_address` (v4 rows) and
    /// `local_address_v6` (v6 rows), dropping a value whose address
    /// family does not match its slot: the kernel requires the
    /// preferred source to be same-family as the FIB row, so a v4
    /// `local_address` is not one for a v6 row. `local_address` falls
    /// back to a v6 value when `local_address_v6` is unset - the same
    /// family-matching order [`originate_next_hop`] uses.
    pub(crate) fn from_config(cfg: &DaemonConfig) -> Self {
        fn parse(s: Option<&str>, want_v6: bool) -> Option<IpAddr> {
            let ip = IpAddr::from_str(s?).ok()?;
            (ip.is_ipv6() == want_v6).then_some(ip)
        }
        Self {
            v4: parse(cfg.local_address.as_deref(), false),
            v6: parse(cfg.local_address_v6.as_deref(), true)
                .or_else(|| parse(cfg.local_address.as_deref(), true)),
        }
    }

    /// The preferred source of a FIB row of the given prefix.
    fn for_prefix(&self, prefix: &Prefix) -> Option<IpAddr> {
        match prefix.addr {
            IpAddr::V4(_) => self.v4,
            IpAddr::V6(_) => self.v6,
        }
    }
}

impl KernelMirror {
    pub(crate) fn new(
        install_kernel: bool,
        kernel_filter: Option<crate::daemon_policy::KernelFilter>,
        prefsrc: KernelPrefsrc,
    ) -> Self {
        let mut ip_table = None;
        let mut connected = std::collections::HashSet::new();
        #[cfg(target_os = "linux")]
        let mut mpls = None;
        if install_kernel {
            match lr_osroute::SystemRouteTable::connect() {
                Ok(t) => {
                    log_info!(
                        Component::Osroute,
                        "os route table connected - installing kernel routes"
                    );
                    let mut t = t;
                    // Snapshot the kernel-owned (connected) prefixes the
                    // mirror must never replace - see `connected`.
                    match t.list_routes() {
                        Ok(rows) => {
                            for row in rows {
                                if row.protocol == lr_core::rib::Protocol::Connected {
                                    connected.insert(row.prefix);
                                }
                            }
                        }
                        Err(e) => log_warn!(
                            Component::Osroute,
                            "initial FIB scan failed ({e}); connected-route protection off"
                        ),
                    }
                    ip_table = Some(Box::new(t)
                        as Box<dyn lr_osroute::OsRouteTable<Error = lr_osroute::OsRouteError>>);
                }
                Err(e) => log_warn!(
                    Component::Osroute,
                    "os route table unavailable ({e}); kernel install disabled"
                ),
            }
            // Also seed `connected` with the host's own interface
            // addresses (host-scope /32 for v4, /128 for v6). The
            // kernel holds these as local-delivery routes that win
            // over any main-table row, but the FIB scan above does
            // not always surface them - Linux's `RTM_GETROUTE` with
            // `RT_TABLE_MAIN` skips the local table (RTN_LOCAL rows
            // live in table 255). Without this enumeration a static
            // blackhole for an own address (`route <own-ip>/32
            // next_hop "blackhole"`) would install a parallel
            // main-table row that, on Windows, shadows the local
            // delivery route and drops inbound SYNs to the daemon's
            // own listener. The skip in `apply` relies on this set
            // containing the assigned /32s.
            match lr_osroute::ospf_transport::list_interfaces() {
                Ok(ifaces) => {
                    for iface in ifaces {
                        for v4 in &iface.v4 {
                            connected.insert(Prefix::new_v4(v4.octets(), 32));
                        }
                        for v6 in &iface.v6 {
                            connected.insert(Prefix::new_v6(v6.octets(), 128));
                        }
                    }
                }
                Err(e) => log_warn!(
                    Component::Osroute,
                    "interface enumeration failed ({e}); own-IP blackhole skip disabled"
                ),
            }
            #[cfg(target_os = "linux")]
            match lr_osroute::mpls_route::MplsNetlink::connect() {
                Ok(t) => {
                    log_info!(
                        Component::Osroute,
                        "mpls route table connected - installing BGP-LU LSPs"
                    );
                    mpls = Some(t);
                }
                Err(e) => log_warn!(
                    Component::Osroute,
                    "mpls route table unavailable ({e}); LSP install disabled"
                ),
            }
        }
        Self {
            ip_table,
            connected,
            kernel_filter,
            prefsrc,
            installed: std::collections::HashSet::new(),
            pending: HashMap::new(),
            #[cfg(target_os = "linux")]
            tails: HashMap::new(),
            #[cfg(target_os = "linux")]
            heads: std::collections::HashSet::new(),
            #[cfg(target_os = "linux")]
            mpls,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_ip_table(
        ip_table: Box<dyn lr_osroute::OsRouteTable<Error = lr_osroute::OsRouteError>>,
    ) -> Self {
        Self::with_ip_table_and_filter(ip_table, None)
    }

    /// Test helper with a mirror that stamps `prefsrc` on installs.
    #[cfg(test)]
    pub(crate) fn with_ip_table_and_prefsrc(
        ip_table: Box<dyn lr_osroute::OsRouteTable<Error = lr_osroute::OsRouteError>>,
        prefsrc: KernelPrefsrc,
    ) -> Self {
        let mut mirror = Self::with_ip_table(ip_table);
        mirror.prefsrc = prefsrc;
        mirror
    }

    #[cfg(test)]
    pub(crate) fn with_ip_table_and_filter(
        ip_table: Box<dyn lr_osroute::OsRouteTable<Error = lr_osroute::OsRouteError>>,
        kernel_filter: Option<crate::daemon_policy::KernelFilter>,
    ) -> Self {
        Self {
            ip_table: Some(ip_table),
            connected: std::collections::HashSet::new(),
            kernel_filter,
            prefsrc: KernelPrefsrc::default(),
            installed: std::collections::HashSet::new(),
            pending: HashMap::new(),
            #[cfg(target_os = "linux")]
            tails: HashMap::new(),
            #[cfg(target_os = "linux")]
            heads: std::collections::HashSet::new(),
            #[cfg(target_os = "linux")]
            mpls: None,
        }
    }

    /// Install one plain (non-blackhole, non-LSP) route through the
    /// resolved underlay gateway. An unresolved next hop - no FIB route
    /// yet, or `ENETUNREACH` on the add - is parked in
    /// [`pending`](Self::pending) and retried by
    /// [`retry_pending`](Self::retry_pending).
    fn install_plain(&mut self, prefix: Prefix, nh: IpAddr, protocol: lr_core::rib::Protocol) {
        // The kernel-owned guard: a learned route for a prefix the
        // kernel holds as *connected* must not replace the on-link row
        // - see `KernelMirror::connected`.
        if self.connected.contains(&prefix) {
            log_debug!(
                Component::Osroute,
                "mirror: keeping kernel connected route {} over learned route via {}",
                prefix,
                nh
            );
            return;
        }
        // The egress interface the protocol pinned for this next hop
        // (link-local v6 gateways are interface-scoped by definition;
        // v4-in-v6 Babel next hops are on-link only on the session's
        // interface - see NEXTHOP_OIFS). 0 means unresolved: BGP/OSPF
        // next hops are usually reachable only through an IGP route
        // (or are a v4 prefix over a v6 gateway, RFC 5549), which the
        // kernel cannot resolve at add time. Ask the FIB explicitly,
        // like BIRD's recursive BGP next-hop resolution, and install
        // through the resolved underlay gateway and interface.
        let mut nh = nh;
        let mut oif = nexthop_oif(&nh);
        // BIRD `krt_prefsrc` (BIRD `protocol kernel`'s export filter
        // sets `krt_prefsrc = MAIN_V4/MAIN_V6` on every FIB row) - the
        // daemon stamps its configured local address instead; see
        // [`KernelPrefsrc`].
        let prefsrc = self.prefsrc.for_prefix(&prefix);
        let Some(table) = self.ip_table.as_mut() else {
            return;
        };
        if oif == 0 && table.resolves_nexthops() {
            match table.resolve_nexthop(nh) {
                Ok(Some(resolved)) if resolved.if_index != 0 => {
                    // Program the underlay gateway the kernel itself
                    // would use; the original protocol next hop is no
                    // longer needed by the FIB.
                    if let Some(gw) = resolved.gateway {
                        nh = gw;
                    }
                    oif = resolved.if_index;
                }
                Ok(_) => {
                    // Underlay not converged yet (a BGP full table can
                    // arrive before the IGP/Babel routes that make its
                    // next hop reachable). Defer instead of dropping.
                    log_debug!(
                        Component::Osroute,
                        "mirror: deferring {}: no FIB route to next hop {}",
                        prefix,
                        nh
                    );
                    self.pending.insert(prefix, (nh, protocol));
                    return;
                }
                Err(e) => {
                    log_debug!(
                        Component::Osroute,
                        "mirror: deferring {}: next-hop lookup for {} failed ({})",
                        prefix,
                        nh,
                        e
                    );
                    self.pending.insert(prefix, (nh, protocol));
                    return;
                }
            }
        }
        match table.add_route_tagged_prefsrc(prefix, nh, oif, protocol, prefsrc) {
            Ok(()) => {
                self.installed.insert(prefix);
                // The plain row replaces whatever shape held the
                // prefix (the request carries NLM_F_REPLACE), so any
                // encap marker is stale - a withdrawal must owe the
                // plain delete, not an encap one.
                #[cfg(target_os = "linux")]
                self.heads.remove(&prefix);
                let src = prefsrc
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "(none)".into());
                // Per-route mirror records sit at Debug - the RIB-side
                // per-route events (see `log_event`) carry the same
                // split, and a full-table feed installs one kernel
                // row per route.
                log_debug!(
                    Component::Osroute,
                    "mirror: route installed {} via {} oif {} src {} ({})",
                    prefix,
                    nh,
                    oif,
                    src,
                    protocol.bird_name()
                )
            }
            Err(e) => {
                // EHOSTUNREACH / ENETUNREACH: retry once the underlay
                // route exists. Any other error is a real configuration
                // or permission problem and is reported immediately.
                let text = e.to_string();
                if text.contains("-113") || text.contains("-101") {
                    log_debug!(
                        Component::Osroute,
                        "mirror: deferring {} via {}: {}",
                        prefix,
                        nh,
                        text
                    );
                    self.pending.insert(prefix, (nh, protocol));
                } else {
                    log_error!(
                        Component::Osroute,
                        "mirror: route install failed for {} via {} oif {}: {}",
                        prefix,
                        nh,
                        oif,
                        e
                    );
                }
            }
        }
    }

    /// Retry the deferred installs. Called on the mirror thread's idle
    /// tick so a BGP table that raced the IGP underlay converges without
    /// waiting for the peer to re-advertise every prefix.
    pub(crate) fn retry_pending(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        let retries: Vec<(Prefix, IpAddr, lr_core::rib::Protocol)> = self
            .pending
            .iter()
            .map(|(prefix, (nh, protocol))| (*prefix, *nh, *protocol))
            .collect();
        for (prefix, nh, protocol) in retries {
            self.pending.remove(&prefix);
            self.install_plain(prefix, nh, protocol);
        }
    }

    /// Reconcile the kernel FIB against the Loc-RIB's current best
    /// paths - the recovery half of the event-bus drop compact. The
    /// bus drops an event when the mirror's queue is full (a full
    /// table converging faster than the mirror's per-event netlink
    /// I/O), and the dropped installs and withdrawals leave the FIB
    /// diverged from the RIB. BIRD's krt reconciles periodically;
    /// lr runs the diff on demand, when the ticker's drop counter
    /// says events were lost. Every desired route re-applies through
    /// [`KernelMirror::apply`] (the installs are replace-shaped, so a
    /// row that already matches is a no-op and a stale next hop is
    /// repaired), then a prefix the mirror still holds that the
    /// Loc-RIB no longer does withdraws through the same arm - the
    /// kernel-owned connected rows and the export filter keep their
    /// guards, and a route whose next hop is still unresolved parks
    /// in `pending` like a fresh install would.
    pub(crate) fn reconcile(&mut self, rib: &lr_rib::LocRib) {
        if self.ip_table.is_none() {
            return; // install_kernel off: the FIB half is inert
        }
        let desired: Vec<lr_core::rib::Route> = rib
            .iter_best()
            // Connected routes are the kernel's own rows - the install
            // arm skips them and the withdraw arm must not see them as
            // live (a learned path a connected row replaced owes the
            // plain delete, guarded by the kernel scan).
            .filter(|r| r.protocol != lr_core::rib::Protocol::Connected)
            .collect();
        for route in &desired {
            self.apply(std::slice::from_ref(&RouterEvent::RouteInstalled(
                route.clone(),
            )));
        }
        let live: std::collections::HashSet<Prefix> =
            desired.iter().map(|r| r.key.prefix).collect();
        let stale: Vec<lr_core::rib::RouteKey> = self
            .mirror_held_prefixes()
            .filter(|prefix| !live.contains(prefix))
            .map(|prefix| {
                lr_core::rib::RouteKey::new(
                    prefix,
                    lr_core::nlri::NlriFamily::from_addr(&prefix.addr),
                )
            })
            .collect();
        for key in stale {
            self.apply(std::slice::from_ref(&RouterEvent::RouteWithdrawn(key)));
        }
    }

    /// Every prefix the mirror believes it owns a kernel row or LSP
    /// half for - the `installed` plain rows, the Linux MPLS encap
    /// heads and pop tails, and the deferred installs. The sets are
    /// mutually exclusive by construction (every install-success path
    /// clears the others), so the union needs no dedup.
    fn mirror_held_prefixes(&self) -> impl Iterator<Item = Prefix> + '_ {
        let plain = self.installed.iter().copied();
        #[cfg(target_os = "linux")]
        let lsp = self.heads.iter().copied().chain(self.tails.keys().copied());
        #[cfg(not(target_os = "linux"))]
        let lsp = std::iter::empty();
        plain.chain(lsp).chain(self.pending.keys().copied())
    }

    pub(crate) fn apply(&mut self, events: &[RouterEvent]) {
        for ev in events {
            match ev {
                RouterEvent::RouteInstalled(r) => {
                    // A fresh best path supersedes any deferred install
                    // for the same prefix (the next hop may have changed).
                    self.pending.remove(&r.key.prefix);
                    // Connected routes are the kernel's own: interface
                    // assignment created them, and they enter the
                    // Loc-RIB only so `[[redistribute]] source =
                    // "connected"` and BGP export can see them. The
                    // mirror must never re-install one: `install_
                    // connected` carries the interface's own address as
                    // the next hop, and a gateway route whose next hop
                    // equals its destination is rejected with EINVAL
                    // (observed live for every IPv6 link prefix, e.g.
                    // `fd00:286:11e:19::/64 via fd00:286:11e:19::`).
                    if r.protocol == lr_core::rib::Protocol::Connected {
                        continue;
                    }
                    // FIB export policy (BIRD `protocol kernel { export
                    // filter ...; }`). Evaluated before every install
                    // shape - plain, blackhole and LSP - so a filter
                    // that rejects static aggregates also keeps their
                    // blackhole anchors out of the kernel. The route
                    // stays in the Loc-RIB for BGP/Babel export.
                    if let Some(filter) = self.kernel_filter.as_ref() {
                        if !filter.accepts(r) {
                            log_debug!(
                                Component::Osroute,
                                "mirror: {} rejected by kernel export filter '{}'",
                                r.key.prefix,
                                filter.name
                            );
                            continue;
                        }
                    }
                    // Classify on every platform (pure); the netlink
                    // half of the mirror exists only on Linux, where
                    // `mirrored` marks a route whose LSP took over the
                    // prefix (no plain-IP fallback needed).
                    #[allow(unused_mut)]
                    let mut mirrored = false;
                    match lsp_decision(r) {
                        #[cfg(target_os = "linux")]
                        LspDecision::PopLocal(label) => {
                            if let Some(mpls) = self.mpls.as_mut() {
                                let lsp = lr_osroute::mpls_route::MplsRoute::pop_local(
                                    label,
                                    LO_IF_INDEX,
                                );
                                match mpls.add_route(&lsp) {
                                    Ok(()) => {
                                        log_debug!(
                                            Component::Osroute,
                                            "lsp: in-label {} -> pop (local delivery) for {}",
                                            label.value,
                                            r.key.prefix
                                        );
                                        // The pop route lives in the
                                        // MPLS table keyed by label, so
                                        // the withdrawal owes the label
                                        // delete - drop any plain/encap
                                        // markers a previous shape left.
                                        self.installed.remove(&r.key.prefix);
                                        self.heads.remove(&r.key.prefix);
                                        self.tails.insert(r.key.prefix, label);
                                        mirrored = true;
                                    }
                                    Err(e) => log_error!(
                                        Component::Osroute,
                                        "lsp: pop install for {} failed: {}",
                                        r.key.prefix,
                                        e
                                    ),
                                }
                            }
                            // Tail routes carry no next hop, so the
                            // plain fallback below is a no-op for them.
                        }
                        #[cfg(not(target_os = "linux"))]
                        LspDecision::PopLocal(_) => {
                            // Tail routes carry no next hop: nothing to
                            // install off-Linux.
                        }
                        #[cfg(target_os = "linux")]
                        LspDecision::Push(stack) => {
                            if let (Some(mpls), Some(nh)) = (self.mpls.as_mut(), r.next_hop) {
                                match mpls.add_encap_route(&r.key.prefix, &stack, nh, 0) {
                                    Ok(()) => {
                                        log_debug!(
                                            Component::Osroute,
                                            "lsp: {} encap mpls [{}] via {}",
                                            r.key.prefix,
                                            stack
                                                .labels()
                                                .iter()
                                                .map(|l| l.value.to_string())
                                                .collect::<Vec<_>>()
                                                .join(","),
                                            nh
                                        );
                                        // The encap row replaces whatever
                                        // shape held the prefix (the
                                        // request carries NLM_F_REPLACE),
                                        // so the withdrawal owes the
                                        // encap delete - record it and
                                        // drop any plain marker.
                                        self.installed.remove(&r.key.prefix);
                                        self.heads.insert(r.key.prefix);
                                        mirrored = true;
                                    }
                                    Err(e) => log_error!(
                                        Component::Osroute,
                                        "lsp: encap install for {} failed ({}); \
                                         falling back to plain",
                                        r.key.prefix,
                                        e
                                    ),
                                }
                            }
                            // Failed encap: fall through to the plain
                            // install for reachability.
                        }
                        #[cfg(not(target_os = "linux"))]
                        LspDecision::Push(_) => {
                            // No netlink mirror off-Linux: the plain-IP
                            // fallback below keeps the prefix reachable.
                        }
                        LspDecision::Plain => {}
                    }
                    // Plain IP fallback: for unlabelled routes, and for
                    // labelled routes when MPLS is unavailable or the
                    // encap install failed (reachability first, labels
                    // second - BIRD behaves the same way).
                    if !mirrored {
                        // A static route with `next_hop = None` is a
                        // blackhole (FRR `Null0`, BIRD `blackhole`) -
                        // the operator wrote `next_hop "blackhole"` or
                        // omitted `next_hop` entirely (the daemon's
                        // static-route parser normalises both to None).
                        // Install via the platform's native discard
                        // mechanism (RTN_BLACKHOLE / RTF_BLACKHOLE /
                        // loopback-with-zero-next-hop).
                        //
                        // Connected routes and BGP aggregates also
                        // have `next_hop = None` but a different
                        // `protocol` - skip them (the kernel already
                        // has connected routes from interface
                        // assignment; aggregates have no meaningful
                        // gateway to install).
                        let is_blackhole =
                            r.protocol == lr_core::rib::Protocol::Static && r.next_hop.is_none();
                        if is_blackhole {
                            // Skip the kernel blackhole install when the
                            // prefix is already a connected (local)
                            // route - i.e. one of the host's own
                            // interface addresses. The static-route
                            // idiom `route <own-ip>/32 next_hop
                            // "blackhole"` exists to keep the /32 in
                            // the Loc-RIB for BGP export across interface
                            // flaps; it is *not* a request to discard
                            // traffic to the host's own IP.
                            //
                            // On Windows specifically, installing an
                            // on-link `RouteProtocolNetMgmt` row whose
                            // destination equals an assigned interface
                            // address shadows the kernel's local
                            // delivery route: inbound SYNs to the
                            // daemon's own BGP listener die as the
                            // blackhole's ARP-fail discard, and the
                            // peer's outbound connection never reaches
                            // the listener. The kernel's connected row
                            // already provides local delivery (and the
                            // metric-10 static preference is preserved
                            // in the Loc-RIB for BGP export), so a
                            // parallel kernel blackhole would be both
                            // redundant and harmful.
                            if self.connected.contains(&r.key.prefix) {
                                log_debug!(
                                    Component::Osroute,
                                    "mirror: skipping blackhole install for {} - \
                                     kernel connected route covers it (own address)",
                                    r.key.prefix
                                );
                            } else if let Some(table) = self.ip_table.as_mut() {
                                let prefsrc = self.prefsrc.for_prefix(&r.key.prefix);
                                match table.add_blackhole_route_prefsrc(r.key.prefix, prefsrc) {
                                    Ok(()) => {
                                        self.installed.insert(r.key.prefix);
                                        #[cfg(target_os = "linux")]
                                        self.heads.remove(&r.key.prefix);
                                        log_debug!(
                                            Component::Osroute,
                                            "mirror: blackhole route installed {} (kernel discard)",
                                            r.key.prefix
                                        )
                                    }
                                    Err(e) => log_error!(
                                        Component::Osroute,
                                        "mirror: blackhole route install failed for {}: {}",
                                        r.key.prefix,
                                        e
                                    ),
                                }
                            }
                        } else if let Some(nh) = r.next_hop {
                            self.install_plain(r.key.prefix, nh, r.protocol);
                        }
                        // else: connected/aggregate route with no
                        // gateway and no blackhole marker - skip the
                        // kernel install (the kernel already has the
                        // connected route from the interface; the
                        // aggregate has no meaningful next-hop).
                    }
                }
                RouterEvent::RouteWithdrawn(k) => {
                    // A deferred install for a withdrawn prefix must not
                    // come back when the underlay recovers.
                    self.pending.remove(&k.prefix);
                    // The mirror never installed a connected prefix
                    // (see the install arm), so a withdrawal for one -
                    // interface down, or a connected row replaced in
                    // the Loc-RIB by a learned path - must not delete
                    // the kernel's own row. Deleting it would tear
                    // down the link the daemon's sessions resolve
                    // over until the interface event re-adds it.
                    if self.connected.contains(&k.prefix) {
                        continue;
                    }
                    #[cfg(target_os = "linux")]
                    if let Some(label) = self.tails.remove(&k.prefix) {
                        if let Some(mpls) = self.mpls.as_mut() {
                            if let Err(e) = mpls.delete_route(label) {
                                log_error!(
                                    Component::Osroute,
                                    "lsp: pop removal for label {} failed: {}",
                                    label.value,
                                    e
                                );
                            }
                        }
                    }
                    // The head half of the LSP bookkeeping: a prefix
                    // whose encap route this mirror installed owes
                    // that delete on withdrawal. The install arm
                    // never put it in `installed` (it set `mirrored`
                    // and skipped the plain row), so the `installed`
                    // check below cannot cover it - without this arm
                    // the encap route outlived the route in the
                    // kernel, and traffic kept entering a dead LSP.
                    #[cfg(target_os = "linux")]
                    if self.heads.remove(&k.prefix) {
                        if let Some(mpls) = self.mpls.as_mut() {
                            match mpls.delete_encap_route(&k.prefix) {
                                Ok(()) => log_debug!(
                                    Component::Osroute,
                                    "lsp: encap route removed {}",
                                    k.prefix
                                ),
                                Err(e) => log_error!(
                                    Component::Osroute,
                                    "lsp: encap removal for {} failed: {}",
                                    k.prefix,
                                    e
                                ),
                            }
                        }
                        continue;
                    }
                    // Only a prefix this mirror installed has a plain
                    // row to remove. Aggregates and connected routes
                    // never reach the FIB here, and a route whose
                    // install failed must not produce a blind delete.
                    if !self.installed.remove(&k.prefix) {
                        continue;
                    }
                    if let Some(table) = self.ip_table.as_mut() {
                        match table.delete_route(k.prefix) {
                            Ok(()) => {
                                log_debug!(Component::Osroute, "mirror: route removed {}", k.prefix)
                            }
                            Err(e) => {
                                log_error!(
                                    Component::Osroute,
                                    "mirror: route removal failed for {}: {}",
                                    k.prefix,
                                    e
                                )
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The watcher speaks on the first drop, stays quiet while drops
    /// continue inside the interval, and speaks again once the
    /// interval has passed - so a stuck subscriber is visible without
    /// one log line per 50 ms ticker pass. The cadence is driven
    /// through the injected clock, so the test never sleeps.
    #[test]
    fn drop_watcher_logs_the_first_drop_then_rate_limits() {
        let mut w = EventBusDropWatcher::new();
        let t0 = WallClock::now();

        // A healthy bus never logs.
        assert!(!w.observe(0, 10, t0), "no drops, no line");
        // The first drop speaks immediately.
        assert!(w.observe(1, 11, t0), "the first drop logs");
        // Sustained drops inside the interval stay quiet but the
        // count keeps tracking.
        assert!(
            !w.observe(3, 15, t0 + Duration::from_millis(50)),
            "sustained drops are rate-limited"
        );
        // The next rise after the interval speaks again.
        assert!(
            w.observe(4, 40, t0 + BUS_DROP_LOG_INTERVAL + Duration::from_millis(1)),
            "a new line is due after the interval"
        );
    }

    /// A counter that holds steady means the subscriber caught up: no
    /// line, no matter how much time passes. The interval gates a
    /// *change*, not the total count.
    #[test]
    fn drop_watcher_stays_silent_while_the_counter_holds() {
        let mut w = EventBusDropWatcher::new();
        let t0 = WallClock::now();

        assert!(w.observe(2, 5, t0), "the drop is logged once");
        assert!(
            !w.observe(2, 6, t0 + BUS_DROP_LOG_INTERVAL * 2),
            "the steady counter is not a new drop"
        );
        assert!(
            w.observe(3, 7, t0 + BUS_DROP_LOG_INTERVAL * 3),
            "a later rise speaks again after the interval"
        );
    }
}
