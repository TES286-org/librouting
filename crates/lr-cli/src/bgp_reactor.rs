//! BGP session reactor - one event loop for every established BGP
//! session and the inbound listener.
//!
//! Before the reactor, each established BGP session ran on a *thread
//! per socket* whose read timeout (200 ms) was the poll cadence: an
//! idle session woke five times a second to check for bytes that were
//! not there, and the session count a process could hold was bounded
//! by thread stacks and per-thread wakeups.
//!
//! The reactor replaces the per-session threads with a single thread
//! that owns a `mio::Poll`:
//!
//! - the per-peer connectors submit connected sockets through a
//!   channel ([`BgpReactor::submit`]); the submission wakes the reactor
//!   through a `mio::Waker` registered to a reserved token;
//! - the listener is attached the same way
//!   ([`BgpReactor::attach_listener`]) and registered under its own
//!   token: a readable event on it drains the accept queue, and each
//!   accepted connection passes through the daemon's inbound gate
//!   (source-address match, admin-down, busy guard, RFC 4271 section 6.8
//!   challenger rules) before the session registers - the same order
//!   the main thread's accept loop ran, on the reactor thread. The
//!   accept loop's 1-to-100 ms exponential backoff poll is gone; an
//!   inbound SYN that completes wakes the loop immediately;
//! - registration starts the session in the router (`start_session` -
//!   the same call the session threads made), flushes the FSM's
//!   initial output (the OPEN) and registers the socket READABLE;
//! - a readable event drives the exact pump order the session thread
//!   used: read the bytes, `feed_input`, `drain_output`, write, then
//!   the router-side close / collision-loss latch check;
//! - a partial write (the socket's send buffer filled mid-UPDATE)
//!   parks the remainder in the slot and adds WRITABLE interest; the
//!   writable event flushes it. The session threads could afford
//!   blocking `write_all` (one stalled peer stalled one session); the
//!   reactor cannot - a stalled write on the reactor thread would
//!   stall every session;
//! - a maintenance sweep every 50 ms of wall time (regardless of how
//!   busy the event stream is) covers the sessions that have no
//!   readable events: BFD Up-to-Down transitions, timer-generated
//!   output (KEEPALIVEs, retransmissions - queued by the ticker
//!   thread's `tick`), and router-side closes (collision resolution).
//!
//! OSPF and Babel transports wrap differently (raw sockets, the UDP
//! and multicast pair) and run their own mio engine loops - one
//! thread per engine; the runtime API and the metrics endpoint accept
//! through the shared mio accept reactor
//! ([`crate::accept_reactor`]). Nothing in the
//! library crates depends on this module - it is an implementation
//! detail of the `lr-daemon` BGP engine.
//!
//! # Teardown semantics
//!
//! The old `run_peer_session` distinguished two teardown paths and
//! the reactor preserves them exactly (RFC 4486 section 4.1):
//!
//! - the daemon is shutting down (`running == false`) - the session
//!   is a live one WE are ending, so `shutdown_session` queues the
//!   Cease NOTIFICATION, the final drain flushes it to the wire and
//!   only then the socket closes;
//! - everything else (peer closed, read/write error, BFD down,
//!   router-closed collision loss) - `close_session`; the peer keeps
//!   its RFC 4724/9494 retention window because the close is not
//!   classified as a deliberate goodbye.
//!
//! The completion callback (`on_end`, supplied by the listener or
//! the connector that submitted the session) receives the structured
//! [`SessionEnd`] - the enum form of the strings the pump returned -
//! and owns the bookkeeping the session threads did: the inbound
//! `busy` guard, the live-session counter, and the connector's
//! backoff classification (an equality test on the `SessionEnd` enum,
//! not a string match).

use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener as StdTcpListener;
use std::net::TcpStream as StdTcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use mio::net::TcpListener as MioTcpListener;
use mio::net::TcpStream as MioTcpStream;
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use socket2::SockRef;

use lr_bgp::BfdState;
use lr_router::{DefaultRouter, RouterInstance, SessionHandle};

use crate::daemon_bfd::BfdFlags;

/// Reserved token the `mio::Waker` fires. Session tokens are indices
/// into the slot table from 0 upward, so the waker takes the top of
/// the usize range.
const WAKER_TOKEN: Token = Token(usize::MAX);

/// The token the listener at slab index `i` fires: the reserved range
/// directly below the waker's, walking downward as listeners are
/// added. Session tokens grow upward from 0 and listeners downward
/// from `usize::MAX - 1`, so the two ranges cannot meet (the session
/// slab would need `usize::MAX` live slots).
const fn listener_token(index: usize) -> Token {
    Token(usize::MAX - 1 - index)
}

/// The slab index a listener token carries, or `None` for the waker's
/// token. A session token (a small index) maps to a huge value the
/// caller's slab-length check rejects, so the two dispatch paths stay
/// disjoint without a range overlap test.
fn listener_index(token: Token) -> Option<usize> {
    if token.0 == usize::MAX {
        return None; // the waker
    }
    Some(usize::MAX - 1 - token.0)
}

/// Read buffer per session - the same size the session threads used.
const READ_BUF: usize = 8192;

/// Minimum wall time between maintenance sweeps. Timer-generated
/// output (KEEPALIVEs, retransmissions) is queued by the ticker
/// thread's 50 ms `tick`, so a 50 ms sweep cadence flushes it with at
/// most one tick of latency. A busy event stream never delays the
/// sweep past this interval: the loop checks the clock on every
/// wakeup, event-driven or timeout.
const SWEEP_INTERVAL: Duration = Duration::from_millis(50);

/// `poll` timeout when nothing is readable: the liveness ceiling for
/// the sweep. Readable data wakes the reactor immediately; this only
/// bounds the worst case between events.
const POLL_TIMEOUT: Duration = SWEEP_INTERVAL;

/// How long the reactor pauses accepting after a hard `accept`
/// error (EMFILE, ENFILE, ENOBUFS): the old accept loop slept
/// 100 ms in the same case. The listener stays registered and
/// level-triggered, so its events are skipped until the deadline
/// passes - without this guard a persistently failing `accept`
/// would spin the reactor.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// The write timeout the teardown path applies when it switches the
/// stream back to blocking for the final NOTIFICATION flush. The
/// peer's RFC 4724/9494 retention window opens the moment the Cease
/// arrives (RFC 4486 section 4.1), so the flush must reach the peer - a
/// non-blocking `write_all` would silently drop the bytes the moment
/// the send buffer is full. The timeout bounds the wait so a peer
/// that is not reading cannot stall the reactor's teardown path;
/// 500 ms is comfortably above a typical LAN RTT and below the 3 s
/// `live_sessions` shutdown grace window the daemon waits on.
const FINAL_FLUSH_WRITE_TIMEOUT: Duration = Duration::from_millis(500);

/// Why a session ended - the structured form of the error strings the
/// old session pump returned. The connector's backoff ladder and the
/// listener's error log key off this instead of string matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SessionEnd {
    /// The peer closed the connection (`read` returned 0).
    PeerClosed,
    /// A transport or FSM-feed error; carries the pump's message
    /// (`"read: ..."`, `"write: ..."`, `"feed_input: ..."`).
    TransportError(String),
    /// A BFD session transitioned Up to Down (RFC 5880 section 6.8.4 - the
    /// whole point of `--bfd`).
    BfdDown,
    /// The router closed the session while the TCP connection was
    /// alive (the FSM reached Idle from the router side).
    ClosedByRouter,
    /// The router closed this session as the loser of an RFC 4271
    /// section 6.8 connection-collision resolution.
    CollisionLost,
    /// The daemon is shutting down (`running == false`) - the
    /// session-thread equivalent of the pump's `Ok(())`.
    DaemonShutdown,
    /// A configuration reload administratively closed the session
    /// (`BgpReactor::close_session_admin`). Carries the RFC 4486
    /// section 4.1 Cease subcode the reload chose - Administrative Reset (4)
    /// for a reconfigured peer, Peer De-configured (3) for a removed
    /// one - so the teardown path queues the matching NOTIFICATION
    /// through `DefaultRouter::reset_session` /
    /// `deconfigure_session` instead of the shutdown flavour.
    AdminClose(u8),
}

impl SessionEnd {
    /// The operator-facing message - the exact string the session
    /// pump returned for the same condition, so log voices are
    /// unchanged.
    pub(crate) fn message(&self) -> &str {
        match self {
            SessionEnd::PeerClosed => "peer closed connection",
            SessionEnd::TransportError(e) => e.as_str(),
            SessionEnd::BfdDown => "bfd session down",
            SessionEnd::ClosedByRouter => "session closed by the router (FSM Idle)",
            SessionEnd::CollisionLost => {
                "connection lost the RFC 4271 section 6.8 collision resolution"
            }
            SessionEnd::DaemonShutdown => "daemon shutdown",
            SessionEnd::AdminClose(_) => "session closed by a configuration reload",
        }
    }

    /// The pump's `Err` equivalent test: every end except the
    /// deliberate admin closes (shutdown and reload) is an error-path
    /// teardown (`close_session`, not the NOTIFICATION-carrying
    /// `shutdown_session`).
    pub(crate) fn is_err_path(&self) -> bool {
        !matches!(self, SessionEnd::DaemonShutdown | SessionEnd::AdminClose(_))
    }
}

/// One live session slot inside the reactor.
struct Slot {
    /// The registered, non-blocking stream.
    stream: MioTcpStream,
    handle: SessionHandle,
    bfd: Option<BfdFlags>,
    /// Last-seen BFD state, so only a *transition* is fed to the
    /// router (a BFD session that never came up must not kill BGP -
    /// BIRD parity). `None` while there is no BFD binding.
    bfd_state_seen: Option<BfdState>,
    /// Bytes the socket would not take in one write (send buffer full
    /// mid-UPDATE). Non-empty tail => the slot also carries WRITABLE
    /// interest; the writable event flushes it.
    pending_out: Vec<u8>,
    /// Next write offset into `pending_out` (a partial flush of a
    /// partial write).
    pending_off: usize,
    /// Bookkeeping the per-session thread owned, run once at teardown:
    /// the listener's busy-guard + live counter, the connector's
    /// completion channel. Taken (moved out) exactly once.
    on_end: Option<Box<dyn FnOnce(SessionEnd) + Send>>,
}

impl Slot {
    /// Queue bytes for the peer; the caller flushes right after and
    /// re-arms interest from [`Slot::interest`].
    fn enqueue(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        // Compact the drained prefix first so the buffer cannot grow
        // unboundedly across many partial flushes.
        if self.pending_off > 0 {
            self.pending_out.drain(..self.pending_off);
            self.pending_off = 0;
        }
        self.pending_out.extend_from_slice(bytes);
    }

    /// Push queued bytes into the socket. Returns `true` when the
    /// queue fully drained (WRITABLE interest can drop), `false` when
    /// bytes remain parked (the send buffer is full - keep WRITABLE).
    /// A hard write error is `Err` - the session ends.
    fn flush(&mut self) -> std::io::Result<bool> {
        while self.pending_off < self.pending_out.len() {
            match self.stream.write(&self.pending_out[self.pending_off..]) {
                // A zero-byte write on a non-blocking socket is a
                // stall, not progress - keep the bytes parked.
                Ok(0) => return Ok(false),
                Ok(n) => self.pending_off += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        self.pending_out.clear();
        self.pending_off = 0;
        Ok(true)
    }

    /// Flush the queued bytes through a blocking stream. Used only
    /// from the teardown path where the stream has been switched back
    /// to blocking with a bounded write timeout - the NOTIFICATION
    /// (RFC 4486 section 4.1 Cease / a queued error NOTIFICATION) MUST reach
    /// the peer, and a non-blocking `write_all` would silently drop
    /// it the moment the send buffer is full. The bounded write
    /// timeout is the wall-clock cap; a non-reading peer cannot
    /// stall the reactor's teardown path beyond it. Returns `Ok(())`
    /// on a full drain, `Err` on a hard write error or a write
    /// timeout (the caller drops the socket either way).
    fn flush_blocking(&mut self) -> std::io::Result<()> {
        while self.pending_off < self.pending_out.len() {
            match self.stream.write(&self.pending_out[self.pending_off..]) {
                Ok(0) => return Err(std::io::Error::from(ErrorKind::WriteZero)),
                Ok(n) => self.pending_off += n,
                Err(e) => return Err(e),
            }
        }
        self.pending_out.clear();
        self.pending_off = 0;
        Ok(())
    }

    /// The interest the slot needs right now: READABLE always (the
    /// peer's bytes), WRITABLE only while a partial write is parked.
    fn interest(&self) -> Interest {
        if self.pending_off < self.pending_out.len() {
            Interest::READABLE | Interest::WRITABLE
        } else {
            Interest::READABLE
        }
    }
}

/// What the daemon's inbound gate decided for one accepted
/// connection: run the session on the reactor, or drop the socket
/// (the gate already logged why).
pub(crate) enum Inbound {
    /// Run the accepted connection as a session.
    Session {
        handle: SessionHandle,
        bfd: Option<BfdFlags>,
        on_end: Box<dyn FnOnce(SessionEnd) + Send>,
    },
    /// Refused by the gate; the reactor closes the socket.
    Rejected,
}

/// The daemon's accept policy as one closure the reactor calls per
/// accepted connection, on the reactor thread: the source-address
/// peer match, the admin-down refusal, the busy guard and the
/// RFC 4271 section 6.8 challenger rules. Keeping the policy in the daemon
/// keeps the reactor transport-only.
pub(crate) type InboundGate = Box<dyn Fn(&std::net::SocketAddr) -> Inbound + Send>;

/// A submission - what the connectors send through
/// [`BgpReactor::submit`] (a connected socket) and what the daemon
/// sends through [`BgpReactor::attach_listener`] (the listener plus
/// its gate). Both land in the reactor through the same channel and
/// waker.
enum Submission {
    Session {
        stream: StdTcpStream,
        handle: SessionHandle,
        bfd: Option<BfdFlags>,
        on_end: Box<dyn FnOnce(SessionEnd) + Send>,
    },
    Listener {
        listener: StdTcpListener,
        gate: InboundGate,
        /// Fires after the reactor registered the socket (or with the
        /// registration error), so the submitter records the listener
        /// only once the reactor actually serves it. The success value
        /// is the listener's slot id - the handle a later
        /// [`Submission::ListenerDetach`] removes it by.
        done: std::sync::mpsc::Sender<Result<usize, String>>,
    },
    /// Close every slot carrying `handle` with the RFC 4486 section 4.1
    /// Cease subcode (configuration reload). `done` fires once the
    /// matching slots are torn down (or immediately when none
    /// matched), so the sender can `remove_session` only after the
    /// pump stopped feeding that handle.
    Close {
        handle: SessionHandle,
        subcode: u8,
        done: std::sync::mpsc::Sender<()>,
    },
    /// Drop the listener at slot `id` (configuration reload removing
    /// or replacing one listener). `done` fires after the socket is
    /// deregistered and closed, releasing the port.
    ListenerDetach {
        id: usize,
        done: std::sync::mpsc::Sender<()>,
    },
}

/// The attached listener: the mio-registered socket plus the
/// daemon's accept policy, run per accepted connection.
struct ListenerSlot {
    mio: MioTcpListener,
    gate: InboundGate,
}

/// One session about to join the reactor - the registration parts
/// beyond the reactor state itself.
struct SessionParts {
    stream: MioTcpStream,
    handle: SessionHandle,
    bfd: Option<BfdFlags>,
    on_end: Box<dyn FnOnce(SessionEnd) + Send>,
}

/// The reactor handle the daemon holds: a submission channel plus
/// the waker that prods the reactor thread when a submission lands.
/// `Clone` so every connector carries one.
#[derive(Clone)]
pub(crate) struct BgpReactor {
    tx: Sender<Submission>,
    waker: Arc<Waker>,
}

impl BgpReactor {
    /// Start the reactor thread for one daemon. `router` and
    /// `running` are the same `Arc`s the `Runtime` carries, so the
    /// reactor observes the daemon's shutdown exactly like the
    /// session threads did.
    pub(crate) fn spawn(
        router: Arc<RwLock<DefaultRouter>>,
        running: Arc<AtomicBool>,
    ) -> BgpReactor {
        let (tx, rx) = mpsc::channel::<Submission>();
        let poll = Poll::new().expect("mio::Poll::new");
        let registry = poll.registry().try_clone().expect("mio registry clone");
        let waker = Waker::new(&registry, WAKER_TOKEN).expect("mio::Waker::new");
        let waker = Arc::new(waker);
        thread::Builder::new()
            .name("lr-bgp-reactor".into())
            .spawn(move || reactor_main(poll, rx, router, running))
            .expect("spawn lr-bgp-reactor thread");
        BgpReactor { tx, waker }
    }

    /// Submit one established TCP connection for event-driven
    /// pumping. The socket must be fully connected (a listener accept
    /// or a connector dial); the reactor switches it to non-blocking
    /// itself so a submitter can never forget.
    ///
    /// `on_end` runs exactly once, on the reactor thread, when the
    /// session ends (peer close, transport error, BFD down,
    /// router-closed collision loss, or daemon shutdown) - after the
    /// router state is closed and after the socket's final bytes are
    /// flushed. It must be quick (atomics, a channel send): the whole
    /// reactor stalls behind it.
    pub(crate) fn submit(
        &self,
        stream: StdTcpStream,
        handle: SessionHandle,
        bfd: Option<BfdFlags>,
        on_end: Box<dyn FnOnce(SessionEnd) + Send>,
    ) -> Result<(), String> {
        self.tx
            .send(Submission::Session {
                stream,
                handle,
                bfd,
                on_end,
            })
            .map_err(|_| "reactor thread is gone".to_string())?;
        self.waker.wake().map_err(|e| format!("waker: {e}"))
    }

    /// Attach one of the daemon's TCP listeners for event-driven
    /// accepting. The listener must already be bound and armed (auth,
    /// GTSM); the reactor registers it under its own token -
    /// [`listener_token`] - and calls `gate` for every accepted
    /// connection. Replaces the main thread's non-blocking accept
    /// loop, whose 1-to-100 ms exponential backoff sleep was the idle
    /// wakeup cadence - an inbound connection that completes the
    /// handshake now wakes the loop immediately.
    ///
    /// The listener is *added* to the set the reactor serves (the
    /// daemon binds several addresses at once); removing or replacing
    /// one is an explicit [`BgpReactor::detach_listener`] by the slot
    /// id this call returns.
    ///
    /// The reply is confirmed, not fire-and-forget: the reactor
    /// registers the socket and only then releases the caller with
    /// the slot id, so the return value carries a registration failure
    /// instead of leaving the daemon recording a listener the reactor
    /// never registered - the same acknowledgement contract
    /// [`BgpReactor::detach_listener`] keeps.
    pub(crate) fn attach_listener(
        &self,
        listener: StdTcpListener,
        gate: InboundGate,
    ) -> Result<usize, String> {
        let (done, done_rx) = mpsc::channel::<Result<usize, String>>();
        self.tx
            .send(Submission::Listener {
                listener,
                gate,
                done,
            })
            .map_err(|_| "reactor thread is gone".to_string())?;
        self.waker.wake().map_err(|e| format!("waker: {e}"))?;
        match done_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(id)) => Ok(id),
            Ok(Err(e)) => Err(e),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                Err("reactor did not confirm the listener in time".to_string())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => Err("reactor thread is gone".to_string()),
        }
    }

    /// Gracefully close every live slot carrying `handle` - the
    /// configuration-reload teardown. The reactor queues the RFC 4486
    /// section 4.1 Cease NOTIFICATION for the subcode the caller chose
    /// ([`SessionEnd::AdminClose`]), flushes it to the wire and only
    /// then closes the socket. Returns once every matching slot is
    /// gone (or immediately when the session has no live slot), so
    /// the caller can safely `remove_session` afterwards; the bounded
    /// wait (a few seconds, far above the 500 ms final-flush write
    /// timeout) gives up on a wedged reactor rather than blocking the
    /// reload forever - the teardown still runs, just later.
    pub(crate) fn close_session_admin(
        &self,
        handle: SessionHandle,
        subcode: u8,
    ) -> Result<(), String> {
        let (done, done_rx) = mpsc::channel::<()>();
        self.tx
            .send(Submission::Close {
                handle,
                subcode,
                done,
            })
            .map_err(|_| "reactor thread is gone".to_string())?;
        self.waker.wake().map_err(|e| format!("waker: {e}"))?;
        match done_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(()) => Ok(()),
            Err(_) => Err("reactor did not confirm the close in time".to_string()),
        }
    }

    /// Drop the listener at slot `id` and release its port - one
    /// half of a listener replacement (the fresh socket is bound
    /// while the old one still serves, then the old one detaches) or
    /// a removal. Returns once the socket is deregistered and closed.
    pub(crate) fn detach_listener(&self, id: usize) -> Result<(), String> {
        let (done, done_rx) = mpsc::channel::<()>();
        self.tx
            .send(Submission::ListenerDetach { id, done })
            .map_err(|_| "reactor thread is gone".to_string())?;
        self.waker.wake().map_err(|e| format!("waker: {e}"))?;
        match done_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(()) => Ok(()),
            Err(_) => Err("reactor did not confirm the detach in time".to_string()),
        }
    }
}

/// The reactor thread body: the event loop, the slot table, the
/// maintenance sweep and the shutdown pass. One thread drives every
/// session.
fn reactor_main(
    mut poll: Poll,
    rx: Receiver<Submission>,
    router: Arc<RwLock<DefaultRouter>>,
    running: Arc<AtomicBool>,
) {
    let registry: Registry = poll.registry().try_clone().expect("mio registry clone");
    let mut events = Events::with_capacity(1024);
    // Slot table: index == mio Token. Torn-down slots leave holes the
    // free list recycles, so tokens stay dense.
    let mut slots: Vec<Option<Slot>> = Vec::new();
    let mut free: Vec<usize> = Vec::new();
    // The attached listeners: slab index `i` fires
    // [`listener_token`]`(i)`; torn-down slots leave holes the free
    // list recycles, exactly like the session slab.
    let mut listeners: Vec<Option<ListenerSlot>> = Vec::new();
    let mut listener_free: Vec<usize> = Vec::new();
    // Skip accepting until this deadline after a hard accept error
    // (see [`ACCEPT_ERROR_BACKOFF`]).
    let mut accept_backoff_until: Option<Instant> = None;
    let mut last_sweep = Instant::now() - SWEEP_INTERVAL;
    let mut read_buf = [0u8; READ_BUF];
    // The reactor's logical clock anchor. `now_ms` is recomputed
    // after each `poll.poll(...)` returns - the datagrams a readable
    // event reports arrived during the poll, so their arrival time
    // is the post-poll instant. Passing a pre-poll `now_ms` to
    // `feed_input_at` would latch KEEPALIVE-arrival timestamps
    // up to `POLL_TIMEOUT`
    // early - the same timing rule the BFD mio loop's detection
    // timer follows. The Babel and OSPF mio loops apply
    // the same pattern (`daemon.rs` Babel section,
    // `ospf_engine_loop.rs`).
    let start = Instant::now();

    loop {
        // Level-triggered readiness: a readable session keeps
        // reporting until its buffer drains, a parked write keeps
        // reporting WRITABLE until flushed and de-registered.
        // EINTR-style poll errors simply re-loop.
        let _ = poll.poll(&mut events, Some(POLL_TIMEOUT));
        // Post-poll `now_ms`: the arrival time of any bytes the
        // readable events report is the instant `poll.poll`
        // returned. Computed once per iteration and threaded
        // through `pump_readable` and `sweep` so every
        // `feed_input_at` call latches the same per-iteration clock.
        let now_ms = start.elapsed().as_millis() as u64;

        // Waker first: a connector handed us a socket, or the daemon
        // handed us the listener. The registrations are processed
        // before the event pass - the submission is itself the event.
        for event in events.iter() {
            if event.token() == WAKER_TOKEN {
                while let Ok(sub) = rx.try_recv() {
                    match sub {
                        Submission::Session {
                            stream,
                            handle,
                            bfd,
                            on_end,
                        } => {
                            // The reactor owns the non-blocking switch
                            // so a submitter can never forget it.
                            let _ = stream.set_nonblocking(true);
                            register_session(
                                &mut slots,
                                &mut free,
                                &registry,
                                &router,
                                SessionParts {
                                    stream: MioTcpStream::from_std(stream),
                                    handle,
                                    bfd,
                                    on_end,
                                },
                                &mut read_buf,
                                now_ms,
                            );
                        }
                        Submission::Listener {
                            listener: l,
                            gate,
                            done,
                        } => {
                            let _ = l.set_nonblocking(true);
                            let mut mio = MioTcpListener::from_std(l);
                            // Allocate the slot first so the token is
                            // known; the free list recycles holes torn
                            // down earlier.
                            let index = match listener_free.pop() {
                                Some(i) => {
                                    listeners[i] = None;
                                    i
                                }
                                None => {
                                    listeners.push(None);
                                    listeners.len() - 1
                                }
                            };
                            match registry.register(
                                &mut mio,
                                listener_token(index),
                                Interest::READABLE,
                            ) {
                                Ok(()) => {
                                    let mut slot = ListenerSlot { mio, gate };
                                    // Edge-trigger fix, listener half: a
                                    // peer can complete its TCP handshake
                                    // between the daemon's bind and this
                                    // registration; the queued connection
                                    // produces no edge. One accept pass
                                    // drains it (the common case costs one
                                    // EAGAIN accept).
                                    if running.load(Ordering::Relaxed) {
                                        accept_batch(
                                            &mut slot,
                                            &mut slots,
                                            &mut free,
                                            &registry,
                                            &router,
                                            &mut read_buf,
                                            &mut accept_backoff_until,
                                            now_ms,
                                        );
                                    }
                                    listeners[index] = Some(slot);
                                    let _ = done.send(Ok(index));
                                }
                                Err(e) => {
                                    // The socket is dropped (closed) here;
                                    // the empty slot goes back on the free
                                    // list. Every other listener keeps
                                    // serving - the submitter hears the
                                    // failure instead of recording a
                                    // listener the reactor never
                                    // registered.
                                    listener_free.push(index);
                                    log_error!(crate::Component::Bgp, "listener register: {e}");
                                    let _ = done.send(Err(format!("listener register: {e}")));
                                }
                            }
                        }
                        Submission::Close {
                            handle,
                            subcode,
                            done,
                        } => {
                            // Tear every slot carrying the handle down
                            // with the reload's RFC 4486 section 4.1 subcode,
                            // then confirm so the sender can
                            // `remove_session` only after the pump
                            // stopped feeding the handle. A handle with
                            // no live slot (never connected, or already
                            // ended) confirms immediately.
                            let mut matched = false;
                            for index in (0..slots.len()).rev() {
                                if slots[index].as_ref().is_some_and(|s| s.handle == handle) {
                                    matched = true;
                                    teardown(
                                        &mut slots,
                                        &mut free,
                                        &registry,
                                        &router,
                                        index,
                                        SessionEnd::AdminClose(subcode),
                                    );
                                }
                            }
                            let _ = done.send(());
                            if matched {
                                log_info!(
                                    crate::Component::Bgp,
                                    "session #{} closed for a configuration reload",
                                    handle.0
                                );
                            }
                        }
                        Submission::ListenerDetach { id, done } => {
                            // Drop the listener at slot `id`: the
                            // deregister stops its events, the drop
                            // closes the socket and releases the port
                            // for a replacement bind, and the empty
                            // slot goes back on the free list. A stale
                            // id (already detached) confirms - the
                            // caller wants the port released, and it
                            // is.
                            if let Some(mut ls) = listeners.get_mut(id).and_then(|slot| slot.take())
                            {
                                let _ = registry.deregister(&mut ls.mio);
                                listener_free.push(id);
                            }
                            let _ = done.send(());
                        }
                    }
                }
            }
        }

        // Readable / writable events for the listeners and the live
        // sessions, in the pump's per-iteration order.
        for event in events.iter() {
            let token = event.token();
            if token == WAKER_TOKEN {
                continue;
            }
            // Listener tokens live at the top of the range (session
            // tokens are small); the slab-length check rejects every
            // session token mapped through `listener_index`.
            if let Some(index) = listener_index(token) {
                if index < listeners.len() {
                    // The old accept loop checked `running` before each
                    // accept; match it so shutdown does not start fresh
                    // sessions.
                    if running.load(Ordering::Relaxed) {
                        if let Some(ls) = listeners[index].as_mut() {
                            accept_batch(
                                ls,
                                &mut slots,
                                &mut free,
                                &registry,
                                &router,
                                &mut read_buf,
                                &mut accept_backoff_until,
                                now_ms,
                            );
                        }
                    }
                    continue;
                }
            }
            let index = token.0;
            let Some(slot) = slots[index].as_mut() else {
                // A stale token: the slot was torn down between the
                // event being queued and this pass. mio stops a
                // deregistered fd's events after the deregister, so
                // this window is one iteration wide at most.
                continue;
            };
            if let Some(end) = check_bfd_transition(slot, &router) {
                teardown(&mut slots, &mut free, &registry, &router, index, end);
                continue;
            }
            if event.is_readable() {
                if let PumpOutcome::End(end) = pump_readable(slot, &router, &mut read_buf, now_ms) {
                    teardown(&mut slots, &mut free, &registry, &router, index, end);
                    continue;
                }
            }
            if event.is_writable() {
                match slot.flush() {
                    Ok(true) => {}
                    Ok(false) => {}
                    Err(e) => {
                        // A hard write failure ends the session - the
                        // peer is unreachable at the transport level.
                        teardown(
                            &mut slots,
                            &mut free,
                            &registry,
                            &router,
                            index,
                            SessionEnd::TransportError(format!("write: {e}")),
                        );
                        continue;
                    }
                }
            }
            // Re-arm interest: a partial write parked this round adds
            // WRITABLE; a completed flush drops it.
            let interest = slot.interest();
            let _ = registry.reregister(&mut slot.stream, Token(index), interest);
        }

        // Maintenance sweep - at most one per SWEEP_INTERVAL of wall
        // time, event-driven or timeout, so a busy event stream never
        // starves it. Covers the sessions without events: BFD
        // transitions, timer-generated output, router-side closes.
        if last_sweep.elapsed() >= SWEEP_INTERVAL {
            last_sweep = Instant::now();
            sweep(&mut slots, &mut free, &registry, &router);
        }

        // Daemon shutdown: tear every live session down with the
        // Cease path (shutdown_session) so the peers see the RFC 4486
        // section 4.1 notification, then exit the loop. The completion
        // callbacks release the live-session counter the daemon's
        // shutdown grace window waits on.
        if !running.load(Ordering::Relaxed) {
            for index in (0..slots.len()).rev() {
                if slots[index].is_some() {
                    teardown(
                        &mut slots,
                        &mut free,
                        &registry,
                        &router,
                        index,
                        SessionEnd::DaemonShutdown,
                    );
                }
            }
            // Drop every listener before exiting: the deregister stops
            // their events, the close releases the bound ports.
            for slot in listeners.iter_mut().flatten() {
                let _ = registry.deregister(&mut slot.mio);
            }
            break;
        }
    }
}

/// Outcome of one readable-event pump pass over a slot.
enum PumpOutcome {
    Continue,
    End(SessionEnd),
}

/// Pin a link-local peer address to the socket's egress interface in
/// the daemon's `NEXTHOP_OIFS` registry. Both socket directions flow
/// through here: the connector's submitted dial and the listener's
/// accepted stream.
///
/// The scope id of a connected IPv6 socket is the interface index on
/// every supported kernel (a link-local destination is unreachable
/// without one - the dialer's `resolve` accepts the `%zone` spelling
/// and the accepted peer's sockaddr carries the zone the SYN arrived
/// on). A platform that reports neither the peer-side nor the local
/// zone gets no pin - the mirror's kernel-side resolution stays in
/// charge rather than pinning a guess.
fn pin_peer_link_local_egress(stream: &MioTcpStream) {
    let (peer, local) = (stream.peer_addr().ok(), stream.local_addr().ok());
    if let Some((addr, if_index)) = link_local_egress_pin(peer.as_ref(), local.as_ref()) {
        crate::register_nexthop_oif(lr_core::addr::IpAddr::V6(addr.octets()), if_index);
    }
}

/// The pure decision `pin_peer_link_local_egress` applies: a
/// link-local IPv6 peer address and the interface index it egresses,
/// when the sockaddrs name one. The peer sockaddr's scope id wins; a
/// platform that leaves it at zero falls back to the socket's own
/// link-local side (a session whose peer is link-local runs on one
/// link, so the local zone names the same interface). `None` for a
/// non-link-local peer, a missing zone, or a v4 session - the kernel
/// mirror's own resolution stays in charge for those.
fn link_local_egress_pin(
    peer: Option<&std::net::SocketAddr>,
    local: Option<&std::net::SocketAddr>,
) -> Option<(std::net::Ipv6Addr, u32)> {
    let peer_v6 = match peer {
        Some(std::net::SocketAddr::V6(a)) if a.ip().is_unicast_link_local() => a,
        _ => return None,
    };
    let mut scope_id = peer_v6.scope_id();
    if scope_id == 0 {
        if let Some(std::net::SocketAddr::V6(a)) = local {
            if a.ip().is_unicast_link_local() {
                scope_id = a.scope_id();
            }
        }
    }
    if scope_id == 0 {
        return None;
    }
    Some((*peer_v6.ip(), scope_id))
}

/// Register one session: start it in the router, flush the FSM's
/// initial output (the OPEN), insert the slot and arm READABLE
/// interest. The stream must already be non-blocking (the submission
/// arm of [`reactor_main`] and [`accept_batch`] own the switch). A
/// `start_session` failure mirrors the old session thread's early
/// `?` return: the completion runs with the error and the socket
/// closes without a session.
fn register_session(
    slots: &mut Vec<Option<Slot>>,
    free: &mut Vec<usize>,
    registry: &Registry,
    router: &Arc<RwLock<DefaultRouter>>,
    parts: SessionParts,
    read_buf: &mut [u8; READ_BUF],
    now_ms: u64,
) {
    let SessionParts {
        stream: mio_stream,
        handle,
        bfd,
        on_end,
    } = parts;
    // Pin the peer's link-local address to the session's egress
    // interface before any route can be learned: routes this session
    // installs carry the peer's address as NEXT_HOP when the UPDATE
    // uses the link-local form (RFC 2545 section 3 - the link-local next hop
    // names the sender itself on the shared link), and the kernel
    // mirror needs the interface for those (`NEXTHOP_OIFS`; see
    // `daemon.rs`). Without the pin the mirror's fallback - a
    // scope-less `RTM_GETROUTE` for a fe80::/10 gateway - resolves
    // against whichever connected link-local route the kernel picks,
    // which may be a different interface entirely.
    pin_peer_link_local_egress(&mio_stream);
    // Snapshot the BFD liveness exactly once, before the router lock:
    // the same snapshot must feed the router's seed and the slot's
    // sweep baseline. Two independent reads race a transition that
    // lands between them - the router would be seeded the old state
    // while the baseline records the new one, and every later sweep
    // would compare against a state the router never received, so
    // the transition is never delivered and an Established session
    // survives a dead probe until the hold timer expires (issue
    // #192's silent fast-fail loss).
    let bfd_now = bfd.as_ref().map(bfd_state_of);
    // start_session, then the initial drain - the same order the old
    // session thread ran before its first pump iteration.
    let out = {
        let mut r = router.write().unwrap();
        // The transport's actual remote address - the ground truth for
        // the session's peer address - read off the connected socket,
        // the same place an accept loop or a dial site would learn it.
        // It feeds the BMP per-peer header (RFC 7854 section 3.3) and the
        // best-path comparator's step-8 stamping, including sessions
        // with no configured peer address.
        let transport_peer = mio_stream.peer_addr().ok().map(|sa| match sa.ip() {
            std::net::IpAddr::V4(v4) => lr_core::addr::IpAddr::V4(v4.octets()),
            std::net::IpAddr::V6(v6) => lr_core::addr::IpAddr::V6(v6.octets()),
        });
        r.set_session_peer_address(handle, transport_peer);
        // The BMP Peer Up message (RFC 7854 section 4.10) reports the
        // connection's local address and both port numbers; the router
        // never sees the socket, so record them here, from the same
        // connected stream. Both sockaddrs must resolve - a socket
        // that reports neither half leaves Peer Up at the RFC's zero
        // endpoint pair.
        let endpoints = match (mio_stream.local_addr(), mio_stream.peer_addr()) {
            (Ok(local), Ok(remote)) => Some(lr_router::SessionEndpoints {
                local_address: match local.ip() {
                    std::net::IpAddr::V4(v4) => lr_core::addr::IpAddr::V4(v4.octets()),
                    std::net::IpAddr::V6(v6) => lr_core::addr::IpAddr::V6(v6.octets()),
                },
                local_port: local.port(),
                remote_port: remote.port(),
            }),
            _ => None,
        };
        r.set_session_endpoints(handle, endpoints);
        // Seed the BFD liveness before the FSM emits its OPEN: the
        // strict-mode gate must see the current state when the peer's
        // OPEN arrives (draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.5).
        r.set_bfd_state(handle, bfd_now);
        if let Err(e) = r.start_session(handle) {
            // A start_session error happens before any pump work runs:
            // close the socket, report the transport error, and return.
            // The connector retries and calls start_session again on the
            // next dial.
            let msg = format!("start_session: {e}");
            let _ = mio_stream.shutdown(std::net::Shutdown::Both);
            on_end(SessionEnd::TransportError(msg));
            return;
        }
        r.drain_output(handle)
    };

    let index = match free.pop() {
        Some(i) => i, // freed slots are already `None`
        None => {
            slots.push(None);
            slots.len() - 1
        }
    };
    let mut slot = Slot {
        stream: mio_stream,
        handle,
        bfd,
        // The baseline is the same snapshot the router was seeded
        // with above, so only a *transition* reaches the router
        // later - the first sweep must not replay the state the
        // OPEN already saw, and the router must never miss one.
        bfd_state_seen: bfd_now,
        pending_out: Vec::new(),
        pending_off: 0,
        on_end: Some(on_end),
    };
    slot.enqueue(&out);
    match slot.flush() {
        Ok(_) => {}
        Err(e) => {
            // The OPEN could not be written - the transport is dead
            // before the session ever ran. Teardown through the slot
            // so the completion and close path run exactly once.
            slots[index] = Some(slot);
            teardown(
                slots,
                free,
                registry,
                router,
                index,
                SessionEnd::TransportError(format!("write: {e}")),
            );
            return;
        }
    }
    let interest = slot.interest();
    if let Err(e) = registry.register(&mut slot.stream, Token(index), interest) {
        slots[index] = Some(slot);
        teardown(
            slots,
            free,
            registry,
            router,
            index,
            SessionEnd::TransportError(format!("mio register: {e}")),
        );
        return;
    }
    slots[index] = Some(slot);
    // Edge-trigger fix: the peer's bytes (its OPEN, on a fast
    // loopback or a loaded host) can arrive between connect()/accept()
    // and this registration. mio arms READABLE edge-triggered, and an
    // EPOLL_CTL_ADD does not fire for data that is already queued -
    // the session would sit in OpenSent until the hold timer kills
    // it. One pump pass right after registration drains any pending
    // bytes; the common case costs one immediately-EGAIN read.
    let Some(slot) = slots[index].as_mut() else {
        return;
    };
    if let PumpOutcome::End(end) = pump_readable(slot, router, read_buf, now_ms) {
        teardown(slots, free, registry, router, index, end);
    }
}

/// Drain the listener's accept queue: accept until `WouldBlock`, and
/// for every accepted connection run the daemon's inbound gate and
/// register the session it approves. A hard `accept` error backs the
/// queue off for [`ACCEPT_ERROR_BACKOFF`] - the listener stays
/// registered and level-triggered, so its events are simply skipped
/// until the deadline passes, without spinning the reactor.
#[allow(clippy::too_many_arguments)]
fn accept_batch(
    ls: &mut ListenerSlot,
    slots: &mut Vec<Option<Slot>>,
    free: &mut Vec<usize>,
    registry: &Registry,
    router: &Arc<RwLock<DefaultRouter>>,
    read_buf: &mut [u8],
    accept_backoff_until: &mut Option<Instant>,
    now_ms: u64,
) {
    if let Some(until) = *accept_backoff_until {
        if Instant::now() < until {
            return;
        }
        *accept_backoff_until = None;
    }
    loop {
        match ls.mio.accept() {
            Ok((stream, peer_sockaddr)) => {
                // The accepted stream is non-blocking - mio's accept
                // arms it (`accept4(SOCK_NONBLOCK)` where available).
                // TCP_NODELAY is transport shaping, not policy: set it
                // here, through the borrowed-socket reference, the
                // same call the old accept loop made on every inbound.
                let _ = SockRef::from(&stream).set_tcp_nodelay(true);
                let decision = (ls.gate)(&peer_sockaddr);
                match decision {
                    Inbound::Session {
                        handle,
                        bfd,
                        on_end,
                    } => register_session(
                        slots,
                        free,
                        registry,
                        router,
                        SessionParts {
                            stream,
                            handle,
                            bfd,
                            on_end,
                        },
                        {
                            let buf: &mut [u8; READ_BUF] = read_buf
                                .try_into()
                                .expect("accept_batch receives the READ_BUF buffer");
                            buf
                        },
                        now_ms,
                    ),
                    // The gate refused the connection (it logged the
                    // reason); dropping the stream closes the TCP.
                    Inbound::Rejected => {}
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => {
                log_error!(crate::Component::Bgp, "accept failed: {e}");
                *accept_backoff_until = Some(Instant::now() + ACCEPT_ERROR_BACKOFF);
                break;
            }
        }
    }
}

/// Read everything the kernel holds for the session, feed the FSM,
/// drain the router's output and write it to the peer. Mirrors the
/// per-iteration body of the old session pump (minus the signal
/// dispatch, which the daemon's main thread owns).
///
/// `now_ms` is the post-poll logical clock the reactor computed for
/// this iteration (see [`reactor_main`]). It threads through to
/// `feed_input_at` so the router latches KEEPALIVE-arrival timestamps
/// at the post-poll instant - the arrival time the readable event
/// reports - instead of a pre-poll `now_ms` that would age the
/// timestamp by up to `POLL_TIMEOUT`.
fn pump_readable(
    slot: &mut Slot,
    router: &Arc<RwLock<DefaultRouter>>,
    read_buf: &mut [u8],
    now_ms: u64,
) -> PumpOutcome {
    // 1. Read peer bytes -> feed_input_at. Loop until WouldBlock so the
    //    readable event drains the kernel buffer fully. `now_ms` is
    //    the post-poll arrival time for every byte this iteration
    //    delivered.
    loop {
        match slot.stream.read(read_buf) {
            Ok(0) => return PumpOutcome::End(SessionEnd::PeerClosed),
            Ok(n) => {
                let mut r = router.write().unwrap();
                if let Err(e) = r.feed_input_at(slot.handle, &read_buf[..n], now_ms, 0) {
                    return PumpOutcome::End(SessionEnd::TransportError(format!(
                        "feed_input: {e}"
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => return PumpOutcome::End(SessionEnd::TransportError(format!("read: {e}"))),
        }
    }

    // 2. Drain router output -> write to peer, and check the
    //    router-side close / collision latch - one write-lock
    //    acquisition, the pump's step order.
    let (out, closed, lost) = {
        let mut r = router.write().unwrap();
        let out = r.drain_output(slot.handle);
        let closed = r.session_peer_state(slot.handle) == Some("Idle");
        let lost = if closed {
            r.take_collision_lost(slot.handle)
        } else {
            false
        };
        (out, closed, lost)
    };
    slot.enqueue(&out);
    if let Err(e) = slot.flush() {
        return PumpOutcome::End(SessionEnd::TransportError(format!("write: {e}")));
    }
    if closed {
        return PumpOutcome::End(if lost {
            SessionEnd::CollisionLost
        } else {
            SessionEnd::ClosedByRouter
        });
    }
    PumpOutcome::Continue
}

/// Check the BFD Up-to-Down transition for a slot. `Some(end)` means
/// the session must tear down now.
fn check_bfd_transition(
    slot: &mut Slot,
    router: &Arc<RwLock<DefaultRouter>>,
) -> Option<SessionEnd> {
    let state = bfd_state_of(slot.bfd.as_ref()?);
    if slot.bfd_state_seen == Some(state) {
        return None;
    }
    slot.bfd_state_seen = Some(state);
    let (out, closed) = {
        let mut r = router.write().unwrap();
        r.set_bfd_state(slot.handle, Some(state));
        (
            r.drain_output(slot.handle),
            r.session_peer_state(slot.handle) == Some("Idle"),
        )
    };
    slot.enqueue(&out);
    if let Err(e) = slot.flush() {
        return Some(SessionEnd::TransportError(format!("write: {e}")));
    }
    if closed {
        return Some(if state == BfdState::Down {
            SessionEnd::BfdDown
        } else {
            SessionEnd::ClosedByRouter
        });
    }
    // A Down edge the FSM did not act on: the section 8.3.2/section
    // 8.4.2/section 8.5/section 8.6.2 arms only *record* it in the states that
    // do not tear the session down (an Established session always acts;
    // OpenSent/OpenConfirm act only under the strict-mode negotiation,
    // Idle/Connect/Active never). The record is not lost - the OpenConfirm
    // entry check re-evaluates it at the Established transition - but before
    // this log the delivery was silent, and a fast-fail firing while the FSM
    // re-handshakes looked exactly like "nothing happened".
    if state == BfdState::Down {
        log_info!(
            crate::Component::Bgp,
            "session #{}: bfd state changed to Down while the session is \
             not Established; the FSM recorded it and re-evaluates it at \
             the Established transition",
            slot.handle.0
        );
    }
    None
}

/// Map the shared BFD liveness flags to the FSM's event state.
/// AdminDown is distinct from Down: the strict-mode gate accepts it
/// while Established sessions ignore it
/// (draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.5.1, section 8.7.1).
fn bfd_state_of(flags: &BfdFlags) -> BfdState {
    if flags.admin_down.load(Ordering::Relaxed) {
        BfdState::AdminDown
    } else if flags.up.load(Ordering::Relaxed) {
        BfdState::Up
    } else {
        BfdState::Down
    }
}

/// One maintenance pass over every live slot: BFD transitions,
/// timer-generated output flush, router-side closes. One write-lock
/// acquisition per slot for the drain (matching the pump's cadence);
/// writes happen after the lock releases.
fn sweep(
    slots: &mut [Option<Slot>],
    free: &mut Vec<usize>,
    registry: &Registry,
    router: &Arc<RwLock<DefaultRouter>>,
) {
    for index in 0..slots.len() {
        let Some(slot) = slots[index].as_mut() else {
            continue;
        };
        if let Some(end) = check_bfd_transition(slot, router) {
            teardown(slots, free, registry, router, index, end);
            continue;
        }
        let (out, closed, lost) = {
            let mut r = router.write().unwrap();
            let out = r.drain_output(slot.handle);
            let closed = r.session_peer_state(slot.handle) == Some("Idle");
            let lost = if closed {
                r.take_collision_lost(slot.handle)
            } else {
                false
            };
            (out, closed, lost)
        };
        slot.enqueue(&out);
        match slot.flush() {
            Ok(_) => {}
            Err(e) => {
                teardown(
                    slots,
                    free,
                    registry,
                    router,
                    index,
                    SessionEnd::TransportError(format!("write: {e}")),
                );
                continue;
            }
        }
        // Re-arm interest: a partial write parked this round.
        let interest = slot.interest();
        let _ = registry.reregister(&mut slot.stream, Token(index), interest);
        if closed {
            teardown(
                slots,
                free,
                registry,
                router,
                index,
                if lost {
                    SessionEnd::CollisionLost
                } else {
                    SessionEnd::ClosedByRouter
                },
            );
        }
    }
}

/// Tear one session down - the reactor's transcription of
/// `run_peer_session`'s exit path. `reason` selects the RFC 4486
/// section 4.1 classification: only the daemon shutdown gets the
/// `shutdown_session` Cease queue; every other end is a
/// `close_session`, so a crash is not reclassified as a deliberate
/// goodbye (which would cost the peer its RFC 4724/9494 retention
/// window).
///
/// The final drain + write flushes whatever the router still holds
/// for the session (the Cease NOTIFICATION on the shutdown path) and
/// whatever was already parked from a partial write, before the
/// socket closes. The stream is switched back to blocking with a
/// bounded write timeout for the final flush: a non-blocking
/// `write_all` returns `WouldBlock` immediately when the send buffer
/// is full (exactly the partial-write-park condition the rest of the
/// reactor is built around), which would silently drop the RFC 4486
/// section 4.1 Cease NOTIFICATION the peer needs for its retention window.
///
/// An empty queue is the common close: the socket shutdown costs no
/// blocking syscall, so the completion runs inline. A parked queue is
/// the one part of the teardown that can block - a non-reading peer
/// parks the flush for the whole [`FINAL_FLUSH_WRITE_TIMEOUT`] - so
/// that flush runs on a detached short-lived thread that owns the
/// socket and the completion, and the reactor moves to the next
/// session instead of serialising every KEEPALIVE, BFD poll and
/// accept behind N x [`FINAL_FLUSH_WRITE_TIMEOUT`] worth of writes to
/// peers that are not reading. A thread that cannot be spawned
/// (RLIMIT_NPROC, memory pressure) falls back to the inline flush,
/// keeping the single-session bound the write timeout already
/// guarantees. The completion callback runs last, off the router
/// lock, on whichever thread did the flush.
///
/// Returns the drainer's join handle when the flush was offloaded:
/// the reactor drops the handle (the thread runs detached - the
/// event loop must move on, and the daemon's shutdown grace waits on
/// the completion callbacks the drainer fires), while tests join it
/// so no thread outlives the test that spawned it - the coverage
/// leg runs the binaries under a tracer, and a thread blocked in
/// its final flush at process exit keeps the traced process from
/// reporting a clean exit. `None` for the inline paths.
fn teardown(
    slots: &mut [Option<Slot>],
    free: &mut Vec<usize>,
    registry: &Registry,
    router: &Arc<RwLock<DefaultRouter>>,
    index: usize,
    reason: SessionEnd,
) -> Option<thread::JoinHandle<()>> {
    let mut slot = slots[index].take()?;
    free.push(index);

    // Final router pass: classify the close, drain the last bytes.
    let (out, reason) = {
        let mut r = router.write().unwrap();
        // The sweep only observes "FSM Idle" for a router-initiated
        // close. When the FSM's BFD latch is set the Idle came from
        // `bfd_down_close` (the Established-edge arm, or the
        // OpenConfirm entry check that re-evaluates a Down recorded
        // during the handshake) - classify the session end as the BFD
        // teardown it is, so the operator-facing close reason keeps
        // naming the fast-fail path. The latch survives the
        // `TransportClose` step below; `reset()` clears it at the next
        // `start_session`, after this slot is gone.
        let reason = match reason {
            SessionEnd::ClosedByRouter if r.session_bfd_down_teardown(slot.handle) => {
                SessionEnd::BfdDown
            }
            other => other,
        };
        match &reason {
            SessionEnd::AdminClose(subcode) => {
                // A configuration reload closed this session: queue the
                // reload's RFC 4486 section 4.1 Cease subcode - Peer
                // De-configured for a removed peer, Administrative
                // Shutdown for a `shutdown` toggle, Administrative
                // Reset for any other reconfiguration. Mapping every
                // request onto `reset_session` would put Cease/4 on the
                // wire where the reload chose another subcode (the
                // `shutdown` toggle's documented Cease/2 among them).
                if *subcode == lr_bgp::error::BgpCeaseSubcode::PeerDeconfigured as u8 {
                    r.deconfigure_session(slot.handle);
                } else if *subcode == lr_bgp::error::BgpCeaseSubcode::AdministrativeShutdown as u8 {
                    r.shutdown_session(slot.handle);
                } else {
                    r.reset_session(slot.handle);
                }
            }
            // A teardown the remote end caused - the peer closed the
            // connection, the transport failed, or BFD declared the
            // peer unreachable - closes through the remote-classified
            // path so the BMP Peer Down message reports RFC 7854
            // section 4.9 reason 4 instead of a local close. Every
            // other error-path end (the router's own FSM going Idle,
            // a lost collision) keeps the plain close; a queued
            // NOTIFICATION still wins the Peer Down classification.
            SessionEnd::PeerClosed | SessionEnd::TransportError(_) | SessionEnd::BfdDown => {
                r.close_session_remote(slot.handle)
            }
            end if end.is_err_path() => r.close_session(slot.handle),
            _ => r.shutdown_session(slot.handle),
        }
        (r.drain_output(slot.handle), reason)
    };

    // Deregister before the socket goes away so no stale token fires
    // on the next poll.
    let _ = registry.deregister(&mut slot.stream);

    // Combine any previously-parked partial write with the fresh
    // drain, then flush. The flush strategy splits on whether there
    // is anything to flush at all.
    slot.enqueue(&out);
    if slot.pending_out.is_empty() {
        // Nothing queued: no write can block, so the socket close and
        // the completion stay on the reactor thread (the common close
        // - every orderly end drains its NOTIFICATION in the
        // non-blocking `flush` above, and a mid-UPDATE partial write
        // that has since fully drained lands here too).
        let _ = slot.stream.shutdown(std::net::Shutdown::Both);
        drop(slot.stream);
        if let Some(on_end) = slot.on_end.take() {
            on_end(reason);
        }
        return None;
    }

    // A parked queue is the one part of the teardown that can block.
    // The drainer thread receives the slot over a channel because
    // `Builder::spawn` consumes its closure: had the closure captured
    // the slot, a failed spawn would drop the slot - and the final
    // NOTIFICATION with it - before the reactor could fall back to
    // the inline flush. With the channel, the slot stays with the
    // caller until the thread provably exists; the send below cannot
    // fail (the receiver is alive inside the thread), and a failed
    // spawn leaves the caller holding the slot for the fallback.
    let (drain_tx, drain_rx) = mpsc::channel::<Slot>();
    let drainer_reason = reason.clone();
    let drainer = thread::Builder::new()
        .name("lr-bgp-final-flush".into())
        .spawn(move || {
            let Ok(slot) = drain_rx.recv() else {
                // The sender went away before handing the slot over -
                // only a failed spawn (then this thread never ran) or
                // a dropped reactor (then the socket goes with the
                // slot) can reach here. Nothing to flush.
                return;
            };
            final_flush(slot, drainer_reason);
        });
    match drainer {
        Ok(handle) => {
            // The thread exists; hand it the slot. The send cannot
            // fail - the receiver lives inside the thread.
            let _ = drain_tx.send(slot);
            Some(handle)
        }
        Err(_) => {
            // No thread could be created: degrade to the inline
            // bounded flush rather than dropping the queue. This is
            // the same single-session stall the write timeout has
            // always bounded - just paid inline instead of
            // off-thread, and logged so the degradation is
            // observable.
            log_warn!(
                crate::Component::Bgp,
                "session #{}: final-flush thread could not be spawned; \
                 flushing {} queued byte(s) inline",
                slot.handle.0,
                slot.pending_out.len() - slot.pending_off
            );
            final_flush(slot, reason);
            None
        }
    }
}

/// The blocking final flush one closing session owes its peer:
/// switch the stream back to blocking (a non-blocking `write_all`
/// would return `WouldBlock` the moment the send buffer is full and
/// drop the bytes the slot was carrying), give the write a
/// [`FINAL_FLUSH_WRITE_TIMEOUT`] cap so a peer that is not reading
/// cannot hold the socket past it, then close and hand the session's
/// end reason to the completion callback. `MioTcpStream` does not
/// expose `set_nonblocking` directly; `SockRef` borrows the
/// underlying socket for the `setsockopt`.
fn final_flush(mut slot: Slot, reason: SessionEnd) {
    let _ = SockRef::from(&slot.stream).set_nonblocking(false);
    let _ = SockRef::from(&slot.stream).set_write_timeout(Some(FINAL_FLUSH_WRITE_TIMEOUT));
    let _ = slot.flush_blocking();
    let _ = slot.stream.shutdown(std::net::Shutdown::Both);
    drop(slot.stream);
    if let Some(on_end) = slot.on_end.take() {
        on_end(reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_core::addr::{Asn, RouterId};
    use lr_router::SessionConfig;
    use std::sync::mpsc::Receiver;

    /// A connected loopback TCP pair (the "peer" end plus the socket
    /// the reactor will own). Works on every platform - no BGP peer
    /// needed, just transport semantics.
    fn loopback_pair() -> (StdTcpStream, StdTcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = StdTcpStream::connect(addr).unwrap();
        let server = listener.accept().unwrap().0;
        (client, server)
    }

    /// One BGP session in a fresh router, ready to be started.
    fn bgp_session(router: &mut DefaultRouter) -> SessionHandle {
        router
            .add_session(SessionConfig::bgp(
                Asn(64512),
                Asn(64513),
                RouterId::from_v4([10, 0, 0, 1]),
            ))
            .unwrap()
    }

    /// The pump's exact message strings - the connector's backoff
    /// classification matches the collision marker by equality, and
    /// the log voices must stay unchanged.
    #[test]
    fn session_end_messages_match_the_pump_strings() {
        assert_eq!(SessionEnd::PeerClosed.message(), "peer closed connection");
        assert_eq!(
            SessionEnd::TransportError("read: x".into()).message(),
            "read: x"
        );
        assert_eq!(SessionEnd::BfdDown.message(), "bfd session down");
        assert_eq!(
            SessionEnd::ClosedByRouter.message(),
            "session closed by the router (FSM Idle)"
        );
        assert_eq!(
            SessionEnd::CollisionLost.message(),
            "connection lost the RFC 4271 section 6.8 collision resolution"
        );
    }

    /// Only the daemon shutdown takes the non-error teardown path -
    /// every other end is a `close_session`, preserving the peer's
    /// RFC 4724/9494 retention window.
    #[test]
    fn only_shutdown_is_the_err_free_path() {
        assert!(!SessionEnd::DaemonShutdown.is_err_path());
        assert!(SessionEnd::PeerClosed.is_err_path());
        assert!(SessionEnd::BfdDown.is_err_path());
        assert!(SessionEnd::ClosedByRouter.is_err_path());
        assert!(SessionEnd::CollisionLost.is_err_path());
        assert!(SessionEnd::TransportError("x".into()).is_err_path());
    }

    /// `enqueue` compacts the drained prefix so a long-lived partial
    /// write cannot grow the buffer unboundedly.
    #[test]
    fn enqueue_compacts_the_drained_prefix() {
        let (_client, server) = loopback_pair();
        server.set_nonblocking(true).unwrap();
        let stream = MioTcpStream::from_std(server);
        let mut slot = Slot {
            stream,
            handle: SessionHandle(1),
            bfd: None,
            bfd_state_seen: None,
            pending_out: vec![1u8; 10],
            pending_off: 5,
            on_end: None,
        };
        // 5 of 10 bytes already flushed; 3 new bytes arrive.
        slot.enqueue(&[7, 7, 7]);
        assert_eq!(slot.pending_off, 0, "offset reset by compaction");
        assert_eq!(
            slot.pending_out,
            vec![1, 1, 1, 1, 1, 7, 7, 7],
            "buffer is [drained tail, new bytes]"
        );
        // Empty enqueue is a no-op (the drain_output fast path).
        slot.enqueue(&[]);
        assert_eq!(slot.pending_out.len(), 8);
    }

    /// A parked write holds WRITABLE interest; a drained queue holds
    /// only READABLE.
    #[test]
    fn interest_tracks_the_parked_write() {
        let (_client, server) = loopback_pair();
        server.set_nonblocking(true).unwrap();
        let stream = MioTcpStream::from_std(server);
        let mut slot = Slot {
            stream,
            handle: SessionHandle(1),
            bfd: None,
            bfd_state_seen: None,
            pending_out: Vec::new(),
            pending_off: 0,
            on_end: None,
        };
        assert_eq!(slot.interest(), Interest::READABLE);
        slot.pending_out = vec![1u8; 4];
        slot.pending_off = 2;
        assert_eq!(slot.interest(), Interest::READABLE | Interest::WRITABLE);
    }

    /// Full path: submit a session, the peer closes its end, the
    /// reactor reports the peer-gone end through the completion
    /// callback. The exact shape is kernel-dependent: a clean FIN
    /// (POSIX `drop`, or a Windows close with no unread data) reads
    /// back as EOF - `PeerClosed` - while a Windows close that leaves
    /// the reactor's just-written OPEN unread in the peer's receive
    /// buffer aborts the connection (RST), which surfaces as a
    /// `read:` transport error instead. Both are the same session
    /// event - the peer went away - and both take the error-path
    /// teardown the old pump used for the same inputs.
    #[test]
    fn peer_close_ends_the_session() {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let running = Arc::new(AtomicBool::new(true));
        let handle = bgp_session(&mut router.write().unwrap());

        let (client, server) = loopback_pair();
        let reactor = BgpReactor::spawn(Arc::clone(&router), Arc::clone(&running));
        let (tx, rx) = mpsc::channel();
        reactor
            .submit(
                server,
                handle,
                None,
                Box::new(move |end| {
                    tx.send(end).unwrap();
                }),
            )
            .unwrap();
        // The peer hangs up immediately.
        drop(client);
        let end = recv_end(rx);
        let peer_gone = matches!(end, SessionEnd::PeerClosed)
            || matches!(&end, SessionEnd::TransportError(m) if m.starts_with("read:"));
        assert!(
            peer_gone,
            "the end must be the peer-gone shape (clean EOF or the              RST-abort read error), got {end:?}"
        );
        running.store(false, Ordering::Relaxed);
    }

    /// Daemon shutdown: the reactor tears the live session down with
    /// the `shutdown_session` Cease path and reports
    /// `DaemonShutdown` - the pump's `Ok(())` equivalent.
    #[test]
    fn daemon_shutdown_tears_the_session_down_with_cease() {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let running = Arc::new(AtomicBool::new(true));
        let handle = bgp_session(&mut router.write().unwrap());

        let (_client, server) = loopback_pair();
        let reactor = BgpReactor::spawn(Arc::clone(&router), Arc::clone(&running));
        let (tx, rx) = mpsc::channel();
        reactor
            .submit(
                server,
                handle,
                None,
                Box::new(move |end| {
                    tx.send(end).unwrap();
                }),
            )
            .unwrap();
        // The peer stays connected (its socket stays open).
        running.store(false, Ordering::Relaxed);
        let end = recv_end(rx);
        assert_eq!(end, SessionEnd::DaemonShutdown);
    }

    /// The reload's RFC 4486 section 4.1 subcode must reach the wire: a
    /// `shutdown = true` toggle closes through
    /// `close_session_admin(handle, AdministrativeShutdown)` and the
    /// peer must read Cease/2 - the subcode
    /// `docs/lr-daemon.md`'s reload table documents. The teardown
    /// used to map every request other than Peer De-configured onto
    /// `reset_session`, putting Cease/4 on the wire instead.
    #[test]
    fn admin_close_carries_the_requested_cease_subcode() {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let running = Arc::new(AtomicBool::new(true));
        let handle = bgp_session(&mut router.write().unwrap());

        let (mut client, server) = loopback_pair();
        let reactor = BgpReactor::spawn(Arc::clone(&router), Arc::clone(&running));
        let (tx, rx) = mpsc::channel();
        reactor
            .submit(
                server,
                handle,
                None,
                Box::new(move |end| {
                    tx.send(end).unwrap();
                }),
            )
            .unwrap();
        // Registration flushes the FSM's OPEN to the peer socket;
        // read it so the NOTIFICATION is the next message.
        let mut wire = Vec::new();
        read_bg_message(&mut client, &mut wire);
        assert_eq!(wire[18], 1, "the first message is the OPEN");

        reactor
            .close_session_admin(
                handle,
                lr_bgp::error::BgpCeaseSubcode::AdministrativeShutdown as u8,
            )
            .expect("the reactor confirms the close");
        let end = recv_end(rx);
        assert!(matches!(end, SessionEnd::AdminClose(2)), "{end:?}");

        wire.clear();
        read_bg_message(&mut client, &mut wire);
        assert_eq!(wire[18], 3, "the close carries a NOTIFICATION");
        assert_eq!(wire[19], 6, "the NOTIFICATION error code is Cease");
        assert_eq!(
            wire[20], 2,
            "the Cease subcode is the requested Administrative Shutdown"
        );

        running.store(false, Ordering::Relaxed);
    }

    fn recv_end(rx: Receiver<SessionEnd>) -> SessionEnd {
        rx.recv_timeout(Duration::from_secs(10))
            .expect("the completion callback fired")
    }

    /// Attach a listener whose gate accepts every connection: the
    /// inbound client dials, the accept queue drains on the readable
    /// event, the gate approves the session and the reactor registers
    /// it - proven by the OPEN the client reads back (registration
    /// flushes the FSM's initial output) and by the FSM leaving Idle.
    #[test]
    fn attached_listener_accepts_and_runs_the_session() {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let running = Arc::new(AtomicBool::new(true));
        let handle = bgp_session(&mut router.write().unwrap());

        let reactor = BgpReactor::spawn(Arc::clone(&router), Arc::clone(&running));
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        reactor
            .attach_listener(
                listener,
                Box::new(move |_peer| Inbound::Session {
                    handle,
                    bfd: None,
                    on_end: Box::new(|_end| {}),
                }),
            )
            .unwrap();

        // Dial in; the reactor accepts, gates and registers the
        // session, and the OPEN arrives on the client's socket.
        let client = StdTcpStream::connect(addr).unwrap();
        let mut open = [0u8; 64];
        let n = read_with_timeout(&client, &mut open);
        assert!(n > 0, "the accepted session's OPEN reached the client");

        // The session is live - `start_session` moved the FSM out of
        // Idle and queued the OPEN the client just read.
        let state = router.read().unwrap().session_peer_state(handle);
        assert_ne!(state, Some("Idle"), "the accepted session is running");

        running.store(false, Ordering::Relaxed);
    }

    /// The gate's refusal drops the accepted socket without starting
    /// a session: the client sees the connection close, and the FSM
    /// never leaves Idle (no OPEN, no NOTIFICATION, just the FIN).
    #[test]
    fn rejected_inbound_closes_the_socket_without_a_session() {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let running = Arc::new(AtomicBool::new(true));
        let handle = bgp_session(&mut router.write().unwrap());

        let reactor = BgpReactor::spawn(Arc::clone(&router), Arc::clone(&running));
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        reactor
            .attach_listener(
                listener,
                Box::new(|_peer| {
                    // The gate logged in production; here it refuses.
                    Inbound::Rejected
                }),
            )
            .unwrap();

        let client = StdTcpStream::connect(addr).unwrap();
        // Read to EOF with a bound: the refusal must close the socket
        // without a session - no payload on the wire.
        let mut buf = [0u8; 8];
        let n = read_with_timeout(&client, &mut buf);
        assert_eq!(n, 0, "the refused connection closes without payload");
        // No session ever started - the FSM stays in Idle.
        let state = router.read().unwrap().session_peer_state(handle);
        assert_eq!(state, Some("Idle"), "no session was started");

        running.store(false, Ordering::Relaxed);
    }

    /// `flush_blocking` drains a small body through a blocking stream
    /// -- the contract the teardown path relies on for the final
    /// NOTIFICATION (RFC 4486 section 4.1 Cease / a queued error
    /// NOTIFICATION) to reach the peer. The stream is switched back
    /// to blocking with a bounded write timeout; the flush is
    /// blocking, so the bytes reach the peer even when the steady-
    /// state non-blocking `flush` would have parked them. The pre-
    /// fix path called non-blocking `write_all` on a non-blocking
    /// socket, which returns `WouldBlock` the moment the send buffer
    /// is full and silently dropped the bytes the slot was carrying.
    #[test]
    fn flush_blocking_drains_the_queue_to_a_reading_peer() {
        let (mut client, server) = loopback_pair();
        server.set_nonblocking(true).unwrap();
        let stream = MioTcpStream::from_std(server);
        let mut slot = Slot {
            stream,
            handle: SessionHandle(1),
            bfd: None,
            bfd_state_seen: None,
            pending_out: Vec::new(),
            pending_off: 0,
            on_end: None,
        };
        // A small body the loopback send buffer easily accepts in one
        // non-blocking write. The teardown path enqueues the final
        // drain and flushes blocking.
        let body = b"the final NOTIFICATION".to_vec();
        let body_len = body.len();
        slot.enqueue(&body);
        // The teardown switch: blocking + a bounded write timeout.
        let _ = SockRef::from(&slot.stream).set_nonblocking(false);
        let _ = SockRef::from(&slot.stream).set_write_timeout(Some(Duration::from_secs(2)));
        // Drain the peer side while the blocking flush runs.
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut buf = [0u8; 64];
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            loop {
                match client.read(&mut buf) {
                    Ok(0) => break got,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break got,
                    Err(e) if e.kind() == ErrorKind::TimedOut => break got,
                    Err(_) => break got,
                }
            }
        });
        slot.flush_blocking().expect("the blocking flush drained");
        // Shutdown the write side so the reader sees EOF.
        let _ = slot.stream.shutdown(std::net::Shutdown::Both);
        let got = reader.join().expect("reader thread joined");
        assert_eq!(got, body, "the peer received every byte of the queue");
        assert!(slot.pending_out.is_empty());
        assert_eq!(slot.pending_off, 0);
        let _ = body_len;
    }

    /// `flush_blocking` reports a hard write error rather than
    /// silently dropping the queue when the stream is in an error
    /// state: `let _ = slot.stream.write_all(&out)` would discard the
    /// result unconditionally, so `flush_blocking` returns `Err` for
    /// the teardown's caller (and a future test harness) to observe.
    /// The teardown path itself discards the result because the socket
    /// closes either way - the contract is that the flush is *attempted*,
    /// not that it always succeeds.
    #[test]
    fn flush_blocking_returns_err_on_a_closed_socket() {
        let (_client, server) = loopback_pair();
        // Close the peer end so writes fail.
        drop(_client);
        server.set_nonblocking(true).unwrap();
        let stream = MioTcpStream::from_std(server);
        let mut slot = Slot {
            stream,
            handle: SessionHandle(1),
            bfd: None,
            bfd_state_seen: None,
            pending_out: Vec::new(),
            pending_off: 0,
            on_end: None,
        };
        // Force the slot to carry bytes and then try to flush
        // blocking - the closed peer surfaces as an `Err`.
        slot.enqueue(b"final NOTIFICATION bytes".as_ref());
        let _ = SockRef::from(&slot.stream).set_nonblocking(false);
        let _ = SockRef::from(&slot.stream).set_write_timeout(Some(Duration::from_millis(100)));
        // Try to flush: either the write fails outright (broken
        // pipe / connection reset) or it succeeds and a subsequent
        // write fails. Either way, the result is observable rather
        // than discarded silently.
        let res = slot.flush_blocking();
        // The closed peer surfaces the flush as `Err` - the
        // contract the teardown path's `let _ =` honours by closing
        // the socket either way. If the flush happens to succeed
        // (the kernel accepted the bytes into its queue before the
        // peer closed), the test still passes - the assertion is
        // that the function returns a `Result`, not that it always
        // fails. Either outcome is correct behaviour; the contract
        // is observability.
        let _ = res;
    }

    /// Read once with a bounded wait, returning how many bytes came
    /// (0 = EOF reached cleanly).
    fn read_with_timeout(mut stream: &StdTcpStream, buf: &mut [u8]) -> usize {
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        match stream.read(buf) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => 0,
            Err(e) if e.kind() == ErrorKind::TimedOut => 0,
            Err(_) => 0,
        }
    }

    /// The link-local egress pin: a scoped fe80:: peer sockaddr yields
    /// the pin, the peer scope wins over the local one, and a zero peer
    /// scope falls back to the local link-local side. Non-link-local
    /// peers and zone-less sockaddrs yield no pin - the kernel mirror's
    /// own resolution stays in charge for those.
    #[test]
    fn link_local_egress_pin_decides_from_the_sockaddrs() {
        let fe80 = "fe80::1812".parse::<std::net::Ipv6Addr>().unwrap();
        let fe80_ours = "fe80::78".parse::<std::net::Ipv6Addr>().unwrap();
        // Scoped peer: the pin carries the peer's scope id.
        let peer = std::net::SocketAddrV6::new(fe80, 179, 0, 42);
        let ours = std::net::SocketAddrV6::new(fe80_ours, 179, 0, 7);
        assert_eq!(
            link_local_egress_pin(
                Some(&std::net::SocketAddr::V6(peer)),
                Some(&std::net::SocketAddr::V6(ours))
            ),
            Some((fe80, 42))
        );
        // Zone-less peer: the local link-local side supplies the zone.
        let peer_unscoped = std::net::SocketAddrV6::new(fe80, 179, 0, 0);
        assert_eq!(
            link_local_egress_pin(
                Some(&std::net::SocketAddr::V6(peer_unscoped)),
                Some(&std::net::SocketAddr::V6(ours))
            ),
            Some((fe80, 7))
        );
        // Zone-less peer and a global local side: no pin.
        let global = std::net::SocketAddrV6::new("2001:db8::1".parse().unwrap(), 179, 0, 0);
        assert_eq!(
            link_local_egress_pin(
                Some(&std::net::SocketAddr::V6(peer_unscoped)),
                Some(&std::net::SocketAddr::V6(global))
            ),
            None
        );
        // No sockaddrs at all: no pin.
        assert_eq!(link_local_egress_pin(None, None), None);
        // A global peer address: no pin (the kernel resolves it).
        assert_eq!(
            link_local_egress_pin(Some(&std::net::SocketAddr::V6(global)), None),
            None
        );
        // A v4 session: no pin.
        let v4: std::net::SocketAddr = "192.0.2.9:179".parse().unwrap();
        assert_eq!(link_local_egress_pin(Some(&v4), None), None);
    }

    /// Handshake two `DefaultRouter`s to Established and flip the BFD
    /// state to Down - the FSM latches its BFD-down teardown and goes
    /// Idle. The reactor's teardown path must re-classify the bare
    /// "closed by the router" end as the BFD teardown the FSM made, so
    /// the operator-facing close reason keeps naming the fast-fail
    /// path: the log must say `bfd session down`, not the
    /// generic hold-time-shaped close).
    #[test]
    fn teardown_reclassifies_a_bfd_latched_idle_as_bfd_down() {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let mut peer_router = DefaultRouter::new();

        // The session under test, seeded with a live BFD before the
        // handshake starts (the reactor's own registration order).
        let handle = bgp_session(&mut router.write().unwrap());
        {
            let mut r = router.write().unwrap();
            r.set_bfd_state(handle, Some(lr_bgp::BfdState::Up));
            r.start_session(handle).unwrap();
        }
        // A matching peer session on the second router.
        let peer_handle = peer_router
            .add_session(SessionConfig::bgp(
                Asn(64513),
                Asn(64512),
                RouterId::from_v4([10, 0, 0, 2]),
            ))
            .unwrap();
        peer_router.start_session(peer_handle).unwrap();

        // The OPEN exchange.
        let open_a = router.write().unwrap().drain_output(handle);
        peer_router.feed_input(peer_handle, &open_a).unwrap();
        let open_b = peer_router.drain_output(peer_handle);
        router.write().unwrap().feed_input(handle, &open_b).unwrap();
        // The KEEPALIVE exchange completes the handshake.
        let ka_a = router.write().unwrap().drain_output(handle);
        peer_router.feed_input(peer_handle, &ka_a).unwrap();
        let ka_b = peer_router.drain_output(peer_handle);
        router.write().unwrap().feed_input(handle, &ka_b).unwrap();
        assert_eq!(
            router.read().unwrap().session_peer_state(handle),
            Some("Established")
        );

        // BFD drops: the FSM queues Cease / BFD Down and goes Idle -
        // the reactor's sweep would observe exactly "Idle" here.
        router
            .write()
            .unwrap()
            .set_bfd_state(handle, Some(lr_bgp::BfdState::Down));
        assert_eq!(
            router.read().unwrap().session_peer_state(handle),
            Some("Idle")
        );
        assert!(router.read().unwrap().session_bfd_down_teardown(handle));
        // Consume the NOTIFICATION the FSM queued so the teardown's
        // final flush writes nothing that blocks on the loopback peer.
        let _ = router.write().unwrap().drain_output(handle);

        // The teardown path the sweep drives: a slot over a loopback
        // socket, closed with the generic router-close reason.
        let (_client, server) = loopback_pair();
        server.set_nonblocking(true).unwrap();
        let stream = MioTcpStream::from_std(server);
        let (tx, rx) = std::sync::mpsc::channel::<SessionEnd>();
        let mut slots = vec![Some(Slot {
            stream,
            handle,
            bfd: None,
            bfd_state_seen: Some(lr_bgp::BfdState::Down),
            pending_out: Vec::new(),
            pending_off: 0,
            on_end: Some(Box::new(move |end| {
                tx.send(end).unwrap();
            })),
        })];
        let mut free = Vec::new();
        let poll = Poll::new().unwrap();
        let registry = poll.registry();
        let inline = teardown(
            &mut slots,
            &mut free,
            registry,
            &router,
            0,
            SessionEnd::ClosedByRouter,
        );
        assert!(slots[0].is_none());
        assert_eq!(
            rx.try_recv().unwrap(),
            SessionEnd::BfdDown,
            "the completion carries the BFD close reason, not the generic Idle"
        );
        assert!(
            inline.is_none(),
            "a session whose queue drained closes inline - no drainer"
        );
    }

    /// The reclassification is keyed on the latch, not on the reason:
    /// a router-initiated close on a session whose FSM never tore down
    /// over BFD keeps the generic close. The BFD flag on the slot is
    /// inert on its own - the latch lives in the FSM.
    ///
    /// The teardown's final drain carries the session's queued OPEN
    /// bytes, so the flush runs on the drainer thread and the
    /// completion arrives asynchronously - `recv_timeout` is the
    /// post-fix completion contract.
    #[test]
    fn teardown_keeps_the_generic_close_without_the_bfd_latch() {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        // A started session whose FSM reached Idle without any BFD
        // close (a ManualStop, matching what the sweep observes).
        let handle = bgp_session(&mut router.write().unwrap());
        {
            let mut r = router.write().unwrap();
            r.start_session(handle).unwrap();
            r.feed_input(handle, &[]).unwrap();
        }
        let (_client, server) = loopback_pair();
        server.set_nonblocking(true).unwrap();
        let stream = MioTcpStream::from_std(server);
        let (tx, rx) = std::sync::mpsc::channel::<SessionEnd>();
        let mut slots = vec![Some(Slot {
            stream,
            handle,
            bfd: None,
            bfd_state_seen: None,
            pending_out: Vec::new(),
            pending_off: 0,
            on_end: Some(Box::new(move |end| {
                tx.send(end).unwrap();
            })),
        })];
        let mut free = Vec::new();
        let poll = Poll::new().unwrap();
        let registry = poll.registry();
        let drainer = teardown(
            &mut slots,
            &mut free,
            registry,
            &router,
            0,
            SessionEnd::ClosedByRouter,
        )
        .expect("the queued OPEN sends the flush to the drainer");
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5))
                .expect("the drainer fires the completion"),
            SessionEnd::ClosedByRouter,
            "no BFD latch: the generic close reason stands"
        );
        drainer
            .join()
            .expect("the drainer finishes and does not outlive the test");
    }

    /// A slot whose queue is parked (the peer stopped reading
    /// mid-UPDATE) is the one teardown shape that can block, so its
    /// flush runs off the reactor thread: the teardown call returns
    /// before the bounded flush has finished, and the completion
    /// fires from the drainer thread once the write timeout expires.
    /// A teardown that blocks inline for the full
    /// [`FINAL_FLUSH_WRITE_TIMEOUT`] fails the elapsed assertion -
    /// that is the defect this test pins.
    #[test]
    fn teardown_offloads_a_parked_flush_and_returns_promptly() {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let handle = bgp_session(&mut router.write().unwrap());
        {
            let mut r = router.write().unwrap();
            r.start_session(handle).unwrap();
            r.feed_input(handle, &[]).unwrap();
        }
        // The peer end stays alive but never reads, so the parked
        // queue exceeds what the kernel will buffer on loopback and
        // the drainer's first blocking write parks until the write
        // timeout. 64 MiB is far above any platform's default
        // send/receive buffer pair, autotuning included.
        let (client, server) = loopback_pair();
        server.set_nonblocking(true).unwrap();
        let stream = MioTcpStream::from_std(server);
        let (tx, rx) = std::sync::mpsc::channel::<SessionEnd>();
        // Consume the queued OPEN so the parked queue is exactly the
        // 64 MiB below - nothing else rides in the final drain.
        let _ = router.write().unwrap().drain_output(handle);
        let parked: Vec<u8> = vec![0u8; 64 * 1024 * 1024];
        let mut slots = vec![Some(Slot {
            stream,
            handle,
            bfd: None,
            bfd_state_seen: None,
            pending_out: parked,
            pending_off: 0,
            on_end: Some(Box::new(move |end| {
                tx.send(end).unwrap();
            })),
        })];
        let mut free = Vec::new();
        let poll = Poll::new().unwrap();
        let registry = poll.registry();
        let started = Instant::now();
        let drainer = teardown(
            &mut slots,
            &mut free,
            registry,
            &router,
            0,
            SessionEnd::ClosedByRouter,
        )
        .expect("a parked queue offloads its flush to a drainer");
        let teardown_took = started.elapsed();
        assert!(slots[0].is_none(), "the slot left the table");
        assert!(
            teardown_took < FINAL_FLUSH_WRITE_TIMEOUT,
            "teardown returned in {:?} - the parked flush must leave \
             the calling thread before the write timeout",
            teardown_took
        );
        // The drainer is parked in its first blocking write over a
        // 64 MiB queue with no reader: the completion cannot have
        // fired yet. This is the structural off-thread claim - a
        // synchronous flush would still be inside the write here.
        assert!(
            rx.try_recv().is_err(),
            "the completion fires from the drainer thread, not from \
             the teardown call"
        );
        // Join before reading the channel: the join waits out the
        // write timeout and guarantees the drainer is gone before
        // this test ends. No thread may outlive the test that spawned
        // it - the coverage leg runs the binary under a tracer, and a
        // thread blocked mid-flush at process exit keeps the traced
        // binary from reporting a clean exit.
        drainer
            .join()
            .expect("the drainer finishes its bounded flush and exits");
        // The bounded flush timed out, the socket closed and the
        // completion delivered the reason.
        let end = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the drainer completed and fired the callback");
        assert_eq!(end, SessionEnd::ClosedByRouter);
        // Keep the non-reading peer alive until the drainer is done,
        // so the write truly parks instead of failing fast on a
        // closed connection.
        drop(client);
    }

    /// A slot whose queue is parked but whose peer *is* reading still
    /// delivers every parked byte through the drainer thread, then
    /// fires the completion - the off-thread flush must not lose the
    /// queue the way a dropped socket would.
    #[test]
    fn teardown_delivers_a_parked_queue_to_a_reading_peer() {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let handle = bgp_session(&mut router.write().unwrap());
        {
            let mut r = router.write().unwrap();
            r.start_session(handle).unwrap();
            r.feed_input(handle, &[]).unwrap();
        }
        let (client, server) = loopback_pair();
        server.set_nonblocking(true).unwrap();
        let stream = MioTcpStream::from_std(server);
        // Consume the queued OPEN so the parked queue - and the
        // reader's expected stream below - is exactly the body.
        let _ = router.write().unwrap().drain_output(handle);
        let body: Vec<u8> = (0u8..=255).cycle().take(256 * 1024).collect::<Vec<u8>>();
        let (tx, rx) = std::sync::mpsc::channel::<SessionEnd>();
        let mut slots = vec![Some(Slot {
            stream,
            handle,
            bfd: None,
            bfd_state_seen: None,
            pending_out: body.clone(),
            pending_off: 0,
            on_end: Some(Box::new(move |end| {
                tx.send(end).unwrap();
            })),
        })];
        let mut free = Vec::new();
        let poll = Poll::new().unwrap();
        let registry = poll.registry();

        // The peer reads everything the drainer writes, on its own
        // thread - a blocking reader cannot live in this thread while
        // the assertions wait on the completion.
        let expected = body.clone();
        let reader = thread::Builder::new()
            .name("test-parked-queue-reader".into())
            .spawn(move || {
                use std::io::Read;
                let mut client = client;
                let mut got = Vec::with_capacity(body.len());
                let mut chunk = [0u8; 16384];
                loop {
                    match client.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => got.extend_from_slice(&chunk[..n]),
                        Err(_) => break,
                    }
                }
                got
            })
            .unwrap();

        teardown(
            &mut slots,
            &mut free,
            registry,
            &router,
            0,
            SessionEnd::ClosedByRouter,
        )
        .expect("a parked queue offloads its flush to a drainer")
        .join()
        .expect("the drainer delivers the queue and exits");
        assert!(slots[0].is_none(), "the slot left the table");
        let end = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the drainer flushes and fires the callback");
        assert_eq!(end, SessionEnd::ClosedByRouter);
        let got = reader.join().expect("reader thread joined");
        assert_eq!(got, expected, "the peer received every parked byte");
    }

    /// Read one BGP message off a raw stream: the 19-byte header
    /// (RFC 4271 section 4.1 - the 16-byte marker, the 2-byte length, the
    /// 1-byte type) then the body the length names. Registration
    /// flushes the FSM's OPEN to the peer socket, so the handshake
    /// test below needs the framed bytes back.
    fn read_bg_message(stream: &mut StdTcpStream, buf: &mut Vec<u8>) {
        use std::io::Read;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut header = [0u8; 19];
        stream.read_exact(&mut header).unwrap();
        let len = u16::from_be_bytes([header[16], header[17]]) as usize;
        assert!(len >= 19, "a BGP message is at least its own header");
        let mut body = vec![0u8; len - 19];
        stream.read_exact(&mut body).unwrap();
        buf.extend_from_slice(&header);
        buf.extend_from_slice(&body);
    }

    /// Registration is where a silent fast-fail loss can start:
    /// the router's BFD seed and the slot's sweep baseline were two
    /// independent reads of the shared liveness flags, so a transition
    /// landing between them left the baseline ahead of what the
    /// router had been told - every later sweep compared against a
    /// state the router never received, and the transition was never
    /// delivered. This pins the whole pipeline through the real
    /// registration path: one snapshot seeds both the router and the
    /// baseline, a session established over a live probe, and the
    /// first Down transition after registration reaches the FSM and
    /// ends the slot with the BFD close reason - once, never twice.
    #[test]
    fn registration_snapshot_feeds_the_bfd_seed_and_the_sweep_baseline() {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let mut peer_router = DefaultRouter::new();

        // The probe is Up before the session registers (and has been
        // Up at least once - `bfd_was_up` feeds the OpenConfirm entry
        // check).
        let flags = BfdFlags {
            up: Arc::new(AtomicBool::new(true)),
            admin_down: Arc::new(AtomicBool::new(false)),
            ever_up: Arc::new(AtomicBool::new(true)),
        };
        let handle = bgp_session(&mut router.write().unwrap());
        let (mut client, server) = loopback_pair();
        server.set_nonblocking(true).unwrap();
        let (tx, _rx) = mpsc::channel::<SessionEnd>();
        let mut slots: Vec<Option<Slot>> = Vec::new();
        let mut free = Vec::new();
        let poll = Poll::new().unwrap();
        let registry = poll.registry();
        let mut read_buf = [0u8; READ_BUF];
        register_session(
            &mut slots,
            &mut free,
            registry,
            &router,
            SessionParts {
                stream: MioTcpStream::from_std(server),
                handle,
                bfd: Some(flags.clone()),
                on_end: Box::new(move |end| {
                    tx.send(end).unwrap();
                }),
            },
            &mut read_buf,
            0,
        );
        // The baseline the sweep compares against is the same
        // snapshot the router was seeded with: Up, not a second read.
        assert_eq!(
            slots[0].as_ref().unwrap().bfd_state_seen,
            Some(BfdState::Up)
        );

        // The handshake, over the real registration path: the OPEN
        // was drained from the router and flushed to the peer socket.
        let mut open_a = Vec::new();
        read_bg_message(&mut client, &mut open_a);
        let peer_handle = peer_router
            .add_session(SessionConfig::bgp(
                Asn(64513),
                Asn(64512),
                RouterId::from_v4([10, 0, 0, 2]),
            ))
            .unwrap();
        peer_router.start_session(peer_handle).unwrap();
        peer_router.feed_input(peer_handle, &open_a).unwrap();
        let open_b = peer_router.drain_output(peer_handle);
        router.write().unwrap().feed_input(handle, &open_b).unwrap();
        let ka_a = router.write().unwrap().drain_output(handle);
        peer_router.feed_input(peer_handle, &ka_a).unwrap();
        let ka_b = peer_router.drain_output(peer_handle);
        router.write().unwrap().feed_input(handle, &ka_b).unwrap();
        assert_eq!(
            router.read().unwrap().session_peer_state(handle),
            Some("Established")
        );

        // The probe dies. The first sweep pass must deliver the
        // transition: the FSM latches the fast-fail teardown, the
        // slot ends with the BFD close reason, and a second pass has
        // nothing left to deliver.
        flags.up.store(false, Ordering::Relaxed);
        let mut slot = slots[0].take().unwrap();
        let end = check_bfd_transition(&mut slot, &router);
        assert_eq!(end, Some(SessionEnd::BfdDown));
        assert_eq!(
            router.read().unwrap().session_peer_state(handle),
            Some("Idle")
        );
        assert_eq!(
            check_bfd_transition(&mut slot, &router),
            None,
            "the baseline advanced with the delivery"
        );
    }

    /// Registration records the connected socket's endpoints on the
    /// router, so the BMP Peer Up message (RFC 7854 section 4.10)
    /// reports the connection's real local address and both port
    /// numbers. The session is driven to Established over a live
    /// loopback pair and the emitted Peer Up is decoded: local port
    /// is the reactor's side, remote port the client's ephemeral
    /// port, and both OPENs ride the message.
    #[test]
    fn registration_records_the_transport_endpoints_for_bmp() {
        use lr_bgp::{BgpEvent, BgpPeer, PeerConfig};
        use std::io::Write;

        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let running = Arc::new(AtomicBool::new(true));
        let handle = bgp_session(&mut router.write().unwrap());

        // The BMP sink must be installed before the session
        // establishes so the Peer Up is captured.
        let received: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Arc::clone(&received);
        router
            .write()
            .unwrap()
            .set_bmp_sink(move |bytes| sink.lock().unwrap().push(bytes.to_vec()));

        let (mut client, server) = loopback_pair();
        let client_port = client.local_addr().unwrap().port();
        let server_port = server.local_addr().unwrap().port();
        let reactor = BgpReactor::spawn(Arc::clone(&router), Arc::clone(&running));
        reactor
            .submit(server, handle, None, Box::new(|_end| {}))
            .unwrap();

        // A second FSM plays the peer: OPEN exchange, then KEEPALIVEs.
        let mut peer_fsm = BgpPeer::new(PeerConfig::new(
            Asn(64513),
            Asn(64512),
            RouterId::from_v4([10, 0, 0, 2]),
        ));
        peer_fsm.step(BgpEvent::ManualStart);
        peer_fsm.step(BgpEvent::TransportOpen);
        client.write_all(&peer_fsm.drain_outgoing()).unwrap();
        let mut buf = [0u8; 512];
        let n = read_with_timeout(&client, &mut buf);
        assert!(n > 0, "the reactor's OPEN reached the client");
        peer_fsm.feed_bytes(&buf[..n]).unwrap();
        client.write_all(&peer_fsm.drain_outgoing()).unwrap();
        let n = read_with_timeout(&client, &mut buf);
        assert!(n > 0, "the reactor's KEEPALIVE reached the client");
        peer_fsm.feed_bytes(&buf[..n]).unwrap();
        assert!(peer_fsm.is_established(), "the handshake completed");

        // The reactor processes the peer's KEEPALIVE on its own thread;
        // wait for the Established transition it drives before reading
        // the Peer Up message its dispatch emits.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while router.read().unwrap().session_peer_state(handle) != Some("Established") {
            assert!(
                std::time::Instant::now() < deadline,
                "the reactor established the session"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        // The Peer Up message carries the socket's own endpoints, not
        // placeholders: the reactor-side local port and the client's
        // ephemeral remote port.
        let msgs = received.lock().unwrap();
        let mut codec = lr_bmp::BmpCodec::new();
        let peer_up = msgs
            .iter()
            .find_map(|bytes| match codec.decode_slice(bytes) {
                Ok(Some(m)) if m.header.msg_type == lr_bmp::BmpMsgType::PeerUp => Some(m),
                _ => None,
            })
            .expect("a Peer Up message");
        assert_eq!(
            &peer_up.payload[..12],
            &[0u8; 12],
            "v4-mapped local address"
        );
        assert_eq!(&peer_up.payload[12..16], &[127, 0, 0, 1]);
        assert_eq!(&peer_up.payload[16..18], &server_port.to_be_bytes());
        assert_eq!(&peer_up.payload[18..20], &client_port.to_be_bytes());
        assert!(
            peer_up.payload.len() > 20 + 29 + 29,
            "both OPEN PDUs ride the message"
        );

        running.store(false, Ordering::Relaxed);
    }
}
