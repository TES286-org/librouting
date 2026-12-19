//! OSPF engine event loop — the shared shape the OSPFv2 and OSPFv3
//! daemons run their main loop on (ROADMAP async-I/O item, the last
//! transport surface).
//!
//! Before this module both engine loops were a 50 ms poll-and-sleep:
//! pump every interface socket (a `recv_from` sweep that hit every
//! socket even when nothing was queued), sleep 50 ms, repeat — an
//! inbound packet waited out up to 50 ms of that sleep before the
//! engine processed it.
//!
//! One `mio::Poll` drives every interface transport instead:
//!
//! - each raw socket registers READABLE through `mio::unix::SourceFd`
//!   (the transport owns the fd; the registration borrows it — the
//!   same shape the BFD supervisor's rx sockets use);
//! - a readable event wakes the loop immediately and the next pump
//!   pass picks the packet up — the engine's own pump order is
//!   untouched, so the timer work (elections, dead timers,
//!   retransmissions, Hellos) runs on every pass exactly as before;
//! - the poll timeout stays the pump's own 50 ms cadence: OSPF's
//!   timers are second-granularity and the pump's checks are
//!   `now >= due` comparisons, so the timer behaviour is bit-for-bit
//!   the poll-and-sleep loop's, minus the sleep between passes;
//! - a `mio::Waker` owned by a watcher thread fires on a pending
//!   signal (peeked, never taken — the loop's own `dispatch_signals`
//!   owns the consume) or the daemon's `running` flag clearing, at
//!   the 100 ms cadence every other daemon surface offers, so signal
//!   dispatch and shutdown keep the latency class they had;
//! - a reload that adds an interface registers the new transport's
//!   fd mid-run through the daemon-side [`PollRegistry`] handle — the
//!   same registration the startup fds get, so the interface's packets
//!   wake the loop immediately instead of waiting out the 50 ms
//!   timeout ceiling. A reload that removes an interface deregisters
//!   the fd before the transport closes it (mirrors the Babel
//!   engine, which registers its reload-added sockets the same way).
//!
//! Non-unix targets keep the poll-and-sleep loop: `SourceFd` has no
//! Windows equivalent, and the OSPF raw transports are Linux-only
//! anyway (the BSD/Windows transports refuse at bind, before the
//! loop). A failed registration (a stub transport's `-1` fd, a
//! `Poll::new` error) also falls back to the poll-and-sleep shape
//! rather than failing the daemon.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// The pump cadence both OSPF engines ran their poll-and-sleep loop
/// at — now the poll timeout ceiling that bounds the worst case
/// between readable events.
pub(super) const PUMP_INTERVAL: Duration = Duration::from_millis(50);

/// The cadence the shutdown watcher peeks signals and `running` at.
/// Unix-only: the watcher belongs to the mio loop; non-unix targets
/// run the poll-and-sleep fallback and never reference it.
#[cfg(target_family = "unix")]
const WATCHER_INTERVAL: Duration = Duration::from_millis(100);

/// Run one OSPF engine's main loop until the daemon stops.
///
/// `built` is the loop from [`build_engine_loop`]; `pump` is one
/// engine pass (receive → demux → elections → timers → originate →
/// transmit — the daemon's own pump order). A `None` loop runs the
/// poll-and-sleep fallback. `recv_buf` stays with the caller: the
/// graceful-restart shutdown flood reuses it after the loop.
pub(super) fn run_engine_loop(
    built: Option<EngineLoop>,
    runtime: &crate::Runtime,
    running: &Arc<AtomicBool>,
    start: &Instant,
    pump: &mut dyn FnMut(u64),
) {
    if let Some(mut loop_) = built {
        loop_.run(runtime, running, start, pump);
        return;
    }
    run_poll_sleep(runtime, running, start, pump);
}

/// Build the engine's event loop and register the startup interface
/// fds READABLE.
///
/// The construction is split from [`run_engine_loop`] so the daemon
/// can take its [`PollRegistry`] handle before the first pump pass —
/// a reload that lands inside the loop then has the handle already
/// in place. Returns `None` on non-unix targets and on a failed
/// registration, where the caller runs the poll-and-sleep fallback.
pub(super) fn build_engine_loop(fds: &[i32], running: &Arc<AtomicBool>) -> Option<EngineLoop> {
    EngineLoop::build(fds, running)
}

/// The daemon-side handle on the engine loop's poll registration.
///
/// The daemon's reload path uses it: an added interface registers
/// its transport's raw fd so readable events wake the loop, and a
/// removed interface deregisters before the transport closes the
/// fd. Tokens hand out monotonically from where the startup fds
/// stopped — the loop never demuxes by token (the pump sweeps every
/// socket each pass), so tokens only need to be unique.
///
/// The types are cross-platform (mio's poll substrate compiles on
/// every target); only the register/deregister work — the
/// `mio::unix::SourceFd` borrow — is unix. Off unix the handle is
/// never constructed (the loop runs the poll-and-sleep fallback) and
/// the methods answer their inert arms.
pub(super) struct PollRegistry {
    // Read by the unix arms of the register/deregister work below
    // only. Off unix those arms are compiled out, the handle is never
    // constructed, and the inert arms never touch the fields — the
    // dead-code hint keeps the field reads from failing `-D warnings`.
    #[cfg_attr(not(target_family = "unix"), allow(dead_code))]
    registry: Arc<mio::Registry>,
    #[cfg_attr(not(target_family = "unix"), allow(dead_code))]
    next_token: usize,
}

impl PollRegistry {
    /// Register one interface fd READABLE. Returns false (and logs)
    /// when the registration fails — the interface still runs, at
    /// the pump's timeout ceiling instead of immediate wakeups.
    pub(super) fn register_interface_fd(&mut self, fd: i32) -> bool {
        #[cfg(target_family = "unix")]
        {
            use mio::unix::SourceFd;
            let mut source = SourceFd(&fd);
            match self.registry.register(
                &mut source,
                mio::Token(self.next_token),
                mio::Interest::READABLE,
            ) {
                Ok(()) => {
                    self.next_token += 1;
                    true
                }
                Err(e) => {
                    log_error!(
                        crate::Component::Ospf,
                        "mio register reload interface socket {fd}: {e} — pump ceiling stays"
                    );
                    false
                }
            }
        }
        #[cfg(not(target_family = "unix"))]
        {
            let _ = fd;
            true
        }
    }

    /// Deregister one interface fd — call before the transport
    /// closes it. The loop stops watching the fd's readable events;
    /// the pump's own sweep never consulted the registration for
    /// which sockets to read, so nothing else changes.
    pub(super) fn deregister_interface_fd(&mut self, fd: i32) {
        #[cfg(target_family = "unix")]
        {
            use mio::unix::SourceFd;
            let mut source = SourceFd(&fd);
            if let Err(e) = self.registry.deregister(&mut source) {
                log_debug!(
                    crate::Component::Ospf,
                    "mio deregister reload interface socket {fd}: {e}"
                );
            }
        }
        #[cfg(not(target_family = "unix"))]
        {
            let _ = fd;
        }
    }
}

/// The poll-and-sleep fallback: the exact loop the engines ran before
/// the event loop (a non-unix target, or a registration failure).
fn run_poll_sleep(
    runtime: &crate::Runtime,
    running: &Arc<AtomicBool>,
    start: &Instant,
    pump: &mut dyn FnMut(u64),
) {
    while running.load(Ordering::Relaxed) {
        crate::dispatch_signals(runtime);
        if !running.load(Ordering::Relaxed) {
            break;
        }
        let now_ms = start.elapsed().as_millis() as u64;
        pump(now_ms);
        thread::sleep(PUMP_INTERVAL);
    }
}

/// The reserved token the shutdown waker fires; interface tokens are
/// indices from 0 upward.
#[cfg(target_family = "unix")]
const WAKER_TOKEN: usize = usize::MAX;

/// The event loop: every interface fd registered READABLE, one waker.
pub(super) struct EngineLoop {
    poll: mio::Poll,
    events: mio::Events,
}

impl EngineLoop {
    /// Build and register. `None` falls the caller back to the
    /// poll-and-sleep loop. Off unix there is no fd surface to
    /// register (`SourceFd` has no Windows equivalent), so the loop
    /// never builds there.
    fn build(fds: &[i32], running: &Arc<AtomicBool>) -> Option<Self> {
        #[cfg(target_family = "unix")]
        {
            use mio::unix::SourceFd;

            let poll = mio::Poll::new().ok()?;
            let registry = poll.registry().try_clone().ok()?;
            let waker = mio::Waker::new(&registry, mio::Token(WAKER_TOKEN)).ok()?;
            let waker = Arc::new(waker);
            for (i, fd) in fds.iter().enumerate() {
                let fd = *fd;
                let mut source = SourceFd(&fd);
                if let Err(e) =
                    registry.register(&mut source, mio::Token(i), mio::Interest::READABLE)
                {
                    log_error!(
                        crate::Component::Ospf,
                        "mio register interface socket {i}: {e} — poll-and-sleep fallback"
                    );
                    return None;
                }
            }
            // The waker watcher: a pending signal (peeked) or the
            // `running` flag clearing wakes the poll within the cadence
            // every daemon surface offers.
            let running = Arc::clone(running);
            let _ = thread::Builder::new()
                .name("lr-ospf-waker".into())
                .spawn(move || {
                    while running.load(Ordering::Relaxed) {
                        thread::sleep(WATCHER_INTERVAL);
                        if !running.load(Ordering::Relaxed) || crate::signal::peek_pending() {
                            let _ = waker.wake();
                        }
                    }
                });
            Some(Self {
                poll,
                events: mio::Events::with_capacity(64),
            })
        }
        #[cfg(not(target_family = "unix"))]
        {
            let _ = (fds, running);
            None
        }
    }

    /// The daemon-side registration handle: the registry plus the
    /// next free token (`startup_fds` is how many the startup
    /// registration consumed).
    pub(super) fn registry_handle(&self, startup_fds: usize) -> PollRegistry {
        PollRegistry {
            registry: self
                .poll
                .registry()
                .try_clone()
                .expect("registry clone")
                .into(),
            next_token: startup_fds,
        }
    }

    fn run(
        &mut self,
        runtime: &crate::Runtime,
        running: &Arc<AtomicBool>,
        start: &Instant,
        pump: &mut dyn FnMut(u64),
    ) {
        while running.load(Ordering::Relaxed) {
            crate::dispatch_signals(runtime);
            if !running.load(Ordering::Relaxed) {
                break;
            }
            self.events.clear();
            let _ = self.poll.poll(&mut self.events, Some(PUMP_INTERVAL));
            if !running.load(Ordering::Relaxed) {
                break;
            }
            // The pump is the engine's own pass — the readable events
            // (or the timeout ceiling) only decide *when* it runs.
            let now_ms = start.elapsed().as_millis() as u64;
            pump(now_ms);
        }
    }
}

#[cfg(all(test, target_family = "unix"))]
mod tests {
    use super::*;

    /// A reload registration takes wakeups from the fd, and a
    /// deregistration gives them back. The mechanics the daemon's
    /// reload path relies on, pinned without a raw socket: a bound
    /// UDP socket stands in for the interface transport's fd.
    #[test]
    fn reload_registration_round_trip() {
        use std::os::fd::AsRawFd;

        let sock = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("bind");
        let peer = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("bind");
        let target = sock.local_addr().expect("local addr");

        let mut poll = mio::Poll::new().expect("poll");
        let mut pr = PollRegistry {
            registry: poll.registry().try_clone().expect("registry").into(),
            next_token: 0,
        };

        // Registered: the datagram wakes the poll.
        assert!(pr.register_interface_fd(sock.as_raw_fd()));
        peer.send_to(b"x", target).expect("send");
        let mut events = mio::Events::with_capacity(8);
        poll.poll(&mut events, Some(std::time::Duration::from_millis(200)))
            .expect("poll");
        assert!(
            events.iter().any(|e| e.token() == mio::Token(0)),
            "the registered fd's readable event reaches the poll"
        );
        // Drain the datagram so the next poll starts clean.
        let mut buf = [0u8; 8];
        let _ = sock.recv_from(&mut buf);

        // Deregistered: the same datagram no longer wakes it.
        pr.deregister_interface_fd(sock.as_raw_fd());
        peer.send_to(b"x", target).expect("send");
        let mut events = mio::Events::with_capacity(8);
        poll.poll(&mut events, Some(std::time::Duration::from_millis(50)))
            .expect("poll");
        assert!(
            !events.iter().any(|e| e.token() == mio::Token(0)),
            "the deregistered fd produces no event"
        );
    }
}
