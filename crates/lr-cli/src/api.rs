//! Runtime API for `lr-daemon` - operational visibility over a Unix
//! stream socket (the BIRD control-socket / FRR vty pattern, kept
//! deliberately minimal).
//!
//! The daemon exposes a line-oriented command protocol:
//!
//! ```text
//! $ socat - UNIX-CONNECT:/run/lr-daemon.api
//! status
//! version 0.1.0
//! local-as 64512
//! ...
//! sessions
//! #1 name=upstream-a direction=in kind=bgp local-as=64512 peer-as=64513 state=Established ...
//! routes
//! 203.0.113.0/24 via 192.0.2.1 proto=Bgp metric=0
//! shutdown
//! shutting down
//! ```
//!
//! One command per line; the connection stays open until `quit` or EOF.
//! A live daemon serving the configured path is refused rather than
//! clobbered, a path that is not a socket file is never unlinked, a
//! stale socket from an unclean shutdown is replaced, and the configured
//! path is published owner-only (0600, staged then renamed into place,
//! plus a kernel-supplied peer-credential gate on top of the file mode).
//!
//! The server thread never holds the router lock while blocking on I/O:
//! it locks only for the duration of a single command.
//!
//! The context types are platform-independent data; only the transport
//! (`spawn` and friends) is Unix-specific. Platforms without Unix domain
//! sockets compile the same caller code against the same types and get a
//! clear refusal at startup instead of a pretend API.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};

use lr_router::{DefaultRouter, RouterInstance};

/// The top MPLS label of a route's private label stack (the
/// `LrMplsLabelStack` attribute BGP-LU and OSPF SR reception use),
/// for the `routes` output. `None` for unlabelled routes. Shared by
/// the Unix and the Windows connections so the `routes` command's
/// output is byte-identical across platforms.
pub(crate) fn route_label(route: &lr_core::rib::Route) -> Option<u32> {
    let attr = route.attributes.get(lr_core::attr::AttrTag(
        lr_bgp::path::AttrType::LrMplsLabelStack.to_u8(),
    ))?;
    let stack = lr_mpls::LabelStack::decode_4octet(attr.value).ok()?;
    stack.labels().first().map(|l| l.value)
}

/// The `help` command's reply: every command the runtime API
/// dispatches, declared as one table and rendered by `crate::usage`.
/// Both transports (the Unix socket and the Windows named pipe)
/// print the same bytes, and the reply stays plain ASCII - it is a
/// wire surface.
pub(crate) fn help_reply() -> String {
    let doc = crate::usage::usage_doc! {
        section "commands" {
            "status" => "daemon summary (version, identity, uptime, counters)",
            "sessions" => "one line per neighbour (bidirectional peers merge)",
            "sessions directions" => "one line per session direction",
            "routes" => "Loc-RIB dump (one route per line)",
            "routes <prefix>" => "Loc-RIB paths of one prefix (point read)",
            "mrt PATH" => "write the Loc-RIB as an MRT dump (RFC 6396)",
            "show status" => "extended summary (per-protocol counts, memory)",
            "show sessions [directions] [detail]" =>
                "per-neighbour stats (name, direction, transitions, uptime, last error)",
            "show session <name>" => "deep dive for one session (name or numeric handle)",
            "show routes count" => "Loc-RIB grouped by protocol",
            "show route [prefix] [all] [protocol <name>]" => "BIRD-style Loc-RIB view",
            "show protocols [name]" => "BGP sessions and OSPF/Babel engines",
            "show ospf [name|neighbors|interface|topology|state|lsadb]" => "OSPF view",
            "show babel [name|interfaces|neighbors|entries|routes]" => "Babel view",
            "show memory" => "process RSS and virtual size",
            "show roa" => "ROA table dump (BIRD `show roa` parity)",
            "show roa count" => "ROA table summary line only",
            "show peer-health" => "per-session peer-health state (rollout tier, flap counters)",
            "session <name> soft-in" => "re-evaluate import policy (FRR `clear ip bgp * soft in`)",
            "session <name> refresh-in [family]" => "RFC 2918 route-refresh request",
            "reload" => "re-apply configuration (SIGHUP equivalent)",
            "shutdown" => "graceful shutdown (immediate)",
            "shutdown drain" => "issue #53 graceful drain (rate-limited)",
            "shutdown status" => "drain lifecycle (running | draining | drained)",
            "shutdown abort" => "cancel a drain in progress (best-effort)",
            "help" => "this text",
            "quit" => "close this connection",
        }
    };
    doc.render(&crate::usage::RenderOptions {
        indent: 2,
        ..crate::usage::RenderOptions::default()
    })
}

/// Write the `routes` dump - one line per stored path, with RFC 7911
/// Add-Path a prefix can hold several ranked paths, distinguished by
/// their path identifiers. Labelled routes (RFC 8277 BGP-LU, RFC 8665
/// OSPF prefix-SIDs) append `label=<top>` - the MPLS label the kernel
/// mirror installs, what `show mpls table` on FRR would print. BGP
/// rows carry their live path attributes (the `show route` tail:
/// as-path, origin, local-pref, med, communities) so an operator can
/// read what a peer advertised without an offline MRT dump.
///
/// `prefix` narrows the dump to the exact-prefix point read
/// (`routes <prefix>`): the Loc-RIB seeks the prefix instead of
/// walking the table, so a single-prefix query costs one range seek,
/// not the full dump a client-side filter needed. The reads go
/// through the shared Loc-RIB handle (per-family shard locks) - an
/// API client dumping routes never waits behind the writer's tick.
pub(crate) fn write_routes(
    rib: &lr_rib::LocRib,
    out: &mut dyn std::io::Write,
    prefix: Option<lr_core::addr::Prefix>,
) {
    // The prefix form keeps its bounded `paths_for_prefix` slice; the
    // whole-table form streams the snapshot iterator directly - a
    // collected intermediate would be a second full-table `Vec` for
    // rows the reply consumes once, in order, and nothing else.
    let routes: Box<dyn Iterator<Item = lr_core::rib::Route>> = match prefix {
        Some(p) => Box::new(rib.paths_for_prefix(&p).into_iter()),
        None => Box::new(rib.iter_paths()),
    };
    for route in routes {
        let _ = writeln!(
            out,
            "{} via {} proto={:?} metric={} path-id={}{}{}",
            route.key.prefix,
            route
                .next_hop
                .map(|n| n.to_string())
                .unwrap_or_else(|| "(none)".to_string()),
            route.protocol,
            route.preference.metric,
            route.path_id,
            match route_label(&route) {
                Some(label) => format!(" label={label}"),
                None => String::new(),
            },
            crate::show::route_attr_tail(&route)
        );
    }
}

/// The `sessions` / `sessions directions` reply body - the one
/// renderer both transports serve, so the Unix socket and the
/// Windows named pipe print byte-identical rows (the documented
/// platform promise). `directions` splits each bidirectional peer's
/// two sessions into one row per direction; `false` merges them into
/// the live one's row.
pub(crate) fn sessions_body(
    router: &Arc<RwLock<DefaultRouter>>,
    session_idents: &crate::show::SessionIdents,
    directions: bool,
) -> String {
    // The neighbour view: a bidirectional peer's two directions
    // merge into the live one's row (the collision loser's permanent
    // Idle/Active line was operational noise - one peer, two rows,
    // one always red). `sessions directions` splits every pair apart
    // again for the deep-dive case.
    let (summaries, idents) = {
        let idents = session_idents.lock().unwrap();
        let router = router.read().unwrap();
        (router.session_summaries(), idents.clone())
    };
    let rows = crate::show::session_rows(&summaries, &idents, directions);
    let mut body = String::with_capacity(rows.len() * 160);
    for row in &rows {
        crate::show::write_session_summary_line(&mut body, row, false);
        // Only the `exchange-plane` feature's annotation reads the
        // summary here.
        #[cfg(feature = "exchange-plane")]
        let s = &row.summary;
        // Exchange plane (feature `exchange-plane`): per-session
        // record stats - how many prefixes carry a verified record
        // set from this peer and how many partial-transit sets
        // arrived (design section 7). Printed only when non-zero so the
        // default output stays unchanged.
        #[cfg(feature = "exchange-plane")]
        {
            use std::fmt::Write as _;
            let r = router.read().unwrap();
            let h = s.handle;
            let records = r.exchange_plane_records(h).len();
            let partial = r.exchange_plane_partial_transit(h);
            if records > 0 || partial > 0 {
                let _ = writeln!(
                    body,
                    "  exchange-plane: records={} partial-transit={}",
                    records, partial
                );
            }
        }
    }
    body
}

/// The `session <target> <op>` write-side reply body - the one
/// implementation both transports serve. `<target>` is the configured
/// peer name or the numeric session handle (the resolved handle the
/// reply names), so an operator can say either on either platform.
pub(crate) fn handle_session_op(
    rest: &str,
    router: &Arc<RwLock<DefaultRouter>>,
    session_idents: &crate::show::SessionIdents,
) -> String {
    // Parse `<name | handle> <op> [args...]`. The target is the
    // configured peer name (resolved to the pair's live direction,
    // BIRD `clear protocols <name>` style) or the numeric handle.
    // The op is the next token; the rest is op-specific.
    let mut tokens = rest.split_whitespace();
    let Some(target) = tokens.next() else {
        return "error: session requires <name | handle> <op>\n".to_string();
    };
    let handle = {
        let (summaries, idents) = {
            let idents = session_idents.lock().unwrap();
            let router = router.read().unwrap();
            (router.session_summaries(), idents.clone())
        };
        match crate::show::resolve_session_target(&summaries, &idents, target) {
            Ok(h) => h,
            Err(msg) => return format!("error: {msg}\n"),
        }
    };
    let Some(op) = tokens.next() else {
        return format!(
            "error: session {handle} requires an op (try 'soft-in' or 'refresh-in [family]')\n"
        );
    };
    match op {
        "soft-in" => {
            // FRR `clear ip bgp * soft in`: re-evaluate the
            // import policy against the pre-policy Adj-RIB-In.
            // The router core returns Ok(count) on success,
            // Err(msg) when the session is not BGP or the
            // pre-policy RIB was not retained.
            let result = {
                let mut w = router.write().unwrap();
                w.soft_reconfig_inbound(lr_router::SessionHandle(handle))
            };
            match result {
                Ok(count) => format!(
                    "session {handle} soft-in ok re-evaluated={count}\n"
                ),
                Err(msg) => format!("error: session {handle} soft-in failed: {msg}\n"),
            }
        }
        "refresh-in" => {
            // RFC 2918 route-refresh request. Parse the optional
            // family argument (default ipv4-unicast).
            let family_str = tokens.next().unwrap_or("ipv4-unicast");
            let Some(family) = parse_nlri_family(family_str) else {
                return format!(
                    "error: session {handle} refresh-in: unknown family '{family_str}'\n"
                );
            };
            let requested = {
                let mut w = router.write().unwrap();
                w.request_route_refresh(lr_router::SessionHandle(handle), family)
            };
            if requested {
                format!(
                    "session {handle} refresh-in ok family={}\n",
                    family_str
                )
            } else {
                format!(
                    "error: session {handle} refresh-in failed: not established, RFC 2918 not negotiated, or session not BGP\n"
                )
            }
        }
        other => format!(
            "error: session {handle}: unknown op '{other}' (try 'soft-in' or 'refresh-in [family]')\n"
        ),
    }
}

#[cfg(test)]
mod session_cmd_tests {
    use super::*;
    use crate::show::{SessionDirection, SessionIdent};

    /// A router with one BGP session plus a registry entry that names
    /// it - the shape the daemon's session views resolve through.
    fn named_session(name: &str) -> (Arc<RwLock<DefaultRouter>>, crate::show::SessionIdents) {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        router
            .write()
            .unwrap()
            .add_session(lr_router::SessionConfig::bgp(
                lr_core::addr::Asn(64512),
                lr_core::addr::Asn(64513),
                lr_core::addr::RouterId::from_v4([10, 0, 0, 1]),
            ))
            .unwrap();
        let idents: crate::show::SessionIdents = Default::default();
        idents.lock().unwrap().insert(
            1,
            SessionIdent {
                name: name.into(),
                direction: SessionDirection::Outbound,
                pair: 1,
            },
        );
        (router, idents)
    }

    /// The renderer both transports serve prints the documented row
    /// shape - named, directioned - and `directions` splits the pair
    /// while the merged view reports the live row.
    #[test]
    fn sessions_body_renders_the_shared_row_shape() {
        let (router, idents) = named_session("transit-a");
        let merged = sessions_body(&router, &idents, false);
        assert!(
            merged.contains("name=transit-a") && merged.contains("direction=out"),
            "merged row: {merged}"
        );
        let split = sessions_body(&router, &idents, true);
        assert!(
            split.contains("name=transit-a") && split.contains("direction=out"),
            "split row: {split}"
        );
    }

    /// The write-side body resolves the configured peer name - the
    /// Unix surface's own behaviour, now the one implementation both
    /// transports call - and refuses an unknown target by name.
    #[test]
    fn handle_session_op_resolves_the_peer_name() {
        let (router, idents) = named_session("transit-a");
        // A named target resolves to the live handle: the reply names
        // the handle the op acted on (a session that never started
        // re-evaluates nothing - the no-op shape, but with the
        // resolved handle inside).
        let reply = handle_session_op("transit-a soft-in", &router, &idents);
        assert!(
            reply.contains("session 1 soft-in ok re-evaluated=0"),
            "named target resolves to handle 1: {reply}"
        );
        // A numeric target keeps working.
        let reply = handle_session_op("1 soft-in", &router, &idents);
        assert!(
            reply.contains("session 1 soft-in ok re-evaluated=0"),
            "numeric target: {reply}"
        );
        // An unknown name is refused by name, not "invalid handle".
        let reply = handle_session_op("nosuch soft-in", &router, &idents);
        assert_eq!(reply, "error: no session with handle or name 'nosuch'\n");
    }
}

/// Static daemon facts served by `status`.
///
/// Read by the platform-specific `spawn` implementation (Unix
/// domain socket on Unix, named pipe on Windows).
#[derive(Clone)]
pub struct DaemonInfo {
    pub version: String,
    pub local_as: u32,
    pub peer_as: u32,
    pub router_id: String,
    pub config_path: Option<String>,
    /// Resolved config dialect (`lr`, `bird`, `frr` - the TOML
    /// dialect no longer loads, so a running daemon never carries
    /// it); `None` when the daemon was started without a config
    /// file.
    pub config_dialect: Option<String>,
}

/// Everything the API thread needs to answer commands.
///
/// See [`DaemonInfo`] for the platform-specific use of these fields.
#[cfg_attr(not(any(unix, windows)), expect(dead_code))]
pub struct ApiContext {
    pub info: DaemonInfo,
    pub router: Arc<RwLock<DefaultRouter>>,
    /// The shared Loc-RIB handle. The RIB-dumping commands (`routes`,
    /// `mrt`, `show
    /// routes count`, the `rib-entries` status line) read through the
    /// per-family shard locks instead of the router's `RwLock`, so an
    /// API client never waits behind the writer's tick. Session reads
    /// still go through `router` - the sessions table is not sharded.
    pub rib: std::sync::Arc<lr_rib::LocRib>,
    pub running: Arc<AtomicBool>,
    /// Re-apply configuration (SIGHUP equivalent); returns the log
    /// lines describing what was (not) applied.
    pub reload: Box<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Protocol-specific extra `status` lines (e.g. LDP adjacency /
    /// session / binding counters). Returns the lines verbatim.
    pub status_lines: Box<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Daemon-wide graceful drain controller. Wired by
    /// the daemon startup path; the API's `shutdown drain` and
    /// `shutdown status` commands delegate to it. `None` when the
    /// daemon does not expose drain (a library embedder wiring
    /// [`ApiContext`] by hand can leave this out and the API simply
    /// refuses `shutdown drain`).
    pub shutdown: Option<Arc<crate::shutdown::ShutdownController>>,
    /// Live ROA store for `lrctl roa list` / `show roa`. The BGP
    /// daemon populates this with the same
    /// `Arc<RoaStore>` the metrics endpoint already reads through
    /// [`crate::metrics::MetricsContext::roa_len`]; the RTR client
    /// thread swaps snapshots under it. `None` for daemon modes that
    /// have no ROA store (OSPF-only, Babel-only, BMP) - `show roa`
    /// then reports `roa-total 0` rather than a misleading "no
    /// data".
    pub roa_store: Option<Arc<lr_bgp::RoaStore>>,
    /// Peer-health table for `show peer-health`. `None`
    /// when peer-health flap suppression is not enabled (rollout =
    /// `off`); `Some` when the daemon installed a
    /// `PeerHealthImportHook`. The Arc is shared with the hook and
    /// the ticker thread.
    pub peer_health_table: Option<Arc<std::sync::Mutex<lr_peer_health::PeerHealthTable>>>,
    /// Live speaker identity `(local_as, router_id)` reader. When
    /// present, every connection overlays the values it returns onto
    /// the startup snapshot's `local_as` / `router_id` - the BGP
    /// engine's reload updates the underlying runtime state on a
    /// speaker-identity change, and `status` must never serve the
    /// pre-reload identity. `None` for daemon modes without a
    /// reloadable identity (they serve the startup snapshot).
    pub identity: Option<Arc<dyn Fn() -> (u32, String) + Send + Sync>>,
    /// Session handle -> configured peer identity, used by the session
    /// views (`sessions`, `show sessions`, `show protocols`) to name
    /// sessions the way the operator configured them and to merge a
    /// bidirectional peer's two directions into one neighbour row.
    pub session_idents: crate::show::SessionIdents,
    /// Protocol snapshots published by the OSPF and Babel engines.
    pub protocol_views: Arc<crate::proto_views::ProtoViews>,
}

#[cfg(unix)]
mod imp {
    // Only the `exchange-plane` feature's annotation writes to the
    // The `sessions` renderer's `String` body lives in the shared
    // `sessions_body` above, so `mod imp` writes only through the
    // connection's `dyn io::Write` from here.
    use std::io::{BufRead, BufReader, BufWriter, Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, RwLock};
    use std::thread;
    use std::time::Duration;

    use lr_router::DefaultRouter;

    use super::{ApiContext, DaemonInfo};

    use std::os::unix::fs::FileTypeExt as _;

    extern "C" {
        fn chmod(path: *const std::ffi::c_char, mode: u32) -> i32;
        fn geteuid() -> u32;
    }

    /// The staging-name counter: each bind in the same process takes
    /// its own staging name, so two binds in one directory never
    /// collide (the test harness drives several in parallel).
    static STAGING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// `sockaddr_un::sun_path` capacity: 108 octets on Linux, 104 on
    /// the BSD lineage (xnu's `bsd/sys/un.h`, FreeBSD's `sys/un.h`).
    /// `bind` itself refuses a path at or past the limit ("path must
    /// be shorter than SUN_LEN"), so the staging decision reads the
    /// same bound up front.
    #[cfg(unix)]
    const SUN_PATH_LEN: usize = if cfg!(target_os = "linux") { 108 } else { 104 };

    /// Bind the API socket so the configured path never exists with a
    /// mode looser than 0600: bind on a staging name in the same
    /// directory, `chmod 0600` the staging socket with the result
    /// checked, then publish it onto the configured path with an
    /// atomic `rename`. The staging name exists with the default umask
    /// for a few instructions - a socket an attacker cannot name is
    /// not the exposure the mode gate exists to close, and the
    /// peer-credential gate covers any connection queued against it
    /// in the window anyway (the accept loop starts after the rename,
    /// and the first thing it does is check the credential).
    ///
    /// The umask dance (tighten, bind, restore) would avoid the
    /// staging name entirely, but the umask is process-global with no
    /// thread-local override: in a threaded process a directory
    /// another thread creates inside the window inherits the
    /// tightened mask and loses its execute bit - unusable for its
    /// own creator (the coverage harness runs every test as a thread
    /// of one process and hit exactly that). The staging bind pays
    /// the same guarantee without touching anything shared.
    ///
    /// The staging name is a short fixed basename in the configured
    /// path's directory, never the configured path plus a suffix: the
    /// configured path can sit near the `sun_path` limit itself, and
    /// a suffix would push the staging name past it (the macOS leg
    /// refused exactly that). When even the short staging name does
    /// not fit - a directory so deep only the configured basename
    /// could - the bind falls back to the configured path directly
    /// with the checked chmod, and the residual bind-to-chmod window
    /// is the price of a path that long.
    fn bind_owner_only(path: &str) -> Result<UnixListener, String> {
        let staging = {
            let n = STAGING.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let basename = format!(".lr-api.{}.{}.staging", std::process::id(), n);
            std::path::Path::new(path)
                .parent()
                .unwrap_or_else(|| std::path::Path::new(""))
                .join(basename)
                .to_string_lossy()
                .into_owned()
        };
        if staging.len() < SUN_PATH_LEN {
            // A leftover staging name from an earlier run of this pid:
            // a stale socket is removable, anything else is not ours
            // to unlink.
            if let Ok(md) = std::fs::metadata(&staging) {
                if !md.file_type().is_socket() {
                    return Err(format!(
                        "api socket staging {staging}: exists and is not a socket file"
                    ));
                }
                std::fs::remove_file(&staging)
                    .map_err(|e| format!("stale api socket staging {staging}: {e}"))?;
            }
            let listener = match UnixListener::bind(&staging) {
                Ok(l) => l,
                Err(e) => return Err(format!("bind {staging}: {e}")),
            };
            let mode = {
                let Ok(c) = std::ffi::CString::new(staging.as_str()) else {
                    let _ = std::fs::remove_file(&staging);
                    return Err(format!("api socket {staging}: not a valid path"));
                };
                unsafe { chmod(c.as_ptr(), 0o600) }
            };
            if mode != 0 {
                let _ = std::fs::remove_file(&staging);
                return Err(format!(
                    "chmod 0600 {staging}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if let Err(e) = std::fs::rename(&staging, path) {
                let _ = std::fs::remove_file(&staging);
                return Err(format!("publish {staging} -> {path}: {e}"));
            }
            Ok(listener)
        } else {
            // The directory cannot host the staging name; bind at the
            // configured path directly and let the checked chmod be
            // the whole story.
            let listener = UnixListener::bind(path).map_err(|e| format!("bind {path}: {e}"))?;
            let mode = {
                let Ok(c) = std::ffi::CString::new(path) else {
                    let _ = std::fs::remove_file(path);
                    return Err(format!("api socket {path}: not a valid path"));
                };
                unsafe { chmod(c.as_ptr(), 0o600) }
            };
            if mode != 0 {
                let _ = std::fs::remove_file(path);
                return Err(format!(
                    "chmod 0600 {path}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(listener)
        }
    }

    /// Bind the API socket at `path`, refusing the unsafe shortcuts
    /// the blind-unlink form took:
    ///
    /// * A live daemon serving the path (a `connect` answers) is not
    ///   clobbered - the operator gets an error naming the live
    ///   socket, not a second daemon on the same endpoint.
    /// * A path that exists but is not a socket file is never
    ///   unlinked - the daemon does not clobber a regular file or a
    ///   directory that happens to sit at the configured path.
    /// * A stale socket from an unclean shutdown (a `connect` is
    ///   refused) is unlinked, then the socket is bound owner-only
    ///   (see [`bind_owner_only`]).
    ///
    /// Returns the listener and the owner credential the peer gate
    /// compares against: the peer credential the kernel reports for
    /// a probe connection this process makes to its own listener
    /// (see [`own_peer_uid`]) - so a daemon that bound its sockets
    /// as root and dropped privileges still serves the pre-drop
    /// owner.
    fn bind_api_socket(path: &str) -> Result<(UnixListener, u32), String> {
        match std::fs::metadata(path) {
            Ok(md) => {
                if !md.file_type().is_socket() {
                    return Err(format!(
                        "api socket {path}: exists and is not a socket file"
                    ));
                }
                if UnixStream::connect(path).is_ok() {
                    return Err(format!("api socket {path} is served by a running daemon"));
                }
                std::fs::remove_file(path).map_err(|e| format!("stale api socket {path}: {e}"))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("api socket {path}: {e}")),
        }
        let listener = bind_owner_only(path)?;
        let owner = own_peer_uid(&listener, path);
        Ok((listener, owner))
    }

    /// The owner credential the peer gate admits: the peer credential
    /// the kernel reports for a probe connection this process makes
    /// to its own freshly bound listener, falling back to the
    /// effective uid when the probe cannot run.
    ///
    /// Reading the socket file's owner through `stat` answers the
    /// same uid on a conventional system, but the two reads cross
    /// different kernel surfaces: `stat` walks the mount's idmapping
    /// before the uid view, while `SO_PEERCRED` /
    /// `LOCAL_PEERCRED` report the connecting task's credential
    /// translated into the reading process's user namespace alone.
    /// An environment that shifts one view and not the other (a
    /// container image with an idmapped `/tmp`, a runner whose user
    /// namespace does not round-trip its own file ownership) then
    /// rejects the daemon's own clients without any attacker - the
    /// gate compares a stat uid the kernel's peer-credential answer
    /// can never produce. Anchoring the gate on the credential the
    /// kernel itself reports for the daemon's identity makes the
    /// comparison self-consistent on every such environment while
    /// keeping its discriminating power: a connection from a foreign
    /// identity still carries a peer credential the probe did not
    /// produce.
    fn own_peer_uid(listener: &UnixListener, path: &str) -> u32 {
        // Probe: connect this process to its own listener, accept,
        // read the credential of the accepted end - the same surface
        // `owner_peer` later reads for every real connection.
        if let Ok(probe) = UnixStream::connect(path) {
            if let Ok((accepted, _)) = listener.accept() {
                if let Some(uid) = peer_uid::imp::of(&accepted) {
                    return uid;
                }
            }
            drop(probe);
        }
        // No probe answer: either the platform names no credential
        // for a connected peer - the gate then stands on the file
        // mode alone, whatever this returns - or the probe could not
        // complete; the effective uid is the best remaining answer
        // for this process's identity.
        unsafe { geteuid() }
    }

    /// The kernel-supplied effective uid of a connected Unix stream
    /// socket's peer: `SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on the
    /// BSD lineage. `std`'s `UnixStream::peer_cred` is the same
    /// feature behind a decade of unstable gates, so the raw
    /// `getsockopt` is the stable path to the same answer. `None`
    /// means the platform or the socket offered no credential - the
    /// caller falls back to the file-mode gate alone.
    mod peer_uid {
        use std::ffi::c_void;
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        extern "C" {
            fn getsockopt(
                fd: i32,
                level: i32,
                optname: i32,
                optval: *mut c_void,
                optlen: *mut u32,
            ) -> i32;
        }

        /// Linux `struct ucred` - the `SO_PEERCRED` out-param
        /// (`include/uapi/linux/socket.h`; `pid` is `__u32`). The
        /// constants are the generic Linux socket UAPI values, the
        /// same on every architecture the workspace cross-builds
        /// (x86_64, aarch64, riscv64, s390x, powerpc64le).
        #[cfg(target_os = "linux")]
        pub(crate) mod imp {
            use super::*;

            #[repr(C)]
            struct Ucred {
                pid: u32,
                uid: u32,
                gid: u32,
            }

            const SOL_SOCKET: i32 = 1;
            const SO_PEERCRED: i32 = 17;

            pub(crate) fn of(stream: &UnixStream) -> Option<u32> {
                let mut cred = Ucred {
                    pid: 0,
                    uid: 0,
                    gid: 0,
                };
                let mut len = size_of::<Ucred>() as u32;
                let rc = unsafe {
                    getsockopt(
                        stream.as_raw_fd(),
                        SOL_SOCKET,
                        SO_PEERCRED,
                        &mut cred as *mut Ucred as *mut c_void,
                        &mut len,
                    )
                };
                (rc == 0).then_some(cred.uid)
            }
        }

        /// The `xucred` form macOS and FreeBSD fill for
        /// `LOCAL_PEERCRED` at level `SOL_LOCAL` (both define the
        /// level as 0 and the option as 0x001 - Apple's
        /// `bsd/sys/un.h` in xnu, FreeBSD's `sys/ucred.h` - and both
        /// lay the struct out as `cr_version`, `cr_uid`, `cr_ngroups`
        /// and the group array). Only `cr_uid` at offset four is
        /// read; the rest of the struct exists so the buffer length
        /// passed to the kernel matches the real object.
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos",
            target_os = "freebsd"
        ))]
        pub(crate) mod imp {
            use super::*;

            #[repr(C)]
            struct Xucred {
                cr_version: u32,
                cr_uid: u32,
                cr_ngroups: u16,
                cr_groups: [u32; 16],
            }

            const SOL_LOCAL: i32 = 0;
            const LOCAL_PEERCRED: i32 = 1;

            pub(crate) fn of(stream: &UnixStream) -> Option<u32> {
                let mut cred = Xucred {
                    cr_version: 0,
                    cr_uid: 0,
                    cr_ngroups: 0,
                    cr_groups: [0; 16],
                };
                let mut len = size_of::<Xucred>() as u32;
                let rc = unsafe {
                    getsockopt(
                        stream.as_raw_fd(),
                        SOL_LOCAL,
                        LOCAL_PEERCRED,
                        &mut cred as *mut Xucred as *mut c_void,
                        &mut len,
                    )
                };
                (rc == 0).then_some(cred.cr_uid)
            }
        }

        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "watchos",
            target_os = "visionos",
            target_os = "freebsd"
        )))]
        pub(crate) mod imp {
            use super::*;

            /// No credential option this implementation can name on
            /// this platform: the file mode is the only gate the
            /// kernel offers here.
            pub(crate) fn of(_stream: &UnixStream) -> Option<u32> {
                None
            }
        }

        use std::mem::size_of;
    }

    /// A connection is authorized when its kernel-supplied peer
    /// credential matches the owner credential recorded at bind
    /// time ([`own_peer_uid`]): the peer credential the kernel
    /// reports for the daemon's own identity. The 0600 mode already
    /// keeps every other user off the path; the credential gate
    /// stays mode-independent so a loosened mode (an operator
    /// `chmod` sharing the file with a group) cannot re-open the
    /// management surface - the API's commands include `shutdown`,
    /// `reload` and `mrt <path>`, a file write as the daemon user.
    /// Where the kernel offers no credential the mode gate stands
    /// alone.
    fn owner_peer(stream: &UnixStream, owner: u32) -> bool {
        match peer_uid::imp::of(stream) {
            Some(uid) => uid == owner,
            None => true,
        }
    }

    /// Bind the API socket and spawn the serving thread. Returns the
    /// canonical path on success.
    pub fn spawn(path: &str, ctx: ApiContext) -> Result<String, String> {
        let (listener, owner_uid) = bind_api_socket(path)?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("nonblocking {path}: {e}"))?;

        let path_owned = path.to_string();
        let info = Arc::new(ctx.info);
        let identity = ctx.identity;
        let router = Arc::clone(&ctx.router);
        let rib = ctx.rib;
        let running = Arc::clone(&ctx.running);
        let reload: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::from(ctx.reload);
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::from(ctx.status_lines);
        let shutdown = ctx.shutdown;
        let roa_store = ctx.roa_store;
        let peer_health_table = ctx.peer_health_table;
        let session_idents = ctx.session_idents;
        let protocol_views = ctx.protocol_views;
        let started = std::time::Instant::now();

        thread::Builder::new()
            .name("lr-api".into())
            .spawn(move || {
                crate::accept_reactor::unix_accept_loop(listener, &running, |mut stream| {
                    // The owner-uid credential gate: the runtime API
                    // drives `shutdown`, `reload` and `mrt <path>`,
                    // so the socket answers its file owner only -
                    // the mode (0600 from the bind) is the first
                    // gate, the kernel-supplied peer credential the
                    // mode-independent second one.
                    if !owner_peer(&stream, owner_uid) {
                        let _ = stream
                            .write_all(b"error: api socket is restricted to the socket owner\n");
                        return;
                    }
                    // Serve each connection on its own thread so a slow or
                    // idle client cannot hold the management socket hostage.
                    let info = Arc::clone(&info);
                    let identity = identity.clone();
                    let router = Arc::clone(&router);
                    let rib = Arc::clone(&rib);
                    let running = Arc::clone(&running);
                    let reload = Arc::clone(&reload);
                    let status_lines = Arc::clone(&status_lines);
                    let shutdown = shutdown.clone();
                    let roa_store = roa_store.clone();
                    let peer_health_table = peer_health_table.clone();
                    let session_idents = Arc::clone(&session_idents);
                    let protocol_views = Arc::clone(&protocol_views);
                    let path_owned = path_owned.clone();
                    thread::Builder::new()
                        .name("lr-api-conn".into())
                        .spawn(move || {
                            // `shutdown` removes the socket file itself so
                            // the cleanup does not race the process exit.
                            // A speaker-identity reload re-points the live
                            // `(local_as, router_id)` on the runtime; read
                            // them per connection so `status` never serves
                            // the pre-reload identity.
                            let mut info = (*info).clone();
                            if let Some(read) = &identity {
                                let (local_as, router_id) = read();
                                info.local_as = local_as;
                                info.router_id = router_id;
                            }
                            let deps = ConnDeps {
                                info: &info,
                                router: &router,
                                rib: &rib,
                                running: &running,
                                reload: &reload,
                                status_lines: &status_lines,
                                shutdown: shutdown.as_ref(),
                                roa_store: roa_store.as_ref(),
                                peer_health_table: peer_health_table.as_ref(),
                                session_idents: &session_idents,
                                protocol_views: &protocol_views,
                                started,
                                socket_path: Some(&path_owned),
                            };
                            serve_connection(stream, &deps);
                        })
                        .ok();
                });
                let _ = std::fs::remove_file(&path_owned);
            })
            .map_err(|e| format!("spawn api thread: {e}"))?;
        Ok(path.to_string())
    }

    /// Shared state one API connection reads. Bundled so the serve
    /// function keeps a short parameter list as per-protocol surfaces
    /// grow (`status_lines`, ...).
    struct ConnDeps<'a> {
        info: &'a DaemonInfo,
        router: &'a Arc<RwLock<DefaultRouter>>,
        /// The shared Loc-RIB handle - the RIB-dumping commands read
        /// through the per-family shard locks, never
        /// through the router's `RwLock`.
        rib: &'a Arc<lr_rib::LocRib>,
        running: &'a Arc<AtomicBool>,
        reload: &'a Arc<dyn Fn() -> Vec<String> + Send + Sync>,
        status_lines: &'a Arc<dyn Fn() -> Vec<String> + Send + Sync>,
        /// Daemon-wide graceful drain controller. `None`
        /// when the daemon was started without a `[shutdown]` block
        /// (immediate mode); the API simply refuses `shutdown drain`
        /// in that case so the operator gets a clear "not configured"
        /// diagnostic instead of silent acceptance.
        shutdown: Option<&'a Arc<crate::shutdown::ShutdownController>>,
        /// Live ROA store for `show roa`. `None`
        /// on daemon modes without a ROA store (OSPF/Babel/BMP) - the
        /// renderer then reports `roa-total 0` instead of refusing.
        roa_store: Option<&'a Arc<lr_bgp::RoaStore>>,
        /// Peer-health table for `show peer-health`.
        /// `None` when peer-health flap suppression is off.
        peer_health_table: Option<&'a Arc<std::sync::Mutex<lr_peer_health::PeerHealthTable>>>,
        /// Session handle -> configured peer identity (the session
        /// views, `show protocols`, name-based session targets).
        session_idents: &'a crate::show::SessionIdents,
        /// Daemon-published OSPF/Babel snapshots.
        protocol_views: &'a Arc<crate::proto_views::ProtoViews>,
        started: std::time::Instant,
        /// The `shutdown` command removes the socket file itself so the
        /// cleanup does not race the process exit.
        socket_path: Option<&'a str>,
    }

    /// One connection: read a command line, answer, repeat.
    fn serve_connection(stream: UnixStream, deps: &ConnDeps<'_>) {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
        let Ok(write_half) = stream.try_clone() else {
            return;
        };
        let mut reader = BufReader::new(stream);
        // Buffer each command's response and push it with a single write
        // at the bottom of the loop: per-line write syscalls let a fast
        // reader observe a half-written response (the tarpaulin run hit
        // exactly that - `status` split after `local-as`, so the client's
        // "stop at the first quiet read" loop never saw `rib-entries`).
        let mut out = BufWriter::new(write_half);
        let mut line = String::new();
        loop {
            line.clear();
            // Tolerate idle clients without blocking shutdown forever:
            // read timeouts return 0 bytes; check `running` between tries.
            // Cap the command length so a slow-drip client cannot grow
            // the line unboundedly.
            const MAX_CMD: usize = 4096;
            let mut idle_rounds = 0;
            let mut n = 0usize;
            loop {
                match reader.read_line(&mut line) {
                    Ok(0) => break, // EOF
                    Ok(read) => {
                        n += read;
                        if line.ends_with('\n') || n >= MAX_CMD {
                            break;
                        }
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        idle_rounds += 1;
                        if idle_rounds > 40 || !deps.running.load(Ordering::Relaxed) {
                            return; // ~10 s idle timeout or shutdown
                        }
                        // Defensive throttle: `set_read_timeout` is
                        // honored as 250 ms per call on Linux (giving
                        // the nominal 10 s idle window) but on macOS
                        // SO_RCVTIMEO is not applied to AF_UNIX socket
                        // reads the same way - `read_line` can return
                        // `WouldBlock` immediately, which would
                        // accumulate `idle_rounds` to the 40 cap in
                        // microseconds and close the connection out
                        // from under a slow client (the macOS CI leg
                        // of the new cross-platform matrix reproduced
                        // exactly that). Sleep briefly so the spin is
                        // bounded regardless of whether the kernel
                        // honors the timeout.
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => return,
                }
            }
            if n == 0 {
                return; // EOF
            }
            // Enforce the length cap for complete oversized lines too:
            // `read_line` assembles the whole line before returning, so
            // a client that writes a multi-megabyte command with its
            // newline grows `line` without the in-loop `n` check ever
            // running - the cap only fired for the EOF-with-partial
            // case. Rejecting on the assembled length bounds the
            // buffer for both shapes.
            if line.len() > MAX_CMD {
                let _ = writeln!(out, "error: command too long");
                let _ = out.flush();
                // An oversized line that is still missing its newline
                // (EOF-partial, or the read loop hit the cap first):
                // discard the remainder up to and including that
                // newline. Without the drain, everything after the
                // rejected bytes became the next "command" - a client
                // could finish the rejected line with `shutdown` and
                // have it run after the error reply.
                if !line.ends_with('\n') {
                    let mut idle_rounds = 0;
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) => return, // EOF
                            Ok(read) => {
                                let _ = read;
                                if line.ends_with('\n') {
                                    break; // the oversized line is fully consumed
                                }
                                // Keep the buffer bounded against a
                                // drip-feeder: once the discarded
                                // chunk reaches the cap, drop it and
                                // keep draining - the line is
                                // oversized either way.
                                if line.len() >= MAX_CMD {
                                    continue;
                                }
                            }
                            Err(e)
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    || e.kind() == std::io::ErrorKind::TimedOut =>
                            {
                                idle_rounds += 1;
                                if idle_rounds > 40 || !deps.running.load(Ordering::Relaxed) {
                                    return; // ~10 s idle timeout or shutdown
                                }
                                thread::sleep(Duration::from_millis(50));
                            }
                            Err(_) => return,
                        }
                    }
                }
                continue; // the oversized line is rejected wholesale
            }
            let cmd = line.trim();
            if cmd.is_empty() {
                continue;
            }
            // Argument-bearing command: `mrt <path>` writes a dump of
            // the current Loc-RIB (RFC 6396 TABLE_DUMP_V2). The line is
            // trimmed before dispatch, so a bare `mrt` (and a path that
            // is only whitespace) reaches this arm - it answers with
            // the usage hint, not the unknown-command reply.
            if cmd == "mrt"
                || cmd
                    .strip_prefix("mrt ")
                    .is_some_and(|rest| rest.trim().is_empty())
            {
                let _ = writeln!(out, "{}", crate::usage::usage_line!("mrt", "<path>"));
                if out.flush().is_err() {
                    return;
                }
                continue;
            } else if let Some(path) = cmd.strip_prefix("mrt ") {
                let path = path.trim();
                let router_id = core::str::FromStr::from_str(&deps.info.router_id)
                    .unwrap_or(lr_core::addr::RouterId::from_u32(0));
                // Copy the RIB snapshot through the shared Loc-RIB
                // handle (the per-family shard locks - never the
                // router's writer lock) and the session summaries
                // under the read lock, then write the file outside
                // both: disk I/O on a hung filesystem must not stall
                // the router (BGP hold timers expire).
                let (routes, summaries) = {
                    let summaries = deps.router.read().unwrap().session_summaries();
                    // The owned snapshot itself - `iter_paths()` would
                    // hand back an iterator over this same `Vec`, and
                    // collecting it back into a slice would allocate
                    // the table a second time.
                    (deps.rib.snapshot_paths(), summaries)
                };
                let records = crate::write_mrt_rib_dump(&routes, &summaries, router_id, path);
                match records {
                    Ok(n) => {
                        let _ = writeln!(
                            out,
                            "mrt-dump {} records={n}",
                            crate::display_escape::escape_display(path)
                        );
                    }
                    Err(e) => {
                        // The IO error embeds the operator's path;
                        // the display escape keeps the line intact
                        // whatever bytes the path carried.
                        let _ = writeln!(
                            out,
                            "mrt-dump failed: {}",
                            crate::display_escape::escape_display(&e.to_string())
                        );
                    }
                }
                if out.flush().is_err() {
                    return;
                }
                continue;
            }
            // `show roa` - the runtime API half of `lrctl roa list`
            // (ROADMAP "lrctl roa list"). Rendered
            // by the shared `roa_view` module so the Unix and Windows
            // paths stay byte-identical. Lives ahead of the `show ...`
            // family below so it wins for `show roa` specifically -
            // the family's dispatcher does not (yet) recognise `roa`
            // as a sub-command.
            if cmd == "show roa" {
                let body = crate::roa_view::render(deps.roa_store);
                let _ = out.write_all(body.as_bytes());
                if out.flush().is_err() {
                    return;
                }
                continue;
            }
            // `show roa count` - the summary line alone (the
            // RUNBOOK's scripted-polling form). Same placement rule as
            // `show roa`: ahead of the `show ...` family so the exact
            // match wins over the family's dispatcher.
            if cmd == "show roa count" {
                let body = crate::roa_view::render_count(deps.roa_store);
                let _ = out.write_all(body.as_bytes());
                if out.flush().is_err() {
                    return;
                }
                continue;
            }
            // `show peer-health`. Surfaces per-session
            // flap-suppression state: rollout mode, degraded count,
            // peak tier, and one line per session with its tier,
            // baseline, window counts, and stale prefix count.
            if cmd == "show peer-health" {
                let body = crate::peer_health_view::render(deps.peer_health_table);
                let _ = out.write_all(body.as_bytes());
                if out.flush().is_err() {
                    return;
                }
                continue;
            }
            // BIRD-style `show ...` family. Delegated to the
            // shared `show` module so the Unix and Windows surfaces
            // render identically. `show` (no sub) maps to `show status`,
            // matching BIRD's `show` shortcut.
            if cmd == "show" || cmd.starts_with("show ") {
                let cx = crate::show::ShowCtx {
                    info: deps.info,
                    router: deps.router,
                    rib: deps.rib,
                    status_lines: deps.status_lines,
                    session_idents: deps.session_idents,
                    protocol_views: deps.protocol_views,
                    started: deps.started,
                };
                if let Some(body) = crate::show::dispatch(cmd, &cx) {
                    let _ = out.write_all(body.as_bytes());
                    if out.flush().is_err() {
                        return;
                    }
                    continue;
                }
            }
            // `routes <prefix>` - the point form of the dump: the
            // Loc-RIB's exact-prefix point read answers, so only the
            // named prefix's paths cross the socket (a full `routes`
            // dump filtered client-side costs the whole table per
            // query). The line shape is the dump's own.
            if let Some(arg) = cmd.strip_prefix("routes ") {
                let arg = arg.trim();
                match arg.parse::<lr_core::addr::Prefix>() {
                    Ok(prefix) => super::write_routes(deps.rib, &mut out, Some(prefix)),
                    Err(_) => {
                        let _ = writeln!(out, "error: cannot parse prefix '{arg}'");
                    }
                }
                if out.flush().is_err() {
                    return;
                }
                continue;
            }
            // `session <handle> <op>` - write-side fine-grained
            // operations on one session. The router core already
            // implements `soft_reconfig_inbound(h)` (FRR `clear ip
            // bgp * soft in`) and `request_route_refresh(h, family)`
            // (RFC 2918); this command exposes them through the
            // runtime API.
            if let Some(rest) = cmd.strip_prefix("session ") {
                let reply = super::handle_session_op(rest, deps.router, deps.session_idents);
                let _ = out.write_all(reply.as_bytes());
                if out.flush().is_err() {
                    return;
                }
                continue;
            }
            match cmd {
                "quit" => return,
                "help" => {
                    let _ = writeln!(out, "{}", super::help_reply());
                }
                "status" => {
                    // The RIB count reads through the shared handle's
                    // per-family shard locks; the session count needs
                    // the router (the sessions table is not sharded).
                    let sessions = deps.router.read().unwrap().session_summaries().len();
                    let rib = deps.rib.len();
                    let _ = writeln!(out, "version {}", deps.info.version);
                    let _ = writeln!(out, "local-as {}", deps.info.local_as);
                    let _ = writeln!(out, "peer-as {}", deps.info.peer_as);
                    let _ = writeln!(out, "router-id {}", deps.info.router_id);
                    let _ = writeln!(
                        out,
                        "config {}",
                        crate::display_escape::escape_display(
                            deps.info.config_path.as_deref().unwrap_or("(none)")
                        )
                    );
                    if let Some(d) = deps.info.config_dialect.as_deref() {
                        let _ = writeln!(out, "config-dialect {}", d);
                    }
                    let _ = writeln!(out, "uptime-secs {}", deps.started.elapsed().as_secs());
                    let _ = writeln!(out, "sessions {}", sessions);
                    let _ = writeln!(out, "rib-entries {}", rib);
                    for line in (deps.status_lines)() {
                        let _ = writeln!(out, "{line}");
                    }
                }
                "sessions" | "sessions directions" => {
                    // One renderer on both transports (see
                    // `sessions_body`).
                    let directions = cmd == "sessions directions";
                    let body = super::sessions_body(deps.router, deps.session_idents, directions);
                    let _ = out.write_all(body.as_bytes());
                }
                "routes" => super::write_routes(deps.rib, &mut out, None),
                "reload" => {
                    for line in (deps.reload)() {
                        let _ = writeln!(out, "{}", line);
                    }
                }
                "shutdown" => {
                    // `shutdown` is the immediate path: write the
                    // reply, flush it to the kernel, remove the
                    // socket file, then flip `running` to false. The
                    // daemon's main loop notices on its next poll and
                    // exits. The `shutdown drain` and
                    // `shutdown status` sub-commands are stripped off
                    // the command line first (see the prefix matches
                    // above the `match cmd` block).
                    //
                    // The reply is written and flushed BEFORE
                    // `running` is lowered: once the main loop sees
                    // `running == false` it may call `process::exit`
                    // and tear the API thread down before the BufWriter
                    // drains. Under coverage instrumentation (where
                    // the test runs slower) the original order lost
                    // the reply - `lrctl shutdown` saw an empty body
                    // and the test asserted `stdout.contains("shutting
                    // down")` failed. Flushing first puts the bytes
                    // in the kernel's send buffer, which the TCP stack
                    // delivers even after the process exits.
                    let _ = writeln!(out, "shutting down");
                    let _ = out.flush();
                    // Drain anything the client pipelined behind the
                    // `shutdown` before the process exits. A client
                    // that pipelines commands (lrctl appends `quit`
                    // behind every command so a reply's end is EOF)
                    // leaves those bytes unread here; exiting with
                    // unread data in the socket's receive queue makes
                    // the kernel send RST instead of FIN, and an RST
                    // can discard the reply the client has not read
                    // yet. The drain reads raw bytes into a fixed
                    // buffer under a total byte cap - bounded twice
                    // over: the connection's 250 ms read timeout
                    // ends it for an idle client (one timeout,
                    // microseconds for a pipelining one, EOF for a
                    // client that already closed), and the byte cap
                    // keeps a client that streams data forever (or
                    // one endless unterminated line - a `read_line`
                    // here would buffer that without any limit, since
                    // the line cap only counts completed lines) from
                    // stalling the shutdown - the queue only needs a
                    // handful of bytes.
                    const DRAIN_BYTE_CAP: usize = 64 * 1024;
                    let mut drain_scratch = [0u8; 4096];
                    let mut drained = 0usize;
                    while drained < DRAIN_BYTE_CAP {
                        match reader.read(&mut drain_scratch) {
                            Ok(0) => break,        // EOF - the client closed its end
                            Ok(n) => drained += n, // pipelined bytes: discard
                            Err(_) => break,       // read timeout: the queue is empty
                        }
                    }
                    if let Some(path) = deps.socket_path {
                        let _ = std::fs::remove_file(path);
                    }
                    deps.running.store(false, Ordering::Relaxed);
                    return;
                }
                other if other.starts_with("shutdown ") => {
                    // daemon-wide graceful drain sub-commands.
                    // Strip the `shutdown ` prefix and dispatch the
                    // remainder: `drain` enters the drain state machine;
                    // `status` queries the lifecycle without changing
                    // it. Any other sub-command is an error so a
                    // typo'd `shutdown drain2` is loud, not silent.
                    let sub = other["shutdown ".len()..].trim();
                    match sub {
                        "drain" => {
                            let Some(ctrl) = deps.shutdown else {
                                let _ = writeln!(
                                    out,
                                    "error: drain not configured \
                                     (set [shutdown] mode = \"drain\" \
                                     and restart, or use plain `shutdown` \
                                     for immediate exit)"
                                );
                                let _ = out.flush();
                                continue;
                            };
                            let started = Arc::clone(ctrl)
                                .begin_drain(Arc::clone(deps.router), Arc::clone(deps.running));
                            if started {
                                let _ = writeln!(
                                    out,
                                    "drain started (state=draining); \
                                     use `shutdown status` to poll"
                                );
                            } else if ctrl.state() == crate::shutdown::DrainState::Running {
                                // begin_drain reported failure while the
                                // controller is back in Running: the worker
                                // thread could not be spawned (the revert
                                // logged the reason). "already in
                                // progress" would be false here, and the
                                // operator should retry, not wait.
                                let _ = writeln!(
                                    out,
                                    "drain failed to start (state=running); \
                                     the drain worker could not be spawned - \
                                     see the daemon log and retry"
                                );
                            } else {
                                let _ = writeln!(
                                    out,
                                    "drain already in progress \
                                     (state={})",
                                    ctrl.state().as_str()
                                );
                            }
                        }
                        "status" => {
                            let Some(ctrl) = deps.shutdown else {
                                let _ = writeln!(out, "drain not configured (immediate mode)");
                                let _ = out.flush();
                                continue;
                            };
                            let remaining = ctrl.routes_remaining(deps.router);
                            let _ = writeln!(
                                out,
                                "state={} remaining={}",
                                ctrl.state().as_str(),
                                remaining
                            );
                        }
                        "abort" => {
                            let Some(ctrl) = deps.shutdown else {
                                let _ = writeln!(out, "drain not configured (immediate mode)");
                                let _ = out.flush();
                                continue;
                            };
                            // Abort is best-effort: the worker notices
                            // on its next iteration and exits without
                            // further work. Report the before-abort
                            // state - that's what an operator
                            // inspecting the log wants to see, since
                            // after the call the state is always
                            // `running`.
                            let before = ctrl.state();
                            ctrl.abort();
                            let _ = writeln!(
                                out,
                                "drain aborted (was {}, now running); \
                                 {} routes still queued",
                                before.as_str(),
                                ctrl.routes_remaining(deps.router)
                            );
                        }
                        other => {
                            let _ = writeln!(
                                out,
                                "error: unknown shutdown sub-command '{other}' \
                                 (try 'drain', 'status' or 'abort')"
                            );
                        }
                    }
                }
                other => {
                    let _ = writeln!(out, "error: unknown command '{other}' (try 'help')");
                }
            }
            if out.flush().is_err() {
                return;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use lr_router::RouterInstance as _;

        fn test_ctx(router: Arc<RwLock<DefaultRouter>>, running: Arc<AtomicBool>) -> ApiContext {
            let rib = router.read().unwrap().rib_handle();
            ApiContext {
                rib,
                info: DaemonInfo {
                    version: "test".into(),
                    local_as: 64512,
                    peer_as: 64513,
                    router_id: "10.0.0.1".into(),
                    config_path: None,
                    config_dialect: None,
                },
                router,
                running,
                reload: Box::new(|| vec!["reloaded".into()]),
                status_lines: Box::new(Vec::new),
                shutdown: None,
                roa_store: None,
                peer_health_table: None,
                identity: None,
                session_idents: Default::default(),
                protocol_views: Arc::new(crate::proto_views::ProtoViews::new()),
            }
        }

        #[test]
        fn api_serves_status_sessions_routes_and_shutdown() {
            let dir = std::env::temp_dir().join(format!("lr-api-test-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("daemon.api");
            let path_str = path.to_str().unwrap().to_string();

            let router = Arc::new(RwLock::new(DefaultRouter::new()));
            {
                let mut r = router.write().unwrap();
                r.add_session(lr_router::SessionConfig::bgp(
                    lr_core::addr::Asn(64512),
                    lr_core::addr::Asn(64513),
                    lr_core::addr::RouterId::from_v4([10, 0, 0, 1]),
                ))
                .unwrap();
                r.originate(
                    lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
                    Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
                );
            }
            let running = Arc::new(AtomicBool::new(true));

            spawn(
                &path_str,
                test_ctx(Arc::clone(&router), Arc::clone(&running)),
            )
            .expect("api server spawns");

            let mut conn = UnixStream::connect(&path_str).expect("connect");
            let mut probe = conn.try_clone().unwrap();

            let ask = |conn: &mut UnixStream, cmd: &str| -> String {
                conn.write_all(format!("{cmd}\n").as_bytes()).unwrap();
                conn.flush().unwrap();
                // Poll for the response with a timeout - robust under
                // CI load where the original fixed 100ms sleep was
                // too short. Read in a loop until the socket has no
                // more data (non-blocking read returns WouldBlock).
                use std::io::ErrorKind;
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut buf = Vec::new();
                conn.set_nonblocking(true).unwrap();
                loop {
                    let mut chunk = [0u8; 4096];
                    match conn.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                            if !buf.is_empty() || std::time::Instant::now() >= deadline {
                                break;
                            }
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
                conn.set_nonblocking(false).unwrap();
                String::from_utf8_lossy(&buf).into_owned()
            };

            let status = ask(&mut conn, "status");
            assert!(status.contains("version test"), "status: {status}");
            assert!(status.contains("local-as 64512"));
            assert!(status.contains("rib-entries 1"));

            // New connection per command (read_to_end above drained the
            // first one); reuse of `probe` for a second round.
            let sessions = ask(&mut probe, "sessions");
            assert!(sessions.contains("kind=bgp"), "sessions: {sessions}");
            assert!(sessions.contains("state=Idle"));
            // The identity fields ride every session line, even for a
            // session the ident map does not cover (the fallback name
            // below is `bgp<handle>`).
            assert!(
                sessions.contains("name=bgp1"),
                "the fallback name is present: {sessions}"
            );
            let sessions_directions = ask(&mut probe, "sessions directions");
            assert!(
                sessions_directions.contains("name=bgp1"),
                "sessions directions: {sessions_directions}"
            );

            let routes = ask(&mut probe, "routes");
            assert!(routes.contains("203.0.113.0/24"), "routes: {routes}");

            // BIRD-style `show` family - covered end-to-end
            // over the same Unix socket the daemon ships in production.
            let show_status = ask(&mut probe, "show status");
            assert!(
                show_status.contains("sessions 1 established 0"),
                "show status: {show_status}"
            );
            assert!(show_status.contains("kind=bgp total=1 established=0"));
            assert!(show_status.contains("memory rss-bytes="));

            let show_sessions = ask(&mut probe, "show sessions");
            assert!(
                show_sessions.contains("kind=bgp"),
                "show sessions: {show_sessions}"
            );
            assert!(show_sessions.contains("transitions="));
            assert!(show_sessions.contains("uptime-ms="));
            assert!(show_sessions.contains("last-error="));
            assert!(show_sessions.contains("last-keepalive-rx-ms="));

            let show_sessions_detail = ask(&mut probe, "show sessions detail");
            assert!(
                show_sessions_detail.contains("stats: established-at-ms="),
                "show sessions detail: {show_sessions_detail}"
            );

            let show_session_handle = ask(&mut probe, "show session 1");
            assert!(
                show_session_handle.contains("handle 1"),
                "show session 1: {show_session_handle}"
            );
            assert!(show_session_handle.contains("kind bgp"));
            assert!(show_session_handle.contains("negotiated-hold-time"));

            let show_session_unknown = ask(&mut probe, "show session 999");
            assert!(
                show_session_unknown.contains("error: no session with handle 999"),
                "show session unknown: {show_session_unknown}"
            );

            let show_routes_count = ask(&mut probe, "show routes count");
            assert!(
                show_routes_count.contains("total 1"),
                "show routes count: {show_routes_count}"
            );
            assert!(show_routes_count.contains("proto="));

            let show_route = ask(&mut probe, "show route");
            assert!(
                show_route.contains("203.0.113.0/24"),
                "show route: {show_route}"
            );
            assert!(show_route.contains("proto=bgp"), "show route: {show_route}");

            let show_route_all = ask(&mut probe, "show route all");
            assert!(
                show_route_all.contains("best=true"),
                "show route all: {show_route_all}"
            );

            let show_protocols = ask(&mut probe, "show protocols");
            assert!(
                show_protocols.contains("proto=bgp"),
                "show protocols: {show_protocols}"
            );

            let show_ospf = ask(&mut probe, "show ospf");
            assert!(
                show_ospf.contains("error: OSPF is not running"),
                "show ospf: {show_ospf}"
            );

            let show_babel = ask(&mut probe, "show babel");
            assert!(
                show_babel.contains("error: Babel is not running"),
                "show babel: {show_babel}"
            );

            let show_memory = ask(&mut probe, "show memory");
            assert!(
                show_memory.contains("uptime-secs "),
                "show memory: {show_memory}"
            );
            assert!(show_memory.contains("rss-bytes "));
            assert!(show_memory.contains("vsize-bytes "));

            let show_unknown = ask(&mut probe, "show bogus");
            assert!(
                show_unknown.contains("error: unknown show sub-command 'bogus'"),
                "show bogus: {show_unknown}"
            );

            // follow-up: write-side `session <handle> <op>`
            // commands. The test session is a BGP peer that never
            // connected (state=Idle), so:
            //  - `soft-in` returns `re-evaluated=0` (the pre-policy
            //    Adj-RIB-In is empty - `soft_reconfig_inbound` is
            //    always callable but returns 0 when there are no
            //    routes to re-evaluate; it does not require the
            //    session to be established).
            //  - `refresh-in` returns an error because the session
            //    is not Established (RFC 2918 needs an established
            //    transport).
            let session_soft_in = ask(&mut probe, "session 1 soft-in");
            assert!(
                session_soft_in.contains("session 1 soft-in ok re-evaluated=0"),
                "session 1 soft-in: {session_soft_in}"
            );

            let session_refresh_in = ask(&mut probe, "session 1 refresh-in");
            assert!(
                session_refresh_in.contains("error: session 1 refresh-in failed"),
                "session 1 refresh-in (idle): {session_refresh_in}"
            );

            // `session 1 refresh-in ipv6-unicast` - explicit family,
            // still fails because the session is Idle.
            let session_refresh_in_v6 = ask(&mut probe, "session 1 refresh-in ipv6-unicast");
            assert!(
                session_refresh_in_v6.contains("error: session 1 refresh-in failed"),
                "session 1 refresh-in ipv6-unicast: {session_refresh_in_v6}"
            );

            // `session 1 refresh-in bogus` - unknown family.
            let session_refresh_in_bad = ask(&mut probe, "session 1 refresh-in bogus");
            assert!(
                session_refresh_in_bad
                    .contains("error: session 1 refresh-in: unknown family 'bogus'"),
                "session 1 refresh-in bogus: {session_refresh_in_bad}"
            );

            // Unknown session handle. The write-side ops resolve
            // their target first, so a typo'd handle is loud - the
            // same error `show session 999` reports - instead of the
            // no-op success a bare `soft_reconfig_inbound(999)` used
            // to return (`Ok(0)`, silently masking the typo).
            let session_unknown_soft_in = ask(&mut probe, "session 999 soft-in");
            assert!(
                session_unknown_soft_in.contains("error: no session with handle 999"),
                "session 999 soft-in: {session_unknown_soft_in}"
            );

            // A non-numeric, non-configured target - the resolver
            // reports it as a name with no matching session.
            let session_bad_handle = ask(&mut probe, "session not-a-number soft-in");
            assert!(
                session_bad_handle.contains("error: no session with handle or name 'not-a-number'"),
                "session bad handle: {session_bad_handle}"
            );

            // Unknown op.
            let session_bad_op = ask(&mut probe, "session 1 bogus");
            assert!(
                session_bad_op.contains("error: session 1: unknown op 'bogus'"),
                "session bad op: {session_bad_op}"
            );

            // `session` (bare, no args) - does not match the
            // `session ` prefix, so it falls through to the unknown
            // command arm. This matches the daemon's dispatch shape:
            // the `session ` prefix handler only fires when there's
            // a trailing argument.
            let session_bare = ask(&mut probe, "session");
            assert!(
                session_bare.contains("error: unknown command 'session'"),
                "session bare: {session_bare}"
            );

            // `session 1` with no op.
            let session_no_op = ask(&mut probe, "session 1");
            assert!(
                session_no_op.contains("error: session 1 requires an op"),
                "session no op: {session_no_op}"
            );

            let unknown = ask(&mut probe, "bogus");
            assert!(unknown.contains("error: unknown command"));

            // A bare `mrt` - and a path that is only whitespace -
            // answers with the usage hint, not the unknown-command
            // reply (the line is trimmed before dispatch, so both
            // spellings reach the mrt arm).
            let bare_mrt = ask(&mut probe, "mrt");
            assert_eq!(bare_mrt.trim_end(), "usage: mrt <path>");
            let blank_mrt = ask(&mut probe, "mrt   ");
            assert_eq!(blank_mrt.trim_end(), "usage: mrt <path>");

            let help = ask(&mut probe, "help");
            assert!(help.contains("shutdown"));
            assert!(help.contains("show status"));
            assert!(help.contains("show session <name>"));
            assert!(help.contains("show routes count"));
            assert!(help.contains("show roa"));
            assert!(help.contains("session <name> soft-in"));
            assert!(help.contains("session <name> refresh-in"));

            // Shutdown flips the daemon's running flag.
            let shutting = ask(&mut probe, "shutdown");
            assert!(shutting.contains("shutting down"));
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while running.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(50));
            }
            assert!(
                !running.load(Ordering::Relaxed),
                "shutdown must stop the daemon"
            );

            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A client that pipelines commands behind `shutdown` (lrctl
        /// appends `quit` behind every command, so a reply's end is
        /// EOF) still receives the `shutting down` reply, and the
        /// connection ends in a clean EOF - not a reset. Without the
        /// input drain in the `shutdown` arm the server thread
        /// returned with the pipelined bytes still unread, the
        /// process then exited with a non-empty receive queue, and
        /// the kernel sent RST - which can discard the reply the
        /// client has not read yet.
        #[test]
        fn api_shutdown_with_pipelined_input_replies_then_closes_cleanly() {
            let dir = std::env::temp_dir()
                .join(format!("lr-api-test-shutdown-drain-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("daemon.api");
            let path_str = path.to_str().unwrap().to_string();

            let router = Arc::new(RwLock::new(DefaultRouter::new()));
            let running = Arc::new(AtomicBool::new(true));
            spawn(
                &path_str,
                test_ctx(Arc::clone(&router), Arc::clone(&running)),
            )
            .expect("api server spawns");

            let mut conn = UnixStream::connect(&path_str).expect("connect");
            // Both commands in one write, the pipelined shape.
            conn.write_all(b"shutdown\nquit\n").unwrap();
            conn.flush().unwrap();

            // Read to EOF. The reply must arrive intact and the
            // stream must end with Ok(0) - a reset surfaces as
            // `Err(ConnectionReset)` instead.
            conn.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut buf = Vec::new();
            let mut clean_eof = false;
            while std::time::Instant::now() < deadline {
                let mut chunk = [0u8; 4096];
                match conn.read(&mut chunk) {
                    Ok(0) => {
                        clean_eof = true;
                        break;
                    }
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => panic!("read should end in EOF, got: {e}"),
                }
            }
            assert!(clean_eof, "the connection must close with EOF, not a reset");
            let body = String::from_utf8_lossy(&buf);
            assert!(
                body.contains("shutting down"),
                "the reply must survive the pipelined quit: {body}"
            );

            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while running.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(50));
            }
            assert!(
                !running.load(Ordering::Relaxed),
                "shutdown must stop the daemon"
            );

            let _ = std::fs::remove_dir_all(&dir);
        }

        /// `show roa` against a daemon with no ROA store (the OSPF/
        /// Babel/BMP case) reports the empty summary line and no
        /// per-entry lines. Pins the wire shape across daemon modes.
        #[test]
        fn api_show_roa_with_no_store_reports_zero_summary() {
            let dir =
                std::env::temp_dir().join(format!("lr-api-test-roa-none-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("daemon.api");
            let path_str = path.to_str().unwrap().to_string();

            let router = Arc::new(RwLock::new(DefaultRouter::new()));
            let running = Arc::new(AtomicBool::new(true));
            spawn(
                &path_str,
                test_ctx(Arc::clone(&router), Arc::clone(&running)),
            )
            .expect("api server spawns");

            let mut conn = UnixStream::connect(&path_str).expect("connect");
            let ask = |conn: &mut UnixStream, cmd: &str| -> String {
                conn.write_all(format!("{cmd}\n").as_bytes()).unwrap();
                conn.flush().unwrap();
                use std::io::ErrorKind;
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut buf = Vec::new();
                conn.set_nonblocking(true).unwrap();
                loop {
                    let mut chunk = [0u8; 4096];
                    match conn.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                            if !buf.is_empty() || std::time::Instant::now() >= deadline {
                                break;
                            }
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
                conn.set_nonblocking(false).unwrap();
                String::from_utf8_lossy(&buf).into_owned()
            };

            let body = ask(&mut conn, "show roa");
            assert!(body.contains("roa-total 0 static 0 rtr 0"), "body: {body}");
            // No per-entry lines.
            assert!(!body.contains("max-length"), "body: {body}");

            let _ = ask(&mut conn, "shutdown");
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// `show roa` against a daemon with a populated ROA store
        /// reports the summary line plus one line per entry in the
        /// store's canonical (sorted) order. Covers the static layer
        /// (the common case - the test ctx seeds no RTR cache).
        #[test]
        fn api_show_roa_lists_static_entries() {
            let dir =
                std::env::temp_dir().join(format!("lr-api-test-roa-static-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("daemon.api");
            let path_str = path.to_str().unwrap().to_string();

            let router = Arc::new(RwLock::new(DefaultRouter::new()));
            let running = Arc::new(AtomicBool::new(true));
            // Seed a ROA store with two entries (one IPv4 exact, one
            // IPv4 with max_length). The store is the same shape the
            // daemon builds from `[[roa]]` tables.
            let mut b = lr_bgp::roa::RoaTableBuilder::new();
            b.add("203.0.113.0/24", None, 64512).unwrap();
            b.add("198.51.100.0/24", Some(26), 64513).unwrap();
            let roa_store = Arc::new(lr_bgp::RoaStore::from_table(b.build()));

            let mut ctx = test_ctx(Arc::clone(&router), Arc::clone(&running));
            ctx.roa_store = Some(Arc::clone(&roa_store));
            spawn(&path_str, ctx).expect("api server spawns");

            let mut conn = UnixStream::connect(&path_str).expect("connect");
            let ask = |conn: &mut UnixStream, cmd: &str| -> String {
                conn.write_all(format!("{cmd}\n").as_bytes()).unwrap();
                conn.flush().unwrap();
                use std::io::ErrorKind;
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut buf = Vec::new();
                conn.set_nonblocking(true).unwrap();
                loop {
                    let mut chunk = [0u8; 4096];
                    match conn.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                            if !buf.is_empty() || std::time::Instant::now() >= deadline {
                                break;
                            }
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
                conn.set_nonblocking(false).unwrap();
                String::from_utf8_lossy(&buf).into_owned()
            };

            let body = ask(&mut conn, "show roa");
            // Summary line: 2 entries, all static, no RTR.
            assert!(body.contains("roa-total 2 static 2 rtr 0"), "body: {body}");
            // Per-entry lines, sorted (198.x before 203.x).
            let lines: Vec<&str> = body.lines().filter(|l| l.contains("max-length")).collect();
            assert_eq!(lines.len(), 2, "body: {body}");
            assert!(
                lines[0].starts_with("198.51.100.0/24 max-length 26 as 64513 source static"),
                "lines: {lines:?}"
            );
            assert!(
                lines[1].starts_with("203.0.113.0/24 max-length 24 as 64512 source static"),
                "lines: {lines:?}"
            );

            let _ = ask(&mut conn, "shutdown");
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// `show roa count` replies with the summary line alone -
        /// no per-entry lines - against both a populated and a
        /// store-less daemon. The RUNBOOK documents the command as
        /// the scripted-polling form.
        #[test]
        fn api_show_roa_count_replies_with_the_summary_line_only() {
            let dir =
                std::env::temp_dir().join(format!("lr-api-test-roa-count-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("daemon.api");
            let path_str = path.to_str().unwrap().to_string();

            let router = Arc::new(RwLock::new(DefaultRouter::new()));
            let running = Arc::new(AtomicBool::new(true));
            let mut b = lr_bgp::roa::RoaTableBuilder::new();
            b.add("203.0.113.0/24", None, 64512).unwrap();
            b.add("198.51.100.0/24", Some(26), 64513).unwrap();
            let roa_store = Arc::new(lr_bgp::RoaStore::from_table(b.build()));

            let mut ctx = test_ctx(Arc::clone(&router), Arc::clone(&running));
            ctx.roa_store = Some(Arc::clone(&roa_store));
            spawn(&path_str, ctx).expect("api server spawns");

            let mut conn = UnixStream::connect(&path_str).expect("connect");
            let ask = |conn: &mut UnixStream, cmd: &str| -> String {
                conn.write_all(format!("{cmd}\n").as_bytes()).unwrap();
                conn.flush().unwrap();
                use std::io::ErrorKind;
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let mut buf = Vec::new();
                conn.set_nonblocking(true).unwrap();
                loop {
                    let mut chunk = [0u8; 4096];
                    match conn.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                            if !buf.is_empty() || std::time::Instant::now() >= deadline {
                                break;
                            }
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => break,
                    }
                }
                conn.set_nonblocking(false).unwrap();
                String::from_utf8_lossy(&buf).into_owned()
            };

            let body = ask(&mut conn, "show roa count");
            assert_eq!(
                body.trim(),
                "roa-total 2 static 2 rtr 0",
                "the summary line alone: {body}"
            );
            assert!(!body.contains("max-length"), "no per-entry lines: {body}");

            let _ = ask(&mut conn, "shutdown");
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A live daemon serving the configured path is refused, not
        /// clobbered: the bind gate probes the existing socket with a
        /// connect, and the operator gets an error naming the live
        /// endpoint instead of a second daemon tearing the first
        /// daemon's listener out from under it.
        #[test]
        fn api_socket_bind_refuses_a_live_daemons_endpoint() {
            let dir =
                std::env::temp_dir().join(format!("lr-api-test-live-gate-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("daemon.api");
            let path_str = path.to_str().unwrap().to_string();

            // A live daemon: a listener answering connects at the
            // configured path.
            let live = UnixListener::bind(&path).expect("first daemon binds");

            let router = Arc::new(RwLock::new(DefaultRouter::new()));
            let running = Arc::new(AtomicBool::new(true));
            let err = spawn(
                &path_str,
                test_ctx(Arc::clone(&router), Arc::clone(&running)),
            )
            .expect_err("the second daemon refuses to start");
            assert!(
                err.contains("served by a running daemon"),
                "names the live endpoint: {err}"
            );

            // The first daemon's listener survived the refusal - its
            // socket file is still bound and still answers.
            assert!(UnixStream::connect(&path_str).is_ok());
            drop(live);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A path that is not a socket file is never unlinked: the
        /// daemon does not clobber a regular file (or a directory)
        /// that happens to sit at the configured path.
        #[test]
        fn api_socket_bind_never_clobbers_a_non_socket_path() {
            let dir =
                std::env::temp_dir().join(format!("lr-api-test-file-gate-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("daemon.api");
            let path_str = path.to_str().unwrap().to_string();
            std::fs::write(&path, b"operator data").expect("seed file");

            let router = Arc::new(RwLock::new(DefaultRouter::new()));
            let running = Arc::new(AtomicBool::new(true));
            let err = spawn(
                &path_str,
                test_ctx(Arc::clone(&router), Arc::clone(&running)),
            )
            .expect_err("the daemon refuses to start over a file");
            assert!(
                err.contains("exists and is not a socket file"),
                "names the non-socket path: {err}"
            );

            // The file survived untouched.
            assert_eq!(
                std::fs::read(&path).unwrap(),
                b"operator data",
                "the regular file is not clobbered"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A stale socket (an unclean shutdown's leftover, a connect
        /// away from proof) is replaced, and the published socket is
        /// owner-only - the configured path exists only after the
        /// staged socket's mode is already 0600, with no
        /// bind-to-chmod window for another local user to connect
        /// inside at that path.
        #[test]
        fn api_socket_replacement_is_owner_only_from_the_bind() {
            use std::os::unix::fs::PermissionsExt as _;

            let dir =
                std::env::temp_dir().join(format!("lr-api-test-stale-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("daemon.api");
            let path_str = path.to_str().unwrap().to_string();

            // A stale socket: bound, then dropped with no serving
            // thread - a connect is refused, which is what an
            // unclean shutdown leaves behind.
            drop(UnixListener::bind(&path).expect("the stale socket binds"));

            let router = Arc::new(RwLock::new(DefaultRouter::new()));
            let running = Arc::new(AtomicBool::new(true));
            spawn(
                &path_str,
                test_ctx(Arc::clone(&router), Arc::clone(&running)),
            )
            .expect("the stale socket is replaced");

            let md = std::fs::metadata(&path).expect("the replacement socket exists");
            assert!(md.file_type().is_socket(), "still a socket file");
            assert_eq!(
                md.permissions().mode() & 0o777,
                0o600,
                "the published socket is owner-only"
            );
            // The staged bind renamed into place - nothing named
            // `*.staging` survives beside the published socket.
            let leftovers = std::fs::read_dir(&dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().contains(".staging"))
                .count();
            assert_eq!(leftovers, 0, "no staging name leaks into the directory");

            // The owner still gets served through the full accept
            // path - the mode gate and the peer-credential gate both
            // pass for the socket's own uid.
            let mut conn = UnixStream::connect(&path_str).expect("the owner connects");
            conn.write_all(b"status\n").unwrap();
            conn.flush().unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut body = String::new();
            conn.read_to_string(&mut body).unwrap_or_default();
            assert!(body.contains("version test"), "served: {body}");

            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A configured path near the `sun_path` limit still binds:
        /// the staging name is a short fixed basename in the same
        /// directory, not the configured path plus a suffix - a
        /// suffix would push the staging name past the limit and the
        /// bind would refuse ("path must be shorter than SUN_LEN"),
        /// which is exactly what the macOS leg of the first revision
        /// hit.
        #[test]
        fn api_socket_binds_at_a_path_near_the_sun_path_limit() {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = std::env::temp_dir().join(format!("lr-api-test-deep-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            // A socket name that puts the configured path a couple of
            // octets under the limit: no room for any suffix.
            let room = SUN_PATH_LEN - 2 - dir.to_string_lossy().len();
            assert!(room > 8, "the temp dir leaves room for the test");
            let name: String = "a".repeat(room);
            let path = dir.join(&name);
            let path_str = path.to_str().unwrap().to_string();

            let (listener, owner) = bind_api_socket(&path_str).expect("the deep path binds");
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "the deep path is published owner-only"
            );
            let conn = UnixStream::connect(&path_str).expect("the owner connects");
            assert!(owner_peer(&conn, owner));

            drop(conn);
            drop(listener);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// A directory so deep that even the short staging name does
        /// not fit falls back to binding the configured path directly
        /// with the checked chmod - the daemon starts on a
        /// sun_path-length path instead of refusing.
        #[test]
        fn api_socket_falls_back_to_a_direct_bind_in_a_too_deep_directory() {
            use std::os::unix::fs::PermissionsExt as _;
            let base =
                std::env::temp_dir().join(format!("lr-api-test-deeper-{}", std::process::id()));
            // Build a directory path deep enough that dir + the short
            // staging basename crosses the limit, while dir + a short
            // socket name stays under it.
            let mut dir = base.clone();
            let mut guard = 0;
            // The staging basename is roughly 25 octets; deepen until
            // it no longer fits, then confirm a short socket name in
            // that directory still does.
            while dir.to_string_lossy().len() + 25 < SUN_PATH_LEN {
                dir = dir.join("dddddddddd");
                guard += 1;
                assert!(guard < 64, "the loop terminates");
            }
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("s.sock");
            let path_str = path.to_str().unwrap().to_string();
            assert!(path_str.len() < SUN_PATH_LEN, "the configured path fits");
            assert!(
                dir.to_string_lossy().len() + 25 >= SUN_PATH_LEN,
                "the staging name is the thing that does not fit"
            );

            let (listener, owner) = bind_api_socket(&path_str).expect("the deep path binds");
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "the fallback chmod is checked"
            );
            let conn = UnixStream::connect(&path_str).expect("the owner connects");
            assert!(owner_peer(&conn, owner));

            drop(conn);
            drop(listener);
            let _ = std::fs::remove_dir_all(&base);
        }

        /// The peer-credential gate compares the kernel-supplied peer
        /// uid against the owner credential the bind-time probe
        /// recorded: a connection from this identity passes, any
        /// other uid is refused - the mode-independent second gate on
        /// the management surface. The gate pins the probe's own
        /// answer rather than the effective uid because the two can
        /// legitimately differ on an environment whose peer-
        /// credential view does not round-trip its file-ownership
        /// view (see `own_peer_uid`); what must hold everywhere is
        /// that the probe credential and a live connection's peer
        /// credential agree.
        #[test]
        fn api_socket_peer_gate_matches_the_socket_owner() {
            let dir =
                std::env::temp_dir().join(format!("lr-api-test-peer-gate-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("daemon.api");
            let path_str = path.to_str().unwrap().to_string();

            let (listener, owner) = bind_api_socket(&path_str).expect("the socket binds");

            // A queued connection's peer credential carries the
            // same identity the bind-time probe recorded - the
            // gate's allowed side.
            let conn = UnixStream::connect(&path_str).expect("the owner connects");
            assert!(owner_peer(&conn, owner), "the owner passes the gate");
            assert!(
                !owner_peer(&conn, owner.wrapping_add(1)),
                "any other uid is refused"
            );

            drop(conn);
            drop(listener);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// Parse a `NlriFamily` name from the runtime API command line.
/// Recognised names mirror the `NlriFamily` constants in
/// `lr-core::nlri`:
///
/// - `ipv4-unicast` (default when omitted)
/// - `ipv6-unicast`
/// - `ipv4-multicast`
/// - `ipv4-mpls-vpn`
/// - `ipv6-mpls-vpn`
/// - `ipv4-labeled-unicast` (RFC 8277)
/// - `ipv6-labeled-unicast` (RFC 8277)
///
/// Returns `None` for an unrecognised name. The caller surfaces the
/// error to the operator verbatim.
pub(crate) fn parse_nlri_family(name: &str) -> Option<lr_core::nlri::NlriFamily> {
    use lr_core::nlri::NlriFamily;
    match name {
        "ipv4-unicast" => Some(NlriFamily::IPV4_UNICAST),
        "ipv6-unicast" => Some(NlriFamily::IPV6_UNICAST),
        "ipv4-multicast" => Some(NlriFamily::IPV4_MULTICAST),
        "ipv4-mpls-vpn" => Some(NlriFamily::IPV4_MPLS_VPN),
        "ipv6-mpls-vpn" => Some(NlriFamily::IPV6_MPLS_VPN),
        "ipv4-labeled-unicast" => Some(NlriFamily::IPV4_LABELED_UNICAST),
        "ipv6-labeled-unicast" => Some(NlriFamily::IPV6_LABELED_UNICAST),
        _ => None,
    }
}

#[cfg(not(unix))]
#[path = "api_windows.rs"]
mod imp;

#[cfg(unix)]
pub use imp::spawn;

#[cfg(not(unix))]
pub use imp::spawn;
