//! `lr-daemon` - reference librouting daemon with a real I/O loop.
//!
//! This is the embedder pattern in full: TCP transports, a poll-driven
//! router, a ticker thread and graceful shutdown. The engine run paths
//! live in their own modules - `daemon_bgp` (connectors, listener gate,
//! session builders), `daemon_babel` (per-interface UDP sockets and the
//! announcement loop), `daemon_ospf` / `daemon_ospf3` / `daemon_ldp`,
//! `bmp_collector` - and this root owns what they share: the
//! [`Runtime`] (signals, API socket, metrics, shutdown), the reload
//! path, cross-protocol wiring, route damping and the kernel mirror
//! and ticker (`kernel_mirror`). Multi-peer is first class: one
//! connector thread per outbound `[[peer]]`, a listener that accepts
//! concurrent inbound sessions (matched to configured peers by source
//! address), and a single event consumer so Loc-RIB ordering is
//! preserved across sessions.
//!
//! ```text
//!            +----------------------------------------------+
//!            |                 lr-daemon                    |
//!  TCP :179  |  +----------+  feed_input   +-------------+  |
//!  --------> |  | IO thread| -----------> | DefaultRouter|  |
//!  <-------- |  | (pump)   | <----------- |  (BGP FSMs)  |  |
//!  drain_out |  +----------+  drain_output+-------------+  |
//!            |       ^                    ^        |       |
//!            |       | tick(ms)           |        v       |
//!            |  +----+-----+        poll_events  Loc-RIB   |
//!            |  | ticker   | ---> event bus -> log + view  |
//!            |  +----------+          |      (shard locks) |
//!            |                    subscribe  v             |
//!            |                 +--------------+            |
//!            |                 | kernel mirror|            |
//!            |                 +---+----------+            |
//!            |                     v optionally:            |
//!            |              lr-osroute (netlink)            |
//!            +----------------------------------------------+
//! ```
//!
//! Usage:
//! ```text
//! lr-daemon --config daemon.lr
//! lr-daemon --local-as 64512 --peer-as 64513 --router-id 10.0.0.1 \
//!           --peer 192.0.2.2:179 --network 203.0.113.0/24 [--install-kernel-routes]
//! ```
//!
//! The daemon does **not** install routes into the kernel by default (safe
//! in any environment). `--install-kernel-routes` enables it (administrator
//! privileges are required).

mod daemon_logger;
// The display escape is shared with the `lrctl` binary, which links
// this file as its own crate root: the daemon renders (escape), lrctl
// also decodes and highlights (unescape, next_escape_span). The
// client-only helpers read as dead code under this root.
#[allow(dead_code)]
mod display_escape;

// Keep every daemon console record atomic across transport and service
// threads, including writes split between stdout and stderr. Defining these
// before the child modules brings the macros into their lexical scope too.
macro_rules! println {
    () => {
        $crate::daemon_logger::write_line(
            $crate::daemon_logger::Stream::Stdout,
            format_args!(""),
        )
    };
    ($($arg:tt)*) => {
        $crate::daemon_logger::write_line(
            $crate::daemon_logger::Stream::Stdout,
            format_args!($($arg)*),
        )
    };
}

macro_rules! eprintln {
    () => {
        $crate::daemon_logger::write_line(
            $crate::daemon_logger::Stream::Stderr,
            format_args!(""),
        )
    };
    ($($arg:tt)*) => {
        $crate::daemon_logger::write_line(
            $crate::daemon_logger::Stream::Stderr,
            format_args!($($arg)*),
        )
    };
}

// Categorised log macros - each record carries a [`Severity`] and a
// [`Component`] so the operator can filter by `--log-target bgp=debug`
// or `[logging.targets]` in the config. The macros route through
// `daemon_logger::log_record`, which applies the live `LogConfig`
// filter before formatting. Use these for diagnostic output (peer
// state changes, route install events, codec warnings, config
// diagnostics). Keep the raw `println!` / `eprintln!` macros above for
// one-shot operational output that must always appear: the usage
// banner, the startup summary, the `status` reply.
macro_rules! log_error {
    ($comp:expr, $($arg:tt)*) => {
        // The guard runs before the arguments are evaluated: a
        // filtered record costs one level lookup, not the
        // `to_string()`/formatting its arguments carry.
        if $crate::daemon_logger::level_allows(
            $crate::daemon_logger::Severity::Error,
            $comp,
        ) {
            $crate::daemon_logger::log_record(
                $crate::daemon_logger::Severity::Error,
                $comp,
                format_args!($($arg)*),
            )
        }
    };
}
macro_rules! log_warn {
    ($comp:expr, $($arg:tt)*) => {
        // The guard runs before the arguments are evaluated: a
        // filtered record costs one level lookup, not the
        // `to_string()`/formatting its arguments carry.
        if $crate::daemon_logger::level_allows(
            $crate::daemon_logger::Severity::Warn,
            $comp,
        ) {
            $crate::daemon_logger::log_record(
                $crate::daemon_logger::Severity::Warn,
                $comp,
                format_args!($($arg)*),
            )
        }
    };
}
macro_rules! log_info {
    ($comp:expr, $($arg:tt)*) => {
        // The guard runs before the arguments are evaluated: a
        // filtered record costs one level lookup, not the
        // `to_string()`/formatting its arguments carry.
        if $crate::daemon_logger::level_allows(
            $crate::daemon_logger::Severity::Info,
            $comp,
        ) {
            $crate::daemon_logger::log_record(
                $crate::daemon_logger::Severity::Info,
                $comp,
                format_args!($($arg)*),
            )
        }
    };
}
/// `log_debug!` is reserved for verbose diagnostic output that an
/// operator enables on demand (`--log-target bgp=debug`). The
/// `daemon_bfd`, `daemon_ospf` and `daemon_ospf3` submodules route
/// their per-packet verbose output through it (gated by the
/// `LR_BFD_DEBUG` / `LR_OSPF_DEBUG` env vars to keep the per-packet
/// overhead off the hot path when trace is not requested); the
/// remaining submodules use only `log_info!` / `log_warn!` /
/// `log_error!` for operator-facing diagnostics and have no debug
/// surface to migrate. The macro is defined here so a future
/// submodule that does gain a debug surface can adopt it without
/// re-declaring it.
macro_rules! log_debug {
    ($comp:expr, $($arg:tt)*) => {
        // The guard runs before the arguments are evaluated: a
        // filtered record costs one level lookup, not the
        // `to_string()`/formatting its arguments carry.
        if $crate::daemon_logger::level_allows(
            $crate::daemon_logger::Severity::Debug,
            $comp,
        ) {
            $crate::daemon_logger::log_record(
                $crate::daemon_logger::Severity::Debug,
                $comp,
                format_args!($($arg)*),
            )
        }
    };
}
/// `log_trace!` carries packet-level detail reserved for protocol
/// debugging (one step below `log_debug!`). `daemon_bfd`'s supervisor
/// drain emits one record per received datagram through it; the OSPF
/// daemons route the equivalent per-packet trace through `log_debug!`
/// instead (the OSPF wire trace is dense enough that a single level
/// is sufficient). A future submodule that needs a finer split between
/// "debug" and "packet trace" can adopt this macro.
macro_rules! log_trace {
    ($comp:expr, $($arg:tt)*) => {
        // The guard runs before the arguments are evaluated: a
        // filtered record costs one level lookup, not the
        // `to_string()`/formatting its arguments carry.
        if $crate::daemon_logger::level_allows(
            $crate::daemon_logger::Severity::Trace,
            $comp,
        ) {
            $crate::daemon_logger::log_record(
                $crate::daemon_logger::Severity::Trace,
                $comp,
                format_args!($($arg)*),
            )
        }
    };
}

// Re-export the logger enums so submodules can write
// `crate::Component::Bgp` instead of the full path.
#[allow(unused_imports)]
pub(crate) use daemon_logger::{ColorMode, Component, LogConfig, LogFormat, Severity};

use std::process::ExitCode;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant as WallClock};
use usage::{usage_doc, Stream};

use core::str::FromStr;
use lr_core::addr::{IpAddr, Prefix, RouterId};
use lr_core::nlri::NlriFamily;
use lr_router::{DefaultRouter, MetricPolicy, RedistributionPipe, RouterEvent};

mod accept_reactor;
mod api;
mod bgp_reactor;
mod bgpls_driver;
mod bmp_collector;
mod compat;
mod config_check;
mod config_dsl;
mod daemon_babel;
mod daemon_bfd;
mod daemon_bgp;
mod daemon_config;
mod daemon_ldp;
mod daemon_multi;
mod daemon_ospf;
mod daemon_ospf3;
mod daemon_policy;
mod daemon_roa_loader;
mod daemon_rpki;
mod daemon_static_surface;
mod kernel_mirror;
mod metrics;
mod mrt_feed;
mod ospf_engine_loop;
mod peer_health_view;
mod pipe_name;
mod privdrop;
mod proto_views;
mod resolve;
mod roa_view;
mod show;
mod shutdown;
mod signal;
mod sysinfo;
mod translate;
mod translate_bird_filter;
mod usage;
mod yang;

use daemon_config::{parse_daemon_protocol, DaemonConfig};

// Re-exports: the daemon root is the namespace the sibling modules and
// the tests import (`crate::PeerEntry`, `use super::resolve`, ...), so
// the items the split moved into their own modules stay reachable at
// the same paths.
pub(crate) use bgpls_driver::BgplsDriver;
pub(crate) use bmp_collector::{run_bmp_collector, spawn_bmp_sender};
pub(crate) use daemon_babel::run_babel_daemon;
#[cfg(feature = "exchange-plane")]
pub(crate) use daemon_bgp::wire_exchange_plane;
pub(crate) use daemon_bgp::{
    build_inbound_gate, build_peer_gtsm, build_peer_tcp_auth, build_session_config,
    dial_local_address, expected_peer_ip, peer_effective_families, run_bgp_daemon, spawn_connector,
    strict_inbound, PeerEntry, PeerRegistry,
};
pub(crate) use kernel_mirror::{
    nexthop_oifs, publish_and_log, register_nexthop_oif, spawn_ticker, KernelMirrorThread,
};
// Linux-only: the const names the loopback ifindex for the AF_MPLS
// pop routes, and every producer and consumer of it is Linux-gated.
#[cfg(target_os = "linux")]
pub(crate) use kernel_mirror::LO_IF_INDEX;
pub(crate) use resolve::{bind_tcp_reuse, lr_ip, resolve, to_std_ip, transport_ip};

/// Parse the `--router-id` argument, refusing the reserved zero value
/// the same way `DaemonConfig::finalize_speaker_identity` does for the
/// file-based paths. RFC 6286 section 2.2: a BGP speaker MUST NOT use 0.0.0.0
/// as its BGP Identifier - every FRR or BIRD peer answers the resulting
/// OPEN with Bad BGP Identifier (2/3) and the session can never form,
/// so the CLI names the mistake instead of starting a dead session.
fn parse_router_id_arg(text: &str) -> Result<RouterId, String> {
    let rid = RouterId::from_str(text).map_err(|_| format!("invalid router-id: {text}"))?;
    if rid.as_u32() == 0 {
        return Err(
            "router-id 0.0.0.0 is reserved (RFC 6286 section 2.2: the BGP Identifier MUST NOT be zero)"
                .to_string(),
        );
    }
    Ok(rid)
}

/// The `lr-daemon` usage banner, declared as data and rendered by
/// `crate::usage` (the caller picks the stream, so `--help` and the
/// argument-error paths both land here).
fn daemon_usage() -> crate::usage::UsageDoc {
    usage_doc! {
        title: ["lr-daemon", "- reference librouting BGP daemon"],
        synopsis: [
            "lr-daemon --local-as AS --peer-as AS --router-id A.B.C.D [--peer ADDR:PORT]... [--listen ADDR:PORT] [--network PREFIX]... [--hold-time SEC]",
            "lr-daemon --config daemon.lr [--install-kernel-routes]",
            "lr-daemon --config bird.conf|frr.conf (the dialect is auto-detected; --config-dialect lr|bird|frr forces one)",
            "lr-daemon translate <bird|frr> <config-file>",
            "lr-daemon config check <config-file>",
            "lr-daemon config to-dsl <old-daemon.toml> > daemon.lr",
            "lr-daemon yang render <config-file> [--model babel|keychain|all]",
        ],
        section "SUBCOMMANDS" {
            "translate bird|frr FILE" =>
                "Best-effort conversion of a BIRD 2 or FRR BGP config into the lr .lr DSL (unmappable lines are kept as `# UNMAPPED:` comments; review before use)",
            "config check FILE" =>
                "Validate a config without starting the daemon (check passes exactly when a daemon would accept it)",
            "config to-dsl FILE" =>
                "Convert an old TOML config into the .lr DSL (the TOML dialect no longer loads)",
            "yang render FILE" =>
                "Render the Babel subset of a daemon config as XML instance data for the YANG models in yang/ (RFC 9647 ietf-babel, RFC 8177 ietf-key-chain; NETCONF-style <config> wrapper with --model all, the default)",
        }
        section "OPTIONS" {
            "--config PATH" =>
                "Load configuration; the dialect (.lr, BIRD 2, FRR) is auto-detected, so a BIRD or FRR file runs directly in the compatible form (see docs/COMPAT.md); a TOML file is refused with the to-dsl migration error",
            "--config-dialect D" =>
                "Force the config dialect: lr | toml | bird | frr (BIRD/FRR files support the lr: comment directives as the lr-specific extension channel)",
            "--peer ADDR:PORT" =>
                "Remote BGP peer to connect to (repeatable; all peers share --peer-as; per-peer settings need a peer block)",
            "--listen ADDR:PORT" => "Accept inbound BGP connections",
            "--network PREFIX" => "Locally originate PREFIX (repeatable)",
            "--mrt-feed FILE" =>
                "Install routes from an MRT RIB dump into the Loc-RIB at startup (issue #101 bench feed path)",
            "--mrt-feed-cap N" => "Cap routes installed from --mrt-feed (0 = no cap; default 0)",
            "--hold-time SEC" => "BGP hold time in seconds (default 90; 0 = none; RFC 4271 section 4.2 floor: 3)",
            "--graceful-restart SEC" => "RFC 4724 restart time to advertise (default 0; off until set)",
            "--llgr SEC" => "RFC 9494 long-lived graceful restart stale time (0 disables)",
            "--llgr-max-stale SEC" => "Cap the peer-advertised LLGR stale time",
            "--md5-key SECRET" => "RFC 2385 TCP MD5 session auth",
            "--tcp-ao-key ID:SECRET" => "RFC 5925 TCP-AO key (repeatable)",
            "--tcp-ao-alg ALG" => "hmac-sha1 (default) or cmac-aes",
            "--tcp-ao-maclen BYTES" => "TCP-AO MAC length (0 = default)",
            "--add-path" => "Advertise RFC 7911 Add-Path",
            "--add-path-max N" => "Paths per prefix kept (default 6)",
            "--mp-family NAME" => "Extra MP-BGP family (repeatable; ipv4-unicast | ipv6-unicast)",
            "--extended-next-hop" => "RFC 5549 IPv4-over-IPv6 next-hops",
            "--local-address ADDR" => "Source address for next-hop-self",
            "--local-address-v6 ADDR" => "IPv6 source for v6 NLRI / ENH egress",
            "--gtsm [N]" => "RFC 5082 TTL security (bare = 1 hop)",
            "--rpki-cache ADDR:PORT" =>
                "RPKI-RTR cache (RFC 8210, TCP 8282); spawns the RTR client thread and syncs ROAs into the live table (see also the bgp.rpki block in the config)",
            "--rpki-refresh SEC" =>
                "Initial refresh interval (default 3600; a v1+ cache overrides from End-of-Data)",
            "--rpki-retry SEC" => "Initial retry interval (default 600)",
            "--rpki-expire SEC" =>
                "Initial expire interval (default 7200; on expiry the RTR-sourced ROAs are withdrawn)",
            "--max-prefixes N" => "Per-peer maximum-prefix limit",
            "--max-prefix-action A" =>
                "warn (default) | teardown | restart --max-prefix-threshold P Early-warning percentage (default 75)",
            "--max-prefix-restart-time S" =>
                "cooldown before re-establishing after restart (default 0 = behave like teardown)",
            "--ebgp-policy MODE" =>
                "rfc8212 (default) | accept-all - default eBGP route behavior for peers without import/export route-maps (RFC 8212: deny-in/deny-out vs legacy accept)",
            "--enforce-first-as" =>
                "Reject eBGP UPDATEs whose leftmost AS_PATH AS is not the peer's AS (FRR `bgp enforce-first-as`)",
            "--no-enforce-first-as" => "Disable the check (default)",
            "--bestpath-compare-routerid" =>
                "Use lowest BGP IDENTIFIER as the best-path tiebreaker (RFC 5004 deterministic, default)",
            "--no-bestpath-compare-routerid" => "Fall back to oldest-route-wins (FRR default)",
            "--always-compare-med" =>
                "Compare the MED across AS boundaries (FRR `bgp always-compare-med`; off by default) --no-always-compare-med Restore the same-neighbor-AS rule (default)",
            "--missing-med-as-infinity" =>
                "A missing MED loses to a present one (FRR `bgp bestpath med missing-as-worst`; off by default)",
            "--no-missing-med-as-infinity" => "A missing MED reads as 0 (default)",
            "--count-confed-in-path-len" =>
                "Count confederation members in the AS_PATH length (FRR `bgp bestpath as-path confed`; off)",
            "--no-count-confed-in-path-len" => "Follow RFC 5065 section 5.3(3) and skip them (default)",
            "--no-prefer-externals" => "Skip RFC 4271 section 9.1.2.2 (e): stop preferring eBGP over iBGP on a tie",
            "--prefer-externals" => "Prefer eBGP over iBGP on a tie (RFC 4271 section 9.1.2.2 (e), the default)",
            "--no-compare-igp-metric" =>
                "Skip RFC 4271 section 9.1.2.2 (f): stop tie-breaking on the interior cost to NEXT_HOP",
            "--compare-igp-metric" =>
                "Prefer the lower interior cost to NEXT_HOP (RFC 4271 section 9.1.2.2 (f), the default)",
            "--no-prefer-next-hop-self" =>
                "Disable lr's NEXT_HOP tiebreak (the off switch FRR/BIRD do not offer; see docs/PARITY.md)",
            "--prefer-next-hop-self" =>
                "Prefer the path whose NEXT_HOP equals the peer's own address (lr tiebreak, the default)",
            "--default-ipv4-unicast" =>
                "Activate IPv4 unicast for every peer by default (FRR `bgp default ipv4-unicast`, the default)",
            "--no-default-ipv4-unicast" =>
                "Require explicit per-peer activation (FRR `no bgp default ipv4-unicast`)",
            "--allow-local-as [N]" =>
                "Admit the local AS in a received AS_PATH up to N times (FRR `allowas-in N`; default N=1)",
            "--allowas-any" => "Admit any number of local AS in the AS_PATH (FRR `allowas-any`)",
            "--soft-reconfig-inbound" =>
                "Retain the pre-policy Adj-RIB-In for every peer (FRR `soft-reconfiguration inbound`)",
            "--no-soft-reconfig-inbound" => "Disable pre-policy retention (default)",
            "--bfd" =>
                "BFD fast-fail for the peer(s) (RFC 5880/ 5881): a BFD Down tears the BGP session immediately",
            "--bfd-multihop" => "RFC 5883 multihop BFD (UDP 4784, no TTL 255 check)",
            "--bfd-min-tx-ms MS" => "BFD transmit interval (default 100)",
            "--bfd-min-rx-ms MS" => "BFD receive interval (default 100)",
            "--bfd-multiplier N" => "BFD detection multiplier (default 3)",
            "--protocol PROTO" =>
                "One protocol or a set (repeatable, comma- separated): bgp (default) | babel | ospf | bmp | ldp. bgp, ospf and babel combine in one process (--protocol bgp,ospf,babel)",
            "--babel-group ADDR" => "Babel multicast group (ff02::1:6 v6, 224.0.0.111 v4)",
            "--babel-port PORT" => "Babel UDP port (6696)",
            "--babel-key SECRET" =>
                "RFC 8967 MAC key (repeatable; one MAC per key per datagram, key-rotation safe)",
            "--babel-accept-unauthenticated" =>
                "RFC 8967 5 incremental deployment: sign outgoing but accept unsigned inbound",
            "--babel-no-pc-split" =>
                "RFC 9467 3.1: single PC field instead of the recommended unicast/multicast split",
            "--babel-pc-window N" => "RFC 9467 3.2 window verification (0 = off)",
            "--ospf-interface NAME" => "OSPF interface (repeatable; needs root or a user/network namespace)",
            "--ospf-area ID" => "Area for --ospf-interface (default 0; integer or dotted quad)",
            "--ospf-hello-interval S" => "OSPF hello interval (default 10)",
            "--ospf-dead-interval S" => "OSPF dead interval (default 40)",
            "--ospf-rxmt-interval S" =>
                "OSPF retransmit interval (default 5, RFC 2328 App. B RxmtInterval; alias --ospf-retransmit-interval)",
            "--ospf-spf-delay-ms N" =>
                "SPF-run pacing: delay from a quiet- window LSDB change to the run (FRR `timers throttle spf`, default 0)",
            "--ospf-spf-hold-ms N" =>
                "SPF-run pacing: hold interval that doubles per deferred run (default 50; 0 disables pacing - inline recompute) --ospf-spf-max-hold-ms N SPF-run pacing: cap on the doubled hold interval (default 5000)",
            "--ospf-auth-type T" =>
                "OSPFv2 authentication strategy (RFC 2328 section D): null (default) | simple | crypto (alias --ospf-authentication-type; crypto aliases md5 / message-digest)",
            "--ospf-auth-password P" =>
                "SimplePassword secret (RFC 2328 section D.2; truncated to 8 bytes; required when --ospf-auth-type=simple; alias --ospf-authentication-password)",
            "--ospf-auth-key K" =>
                "CryptoAuth HMAC secret (RFC 2328 section D.3 / RFC 5709 section 3.3; required when --ospf-auth-type=crypto; alias --ospf-authentication-key)",
            "--ospf-auth-key-id N" =>
                "CryptoAuth Key ID 0..=255 (RFC 2328 section D.3.1; required when --ospf-auth-type=crypto; alias --ospf-authentication-key-id)",
            "--ospf-auth-algorithm A" =>
                "CryptoAuth MAC algorithm: hmac-sha256 (default, RFC 5709 section 2.2) | hmac-sha1 (section 2.1) (alias --ospf-authentication-algorithm)",
            "--ldp-transport ADDR" =>
                "LDP transport address advertised in Hellos (default: first interface addr)",
            "--ldp-md5-key KEY" =>
                "RFC 5036 2.9.2 session auth: one RFC 2385 TCP MD5 password for every LDP session",
            "--ldp-port PORT" => "LDP UDP/TCP port (646)",
            "--ldp-keepalive SEC" => "Session KeepAlive Time (default 15)",
            "--ldp-link-hold SEC" => "Link Hello hold time (default 15)",
            "--ldp-targeted-hold SEC" => "Targeted Hello hold time (default 45)",
            "--ldp-interface NAME" => "LDP link-discovery interface (repeatable)",
            "--ldp-targeted ADDR" => "Extended-discovery peer (repeatable)",
            "--ldp-bind PFX[=LABEL]" => "Advertise FEC binding (repeatable; LABEL auto-allocates from 16)",
            "--bmp-target ADDR:PORT" =>
                "Mirror Peer Up/Down + Route Monitoring to a BMP monitoring station (RFC 7854)",
            "--install-kernel-routes" => "Install best routes into the kernel FIB",
            "--user NAME" => "Drop privileges after binding",
            "--group NAME" => "Privilege-drop group",
            "--api-socket PATH" => "Unix-socket runtime API",
            "--metrics-addr ADDR" => "Prometheus /metrics HTTP endpoint (e.g. 127.0.0.1:9119)",
            "--shutdown-mode MODE" =>
                "immediate (default) | drain - issue #53. drain stops accepting new routes, withdraws the Loc-RIB at --shutdown-drain-rate/sec, exits when empty or after --shutdown-drain-max-wait secs. The runtime API `shutdown drain` triggers the same path on a live daemon.",
            "--shutdown-drain-rate N" => "Withdrawals per second the drain emits (50)",
            "--shutdown-drain-max-wait S" => "Drain hard ceiling in seconds (600)",
            "--exchange-plane-policy-role R" =>
                "RFC 9234 section 3.1 role the local speaker claims for every exchange-plane session (default: unset; one of: provider | customer | rs | rs-client | peer | unset). Per-peer override: the peer block exchange_plane_policy_role.",
        }
        trailer: [
            "The config also accepts: route-map blocks + bgp network_route_map for FRR `network PREFIX route-map NAME` (RFC 4271 section 9.1.2.1 - apply a route-map at origination: set actions rewrite the route before it enters the Loc-RIB; deny verdict suppresses origination).",
            "Multi-peer configuration uses peer blocks in the .lr config (see templates/daemon.lr): per-peer remote/address, peer_as, auth, GTSM, maximum-prefix, Add-Path and family settings, inheriting the bgp globals when omitted.",
            "The TOML dialect no longer loads; `lr-daemon config to-dsl daemon.toml > daemon.lr` converts an existing file once.",
        ],
    }
}

fn print_usage() {
    println!("{}", daemon_usage().render_for(Stream::Stdout));
}

fn main() -> ExitCode {
    let code = daemon_main();
    // Last action before process exit: release the Windows
    // CTRL_CLOSE / CTRL_LOGOFF / CTRL_SHUTDOWN handler's bounded wait
    // (Windows kills the process the moment that handler returns - the
    // graceful path above must have flushed the session Cease
    // NOTIFICATIONs and withdrawn the kernel routes by now).
    signal::mark_shutdown_complete();
    code
}

fn daemon_main() -> ExitCode {
    // `lr-daemon translate <dialect> <file>` - the W5.1 config
    // converter rides the daemon binary so it can reuse the daemon's
    // config schema (and round-trip test against the real parser).
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() >= 2 && argv[1] == "translate" {
        return translate::translate(&argv[2..]);
    }
    // `lr-daemon yang render <file>` - the W3.8 YANG surface rides the
    // daemon binary for the same reason: it renders the real config
    // schema into RFC 9647 / RFC 8177 XML instance data.
    if argv.len() >= 2 && argv[1] == "yang" {
        return yang::cmd_yang(&argv[2..]);
    }
    // `lr-daemon config check <file>` - the D16 Phase 1 validator
    // rides the daemon binary like translate/yang: it runs the real
    // loader + finalize against a file without starting the daemon.
    if argv.len() >= 2 && argv[1] == "config" {
        return config_check::config_check(&argv[2..]);
    }
    let mut cfg = match daemon_config::parse_args() {
        Ok(c) => c,
        Err(code) => {
            if code == ExitCode::SUCCESS || code == ExitCode::from(2) {
                print_usage();
            }
            return code;
        }
    };
    if let Err(e) = cfg.finalize() {
        eprintln!("error: {}", e);
        return ExitCode::from(2);
    }
    // Install the logger before any protocol work begins so every
    // subsequent `log_*!` call honours the operator's level / format /
    // destination choices. A failure to open the log file is fatal:
    // the operator asked for that destination and silently losing it
    // would hide the records they wanted to see.
    let log_cfg = match cfg.logging.finalise() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = daemon_logger::init_logger(log_cfg) {
        eprintln!("error: {e}");
        return ExitCode::from(2);
    }
    // rc.3: the protocol surface is a set. Fail closed on a typo'd or
    // degenerate value instead of silently running BGP (an all-comma
    // value names nothing).
    let protocol_set = cfg.protocol_set();
    if !cfg.protocol.split(',').any(|name| !name.trim().is_empty()) {
        eprintln!(
            "error: unknown --protocol '{}' (bgp | babel | ospf | bmp | ldp)",
            cfg.protocol
        );
        return ExitCode::from(2);
    }
    for name in &protocol_set {
        if !matches!(name.as_str(), "bgp" | "babel" | "ospf" | "bmp" | "ldp") {
            eprintln!(
                "error: unknown --protocol '{}' (bgp | babel | ospf | bmp | ldp)",
                name
            );
            return ExitCode::from(2);
        }
    }
    // Multi-protocol combinations (rc.3): bgp, ospf and babel run in
    // one process through the shared-router supervisor. bmp and ldp
    // stay standalone-only - fail closed instead of silently ignoring
    // the combination.
    if protocol_set.len() > 1 {
        for name in &protocol_set {
            if !matches!(name.as_str(), "bgp" | "ospf" | "babel") {
                eprintln!(
                    "error: --protocol {} cannot run in a combination \
                     (only bgp, ospf and babel combine)",
                    name
                );
                return ExitCode::from(2);
            }
        }
        // Every combination includes bgp or ospf, which need the
        // router-id (Babel alone is a single engine - classic path).
        if cfg.router_id.is_empty() {
            eprintln!("error: --router-id is required");
            print_usage();
            return ExitCode::from(2);
        }
        let rid = match parse_router_id_arg(&cfg.router_id) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        };
        if protocol_set.iter().any(|p| p == "bgp") && cfg.local_as == 0 {
            eprintln!("error: --local-as is required for the bgp engine");
            print_usage();
            return ExitCode::from(2);
        }
        return daemon_multi::run_multi_daemon(&cfg, rid, &protocol_set);
    }
    // Babel mode: short-circuit the BGP session setup and run the
    // Babel UDP transport loop instead. Babel derives its router-id from
    // the local address (RFC 8966 section 3.3) - --router-id is not used.
    if protocol_set.first().is_some_and(|p| p == "babel") {
        return run_babel_daemon(&cfg, None);
    }
    if cfg.router_id.is_empty() {
        eprintln!("error: --router-id is required");
        print_usage();
        return ExitCode::from(2);
    }
    let rid = match parse_router_id_arg(&cfg.router_id) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    // OSPF mode: raw-socket transport, dynamic per-neighbor sessions.
    if protocol_set.first().is_some_and(|p| p == "ospf") {
        if cfg.ospf_version == "v3" {
            return daemon_ospf3::run_ospf3_daemon(&cfg, rid, None);
        }
        return daemon_ospf::run_ospf_daemon(&cfg, rid, None);
    }
    // LDP mode: UDP discovery + TCP session transport around LdpEngine.
    if protocol_set.first().is_some_and(|p| p == "ldp") {
        return daemon_ldp::run_ldp_daemon(&cfg, rid);
    }
    // BMP collector mode: accept monitoring sessions from routers.
    if protocol_set.first().is_some_and(|p| p == "bmp") {
        return run_bmp_collector(&cfg, rid);
    }
    // BGP additionally needs the local AS.
    if cfg.local_as == 0 {
        eprintln!("error: --local-as is required");
        print_usage();
        return ExitCode::from(2);
    }
    // Signal handling must precede everything that could receive one:
    // without a SIGHUP handler the default disposition would terminate
    // the daemon on a hung-up terminal.
    if let Err(sig) = signal::init() {
        log_error!(
            Component::Daemon,
            "cannot install signal handlers (signal {})",
            sig
        );
        return ExitCode::from(1);
    }
    if cfg.user.is_some() && cfg.install_kernel {
        log_warn!(
            Component::Daemon,
            "--user with --install-kernel-routes: kernel installs may be denied after the privilege drop"
        );
    }
    run_bgp_daemon(&cfg, rid, None)
}

/// The daemon-wide connected-route import gate ([`install_connected_routes`]).
///
/// Babel distributions cover everything the Loc-RIB selects except
/// Babel-learned routes (`build_babel_announcement` snapshots the
/// Loc-RIB, RFC 8966 section 3.7): a connected route the daemon imported
/// from the system would ride every Babel announcement to a peer as
/// an ordinary route - the operator asked for the config-originated
/// routes (`[networks]`, `[[static.route]]`, ...) to be the announced
/// set, not the kernel's. A daemon that runs the Babel engine
/// (`babel_engine` is true) therefore imports the kernel's connected
/// routes only when `[babel] import_kernel_routes` is set; every
/// other daemon keeps the BIRD parity import-on.
fn import_connected_routes_enabled(cfg: &DaemonConfig, babel_engine: bool) -> bool {
    !(babel_engine && !cfg.babel_import_kernel_routes)
}

/// Install `[[redistribute]]` pipes and `[[aggregate]]` registrations
/// on the shared router. Called once per
/// process - from the multi-protocol supervisor right after it creates
/// the router, or from the standalone BGP engine (`host = None`). The
/// config validation already guaranteed the referenced engines are in
/// the protocol set (`finalize_redistribution`), so any error here is
/// a programming bug and surfaces as one.
///
/// `import_connected` gates the kernel connected-route import - see
/// [`import_connected_routes_enabled`].
///
/// Returns the number of pipes, aggregates and static routes installed
/// (for the startup banner).
fn apply_cross_protocol_config(
    cfg: &DaemonConfig,
    r: &mut DefaultRouter,
    import_connected: bool,
) -> Result<(usize, usize, usize), String> {
    for spec in &cfg.redistributes {
        let source = spec
            .source
            .as_deref()
            .ok_or_else(|| "redistribute block without 'source'".to_string())?;
        let target = spec
            .target
            .as_deref()
            .ok_or_else(|| "redistribute block without 'target'".to_string())?;
        let source_proto = parse_daemon_protocol(source)?;
        let target_proto = parse_daemon_protocol(target)?;
        let mut pipe = RedistributionPipe::new(source_proto, target_proto);
        if let Some(metric) = spec.metric {
            pipe = pipe.with_metric(MetricPolicy::Fixed(metric));
        }
        if let Some(tag) = spec.tag {
            pipe = pipe.with_tag(tag);
        }
        if !spec.allow.is_empty() {
            let mut allow = Vec::with_capacity(spec.allow.len());
            for text in &spec.allow {
                let p: Prefix = text
                    .parse()
                    .map_err(|_| format!("redistribute allow: bad prefix '{text}'"))?;
                allow.push(p);
            }
            pipe = pipe.with_allow_prefixes(allow);
        }
        let metric_note = spec
            .metric
            .map(|m| format!(" metric={m}"))
            .unwrap_or_default();
        log_info!(
            Component::Router,
            "redistribute: {} -> {}{}",
            source_proto.bird_name(),
            target_proto.bird_name(),
            metric_note
        );
        r.add_redistribution_pipe(pipe);
    }
    for spec in &cfg.aggregates {
        let text = spec
            .prefix
            .as_deref()
            .ok_or_else(|| "aggregate block without 'prefix'".to_string())?;
        let prefix: Prefix = text
            .parse()
            .map_err(|_| format!("aggregate block: bad prefix '{text}'"))?;
        let options = lr_router::AggregateOptions {
            summary_only: spec.summary_only,
            as_set: spec.as_set,
        };
        if options.summary_only || options.as_set {
            log_info!(
                Component::Bgp,
                "aggregate:    {} (rfc4271 section 9.2.2.2{}{})",
                prefix,
                if options.summary_only {
                    ", summary-only"
                } else {
                    ""
                },
                if options.as_set { ", as-set" } else { "" },
            );
        } else {
            log_info!(
                Component::Bgp,
                "aggregate:    {} (rfc4271 section 9.2.2.2)",
                prefix
            );
        }
        r.add_aggregate_with_options(prefix, options);
    }
    // Static routes - BIRD `protocol static`, FRR `ip route`. Installed
    // into the Loc-RIB with `Protocol::Static` and admin distance 1
    // (wins over every dynamic protocol except Connected). A reload
    // re-applies the table wholesale (see `reload_static_routes`).
    for spec in &cfg.static_routes {
        let text = spec
            .prefix
            .as_deref()
            .ok_or_else(|| "static route without 'prefix'".to_string())?;
        let prefix: Prefix = text
            .parse()
            .map_err(|_| format!("static route: bad prefix '{text}'"))?;
        let family = match prefix.addr {
            IpAddr::V4(_) => NlriFamily::IPV4_UNICAST,
            IpAddr::V6(_) => NlriFamily::IPV6_UNICAST,
        };
        let next_hop = spec
            .next_hop
            .as_deref()
            .and_then(|s| s.parse::<lr_core::addr::IpAddr>().ok());
        let metric = spec.metric.unwrap_or(0);
        r.install_static(prefix, family, next_hop, metric, spec.tag);
        let nh_label = match next_hop {
            Some(nh) => format!(" via {}", nh),
            None => " blackhole".to_string(),
        };
        log_info!(
            Component::Router,
            "static:      {}{} metric={}",
            prefix,
            nh_label,
            metric
        );
    }
    // Connected routes - BIRD `protocol direct`, FRR
    // `redistribute connected`. Enumerate kernel interface network
    // prefixes via `getifaddrs` (Linux/BSD) / `GetAdaptersAddresses`
    // (Windows) / fallback stub (other) and install each into the
    // Loc-RIB with `Protocol::Connected` and admin distance 0 so a
    // connected route wins over a static of the same prefix. The
    // install path pushes the route through any matching
    // `[[redistribute]] connected -> ...` pipe (BIRD `redistribute direct`
    // / FRR `redistribute connected` parity).
    //
    // Gated by the caller: [`import_connected_routes_enabled`] - a
    // Babel-engine daemon passes false unless `[babel]
    // import_kernel_routes` is set, so a Babel daemon does not
    // re-announce the system's routes to its peers by default.
    //
    // On a platform whose `list_interfaces` returns Unsupported (the
    // non-Linux/BSD/Windows fallback), the helper logs a single
    // warning and skips connected-route installation - the daemon
    // still starts and serves its other configured surfaces, but
    // `[[redistribute]] source = "connected"` is a no-op pipe (the
    // Loc-RIB has no Connected routes to push through it).
    let installed = if import_connected {
        install_connected_routes(r)
    } else {
        0
    };
    if installed > 0 {
        log_info!(
            Component::Router,
            "connected:   {} interface prefix(es) installed",
            installed
        );
    }
    Ok((
        cfg.redistributes.len(),
        cfg.aggregates.len(),
        cfg.static_routes.len(),
    ))
}

/// Enumerate kernel interface network prefixes (BIRD `protocol direct`,
/// FRR `redistribute connected`) and install each into the Loc-RIB via
/// [`lr_router::DefaultRouter::install_connected`] with
/// `Protocol::Connected` and admin distance 0 - exactly the priority
/// table every routing daemon implements.
///
/// Walks `list_interfaces()` (cross-platform: `getifaddrs` on Linux/BSD,
/// `GetAdaptersAddresses` on Windows, `Unsupported` on platforms
/// without a kernel interface enumeration surface) and for each
/// interface asks for its v4 + v6 address lists via
/// `interface_v4_addrs` / `interface_v6_addrs`, which carry the
/// prefix-length that `InterfaceEntry` drops.
///
/// Skips:
/// * link-local IPv6 (`fe80::/10`) - never a globally routable
///   destination, never re-originated;
/// * interfaces that are administratively down (`IFF_UP` clear) -
///   BIRD/FRR do not install connected routes for down interfaces,
///   and an installed connected route for a down interface would
///   shadow a real route to the same prefix via a different path;
/// * the loopback interface - its connected routes are the host's
///   own `127.0.0.0/8` and `::1/128`, which are never re-originated
///   into a routing protocol.
///
/// Returns the number of connected routes installed. The caller logs
/// a summary line; failures (Unsupported platform, getifaddrs error)
/// return 0 silently - the daemon still starts, but
/// `[[redistribute]] source = "connected"` is a no-op pipe on this
/// platform.
fn install_connected_routes(r: &mut DefaultRouter) -> usize {
    let sys = match lr_osroute::ospf_transport::list_interfaces() {
        Ok(s) => s,
        Err(_) => {
            // The fallback stub returns `Unsupported`; the real
            // platforms return `Ok` even on an empty list. Log nothing
            // here - the caller's summary line stays silent when
            // `installed == 0`, and a separate startup line could be
            // added later if an operator wants to see the platform
            // reason in the daemon log.
            return 0;
        }
    };
    let mut installed = 0usize;
    let mut if_id: u64 = 0;
    for entry in &sys {
        // Skip down interfaces (BIRD/FRR parity: a down interface
        // has no connected route - installing one would shadow a
        // real route via a different path).
        if !entry.up {
            continue;
        }
        // Skip the loopback interface - its connected routes are the
        // host's own 127.0.0.0/8 and ::1/128, never re-originated.
        if is_loopback_name(&entry.name) {
            continue;
        }
        if_id += 1;
        // IPv4 addresses with prefix length.
        if let Ok(v4) = lr_osroute::ospf_transport::interface_v4_addrs(&entry.name) {
            for addr in v4 {
                let network = addr.network();
                let prefix = Prefix::new_v4(network.octets(), addr.prefix_len);
                let family = NlriFamily::IPV4_UNICAST;
                r.install_connected(
                    prefix,
                    family,
                    Some(IpAddr::V4(addr.addr.octets())),
                    0,
                    if_id,
                );
                installed += 1;
            }
        }
        // IPv6 addresses with prefix length - skip link-local
        // (fe80::/10), never a globally routable destination.
        if let Ok(v6) = lr_osroute::ospf_transport::interface_v6_addrs(&entry.name) {
            for addr in v6 {
                if addr.is_link_local() {
                    continue;
                }
                // Key the route on the network prefix, not the host
                // address: the kernel's connected row is
                // `2620:91:0:649::/64`, and a Loc-RIB entry for
                // `2620:91:0:649:b2:5ff:fe7c:6159/64` is neither a
                // valid destination prefix nor the same route (it
                // also defeated the mirror's connected-prefix guard).
                let network = addr.network();
                let prefix = Prefix::new_v6(network.octets(), addr.prefix_len);
                let family = NlriFamily::IPV6_UNICAST;
                r.install_connected(
                    prefix,
                    family,
                    Some(IpAddr::V6(addr.addr.octets())),
                    0,
                    if_id,
                );
                installed += 1;
            }
        }
    }
    installed
}

/// Heuristic loopback-name detector: matches the conventional
/// `lo`, `lo0`, `lo1`, ... names on Linux, BSD and macOS, plus the
/// Windows `Loopback Pseudo-Interface N` form. The kernel interface
/// enumeration surfaces don't carry an `IFF_LOOPBACK` flag today
/// (the `InterfaceEntry` struct is the cross-platform subset the
/// Babel multi-NIC matcher needs); this keeps the connected-route
/// enumerator from emitting `127.0.0.0/8` / `::1/128` as routes to
/// re-originated into BGP/OSPF.
fn is_loopback_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("loopback") {
        return true;
    }
    if !lower.starts_with("lo") {
        return false;
    }
    // `lo`, `lo0`, `lo1`, ...: the rest is empty or all digits.
    let rest = &lower[2..];
    rest.is_empty() || rest.chars().all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod connected_route_tests {
    use super::*;

    #[test]
    fn loopback_name_matches_linux_bsd_macos_lo_family() {
        // Linux: `lo`. BSD/macOS: `lo0`. FreeBSD can also `lo1`.
        assert!(is_loopback_name("lo"));
        assert!(is_loopback_name("lo0"));
        assert!(is_loopback_name("lo1"));
        assert!(is_loopback_name("LO"));
        assert!(is_loopback_name("Lo0"));
    }

    #[test]
    fn loopback_name_matches_windows_pseudo_interface() {
        // Windows: `Loopback Pseudo-Interface 1`.
        assert!(is_loopback_name("Loopback Pseudo-Interface 1"));
        assert!(is_loopback_name("loopback pseudo-interface 0"));
    }

    #[test]
    fn loopback_name_rejects_look_alikes() {
        // `logre0` (a Solaris/illumos L2 GRE) is NOT `lo` + digits -
        // the match must not fire on it. Same for `lou`, `lo-eth`,
        // `eth0`, `en0`, `wlan0`.
        assert!(!is_loopback_name("logre0"));
        assert!(!is_loopback_name("lou"));
        assert!(!is_loopback_name("lo-eth"));
        assert!(!is_loopback_name("eth0"));
        assert!(!is_loopback_name("en0"));
        assert!(!is_loopback_name("wlan0"));
        assert!(!is_loopback_name("bond0"));
        assert!(!is_loopback_name("docker0"));
    }

    /// `install_connected_routes` returns 0 on a `DefaultRouter`
    /// when the platform interface enumeration is unavailable -
    /// the helper logs nothing and the daemon continues startup
    /// without connected routes installed (the
    /// `[[redistribute]] source = "connected"` pipe is a no-op on
    /// this platform). This test runs on every CI platform that
    /// supports `list_interfaces`; the helper returns at minimum
    /// zero (no IPv4/v6 addresses on a fresh CI runner) without
    /// panicking.
    #[test]
    fn install_connected_routes_does_not_panic_on_fresh_router() {
        let mut r = DefaultRouter::new();
        // The helper may install zero routes (CI runner with no
        // non-loopback interfaces) or some routes (developer
        // workstation); either way it must not panic and must
        // return the count it installed.
        let installed = install_connected_routes(&mut r);
        // Whatever it installed must be in the connected_routes
        // map (no Loc-RIB-only entries).
        assert_eq!(
            r.connected_routes().len(),
            installed,
            "install_connected_routes return value matches the connected_routes map size"
        );
    }
}

/// The `--help` banner is the first contract an operator reads; its
/// flag defaults must match what the daemon actually runs.
#[cfg(test)]
mod usage_banner_tests {
    use super::*;

    /// The one help entry every option lookup starts from.
    fn opt_entry(flag: &str) -> crate::usage::Entry {
        let doc = daemon_usage();
        let section = doc
            .sections
            .iter()
            .find(|s| s.heading == "OPTIONS")
            .expect("the banner carries an OPTIONS section");
        section
            .entries
            .iter()
            .find(|e| e.label == flag)
            .unwrap_or_else(|| panic!("no OPTIONS entry for {flag}"))
            .clone()
    }

    /// `--graceful-restart` defaults to 0 (off) in the resolved
    /// config, and the banner says so. The banner once claimed a
    /// 120 s default while a daemon started without the flag ran
    /// with graceful restart disabled - the operator-facing
    /// contract and the code disagreed.
    #[test]
    fn graceful_restart_banner_matches_the_effective_default() {
        assert_eq!(
            crate::daemon_config::DaemonConfig::with_defaults().gr_restart_time,
            0,
            "the effective default is 0 - graceful restart is off unless the flag or key sets it"
        );
        let entry = opt_entry("--graceful-restart SEC");
        assert!(
            entry.help.contains("RFC 4724 restart time to advertise"),
            "the banner names the flag and its RFC: {}",
            entry.help
        );
        assert!(
            entry.help.contains("(default 0; off until set)"),
            "the banner states the effective default: {}",
            entry.help
        );
        assert!(
            !entry.help.contains("(default 120"),
            "the banner must not claim the 120 s template value as the default"
        );
    }

    /// Every rendered OPTIONS line stays within the plain width and
    /// keeps its help aligned at one description column - the
    /// properties the hand-maintained banner lost as it grew.
    #[test]
    fn every_rendered_banner_line_stays_within_the_plain_width() {
        let rendered = daemon_usage().render(&crate::usage::RenderOptions::default());
        for line in rendered.lines() {
            assert!(line.chars().count() <= 80, "line over the width: {line:?}");
        }
    }

    /// The banner's USAGE synopsis names every subcommand the
    /// binary dispatches before argument parsing (`translate`,
    /// `yang`, `config`), so an operator who reads only the banner
    /// still meets all four doors.
    #[test]
    fn synopsis_names_every_pre_dispatch_subcommand() {
        let rendered = daemon_usage().render(&crate::usage::RenderOptions::default());
        for sub in [
            "translate <bird|frr> <config-file>",
            "config check <config-file>",
            "config to-dsl <old-daemon.toml>",
            "yang render <config-file>",
        ] {
            assert!(rendered.contains(sub), "synopsis misses {sub}");
        }
    }
}

/// The `[babel] import_kernel_routes` gate - pure logic, no I/O.
#[cfg(test)]
mod babel_import_gate_tests {
    use super::*;

    /// A daemon running the Babel engine imports the kernel's
    /// connected routes only when `[babel] import_kernel_routes` is
    /// set - default off, per the requirement that a Babel engine
    /// announce only what the config file originates plus what peers
    /// announce over the wire.
    #[test]
    fn babel_engine_import_is_opt_in() {
        let cfg = DaemonConfig::with_defaults();
        assert!(!cfg.babel_import_kernel_routes, "default is off");
        assert!(!import_connected_routes_enabled(&cfg, true));
        let mut cfg = cfg;
        cfg.babel_import_kernel_routes = true;
        assert!(import_connected_routes_enabled(&cfg, true));
    }

    /// Every other daemon keeps the BIRD parity (connected import
    /// on): standalone BGP (`babel_engine` false), OSPF, and the
    /// multi-protocol supervisor when "babel" is not in the set.
    #[test]
    fn non_babel_daemons_import_connected_by_default() {
        let cfg = DaemonConfig::with_defaults();
        assert!(import_connected_routes_enabled(&cfg, false));
        // Even with the key set, a non-Babel daemon keeps the gate open.
        let mut cfg = cfg;
        cfg.babel_import_kernel_routes = true;
        assert!(import_connected_routes_enabled(&cfg, false));
    }

    /// Multi-protocol: the supervisor passes "babel is in the set" -
    /// with it in the set the gate is off unless the opt-in key is
    /// set; without it the daemon behaves like a non-Babel one.
    #[test]
    fn multi_daemon_gate_follows_the_babel_engine_flag() {
        let mut cfg = DaemonConfig::with_defaults();
        assert!(!import_connected_routes_enabled(&cfg, true));
        assert!(import_connected_routes_enabled(&cfg, false));
        cfg.babel_import_kernel_routes = true;
        assert!(import_connected_routes_enabled(&cfg, true));
    }
}

/// Shared damping state for the daemon: the import-hook enabled flag
/// (so a SIGHUP-driven reload can flip damping off without
/// reinstalling the hook on the import chain), the decay-ticker stop
/// signal (so the reload can stop the decay thread when damping is
/// disabled) and the table handle (so a re-enable reuses the existing
/// FoM state instead of starting from zero).
///
/// The daemon installs one `DampingImportHook` (with the `enabled`
/// flag below) on the router's import chain at startup when
/// `[damping] enabled = true`. The hook stays installed for the
/// lifetime of the daemon; flipping `enabled` to `false` makes it
/// pass-through. The decay thread is spawned with `decay_stop` held
/// in this struct; setting `decay_stop` to `true` exits the loop at
/// the next iteration. The `table` is shared between the hook, the
/// decay thread and this controller so all three see the same FoM
/// state.
///
/// Stored under `Arc<Mutex<Option<DampingController>>>` so the
/// reload callback can atomically replace the controller with `None`
/// (damping disabled) or `Some(...)` (damping enabled). The lock is
/// held only for the field-swap; the daemon's I/O paths never take
/// it.
pub(crate) struct DampingController {
    /// Mirrors `DampingImportHook::enabled_handle` - flipping to
    /// `false` makes the installed hook pass-through on every
    /// import / withdraw while the flag stays low.
    pub(crate) enabled: Arc<AtomicBool>,
    /// Stop signal for the decay-ticker thread. Setting to `true`
    /// exits the loop at the next iteration (the thread checks
    /// before each `sleep` + `decay_all` cycle).
    pub(crate) decay_stop: Arc<AtomicBool>,
    /// Shared FoM table. The hook and the decay thread both hold a
    /// clone of this `Arc`; keeping it here lets a re-enable reuse
    /// the existing FoM state instead of starting from zero.
    pub(crate) table: Arc<Mutex<lr_damping::DampingTable>>,
    /// Routes the hook dropped while their prefix was suppressed -
    /// the RFC 2439 section 4.8.7 reuse step re-imports them once the FoM
    /// decays below the reuse threshold. Shared with the hook and
    /// the decay thread.
    pub(crate) held:
        Arc<Mutex<std::collections::BTreeMap<lr_core::addr::Prefix, Vec<lr_core::rib::Route>>>>,
}

/// Spawn the RFC 2439 section 4.2 decay ticker thread. The thread holds
/// clones of the FoM `table` and the `decay_stop` flag, sleeps
/// `decay_interval_s` seconds between ticks, and exits when the
/// stop flag is raised (or when the table mutex is poisoned - the
/// FoM state is then unknowable and further decay would be
/// meaningless). Re-exported to `reload_config` so a re-enable can
/// start a fresh ticker without duplicating the loop body.
///
/// Returns immediately; the thread runs until `decay_stop` is set
/// or the table mutex poisons.
fn spawn_damping_decay_thread(
    table: Arc<Mutex<lr_damping::DampingTable>>,
    held: Arc<Mutex<std::collections::BTreeMap<lr_core::addr::Prefix, Vec<lr_core::rib::Route>>>>,
    decay_stop: Arc<AtomicBool>,
    decay_interval_s: u64,
    router: Arc<RwLock<lr_router::DefaultRouter>>,
) {
    std::thread::Builder::new()
        .name("lr-damping-decay".into())
        .spawn(move || {
            // TIME BASE: the damping hook derives `now_s` from
            // `route.age_ms` - the router's monotonic
            // milliseconds-since-daemon-start (`start.elapsed()`),
            // NOT the UNIX epoch. The decay ticker must share
            // that base: with epoch seconds every tick would see
            // an astronomically large `elapsed` in
            // `decay_to_now`, zero the figure-of-merit and
            // instantly "reactivate" every suppressed prefix -
            // damping could never hold (caught live by
            // tests/interop/damping_frr.sh). The per-thread
            // start skew is milliseconds - noise against decay
            // intervals measured in seconds.
            let base = WallClock::now();
            // RFC 2439 section 4.2: decay once per `decay_interval_s`.
            // The first tick fires after one interval so we do
            // not decay a freshly-started table (which would be a
            // no-op anyway - the FoM is 0 everywhere).
            loop {
                // SIGHUP-driven disable sets this flag and the
                // thread exits at the next iteration; a re-enable
                // spawns a fresh ticker thread with a new
                // `decay_stop` (this thread's `Arc` is dropped when
                // it exits).
                if decay_stop.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(decay_interval_s));
                // Re-check after the sleep so a SIGHUP that
                // landed mid-sleep exits without one extra
                // `decay_all` (which would be harmless - the FoM
                // would decay once more - but it is wasted work
                // and a confusing log line).
                if decay_stop.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut table) = table.lock() else {
                    // Mutex poisoned - another thread panicked
                    // while holding the lock. The damping table
                    // is now in an unknown state; the safest thing
                    // is to stop decaying (suppressed prefixes
                    // will stay suppressed until the daemon is
                    // restarted).
                    break;
                };
                let now_s = base.elapsed().as_secs();
                let reactivated = table.decay_all(now_s);
                // Release the table lock BEFORE re-importing. The
                // guard from the `table.lock()` above is still live
                // here - `let reactivated = ...` borrows the guard
                // for the `decay_all` call but does not end its
                // lifetime - and `reimport_damped` re-enters the
                // import chain, whose `DampingImportHook::on_import`
                // takes the same `table` lock. Holding the guard
                // across that call self-deadlocks the decay thread
                // (a `Mutex` is not reentrant): the thread froze
                // holding the router write lock too, which stalled
                // the ticker thread and froze the whole daemon -
                // the prefix never re-activated and the route never
                // came back (caught live by tests/interop/
                // damping_frr.sh).
                drop(table);
                // RFC 2439 section 4.8.7: a suppressed route whose FoM fell
                // below the reuse threshold is used again. BGP peers
                // do not re-advertise stable routes, so the router
                // would never relearn the prefix on its own - the
                // hook held the newest announcement, and this is the
                // step that puts it back.
                for prefix in &reactivated {
                    let routes = held
                        .lock()
                        .map(|mut h| h.remove(prefix).unwrap_or_default())
                        .unwrap_or_default();
                    if !routes.is_empty() {
                        let n = router
                            .write()
                            .map(|mut r| r.reimport_damped(routes))
                            .unwrap_or(0);
                        log_info!(
                            Component::Policy,
                            "damping: prefix {} reactivated (FoM decayed below reuse \
                             threshold) - re-imported {} route(s)",
                            prefix,
                            n
                        );
                    } else {
                        log_info!(
                            Component::Policy,
                            "damping: prefix {} reactivated (FoM decayed below reuse threshold)",
                            prefix
                        );
                    }
                }
            }
        })
        .expect("spawn damping decay thread");
}

/// Write the Loc-RIB as an RFC 6396 TABLE_DUMP_V2 dump (one peer index
/// table + one RIB record per prefix). Peers come from the session
/// summaries (BGP-learned routes reference their session's peer); local,
/// OSPF and Babel routes reference the synthetic local peer 0, exactly
/// how BIRD's `protocol mrt` represents non-BGP sources. Returns the
/// number of RIB records written.
/// Available wherever the runtime API runs (Unix sockets on Unix,
/// named pipes on Windows) - the MRT dump is a pure filesystem
/// operation that does not depend on the transport.
///
/// Write the Loc-RIB as an RFC 6396 TABLE_DUMP_V2 dump.
///
/// `routes` and `summaries` are caller-provided snapshots so the file I/O
/// (which can block on a slow or hung filesystem) never runs while the
/// router lock is held.
pub(crate) fn write_mrt_rib_dump(
    routes: &[lr_core::rib::Route],
    summaries: &[lr_router::SessionSummary],
    router_id: lr_core::addr::RouterId,
    path: &str,
) -> Result<usize, String> {
    use lr_core::rib::Protocol;
    use lr_mrt::{MrtRibDump, PeerEntry, RibEntry, RibTable};

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let mut dump = MrtRibDump::new(router_id.as_u32(), "loc-rib");
    // Peer 0: the synthetic local source (BIRD convention: ::, AS 0).
    dump.add_peer(PeerEntry {
        bgp_id: 0,
        ip: lr_core::addr::IpAddr::V6([0; 16]),
        asn: lr_core::addr::Asn(0),
    });
    // One peer per BGP session that contributed at least one route.
    // The membership set is built in one pass over the table; the
    // per-summary `.any()` scan it replaces walked the whole table
    // once per session - O(sessions x routes) over a full Internet
    // table.
    let mut contributed: std::collections::HashSet<u64> = std::collections::HashSet::new();
    for r in routes {
        if r.protocol == Protocol::Bgp {
            contributed.insert(r.origin.peer);
        }
    }
    let mut session_peer: std::collections::BTreeMap<u64, u16> = std::collections::BTreeMap::new();
    for s in summaries {
        if s.kind != "bgp" {
            continue;
        }
        if !contributed.contains(&s.handle.0) {
            continue;
        }
        let index = dump.add_peer(PeerEntry {
            bgp_id: s.peer_bgp_id.map(|id| id.as_u32()).unwrap_or(0),
            // The session summary carries the peer's BGP identifier but
            // not its transport address; the ID in dotted-quad form is
            // the conventional stand-in.
            ip: lr_core::addr::IpAddr::V4(
                s.peer_bgp_id.map(|id| id.to_v4_bytes()).unwrap_or([0; 4]),
            ),
            asn: lr_core::addr::Asn(s.peer_as.0),
        });
        session_peer.insert(s.handle.0, index);
    }
    // Flatten into prefix-keyed entries, then split plain / add-path.
    let mut by_prefix: std::collections::BTreeMap<lr_core::addr::Prefix, Vec<RibEntry>> =
        std::collections::BTreeMap::new();
    for r in routes {
        let entry = RibEntry {
            peer_index: match (r.protocol, session_peer.get(&r.origin.peer)) {
                (Protocol::Bgp, Some(idx)) => *idx,
                _ => 0,
            },
            originated_time: now,
            path_id: r.path_id,
            attributes: lr_mrt::encode_attributes(&r.attributes),
        };
        by_prefix.entry(r.key.prefix).or_default().push(entry);
    }
    let mut records = 0usize;
    for (prefix, entries) in by_prefix {
        for add_path in [false, true] {
            let entries: Vec<RibEntry> = entries
                .iter()
                .filter(|e| (e.path_id != 0) == add_path)
                .cloned()
                .collect();
            if entries.is_empty() {
                continue;
            }
            dump.add_table(RibTable {
                sequence: records as u32,
                prefix,
                add_path,
                entries,
            });
            records += 1;
        }
    }
    let bytes = dump.encode(now).map_err(|e| format!("mrt encode: {}", e))?;
    std::fs::write(path, bytes).map_err(|e| format!("mrt write {path}: {e}"))?;
    Ok(records)
}

/// Parse a labelled-network entry of the form `"<prefix> <labels>"` where
/// `labels` is a comma-separated list of 20-bit values. Used by both
/// `--labeled-network` and the `labeled_networks` config key.
fn parse_labeled_network(spec: &str) -> Result<(Prefix, lr_mpls::LabelStack), String> {
    let mut parts = spec.split_whitespace();
    let prefix_str = parts
        .next()
        .ok_or_else(|| "expected '<prefix> <label>[,<label>...]': missing prefix".to_string())?;
    let labels_str = parts
        .next()
        .ok_or_else(|| "expected '<prefix> <label>[,<label>...]': missing labels".to_string())?;
    let prefix = Prefix::from_str(prefix_str).map_err(|e| format!("invalid prefix: {}", e))?;
    let mut labels = Vec::new();
    for tok in labels_str.split(',') {
        let v: u32 = tok
            .trim()
            .parse()
            .map_err(|_| format!("invalid label value '{}'", tok))?;
        if !lr_mpls::Label::is_valid_value(v) {
            return Err(format!("label value {} exceeds the 20-bit range", v));
        }
        labels.push(lr_mpls::Label::new(v));
    }
    if labels.is_empty() {
        return Err("at least one label is required".to_string());
    }
    Ok((prefix, lr_mpls::LabelStack::from_vec(labels)))
}

/// Pick the NLRI family for a `--network` prefix based on its address
/// family. IPv4 prefixes -> IPv4 unicast (the historical default); IPv6
/// prefixes -> IPv6 unicast (requires `--mp-family ipv6-unicast` on the
/// session, otherwise the peer will reject the UPDATE).
fn originate_family_for(p: Prefix) -> (Prefix, NlriFamily) {
    let family = match p.addr {
        IpAddr::V4(_) => NlriFamily::IPV4_UNICAST,
        IpAddr::V6(_) => NlriFamily::IPV6_UNICAST,
    };
    (p, family)
}

/// The next-hop a locally originated route should carry: the family-
/// matching local source address. Keeps the Loc-RIB route
/// self-describing (the `routes` API and MRT dumps show it), lets
/// kernel FIB installs work, and gives iBGP egress a NEXT_HOP to
/// preserve - an UPDATE without the attribute is discarded by the
/// peer (RFC 4271 section 6.3).
fn originate_next_hop(cfg: &DaemonConfig, family: NlriFamily) -> Option<IpAddr> {
    match family {
        NlriFamily::IPV4_UNICAST => {
            cfg.local_address
                .as_deref()
                .and_then(|a| match IpAddr::from_str(a) {
                    Ok(IpAddr::V4(_)) => Some(IpAddr::from_str(a).unwrap()),
                    _ => None,
                })
        }
        NlriFamily::IPV6_UNICAST => cfg
            .local_address_v6
            .as_deref()
            .or(cfg.local_address.as_deref())
            .and_then(|a| match IpAddr::from_str(a) {
                Ok(IpAddr::V6(_)) => Some(IpAddr::from_str(a).unwrap()),
                _ => None,
            }),
        _ => None,
    }
}

/// Shared daemon state threaded through the I/O loops.
struct Runtime {
    router: Arc<RwLock<DefaultRouter>>,
    running: Arc<AtomicBool>,
    /// The daemon's router-event bus (issue #101 - the event-bus
    /// wiring). The ticker publishes every event it drains from
    /// `poll_events`; subscribers (the kernel-mirror thread, a
    /// metrics scraper's bus counters) consume without taking the
    /// `Arc<RwLock<DefaultRouter>>` read. Clone-cheap (an `Arc`
    /// inside).
    event_bus: lr_router::event_bus::EventBus,
    /// The kernel-mirror thread [`spawn_ticker`] spawned - the bus
    /// subscriber that owns the Loc-RIB -> kernel FIB path. `None`
    /// until a ticker exists (the BMP collector mode runs without
    /// one) and never re-set (one mirror per daemon). The exit path
    /// closes the bus and joins the mirror through
    /// [`Runtime::shutdown_event_bus`].
    kernel_mirror: std::sync::OnceLock<Arc<KernelMirrorThread>>,
    /// Re-apply the configuration file (SIGHUP / API `reload`).
    reload: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Serializes reload executions (issue #101). Both reload paths -
    /// SIGHUP on the main loop and the runtime API's `reload` command
    /// on a per-connection thread - call the same [`Self::reload`]
    /// closure, and a reload plans against a snapshot of the live
    /// state (the peer registry) before applying that plan to the
    /// live state itself: two overlapping reloads would apply one
    /// reload's plan to a registry the other had already reordered.
    /// [`Self::run_reload`] holds this gate for the whole execution.
    reload_gate: Arc<Mutex<()>>,
    /// Single-flight flag for the off-thread SIGHUP reload (see
    /// [`dispatch_pending_signals`]): the first SIGHUP swaps it on
    /// and owns the helper thread; a SIGHUP arriving while a reload
    /// still runs is coalesced into it instead of queueing a second
    /// thread behind the gate. The API `reload` command's synchronous
    /// execution does not set it - it serializes on
    /// [`Self::reload_gate`] with whatever the helper holds.
    reload_in_flight: Arc<AtomicBool>,
    /// Protocol-specific extra `status` lines for the runtime API
    /// (e.g. LDP counters). Empty for the BGP/Babel/OSPF/BMP modes.
    status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Daemon-wide graceful drain controller. Constructed
    /// by the daemon startup path whenever the `[shutdown]` block is
    /// configured (or `--shutdown-mode` is on the CLI). `None` for
    /// the historical immediate-shutdown posture so the API refuses
    /// `shutdown drain` with a clear "not configured" diagnostic
    /// instead of silently accepting it.
    shutdown: Option<Arc<shutdown::ShutdownController>>,
    /// Optional ROA store length reader.
    /// `None` when the daemon is not running BGP ROA validation
    /// (e.g. OSPF-only, Babel-only, or a BGP daemon with
    /// `roa_validate = false` and no static `[[roa]]` table). When
    /// present the metrics endpoint emits `lr_roa_entries`; when
    /// absent the metric is omitted (rather than emitting a
    /// misleading zero).
    roa_len: Option<Arc<dyn Fn() -> usize + Send + Sync>>,
    /// Live ROA store (issue #52 follow-up - `lrctl roa list` /
    /// runtime API `show roa`). The BGP daemon populates this with
    /// the same `Arc<RoaStore>` the RTR client thread and the import
    /// filters share; `None` for daemon modes without one. Kept
    /// separately from `roa_len` (which is a closure over the store)
    /// because the renderer needs to enumerate the entries, not just
    /// count them.
    roa_store: Option<Arc<lr_bgp::RoaStore>>,
    /// Peer-health table.
    /// `Some` when the daemon installed a `PeerHealthImportHook`
    /// (i.e. `[bgp.peer_health]` rollout != `off`); the Arc is shared
    /// with the hook and the ticker thread. `None` when peer-health
    /// is off so the renderer reports `rollout=off sessions=0`.
    peer_health_table: Option<Arc<Mutex<lr_peer_health::PeerHealthTable>>>,
    /// Filter-eval latency histograms, shared
    /// between the import/export filter hooks (which record into
    /// them per route) and the metrics endpoint (which renders
    /// them per scrape). `None` for daemon modes without filter
    /// hooks, or when no metrics endpoint is configured. Wrapped in
    /// a `Mutex` because the embedded BGP engine (multi-protocol
    /// supervisor) populates the *supervisor's* registry after its
    /// hooks are built, before the supervisor spawns metrics - a
    /// single write at start-up, a single read per scrape.
    filter_metrics: Mutex<Option<Arc<metrics::FilterMetricsRegistry>>>,
    /// Session handle -> configured peer label, the `peer` label of
    /// `lr_bgp_updates_total`. Filled once by the BGP engine
    /// (standalone or embedded) after its sessions exist; other
    /// engines leave it empty (they emit no BGP series).
    session_idents: crate::show::SessionIdents,
    /// Protocol snapshots published by the OSPF and Babel engines for
    /// the BIRD-style `show ospf` / `show babel` / `show protocols`
    /// commands. The engines hold the same `Arc`; the runtime API
    /// reads it per command. Empty for daemon modes without those
    /// protocols (the renderer then reports "not running").
    protocol_views: Arc<proto_views::ProtoViews>,
    /// Engine-level configuration reload closures (issue #101). The
    /// multi-protocol supervisor's daemon-wide reload calls each
    /// registered closure with the freshly loaded, finalized
    /// configuration; an engine whose validation fails aborts the
    /// whole reload (nothing is applied - atomic replacement). The
    /// BGP engine registers its peer-set reload (peer
    /// add/remove/replace, policy swap, listener replacement) here.
    engine_reloads: Arc<Mutex<Vec<EngineReloadFn>>>,
    /// The live speaker identity `(local_as, router_id)`. Every
    /// daemon mode initializes it from its config; the BGP engine's
    /// reload updates it when the operator changes `local_as` /
    /// `router_id`, and the runtime API / metrics endpoints read it
    /// per connection / per scrape so `lrctl status` and the
    /// `lr_info` labels never serve a pre-reload identity.
    speaker_identity: RwLock<(u32, String)>,
}

/// One engine's configuration-reload entry point: validate the fresh
/// configuration against the engine's live state, then apply it. An
/// `Err` aborts the whole reload before anything is applied.
pub(crate) type EngineReloadFn =
    Arc<dyn Fn(&DaemonConfig) -> Result<Vec<String>, String> + Send + Sync>;

/// Act on every pending signal. SIGTERM/SIGINT trigger a graceful stop
/// (sessions are closed with a NOTIFICATION before the FIN); SIGHUP
/// reloads the configuration file. Safe to call from any thread -
/// exactly one caller wins the atomic take.
///
/// In multi-protocol mode this is a no-op on every thread except the
/// supervisor: [`signal::set_supervised`] marks the supervisor as the
/// sole consumer, so engine threads (connectors, session pumps, main
/// loops) cannot steal the shutdown signal from it.
fn dispatch_signals(rt: &Runtime) {
    if signal::supervised() {
        return;
    }
    dispatch_pending_signals(rt);
}

impl Runtime {
    /// The live speaker identity - see the field doc. Read per
    /// connection by the API, per scrape by metrics.
    pub(crate) fn speaker_identity(&self) -> (u32, String) {
        self.speaker_identity.read().unwrap().clone()
    }

    /// Run one reload through [`Self::reload`], serialized against
    /// every concurrent reload by [`Self::reload_gate`]. A poisoned
    /// gate - a reload that panicked midway - still admits the next
    /// reload: reloading is an operator's recovery action, and one
    /// panicked reload must not retire the daemon's ability to
    /// reconfigure itself.
    pub(crate) fn run_reload(&self) -> Vec<String> {
        let _guard = self
            .reload_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (self.reload)()
    }

    /// The event-bus shutdown handshake:
    /// close the bus (no further publish is accepted; subscribers
    /// drain their queues then observe `Disconnected`) and wait for
    /// the kernel-mirror thread to apply everything it was ever
    /// accepted. A daemon mode's exit path calls this as its LAST
    /// router-touching action - after its final publish and after
    /// joining its ticker - so the shutdown withdrawals reach the
    /// kernel before the process exits. Idempotent.
    pub(crate) fn shutdown_event_bus(&self) {
        match self.kernel_mirror.get() {
            Some(mirror) => mirror.close_and_join(),
            None => self.event_bus.close(),
        }
    }
}

/// Consume and act on pending signals unconditionally - the
/// multi-protocol supervisor's dispatch (engines go through the
/// [`dispatch_signals`] guard above).
fn dispatch_pending_signals(rt: &Runtime) {
    while let Some(sig) = signal::take_pending() {
        match sig {
            signal::SIGTERM | signal::SIGINT => {
                log_info!(Component::Daemon, "signal {} received - shutting down", sig);
                rt.running.store(false, Ordering::Relaxed);
            }
            signal::SIGHUP => {
                log_info!(
                    Component::Daemon,
                    "SIGHUP received - reloading configuration"
                );
                run_reload_off_thread(rt);
            }
            _ => {}
        }
    }
}

/// Run the SIGHUP reload on a short-lived `lr-reload` thread, not on
/// the dispatching thread.
///
/// The dispatch sites are the protocol engine loops (the OSPF/OSPFv3
/// pump, the Babel loop, the LDP loop), the BGP connector and
/// main-wait threads, the BMP accept loop and the multi-protocol
/// supervisor - and the reload begins with a blocking configuration
/// file read. A stalled read (an unresponsive NFS mount, a network
/// file system) parked the whole engine on those threads: Hellos
/// stopped, adjacencies died, a pending SIGTERM waited out the read.
/// The closure itself is safe to run off the engine thread by design
/// -- the runtime API's `reload` command already runs it on a
/// per-connection thread; the engines hand their apply-side plans to
/// their loops through coordinators and queues.
///
/// The helper holds [`Runtime::reload_gate`] for the whole execution,
/// so it serializes with the API `reload` command. A SIGHUP arriving
/// while a reload still runs is coalesced into it - the running
/// reload reads the file when it reads it, and a second thread queued
/// behind the gate would add nothing but a stale reread. A thread that
/// cannot be spawned (RLIMIT_NPROC, memory pressure) degrades to the
/// inline reload the daemon always ran, logged so the degradation is
/// observable. A shutdown that races the helper does not wait for it:
/// the daemon exits and the thread dies with the process, mid-reload
/// state being no worse than the mid-reload teardown the exit already
/// performs - the file read may still be hung, and shutdown must not
/// hang with it.
///
/// A panic inside the reload closure dies with the thread; the
/// single-flight flag retires through [`ReloadInFlightGuard`]'s `Drop`
/// as the panic unwinds, so the next SIGHUP starts a fresh reload
/// instead of coalescing into a flag no thread will ever clear.
struct ReloadInFlightGuard<'a>(&'a Arc<AtomicBool>);

impl Drop for ReloadInFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn run_reload_off_thread(rt: &Runtime) {
    if rt.reload_in_flight.swap(true, Ordering::AcqRel) {
        log_info!(
            Component::Daemon,
            "a reload is already running - SIGHUP coalesced into it"
        );
        return;
    }
    let reload = Arc::clone(&rt.reload);
    let gate = Arc::clone(&rt.reload_gate);
    let in_flight = Arc::clone(&rt.reload_in_flight);
    let spawned = thread::Builder::new()
        .name("lr-reload".to_string())
        .spawn(move || {
            // The flag retires through Drop, not through the happy
            // path's tail: a panic inside the reload closure unwinds
            // through this guard too, so SIGHUP stays usable after
            // the failure instead of reporting "a reload is already
            // running" forever.
            let _in_flight = ReloadInFlightGuard(&in_flight);
            let _guard = gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for line in reload() {
                log_info!(Component::Daemon, "{}", line);
            }
        });
    if spawned.is_err() {
        rt.reload_in_flight.store(false, Ordering::Release);
        log_warn!(
            Component::Daemon,
            "reload thread could not be spawned - running the reload inline"
        );
        for line in rt.run_reload() {
            log_info!(Component::Daemon, "{}", line);
        }
    }
}

/// [`sleep_interruptible`] plus the per-peer reload stop flag: a
/// connector whose peer was removed or replaced by a configuration
/// reload exits within one 100 ms slice instead of sleeping out its
/// backoff window.
fn sleep_interruptible_peer(rt: &Runtime, stop: &AtomicBool, total: Duration) {
    let mut remaining = total;
    while !remaining.is_zero()
        && rt.running.load(Ordering::Relaxed)
        && !stop.load(Ordering::Relaxed)
    {
        let chunk = remaining.min(Duration::from_millis(100));
        thread::sleep(chunk);
        remaining -= chunk;
        dispatch_signals(rt);
    }
}

/// Drop privileges when `--user` is configured; a no-op otherwise.
/// A failed drop is fatal - never continue as root by accident.
fn do_privdrop(cfg: &DaemonConfig) -> Result<(), String> {
    if let Some(user) = &cfg.user {
        privdrop::drop_privileges(user, cfg.group.as_deref())?;
        log_warn!(
            Component::Daemon,
            "privileges dropped ({})",
            privdrop::identity()
        );
    }
    Ok(())
}

/// Start the runtime API socket when `--api-socket` is configured.
/// Creation failure is fatal: the operator asked for a management plane;
/// running without it silently is not an option.
fn spawn_api(cfg: &DaemonConfig, rt: &Arc<Runtime>) -> Result<(), String> {
    let Some(path) = &cfg.api_socket else {
        return Ok(());
    };
    let ctx = api::ApiContext {
        info: api::DaemonInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            local_as: cfg.local_as,
            peer_as: cfg.peer_as,
            router_id: cfg.router_id.clone(),
            config_path: cfg.config_path.clone(),
            config_dialect: cfg.config_dialect.clone(),
        },
        // The live identity overlay: a speaker-identity reload updates
        // the runtime's snapshot, and every connection re-reads it so
        // `status` never serves the pre-reload `local-as` line.
        identity: Some(Arc::new({
            let rt = Arc::clone(rt);
            move || rt.speaker_identity()
        })),
        router: Arc::clone(&rt.router),
        // The shared Loc-RIB handle (issue #101 - the multi-threaded
        // RIB read path): the RIB-dumping commands (`routes`, `mrt`,
        // `show routes count`) read through the per-family shard
        // locks instead of the router's `RwLock`, so an API client
        // dumping routes never waits behind the writer's tick.
        rib: rt.router.read().unwrap().rib_handle(),
        running: Arc::clone(&rt.running),
        reload: Box::new({
            let rt = Arc::clone(rt);
            move || rt.run_reload()
        }),
        status_lines: Box::new({
            let rt = Arc::clone(rt);
            move || (rt.status_lines)()
        }),
        shutdown: rt.shutdown.clone(),
        roa_store: rt.roa_store.clone(),
        peer_health_table: rt.peer_health_table.clone(),
        session_idents: Arc::clone(&rt.session_idents),
        protocol_views: Arc::clone(&rt.protocol_views),
    };
    api::spawn(path, ctx)
        .map(|p| log_info!(Component::Api, "runtime API on {}", p))
        .map_err(|e| format!("runtime API: {e}"))
}

/// Build a [`shutdown::ShutdownController`] from the operator's
/// `[shutdown]` configuration and install the
/// [`DrainModeImportHook`] on the router's import chain. Returns
/// `None` when the daemon is in immediate-shutdown mode (the default)
/// so the API's `shutdown drain` honestly reports "drain not
/// configured" instead of pretending to drain.
///
/// The hook is installed at the *front* of the import chain so a
/// draining daemon drops every inbound UPDATE before any other hook
/// or the safety net sees it - fail-closed at the front, exactly
/// like the issue's "stop accepting new routes" step.
///
/// [`DrainModeImportHook`]: lr_policy::DrainModeImportHook
fn build_shutdown(
    cfg: &DaemonConfig,
    router: &Arc<RwLock<DefaultRouter>>,
) -> Option<Arc<shutdown::ShutdownController>> {
    if cfg.shutdown_mode != "drain" {
        return None;
    }
    let ctrl = Arc::new(shutdown::ShutdownController::new(
        cfg.shutdown_drain_rate_per_sec,
        Duration::from_secs(cfg.shutdown_drain_max_wait_secs as u64),
    ));
    {
        let mut w = router.write().unwrap();
        // Prepend so the gate wins over every later hook (safety net,
        // RFC 8326 receive, damping, user filters). `Vec::insert(0, _)`
        // is O(n) on the existing import hook list, but the list is
        // tiny (one entry per hook kind) and this runs once at
        // startup - the cost is irrelevant.
        w.hooks_mut().import.insert(
            0,
            Box::new(lr_policy::DrainModeImportHook::new(ctrl.drain_gate())),
        );
    }
    log_info!(
        Component::Daemon,
        "graceful drain configured (rate={}/s, max_wait={}s); \
         use `lrctl shutdown drain` to trigger",
        cfg.shutdown_drain_rate_per_sec,
        cfg.shutdown_drain_max_wait_secs
    );
    Some(ctrl)
}

/// Start the Prometheus `/metrics` HTTP endpoint when
/// `--metrics-addr` is configured. Creation
/// failure is fatal - the operator asked for a metrics endpoint;
/// running without it silently is not an option (same stance as
/// [`spawn_api`]).
fn spawn_metrics(cfg: &DaemonConfig, rt: &Arc<Runtime>) -> Result<(), String> {
    let Some(addr) = &cfg.metrics_addr else {
        return Ok(());
    };
    let ctx = metrics::MetricsContext {
        info: metrics::MetricsInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            local_as: cfg.local_as,
            router_id: cfg.router_id.clone(),
            config_path: cfg
                .config_path
                .clone()
                .unwrap_or_else(|| "(none)".to_string()),
            peer_as: cfg.peer_as,
            config_dialect: cfg.config_dialect.clone().unwrap_or_default(),
        },
        router: Arc::clone(&rt.router),
        // The shared Loc-RIB handle and the event bus:
        // `lr_rib_entries` / `lr_rib_by_protocol` read through the
        // per-family shard locks; the bus counters
        // (`lr_event_bus_published_total` / `lr_event_bus_dropped_total`)
        // read the publisher's lifetime totals.
        rib: rt.router.read().unwrap().rib_handle(),
        event_bus: rt.event_bus.clone(),
        running: Arc::clone(&rt.running),
        roa_len: rt.roa_len.as_ref().map(|f| {
            let f = Arc::clone(f);
            Box::new(move || f()) as Box<dyn Fn() -> usize + Send + Sync>
        }),
        filter_metrics: rt.filter_metrics.lock().unwrap().clone(),
        session_label: Box::new({
            let idents = Arc::clone(&rt.session_idents);
            move |h| {
                idents
                    .lock()
                    .unwrap()
                    .get(&h)
                    .map(|i| i.metrics_label(h))
                    .unwrap_or_else(|| "?".to_string())
            }
        }),
        // The live identity overlay: a speaker-identity reload updates
        // the runtime's snapshot, and every scrape re-reads it so the
        // `lr_info` labels never serve the pre-reload identity.
        identity: Some(Box::new({
            let rt = Arc::clone(rt);
            move || rt.speaker_identity()
        })),
    };
    metrics::spawn(addr, ctx)
        .map(|a| log_info!(Component::Metrics, "metrics endpoint on http://{a}/metrics"))
        .map_err(|e| format!("metrics endpoint: {e}"))
}

/// Re-apply the configuration file: diff the `networks` list against the
/// currently originated set and apply add/remove. Peer, policy, BFD and
/// listener changes are applied per unit by the engine reloads; a
/// speaker-identity change (`local_as` / `router_id`) is applied as one
/// daemon-wide unit (every session restarted with the fresh identity).
/// A parse or I/O error keeps the current configuration running (reload
/// must never crash or half-apply).
#[allow(clippy::too_many_arguments)]
/// The daemon-level origination state a reload diffs against: the
/// originated `networks` list, the per-network route-map bindings
/// (`[[bgp.network_route_map]]`) and a digest of the policy sections
/// that feed route-map evaluation. Updated at the end of every
/// successful reload.
pub(crate) struct NetworkReloadState {
    pub networks: Vec<String>,
    pub network_route_maps: Vec<daemon_config::NetworkRouteMapSpec>,
    pub policy_digest: u64,
}

/// A stable-ish digest of the policy-carrying config sections - the
/// re-origination trigger for networks whose route-map content (not
/// binding) changed. A hash collision re-origination is harmless (the
/// fresh route-map is identical); a missed change is not, hence the
/// digest covers every section route-map evaluation reads.
pub(crate) fn policy_config_digest(cfg: &DaemonConfig) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    // The specs are Debug (all derive it); the rendered form feeds the
    // digest so no Hash derives are needed on config types.
    format!("{:?}", cfg.route_maps).hash(&mut hasher);
    format!("{:?}", cfg.prefix_lists).hash(&mut hasher);
    format!("{:?}", cfg.as_path_lists).hash(&mut hasher);
    format!("{:?}", cfg.community_lists).hash(&mut hasher);
    format!("{:?}", cfg.filters).hash(&mut hasher);
    format!("{:?}", cfg.filter_functions).hash(&mut hasher);
    hasher.finish()
}

pub(crate) fn network_reload_state(cfg: &DaemonConfig) -> NetworkReloadState {
    NetworkReloadState {
        networks: cfg.networks.clone(),
        network_route_maps: cfg.network_route_maps.clone(),
        policy_digest: policy_config_digest(cfg),
    }
}

/// Re-open the live log destination only, leaving the installed
/// [`daemon_logger::LogConfig`] untouched. Used where a reload cannot
/// parse or apply the fresh config (no config file, parse/finalize
/// failure, or the BMP collector's unsupported full reload): the
/// standard `logrotate` postrotate SIGHUP still drops the old fd and
/// re-opens the file the daemon is running with. The `prefix` is the
/// daemon's report prefix (`reload`, `ospf`, `ospf3`, `ldp`, `bmp`).
pub(crate) fn reopen_logging(prefix: &str) -> Vec<String> {
    match daemon_logger::reopen_log_file() {
        Ok(()) => vec![format!("{prefix}: log file re-opened (SIGHUP)")],
        Err(e) => vec![format!("{prefix}: log file reopen failed: {e}")],
    }
}

/// Replay the fresh `[logging]` block on a SIGHUP reload. When the
/// fresh block names a file, `init_logger` installs the whole fresh
/// config (level, format, colour, targets and destination path) and
/// re-opens the file. When it names no file, fall back to
/// `reopen_log_file` so a startup `--log-file` destination is
/// re-opened instead of being dropped. A rejected block or a failed
/// re-open keeps the current file descriptor alive and reports the
/// failure line; the rest of the reload proceeds.
pub(crate) fn replay_logging(prefix: &str, fresh: &DaemonConfig) -> Vec<String> {
    match fresh.logging.finalise() {
        Ok(log_cfg) if log_cfg.file.is_some() => {
            if let Err(e) = daemon_logger::init_logger(log_cfg) {
                vec![format!(
                    "{prefix}: log destination rejected ({e}) - keeping current file"
                )]
            } else {
                vec![format!("{prefix}: log destination re-opened (SIGHUP)")]
            }
        }
        Ok(_) => match daemon_logger::reopen_log_file() {
            Ok(()) => vec![format!("{prefix}: log destination re-opened (SIGHUP)")],
            Err(e) => vec![format!(
                "{prefix}: log destination reopen failed ({e}) - keeping current file"
            )],
        },
        Err(e) => vec![format!(
            "{prefix}: log destination rejected ({e}) - keeping current file"
        )],
    }
}

#[allow(clippy::too_many_arguments)]
fn reload_config(
    path: Option<&str>,
    dialect: Option<&str>,
    identity: &daemon_config::ReloadIdentity,
    router: &Arc<RwLock<DefaultRouter>>,
    network_state: &Arc<Mutex<NetworkReloadState>>,
    roa_store: Option<&Arc<lr_bgp::RoaStore>>,
    rpki: Option<&daemon_rpki::RpkiHandle>,
    // Advanced ROA loading: the registry holds the
    // inline `[[roa]]` tables and the per-source entry sets. The
    // reload path re-applies the inline layer via the registry
    // (NOT `roa_store.replace_static` directly - that would
    // clobber the loader threads' contributions) and re-points /
    // shuts down loader threads based on the fresh `[[bgp.roa_source]]`
    // list. `None` for the Babel daemon and the BMP collector.
    roa_layer_registry: Option<&Arc<Mutex<daemon_roa_loader::RoaLayerRegistry>>>,
    roa_loader_handles: &[daemon_roa_loader::RoaLoaderHandle],
    // `Some` for the standalone BGP daemon: the reload re-syncs the
    // live damping toggle to the freshly-reloaded `[damping]` block
    // (on<->off transitions, decay-interval re-spawn). `None` for the
    // standalone Babel daemon (damping is a BGP-only construct - no
    // hook is installed) and for the multi-protocol supervisor (the
    // BGP engine owns the `DampingController`; its registered reload
    // closure applies the same re-sync itself, so the supervisor's
    // daemon-level path must stay out of it).
    damping_state: Option<&Arc<Mutex<Option<DampingController>>>>,
    // The peer-health surface for this daemon: the standalone BGP
    // daemon passes its live table (or `None` when startup installed
    // none), the Babel daemon `None` (`[bgp.peer_health]` is a
    // BGP-only construct), and a multi-protocol supervisor with a BGP
    // engine passes [`PeerHealthReload::EngineOwned`] - the engine's
    // own reload closure re-syncs its table.
    peer_health: PeerHealthReload<'_>,
    // Engine-level reload closures (issue #101): each receives the
    // freshly loaded, finalized configuration, validates it against
    // its live state and applies it (the BGP engine's peer-set
    // reload: peer add/remove/replace, policy swap, BFD membership,
    // listener replacement). An `Err` from any engine aborts the
    // whole reload before the daemon-level sections run - atomic
    // replacement. Empty for daemon modes without an engine reload
    // (Babel, BMP, OSPF, LDP binds reload through their own paths).
    engine_reloads: &[EngineReloadFn],
) -> Vec<String> {
    let Some(path) = path else {
        return vec!["reload: no config file in use; nothing to reload".into()];
    };
    // The base carries the field defaults that differ from
    // `Default::default()` (hold time 90, BFD timers 100/100/3, ...) -
    // the same base the startup path uses, so a file that leaves a
    // key unset reloads to the startup semantics rather than zeros.
    let mut fresh = DaemonConfig::with_defaults();
    // The running speaker identity rides the fresh parse (the file
    // still overrides every field it carries) - without the seed a
    // flag-started daemon would parse its own file as a
    // default-identity config and `finalize` would refuse the reload
    // for a field the file never mentions.
    identity.seed(&mut fresh);
    // The reload goes through the same dialect path as startup: a
    // config loaded from a BIRD/FRR file re-parses as BIRD/FRR, so a
    // compat-mode daemon does not break on SIGHUP. The name here is
    // the effective dialect `load_config_file` stamped at startup, so
    // resolve it through `Dialect::from_flag` - the same parser the
    // `--config-dialect` flag uses. (A hand-rolled match stood here
    // and was exactly how the match drifted from the frontend work:
    // the native `.lr` dialect landed in Phase 2 but reload kept
    // reporting "unknown config dialect 'lr'".) `load_config_file` is
    // the shared entry point - startup, reload
    // and `config check` cannot drift apart. No dialect argument means
    // detection, exactly like a startup without `--config-dialect`
    // (the pre-removal code forced TOML here, which made every
    // SIGHUP of a `.lr` config fail once the dialect stopped
    // loading).
    let forced = match dialect {
        Some(name) => match crate::compat::Dialect::from_flag(name) {
            Ok(d) => Some(d),
            Err(e) => {
                return vec![format!("reload: {e} (keeping current config)")];
            }
        },
        None => None,
    };
    if let Err(e) =
        daemon_config::load_config_file(path, forced, &mut fresh, crate::compat::TomlLoad::Reject)
    {
        return vec![format!("reload: {} (keeping current config)", e)];
    }
    // Finalize exactly like startup: the reload path
    // consumes the RPKI section, whose intervals and cache address are
    // only validated in `finalize` - without this, a SIGHUP'd config
    // with `retry_interval = 0` would reach the RTR thread and turn
    // its backoff into a busy reconnect loop. A validation failure
    // keeps the current configuration running (never half-apply).
    if let Err(e) = fresh.finalize() {
        return vec![format!("reload: {} (keeping current config)", e)];
    }
    // Engine-level reloads run first and validate-before-apply: an
    // engine that cannot honour the fresh configuration aborts the
    // whole reload (nothing below runs - the daemon-level sections
    // keep the running state).
    let mut lines: Vec<String> = Vec::new();
    for engine in engine_reloads {
        match engine(&fresh) {
            Ok(engine_lines) => lines.extend(engine_lines),
            Err(e) => {
                let mut out = vec![format!("reload: {e} (keeping current config)")];
                out.extend(lines);
                return out;
            }
        }
    }
    lines.extend(
        fresh
            .warnings
            .iter()
            .map(|w| format!("reload: config warning: {}", w)),
    );
    // The MRT feed is a startup-only install: the daemon installs the
    // dump's routes once at boot and tracks no origin to withdraw them
    // with, so a changed pair cannot be applied live. The fresh parse
    // was seeded with the running pair, so this fires only when the
    // file itself spells a different value - the receipt the reload
    // contract owes every key it cannot apply, instead of a silent
    // no-op the operator cannot distinguish from an applied change.
    if fresh.mrt_feed != identity.mrt_feed || fresh.mrt_feed_cap != identity.mrt_feed_cap {
        let running = match &identity.mrt_feed {
            Some(path) => format!("{path} (cap {})", identity.mrt_feed_cap),
            None => "(none)".to_string(),
        };
        let requested = match &fresh.mrt_feed {
            Some(path) => format!("{path} (cap {})", fresh.mrt_feed_cap),
            None => "(none)".to_string(),
        };
        lines.push(format!(
            "reload: mrt-feed {running} -> {requested} is a startup-only install; \
             restart required to apply"
        ));
    }
    // The `[shutdown]` block: the drain controller, its rate and its
    // hard ceiling are fixed once at startup - the import gate the
    // drain installs holds the controller's `drain_gate`, so a swap
    // under a running daemon would leave the old gate guarding the
    // imports while a new controller accepted `shutdown drain`
    // commands. The receipt the reload contract owes every
    // startup-only key lands here; an unchanged block stays silent.
    // The standalone daemons without this shared path (OSPF, OSPFv3,
    // LDP) run the same comparison through
    // [`daemon_static_surface::ShutdownSurface`].
    {
        let base = daemon_static_surface::ShutdownSurface {
            mode: identity.shutdown_mode.clone(),
            drain_rate: identity.shutdown_drain_rate_per_sec,
            max_wait: identity.shutdown_drain_max_wait_secs,
        };
        lines.extend(base.moved_lines(&daemon_static_surface::ShutdownSurface::of(&fresh)));
    }
    // SIGHUP-driven log rotation and `[logging]` replay: the shared
    // helper re-finalises the fresh block, re-opens a named file (or
    // falls back to re-opening the live path when the block names no
    // file, preserving a startup `--log-file`), and keeps the current
    // file descriptor when the block or path is rejected.
    lines.extend(replay_logging("reload", &fresh));

    let (old, old_route_maps, old_digest) = {
        let state = network_state.lock().unwrap();
        (
            state.networks.clone(),
            state.network_route_maps.clone(),
            state.policy_digest,
        )
    };
    let new = fresh.networks.clone();
    // Per-network route-maps (`[[bgp.network_route_map]]`, FRR
    // `network PREFIX route-map NAME`): the route-map applies at
    // origination, so a reload re-originates every network whose
    // route-map binding or route-map content changed - the previous
    // behaviour left the stale attributes in the Loc-RIB until the
    // prefix was removed and re-added. The live policy state (already
    // swapped by the engine reload above) supplies the fresh
    // route-maps; the lookup here only needs the dispatch.
    let reload_hooks: Option<lr_policy::PolicyHooks> = if fresh.network_route_maps.is_empty() {
        None
    } else {
        // The fresh config already validated (finalize + the policy
        // probe in the engine reload), so this build cannot fail; a
        // failure is reported and the networks originate unfiltered.
        match daemon_policy::build_policy_set(&fresh) {
            Ok(set) => Some(set.hooks()),
            Err(e) => {
                lines.push(format!(
                    "reload: per-network route-map set build failed ({e}); \
                     reloading networks without route-maps"
                ));
                None
            }
        }
    };
    {
        let mut r = router.write().unwrap();
        for net in new.iter().filter(|n| !old.contains(n)) {
            match Prefix::from_str(net) {
                Ok(p) => {
                    let (p, family) = originate_family_for(p);
                    let nh = originate_next_hop(&fresh, family);
                    let route_map_name = fresh
                        .network_route_maps
                        .iter()
                        .find(|nr| nr.prefix.as_deref() == Some(net))
                        .and_then(|nr| nr.route_map.as_deref());
                    if let (Some(name), Some(hooks)) = (route_map_name, &reload_hooks) {
                        if let Some(rm) = hooks.route_map(name) {
                            match r.originate_family_with_route_map(
                                p,
                                family,
                                nh,
                                rm,
                                hooks as &dyn lr_policy::action::MatchResolver,
                            ) {
                                Some(_) => lines.push(format!(
                                    "reload: originating {} (route-map {})",
                                    p, name
                                )),
                                None => lines.push(format!(
                                    "reload: network {} suppressed by route-map {} (deny verdict)",
                                    p, name
                                )),
                            }
                        } else {
                            r.originate_family(p, family, nh);
                            lines.push(format!(
                                "reload: originating {} (route-map {} not found - originate unchanged)",
                                p, name
                            ));
                        }
                    } else {
                        r.originate_family(p, family, nh);
                        lines.push(format!("reload: originating {}", p));
                    }
                }
                Err(_) => lines.push(format!("reload: invalid network '{}' skipped", net)),
            }
        }
        // Networks present in both whose route-map binding or
        // route-map content changed: re-originate (unoriginate +
        // originate through the fresh route-map) so the Loc-RIB
        // carries the fresh attributes instead of the stale ones.
        let policy_changed = policy_config_digest(&fresh) != old_digest;
        for net in new.iter().filter(|n| old.contains(n)) {
            let binding = |nr_list: &[daemon_config::NetworkRouteMapSpec]| {
                nr_list
                    .iter()
                    .find(|nr| nr.prefix.as_deref() == Some(net))
                    .and_then(|nr| nr.route_map.clone())
            };
            let fresh_binding = binding(&fresh.network_route_maps);
            let old_binding = binding(&old_route_maps);
            let needs_reorigination =
                fresh_binding != old_binding || (policy_changed && fresh_binding.is_some());
            if !needs_reorigination {
                continue;
            }
            if let Ok(p) = Prefix::from_str(net) {
                let (p, family) = originate_family_for(p);
                let key = lr_core::rib::RouteKey::new(p, family);
                r.unoriginate(&key);
                let nh = originate_next_hop(&fresh, family);
                match (&fresh_binding, &reload_hooks) {
                    (Some(name), Some(hooks)) => {
                        if let Some(rm) = hooks.route_map(name) {
                            if r.originate_family_with_route_map(
                                p,
                                family,
                                nh,
                                rm,
                                hooks as &dyn lr_policy::action::MatchResolver,
                            )
                            .is_some()
                            {
                                lines.push(format!(
                                    "reload: re-originating {} (route-map {})",
                                    p, name
                                ));
                            } else {
                                lines.push(format!(
                                    "reload: network {} suppressed by route-map {} (deny verdict)",
                                    p, name
                                ));
                            }
                        }
                    }
                    _ => {
                        r.originate_family(p, family, nh);
                        lines.push(format!("reload: re-originating {}", p));
                    }
                }
            }
        }
        for net in old.iter().filter(|n| !new.contains(n)) {
            if let Ok(p) = Prefix::from_str(net) {
                let (p, family) = originate_family_for(p);
                let key = lr_core::rib::RouteKey::new(p, family);
                r.unoriginate(&key);
                lines.push(format!("reload: unoriginating {}", p));
            }
        }
    }
    *network_state.lock().unwrap() = network_reload_state(&fresh);
    if let Some(store) = roa_store {
        lines.extend(resync_roa_reload(
            &fresh,
            store,
            roa_layer_registry,
            roa_loader_handles,
            rpki,
        ));
    }
    lines.extend(apply_static_routes_reload(router, &fresh));
    if let Some(state) = damping_state {
        lines.extend(resync_damping_reload(state, &fresh, router));
    }

    match peer_health {
        PeerHealthReload::Table(table) => {
            lines.extend(resync_peer_health_reload(table, &fresh));
        }
        // An embedded BGP engine owns the table and re-syncs it
        // through its engine reload closure; nothing to do here.
        PeerHealthReload::EngineOwned => {}
    }

    if lines.is_empty() {
        lines.push("reload: no network changes".into());
    }
    // The per-daemon reload-surface note lives with the CALLER (each
    // daemon appends its own honest summary - the same function serves
    // the BGP daemon, the Babel daemon and the multi-protocol
    // supervisor, and their reload surfaces differ). The daemon-level
    // sections above report their own diffs; what the caller adds is
    // the engine-level posture.
    lines
}

/// Re-apply the `[[static.route]]` tables to the shared router (BIRD
/// `protocol static` reload, FRR `ip route` re-application): the
/// fresh config's tables are diffed against the router's
/// currently-installed static routes - added routes are installed,
/// removed routes are withdrawn, identical routes are left alone.
/// Per-route identity is the (prefix, family) key - a next-hop or
/// metric change replaces the entry wholesale.
///
/// One function serves every reload path that owns a router with a
/// static table: the shared [`reload_config`] (the BGP and Babel
/// daemons, the multi-protocol supervisor) and the standalone OSPF,
/// OSPFv3 and LDP daemons, whose own reload closures apply the same
/// diff so a `--protocol ospf` daemon's `[[static]]` table is not a
/// startup-only install the reload silently ignores.
pub(crate) fn apply_static_routes_reload(
    router: &Arc<RwLock<DefaultRouter>>,
    fresh: &daemon_config::DaemonConfig,
) -> Vec<String> {
    let mut lines = Vec::new();
    let mut r = router.write().unwrap();
    let mut installed: Vec<lr_core::rib::RouteKey> = r.static_routes().keys().cloned().collect();
    // Diff: build the fresh set, drop entries no longer present,
    // install entries that are new or changed.
    let mut fresh_keys: std::collections::BTreeSet<lr_core::rib::RouteKey> =
        std::collections::BTreeSet::new();
    for spec in &fresh.static_routes {
        let Some(text) = spec.prefix.as_deref() else {
            continue;
        };
        let Ok(prefix) = text.parse::<Prefix>() else {
            continue;
        };
        let family = match prefix.addr {
            IpAddr::V4(_) => NlriFamily::IPV4_UNICAST,
            IpAddr::V6(_) => NlriFamily::IPV6_UNICAST,
        };
        let key = lr_core::rib::RouteKey::new(prefix, family);
        let next_hop = spec
            .next_hop
            .as_deref()
            .and_then(|s| s.parse::<lr_core::addr::IpAddr>().ok());
        let metric = spec.metric.unwrap_or(0);
        // Compare against the currently-installed route: if the
        // next_hop, metric or tag changed, withdraw the old one
        // first so `install_static` replaces it cleanly.
        let needs_reinstall = match r.static_routes().get(&key) {
            None => true,
            Some(existing) => {
                existing.next_hop != next_hop
                    || existing.preference.metric != metric
                    || existing.tag != spec.tag
            }
        };
        if needs_reinstall {
            if r.static_routes().contains_key(&key) {
                r.uninstall_static(&key);
                lines.push(format!("reload: static {} withdrawn (replaced)", prefix));
            }
            r.install_static(prefix, family, next_hop, metric, spec.tag);
            lines.push(format!("reload: static {} installed", prefix));
        }
        fresh_keys.insert(key);
    }
    for key in installed.drain(..) {
        if !fresh_keys.contains(&key) {
            r.uninstall_static(&key);
            lines.push(format!("reload: static {} withdrawn", key.prefix));
        }
    }
    lines
}

/// Re-apply the ROA and RPKI surfaces to the freshly loaded
/// configuration, and return the reload report lines: the inline
/// `[[roa]]` tables, the `[[bgp.roa_source]]` loader threads and the
/// `[bgp.rpki]` RTR client. One function serves the standalone BGP
/// daemon's [`reload_config`] call and the embedded BGP engine's
/// reload closure (a multi-protocol supervisor), which own the same
/// handles.
///
/// * The inline `[[roa]]` tables replace the registry's inline layer
///   (NOT `roa_store.replace_static` directly - that would clobber
///   the loader threads' contributions). The registry recomputes the
///   union (inline + every loader source) and swaps the merged table
///   into the live store atomically. The RTR cache layer is
///   untouched (the cache does not stop talking because the operator
///   edited a local table). The validation hooks see the new table on
///   their next evaluation - no recompilation, no route churn.
pub(crate) fn resync_roa_reload(
    fresh: &DaemonConfig,
    store: &Arc<lr_bgp::RoaStore>,
    roa_layer_registry: Option<&Arc<Mutex<daemon_roa_loader::RoaLayerRegistry>>>,
    roa_loader_handles: &[daemon_roa_loader::RoaLoaderHandle],
    rpki: Option<&daemon_rpki::RpkiHandle>,
) -> Vec<String> {
    let mut lines = Vec::new();
    // The report gate is the merged table's before/after diff (a
    // steady-state reload over an unedited `[[roa]]` block stays
    // quiet, the same discipline the other sections' diffs keep) -
    // `store.len()` after the apply always equals the applied count,
    // so a length comparison can never detect "nothing changed".
    let before: std::collections::BTreeSet<lr_bgp::RoaEntry> =
        store.load().entries().iter().copied().collect();
    match daemon_policy::build_roa_table(fresh) {
        Ok(table) => {
            let new_count = table.len();
            let entries: Vec<lr_bgp::RoaEntry> = table.entries().to_vec();
            let applied_count = if let Some(reg) = roa_layer_registry {
                let mut reg = reg.lock().unwrap();
                reg.replace_inline(entries, store);
                reg.len()
            } else {
                // No registry (Babel daemon, BMP collector):
                // fall back to the direct store swap. The
                // inline `[[roa]]` tables are the only static
                // source in this mode (no loader threads).
                store.replace_static(entries);
                store.len()
            };
            let after: std::collections::BTreeSet<lr_bgp::RoaEntry> =
                store.load().entries().iter().copied().collect();
            if before != after {
                lines.push(format!(
                    "reload: roa table: {new_count} inline entries (merged total: {applied_count})"
                ));
            }
        }
        Err(e) => lines.push(format!(
            "reload: roa table rejected ({e}) - keeping current entries"
        )),
    }
    // Advanced ROA loader re-pointing: diff the fresh
    // `[[bgp.roa_source]]` list against the live loader threads.
    // * A source present in both (matched by path / URL) is
    //   re-pointed: any change in `format`, `interval` or
    //   `user_agent` is forwarded to the thread via `Repoint`.
    // * A source removed from the config is shut down (the
    //   thread tears down, its contribution is dropped from the
    //   registry).
    // * A new source is logged as future work - the daemon must
    //   be restarted to spawn its loader thread. (Spawning a
    //   thread mid-run is structurally hard: the reload closure
    //   owns the handles by `Arc::clone`, and a new handle would
    //   not be visible to the supervisor's `status_lines` closure
    //   without a wider refactor. The same limitation applies to
    //   the RTR client thread.)
    if !roa_loader_handles.is_empty() {
        for handle in roa_loader_handles {
            let live_key = handle.key().clone();
            let fresh_spec = fresh
                .roa_sources
                .iter()
                .find(|s| s.key() == Some(live_key.clone()));
            match fresh_spec {
                Some(spec) => {
                    // Same source - re-point with the fresh spec
                    // (the loader ignores unchanged fields and
                    // re-fetches / re-reads only when the spec
                    // actually changed).
                    let line = handle.repoint(spec.clone());
                    if !line.contains("reload requested") {
                        lines.push(format!("reload: {line}"));
                    }
                }
                None => {
                    // The source was removed from the fresh config.
                    let line = handle.shutdown();
                    lines.push(format!("reload: roa-source removed ({line})"));
                }
            }
        }
        // New sources added in the fresh config: report them as
        // requiring a restart (same posture as a re-added
        // `[bgp.rpki] cache` block).
        for spec in &fresh.roa_sources {
            let key = spec.key();
            let already_live = roa_loader_handles
                .iter()
                .any(|h| Some(h.key().clone()) == key);
            if !already_live {
                let name = spec.path.as_deref().or(spec.url.as_deref()).unwrap_or("?");
                lines.push(format!(
                    "reload: roa-source '{name}' added - restart the daemon to spawn its loader thread"
                ));
            }
        }
    } else if !fresh.roa_sources.is_empty() {
        // No live loader threads (the daemon was started without
        // `[[bgp.roa_source]]` blocks); the fresh config added
        // some. The operator needs to restart.
        for spec in &fresh.roa_sources {
            let name = spec.path.as_deref().or(spec.url.as_deref()).unwrap_or("?");
            lines.push(format!(
                "reload: roa-source '{name}' added - restart the daemon to spawn its loader thread"
            ));
        }
    }
    // RTR cache re-pointing: an address change drops
    // the transport, resets the session memory (the old cache's
    // serial is meaningless) and withdraws the old cache's records;
    // a same-address reload forces a fresh incremental query with the
    // reloaded intervals. Removing the cache entirely tears the live
    // RTR thread down: the transport closes, the RTR-sourced ROAs
    // are withdrawn from the store, and the thread exits - restart
    // the daemon to re-enable RPKI from a re-added `[bgp.rpki]` block.
    if let Some(handle) = rpki {
        match fresh.rpki.cache.as_ref() {
            Some(cache) => {
                if handle.cache() != *cache {
                    lines.push(format!("reload: rpki cache changed -> {cache}"));
                } else {
                    lines.push(format!("reload: rpki re-sync requested from {cache}"));
                }
                lines.push(
                    handle.reconnect(
                        cache.clone(),
                        fresh
                            .rpki
                            .refresh_interval
                            .unwrap_or(lr_bgp::rtr::client::DEFAULT_REFRESH_INTERVAL),
                        fresh
                            .rpki
                            .retry_interval
                            .unwrap_or(lr_bgp::rtr::client::DEFAULT_RETRY_INTERVAL),
                        fresh
                            .rpki
                            .expire_interval
                            .unwrap_or(lr_bgp::rtr::client::DEFAULT_EXPIRE_INTERVAL),
                    ),
                );
            }
            None => {
                // The reload path removed the `[bgp.rpki] cache` block:
                // tear down the live RTR thread (transport closed,
                // RTR-sourced ROAs withdrawn, thread exits). The
                // previous behaviour kept the thread running against
                // the stale cache address and only logged that the
                // reload was not honoured - the import hook then
                // kept validating against the withdrawn-but-still-
                // resident ROAs until the daemon restarted. The
                // thread exits after this; a subsequent reload that
                // re-adds `[bgp.rpki] cache` would find the channel
                // disconnected and report "client thread is gone"
                // (the operator restarts the daemon to re-enable
                // RPKI from a fresh config).
                lines.push(handle.shutdown());
                lines.push(
                    "reload: rpki cache removed - RTR thread stopped, \
                     RTR-sourced ROAs withdrawn"
                        .to_string(),
                );
            }
        }
    } else if let Some(cache) = fresh.rpki.cache.as_ref() {
        // No live RTR thread to re-point: the daemon was started
        // without a `[bgp.rpki] cache` block and the reload adds
        // one. The thread is spawned at startup only (the reload
        // closure holds its handle by clone - a handle for a thread
        // that does not exist cannot appear mid-run), so the cache
        // stays unsynced until the operator restarts. The same
        // receipt the roa-source branch reports for a thread it
        // cannot spawn; without it the reload looked applied while
        // validation kept running on the static `[[roa]]` table
        // alone.
        lines.push(format!(
            "reload: rpki cache '{cache}' added - restart the daemon to start the RTR thread"
        ));
    }
    lines
}

/// Re-sync the live damping toggle to the freshly reloaded `[damping]`
/// block and return the reload report lines. One function serves the
/// standalone BGP daemon's [`reload_config`] call and the embedded BGP
/// engine's reload closure (a multi-protocol supervisor), which own the
/// same controller.
///
/// * **off -> on**: install a new hook on the router's import chain
///   (the startup path did not install one), create a fresh FoM table
///   and spawn a decay ticker. The FoM starts from zero - no history
///   survives a disable->enable cycle that crosses a daemon start.
/// * **on -> off**: flip the shared `enabled` flag to `false` so the
///   installed hook pass-throughs on every import, signal the decay
///   ticker to stop at its next iteration and drop the controller (so
///   the next reload sees `None`).
/// * **on -> on** (config change): the table re-points to the fresh
///   tuning through `DampingTable::update_config` - the
///   figure-of-merit history is preserved (a re-tune, not a reset) and
///   every future computation reads the fresh parameters - and a fresh
///   decay ticker is spawned with the reloaded `decay_interval_s` so a
///   tuned interval takes effect immediately.
/// * **off -> off**: no-op.
///
/// The lock window is the field-swap on `damping_state`; the router's
/// I/O paths never take this mutex (they touch the hook directly
/// through `hooks.run_import`).
pub(crate) fn resync_damping_reload(
    damping_state: &Arc<Mutex<Option<DampingController>>>,
    fresh: &DaemonConfig,
    router: &Arc<RwLock<DefaultRouter>>,
) -> Vec<String> {
    let mut lines = Vec::new();
    let mut state = damping_state.lock().unwrap();
    let was_enabled = state.is_some();
    let is_enabled = fresh.damping.enabled;
    match (was_enabled, is_enabled) {
        (false, true) => {
            // Off -> on: install hook + spawn decay thread. An
            // invalid fresh config aborts the arm and keeps
            // damping off rather than starting a table that
            // would misbehave - the rest of the reload (the
            // other sections, the caller's receipt) still runs:
            // a bad `[damping]` block must not half-apply the
            // reload.
            let table = match lr_damping::DampingTable::new(fresh.damping.config.clone()) {
                Ok(t) => Some(Arc::new(Mutex::new(t))),
                Err(e) => {
                    lines.push(format!("reload: damping config invalid, staying off: {e}"));
                    None
                }
            };
            if let Some(table) = table {
                let enabled = Arc::new(AtomicBool::new(true));
                let decay_stop = Arc::new(AtomicBool::new(false));
                let hook = lr_policy::hooks::DampingImportHook::with_enabled(
                    Arc::clone(&table),
                    Arc::clone(&enabled),
                );
                let held = hook.held_routes();
                {
                    let mut r = router.write().unwrap();
                    r.hooks_mut().import.push(Box::new(hook));
                }
                spawn_damping_decay_thread(
                    Arc::clone(&table),
                    Arc::clone(&held),
                    Arc::clone(&decay_stop),
                    fresh.damping.config.decay_interval_s,
                    Arc::clone(router),
                );
                lines.push(format!(
                    "reload: damping enabled (suppress={}, reuse={}, decay={}s)",
                    fresh.damping.config.suppress_threshold,
                    fresh.damping.config.reuse_threshold,
                    fresh.damping.config.decay_interval_s,
                ));
                *state = Some(DampingController {
                    enabled,
                    decay_stop,
                    table,
                    held,
                });
            }
        }
        (true, false) => {
            // On -> off: pass-through the hook + stop the decay
            // thread. The hook stays on the import chain so a
            // later re-enable does not need to push a new one
            // (the off->on arm above handles the case where it was
            // never installed; this arm handles the more common
            // disable->enable cycle that keeps the hook in
            // place). Routes held while their prefixes were
            // suppressed are re-imported first - with the hook
            // passing through they are admitted, and without
            // this they would stay lost (no peer re-announce is
            // coming).
            if let Some(controller) = state.take() {
                // Flip the hook to pass-through FIRST: re-importing
                // while it still gates would drop the routes right
                // back into the held cache.
                controller.enabled.store(false, Ordering::Relaxed);
                let held_routes: Vec<lr_core::rib::Route> = controller
                    .held
                    .lock()
                    .map(|mut h| h.values_mut().flat_map(std::mem::take).collect())
                    .unwrap_or_default();
                if !held_routes.is_empty() {
                    let n = router
                        .write()
                        .map(|mut r| r.reimport_damped(held_routes))
                        .unwrap_or(0);
                    lines.push(format!(
                        "reload: damping disabled - re-imported {n} held route(s)"
                    ));
                }
                controller.decay_stop.store(true, Ordering::Relaxed);
            }
            lines
                .push("reload: damping disabled (hook pass-through, decay thread stopping)".into());
        }
        (true, true) => {
            // On -> on: the live table re-points to the fresh
            // tuning (`update_config` keeps the figure-of-merit
            // history - the reload is a re-tune, not a reset) and
            // a fresh decay ticker spawns with the reloaded
            // `decay_interval_s` so a tuned interval takes effect
            // immediately.
            if let Some(controller) = state.take() {
                let params_changed =
                    controller.table.lock().unwrap().config() != &fresh.damping.config;
                if params_changed {
                    match controller
                        .table
                        .lock()
                        .unwrap()
                        .update_config(fresh.damping.config.clone())
                    {
                        Ok(()) => {}
                        Err(e) => {
                            lines.push(format!(
                                "reload: damping re-tune invalid, keeping the old \
                                     parameters: {e}"
                            ));
                        }
                    }
                    lines.push(format!(
                        "reload: damping re-tuned (suppress={}, reuse={}, \
                             additive={}, limit={}, decay-act={}, decay-wdr={}, \
                             interval={}s; FoM history preserved)",
                        fresh.damping.config.suppress_threshold,
                        fresh.damping.config.reuse_threshold,
                        fresh.damping.config.additive_incr,
                        fresh.damping.config.upper_limit,
                        fresh.damping.config.decay_factor_active,
                        fresh.damping.config.decay_factor_withdrawn,
                        fresh.damping.config.decay_interval_s,
                    ));
                }
                // Signal the old ticker to exit at its next
                // iteration. A fresh ticker spawns with a new
                // stop flag; the FoM table and the held-route
                // cache persist.
                controller.decay_stop.store(true, Ordering::Relaxed);
                let new_stop = Arc::new(AtomicBool::new(false));
                spawn_damping_decay_thread(
                    Arc::clone(&controller.table),
                    Arc::clone(&controller.held),
                    Arc::clone(&new_stop),
                    fresh.damping.config.decay_interval_s,
                    Arc::clone(router),
                );
                *state = Some(DampingController {
                    enabled: controller.enabled,
                    decay_stop: new_stop,
                    table: controller.table,
                    held: controller.held,
                });
                if !params_changed {
                    lines.push(format!(
                        "reload: damping decay interval -> {}s",
                        fresh.damping.config.decay_interval_s,
                    ));
                }
            }
        }
        (false, false) => {
            // No-op: damping was off and stays off.
        }
    }
    lines
}

/// Who owns the peer-health surface for one daemon-wide reload.
pub(crate) enum PeerHealthReload<'a> {
    /// The daemon-level path re-syncs this table in place - the
    /// standalone BGP daemon's live table, or `None` when startup
    /// installed none (a fresh config that then enables peer-health
    /// reports the restart). The Babel daemon passes `None` too:
    /// `[bgp.peer_health]` is a BGP-only construct and no hook
    /// exists to flip.
    Table(Option<&'a Arc<Mutex<lr_peer_health::PeerHealthTable>>>),
    /// An embedded BGP engine owns the table and re-syncs it through
    /// its engine reload closure (a multi-protocol supervisor with
    /// BGP in the protocol set). The daemon-level path stays out of
    /// it - the engine's own report names what it applied.
    EngineOwned,
}

/// Re-sync the live peer-health rollout mode to the freshly reloaded
/// `[bgp.peer_health]` block and return the reload report lines. One
/// function serves the standalone BGP daemon's [`reload_config`] call
/// and the embedded BGP engine's reload closure (a multi-protocol
/// supervisor).
///
/// When the daemon installed a table at startup, a reload that changes
/// `rollout` flips the live mode via `set_rollout_mode` - session state
/// (baselines, counters, tiers, stale sets) is preserved across the
/// transition. Window lengths, budgets, and other tuning parameters
/// are NOT changed here (issue #99: "online parameters should remain
/// stable during comparison windows"); a restart is required to
/// re-tune.
///
/// When no table was installed at startup (rollout was `off` when the
/// daemon started) and the fresh config enables it, the reload reports
/// that a restart is required - installing the import hook, selection
/// hook, and lookup on the live router mid-run is not supported (the
/// hook chain is append-only and the lookup is set once at startup).
pub(crate) fn resync_peer_health_reload(
    table: Option<&Arc<Mutex<lr_peer_health::PeerHealthTable>>>,
    fresh: &DaemonConfig,
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(table) = table {
        let fresh_mode = fresh.peer_health.rollout_mode();
        let mut t = table.lock().unwrap();
        let old_mode = t.config().rollout;
        if fresh_mode != old_mode {
            t.set_rollout_mode(fresh_mode);
            lines.push(format!(
                "reload: peer-health rollout {} -> {} (session state preserved)",
                old_mode.name(),
                fresh_mode.name(),
            ));
        }
        // The tuning fields - window lengths and multipliers, the
        // EWMA and baseline knobs, the dwell and budget tables -
        // shape the table's window state the moment a session
        // first lands in it, so re-tuning a live table would leave
        // every held window measuring against numbers it was not
        // built with. The receipt the reload contract owes keys it
        // cannot apply lands here; an unchanged tuning stays silent
        // (the rollout flip above is the only live knob, so the
        // comparison normalises the rollout - the string key decides
        // it - on both sides before comparing the rest).
        let mut requested = fresh.peer_health.config.clone();
        requested.rollout = fresh_mode;
        let mut live = t.config().clone();
        live.rollout = fresh_mode;
        if requested != live {
            lines.push(
                "reload: peer-health tuning changed (windows, multipliers, \
                 budgets); a restart is required to re-tune the live table"
                    .into(),
            );
        }
    } else if fresh.peer_health.is_enabled() {
        lines.push(
            "reload: peer-health enabled in config but not running (restart required to install the hook)".into(),
        );
    }
    lines
}

fn log_event(ev: &RouterEvent) {
    match ev {
        RouterEvent::PeerStateChange { session, state } => {
            log_info!(Component::Bgp, "session #{} -> {}", session.0, state);
        }
        // Per-route records sit at Debug, not Info: a full-table peer
        // sync pushes one event per route - a default-Info level
        // turns a 400k-route feed into 400k log lines and buries
        // every session-level message. `--log-target rib=debug` (or
        // the `[logging.targets]` equivalent) lifts the detail back
        // per route; the reference daemons keep the same split (FRR
        // logs per-route install behind `debug bgp updates`, BIRD
        // behind the protocol's `debug all`).
        RouterEvent::RouteInstalled(r) => {
            log_debug!(
                Component::Rib,
                "route installed {} via {}",
                r.key.prefix,
                r.next_hop
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "(none)".into())
            );
        }
        RouterEvent::RouteWithdrawn(k) => {
            log_debug!(Component::Rib, "route withdrawn {}", k.prefix);
        }
        RouterEvent::Log(msg) => log_info!(Component::Router, "{msg}"),
        RouterEvent::ProtocolError { session, message } => {
            log_error!(Component::Bgp, "session #{} error: {}", session.0, message)
        }
        _ => {}
    }
}

fn wait_for_shutdown(rt: &Runtime) {
    log_info!(Component::Daemon, "waiting for SIGTERM / SIGINT");
    while rt.running.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(100));
        dispatch_signals(rt);
    }
}

#[path = "daemon_peer_reload.rs"]
mod daemon_peer_reload;

#[cfg(test)]
#[path = "daemon_tests.rs"]
mod daemon_tests;
