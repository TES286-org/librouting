//! `lr-daemon` — reference librouting daemon with a real I/O loop.
//!
//! This is the embedder pattern in full: TCP transports, a poll-driven
//! router, a ticker thread and graceful shutdown. Multi-peer is first
//! class: one connector thread per outbound `[[peer]]`, a listener that
//! accepts concurrent inbound sessions (matched to configured peers by
//! source address), and a single event consumer so Loc-RIB ordering is
//! preserved across sessions.
//!
//! ```text
//!            ┌──────────────────────────────────────────────┐
//!            │                 lr-daemon                    │
//!  TCP :179  │  ┌──────────┐  feed_input   ┌─────────────┐  │
//!  ────────► │  │ IO thread│ ───────────► │ DefaultRouter│  │
//!  ◄──────── │  │ (pump)   │ ◄─────────── │  (BGP FSMs)  │  │
//!  drain_out │  └──────────┘  drain_output└─────────────┘  │
//!            │       ▲                    ▲        │       │
//!            │       │ tick(ms)           │        ▼       │
//!            │  ┌────┴─────┐        poll_events  Loc-RIB   │
//!            │  │ ticker   │ ───► event bus ─► log + view  │
//!            │  └──────────┘          │      (shard locks) │
//!            │                    subscribe  ▼             │
//!            │                 ┌──────────────┐            │
//!            │                 │ kernel mirror│            │
//!            │                 └───┬──────────┘            │
//!            │                     ▼ optionally:            │
//!            │              lr-osroute (netlink)            │
//!            └──────────────────────────────────────────────┘
//! ```
//!
//! Usage:
//! ```text
//! lr-daemon --config daemon.toml
//! lr-daemon --local-as 64512 --peer-as 64513 --router-id 10.0.0.1 \
//!           --peer 192.0.2.2:179 --network 203.0.113.0/24 [--install-kernel-routes]
//! ```
//!
//! The daemon does **not** install routes into the kernel by default (safe
//! in any environment). `--install-kernel-routes` enables it (administrator
//! privileges are required).

mod daemon_logger;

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

// Categorised log macros — each record carries a [`Severity`] and a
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
        $crate::daemon_logger::log_record(
            $crate::daemon_logger::Severity::Error,
            $comp,
            format_args!($($arg)*),
        )
    };
}
macro_rules! log_warn {
    ($comp:expr, $($arg:tt)*) => {
        $crate::daemon_logger::log_record(
            $crate::daemon_logger::Severity::Warn,
            $comp,
            format_args!($($arg)*),
        )
    };
}
macro_rules! log_info {
    ($comp:expr, $($arg:tt)*) => {
        $crate::daemon_logger::log_record(
            $crate::daemon_logger::Severity::Info,
            $comp,
            format_args!($($arg)*),
        )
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
        $crate::daemon_logger::log_record(
            $crate::daemon_logger::Severity::Debug,
            $comp,
            format_args!($($arg)*),
        )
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
        $crate::daemon_logger::log_record(
            $crate::daemon_logger::Severity::Trace,
            $comp,
            format_args!($($arg)*),
        )
    };
}

// Re-export the logger enums so submodules can write
// `crate::Component::Bgp` instead of the full path.
#[allow(unused_imports)]
pub(crate) use daemon_logger::{ColorMode, Component, LogConfig, LogFormat, Severity};

use std::io::Read;
use std::net::{TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant as WallClock};

use core::str::FromStr;
use daemon_multi::{EngineHost, EngineReport};
use lr_core::addr::{Asn, IpAddr, Prefix, RouterId};
use lr_core::nlri::NlriFamily;
use lr_osroute::gtsm::Gtsm;
use lr_osroute::tcp_auth::{TcpAoAlgorithm, TcpAoKey, TcpAuth};
use lr_osroute::OsRouteTable;
use lr_router::{
    DefaultRouter, MetricPolicy, PeerHealthLookup, RedistributionPipe, RouterEvent, RouterInstance,
    SessionConfig, SessionHandle,
};
// Ungated: HashMap serves both the kernel-routing-table helpers
// (Linux-only code) and the D12.4 session-label map, which every
// platform's daemon constructs (the metrics Runtime field).
use std::collections::HashMap;

mod accept_reactor;
mod api;
mod bgp_reactor;
mod compat;
mod config_check;
mod config_dsl;
mod daemon_bfd;
mod daemon_config;
mod daemon_ldp;
mod daemon_multi;
mod daemon_ospf;
mod daemon_ospf3;
mod daemon_policy;
mod daemon_roa_loader;
mod daemon_rpki;
mod metrics;
mod mrt_feed;
mod ospf_engine_loop;
mod peer_health_view;
mod pipe_name;
mod privdrop;
mod proto_views;
mod roa_view;
mod show;
mod shutdown;
mod signal;
mod sysinfo;
mod translate;
mod translate_bird_filter;
mod yang;

use daemon_bfd::BfdFlags;
use daemon_config::{parse_daemon_protocol, DaemonConfig, PeerSpec};
use daemon_peer_reload::listeners_overlap;

/// Parse the `--router-id` argument, refusing the reserved zero value
/// the same way `DaemonConfig::finalize_speaker_identity` does for the
/// file-based paths. RFC 6286 §2.2: a BGP speaker MUST NOT use 0.0.0.0
/// as its BGP Identifier — every FRR or BIRD peer answers the resulting
/// OPEN with Bad BGP Identifier (2/3) and the session can never form,
/// so the CLI names the mistake instead of starting a dead session.
fn parse_router_id_arg(text: &str) -> Result<RouterId, String> {
    let rid = RouterId::from_str(text).map_err(|_| format!("invalid router-id: {text}"))?;
    if rid.as_u32() == 0 {
        return Err(
            "router-id 0.0.0.0 is reserved (RFC 6286 §2.2: the BGP Identifier MUST NOT be zero)"
                .to_string(),
        );
    }
    Ok(rid)
}

fn print_usage() {
    println!(
        "lr-daemon — reference librouting BGP daemon\n\n\
         USAGE:\n  \
         lr-daemon --local-as AS --peer-as AS --router-id A.B.C.D \
         [--peer ADDR:PORT]... [--listen ADDR:PORT] [--network PREFIX]...\n         \
         [--hold-time SEC]\n         \
         lr-daemon --config daemon.toml [--install-kernel-routes]\n         \
         lr-daemon --config bird.conf|frr.conf (the dialect is\n         \
         auto-detected; --config-dialect lr|bird|frr|toml forces one)\n         \
         lr-daemon translate <bird|frr> <config-file>\n\n\
         lr-daemon yang render <config-file> [--model babel|keychain|all]\n\n\
         SUBCOMMANDS:\n  \
         translate bird|frr FILE  Best-effort conversion of a BIRD 2 or\n  \
         FRR BGP config into lr daemon TOML (unmappable lines are kept\n  \
         as `# UNMAPPED:` comments; review before use)\n  \
         yang render FILE   Render the Babel subset of a daemon TOML\n  \
         config as XML instance data for the YANG models in yang/\n  \
         (RFC 9647 ietf-babel, RFC 8177 ietf-key-chain; NETCONF-style\n  \
         <config> wrapper with --model all, the default)\n\n\
         OPTIONS:\n  \
         --config PATH            Load configuration; the dialect (lr\n  \
         TOML, BIRD 2, FRR) is auto-detected, so a BIRD or FRR file\n  \
         runs directly in the compatible form (see docs/COMPAT.md)\n  \
         --config-dialect D       Force the config dialect: lr | bird |\n  \
         toml (BIRD/FRR files support the lr: comment directives as\n  \
         the lr-specific extension channel)\n  \
         --peer ADDR:PORT         Remote BGP peer to connect to (repeatable;\n  \
         all peers share --peer-as; per-peer settings need [[peer]])\n  \
         --listen ADDR:PORT       Accept inbound BGP connections\n  \
         --network PREFIX         Locally originate PREFIX (repeatable)\n  \
         --mrt-feed FILE          Install routes from an MRT RIB dump\n  \
         into the Loc-RIB at startup (issue #101 bench feed path)\n  \
         --mrt-feed-cap N         Cap routes installed from --mrt-feed\n  \
         (0 = no cap; default 0)\n  \
         --hold-time SEC          BGP hold time in seconds\n  \
         (default 90; 0 = none; RFC 4271 §4.2 floor: 3)\n  \
         --graceful-restart SEC   RFC 4724 restart time to advertise\n  \
         (default 120; 0 disables)\n  \
         --llgr SEC               RFC 9494 long-lived graceful restart\n  \
         stale time (0 disables)\n  \
         --llgr-max-stale SEC     Cap the peer-advertised LLGR stale time\n  \
         --md5-key SECRET         RFC 2385 TCP MD5 session auth\n  \
         --tcp-ao-key ID:SECRET   RFC 5925 TCP-AO key (repeatable)\n  \
         --tcp-ao-alg ALG         hmac-sha1 (default) or cmac-aes\n  \
         --tcp-ao-maclen BYTES    TCP-AO MAC length (0 = default)\n  \
         --add-path               Advertise RFC 7911 Add-Path\n  \
         --add-path-max N         Paths per prefix kept (default 6)\n  \
         --mp-family NAME         Extra MP-BGP family (repeatable;\n  \
         ipv4-unicast | ipv6-unicast)\n  \
         --extended-next-hop      RFC 5549 IPv4-over-IPv6 next-hops\n  \
         --local-address ADDR     Source address for next-hop-self\n  \
         --local-address-v6 ADDR  IPv6 source for v6 NLRI / ENH egress\n  \
         --gtsm [N]               RFC 5082 TTL security (bare = 1 hop)\n  \
         --rpki-cache ADDR:PORT   RPKI-RTR cache (RFC 8210, TCP 8282);\n  \
         spawns the RTR client thread and syncs ROAs into the live\n  \
         table (see also [bgp.rpki] in the TOML config)\n  \
         --rpki-refresh SEC       Initial refresh interval (default 3600;\n  \
         a v1+ cache overrides from End-of-Data)\n  \
         --rpki-retry SEC         Initial retry interval (default 600)\n  \
         --rpki-expire SEC        Initial expire interval (default 7200;\n  \
         on expiry the RTR-sourced ROAs are withdrawn)\n  \
         --max-prefixes N         Per-peer maximum-prefix limit\n  \
         --max-prefix-action A    warn (default) | teardown | restart\n  \
         --max-prefix-threshold P Early-warning percentage (default 75)\n  \
         --max-prefix-restart-time S  cooldown before re-establishing after\n  \
         restart (default 0 = behave like teardown)\n  \
         --ebgp-policy MODE       rfc8212 (default) | accept-all — default\n  \
         eBGP route behavior for peers without import/export\n  \
         route-maps (RFC 8212: deny-in/deny-out vs legacy accept)\n  \
         --enforce-first-as        Reject eBGP UPDATEs whose leftmost AS_PATH\n  \
         AS is not the peer's AS (FRR `bgp enforce-first-as`)\n  \
         --no-enforce-first-as     Disable the check (default)\n  \
         --bestpath-compare-routerid  Use lowest BGP IDENTIFIER as the\n  \
         best-path tiebreaker (RFC 5004 deterministic, default)\n  \
         --no-bestpath-compare-routerid  Fall back to oldest-route-wins\n  \
         (FRR default)\n  \
         --default-ipv4-unicast  Activate IPv4 unicast for every peer by\n  \
         default (FRR `bgp default ipv4-unicast`, the default)\n  \
         --no-default-ipv4-unicast  Require explicit per-peer activation\n  \
         (FRR `no bgp default ipv4-unicast`)\n  \
         --allow-local-as [N]     Admit the local AS in a received AS_PATH\n  \
         up to N times (FRR `allowas-in N`; default N=1)\n  \
         --allowas-any            Admit any number of local AS in the\n  \
         AS_PATH (FRR `allowas-any`)\n  \
         --soft-reconfig-inbound  Retain the pre-policy Adj-RIB-In for\n  \
         every peer (FRR `soft-reconfiguration inbound`)\n  \
         --no-soft-reconfig-inbound  Disable pre-policy retention (default)\n  \
         --bfd                    BFD fast-fail for the peer(s) (RFC 5880/\n  \
         5881): a BFD Down tears the BGP session immediately\n  \
         --bfd-multihop           RFC 5883 multihop BFD (UDP 4784, no TTL\n  \
         255 check)\n  \
         --bfd-min-tx-ms MS       BFD transmit interval (default 100)\n  \
         --bfd-min-rx-ms MS       BFD receive interval (default 100)\n  \
         --bfd-multiplier N       BFD detection multiplier (default 3)\n  \
         --protocol PROTO         One protocol or a set (repeatable, comma-\n  \
                                  separated): bgp (default) | babel | ospf |\n  \
                                  bmp | ldp. bgp, ospf and babel combine in\n  \
                                  one process (--protocol bgp,ospf,babel)\n  \
         --babel-group ADDR       Babel multicast group (ff02::1:6 v6, 224.0.0.111 v4)\n  \
         --babel-port PORT        Babel UDP port (6696)\n  \
         --babel-key SECRET       RFC 8967 MAC key (repeatable; one MAC per\n  \
                                  key per datagram, key-rotation safe)\n  \
         --babel-accept-unauthenticated\n  \
                                  RFC 8967 5 incremental deployment: sign\n  \
                                  outgoing but accept unsigned inbound\n  \
         --babel-no-pc-split      RFC 9467 3.1: single PC field instead of\n  \
                                  the recommended unicast/multicast split\n  \
         --babel-pc-window N      RFC 9467 3.2 window verification (0 = off)\n  \
         --ospf-interface NAME    OSPF interface (repeatable; needs root\n  \
         or a user/network namespace)\n  \
         --ospf-area ID           Area for --ospf-interface (default 0;\n  \
         integer or dotted quad)\n  \
         --ospf-hello-interval S  OSPF hello interval (default 10)\n  \
         --ospf-dead-interval S   OSPF dead interval (default 40)\n  \
         --ospf-rxmt-interval S   OSPF retransmit interval (default 5,\n  \
                                  RFC 2328 App. B RxmtInterval;\n  \
                                  alias --ospf-retransmit-interval)\n  \
         --ospf-auth-type T       OSPFv2 authentication strategy (RFC 2328\n  \
                                  §D): null (default) | simple | crypto\n  \
                                  (alias --ospf-authentication-type; crypto\n  \
                                  aliases md5 / message-digest)\n  \
         --ospf-auth-password P   SimplePassword secret (RFC 2328 §D.2;\n  \
                                  truncated to 8 bytes; required when\n  \
                                  --ospf-auth-type=simple; alias\n  \
                                  --ospf-authentication-password)\n  \
         --ospf-auth-key K        CryptoAuth HMAC secret (RFC 2328 §D.3 /\n  \
                                  RFC 5709 §3.3; required when\n  \
                                  --ospf-auth-type=crypto; alias\n  \
                                  --ospf-authentication-key)\n  \
         --ospf-auth-key-id N     CryptoAuth Key ID 0..=255 (RFC 2328\n  \
                                  §D.3.1; required when\n  \
                                  --ospf-auth-type=crypto; alias\n  \
                                  --ospf-authentication-key-id)\n  \
         --ospf-auth-algorithm A  CryptoAuth MAC algorithm: hmac-sha256\n  \
                                  (default, RFC 5709 §2.2) | hmac-sha1 (§2.1)\n  \
                                  (alias --ospf-authentication-algorithm)\n  \
         --ldp-transport ADDR     LDP transport address advertised in\n  \
                                  Hellos (default: first interface addr)\n  \
         --ldp-port PORT          LDP UDP/TCP port (646)\n  \
         --ldp-keepalive SEC      Session KeepAlive Time (default 15)\n  \
         --ldp-link-hold SEC      Link Hello hold time (default 15)\n  \
         --ldp-targeted-hold SEC  Targeted Hello hold time (default 45)\n  \
         --ldp-interface NAME     LDP link-discovery interface (repeatable)\n  \
         --ldp-targeted ADDR      Extended-discovery peer (repeatable)\n  \
         --ldp-bind PFX[=LABEL]   Advertise FEC binding (repeatable;\n  \
                                  LABEL auto-allocates from 16)\n  \
         --bmp-target ADDR:PORT  Mirror Peer Up/Down + Route Monitoring\n  \
         to a BMP monitoring station (RFC 7854)\n  \
         --install-kernel-routes  Install best routes into the kernel FIB\n  \
         --user NAME              Drop privileges after binding\n  \
         --group NAME             Privilege-drop group\n  \
         --api-socket PATH        Unix-socket runtime API\n  \
         --metrics-addr ADDR      Prometheus /metrics HTTP endpoint (e.g. 127.0.0.1:9119)\n  \
         --shutdown-mode MODE     immediate (default) | drain — issue #53.\n  \
                                  drain stops accepting new routes, withdraws\n  \
                                  the Loc-RIB at --shutdown-drain-rate/sec,\n  \
                                  exits when empty or after\n  \
                                  --shutdown-drain-max-wait secs. The runtime\n  \
                                  API `shutdown drain` triggers the same path\n  \
                                  on a live daemon.\n  \
         --shutdown-drain-rate N  Withdrawals per second the drain emits (50)\n  \
         --shutdown-drain-max-wait S  Drain hard ceiling in seconds (600)\n  \
         --exchange-plane-policy-role R  RFC 9234 §3.1 role the local speaker\n  \
                                  claims for every exchange-plane session\n  \
                                  (default: unset; one of: provider |\n  \
                                  customer | rs | rs-client | peer | unset).\n  \
                                  Per-peer override: [[peer]]\n  \
                                  exchange_plane_policy_role.\n  \
         The TOML config also accepts: [[route-map]] + [[bgp.network_route_map]]\n  \
                                  for FRR `network PREFIX route-map NAME`\n  \
                                  (RFC 4271 §9.1.2.1 — apply a route-map at\n  \
                                  origination: set actions rewrite the route\n  \
                                  before it enters the Loc-RIB; deny verdict\n  \
                                  suppresses origination).\n  \
         Multi-peer configuration uses [[peer]] tables in the TOML config\n  \
         (see templates/daemon.toml): per-peer remote/address, peer_as,\n  \
         auth, GTSM, maximum-prefix, Add-Path and family settings,\n  \
         inheriting the [bgp] globals when omitted."
    );
}

fn main() -> ExitCode {
    let code = daemon_main();
    // Last action before process exit: release the Windows
    // CTRL_CLOSE / CTRL_LOGOFF / CTRL_SHUTDOWN handler's bounded wait
    // (Windows kills the process the moment that handler returns — the
    // graceful path above must have flushed the session Cease
    // NOTIFICATIONs and withdrawn the kernel routes by now).
    signal::mark_shutdown_complete();
    code
}

fn daemon_main() -> ExitCode {
    // `lr-daemon translate <dialect> <file>` — the W5.1 config
    // converter rides the daemon binary so it can reuse the daemon's
    // config schema (and round-trip test against the real parser).
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() >= 2 && argv[1] == "translate" {
        return translate::translate(&argv[2..]);
    }
    // `lr-daemon yang render <file>` — the W3.8 YANG surface rides the
    // daemon binary for the same reason: it renders the real config
    // schema into RFC 9647 / RFC 8177 XML instance data.
    if argv.len() >= 2 && argv[1] == "yang" {
        return yang::cmd_yang(&argv[2..]);
    }
    // `lr-daemon config check <file>` — the D16 Phase 1 validator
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
    // the startup `eprintln!` in `parse_args` covers the
    // one-shot stderr channel; re-emit through the structured logger
    // too so an operator's `--log-target config=warn` filter (or a
    // syslog / file destination) sees the same notice. The structured
    // record is the channel a fleet collector scrapes, where stderr is
    // easy to miss on a daemon under systemd.
    if let Some(notice) = daemon_config::deprecation_notice(cfg.config_dialect.as_deref()) {
        log_warn!(Component::Config, "config deprecation: {notice}");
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
    // stay standalone-only — fail closed instead of silently ignoring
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
        // router-id (Babel alone is a single engine — classic path).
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
    // the local address (RFC 8966 §3.3) — --router-id is not used.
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

/// One configured BGP peer: its router session(s), transport security
/// and the busy flag serialising inbound connections on the session.
#[derive(Clone)]
struct PeerEntry {
    spec: PeerSpec,
    /// Primary session. For bidirectional peers (both `remote` and
    /// `address`) this carries the OUTBOUND transport (locally
    /// initiated); unidirectional peers use it for their single
    /// direction.
    handle: SessionHandle,
    /// RFC 4271 §6.8 challenger session for bidirectional peers: the
    /// session the accept loop binds inbound transports to, so an
    /// inbound connection can coexist with the outbound one while the
    /// router resolves the collision. `None` = single-transport peer.
    handle_in: Option<SessionHandle>,
    auth: TcpAuth,
    gtsm: Gtsm,
    /// BFD liveness flags when the peer runs `bfd = true`.
    bfd: Option<BfdFlags>,
    /// True while a transport thread owns this session — prevents two
    /// concurrent connections racing one FSM.
    busy: Arc<AtomicBool>,
    /// Connector stop flag: a configuration reload that removes or
    /// replaces this peer sets it, and the connector thread exits at
    /// its next poll (every sleep slices at 100 ms, every backoff
    /// pass re-checks) instead of dialing again.
    stop: Arc<AtomicBool>,
    /// Connector generation bookkeeping: `connector_gen` counts the
    /// spawned connectors (incremented at each spawn), and
    /// `connector_exited` latches the generation whose thread has
    /// fully returned. A reload that stops a peer waits for
    /// `exited >= gen` (bounded) so the replacement connector can
    /// never overlap a lagging predecessor still holding a dial or a
    /// session submission.
    connector_gen: Arc<AtomicU64>,
    connector_exited: Arc<AtomicU64>,
    /// Set once the outbound transport has LOST a §6.8 collision (the
    /// connector's session was closed by the router's resolver). Until
    /// this latches, the connector always dials: the §6.8 convention
    /// needs the higher-BGP-Identifier speaker's first dial to happen —
    /// suppressing it would turn "higher ID wins" into "first dial
    /// wins". After a loss, holding off while the sibling (the
    /// surviving pair) is Established prevents endless
    /// dial-into-Established-winner churn (every retry would only earn
    /// another Cease/7).
    outbound_lost_collision: Arc<AtomicBool>,
    /// FRR `neighbor X shutdown` / BIRD `disabled`: the peer is
    /// administratively down. Resolved from `spec.shutdown.unwrap_or(false)`
    /// so the connector and listener do not re-evaluate the
    /// Option on every iteration. The outbound connector is not spawned
    /// when this is `true`; the listener refuses inbound SYNs from this
    /// peer's address with a `peer X admin-down` log line. A
    /// configuration reload flips it live: turning it on closes the
    /// peer's live sessions (RFC 4486 §4.1 Cease/2) and stops its
    /// connector; turning it off clears the gate and spawns the
    /// connector again.
    admin_down: bool,
    /// draft-ietf-idr-bgp-bfd-strict-mode-19: when `true` and the peer
    /// has `bfd` enabled, the connector blocks session establishment
    /// until BFD reports Up — not just re-establishment after a BFD
    /// Down-to-Up-to-Down cycle. Resolved from
    /// `spec.bfd_strict_mode.unwrap_or(cfg.bfd_strict_mode)`.
    bfd_strict_mode: bool,
}

/// The daemon's live peer set, shared between the inbound gate (read
/// per accepted connection), the reload path (writes: add, remove,
/// replace) and status rendering. The gate never holds the lock while
/// calling into the reactor or the router, and the reload path never
/// holds it while waiting on the reactor's close handshake — the
/// reactor thread runs the gate, so a write lock held across a close
/// would deadlock.
type PeerRegistry = Arc<RwLock<Vec<PeerEntry>>>;

impl PeerEntry {
    fn label(&self) -> &str {
        self.spec.label()
    }
}

/// The daemon-wide connected-route import gate ([`install_connected_routes`]).
///
/// Babel distributions cover everything the Loc-RIB selects except
/// Babel-learned routes (`build_babel_announcement` snapshots the
/// Loc-RIB, RFC 8966 §3.7): a connected route the daemon imported
/// from the system would ride every Babel announcement to a peer as
/// an ordinary route — the operator asked for the config-originated
/// routes (`[networks]`, `[[static.route]]`, …) to be the announced
/// set, not the kernel's. A daemon that runs the Babel engine
/// (`babel_engine` is true) therefore imports the kernel's connected
/// routes only when `[babel] import_kernel_routes` is set; every
/// other daemon keeps the BIRD parity import-on.
fn import_connected_routes_enabled(cfg: &DaemonConfig, babel_engine: bool) -> bool {
    !(babel_engine && !cfg.babel_import_kernel_routes)
}

/// Install `[[redistribute]]` pipes and `[[aggregate]]` registrations
/// on the shared router. Called once per
/// process — from the multi-protocol supervisor right after it creates
/// the router, or from the standalone BGP engine (`host = None`). The
/// config validation already guaranteed the referenced engines are in
/// the protocol set (`finalize_redistribution`), so any error here is
/// a programming bug and surfaces as one.
///
/// `import_connected` gates the kernel connected-route import — see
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
            .ok_or_else(|| "[[redistribute]] without 'source'".to_string())?;
        let target = spec
            .target
            .as_deref()
            .ok_or_else(|| "[[redistribute]] without 'target'".to_string())?;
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
                    .map_err(|_| format!("[[redistribute]] bad allow prefix '{text}'"))?;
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
            .ok_or_else(|| "[[aggregate]] without 'prefix'".to_string())?;
        let prefix: Prefix = text
            .parse()
            .map_err(|_| format!("[[aggregate]] bad prefix '{text}'"))?;
        let options = lr_router::AggregateOptions {
            summary_only: spec.summary_only,
            as_set: spec.as_set,
        };
        if options.summary_only || options.as_set {
            log_info!(
                Component::Bgp,
                "aggregate:    {} (rfc4271 §9.2.2.2{}{})",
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
                "aggregate:    {} (rfc4271 §9.2.2.2)",
                prefix
            );
        }
        r.add_aggregate_with_options(prefix, options);
    }
    // Static routes — BIRD `protocol static`, FRR `ip route`. Installed
    // into the Loc-RIB with `Protocol::Static` and admin distance 1
    // (wins over every dynamic protocol except Connected). A reload
    // re-applies the table wholesale (see `reload_static_routes`).
    for spec in &cfg.static_routes {
        let text = spec
            .prefix
            .as_deref()
            .ok_or_else(|| "[[static.route]] without 'prefix'".to_string())?;
        let prefix: Prefix = text
            .parse()
            .map_err(|_| format!("[[static.route]] bad prefix '{text}'"))?;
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
    // Connected routes — BIRD `protocol direct`, FRR
    // `redistribute connected`. Enumerate kernel interface network
    // prefixes via `getifaddrs` (Linux/BSD) / `GetAdaptersAddresses`
    // (Windows) / fallback stub (other) and install each into the
    // Loc-RIB with `Protocol::Connected` and admin distance 0 so a
    // connected route wins over a static of the same prefix. The
    // install path pushes the route through any matching
    // `[[redistribute]] connected -> …` pipe (BIRD `redistribute direct`
    // / FRR `redistribute connected` parity).
    //
    // Gated by the caller: [`import_connected_routes_enabled`] — a
    // Babel-engine daemon passes false unless `[babel]
    // import_kernel_routes` is set, so a Babel daemon does not
    // re-announce the system's routes to its peers by default.
    //
    // On a platform whose `list_interfaces` returns Unsupported (the
    // non-Linux/BSD/Windows fallback), the helper logs a single
    // warning and skips connected-route installation — the daemon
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
/// `Protocol::Connected` and admin distance 0 — exactly the priority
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
/// * link-local IPv6 (`fe80::/10`) — never a globally routable
///   destination, never re-originated;
/// * interfaces that are administratively down (`IFF_UP` clear) —
///   BIRD/FRR do not install connected routes for down interfaces,
///   and an installed connected route for a down interface would
///   shadow a real route to the same prefix via a different path;
/// * the loopback interface — its connected routes are the host's
///   own `127.0.0.0/8` and `::1/128`, which are never re-originated
///   into a routing protocol.
///
/// Returns the number of connected routes installed. The caller logs
/// a summary line; failures (Unsupported platform, getifaddrs error)
/// return 0 silently — the daemon still starts, but
/// `[[redistribute]] source = "connected"` is a no-op pipe on this
/// platform.
fn install_connected_routes(r: &mut DefaultRouter) -> usize {
    let sys = match lr_osroute::ospf_transport::list_interfaces() {
        Ok(s) => s,
        Err(_) => {
            // The fallback stub returns `Unsupported`; the real
            // platforms return `Ok` even on an empty list. Log nothing
            // here — the caller's summary line stays silent when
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
        // has no connected route — installing one would shadow a
        // real route via a different path).
        if !entry.up {
            continue;
        }
        // Skip the loopback interface — its connected routes are the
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
        // IPv6 addresses with prefix length — skip link-local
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
/// `lo`, `lo0`, `lo1`, … names on Linux, BSD and macOS, plus the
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
    // `lo`, `lo0`, `lo1`, …: the rest is empty or all digits.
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
        // `logre0` (a Solaris/illumos L2 GRE) is NOT `lo` + digits —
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
    /// when the platform interface enumeration is unavailable —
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

/// The `[babel] import_kernel_routes` gate — pure logic, no I/O.
#[cfg(test)]
mod babel_import_gate_tests {
    use super::*;

    /// A daemon running the Babel engine imports the kernel's
    /// connected routes only when `[babel] import_kernel_routes` is
    /// set — default off, per the requirement that a Babel engine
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

    /// Multi-protocol: the supervisor passes "babel is in the set" —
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
    /// Mirrors `DampingImportHook::enabled_handle` — flipping to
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
    /// Routes the hook dropped while their prefix was suppressed —
    /// the RFC 2439 §4.8.7 reuse step re-imports them once the FoM
    /// decays below the reuse threshold. Shared with the hook and
    /// the decay thread.
    pub(crate) held:
        Arc<Mutex<std::collections::BTreeMap<lr_core::addr::Prefix, Vec<lr_core::rib::Route>>>>,
}

/// Spawn the RFC 2439 §4.2 decay ticker thread. The thread holds
/// clones of the FoM `table` and the `decay_stop` flag, sleeps
/// `decay_interval_s` seconds between ticks, and exits when the
/// stop flag is raised (or when the table mutex is poisoned — the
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
            // `route.age_ms` — the router's monotonic
            // milliseconds-since-daemon-start (`start.elapsed()`),
            // NOT the UNIX epoch. The decay ticker must share
            // that base: with epoch seconds every tick would see
            // an astronomically large `elapsed` in
            // `decay_to_now`, zero the figure-of-merit and
            // instantly "reactivate" every suppressed prefix —
            // damping could never hold (caught live by
            // tests/interop/damping_frr.sh). The per-thread
            // start skew is milliseconds — noise against decay
            // intervals measured in seconds.
            let base = WallClock::now();
            // RFC 2439 §4.2: decay once per `decay_interval_s`.
            // The first tick fires after one interval so we do
            // not decay a freshly-started table (which would be a
            // no-op anyway — the FoM is 0 everywhere).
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
                // `decay_all` (which would be harmless — the FoM
                // would decay once more — but it is wasted work
                // and a confusing log line).
                if decay_stop.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut table) = table.lock() else {
                    // Mutex poisoned — another thread panicked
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
                // here — `let reactivated = ...` borrows the guard
                // for the `decay_all` call but does not end its
                // lifetime — and `reimport_damped` re-enters the
                // import chain, whose `DampingImportHook::on_import`
                // takes the same `table` lock. Holding the guard
                // across that call self-deadlocks the decay thread
                // (a `Mutex` is not reentrant): the thread froze
                // holding the router write lock too, which stalled
                // the ticker thread and froze the whole daemon —
                // the prefix never re-activated and the route never
                // came back (caught live by tests/interop/
                // damping_frr.sh).
                drop(table);
                // RFC 2439 §4.8.7: a suppressed route whose FoM fell
                // below the reuse threshold is used again. BGP peers
                // do not re-advertise stable routes, so the router
                // would never relearn the prefix on its own — the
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
                             threshold) — re-imported {} route(s)",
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

/// Run the BGP engine. `host = None` is the classic standalone
/// daemon (own router, own running flag, own ticker, own API socket,
/// own privilege drop); `Some(host)` plugs it into the multi-protocol
/// supervisor (rc.3) — the supervisor supplies the shared router,
/// running flag, ticker and API socket, and the engine waits on the
/// startup gate between its binds and its main loop.
fn run_bgp_daemon(cfg: &DaemonConfig, rid: RouterId, host: Option<EngineHost>) -> ExitCode {
    // The shared router when embedded (the supervisor created it and
    // the other engines add their sessions to the same instance).
    let router = match &host {
        Some(h) => Arc::clone(&h.runtime.router),
        None => Arc::new(RwLock::new(DefaultRouter::new())),
    };

    // Apply the operator's `[safety]` overrides before
    // any session is added. The supervisor-created router (multi-
    // protocol mode) gets the same application through
    // `daemon_multi::run_multi_daemon`, so both paths share the
    // safety posture. The local-AS for the safety net is the BGP
    // local AS — the value the AS_PATH loop check counts against.
    if !cfg.safety.is_empty() {
        let safety_cfg = match cfg.safety.finalise() {
            Ok(c) => c,
            Err(e) => {
                log_error!(Component::Bgp, "error: {e}");
                return ExitCode::from(2);
            }
        };
        let mut net = lr_policy::safety::SafetyNet::new(lr_core::addr::Asn(cfg.local_as));
        net.cfg = safety_cfg;
        // Carry the local addresses so the NEXT_HOP check can reject
        // routes whose next hop is the local router.
        if let Some(la) = &cfg.local_address {
            if let Ok(addr) = la.parse::<lr_core::addr::IpAddr>() {
                net = net.with_local_addr(addr);
            }
        }
        if let Some(la6) = &cfg.local_address_v6 {
            if let Ok(addr) = la6.parse::<lr_core::addr::IpAddr>() {
                net = net.with_local_addr(addr);
            }
        }
        router.write().unwrap().set_safety_net(net);
    }

    // ---- [[redistribute]] / [[aggregate]]. ----
    // Cross-protocol pipes and BGP aggregates attach to the shared
    // router. The supervisor applies them once on the shared router
    // when it created it; the embedded engines must not re-apply
    // (duplicate pipes would double-re-originate every route).
    if host.is_none() {
        let mut r = router.write().unwrap();
        if let Err(e) =
            apply_cross_protocol_config(cfg, &mut r, import_connected_routes_enabled(cfg, false))
        {
            log_error!(Component::Bgp, "error: {e}");
            return ExitCode::from(2);
        }
    }

    // Optional BMP egress (RFC 7854): mirror Peer Up/Down + Route
    // Monitoring to a monitoring station. The sink is called from
    // inside the router lock, so bytes travel over a channel to a
    // dedicated sender thread (connect + reconnect + backoff).
    if let Some(target) = cfg.bmp_target.as_deref() {
        match spawn_bmp_sender(target, &router) {
            Ok(()) => log_info!(Component::Bmp, "mirroring to {target}"),
            Err(e) => {
                log_error!(Component::Bmp, "target {target}: {e}");
                return ExitCode::from(1);
            }
        }
    }

    // ---- Build one router session per configured peer. ----
    let mut entries: Vec<PeerEntry> = Vec::new();
    // RFC 8326 per-peer override: sessions of neighbors configured with
    // `graceful_shutdown = false` are exempt from the §3.1 sender-side
    // LOCAL_PREF zeroing. Collected while the handles exist (the
    // installation below consumes the set).
    let gs_exempt_sessions: Arc<RwLock<std::collections::BTreeSet<u64>>> =
        Arc::new(RwLock::new(std::collections::BTreeSet::new()));
    {
        let mut r = router.write().unwrap();
        // RFC 7911 Add-Path: cap how many paths per prefix survive the
        // decision process (and reach Add-Path peers). Router-global.
        r.set_add_path_max_paths(cfg.add_path_max_paths.max(1) as usize);
        // RFC 8212 default eBGP route behaviors: deny-in/deny-out for
        // external peers without explicit policy ("rfc8212", the
        // default) or the RFC 4271 accept-all deviation the RFC
        // permits (§3 / Appendix A "insecure-mode").
        let rfc8212 = cfg.ebgp_policy != "accept-all";
        r.set_ebgp_requires_policy(rfc8212);
        // FRR `bgp enforce-first-as`: drop eBGP UPDATEs whose
        // leftmost AS_PATH sequence segment's first AS is not the
        // peer's AS. Off by default (FRR `no bgp enforce-first-as`).
        r.set_enforce_first_as(cfg.enforce_first_as);
        // FRR `bgp bestpath compare-routerid`: the best-path
        // tiebreaker is the lowest BGP IDENTIFIER (RFC 5004
        // deterministic) when on, or oldest-route-wins when off.
        r.best_path_config_mut().deterministic_router_id = cfg.bestpath_compare_routerid;
        // RFC 8326 §4: routes carrying the GRACEFUL_SHUTDOWN community
        // are the least preferred for their prefix. Gated by the global
        // knob together with the §3.1/§4.1 hooks installed below (the
        // library default is already true; setting it explicitly makes
        // the off switch take effect).
        r.best_path_config_mut().graceful_shutdown_least_preferred = cfg.graceful_shutdown;
        for spec in &cfg.peers {
            if cfg.explicit_peers && !spec.is_outbound() && !spec.is_inbound() {
                log_error!(
                    Component::Bgp,
                    "peer {}: 'remote' or 'address' is required",
                    spec.label()
                );
                return ExitCode::from(2);
            }
            if cfg.effective_peer_as(spec) == 0 {
                log_error!(
                    Component::Bgp,
                    "peer {}: no peer AS configured (set peer_as or the global --peer-as)",
                    spec.label()
                );
                return ExitCode::from(2);
            }
            if spec.is_inbound() && cfg.listen_addrs.is_empty() {
                log_error!(
                    Component::Bgp,
                    "peer {}: inbound peers require --listen",
                    spec.label()
                );
                return ExitCode::from(2);
            }
            let auth = match build_peer_tcp_auth(cfg, spec) {
                Ok(a) => a,
                Err(e) => {
                    log_error!(Component::Bgp, "error: peer {}: {}", spec.label(), e);
                    return ExitCode::from(2);
                }
            };
            let gtsm = build_peer_gtsm(cfg, spec);
            let sc = build_session_config(cfg, spec, rid);
            // RFC 4271 §6.8: a peer that can end up with two parallel
            // transports to the same neighbour — its own outbound dial
            // plus an inbound accepted from that neighbour — needs TWO
            // sessions sharing one collision_group, so the router can
            // resolve the collision when both OPENs land. Without the
            // challenger session the inbound would be dispatched onto
            // the SAME SessionHandle as the outbound connector, and
            // `start_session`'s `peer.reset()` would clobber the
            // outbound FSM mid-handshake — the router would never
            // detect the collision and the remote (which correctly
            // resolves it on its side) would loop closing our outbound
            // with Cease / Connection Collision Resolution.
            //
            // The original gate (`is_outbound() && is_inbound()`)
            // missed the common case where the operator writes only
            // `remote` (no `address`) but the daemon is also
            // listening: the listener still matches the inbound to
            // this peer via `expected_peer_ip` (which falls back to
            // the host of `remote`), so the inbound does arrive —
            // without a collision_group to land on. Treat any
            // outbound peer as bidirectional for collision purposes
            // whenever the listener is up. The explicit `address`
            // field remains an optional override of the expected
            // source IP; it does not change the collision semantics.
            let bidirectional =
                spec.is_outbound() && (spec.is_inbound() || !cfg.listen_addrs.is_empty());
            let group = (entries.len() + 1) as u64;
            let mut sc_out = sc.clone();
            let mut sc_in: Option<SessionConfig> = None;
            if bidirectional {
                sc_out.collision_group = Some(group);
                sc_out.locally_initiated = true;
                let mut c = sc.clone();
                c.collision_group = Some(group);
                c.locally_initiated = false;
                sc_in = Some(c);
            }
            // eBGP without a source address: egress keeps the received
            // NEXT_HOP, which peers usually reject — warn loudly.
            if cfg.effective_peer_as(spec) != cfg.local_as
                && sc.local_address.is_none()
                && spec.is_outbound()
            {
                log_warn!(
                    Component::Bgp,
                    "peer {}: no local_address; eBGP egress will keep the \
                     received NEXT_HOP (peers often reject these UPDATEs)",
                    spec.label()
                );
            }
            // next-hop-self without a source address: the policy asks
            // the daemon to rewrite the NEXT_HOP to the local address,
            // but no local address was resolved for the session — the
            // advertisement keeps the received NEXT_HOP instead. The
            // preserve policy never rewrites, so it is exempt.
            if sc_out.next_hop_policy != lr_bgp::NextHopPolicy::Role
                && sc_out.next_hop_policy != lr_bgp::NextHopPolicy::Preserve
                && sc_out.local_address.is_none()
            {
                log_warn!(
                    Component::Bgp,
                    "peer {}: next_hop_self with no local_address; egress will keep \
                     the received NEXT_HOP (--local-address / local_address; \
                     local_address_v6 for an IPv6 session)",
                    spec.label()
                );
            }
            match r.add_session(sc_out) {
                Ok(h) => {
                    // RFC 4271 §6.8 challenger for bidirectional peers.
                    let handle_in = match sc_in {
                        Some(c) => match r.add_session(c) {
                            Ok(h2) => Some(h2),
                            Err(e) => {
                                log_error!(
                                    Component::Bgp,
                                    "peer {}: add_session (collision challenger) failed: {}",
                                    spec.label(),
                                    e
                                );
                                return ExitCode::from(1);
                            }
                        },
                        None => None,
                    };
                    let handles = core::iter::once(h).chain(handle_in);
                    // RFC 8326 per-peer override: this neighbor opted out
                    // of the §3.1 sender-side rewrite, so exports to its
                    // sessions keep their LOCAL_PREF.
                    if spec.graceful_shutdown == Some(false) {
                        gs_exempt_sessions.write().unwrap().insert(h.0);
                        if let Some(h2) = handle_in {
                            gs_exempt_sessions.write().unwrap().insert(h2.0);
                        }
                    }
                    // RFC 8212 §3: declare the policy presence of this
                    // peer so the router knows which directions carry
                    // an explicit policy. Both route-maps and DSL
                    // filter bindings count — §3 speaks of "policy"
                    // broadly, and FRR treats a distribute-list /
                    // route-map alike for the neighbor's policy
                    // state. External peers missing a direction get
                    // the default deny (with an Appendix-A-style
                    // warning so the incomplete configuration is
                    // visible at startup).
                    let has_import = spec.import.is_some() || spec.import_filter.is_some();
                    let has_export = spec.export.is_some() || spec.export_filter.is_some();
                    for hh in handles {
                        if let Err(e) = r.set_session_policy(hh, has_import, has_export) {
                            log_error!(Component::Bgp, "peer {}: {}", spec.label(), e);
                            return ExitCode::from(1);
                        }
                        // Exchange plane (feature `exchange-plane`):
                        // activate the record plane for peers that opted
                        // in. Fail closed on a feature-less binary, on a
                        // missing key block, or on a bad key — never run
                        // half-configured.
                        #[cfg(feature = "exchange-plane")]
                        if spec.exchange_plane.unwrap_or(cfg.exchange_plane) {
                            if let Err(e) = wire_exchange_plane(&mut r, hh, cfg, spec) {
                                log_error!(Component::Bgp, "peer {}: {}", spec.label(), e);
                                return ExitCode::from(2);
                            }
                        }
                    }
                    #[cfg(not(feature = "exchange-plane"))]
                    {
                        let xp_requested = spec.exchange_plane.unwrap_or(cfg.exchange_plane)
                            || !cfg.exchange_plane_keys.is_empty();
                        if xp_requested {
                            log_error!(
                                Component::Bgp,
                                "peer {}: exchange_plane requested but this binary \
                                 was built without the exchange-plane feature",
                                spec.label()
                            );
                            return ExitCode::from(2);
                        }
                    }
                    if rfc8212 && cfg.effective_peer_as(spec) != cfg.local_as {
                        if !has_import {
                            log_warn!(
                                Component::Bgp,
                                "peer {}: no import route-map or filter; \
                                 discarding received routes (RFC 8212)",
                                spec.label()
                            );
                        }
                        if !has_export {
                            log_warn!(
                                Component::Bgp,
                                "peer {}: no export route-map or filter; \
                                 announcing nothing (RFC 8212)",
                                spec.label()
                            );
                        }
                    }
                    if let Some(h2) = handle_in {
                        log_info!(
                            Component::Bgp,
                            "peer {}: bidirectional (remote{}); \
                             collision resolution per RFC 4271 §6.8 on sessions \
                             #{} / #{}",
                            spec.label(),
                            if spec.address.is_some() {
                                " + address"
                            } else if !cfg.listen_addrs.is_empty() {
                                " + listener"
                            } else {
                                ""
                            },
                            h.0,
                            h2.0
                        );
                    }
                    entries.push(PeerEntry {
                        spec: spec.clone(),
                        handle: h,
                        handle_in,
                        auth,
                        gtsm,
                        bfd: None,
                        busy: Arc::new(AtomicBool::new(false)),
                        stop: Arc::new(AtomicBool::new(false)),
                        connector_gen: Arc::new(AtomicU64::new(0)),
                        connector_exited: Arc::new(AtomicU64::new(0)),
                        outbound_lost_collision: Arc::new(AtomicBool::new(false)),
                        admin_down: spec.shutdown.unwrap_or(false),
                        bfd_strict_mode: spec.bfd_strict_mode.unwrap_or(cfg.bfd_strict_mode),
                    })
                }
                Err(e) => {
                    log_error!(
                        Component::Bgp,
                        "peer {}: add_session failed: {}",
                        spec.label(),
                        e
                    );
                    return ExitCode::from(1);
                }
            }
        }
    }

    // The registry is the daemon's live peer set: the inbound gate
    // reads it per accepted connection and the configuration reload
    // rewrites it (add / remove / replace) — see
    // `daemon_peer_reload::BgpReloadContext`.
    let registry: PeerRegistry = Arc::new(RwLock::new(entries));

    // ---- D12.4 observability: filter histograms + session labels. ----
    // The registry exists only when the metrics endpoint is
    // configured — the filter hooks then record per-route evaluation
    // latency into it; without `--metrics-addr` the hooks carry no
    // histogram and the hot path stays free of timing cost.
    let filter_registry: Option<Arc<metrics::FilterMetricsRegistry>> = cfg
        .metrics_addr
        .as_ref()
        .map(|_| Arc::new(metrics::FilterMetricsRegistry::new()));
    // Handle → configured peer label (name / remote / address,
    // whichever the operator wrote). Bidirectional peers carry two
    // sessions per neighbor (RFC 4271 §6.8 collision resolution);
    // the inbound challenger gets an explicit "(inbound)" suffix so
    // the metrics `peer=` label stays readable while the `session=`
    // label keeps the series unique.
    let mut session_label_map: HashMap<u64, String> = HashMap::new();
    for e in registry.read().unwrap().iter() {
        session_label_map.insert(e.handle.0, e.spec.label().to_string());
        if let Some(h2) = e.handle_in {
            session_label_map.insert(h2.0, format!("{} (inbound)", e.spec.label()));
        }
    }

    // ---- Live policy state (route-maps, lists, per-session
    // filters) ----
    // One swap boundary behind two dispatch hooks: the daemon
    // installs the hooks once here, and a configuration reload
    // re-compiles the state and swaps it (see
    // `daemon_peer_reload::BgpReloadContext::reload_peers`) —
    // route-map and filter changes apply without restarting a single
    // session.
    let live_policy: daemon_policy::SharedPolicyState = Arc::new(RwLock::new(Arc::new(
        match daemon_policy::build_live_policy_state(cfg, filter_registry.as_ref(), None, |idx| {
            registry
                .read()
                .unwrap()
                .get(idx)
                .map(|e| (e.handle.0, e.handle_in.map(|h| h.0)))
        }) {
            Ok(state) => state,
            Err(e) => return daemon_policy::policy_error(e),
        },
    )));
    let route_dispatch = daemon_policy::LiveRouteMapDispatch::new(Arc::clone(&live_policy));
    {
        let mut r = router.write().unwrap();
        // The route-map dispatch comes first — the same chain order
        // the static shape had: route-maps, then the router-wide ROA
        // validation hook, then the per-session filter DSL.
        r.hooks_mut().import.push(Box::new(route_dispatch.clone()));
        r.hooks_mut().export.push(Box::new(route_dispatch.clone()));
    }
    if !cfg.route_maps.is_empty() {
        let bound_imports = cfg.peers.iter().filter(|p| p.import.is_some()).count();
        let bound_exports = cfg.peers.iter().filter(|p| p.export.is_some()).count();
        log_info!(
            Component::Policy,
            "policy:      {} route-maps, {} import / {} export bindings",
            cfg.route_maps.len(),
            bound_imports,
            bound_exports
        );
    }

    // ---- ROA / RFC 6811 prefix-origin validation ----
    // Build the table even when `roa_validate` is off so the filter
    // DSL's `roa.state` accessor still works. The table lives in a
    // shared `RoaStore`: the static [[roa]] entries
    // seed the store's config layer and the RTR client thread (below,
    // D2.4) applies cache syncs on top — the filter contexts see both
    // through one snapshot handle.
    let roa_table = match daemon_policy::build_roa_table(cfg) {
        Ok(t) => t,
        Err(e) => return daemon_policy::policy_error(e),
    };
    // Embedded (multi-protocol) mode shares the supervisor's router-wide
    // store so `show roa` / `lr_roa_entries` see the loader-populated
    // table and the Babel filters validate against the same snapshot.
    // Standalone BGP keeps its own store.
    let roa_store = match &host {
        Some(h) => h
            .runtime
            .roa_store
            .clone()
            .unwrap_or_else(|| std::sync::Arc::new(lr_bgp::RoaStore::new())),
        None => std::sync::Arc::new(lr_bgp::RoaStore::new()),
    };
    // Advanced ROA loading: the inline `[[roa]]` tables
    // and the per-source loader threads share one `RoaLayerRegistry`.
    // The registry recomputes the union (deduplicated, sorted) and
    // swaps it into the live `RoaStore` on every change — both at
    // startup (here) and on every SIGHUP-driven reload (below).
    let roa_layer_registry = std::sync::Arc::new(std::sync::Mutex::new(
        daemon_roa_loader::RoaLayerRegistry::new(),
    ));
    {
        let inline = roa_table.entries().to_vec();
        let count = inline.len();
        roa_layer_registry
            .lock()
            .unwrap()
            .replace_inline(inline, &roa_store);
        if count > 0 {
            log_info!(
                Component::Rpki,
                "roa:         {} inline entries, validate={} (action: {})",
                count,
                cfg.roa_validate,
                cfg.roa_invalid_action
            );
        }
    }
    if let Some(cache) = &cfg.rpki.cache {
        log_info!(
            Component::Rpki,
            "rpki:        cache {} (refresh {}s, retry {}s, expire {}s)",
            cache,
            cfg.rpki
                .refresh_interval
                .unwrap_or(lr_bgp::rtr::client::DEFAULT_REFRESH_INTERVAL),
            cfg.rpki
                .retry_interval
                .unwrap_or(lr_bgp::rtr::client::DEFAULT_RETRY_INTERVAL),
            cfg.rpki
                .expire_interval
                .unwrap_or(lr_bgp::rtr::client::DEFAULT_EXPIRE_INTERVAL)
        );
    }
    // Install the import hook whenever `roa_validate` is on AND
    // any source of ROA data exists: inline `[[roa]]` tables, a
    // `[[bgp.roa_source]]` loader, or a `[bgp.rpki]` RTR cache
    // (issue #100 — the loader sources will populate the store
    // asynchronously after startup, so we install the hook before
    // the first load lands).
    let has_roa_data =
        !roa_store.is_empty() || !cfg.roa_sources.is_empty() || cfg.rpki.cache.is_some();
    if cfg.roa_validate && has_roa_data {
        // Install a built-in import hook that drops Invalid routes
        // (or warns + accepts them) before the user-supplied chain.
        // Implemented as a tiny DSL filter so the same code path
        // runs as user-supplied filters.
        let body = match cfg.roa_invalid_action.as_str() {
            "reject" => "if roa.state == \"invalid\" then { reject; } accept;",
            "warn" => "accept;",
            "accept" => "accept;",
            _ => "accept;",
        };
        match lr_policy::filter::compile("__roa_validate", body) {
            Ok(f) => {
                let ctx = std::sync::Arc::new(daemon_policy::DaemonFilterContext::new(
                    std::sync::Arc::clone(&roa_store),
                ));
                let hook = daemon_policy::FilterImportHook {
                    compiled: lr_policy::filter::bytecode::compile(&f),
                    filter: f,
                    ctx,
                    stats: filter_registry
                        .as_ref()
                        .map(|r| r.register(metrics::FilterDirection::Import, "__roa_validate")),
                    // RFC 6811 validation is router-wide: it must run
                    // for every BGP session, not just one peer.
                    sessions: None,
                };
                let mut r = router.write().unwrap();
                r.hooks_mut().import.push(Box::new(hook));
            }
            Err(e) => {
                log_error!(Component::Rpki, "internal ROA filter compile error: {e}");
            }
        }
    }

    // ---- BIRD-like filter DSL ([[filter]] tables). ----
    // The per-session dispatch through the live policy state: bound
    // sessions evaluate their `import_filter` / `export_filter`
    // bodies, everyone else passes through. A reload re-binds by
    // swapping the state.
    {
        let filter_ctx = std::sync::Arc::new(daemon_policy::DaemonFilterContext::new(
            std::sync::Arc::clone(&roa_store),
        ));
        let dispatch = daemon_policy::LiveFilterDispatch::new(
            Arc::clone(&live_policy),
            std::sync::Arc::clone(&filter_ctx),
        );
        let mut r = router.write().unwrap();
        r.hooks_mut().import.push(Box::new(dispatch.clone()));
        r.hooks_mut().export.push(Box::new(dispatch));
        let bound = cfg
            .peers
            .iter()
            .any(|p| p.import_filter.is_some() || p.export_filter.is_some());
        if bound || !cfg.filters.is_empty() {
            // Keep the historical `N compiled, X import / Y export
            // bindings` shape — the interop lab greps it and
            // docs/examples/filter_dsl_roa.md documents it; the
            // per-session dispatch note rides along after the counts.
            let bound_imports = cfg
                .peers
                .iter()
                .filter(|p| p.import_filter.is_some())
                .count();
            let bound_exports = cfg
                .peers
                .iter()
                .filter(|p| p.export_filter.is_some())
                .count();
            log_info!(
                Component::Policy,
                "filters:     {} compiled, {} import / {} export bindings \
                 (per-session dispatch)",
                cfg.filters.len(),
                bound_imports,
                bound_exports
            );
        }
    }

    // ---- RFC 8326 Graceful Session Shutdown (default-on for BGP). ----
    // The community (`GRACEFUL_SHUTDOWN` / `0xFFFF:0000`) is honoured on
    // three surfaces, all gated by the global `[bgp] graceful_shutdown`
    // knob (default on — RFC 8326 §4 frames the receiver procedure as a
    // SHOULD and FRR ships `bgp graceful-shutdown` opt-in; we follow the
    // same split between "honour the signal" (on by default) and
    // "enter maintenance mode" (an operator action, out of scope here)):
    //
    //   §3.1 sender side (export hook) — any route that carries the
    //     community has its LOCAL_PREF set to zero before advertisement,
    //     so receivers prefer alternatives before the session actually
    //     goes down. Per-peer `graceful_shutdown = false` exempts that
    //     neighbor's sessions from the rewrite.
    //   §4.1 receiver side (import hook) — an imported route carrying
    //     the community has its LOCAL_PREF lowered to the RECOMMENDED 0,
    //     which also propagates to downstream iBGP speakers.
    //   §4 best path — a tagged route is the least preferred for its
    //     prefix (set alongside the other global knobs above).
    //
    // All three are idempotent and free for routes without the
    // community. `[bgp] graceful_shutdown = false` skips the hooks and
    // turns the best-path step off — the plain RFC 4271 decision
    // process, with the community inert for selection. Embedders that
    // want a different policy can replace the hook chain.
    if cfg.runs_protocol("bgp") {
        if cfg.graceful_shutdown {
            let exempt_count = gs_exempt_sessions.read().unwrap().len();
            let mut r = router.write().unwrap();
            r.hooks_mut().export.push(Box::new(
                lr_policy::hooks::GracefulShutdownExportHook::with_shared_exempt_sessions(
                    Arc::clone(&gs_exempt_sessions),
                ),
            ));
            r.hooks_mut()
                .import
                .push(Box::new(lr_policy::hooks::GracefulShutdownImportHook::new()));
            drop(r);
            if exempt_count > 0 {
                log_info!(
                    Component::Bgp,
                    "rfc8326:      graceful-shutdown hooks installed (export + import; \
                     {exempt_count} exempt session(s))"
                );
            } else {
                log_info!(
                    Component::Bgp,
                    "rfc8326:      graceful-shutdown hooks installed (export + import)"
                );
            }
        } else {
            log_info!(
                Component::Bgp,
                "rfc8326:      graceful-shutdown disabled ([bgp] graceful_shutdown = false)"
            );
        }
    }

    // ---- RFC 2439 Route Flap Damping (opt-in via [damping]). ----
    // The damping crate shipped in rc.3 as dead code — wiring it into
    // the daemon import chain is. Off by default:
    // RFC 7196 §3 documents that RFC 2439 defaults are harmful on
    // Internet-facing eBGP, so the operator must explicitly opt in
    // with `[damping] enabled = true`. When enabled, the daemon
    // installs a `DampingImportHook` on the import chain and spawns
    // a decay ticker thread that periodically calls
    // `DampingTable::decay_all` so suppressed prefixes re-emerge
    // as the figure-of-merit decays below the reuse threshold.
    //
    // SIGHUP-driven toggle: the hook
    // carries a shared `enabled` flag the reload path flips, so a
    // SIGHUP can turn damping *off* mid-run (the hook pass-throughs
    // and the decay thread exits) and *back on* later (the hook
    // resumes gating and a fresh decay thread is spawned). The
    // shared `Arc<Mutex<Option<DampingController>>>` below is
    // cloned into the reload closure so `reload_config` can
    // transition between `Some` (damping on) and `None` (damping
    // off) without the daemon's I/O paths ever taking the lock.
    let damping_state: Arc<Mutex<Option<DampingController>>> = Arc::new(Mutex::new(None));
    if cfg.damping.enabled {
        let table = match lr_damping::DampingTable::new(cfg.damping.config.clone()) {
            Ok(t) => Arc::new(Mutex::new(t)),
            Err(e) => {
                log_error!(Component::Policy, "rfc2439: refusing [damping] config: {e}");
                return ExitCode::FAILURE;
            }
        };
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
            cfg.damping.config.decay_interval_s,
            Arc::clone(&router),
        );
        *damping_state.lock().unwrap() = Some(DampingController {
            enabled,
            decay_stop,
            table,
            held,
        });
        log_info!(
            Component::Policy,
            "rfc2439:      route flap damping enabled (suppress={}, reuse={}, decay={}s)",
            cfg.damping.config.suppress_threshold,
            cfg.damping.config.reuse_threshold,
            cfg.damping.config.decay_interval_s,
        );
    }

    // ---- Peer-level flap suppression. ----
    // Opt-in via [bgp.peer_health] rollout = "observe" | "shadow" |
    // "shadow-best-path" | "limited" | "full". Installs a
    // PeerHealthImportHook on the import chain and spawns a ticker
    // thread that calls PeerHealthTable::tick every tick_interval_s.
    //
    // In `shadow-best-path` mode, also installs a
    // PeerHealthShadowSelectionHook on the selection chain — it
    // records the divergence between the standard and tiered
    // orderings without affecting routing (issue #99 §Rollout
    // phase 3). The divergence counter is surfaced by
    // `lrctl show peer-health`.
    //
    // A `PeerHealthTableLookup` adapter is installed on the router
    // via `set_peer_health_lookup` so `reselect` can query the
    // **current** per-(peer, AFI/SAFI) tier dynamically (not a
    // stamp frozen at import time) and exclude stale paths from
    // ECMP / add-path.
    //
    // The table Arc is captured into `peer_health_table` so the
    // Runtime (and thus the runtime API's `show peer-health`) can
    // read it.
    let mut peer_health_table: Option<Arc<Mutex<lr_peer_health::PeerHealthTable>>> = None;
    if cfg.peer_health.is_enabled() {
        let mode = cfg.peer_health.rollout_mode();
        let mut ph_cfg = cfg.peer_health.config.clone();
        ph_cfg.rollout = mode;
        let table = Arc::new(Mutex::new(lr_peer_health::PeerHealthTable::new(ph_cfg)));
        let import_hook = lr_policy::hooks::PeerHealthImportHook::new(Arc::clone(&table));
        {
            let mut r = router.write().unwrap();
            r.hooks_mut().import.push(Box::new(import_hook));
            // Install the dynamic peer-health lookup so `reselect`
            // queries the live table for each candidate's current
            // tier and stale state.
            // Shadow modes return L0 from `tier()` so routing is
            // unaffected; the lookup is still installed so
            // `lrctl show peer-health` and the shadow selection hook
            // can observe the internal state.
            let lookup: Arc<dyn PeerHealthLookup> =
                Arc::new(peer_health_view::PeerHealthTableLookup {
                    table: Arc::clone(&table),
                });
            r.set_peer_health_lookup(Some(lookup));
            // In shadow-best-path mode, also install the shadow
            // selection hook that records would-be-best-path
            // divergences. The hook always returns None so the
            // default comparator runs unchanged — routing is
            // unaffected.
            if mode == lr_peer_health::RolloutMode::ShadowBestPath {
                let shadow_hook =
                    lr_policy::hooks::PeerHealthShadowSelectionHook::new(Arc::clone(&table));
                r.hooks_mut().selection.push(Box::new(shadow_hook));
            }
        }
        let tick_interval = cfg.peer_health.config.tick_interval_s;
        let tick_table = Arc::clone(&table);
        std::thread::Builder::new()
            .name("lr-peer-health-tick".into())
            .spawn(move || {
                // TIME BASE: the import hook derives `now_ms` from
                // `route.age_ms` — the router's monotonic
                // milliseconds-since-daemon-start. The ticker must
                // share that base (mirroring the damping decay
                // thread's pattern).
                let base = WallClock::now();
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(tick_interval.max(1)));
                    if let Ok(mut t) = tick_table.lock() {
                        let now_ms = base.elapsed().as_millis() as u64;
                        t.tick(now_ms);
                    }
                }
            })
            .expect("spawn peer-health tick thread");
        log_info!(
            Component::Policy,
            "issue-99:     peer-health flap suppression enabled (rollout={})",
            mode.name(),
        );
        // Hand the table Arc to the Runtime so the API's
        // `show peer-health` can read it. The hook (installed on
        // the router's import chain) holds another clone; the
        // ticker thread holds a third. The local `table` binding
        // is consumed by this move.
        peer_health_table = Some(table);
    }

    // ---- Banner. ----
    // The multi-protocol supervisor already printed the process banner
    // (protocol set, router-id, install, platform); the engine banner
    // then carries only the BGP-specific lines.
    if host.is_none() {
        println!("librouting daemon (lr-daemon)");
    }
    println!("  bgp engine: local AS AS{}", cfg.local_as);
    println!("  router-id:   {}", rid);
    println!(
        "  ebgp policy: {}",
        if cfg.ebgp_policy == "accept-all" {
            "accept-all (RFC 8212 insecure-mode)"
        } else {
            "rfc8212 (default deny-in/deny-out)"
        }
    );
    println!("  peers:       {}", registry.read().unwrap().len());
    for e in registry.read().unwrap().iter() {
        // The collision-group label surfaces whether RFC 4271 §6.8
        // resolution is in play for this peer: a bidirectional peer
        // (handle_in is Some) carries the challenger session that
        // lets two simultaneous dials converge to one Established.
        let direction = if e.handle_in.is_some() {
            "bidirectional"
        } else if e.spec.is_outbound() {
            "outbound"
        } else if e.spec.is_inbound() {
            "inbound"
        } else {
            "any"
        };
        println!(
            "    #{} {} AS{} ({})",
            e.handle.0,
            e.label(),
            cfg.effective_peer_as(&e.spec),
            direction,
        );
    }
    println!("  networks:    {:?}", cfg.networks);
    println!("  install:     {}", cfg.install_kernel);
    println!(
        "  ebgp:        policy={} enforce_first_as={} compare_routerid={}",
        cfg.ebgp_policy, cfg.enforce_first_as, cfg.bestpath_compare_routerid
    );
    println!("  ipv4-unicast: default={}", cfg.default_ipv4_unicast);
    let allowas_label = if cfg.allow_local_as == u32::MAX {
        "any".to_string()
    } else {
        cfg.allow_local_as.to_string()
    };
    println!("  allow-local-as: {}", allowas_label);
    println!("  soft-reconfig-in: {}", cfg.soft_reconfig_inbound);
    {
        // Exchange plane posture at startup (feature `exchange-plane`
        // builds only; a feature-less binary fails earlier on the flag).
        let xp = cfg.exchange_plane || cfg.peers.iter().any(|p| p.exchange_plane == Some(true));
        println!(
            "  exchange-plane: {}{}",
            if xp { "on" } else { "off" },
            if cfg.exchange_plane_keys.is_empty() {
                String::new()
            } else {
                format!(" ({} key(s))", cfg.exchange_plane_keys.len())
            }
        );
    }
    {
        // RFC 7752 BGP-LS posture. The
        // banner mirrors the exchange-plane line: shows the master
        // toggle, the speaker identity (AS, BGP-LS ID) and the area
        // subset (or "(all)" when the operator left `areas` empty).
        if cfg.bgp_ls.enabled {
            let as_n = cfg.bgp_ls.effective_as_number(cfg.local_as);
            let areas = if cfg.bgp_ls.areas.is_empty() {
                "(all)".to_string()
            } else {
                cfg.bgp_ls
                    .areas
                    .iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            // The Instance-ID surfaces in the banner only when the
            // operator pinned a non-zero value (RFC 9552 §3.2's
            // single-instance default of 0 is the no-news case and
            // stays out of the banner so the default `--bgp-ls`
            // output stays byte-identical to the previous form).
            if cfg.bgp_ls.bgp_ls_instance_id != 0 {
                println!(
                    "  bgp-ls:       on (AS={} BGP-LS-ID={} Instance-ID={} areas={})",
                    as_n, cfg.bgp_ls.bgp_ls_id, cfg.bgp_ls.bgp_ls_instance_id, areas
                );
            } else {
                println!(
                    "  bgp-ls:       on (AS={} BGP-LS-ID={} areas={})",
                    as_n, cfg.bgp_ls.bgp_ls_id, areas
                );
            }
        } else {
            println!("  bgp-ls:       off");
        }
    }
    println!("  platform:    {}", lr_osroute::PLATFORM_NAME);

    // Locally originated networks. The string list is kept around so
    // reloads can diff old vs new (SIGHUP / runtime API `reload`).
    let current_networks = Arc::new(Mutex::new(network_reload_state(cfg)));
    {
        let mut r = router.write().unwrap();
        for net in &cfg.networks {
            match Prefix::from_str(net) {
                Ok(p) => {
                    let (p, family) = originate_family_for(p);
                    let nh = originate_next_hop(cfg, family);
                    // (defects.txt L75): FRR `network PREFIX
                    // route-map NAME` qualifier. Look up the per-network
                    // route-map in `[[bgp.network_route_map]]` and apply
                    // it at origination (RFC 4271 §9.1.2.1 — set
                    // actions rewrite the route before it enters the
                    // Loc-RIB; deny verdict suppresses origination).
                    // When no route-map is configured for this prefix,
                    // `originate_family` keeps the historical
                    // behaviour (route installed with default
                    // attributes). The finalize step already
                    // guaranteed that a referenced route-map name
                    // exists, so a missing lookup here is a daemon bug.
                    let route_map_name = cfg
                        .network_route_maps
                        .iter()
                        .find(|nr| nr.prefix.as_deref() == Some(net))
                        .and_then(|nr| nr.route_map.as_deref());
                    if let Some(name) = route_map_name {
                        let rm = live_policy.read().unwrap().route_map(name);
                        if let Some(rm) = rm {
                            match r.originate_family_with_route_map(
                                p,
                                family,
                                nh,
                                &rm,
                                &route_dispatch as &dyn lr_policy::action::MatchResolver,
                            ) {
                                Some(_) => log_info!(
                                    Component::Bgp,
                                    "originating {} (route-map {})",
                                    p,
                                    name
                                ),
                                None => log_info!(
                                    Component::Bgp,
                                    "network {} suppressed by route-map {} (deny verdict)",
                                    p,
                                    name
                                ),
                            }
                        } else {
                            // finalize_network_route_maps rejects unknown
                            // route-map names at startup; this branch is
                            // a daemon bug — fall back to plain
                            // origination so the route still lands.
                            r.originate_family(p, family, nh);
                            log_error!(
                                Component::Bgp,
                                "network {}: route-map '{}' not found in PolicySet \
                                 (originate unchanged; finalize should have caught this)",
                                p,
                                name
                            );
                        }
                    } else {
                        r.originate_family(p, family, nh);
                        log_info!(Component::Bgp, "originating {}", p);
                    }
                }
                Err(_) => log_error!(Component::Bgp, "invalid network '{}'", net),
            }
        }
        // RFC 8277 labelled networks: each entry is "<prefix> <labels>"
        // where labels is a comma-separated list of 20-bit values. The
        // family is derived from the prefix (v4 → IPV4_LABELED_UNICAST,
        // v6 → IPV6_LABELED_UNICAST). Requires `mp-family
        // ipv4-labeled-unicast` (or v6) on the peer to be advertised.
        for entry in &cfg.labeled_networks {
            match parse_labeled_network(entry) {
                Ok((p, labels)) => {
                    let family = match p.addr {
                        IpAddr::V4(_) => NlriFamily::IPV4_LABELED_UNICAST,
                        IpAddr::V6(_) => NlriFamily::IPV6_LABELED_UNICAST,
                    };
                    let nh = originate_next_hop(cfg, family);
                    r.originate_labeled(p, family, labels, nh);
                    log_info!(Component::Bgp, "originating labelled {}", p);
                }
                Err(msg) => log_error!(
                    Component::Bgp,
                    "invalid labeled_network '{}': {}",
                    entry,
                    msg
                ),
            }
        }
        // MRT feed (issue #101 "Benchmark Based on Real Data" feed
        // path): install every route from a TABLE_DUMP_V2 RIB dump
        // into the Loc-RIB, preserving the dump's path attributes.
        // The daemon's existing BGP export path advertises them to
        // peers as if learned from a session; the harness in
        // `tests/bench/real_data.sh` uses this to feed a real
        // public routing table to a reference implementation for
        // cross-implementation comparison.
        if let Some(mrt_path) = cfg.mrt_feed.as_deref() {
            match crate::mrt_feed::load(mrt_path, cfg.mrt_feed_cap, 1) {
                Ok(feed) => {
                    let rib = r.rib_handle();
                    let installed = crate::mrt_feed::install(&rib, &feed);
                    log_info!(
                        Component::Daemon,
                        "mrt-feed: {} prefix(es), {} path(s) installed from {} \
                         ({} entries in dump)",
                        feed.sets.len(),
                        installed,
                        mrt_path,
                        feed.dump_paths
                    );
                }
                Err(e) => {
                    log_error!(
                        Component::Daemon,
                        "mrt-feed: failed to load {}: {}",
                        mrt_path,
                        e
                    );
                }
            }
        }
    }

    let running = match &host {
        Some(h) => Arc::clone(&h.runtime.running),
        None => Arc::new(AtomicBool::new(true)),
    };
    // The supervisor's shared ticker waits on this counter at shutdown
    // when the BGP engine is embedded; standalone owns both sides.
    let live_sessions = match &host {
        Some(h) => Arc::clone(&h.live_sessions),
        None => Arc::new(AtomicUsize::new(0)),
    };

    // ---- BFD fast-fail supervisor (RFC 5880/5881/5883, W1.3). ----
    // One session per `bfd = true` peer; a BFD Down tears the BGP
    // session immediately instead of waiting out the hold timer.
    // Fails closed: configured BFD that cannot bind is fatal. The
    // supervisor handle stays alive for the configuration reload
    // (peer membership and timer re-pointing ride its command
    // channel).
    let bfd_supervisor = Arc::new(Mutex::new(daemon_bfd::BfdSupervisor::new(
        cfg.bfd_min_tx_ms,
        cfg.bfd_min_rx_ms,
        cfg.bfd_multiplier,
        Arc::clone(&running),
    )));
    {
        // Validation first (fail closed before any bind), then the
        // adds — the same two-phase shape the reload runs.
        for entry in registry.read().unwrap().iter() {
            if !cfg.effective_bfd(&entry.spec) {
                continue;
            }
            let Some(peer_ip) = expected_peer_ip(&entry.spec) else {
                log_error!(
                    Component::Bfd,
                    "peer {}: bfd requires a resolvable peer address \
                     ('remote' host or 'address')",
                    entry.label()
                );
                return ExitCode::from(2);
            };
            if dial_local_address(cfg, &entry.spec, peer_ip.is_ipv6()).is_none() {
                log_error!(
                    Component::Bfd,
                    "peer {}: bfd requires a local address of the peer's \
                     family (--local-address / local_address; \
                     local_address_v6 for an IPv6 peer)",
                    entry.label()
                );
                return ExitCode::from(2);
            }
        }
        // The snapshot breaks the lock chain: the write-back below
        // must not run under the read guard (the registry RwLock is
        // not re-entrant — a write under a live read guard on the
        // same thread deadlocks the startup).
        let snapshot: Vec<PeerEntry> = registry.read().unwrap().clone();
        let bfd_count = snapshot
            .iter()
            .filter(|e| cfg.effective_bfd(&e.spec))
            .count();
        if bfd_count > 0 {
            log_info!(
                Component::Bfd,
                "{} session(s), min tx {} ms, min rx {} ms, multiplier {}",
                bfd_count,
                cfg.bfd_min_tx_ms,
                cfg.bfd_min_rx_ms,
                cfg.bfd_multiplier
            );
            let mut assigned: Vec<(String, daemon_bfd::BfdFlags)> = Vec::new();
            {
                let mut supervisor = bfd_supervisor.lock().unwrap();
                for entry in &snapshot {
                    if !cfg.effective_bfd(&entry.spec) {
                        continue;
                    }
                    let peer_ip = expected_peer_ip(&entry.spec).expect("validated above");
                    let local_ip = dial_local_address(cfg, &entry.spec, peer_ip.is_ipv6())
                        .expect("validated above");
                    let spec = daemon_bfd::BfdPeerSpec {
                        label: entry.label().to_string(),
                        peer_ip: to_std_ip(peer_ip),
                        local_ip: to_std_ip(local_ip),
                        mode: if cfg.effective_bfd_multihop(&entry.spec) {
                            lr_osroute::bfd_transport::BfdMode::Multihop
                        } else {
                            lr_osroute::bfd_transport::BfdMode::SingleHop
                        },
                    };
                    match supervisor.add_peer(spec) {
                        Ok(flags) => assigned.push((entry.label().to_string(), flags)),
                        Err(e) => {
                            log_error!(Component::Bfd, "{e}");
                            return ExitCode::from(1);
                        }
                    }
                }
            }
            for (label, flags) in assigned {
                registry
                    .write()
                    .unwrap()
                    .iter_mut()
                    .find(|e| e.label() == label)
                    .expect("the entry exists")
                    .bfd = Some(flags);
            }
        }
    }

    // Whether this engine is embedded in the multi-protocol
    // supervisor (computed before the `match host` below moves fields
    // out of it).
    let embedded = host.is_some();

    // The reactor spawns before the Runtime so the reload context can
    // carry it (the session pump, the close handshake and the listener
    // detach/attach all ride its submission channel).
    let reactor = bgp_reactor::BgpReactor::spawn(Arc::clone(&router), Arc::clone(&running));

    // The session-label map moves into whichever Runtime this engine
    // uses; the Arc is created here so the reload context can share
    // it.
    let session_labels_arc = Arc::new(Mutex::new(session_label_map));

    // Engine-level reload closures. The BGP engine registers its
    // peer-set reload below (after the reload context exists); the
    // standalone daemon's reload closure and the multi-protocol
    // supervisor's shared one both drain this registry after the
    // fresh configuration validates.
    let engine_reloads_cell: Arc<Mutex<Vec<EngineReloadFn>>> = Arc::new(Mutex::new(Vec::new()));

    // ---- Runtime: standalone builds its own (reload over its own
    // router, empty status lines); an embedded engine shares the
    // supervisor's runtime — one running flag, one reload closure, one
    // status registry for the whole combination.
    // RPKI-RTR cache client ([bgp.rpki], RFC 8210 —):
    // one thread per configured cache, syncing ROA deltas into the
    // shared store. The handle is created before the runtime so the
    // API `status` command can render the live state; the thread uses
    // the same running flag as the rest of the daemon.
    let rpki = cfg.rpki.cache.as_ref().map(|cache| {
        daemon_rpki::spawn_rpki(
            std::sync::Arc::clone(&roa_store),
            cache.clone(),
            cfg.rpki
                .refresh_interval
                .unwrap_or(lr_bgp::rtr::client::DEFAULT_REFRESH_INTERVAL),
            cfg.rpki
                .retry_interval
                .unwrap_or(lr_bgp::rtr::client::DEFAULT_RETRY_INTERVAL),
            cfg.rpki
                .expire_interval
                .unwrap_or(lr_bgp::rtr::client::DEFAULT_EXPIRE_INTERVAL),
            Arc::clone(&running),
        )
    });
    // Advanced ROA loading: one thread per configured
    // `[[bgp.roa_source]]` entry. Each thread reads / fetches its
    // source on the configured cadence, parses the body with the
    // source's format, and feeds the entries to the shared
    // `RoaLayerRegistry`. The registry recomputes the union and
    // atomically swaps the merged table into the live `RoaStore`
    // (the same snapshot discipline the RTR client upholds per
    // sync). The handles stay alive across SIGHUP reloads (the
    // operator may reconfigure the source list); the reload path
    // sends `Repoint` / `Shutdown` commands through the control
    // channels.
    let roa_loader_handles: Vec<daemon_roa_loader::RoaLoaderHandle> = cfg
        .roa_sources
        .iter()
        .cloned()
        .map(|spec| {
            daemon_roa_loader::spawn_roa_loader(
                spec,
                std::sync::Arc::clone(&roa_store),
                std::sync::Arc::clone(&roa_layer_registry),
                Arc::clone(&running),
            )
        })
        .collect();
    if !roa_loader_handles.is_empty() {
        log_info!(
            Component::Rpki,
            "roa-source:  {} source{} configured",
            roa_loader_handles.len(),
            if roa_loader_handles.len() == 1 {
                ""
            } else {
                "s"
            }
        );
    }
    let runtime = match &host {
        Some(h) => {
            // Embedded (multi-protocol supervisor): hand the D12.4
            // observability state to the supervisor's runtime before
            // reporting Started — it spawns the metrics endpoint only
            // after every engine is up, so the registry and labels are
            // in place by the first scrape.
            *h.runtime.filter_metrics.lock().unwrap() = filter_registry.clone();
            *h.runtime.session_labels.lock().unwrap() = session_labels_arc.lock().unwrap().clone();
            Arc::clone(&h.runtime)
        }
        None => {
            // daemon-wide drain: install the drain gate on the
            // router's import chain BEFORE the Runtime takes ownership
            // of the Arc. Returns None in immediate mode.
            let shutdown = build_shutdown(cfg, &router);
            Arc::new(Runtime {
                event_bus: lr_router::event_bus::EventBus::new(),
                kernel_mirror: std::sync::OnceLock::new(),
                reload_gate: Arc::new(Mutex::new(())),
                reload: Arc::new({
                    let router = Arc::clone(&router);
                    let current_networks = Arc::clone(&current_networks);
                    let config_path = cfg.config_path.clone();
                    let config_dialect = cfg.config_dialect.clone();
                    let roa_store = Arc::clone(&roa_store);
                    let rpki = rpki.clone();
                    let roa_layer_registry = Arc::clone(&roa_layer_registry);
                    let roa_loader_handles = roa_loader_handles.clone();
                    let damping_state = Arc::clone(&damping_state);
                    let peer_health_table_reload = peer_health_table.clone();
                    let engine_reloads = Arc::clone(&engine_reloads_cell);
                    move || {
                        let engines = engine_reloads.lock().unwrap().clone();
                        let mut lines = reload_config(
                            config_path.as_deref(),
                            config_dialect.as_deref(),
                            &router,
                            &current_networks,
                            Some(&roa_store),
                            rpki.as_ref(),
                            Some(&roa_layer_registry),
                            &roa_loader_handles,
                            Some(&damping_state),
                            peer_health_table_reload.as_ref(),
                            &engines,
                        );
                        // The BGP engine reloads the peer set per unit
                        // (add / remove / replace with an RFC 4486 §4.1
                        // Cease; policy swaps in place), and a
                        // speaker-identity change (local AS / router-id)
                        // is applied as one daemon-wide unit: every
                        // session restarts with the fresh identity, the
                        // safety net re-points and the BGP-LS driver
                        // follows — the daemon process keeps running.
                        lines.push(
                            "reload: note: peer, auth, BFD and policy changes applied per unit; \
                             a local AS or router-id change restarts every session with the \
                             fresh identity"
                                .into(),
                        );
                        lines
                    }
                }),
                router,
                running: Arc::clone(&running),
                status_lines: Arc::new({
                    let rpki = rpki.clone();
                    let roa_loader_handles = roa_loader_handles.clone();
                    move || {
                        let mut lines = match &rpki {
                            Some(h) => vec![h.status_line()],
                            None => Vec::new(),
                        };
                        for handle in &roa_loader_handles {
                            lines.push(handle.status_line());
                        }
                        lines
                    }
                }),
                roa_len: Some(Arc::new({
                    let roa_store = Arc::clone(&roa_store);
                    move || roa_store.len()
                })),
                roa_store: Some(Arc::clone(&roa_store)),
                peer_health_table,
                filter_metrics: Mutex::new(filter_registry.clone()),
                session_labels: Arc::clone(&session_labels_arc),
                engine_reloads: Arc::new(Mutex::new(Vec::new())),
                protocol_views: Arc::new(crate::proto_views::ProtoViews::new()),
                shutdown,
                speaker_identity: RwLock::new((cfg.local_as, cfg.router_id.clone())),
            })
        }
    };

    // --- Ticker thread: pump the router clock every 50 ms. It is the
    // daemon's sole event publisher — it drains `poll_events`, logs
    // and publishes to the event bus, and the kernel-mirror thread
    // (subscribed to that bus) does the kernel route I/O off the
    // router lock — so the Loc-RIB event order cannot be shuffled
    // across sessions. ---
    // Embedded: the supervisor already spawned one shared ticker (and
    // fed it our live-session counter via the host).
    //
    // The BGP-LS driver lives behind a shared slot (standalone:
    // created here; embedded: the supervisor's slot arrives through
    // the host) so the reload context below can swap it on a
    // speaker-identity change without restarting the ticker.
    let bgp_ls_slot: Arc<Mutex<Option<BgplsDriver>>> = match &host {
        Some(h) => Arc::clone(&h.bgp_ls_slot),
        None => Arc::new(Mutex::new(
            cfg.bgp_ls
                .enabled
                .then(|| BgplsDriver::new(&cfg.bgp_ls, cfg.local_as)),
        )),
    };
    let mut ticker: Option<thread::JoinHandle<()>> = None;
    if host.is_none() {
        ticker = Some(
            match spawn_ticker(
                &runtime,
                cfg,
                Arc::clone(&live_sessions),
                Arc::clone(&bgp_ls_slot),
            ) {
                Ok(handle) => handle,
                Err(e) => return daemon_policy::policy_error(e),
            },
        );
    }

    // ---- Listeners (inbound), if configured. ----
    // Legacy mode (no [[peer]] tables, a single peer): every listener
    // accepts any connection on session #1, and `--listen` wins over
    // `--peer` exactly as the historical daemon did. Explicit mode:
    // inbound connections are matched to peers by source address.
    // Each `listen_addr` entry gets its own bound, armed socket — one
    // speaker can serve several addresses at once.
    let strict_inbound = cfg.explicit_peers || cfg.peers.len() > 1;
    let mut listeners: Vec<(std::net::TcpListener, String)> = Vec::new();
    // The serving listeners' armed identity — recorded once here and
    // handed to the reload context below, so the reload's diff and
    // restore work from exactly what startup armed, never a
    // re-derivation that could drift from it. Entry `i` pairs with
    // `listeners[i]`; the reactor slot id is filled in when the
    // listener is attached (the attach confirms the registration).
    let mut armed_listeners: Vec<daemon_peer_reload::ArmedListener> = Vec::new();
    if !cfg.listen_addrs.is_empty() {
        // Fail closed: if session authentication is configured but cannot
        // be armed on a listener (missing kernel support, bad key), stop
        // instead of accepting unauthenticated connections. All inbound
        // peers must share one auth configuration — heterogeneous
        // listener keys are future work. One derivation arms every
        // listener socket, exactly like the reload's re-arm.
        let inbound_auth = match listener_auth(cfg, &registry.read().unwrap()) {
            Ok(a) => a,
            Err(e) => {
                log_error!(Component::Daemon, "session auth arming failed: {e}");
                return ExitCode::from(1);
            }
        };
        // RFC 5082 GTSM: arm each listener with the min-TTL filter. Fail
        // closed when the kernel does not support IP_MINTTL — running
        // without the filter would defeat the purpose of configuring
        // GTSM. Like auth, the filter is listener-wide.
        let inbound_gtsm = listener_gtsm(cfg, &registry.read().unwrap());
        // Two listen addresses that share one kernel bind slot cannot
        // both serve (a wildcard and a specific address on the same
        // port, a wildcard IPv6 pair with the IPv4 port): refuse the
        // whole table before any socket is bound, naming the pair.
        let resolved: Vec<(String, std::net::SocketAddr)> = cfg
            .listen_addrs
            .iter()
            .filter_map(|a| resolve(a).map(|sa| (a.clone(), sa)))
            .collect();
        for (i, (addr, sockaddr)) in resolved.iter().enumerate() {
            if let Some((other, _)) = resolved[i + 1..]
                .iter()
                .find(|(_, other_sa)| listeners_overlap(*sockaddr, *other_sa))
            {
                log_error!(
                    Component::Daemon,
                    "listen addresses {addr} and {other} overlap (same kernel bind slot); \
                     configure non-overlapping addresses"
                );
                return ExitCode::from(1);
            }
        }
        for listen_addr in cfg.listen_addrs.clone() {
            let sockaddr = match resolve(&listen_addr) {
                Some(a) => a,
                None => {
                    log_error!(Component::Daemon, "cannot resolve {listen_addr}");
                    return ExitCode::from(1);
                }
            };
            let l = match bind_tcp_reuse(sockaddr) {
                Ok(l) => l,
                Err(e) => {
                    log_error!(Component::Daemon, "bind {listen_addr} failed: {e}");
                    return ExitCode::from(1);
                }
            };
            log_info!(Component::Daemon, "listening on {listen_addr}");
            if let Err(e) = lr_osroute::tcp_auth::arm_listener(&l, &inbound_auth) {
                log_error!(Component::Daemon, "session auth arming failed: {e}");
                return ExitCode::from(1);
            }
            if !inbound_gtsm.is_disabled() {
                if let Err(e) = lr_osroute::gtsm::arm_listener_gtsm(&l, &inbound_gtsm) {
                    log_error!(Component::Daemon, "GTSM arming failed: {e}");
                    return ExitCode::from(1);
                }
            }
            if let Err(e) = l.set_nonblocking(true) {
                log_error!(Component::Daemon, "cannot set listener non-blocking: {e}");
                return ExitCode::from(1);
            }
            listeners.push((l, listen_addr));
        }
        if !inbound_auth.is_none() {
            log_info!(
                Component::Daemon,
                "session auth armed ({})",
                inbound_auth.describe()
            );
        }
        if !inbound_gtsm.is_disabled() {
            log_info!(Component::Daemon, "GTSM armed ({inbound_gtsm})");
        }
        armed_listeners = listeners
            .iter()
            .map(|(_, addr)| daemon_peer_reload::ArmedListener {
                addr: addr.clone(),
                auth: inbound_auth.clone(),
                gtsm: inbound_gtsm,
                id: usize::MAX, // filled in at the attach below
            })
            .collect();
    }

    // Privileged work is done (the listeners, BFD raw sockets and any
    // TCP-MD5/GTSM arming happened above). Standalone: drop root, then
    // create the management socket as the reduced user. Embedded: the
    // same two steps happen in the supervisor — report readiness and
    // block on the startup gate so every engine binds before the drop
    // and no connector dials before the API socket exists.
    let has_listeners = !listeners.is_empty();
    let standalone = host.is_none();
    match host {
        None => {
            if let Err(e) = do_privdrop(cfg) {
                log_error!(Component::Daemon, "{e}");
                return ExitCode::from(1);
            }
            if let Err(e) = spawn_api(cfg, &runtime) {
                log_error!(Component::Api, "{e}");
                return ExitCode::from(1);
            }
            if let Err(e) = spawn_metrics(cfg, &runtime) {
                log_error!(Component::Metrics, "{e}");
                return ExitCode::from(1);
            }
        }
        Some(h) => {
            let _ = h.report.send(EngineReport::Started);
            if h.gate.wait().is_err() {
                // A sibling engine failed startup; the supervisor
                // already reported it and returns that engine's code.
                log_error!(Component::Bgp, "bgp engine startup aborted");
                return ExitCode::SUCCESS;
            }
        }
    }

    // ---- BGP session reactor (ROADMAP async-I/O, first slice) ----
    // One event loop drives every established BGP session: the
    // listener and the connectors submit their connected sockets and
    // the reactor pumps them with readiness events, replacing the
    // thread-per-socket model whose 200 ms read timeout was the poll
    // cadence. See `bgp_reactor.rs` for the design. (The reactor
    // spawns before the Runtime — the reload context carries it.)

    // ---- Configuration reload context (issue #101). ----
    // Everything the peer-level reload drives: the live registry, the
    // reactor, the BFD supervisor handle, the policy swap boundary,
    // the RFC 8326 exemption set, the session labels and the listener
    // state. Built once here; the engine reload closure below and (in
    // multi-protocol mode) the supervisor's daemon-wide reload both
    // reach it through the engine registry.
    {
        let strict_inbound = cfg.explicit_peers || cfg.peers.len() > 1;
        // Attach the startup listeners first: the attach confirms
        // each registration (the reactor's own acknowledgement) and
        // returns the slot id the armed identity records, so the
        // reload context is handed exactly what serves — the same
        // record-what-was-armed rule the bind path follows.
        for (i, (listener, _addr)) in listeners.into_iter().enumerate() {
            let gate = build_inbound_gate(
                Arc::clone(&registry),
                strict_inbound,
                Arc::clone(&live_sessions),
            );
            match reactor.attach_listener(listener, gate) {
                Ok(id) => armed_listeners[i].id = id,
                Err(e) => {
                    // The reactor thread is gone — the daemon is
                    // exiting anyway (the connectors' completions see
                    // the same).
                    log_error!(Component::Bgp, "listener attach: {e}");
                }
            }
        }
        let router_for_reload = Arc::clone(&runtime.router);
        let reload_ctx: Arc<daemon_peer_reload::BgpReloadContext> =
            Arc::new(daemon_peer_reload::BgpReloadContext {
                rid: Mutex::new(rid),
                bgp_ls_slot: Arc::clone(&bgp_ls_slot),
                router: router_for_reload,
                runtime: Arc::clone(&runtime),
                registry: Arc::clone(&registry),
                reactor: reactor.clone(),
                bfd: Arc::clone(&bfd_supervisor),
                policy: Arc::clone(&live_policy),
                gs_exempt: Arc::clone(&gs_exempt_sessions),
                session_labels: Arc::clone(&session_labels_arc),
                live_sessions: Arc::clone(&live_sessions),
                listeners: Mutex::new(armed_listeners),
                strict_inbound,
                current_config: Arc::new(Mutex::new(cfg.clone())),
                // Startup handed out collision groups `1..=N`; the
                // reload allocator continues from there and never
                // reuses a value (see `BgpReloadContext`'s field doc).
                next_collision_group: std::sync::atomic::AtomicU64::new(cfg.peers.len() as u64),
            });
        let ctx = Arc::clone(&reload_ctx);
        // What the engine actually runs damping with. The standalone
        // daemon re-syncs damping through `reload_config`'s
        // `damping_state`; the embedded engine does not surface its
        // controller to the supervisor, so an embedded reload reports
        // the change it cannot apply instead of staying silent (the
        // operator sees why the fresh `[damping]` block has no effect
        // until a restart).
        let damping_at_start = Arc::new(Mutex::new(cfg.damping.clone()));
        let embedded_reload_note = embedded;
        let engine_reload: EngineReloadFn =
            Arc::new(move |fresh: &DaemonConfig| -> Result<Vec<String>, String> {
                let lines = ctx.reload_peers(fresh)?;
                let mut out = lines;
                if embedded_reload_note {
                    let applied = damping_at_start.lock().unwrap();
                    if *applied != fresh.damping {
                        out.push(
                            "reload: [damping] changed but the multi-protocol daemon keeps the \
                             damping block it started with (a per-engine damping reload is \
                             not supported) — restart the daemon to apply it"
                                .into(),
                        );
                    }
                }
                // The config as last applied becomes the next diff
                // base. `reload_peers` validated the fresh table; the
                // daemon-level sections (networks, statics, ROA…)
                // validated before it ran.
                *ctx.current_config.lock().unwrap() = fresh.clone();
                Ok(out)
            });
        // Standalone: the daemon's own reload closure reads the local
        // cell. Embedded: the supervisor's daemon-wide reload drains
        // the shared runtime's registry.
        engine_reloads_cell
            .lock()
            .unwrap()
            .push(engine_reload.clone());
        if embedded {
            runtime.engine_reloads.lock().unwrap().push(engine_reload);
        }
    }

    // ---- Outbound connectors: one thread per remote peer. ----
    // Legacy listen precedence: with a single peer and --listen, the
    // historical daemon ignored --peer entirely (listen mode wins).
    let legacy_listen_only = !strict_inbound && has_listeners;
    if !legacy_listen_only {
        // Source-address compatibility diagnostic: ask the kernel what
        // source IP it would use to reach each outbound peer, and warn
        // at startup when the configured `local_address` is not on the
        // kernel's chosen egress interface. On Windows this is the
        // Strong Host Model symptom — the kernel silently overrides the
        // configured source, the peer sees a TCP from an address it
        // does not expect, and the session bounces with Cease /
        // Connection Collision Resolution (RFC 4486 subcode 7) forever.
        // The diagnostic is a hint, not a gate; the daemon still dials.
        for entry in registry.read().unwrap().iter() {
            if !entry.spec.is_outbound() {
                continue;
            }
            diagnose_source_address(cfg, entry);
        }
        let snapshot: Vec<PeerEntry> = registry.read().unwrap().clone();
        for entry in &snapshot {
            if !entry.spec.is_outbound() {
                continue;
            }
            // FRR `neighbor X shutdown` / BIRD `disabled`: the peer is
            // administratively down. Do NOT spawn the connector — the
            // peer neither dials out nor accepts inbound (the listener
            // gate below). The connector's own loop reads the spec
            // again on every iteration, but never starting the thread
            // keeps the OS resource cost at zero and avoids a busy
            // connect-fail loop. The startup banner prints one line so
            // the operator sees the admin-down state in `lrctl status`
            // output.
            if entry.admin_down {
                log_info!(
                    Component::Bgp,
                    "peer {}: admin-down (shutdown = true); connector stays passive",
                    entry.label()
                );
                continue;
            }
            spawn_connector(&runtime, &reactor, entry, cfg, Arc::clone(&live_sessions));
        }
    }

    // ---- Main thread: supervise; the reactor owns every session
    // and, when configured, the listeners (attached above, inside the
    // reload-context block, so their slot ids are recorded on the
    // armed identities the reload diffs against). ----
    if !has_listeners
        && !registry
            .read()
            .unwrap()
            .iter()
            .any(|e| e.spec.is_outbound())
    {
        log_info!(
            Component::Daemon,
            "no --peer/--listen given; idling (tick loop only)"
        );
    }
    wait_for_shutdown(&runtime);

    // Give live session threads a bounded grace period to flush their
    // close NOTIFICATIONs (RFC 4271 §6.4) before the process exits.
    let deadline = WallClock::now() + Duration::from_secs(3);
    while live_sessions.load(Ordering::Relaxed) > 0 && WallClock::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    // Join the ticker before the process exits (the pre-wiring shape
    // dropped its handle, so the final drain's kernel cleanup raced
    // the exit). A joined ticker guarantees the flush_rib_for_shutdown
    // withdrawals were published; the bus handshake then waits for
    // the kernel-mirror thread to apply them before returning —
    // bgp_shutdown_cleanup asserts exactly that.
    // Embedded engines never do either: the supervisor owns the shared
    // ticker and closes the shared bus after every engine joined.
    if let Some(t) = ticker.take() {
        let _ = t.join();
        runtime.shutdown_event_bus();
    } else if standalone {
        // A standalone daemon whose ticker was never spawned (startup
        // failed after the runtime existed): close the bus anyway so
        // any subscriber exits rather than waiting on a dead daemon.
        runtime.shutdown_event_bus();
    }
    log_info!(Component::Daemon, "shutdown complete");
    ExitCode::SUCCESS
}

/// The MP-BGP families one peer's session carries, resolving every
/// per-peer override against the `[bgp]` globals — the exact list
/// `build_session_config` advertises in the OPEN. Shared by the
/// session builder and the reload's RFC 2918 refresh fan-out so the
/// two can never drift apart.
fn peer_effective_families(g: &DaemonConfig, p: &PeerSpec) -> Vec<NlriFamily> {
    // RFC 4760 MP-BGP: build the family list from the effective config.
    // Recognised names: `ipv4-unicast`, `ipv6-unicast`,
    // `ipv4-labeled-unicast` (RFC 8277), `ipv6-labeled-unicast`
    // (RFC 8277); unknown names are logged and dropped.
    //
    // FRR `bgp default ipv4-unicast`: when on (the default —
    // matches FRR and BIRD's MP-BGP capability requirement), ensure
    // IPV4_UNICAST is in the family list so the MP-BGP capability
    // advertises it (BIRD 2 refuses the session without a matching
    // capability). When off, IPV4_UNICAST must be added explicitly to
    // the peer's `mp_families` to be advertised and processed — the
    // FRR `no bgp default ipv4-unicast` posture. The router's FSM
    // additionally gates legacy-section IPv4 NLRI on the same flag
    // (see `PeerConfig::ipv4_unicast_active`).
    let effective_default_ipv4 = p.default_ipv4_unicast.unwrap_or(g.default_ipv4_unicast);
    let families_cfg = p.mp_families.as_ref().unwrap_or(&g.mp_families);
    let mut families = Vec::new();
    for name in families_cfg {
        match name.as_str() {
            "ipv4-unicast" => families.push(NlriFamily::IPV4_UNICAST),
            "ipv6-unicast" => families.push(NlriFamily::IPV6_UNICAST),
            "ipv4-labeled-unicast" => families.push(NlriFamily::IPV4_LABELED_UNICAST),
            "ipv6-labeled-unicast" => families.push(NlriFamily::IPV6_LABELED_UNICAST),
            // RFC 7752 BGP-LS Link-State family.
            // When the operator opts in via `--bgp-ls` / `[bgp_ls]` /
            // `--mp-family bgp-ls`, advertise the AFI=16388 / SAFI=71
            // family on this session. The projection driver (running in
            // the ticker thread) sends incremental UPDATEs as the OSPF
            // LSDB moves; the family advertisement alone is what makes
            // the session a BGP-LS speaker.
            "bgp-ls" => families.push(NlriFamily::BGP_LS),
            other => log_warn!(
                Component::Bgp,
                "peer {}: unknown mp_family '{}' (skipped)",
                p.label(),
                other
            ),
        }
    }
    if effective_default_ipv4 && !families.contains(&NlriFamily::IPV4_UNICAST) {
        // Implicit IPv4 unicast (RFC 4271 default + BIRD capability
        // requirement). Insert at the front so explicit families
        // listed by the operator stay in their original order.
        families.insert(0, NlriFamily::IPV4_UNICAST);
    }
    // RFC 7752 BGP-LS. When the daemon's
    // `[bgp_ls] enabled = true` flag is set, every BGP session
    // additionally advertises the BGP-LS family in OPEN — the
    // projection driver (running in the ticker thread) then pushes
    // incremental UPDATEs to each session that negotiated the
    // family. A peer can opt out per-peer via `--mp-family bgp-ls`
    // only when the global is off; an explicit family list
    // (peer.mp_families = Some(...)) does NOT inherit the global
    // BGP-LS toggle, mirroring how `default_ipv4_unicast` interacts
    // with the explicit list — the operator who set an explicit
    // peer family list is declaring the entire set.
    if g.bgp_ls.enabled && p.mp_families.is_none() && !families.contains(&NlriFamily::BGP_LS) {
        families.push(NlriFamily::BGP_LS);
    }
    families
}

/// Build the `SessionConfig` for one peer, resolving all per-peer
/// overrides against the `[bgp]` globals.
fn build_session_config(g: &DaemonConfig, p: &PeerSpec, rid: RouterId) -> SessionConfig {
    let mut sc = SessionConfig::bgp(Asn(g.local_as), Asn(g.effective_peer_as(p)), rid);
    sc.hold_time = p.hold_time.unwrap_or(g.hold_time);
    if p.add_path.unwrap_or(g.add_path) {
        sc = sc.with_add_path();
    }
    let families = peer_effective_families(g, p);
    // Always override — even when families is empty, this clears the
    // SessionConfig::bgp() default `[IPV4_UNICAST]` so a
    // `default_ipv4_unicast = false` peer with no configured families
    // does not advertise IPv4 unicast (matches FRR).
    sc = sc.with_mp_families(families);
    // Stash the effective default_ipv4_unicast on the SessionConfig
    // so add_session propagates it to PeerConfig — the FSM gates
    // IPv4 NLRI processing on this flag.
    sc.default_ipv4_unicast = p.default_ipv4_unicast.unwrap_or(g.default_ipv4_unicast);
    // FRR `neighbor X allowas-in N` / BIRD `allow local as`:
    // per-peer override of the router-wide default. add_session
    // propagates it to PeerConfig so the router's per-peer AS-loop
    // tolerance check sees it.
    sc.local_as_tolerance = p.allow_local_as.unwrap_or(g.allow_local_as);
    // FRR `neighbor X soft-reconfiguration inbound`: per-peer
    // override of the router-wide default. add_session propagates it
    // to PeerConfig so import_route knows to retain the raw received
    // route in the pre-policy RIB.
    sc.soft_reconfig_inbound = p.soft_reconfig_inbound.unwrap_or(g.soft_reconfig_inbound);
    // RFC 5549 Extended Next-Hop. Advertise the canonical (1,1,2) tuple
    // so an IPv6 transport can carry IPv4 NLRI without an IPv4 next-hop.
    if p.extended_next_hop.unwrap_or(g.extended_next_hop) {
        sc = sc.with_extended_next_hop();
    }
    // 2.x capability block (issue #101): propagate each new
    // capability field to SessionConfig. The per-peer override
    // inherits the router-wide default when unset, mirroring the
    // `add_path` / `extended_next_hop` pattern above.
    sc.extended_message = p.extended_message.unwrap_or(g.extended_message);
    if let Some((role_str, strict)) = p.bgp_role.as_ref().or(g.bgp_role.as_ref()) {
        if let Ok(role) = role_str.parse::<lr_bgp::role::OtcRole>() {
            sc.bgp_role = Some((role, *strict));
            // Reconcile with the OTC attribute path: when the
            // capability advertises a role, the OTC attribute path
            // uses the same role. An explicit `peer.otc_role`
            // (currently FFI-only) still takes precedence — the
            // daemon does not have a TOML key for `otc_role` yet.
            sc.otc_role = Some(role);
        } else {
            log_warn!(
                Component::Bgp,
                "peer {}: ignoring malformed bgp_role '{}' (expected one of: \
                 provider | customer | rs | rs-client | peer)",
                p.label(),
                role_str
            );
        }
    }
    // FQDN: per-peer override falls back to the router-wide
    // hostname/domain_name pair. Either side may be unset.
    let hostname = p
        .fqdn
        .as_ref()
        .map(|(h, _)| h.clone())
        .or_else(|| g.hostname.clone());
    let domain = p
        .fqdn
        .as_ref()
        .map(|(_, d)| d.clone())
        .or_else(|| g.domain_name.clone());
    if hostname.is_some() || domain.is_some() {
        sc.fqdn = Some((hostname.unwrap_or_default(), domain.unwrap_or_default()));
    }
    // draft-ietf-idr-bgp-bfd-strict-mode-19 §3: `BfdStrictEnabled`
    // has no impact unless `BfdEnabled` is true, so strict-mode only
    // advertises and gates when BFD is actually configured for this
    // peer.
    sc.bfd_enabled = g.effective_bfd(p);
    sc.bfd_strict_mode = p.bfd_strict_mode.unwrap_or(g.bfd_strict_mode);
    sc.software_version = p
        .software_version
        .clone()
        .or_else(|| g.software_version.clone());
    sc.software_version_encoding = p
        .software_version_encoding
        .unwrap_or(g.software_version_encoding);
    sc.paths_limit = p
        .paths_limit
        .clone()
        .unwrap_or_else(|| g.paths_limit.clone());
    sc.paths_limit_action = p.paths_limit_action.unwrap_or(g.paths_limit_action);
    sc.paths_limit_cease_subcode = p.paths_limit_cease_subcode.or(g.paths_limit_cease_subcode);
    sc.link_local_next_hop = p.link_local_next_hop.unwrap_or(g.link_local_next_hop);
    // ORF: resolve each OrfEntrySpec to its wire form. A malformed
    // mode string is dropped with a warning rather than refusing the
    // session — the capability is opt-in and a single bad entry does
    // not invalidate the rest.
    let orf_spec = p.orf.clone().unwrap_or_else(|| g.orf.clone());
    let mut orf_resolved: Vec<lr_bgp::capabilities_extra::OrfEntry> = Vec::new();
    for entry in &orf_spec {
        match entry.mode_value() {
            Some(mode) => {
                let family_entry = orf_resolved
                    .iter_mut()
                    .find(|(a, s, _)| *a == entry.afi && *s == entry.safi);
                if let Some((_, _, types)) = family_entry {
                    if !types.contains(&(entry.orf_type, mode)) {
                        types.push((entry.orf_type, mode));
                    }
                } else {
                    orf_resolved.push((entry.afi, entry.safi, vec![(entry.orf_type, mode)]));
                }
            }
            None => log_warn!(
                Component::Bgp,
                "peer {}: ignoring orf entry with bad mode '{}'",
                p.label(),
                entry.mode
            ),
        }
    }
    sc.orf = orf_resolved;
    // RFC 5291 §6: the Address Prefix ORF entries to send once the
    // session establishes. The router only puts them on the wire when
    // both sides advertised compatible SEND/RECEIVE modes.
    let orf_prefixes = p
        .orf_entries
        .clone()
        .unwrap_or_else(|| g.orf_entries.clone());
    for (afi, safi, entries) in orf_prefixes {
        sc = sc.with_orf_entries(lr_core::nlri::NlriFamily { afi, safi }, entries);
    }
    // Per-peer maximum-prefix (BIRD `maximum prefix`, FRR
    // `maximum-prefix`).
    if let Some(limit) = p.max_prefixes.or(g.max_prefixes) {
        let action = match p
            .max_prefix_action
            .as_deref()
            .unwrap_or(g.max_prefix_action.as_str())
        {
            "teardown" => lr_bgp::MaxPrefixAction::Teardown,
            "restart" => lr_bgp::MaxPrefixAction::Restart,
            _ => lr_bgp::MaxPrefixAction::Warn,
        };
        sc = sc
            .with_maximum_prefix(limit, action)
            .with_maximum_prefix_threshold(p.max_prefix_threshold.unwrap_or(g.max_prefix_threshold))
            .with_maximum_prefix_restart_time(
                p.max_prefix_restart_time
                    .unwrap_or(g.max_prefix_restart_time),
            );
    }
    // RFC 4724 graceful restart + RFC 9494 long-lived graceful restart.
    // LLGR requires GR (RFC 9494 §4.1): with_long_lived_gr is therefore
    // only applied when the restart time is nonzero.
    sc = sc.with_graceful_restart(p.gr_restart_time.unwrap_or(g.gr_restart_time));
    let llgr = p.llgr_stale_time.unwrap_or(g.llgr_stale_time);
    if llgr != 0 {
        sc = sc.with_long_lived_gr(llgr);
    }
    let llgr_cap = p.llgr_max_stale_time.unwrap_or(g.llgr_max_stale_time);
    if llgr_cap != 0 {
        sc = sc.with_llgr_max_stale_time(llgr_cap);
    }
    // Local address for next-hop-self egress. The IPv4 source derives
    // from the peer's local_address / the global --local-address / the
    // listener's IP. Without a relevant source we leave the session's
    // local_address unset and rely on the route's existing NEXT_HOP
    // (correct for iBGP; eBGP without a source skips rewrite).
    if let Some(ip) = peer_local_address(g, p) {
        sc = sc.with_local_address(ip);
    }
    // FRR `neighbor X next-hop-self [force]` / BIRD `next hop self` /
    // `next hop keep`: resolve the per-peer bits over the router-wide
    // defaults into the single policy enum the advertise path reads.
    // `finalize` has already rejected the contradictory combinations.
    let nh_self = p.next_hop_self.unwrap_or(g.next_hop_self);
    let nh_force = p.next_hop_self_force.unwrap_or(g.next_hop_self_force);
    let nh_preserve = p.next_hop_preserve.unwrap_or(g.next_hop_preserve);
    sc = sc.with_next_hop_policy(if nh_preserve {
        lr_bgp::NextHopPolicy::Preserve
    } else if nh_force {
        lr_bgp::NextHopPolicy::Force
    } else if nh_self {
        lr_bgp::NextHopPolicy::SelfAddress
    } else {
        lr_bgp::NextHopPolicy::Role
    });
    // When the IPv6 source differs from the IPv4 one (the common case
    // for dual-stack hosts), prefer it for IPv6 / ENH egress: when the
    // transport is IPv6 it is the right next-hop-self for any family
    // this session speaks; with ENH the peer resolves IPv4 NLRI over
    // the v6 next-hop even on a v4 transport.
    let v6_source = p.local_address_v6.as_ref().or(g.local_address_v6.as_ref());
    if let Some(v6) = v6_source {
        if let Ok(ip) = IpAddr::from_str(v6) {
            if matches!(ip, IpAddr::V6(_)) {
                // The session transport: the remote address for outbound
                // peers, the listeners for inbound/legacy ones (any
                // IPv6 listener makes an IPv6 transport possible — the
                // inbound session lands on whichever address the peer
                // dialed).
                let transport_is_v6 = match p.remote.as_deref() {
                    Some(remote) => transport_ip(remote).is_some_and(|ip| ip.is_ipv6()),
                    None => g
                        .listen_addrs
                        .iter()
                        .any(|a| transport_ip(a).is_some_and(|ip| ip.is_ipv6())),
                };
                if transport_is_v6 || p.extended_next_hop.unwrap_or(g.extended_next_hop) {
                    sc = sc.with_local_address(ip);
                }
            }
        } else {
            log_error!(
                Component::Bgp,
                "peer {}: invalid local_address_v6 '{}'",
                p.label(),
                v6
            );
        }
    }
    // RFC 4271 §9.1.2.2 step (h): the peer's transport source address
    // feeds the best-path comparator's step 8 (prefer paths whose
    // NEXT_HOP equals the peer source). `expected_peer_ip` already
    // resolves the configured `address`, else the host part of the
    // configured `remote` — both are the address the peer's BGP
    // transport originates from. The router instance stamps the value
    // on every route the session learns under the private
    // `LrPeerSourceAddress` attribute tag at InstallRoute time.
    if let Some(peer_ip) = expected_peer_ip(p) {
        sc = sc.with_peer_address(peer_ip);
    }
    // RFC 4456 §3 + §10: route-reflector wiring. The local speaker is
    // a route reflector when either (a) the operator pinned the
    // cluster id globally (`[bgp] route_reflector_cluster_id`) or
    // (b) at least one peer is flagged as an RR client — the latter
    // makes us a reflector by implication, with the cluster id
    // falling back to the local BGP identifier (the RFC's default).
    // Per-peer `route_reflector_client = true` then marks this
    // session's peer as a client. The two flags are independent per
    // RFC 4456 §3, mirroring `SessionConfig::with_route_reflector` /
    // `with_route_reflector_client`.
    if let Some(cidr) = g.route_reflector_cluster_id.as_deref() {
        if let Ok(cluster_id) = lr_bgp::role::ClusterId::from_str(cidr) {
            sc = sc.with_route_reflector(Some(cluster_id));
        } else {
            log_warn!(
                Component::Bgp,
                "peer {}: ignoring malformed global route_reflector_cluster_id '{}'",
                p.label(),
                cidr
            );
        }
    } else if p.route_reflector_client.unwrap_or(false) {
        // No explicit cluster id: enable reflection with the BGP
        // identifier as the cluster id (the RFC 4456 §10 default).
        sc = sc.with_route_reflector(None);
    }
    if p.route_reflector_client.unwrap_or(false) {
        sc = sc.with_route_reflector_client();
    }
    // FRR `neighbor X shutdown` / BIRD `disabled`: the peer is
    // administratively down. Propagated to PeerConfig::admin_down by
    // `add_session`; the daemon's connector and listener consult the
    // flag (see `spawn_connector` and the inbound dispatch loop) so an
    // admin-down peer neither dials out nor accepts inbound SYNs. The
    // `Some(false)` shape carries the FRR `no neighbor X shutdown` /
    // BIRD `disabled no` semantics — an explicit un-shutdown after a
    // previously-set shutdown.
    if let Some(down) = p.shutdown {
        sc = sc.with_admin_down(down);
    }
    sc
}

/// Exchange plane (feature `exchange-plane`): parse one
/// `"id:secret"` key pair. HMAC-SHA256 is the prototype's only
/// algorithm (design §8); ids share the TCP-AO range (1..=65535).
#[cfg(feature = "exchange-plane")]
fn parse_exchange_key(
    spec_str: &str,
) -> Result<lr_bgp::extensions::exchange_plane::ExchangeKey, String> {
    use lr_bgp::extensions::exchange_plane::ExchangeKey;
    // The error never echoes `spec_str`: the value carries the key's
    // secret, and the message reaches the startup log and the reload
    // validation receipt.
    let (id_str, secret) = spec_str
        .split_once(':')
        .ok_or_else(|| "expected 'id:secret'".to_string())?;
    let id: u16 = id_str
        .parse()
        .map_err(|_| format!("bad key id '{}' (expected 0..=65535)", id_str))?;
    if secret.is_empty() {
        return Err("empty key secret".to_string());
    }
    Ok(ExchangeKey::hmac_sha256(id, secret.as_bytes().to_vec()))
}

/// Exchange plane (feature `exchange-plane`): the canonical
/// description of one route-map's effective filter/action set — the
/// map's entries plus the definitions of the lists they reference.
/// The SipHash-2-4 digest over the sorted lines is the policy-intent
/// record's fingerprint (design §5.2): two sessions reporting the same
/// digest announce the same effective filter, and a digest change
/// between one sender's consecutive records signals a policy edit.
#[cfg(feature = "exchange-plane")]
fn canonical_policy_lines(cfg: &DaemonConfig, map_name: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut entries: Vec<&crate::daemon_policy::RouteMapSpec> = cfg
        .route_maps
        .iter()
        .filter(|r| r.name == map_name)
        .collect();
    entries.sort_by_key(|r| r.entry);
    for e in entries {
        lines.push(format!(
            "map {} entry {} {}",
            e.name,
            e.entry,
            if e.permit.unwrap_or(true) {
                "permit"
            } else {
                "deny"
            }
        ));
        if let Some(m) = &e.match_prefix {
            lines.push(format!("match-prefix {}", m));
            for pl in &cfg.prefix_lists {
                if &pl.name == m {
                    lines.push(format!(
                        "prefix-list {} {} ge={} le={} {}",
                        pl.name,
                        pl.prefix,
                        pl.ge.unwrap_or(0),
                        pl.le.unwrap_or(0),
                        if pl.permit.unwrap_or(true) {
                            "permit"
                        } else {
                            "deny"
                        }
                    ));
                }
            }
        }
        if let Some(m) = &e.match_as_path {
            lines.push(format!("match-as-path {}", m));
            for l in &cfg.as_path_lists {
                if &l.name == m {
                    lines.push(format!(
                        "as-path-list {} {} {}",
                        l.name,
                        l.pattern,
                        if l.permit.unwrap_or(true) {
                            "permit"
                        } else {
                            "deny"
                        }
                    ));
                }
            }
        }
        if let Some(m) = &e.match_community {
            lines.push(format!("match-community {}", m));
            for l in &cfg.community_lists {
                if &l.name == m {
                    lines.push(format!(
                        "community-list {} {:?} {}",
                        l.name,
                        {
                            let mut c = l.communities.clone();
                            c.sort();
                            c
                        },
                        if l.permit.unwrap_or(true) {
                            "permit"
                        } else {
                            "deny"
                        }
                    ));
                }
            }
        }
        if let Some(v) = e.set_local_pref {
            lines.push(format!("set local-pref {}", v));
        }
        if let Some(v) = e.set_med {
            lines.push(format!("set med {}", v));
        }
        if let Some(v) = e.set_metric {
            lines.push(format!("set metric {}", v));
        }
        if let Some(v) = e.set_tag {
            lines.push(format!("set tag {}", v));
        }
        if let Some(v) = &e.set_next_hop {
            lines.push(format!("set next-hop {}", v));
        }
        if let Some(v) = &e.prepend {
            lines.push(format!("set as-path prepend {}", v));
        }
        if let Some(v) = &e.add_community {
            lines.push(format!("set community {}", v));
        }
    }
    lines.sort();
    lines
}

/// Exchange plane (feature `exchange-plane`): SipHash-2-4 over the
/// canonical policy description, keyed with the per-boot nonce (the
/// design's "keyed per session from the capability nonce" — the nonce
/// is per boot + per OPEN instance in this prototype, which is enough
/// for the digest's actual use: change detection between one sender's
/// consecutive records).
#[cfg(feature = "exchange-plane")]
fn exchange_plane_policy_digest(
    cfg: &DaemonConfig,
    spec: &PeerSpec,
    import: bool,
    nonce: &[u8; 8],
) -> Option<[u8; 8]> {
    use siphasher::sip::SipHasher;
    use std::hash::Hasher;

    let map_name = if import {
        spec.import.as_deref()?
    } else {
        spec.export.as_deref()?
    };
    let lines = canonical_policy_lines(cfg, map_name);
    let k0 = u64::from_be_bytes(*nonce);
    let mut hasher = SipHasher::new_with_keys(k0, !k0);
    for line in &lines {
        hasher.write(line.as_bytes());
        hasher.write(&[0]);
    }
    let h = hasher.finish();
    Some(h.to_be_bytes())
}

/// Exchange plane (feature `exchange-plane`): build the per-session
/// plane configuration and attach it to the router session. The local
/// OPEN nonce mixes the per-boot nonce with the FSM's per-instance OPEN
/// counter (the nonce is a session-instance tag, not a secret).
#[cfg(feature = "exchange-plane")]
fn wire_exchange_plane(
    r: &mut lr_router::DefaultRouter,
    h: lr_router::SessionHandle,
    g: &DaemonConfig,
    p: &PeerSpec,
) -> Result<(), String> {
    use lr_bgp::extensions::exchange_plane::{
        ExchangePlaneConfig, ROLE_CUSTOMER, ROLE_PEER, ROLE_PROVIDER, ROLE_RS, ROLE_RS_CLIENT,
        ROLE_UNSET,
    };

    if g.exchange_plane_keys.is_empty() {
        return Err(
            "exchange_plane needs at least one key (--exchange-plane-key id:secret \
             or [bgp] exchange_plane_keys)"
                .to_string(),
        );
    }
    let mut keys = Vec::new();
    for k in &g.exchange_plane_keys {
        keys.push(parse_exchange_key(k)?);
    }
    // Per-boot random nonce (uniqueness across daemon restarts comes
    // from here; uniqueness across session instances from the FSM's
    // OPEN counter mixed in at each OPEN).
    let mut nonce = [0u8; 8];
    {
        use lr_babel::NonceSource;
        lr_babel::SystemNonceSource::new().fill(&mut nonce);
    }
    let mut xp = ExchangePlaneConfig::new(nonce);
    xp.keys = keys;
    // Policy intent (design §5.2): the RFC 9234 §3.1 role the local
    // speaker claims for this session. The per-peer override
    // (`[[peer]] exchange_plane_policy_role`) wins; the router-wide
    // `[bgp] exchange_plane_policy_role` (or `--exchange-plane-policy-role`
    // CLI flag) is the fallback. The string is canonicalised at parse
    // time and re-validated in `finalize_exchange_plane`, so the match
    // here is exhaustive on the accepted vocabulary — a stray value
    // would have already failed closed.
    let role_byte = match g.effective_exchange_plane_policy_role(p) {
        "provider" => ROLE_PROVIDER,
        "customer" => ROLE_CUSTOMER,
        "rs" => ROLE_RS,
        "rs-client" => ROLE_RS_CLIENT,
        "peer" => ROLE_PEER,
        // The empty-string arm covers a DaemonConfig constructed via
        // Default::default() that has not yet been finalized; finalize
        // rewrites it to "unset", but a direct-construction caller
        // (tests, the .lr emitter) hits this branch first. Treat it
        // the same as the explicit "unset" the operator writes.
        "unset" | "" => ROLE_UNSET,
        // Unreachable in normal operation:
        // parse_exchange_plane_policy_role / finalize reject any other
        // value before this function runs. The catch-all keeps the
        // function total without silently defaulting to a wrong role
        // if a future code path forgets to validate.
        other => {
            return Err(format!(
                "internal: exchange_plane_policy_role '{other}' passed validation \
                 but has no RFC 9234 role byte mapping"
            ));
        }
    };
    xp.policy_role = Some(role_byte);
    xp.policy_import_digest = exchange_plane_policy_digest(g, p, true, &nonce);
    xp.policy_export_digest = exchange_plane_policy_digest(g, p, false, &nonce);
    r.set_session_exchange_plane(h, xp)
}

/// Per-peer transport authentication (RFC 2385 / RFC 5925). MD5 and
/// TCP-AO are mutually exclusive (the kernel forbids mixing them on one
/// socket anyway).
fn build_peer_tcp_auth(g: &DaemonConfig, p: &PeerSpec) -> Result<TcpAuth, String> {
    let md5 = p.md5_key.as_ref().or(g.md5_key.as_ref());
    let ao_keys = p
        .tcp_ao_keys
        .clone()
        .unwrap_or_else(|| g.tcp_ao_keys.clone());
    if let Some(md5) = md5 {
        if !ao_keys.is_empty() {
            return Err("--md5-key and --tcp-ao-key are mutually exclusive".to_string());
        }
        return TcpAuth::md5(md5.as_bytes().to_vec()).map_err(|e| format!("bad md5 key: {e}"));
    }
    if ao_keys.is_empty() {
        return Ok(TcpAuth::None);
    }
    let algorithm_name = p
        .tcp_ao_algorithm
        .clone()
        .unwrap_or_else(|| g.tcp_ao_algorithm.clone());
    let algorithm = TcpAoAlgorithm::parse(&algorithm_name).ok_or_else(|| {
        format!("unknown tcp-ao-alg '{algorithm_name}' (use hmac-sha1 or cmac-aes)")
    })?;
    let maclen = p.tcp_ao_maclen.unwrap_or(g.tcp_ao_maclen);
    let mut keys = Vec::with_capacity(ao_keys.len());
    for raw in &ao_keys {
        // Format: "id:secret" — the id is used as both SendID and RecvID.
        // The error messages never echo `raw` (it carries the secret,
        // and the messages reach the startup log and the reload
        // receipt); the parsed id is not secret.
        let (id, secret) = raw
            .split_once(':')
            .ok_or_else(|| "bad tcp-ao-key: expected ID:SECRET (e.g. 1:alpha)".to_string())?;
        let id: u8 = id
            .trim()
            .parse()
            .map_err(|_| format!("bad tcp-ao-key id '{id}': must be 0-255"))?;
        keys.push(
            TcpAoKey::symmetric(id, secret.as_bytes().to_vec())
                .map_err(|e| format!("bad tcp-ao-key id '{id}': {e}"))?,
        );
    }
    TcpAuth::tcp_ao(keys, algorithm, maclen).map_err(|e| format!("bad tcp-ao configuration: {e}"))
}

/// Per-peer RFC 5082 GTSM configuration.
fn build_peer_gtsm(g: &DaemonConfig, p: &PeerSpec) -> Gtsm {
    match p.gtsm_hops.or(g.gtsm_hops) {
        None => Gtsm::default(),
        Some(1) => Gtsm::single_hop(),
        Some(hops) => Gtsm::multihop(hops),
    }
}

/// The auth configuration a shared listener must be armed with: every
/// inbound-capable peer's auth, which must all be identical (hetero-
/// geneous listener keys are future work). Legacy mode arms the single
/// peer's configuration exactly as the historical daemon did.
///
/// "Inbound-capable" follows the same definition as the bidirectional
/// gate above: any outbound peer is inbound-capable when the listener
/// is up (`expected_peer_ip` matches by `remote` host when `address`
/// is absent). Otherwise an outbound-only peer with TCP-MD5/AO keyed
/// sessions would never see its inbound accepted — the listener would
/// be armed with no key, and the kernel would drop the SYN.
fn listener_auth(g: &DaemonConfig, entries: &[PeerEntry]) -> Result<TcpAuth, String> {
    let strict = g.explicit_peers || g.peers.len() > 1;
    let inbound: Vec<&PeerEntry> = if strict {
        entries
            .iter()
            .filter(|e| e.spec.is_inbound() || (e.spec.is_outbound() && !g.listen_addrs.is_empty()))
            .collect()
    } else {
        entries.iter().take(1).collect() // legacy: the single peer
    };
    if inbound.is_empty() {
        return Ok(TcpAuth::None);
    }
    let first = inbound[0].auth.clone();
    for e in &inbound[1..] {
        if e.auth != first {
            return Err(format!(
                "peers {} and {} configure different session auth; a \
                 shared listener supports one key set (configure identical \
                 auth for all inbound peers)",
                inbound[0].label(),
                e.label()
            ));
        }
    }
    Ok(first)
}

/// The GTSM filter for the shared listener (same rules as
/// [`listener_auth`]).
fn listener_gtsm(g: &DaemonConfig, entries: &[PeerEntry]) -> Gtsm {
    let strict = g.explicit_peers || g.peers.len() > 1;
    let inbound: Vec<&PeerEntry> = if strict {
        entries
            .iter()
            .filter(|e| e.spec.is_inbound() || (e.spec.is_outbound() && !g.listen_addrs.is_empty()))
            .collect()
    } else {
        entries.iter().take(1).collect()
    };
    inbound.first().map(|e| e.gtsm).unwrap_or_default()
}

/// Resolve the effective source address for next-hop-self egress of
/// `peer`. Explicit peers derive from the listener only (deriving from
/// the *peer's* address would advertise the peer's IP as next-hop);
/// the legacy single peer keeps the historical derivation order.
///
/// Precedence (first match wins):
/// 1. Per-peer `local_address` / per-protocol `bgp.local_address` (the
///    operator's explicit override).
/// 2. The configured `--router-id` when it parses as a literal IPv4.
///    This is the production default: the router-id is the BGP
///    IDENTIFIER and almost always a real IPv4 on the host; sourcing
///    the outbound TCP connection from it makes the peer's source-IP
///    match (`neighbor <ip>` style configs) succeed without forcing
///    the operator to repeat the address as `--local-address`. On
///    multihomed Windows hosts the kernel's default source-IP choice
///    can pick a different interface, which makes BIRD close the TCP
///    without a NOTIFICATION (the `peer closed connection` loop).
/// 3. `listen_addr` (the historical default — `0.0.0.0:179` → the
///    kernel picks the source IP, the same path that produced the
///    Windows closed-connection loop).
fn peer_local_address(g: &DaemonConfig, p: &PeerSpec) -> Option<IpAddr> {
    let configured = p.local_address.as_ref().or(g.local_address.as_ref());
    if let Some(s) = configured {
        if let Ok(ip) = IpAddr::from_str(s) {
            return Some(ip);
        }
        // The configured string might be a `host:port` form (legacy).
        if let Some(ip) = transport_ip(s) {
            return Some(ip);
        }
        return None;
    }
    // The router-id is the operator's declared identity for this
    // speaker. When it is a literal IPv4 the daemon owns (BGP requires
    // it as the BGP-IDENTIFIER) and the operator did not pick a
    // distinct `local_address`, source the connection from it so the
    // peer's source-IP match succeeds on multihomed hosts.
    if let Ok(v4) = g
        .router_id
        .split(':')
        .next()
        .unwrap_or("")
        .parse::<std::net::Ipv4Addr>()
    {
        return Some(IpAddr::V4(v4.octets()));
    }
    if g.explicit_peers {
        g.listen_addrs.iter().find_map(|a| transport_ip(a))
    } else {
        g.peer_addr
            .as_deref()
            .and_then(transport_ip)
            .or_else(|| g.listen_addrs.iter().find_map(|a| transport_ip(a)))
    }
}

/// Resolve the source address for an **outbound transport** to a peer.
///
/// The transport family decides which configured source applies: an
/// IPv6 dial uses `local_address_v6` (per-peer, then global), an IPv4
/// dial uses `local_address`. A configured value of the wrong family
/// is ignored rather than handed to `bind()` — an IPv4 source on an
/// IPv6 socket (or the reverse) fails with `EINVAL`, which the
/// `connect_bound` guard reports as "local and peer address families
/// differ" and the session never comes up. A dual-stack peer (an
/// IPv6 transport alongside an IPv4 `local_address`) is exactly the
/// case this split exists for; next-hop-self egress keeps using
/// [`peer_local_address`] and its historical v4-first order.
///
/// The IPv4 path keeps the historical fallback chain: per-peer
/// `local_address`, global `local_address`, `--router-id` when it
/// parses as a literal IPv4, then the listener. The IPv6 path stops
/// after the configured v6 sources: a router-id is an IPv4 BGP
/// IDENTIFIER and a `0.0.0.0:179` listener is not a v6 source, so
/// leaving the choice to the kernel is the right default.
fn dial_local_address(g: &DaemonConfig, p: &PeerSpec, peer_is_v6: bool) -> Option<IpAddr> {
    // Accept both the bare-address and the legacy `host:port` forms,
    // then keep only the value whose family matches the transport.
    let parse =
        |s: &str| -> Option<IpAddr> { IpAddr::from_str(s).ok().or_else(|| transport_ip(s)) };
    let matches_family = |ip: &IpAddr| ip.is_ipv6() == peer_is_v6;

    let preferred = if peer_is_v6 {
        p.local_address_v6.as_deref()
    } else {
        p.local_address.as_deref()
    };
    let global = if peer_is_v6 {
        g.local_address_v6.as_deref()
    } else {
        g.local_address.as_deref()
    };
    if let Some(ip) = preferred.and_then(parse).filter(matches_family) {
        return Some(ip);
    }
    if let Some(ip) = global.and_then(parse).filter(matches_family) {
        return Some(ip);
    }
    if peer_is_v6 {
        // Legacy single-field configs that put an IPv6 address in
        // `local_address` keep working: the explicit family check
        // above rejects it for a v4 transport but accepts it here.
        if let Some(ip) = p
            .local_address
            .as_deref()
            .and_then(parse)
            .filter(matches_family)
        {
            return Some(ip);
        }
        if let Some(ip) = g
            .local_address
            .as_deref()
            .and_then(parse)
            .filter(matches_family)
        {
            return Some(ip);
        }
        return None;
    }
    // IPv4 fallbacks (historical order): the router-id is the
    // operator's declared identity and usually a real v4 address;
    // the listener is the last resort.
    if let Ok(v4) = g
        .router_id
        .split(':')
        .next()
        .unwrap_or("")
        .parse::<std::net::Ipv4Addr>()
    {
        return Some(IpAddr::V4(v4.octets()));
    }
    let from_peer_addr = if g.explicit_peers {
        None
    } else {
        g.peer_addr.as_deref().and_then(transport_ip)
    };
    from_peer_addr.filter(matches_family).or_else(|| {
        g.listen_addrs
            .iter()
            .find_map(|a| transport_ip(a).filter(matches_family))
    })
}

/// Match an inbound connection's source address to a configured peer
/// (explicit mode). Exactly one peer must claim the address.
///
/// Matching is address-only: the caller passes `peer_sockaddr.ip()`, so
/// an IPv6 zone (for example `%eth0`) is not part of `src`. A zone in
/// the configured `address`/`remote` is stripped by
/// [`transport_ip`]. Two peers that share one link-local address on
/// different interfaces therefore cannot be told apart and fail the
/// exactly-one rule.
///
/// The kernel-reported source is canonicalized before the comparison:
/// a dual-stack IPv6 listener reports IPv4 endpoints in the
/// IPv4-mapped form (`::ffff:a.b.c.d`), which must match a peer
/// configured as plain `a.b.c.d` — one address, one spelling, on
/// both sides of the comparison.
fn match_inbound_peer(entries: &[PeerEntry], src: std::net::IpAddr) -> Result<&PeerEntry, String> {
    let src = match src {
        std::net::IpAddr::V4(v4) => IpAddr::V4(v4.octets()),
        std::net::IpAddr::V6(v6) => IpAddr::V6(v6.octets()),
    }
    .canonical();
    let mut found: Option<&PeerEntry> = None;
    for e in entries {
        let Some(expected) = expected_peer_ip(&e.spec) else {
            continue;
        };
        if expected == src {
            if found.is_some() {
                return Err(format!("address {} is claimed by more than one peer", src));
            }
            found = Some(e);
        }
    }
    found.ok_or_else(|| format!("no configured peer matches {}", src))
}

/// Build the inbound gate the BGP reactor runs per accepted
/// connection (`BgpReactor::attach_listener`): the accept policy the
/// main thread's accept loop used to run — source-address peer match,
/// admin-down refusal, the busy guard, the RFC 4271 §6.8 challenger
/// rules — ending in the session the reactor registers. The reactor
/// owns the transport (the accept queue, TCP_NODELAY); the gate owns
/// the policy, so the decisions and their logs are unchanged from the
/// main-thread loop.
///
/// The gate reads the live [`PeerRegistry`] per connection, so a
/// reload that adds, removes or replaces a peer is visible to the
/// next inbound connection without re-attaching the listener. The
/// lock is held only for the match and the field clones — never
/// across a reactor or router call.
fn build_inbound_gate(
    registry: PeerRegistry,
    strict_inbound: bool,
    live_sessions: Arc<AtomicUsize>,
) -> bgp_reactor::InboundGate {
    Box::new(move |peer_sockaddr: &std::net::SocketAddr| {
        let peer = peer_sockaddr.to_string();
        log_info!(Component::Bgp, "inbound connection from {peer}");
        // The per-connection decision data, cloned out under the
        // registry read lock. The lock is released before the session
        // registers — the reactor thread must never block on the
        // registry while the reload path holds it for a write.
        let decision = {
            let entries = registry.read().unwrap();
            let entry = if strict_inbound {
                match match_inbound_peer(&entries, peer_sockaddr.ip()) {
                    Ok(e) => e.clone(),
                    Err(reason) => {
                        log_warn!(
                            Component::Bgp,
                            "inbound connection from {peer} rejected: {reason}"
                        );
                        return bgp_reactor::Inbound::Rejected;
                    }
                }
            } else {
                // Historical accept-any: session #1.
                match entries.first() {
                    Some(e) => e.clone(),
                    None => {
                        // An empty registry cannot happen while the
                        // listener is attached (the daemon holds at
                        // least one entry), but a reload mid-flight
                        // can observe a transient empty set — refuse
                        // rather than panic.
                        log_warn!(
                            Component::Bgp,
                            "inbound connection from {peer} rejected: no configured peers"
                        );
                        return bgp_reactor::Inbound::Rejected;
                    }
                }
            };
            // FRR `neighbor X shutdown` / BIRD `disabled`:
            // `match_inbound_peer` already proved this peer is
            // configured for inbound (its `address`/`remote`
            // matches the source IP). When the peer is admin-
            // down the listener drops the inbound TCP without
            // a NOTIFICATION — the operator has explicitly
            // asked the daemon not to talk to this peer, so
            // half-opening a session only to send a Cease/2
            // would defeat the purpose. RFC 4486 §3 says the
            // shutdown NOTIFICATION is for an Established
            // session being torn down, not for an inbound SYN
            // arriving while the peer is already configured
            // down.
            if entry.admin_down {
                log_warn!(
                    Component::Bgp,
                    "inbound connection from {peer} rejected: \
                     peer {} admin-down (shutdown = true)",
                    entry.label()
                );
                return bgp_reactor::Inbound::Rejected;
            }
            // RFC 4271 §6.8: a bidirectional peer's inbound
            // connections run on the challenger session so they
            // can coexist with the outbound transport while the
            // router resolves the collision. For bidirectional
            // peers (those with a `handle_in`), the `busy` flag
            // MUST NOT block the inbound challenger: the previous
            // inbound may still be tearing down (collision loser
            // dispatch, TCP RST, hold-time sweep) when the remote
            // retries, and dropping the new SYN prevents the
            // collision resolution from ever converging — both
            // sessions die and the outbound connector hammers the
            // peer in a 90-second reconnect loop (the production
            // "BGP self-connect" symptom). The router's
            // `resolve_connection_collision` handles duplicate
            // inbounds: an Established sibling closes the new
            // challenger immediately per §6.8.
            let is_bidirectional = entry.handle_in.is_some();
            if !is_bidirectional && entry.busy.swap(true, Ordering::Relaxed) {
                log_warn!(
                    Component::Bgp,
                    "peer {} already has an active session; \
                     dropping inbound connection from {}",
                    entry.label(),
                    peer
                );
                return bgp_reactor::Inbound::Rejected;
            }
            (entry, is_bidirectional)
        };
        let (entry, is_bidirectional) = decision;
        let handle = entry.handle_in.unwrap_or(entry.handle);
        let bfd = entry.bfd.clone();
        let busy = Arc::clone(&entry.busy);
        let live = Arc::clone(&live_sessions);
        live.fetch_add(1, Ordering::Relaxed);
        // The session runs on the reactor (the event loop owns the
        // pump from here). The completion callback runs exactly once
        // when the session ends and owns the bookkeeping the accept
        // loop did: the error log, the inbound busy guard for
        // non-bidirectional peers, the live-session counter the
        // shutdown grace window waits on.
        bgp_reactor::Inbound::Session {
            handle,
            bfd,
            on_end: Box::new(move |end| {
                if end.is_err_path() {
                    log_error!(
                        Component::Bgp,
                        "session #{} ended: {}",
                        handle.0,
                        end.message()
                    );
                }
                if !is_bidirectional {
                    busy.store(false, Ordering::Relaxed);
                }
                live.fetch_sub(1, Ordering::Relaxed);
            }),
        }
    })
}

/// The IP an inbound connection from this peer is expected to carry:
/// the explicit `address`, else the host part of `remote`.
fn expected_peer_ip(spec: &PeerSpec) -> Option<IpAddr> {
    spec.address
        .as_deref()
        .or(spec.remote.as_deref())
        .and_then(transport_ip)
}

/// Ask the kernel what source IP it would use to reach `entry`'s peer,
/// and warn at startup when the configured `local_address` is not on
/// the kernel's chosen egress interface. On Windows this is the
/// Strong Host Model symptom — the kernel silently overrides the
/// configured source, the peer sees a TCP from an address it does
/// not expect, and the session bounces with Cease / Connection
/// Collision Resolution (RFC 4486 subcode 7) forever.
///
/// The diagnostic is a hint, not a gate; the daemon still dials. It
/// runs once per outbound peer at startup, before the first dial, so
/// the operator sees the warning before the NOTIFICATION storm rather
/// than after.
fn diagnose_source_address(cfg: &DaemonConfig, entry: &PeerEntry) {
    let Some(remote) = entry.spec.remote.as_deref() else {
        return;
    };
    let Some(peer_ip) = transport_ip(remote) else {
        return;
    };
    // The diagnostic is informational — never block the daemon on a
    // kernel query that might fail (a peer hostname that does not
    // resolve yet, a route that appears later via Babel, etc.).
    let Some(local) = dial_local_address(cfg, &entry.spec, peer_ip.is_ipv6()) else {
        return;
    };
    match lr_osroute::source_check::check_source_compatibility(local, peer_ip) {
        lr_osroute::source_check::SourceCheck::Ok => {
            // The bind test passed (Windows), the kernel's preferred
            // source for the peer matches the configured `local`
            // (Linux `RTM_GETROUTE` `RTA_PREFSRC`), or the platform
            // does not implement the diagnostic (macOS). Either way,
            // no warning — the daemon's `connect_bound` will use the
            // configured `local` as the source.
        }
        lr_osroute::source_check::SourceCheck::NoRoute => {
            log_warn!(
                Component::Bgp,
                "peer {}: no kernel route to {} — the \
                 outbound TCP will fail with ENETUNREACH unless a route \
                 appears (e.g. via Babel) before the first dial",
                entry.label(),
                remote
            );
        }
        lr_osroute::source_check::SourceCheck::Mismatch {
            configured,
            kernel_choice,
        } => {
            // Linux `RTM_GETROUTE` reports the kernel's preferred
            // source for the peer; macOS does not implement the
            // diagnostic and never enters this arm. The kernel's
            // default differs from the configured `local`, but the
            // daemon binds (which overrides the default on Linux).
            // This is informational — no warning needed unless the
            // bind also fails (which the Linux diagnostic does not
            // test; only the Windows diagnostic does a real `bind()`).
            log_info!(
                Component::Bgp,
                "peer {}: kernel default source for {} is \
                 {} (if {}) — the daemon binds to {} which overrides this; \
                 verify the actual source once the dial completes by inspecting \
                 the peer-side session log",
                entry.label(),
                remote,
                kernel_choice.source,
                kernel_choice.if_index,
                configured
            );
        }
        lr_osroute::source_check::SourceCheck::BindFails {
            configured,
            kernel_default,
        } => {
            // Windows: the bind() to `configured` fails. The daemon's
            // fallback uses `kernel_default.source` — the peer will see
            // a different source and reject the session. THIS is the
            // real problem the operator must fix.
            log_warn!(
                Component::Bgp,
                "peer {}: bind() to local_address {} \
                 fails on Windows — the daemon will fall back to the \
                 kernel's default source {} (if {}) for {}. The peer's \
                 neighbor match will fail. Either assign {} to the \
                 egress interface (if {} or the Babel-learned route's \
                 interface), or verify the address is actually \
                 configured on a local adapter (Get-NetIPAddress).",
                entry.label(),
                configured,
                kernel_default.source,
                kernel_default.if_index,
                remote,
                configured,
                kernel_default.if_index
            );
        }
    }
}

/// Give a zone-less link-local source sockaddr the session link's
/// zone: when the peer is a link-local address with a scope id, the
/// source is on the same link (RFC 4291 §2.5.6 — a link-local
/// destination is on-link by definition), so the peer's scope names
/// the interface the source must bind on. Anything else — a scoped
/// source, a non-link-local source, a non-link-local or zone-less
/// peer — is returned unchanged: a zone is only ever added, never
/// guessed, and never overwritten when the operator spelled one.
fn zone_link_local_source(
    local: std::net::SocketAddr,
    peer: std::net::SocketAddr,
) -> std::net::SocketAddr {
    match (local, peer) {
        (std::net::SocketAddr::V6(mut src), std::net::SocketAddr::V6(dst))
            if src.scope_id() == 0
                && dst.scope_id() != 0
                && src.ip().is_unicast_link_local()
                && dst.ip().is_unicast_link_local() =>
        {
            src.set_scope_id(dst.scope_id());
            std::net::SocketAddr::V6(src)
        }
        (local, _) => local,
    }
}

/// Connect with the appropriate transport security:
/// - TCP auth (MD5/AO) + GTSM: `connect_auth` creates the socket,
///   signs the SYN and arms the fd's TTL *before* `connect(2)` — the
///   SYN itself carries the GTSM TTL (RFC 5082 §3.1). A min-TTL
///   peer discards a default-TTL SYN, so a `set_ttl` applied to the
///   established stream would leave the session unable to come up.
///   The min-TTL filter is listener-side only.
/// - GTSM only: `connect_gtsm` creates the socket with TTL set.
/// - Neither: plain connect — bound to `local` when configured so the
///   peer sees the configured source address.
///
/// `local` is honoured in every branch: the auth and GTSM paths
/// `bind(2)` the raw socket to it before `connect(2)` so the SYN
/// carries the operator's chosen source IP (the same combined posture
/// BIRD/FRR offer via `local <ip>` + `password` / `ttl security`).
///
/// Lab-config tolerance: when `local` names an address this host does
/// not own (the `192.0.2.x` next-hop-self-as-hint case), every branch
/// retries without the bind so the session still comes up — the peer
/// without GTSM/auth still accepts the kernel-chosen source, and the
/// peer with auth/GTSM will fail the SYN's MAC/TTL check anyway, so
/// the retry never makes things worse.
///
/// The Err payload marks kernel-unsupported auth as fatal for this peer
/// (fail closed: the key was configured, running without it is worse
/// than not running the session).
fn connect_secure(
    sockaddr: std::net::SocketAddr,
    local: Option<std::net::SocketAddr>,
    auth: &TcpAuth,
    gtsm: &Gtsm,
) -> Result<TcpStream, (String, bool)> {
    // A link-local source needs its zone to bind: `IpAddr`-configured
    // sources carry none, and `bind(2)` refuses a zone-less link-local
    // (EINVAL) — the session would never dial. The session link's zone
    // comes from the peer sockaddr: a link-local destination is
    // on-link per RFC 4291 §2.5.6, so the egress interface the peer's
    // scope names is also the interface the source lives on — the
    // zone of the one is the zone of the other.
    let local = local.map(|l| zone_link_local_source(l, sockaddr));
    if !auth.is_none() {
        // RFC 5082 §3.1: the outbound TTL rides the fd arming below,
        // before connect(2), so the SYN carries it. GTSM's send TTL is
        // 255 whenever the feature is on (single-hop and multihop
        // alike — a GTSM transmitter never lowers it).
        let outbound_ttl = (!gtsm.is_disabled()).then_some(gtsm.outbound_ttl);
        match lr_osroute::tcp_auth::connect_auth(
            sockaddr,
            auth,
            Duration::from_secs(5),
            local,
            outbound_ttl,
        ) {
            Ok(s) => Ok(s),
            Err(e) => {
                if e.is_kernel_unsupported() {
                    Err((format!("session auth not supported by kernel: {e}"), true))
                } else if e.is_addr_not_available() && local.is_some() {
                    // Lab-config tolerance: the local address is not
                    // assigned to any interface. Fall back to the
                    // kernel-chosen source by retrying without the
                    // bind — mirrors the `connect_bound` arm below.
                    log_warn!(
                        Component::Bgp,
                        "local address {} not assigned to any interface; \
                         falling back to kernel-chosen source (auth path)",
                        local.unwrap().ip()
                    );
                    match lr_osroute::tcp_auth::connect_auth(
                        sockaddr,
                        auth,
                        Duration::from_secs(5),
                        None,
                        outbound_ttl,
                    ) {
                        Ok(s) => Ok(s),
                        Err(e2) => {
                            if e2.is_kernel_unsupported() {
                                Err((format!("session auth not supported by kernel: {e2}"), true))
                            } else {
                                Err((format!("{e2}"), false))
                            }
                        }
                    }
                } else {
                    Err((format!("{e}"), false))
                }
            }
        }
    } else if !gtsm.is_disabled() {
        match lr_osroute::gtsm::connect_gtsm(sockaddr, gtsm, Duration::from_secs(5), local) {
            Ok(s) => Ok(s),
            Err(e) => {
                if e.is_kernel_unsupported() {
                    Err((format!("GTSM not supported by kernel: {e}"), true))
                } else if e.is_addr_not_available() && local.is_some() {
                    log_warn!(
                        Component::Bgp,
                        "local address {} not assigned to any interface; \
                         falling back to kernel-chosen source (GTSM path)",
                        local.unwrap().ip()
                    );
                    match lr_osroute::gtsm::connect_gtsm(
                        sockaddr,
                        gtsm,
                        Duration::from_secs(5),
                        None,
                    ) {
                        Ok(s) => Ok(s),
                        Err(e2) => {
                            if e2.is_kernel_unsupported() {
                                Err((format!("GTSM not supported by kernel: {e2}"), true))
                            } else {
                                Err((format!("{e2}"), false))
                            }
                        }
                    }
                } else {
                    Err((format!("{e}"), false))
                }
            }
        }
    } else if let Some(local) = local {
        match lr_osroute::tcp_bind::connect_bound(local, sockaddr, Duration::from_secs(5)) {
            Ok(s) => Ok(s),
            // `local_address` is primarily a next-hop-self value and
            // may name an address the host does not own (192.0.2.x in
            // lab configs); fall back to the kernel's source choice
            // exactly as before the bind existed.
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                log_warn!(
                    Component::Bgp,
                    "local address {} not assigned to any interface; \
                     falling back to kernel-chosen source",
                    local.ip()
                );
                TcpStream::connect_timeout(&sockaddr, Duration::from_secs(5))
                    .map_err(|e2| (format!("{e2}"), false))
            }
            Err(e) => Err((format!("{e}"), false)),
        }
    } else {
        TcpStream::connect_timeout(&sockaddr, Duration::from_secs(5))
            .map_err(|e| (format!("{e}"), false))
    }
}

/// True for the canonical loopback address (127.0.0.1 or ::1) — NOT
/// for all of 127.0.0.0/8. Used by the self-connect guard in
/// `spawn_connector` to detect when an outbound TCP SYN was delivered
/// to this daemon's own listener via the loopback adapter.
///
/// Only the canonical 127.0.0.1 / ::1 counts: Windows sources a
/// self-routed connection from 127.0.0.1 (the loopback adapter's
/// primary address), while a legitimate connection from a configured
/// loopback alias (127.0.0.2, 127.10.0.1, etc. — the standard lab
/// topology for multi-daemon BGP tests) is NOT a self-connect. The
/// broader `is_loopback()` check (all of 127.0.0.0/8) would false-
/// positive on every lab test that uses loopback aliases.
fn is_canonical_loopback(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => *v4 == std::net::Ipv4Addr::LOCALHOST,
        std::net::IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// Ask the kernel whether a USABLE route exists to `peer` — a route
/// that would actually deliver the SYN to the peer, not a blackhole.
///
/// On Windows: `GetBestRoute2` returns the best route; if the route's
/// `NextHop` is the on-link form (all zeros) AND the interface is the
/// loopback or a blackhole discard interface, the route is NOT usable.
/// Simpler heuristic that works in practice: if the resolved source
/// address is `127.0.0.1`/`::1`, the kernel would route via loopback
/// (blackhole delivery), so return `false`.
///
/// On Linux: `ip route get` is the authoritative check — a blackhole
/// route returns "blackhole" in the output. This module doesn't shell
/// out (the daemon is platform-independent); instead it relies on the
/// daemon's own `route_reaches` check after connect (the self-connect
/// guard). On Linux the self-connect scenario doesn't arise because
/// Linux's blackhole route discards the SYN (no loopback delivery).
///
/// Returns `true` when a usable route is believed to exist (or the
/// platform can't tell), `false` only when we KNOW the route is
/// blackhole/loopback. The conservative `true` default keeps the
/// daemon running on platforms without the diagnostic.
fn route_reaches(peer: &std::net::SocketAddr) -> bool {
    imp::route_reaches(peer)
}

#[cfg(all(feature = "std", target_os = "windows"))]
mod route_check {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
    use windows_sys::Win32::Networking::WinSock::SOCKADDR_INET;

    /// Ask the kernel whether a USABLE route exists to `peer`.
    ///
    /// Windows has no blackhole route type — lr's "blackhole" installs
    /// are on-link rows on a real interface (the stack ARP-resolves the
    /// covered destination, resolution fails, traffic dies as
    /// host-unreachable). `GetBestRoute2` returns the on-link row's
    /// interface and its address as the source — NOT loopback. So
    /// checking the source for 127.0.0.1 (the previous approach) never
    /// fires: the blackhole looks like a normal on-link route to
    /// `GetBestRoute2`.
    ///
    /// The reliable signal: the route's **protocol tag + next hop**.
    /// lr's blackhole installs use `RouteProtocolNetMgmt` with an
    /// on-link next hop (0.0.0.0 / ::). A Babel-learned route uses
    /// `RouteProtocolRip` with a real gateway (e.g. 169.254.1.6).
    /// A connected route uses `RouteProtocolLocal` with on-link next
    /// hop — that IS usable (the peer is on-link). So: only treat the
    /// route as unreachable when it's an lr-installed blackhole
    /// (NetMgmt + on-link next hop). Everything else (Rip with a
    /// gateway, Local on-link, Bgp) is usable.
    pub fn route_reaches(peer: &std::net::SocketAddr) -> bool {
        let destination = sockaddr_for(peer);
        let mut best_route: MIB_IPFORWARD_ROW2 = unsafe { core::mem::zeroed() };
        let mut best_source: SOCKADDR_INET = unsafe { core::mem::zeroed() };
        let rc = unsafe {
            GetBestRoute2(
                core::ptr::null(),
                0,
                core::ptr::null(),
                &destination,
                0,
                &mut best_route,
                &mut best_source,
            )
        };
        if rc != NO_ERROR || best_route.InterfaceIndex == 0 {
            return false;
        }
        // lr's blackhole: Protocol == RouteProtocolNetMgmt AND next hop
        // is the on-link form (0.0.0.0 / ::). Everything else is usable.
        use windows_sys::Win32::Networking::WinSock::RouteProtocolNetMgmt;
        if best_route.Protocol == RouteProtocolNetMgmt {
            let nh = unsafe { inet_addr_of(&best_route.NextHop) };
            if is_zero_addr(&nh) {
                // lr's blackhole on-link row — don't dial.
                return false;
            }
        }
        true
    }

    /// True for 0.0.0.0 / :: (the on-link next-hop form).
    fn is_zero_addr(ip: &std::net::IpAddr) -> bool {
        match ip {
            std::net::IpAddr::V4(v4) => v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => v6.is_unspecified(),
        }
    }

    fn sockaddr_for(addr: &std::net::SocketAddr) -> SOCKADDR_INET {
        use windows_sys::Win32::Networking::WinSock::{
            AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
        };
        let mut sa: SOCKADDR_INET = unsafe { core::mem::zeroed() };
        match addr {
            std::net::SocketAddr::V4(a) => {
                let v4 = unsafe { &mut *core::ptr::addr_of_mut!(sa).cast::<SOCKADDR_IN>() };
                v4.sin_family = AF_INET;
                v4.sin_port = a.port().to_be();
                v4.sin_addr.S_un.S_un_b.s_b1 = a.ip().octets()[0];
                v4.sin_addr.S_un.S_un_b.s_b2 = a.ip().octets()[1];
                v4.sin_addr.S_un.S_un_b.s_b3 = a.ip().octets()[2];
                v4.sin_addr.S_un.S_un_b.s_b4 = a.ip().octets()[3];
            }
            std::net::SocketAddr::V6(a) => {
                let v6 = unsafe { &mut *core::ptr::addr_of_mut!(sa).cast::<SOCKADDR_IN6>() };
                v6.sin6_family = AF_INET6;
                v6.sin6_port = a.port().to_be();
                v6.sin6_addr.u.Byte = a.ip().octets();
                v6.Anonymous.sin6_scope_id = a.scope_id();
            }
        }
        sa
    }

    unsafe fn inet_addr_of(sa: &SOCKADDR_INET) -> std::net::IpAddr {
        use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};
        let family = unsafe { sa.si_family };
        if family == AF_INET6 {
            let v6 = unsafe { &*core::ptr::addr_of!(*sa).cast::<SOCKADDR_IN6>() };
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(v6.sin6_addr.u.Byte))
        } else {
            let v4 = unsafe { &*core::ptr::addr_of!(*sa).cast::<SOCKADDR_IN>() };
            let s = &v4.sin_addr.S_un.S_un_b;
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(s.s_b1, s.s_b2, s.s_b3, s.s_b4))
        }
    }
}

#[cfg(all(feature = "std", target_os = "windows"))]
use route_check as imp;
#[cfg(all(feature = "std", not(target_os = "windows")))]
mod imp {
    pub fn route_reaches(_peer: &std::net::SocketAddr) -> bool {
        // Non-Windows: Linux's blackhole discards the SYN (no loopback
        // delivery), so the self-connect scenario doesn't arise. Always
        // dial — the self-connect guard catches the rare case.
        true
    }
}

/// Drop-guard latching one connector generation as exited (see
/// `PeerEntry::connector_gen`).
struct ConnectorExitAck {
    gen: u64,
    exited: Arc<AtomicU64>,
}

impl Drop for ConnectorExitAck {
    fn drop(&mut self) {
        self.exited.store(self.gen, Ordering::Relaxed);
    }
}

/// The §6.8 collision-loss reconnect backoff, factored out of the
/// connector loop so the policy is unit-testable. See the backoff-
/// policy comment inside `spawn_connector` for the loop context.
///
/// `sibling_inbound_established` — the state of this peer's inbound
/// challenger session (the §6.8 collision sibling the daemon
/// registers for a bidirectional peer), if one exists:
///
/// - `None` — no challenger session exists (the daemon has no
///   listener for this peer, or the peer is outbound-only): the
///   peer's surviving session is unobservable from here, so the
///   hold-window wait is the only protection and applies unchanged.
/// - `Some(true)` — the challenger is Established: the peer's
///   surviving transport IS our inbound; the churn guard at the loop
///   top holds the connector anyway, and the hold-window cadence
///   keeps any future dial attempts quiet.
/// - `Some(false)` — the challenger exists and is not Established:
///   the total-loss shape. The RFC 4271 §6.8 procedure is
///   non-convergent under a delivery skew — each side legally
///   resolves against a sibling in OpenConfirm on one side and
///   Established on the other, so both transports die (BIRD and FRR
///   implement the same arms and share the hole). The "peer holds a
///   live session" premise of the hold window is false, so recovery
///   speed is the convergence tool: the ordinary doubling ladder
///   redials in seconds, and the churn guard holds the connector
///   the moment the sibling establishes (a dial that slips through
///   earlier bounces off the peer's Established-protection rule at
///   most once per ladder step).
///
/// `ladder_ms` is the connector's current ordinary-backoff value
/// (the doubling ladder state); `hold_window_ms` is the clamped
/// peer-hold-time wait (`collision_backoff_ms`).
fn collision_loss_backoff_ms(
    sibling_inbound_established: Option<bool>,
    ladder_ms: u64,
    hold_window_ms: u64,
) -> u64 {
    match sibling_inbound_established {
        None | Some(true) => hold_window_ms,
        Some(false) => (ladder_ms * 2).clamp(1_000, 30_000),
    }
}

/// Unit tests for the §6.8 collision-loss backoff decision
/// (`collision_loss_backoff_ms`). The E2E shapes are covered by
/// `crates/lr-cli/tests/daemon_collision.rs` (the total-loss recovery)
/// and `tests/interop/bgp_collision_backoff.sh` (the no-listener
/// hold-window wait); these pin the pure decision table.
#[cfg(test)]
mod collision_loss_backoff_tests {
    use super::*;

    /// No inbound challenger session (the daemon has no listener for
    /// the peer): the peer's surviving session is unobservable, so
    /// the hold-window wait applies unchanged — the shape the
    /// `bgp_collision_backoff.sh` interop lab pins end-to-end.
    #[test]
    fn no_challenger_session_waits_out_the_hold_window() {
        assert_eq!(collision_loss_backoff_ms(None, 1_000, 90_000), 90_000);
        // The ladder value must not leak into the decision.
        assert_eq!(collision_loss_backoff_ms(None, 30_000, 10_000), 10_000);
    }

    /// Challenger Established: the peer's surviving transport is our
    /// own inbound; the churn guard holds the connector and the
    /// hold-window cadence keeps any future dials quiet.
    #[test]
    fn established_challenger_waits_out_the_hold_window() {
        assert_eq!(collision_loss_backoff_ms(Some(true), 1_000, 90_000), 90_000);
    }

    /// The total-loss shape (challenger exists, not Established): both
    /// transports died in the §6.8 race, nobody holds a session, and
    /// recovery speed converges the pair — the ordinary doubling
    /// ladder, floored at the base delay and capped at the same
    /// 30 s ceiling the ordinary path uses.
    #[test]
    fn total_loss_uses_the_ordinary_ladder() {
        assert_eq!(collision_loss_backoff_ms(Some(false), 1_000, 90_000), 2_000);
        assert_eq!(collision_loss_backoff_ms(Some(false), 4_000, 90_000), 8_000);
        // Cap and floor.
        assert_eq!(
            collision_loss_backoff_ms(Some(false), 30_000, 90_000),
            30_000
        );
        assert_eq!(
            collision_loss_backoff_ms(Some(false), u64::MAX / 2, 90_000),
            30_000,
            "a saturated ladder clamps instead of overflowing"
        );
        assert_eq!(collision_loss_backoff_ms(Some(false), 0, 90_000), 1_000);
    }
}

/// One outbound peer: connect, run the session until it drops, back
/// off, repeat — for the lifetime of the daemon.
fn spawn_connector(
    rt: &Arc<Runtime>,
    reactor: &bgp_reactor::BgpReactor,
    entry: &PeerEntry,
    cfg: &DaemonConfig,
    live: Arc<AtomicUsize>,
) {
    let rt = Arc::clone(rt);
    let remote = entry.spec.remote.clone().expect("outbound peer has remote");
    let auth = entry.auth.clone();
    let gtsm = entry.gtsm;
    let handle = entry.handle;
    // Configuration-reload stop flag: the connector's loop and every
    // sleep check it, so a reload that removes or replaces this peer
    // retires the thread within one sleep slice (≤100 ms) or one
    // backoff pass instead of dialing the now-unconfigured address.
    let stop = Arc::clone(&entry.stop);
    // Generation bookkeeping (see `PeerEntry::connector_gen`): this
    // spawn takes the next generation and the ack latches it on every
    // exit path — plain return, stop flag, daemon shutdown, panic.
    let connector_gen = Arc::clone(&entry.connector_gen);
    let connector_exited = Arc::clone(&entry.connector_exited);
    let this_generation = connector_gen.fetch_add(1, Ordering::Relaxed) + 1;
    // RFC 4271 §6.8 churn guard: a bidirectional peer holds one transport
    // at a time once its inbound challenger session is Established — the
    // remote's resolver (or ours) has already picked a winner, so a fresh
    // outbound dial would only bounce off the peer's Established-protection
    // rule (Cease / Connection Collision Resolution) and churn both ends.
    // Stay passive until the winning session goes away.
    let sibling_in = entry.handle_in;
    // Latched on a §6.8 collision loss (observability + future policy
    // hooks; the connector's own backoff policy drives the timing).
    let lost_once = Arc::clone(&entry.outbound_lost_collision);
    let label = entry.spec.label().to_string();
    // Collision-lost cooldown: after THIS transport loses a §6.8 collision
    // the peer holds a live session we cannot see. Wait out roughly its
    // hold-time window (clamped 10–120 s) before dialing again — BIRD/FRR
    // parity: the losing connection waits out its ConnectRetry instead of
    // hammering the peer at the base delay. The connector's end-handling
    // narrows this to the shapes where the peer's surviving session is
    // really unobservable from here (no listener) or is our own inbound
    // challenger — see the backoff-policy comment there.
    let collision_backoff_ms =
        (entry.spec.hold_time.unwrap_or(cfg.hold_time) as u64).clamp(10, 120) * 1_000;
    let bfd = entry.bfd.clone();
    // draft-ietf-idr-bgp-bfd-strict-mode-19: captured into the
    // connector's closure so the BFD hold-off check can apply the
    // strict-mode gate (block establishment whenever BFD is down,
    // not just after the first Up-to-Down transition).
    let entry_bfd_strict_mode = entry.bfd_strict_mode;
    // The reactor clone this connector's session submissions ride
    // on (see `bgp_reactor.rs`).
    let reactor = reactor.clone();
    // Source the connection from the configured local address when
    // one exists (port 0 = ephemeral). Precompute one candidate per
    // family: the remote may be a hostname that resolves to either
    // family, and binding a v4 source on a v6 socket fails with
    // EINVAL ("local and peer address families differ").
    let local_v4 = dial_local_address(cfg, &entry.spec, false)
        .map(|ip| std::net::SocketAddr::new(to_std_ip(ip), 0));
    let local_v6 = dial_local_address(cfg, &entry.spec, true)
        .map(|ip| std::net::SocketAddr::new(to_std_ip(ip), 0));
    let _ = thread::Builder::new()
        .name(format!("lr-connect-{}", label))
        .spawn(move || {
            // Latch this connector's generation on exit — every path,
            // including a panic unwind, so a reload waiting on the
            // predecessor never waits on a thread that is already
            // gone.
            let _exit_ack = ConnectorExitAck {
                gen: this_generation,
                exited: connector_exited,
            };
            let mut backoff_ms: u64 = 1_000;
            // Logs the churn guard's engagement once per continuous
            // hold-off (the guard polls every 500 ms; without the flag
            // the log would repeat at that cadence — and without the
            // line at all, an operator watching a silent connector
            // cannot tell “held off by the inbound winner” from a
            // stuck dial).
            let mut holding_off_logged = false;
            loop {
                // A reload stopped this peer: exit without dialing.
                if stop.load(Ordering::Relaxed) {
                    log_info!(
                        Component::Bgp,
                        "peer {label}: connector stopped (configuration reload)"
                    );
                    return;
                }
                if !rt.running.load(Ordering::Relaxed) {
                    break;
                }
                dispatch_signals(&rt);
                if !rt.running.load(Ordering::Relaxed) {
                    break;
                }
                // BFD hold-off. The default `bfd = true` behaviour
                // blocks re-establishment after the session has been
                // Up at least once (the typical fast-fail gate).
                // draft-ietf-idr-bgp-bfd-strict-mode-19: when the
                // peer advertises strict-mode, the gate also blocks
                // the first establishment — the session does not come
                // up until BFD reports Up, with no hold-timer
                // fallback.
                if let Some(bfd) = &bfd {
                    let ever_up = bfd.ever_up.load(Ordering::Relaxed);
                    let up = bfd.up.load(Ordering::Relaxed);
                    let admin_down = bfd.admin_down.load(Ordering::Relaxed);
                    // The draft treats AdminDown as an acceptable
                    // non-Down state for the strict-mode gate
                    // (§8.5.1), so only a real Down blocks.
                    let block = if entry_bfd_strict_mode {
                        !up && !admin_down
                    } else {
                        ever_up && !up
                    };
                    if block {
                        sleep_interruptible_peer(&rt, &stop, Duration::from_millis(200));
                        continue;
                    }
                }
                // RFC 4271 §6.8 churn guard: the sibling inbound session
                // is Established — the peer already picked its transport.
                if let Some(hin) = sibling_in {
                    let hold_off = rt
                        .router
                        .read()
                        .unwrap()
                        .session_peer_state(hin)
                        .map(|s| s == "Established")
                        .unwrap_or(false);
                    if hold_off {
                        if !holding_off_logged {
                            holding_off_logged = true;
                            log_info!(
                                Component::Bgp,
                                "peer {label}: inbound session Established — \
                                 holding the outbound connector (RFC 4271 §6.8: \
                                 the peer already picked its transport)"
                            );
                        }
                        sleep_interruptible_peer(&rt, &stop, Duration::from_millis(500));
                        continue;
                    }
                    holding_off_logged = false;
                }
                // Max-prefix Restart cooldown (FRR `bgp maximum-prefix
                // restart <secs>` / BIRD `restart time`): a peer that
                // tripped the hard limit tore the session down and armed a
                // re-establishment gate. Stay passive until the cooldown
                // elapses so the peer cannot re-learn a route that would
                // immediately re-trip the limit. A cooldown of 0 (the
                // default) makes Restart behave like Teardown and this
                // branch is a no-op.
                if let Some(remaining) = rt
                    .router
                    .read()
                    .unwrap()
                    .session_restart_cooldown_remaining(handle)
                {
                    // Poll at a sub-second cadence so shutdown and a
                    // router-clock tick both land promptly.
                    sleep_interruptible_peer(&rt, &stop, Duration::from_millis(remaining.min(500)));
                    continue;
                }
                let sockaddr = match resolve(&remote) {
                    Some(a) => a,
                    None => {
                        // A resolution failure is usually transient
                        // (the resolver restarting, a cold DNS path at
                        // boot) — the same class of failure as a
                        // refused TCP dial below. Retiring the
                        // connector here meant a single failed lookup
                        // permanently disabled the peer until a daemon
                        // restart, while a peer that resolved but
                        // refused connections retried forever. Ride
                        // the same backoff ladder a failed dial uses
                        // (FRR's bgpd retries the resolution on each
                        // ConnectRetry expiry).
                        log_warn!(
                            Component::Bgp,
                            "peer {label}: cannot resolve {remote} (retrying in {backoff_ms}ms)"
                        );
                        sleep_interruptible_peer(&rt, &stop, Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(30_000);
                        continue;
                    }
                };
                // Route-aware dial guard: before dialing, check whether
                // the kernel has a route to the peer. When the daemon's
                // own blackhole route covers the peer (the production
                // topology: static 172.23.10.96/27 blackhole covers
                // .98/.101), the blackhole is NOT a usable route — the
                // SYN would be delivered to loopback (self-connect).
                // Wait for Babel to install the /32 route that overrides
                // the blackhole BEFORE dialing.
                //
                // This avoids the "backoff expires but no route →
                // self-connect → backoff again" timing loop the
                // production report described. The check uses
                // GetBestRoute2 (Windows) / ip route get (Linux) to
                // ask the kernel, NOT a static config lookup — so it
                // adapts to Babel's route install/withdraw cadence in
                // real time.
                if !route_reaches(&sockaddr) {
                    log_info!(
                        Component::Bgp,
                        "peer {label}: waiting for a kernel route to {remote} (covered by blackhole or no route yet)"
                    );
                    // Short poll — don't consume the full backoff
                    // (which would be 30 s on the ladder). Poll every
                    // 1 s so Babel's /32 route lands and the next dial
                    // happens immediately.
                    sleep_interruptible_peer(&rt, &stop, Duration::from_millis(1_000));
                    continue;
                }
                log_info!(Component::Bgp, "peer {label}: connecting to {remote} ...");
                let local = if sockaddr.is_ipv6() { local_v6 } else { local_v4 };
                match connect_secure(sockaddr, local, &auth, &gtsm) {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        // Log the actual source IP the kernel assigned
                        // after the bind+connect. The message shows BOTH
                        // endpoints so the operator can distinguish an
                        // outbound dial (local → remote) from an inbound
                        // accept (remote → local). The previous wording
                        // "connected from <local>" was ambiguous and was
                        // read as "the peer connected from <local>" —
                        // i.e. a self-connect — when <local> is the
                        // daemon's own interface address.
                        let actual_local = stream.local_addr().ok();
                        if let Some(la) = &actual_local {
                            log_info!(
                                Component::Bgp,
                                "peer {label}: outbound TCP established {la} -> {sockaddr}"
                            );
                        }
                        // Self-connect guard: if the kernel routed the
                        // outbound SYN through loopback (source IP is
                        // 127.0.0.1 or ::1) AND the destination is NOT
                        // a loopback address, the connection was
                        // accepted by THIS daemon's own listener on
                        // 0.0.0.0:179. Both ends of the TCP connection
                        // are the same process — the BGP OPEN exchange
                        // sees the same router-id on both sides, and
                        // §6.8 collision resolution fires endlessly
                        // (Cease/7 every reconnect cycle). This happens
                        // when the destination is covered by a blackhole
                        // route the daemon itself installed (e.g. a
                        // static `172.23.10.96/27 blackhole` covering
                        // the peer `172.23.10.98`) and Windows delivers
                        // the SYN to loopback instead of discarding it.
                        //
                        // The guard ONLY fires when the source is
                        // 127.0.0.1/::1 AND the destination is NOT
                        // loopback — a legitimate connection to
                        // 127.0.0.1 (the standard lab topology) sources
                        // from 127.0.0.1 too, and that is NOT a
                        // self-connect. Only a non-loopback destination
                        // that somehow resolves to a loopback source is
                        // the self-connect symptom.
                        //
                        // Abort the connection immediately — do NOT
                        // proceed to BGP OPEN exchange. The connector's
                        // backoff grows the ladder, giving Babel time to
                        // install the /32 route that overrides the
                        // blackhole and lets the next dial reach the
                        // actual peer.
                        if let Some(la) = &actual_local {
                            if is_canonical_loopback(&la.ip())
                                && !is_canonical_loopback(&sockaddr.ip())
                            {
                                log_error!(
                                    Component::Bgp,
                                    "peer {label}: ABORTED self-connect from {la} — \
                                     the outbound SYN was delivered to this daemon's own \
                                     listener via loopback (the destination is likely \
                                     covered by a blackhole route the daemon installed). \
                                     Waiting for the Babel /32 route to override the \
                                     blackhole before the next dial."
                                );
                                drop(stream);
                                // Treat as a non-collision failure: grow
                                // the backoff ladder so the next dial waits
                                // for Babel to converge.
                                backoff_ms = (backoff_ms * 2).min(30_000);
                                log_debug!(
                                    Component::Bgp,
                                    "peer {label}: reconnecting in {backoff_ms}ms"
                                );
                                sleep_interruptible_peer(&rt, &stop, Duration::from_millis(backoff_ms));
                                continue;
                            }
                        }
                        live.fetch_add(1, Ordering::Relaxed);
                        // Submit the established socket to the session
                        // reactor and block on the completion channel —
                        // the connector owns the peer lifecycle (dial,
                        // backoff ladder), the reactor owns the session
                        // pump. The old shape called `run_peer_session`
                        // inline on this thread; blocking on the
                        // completion is the same lifecycle, minus the
                        // per-session poll thread.
                        let (end_tx, end_rx) = std::sync::mpsc::channel::<bgp_reactor::SessionEnd>();
                        let submitted =
                            reactor.submit(stream, handle, bfd.clone(), Box::new(move |end| {
                                // The reactor runs this exactly once,
                                // after the socket is closed — the send
                                // cannot block (unbounded channel).
                                let _ = end_tx.send(end);
                            }));
                        let end = match (submitted, end_rx.recv()) {
                            (Err(e), _) => {
                                log_error!(
                                    Component::Bgp,
                                    "peer {label}: session submit failed: {e}"
                                );
                                bgp_reactor::SessionEnd::DaemonShutdown
                            }
                            (_, Err(_)) => {
                                // The reactor dropped its end without a
                                // completion (the daemon is exiting).
                                bgp_reactor::SessionEnd::DaemonShutdown
                            }
                            (_, Ok(end)) => end,
                        };
                        live.fetch_sub(1, Ordering::Relaxed);
                        let collision_lost =
                            end == bgp_reactor::SessionEnd::CollisionLost;
                        if collision_lost {
                            lost_once.store(true, Ordering::Relaxed);
                        }
                        if end.is_err_path() {
                            log_error!(
                                Component::Bgp,
                                "peer {label}: session ended: {}",
                                end.message()
                            );
                        }
                        if !rt.running.load(Ordering::Relaxed) {
                            break;
                        }
                        // Backoff policy: a transport that actually carried
                        // an Established session resets the ladder; a §6.8
                        // collision loss waits out the peer's hold window
                        // (the peer holds a live session we cannot see —
                        // dialing sooner only bounces off its
                        // Established-protection rule, RFC 4271 §6.8);
                        // every other failure grows the ladder. The old
                        // string-match on `"collision resolution"` is the
                        // enum equality above. The collision-loss arm
                        // delegates to `collision_loss_backoff_ms`, which
                        // narrows the hold-window wait to the shapes where
                        // the peer's live session is real — see that
                        // function's docs for the total-loss rationale.
                        if collision_lost {
                            let sibling_established = sibling_in.map(|hin| {
                                rt.router
                                    .read()
                                    .unwrap()
                                    .session_peer_state(hin)
                                    .map(|s| s == "Established")
                                    .unwrap_or(false)
                            });
                            backoff_ms =
                                collision_loss_backoff_ms(sibling_established, backoff_ms, collision_backoff_ms);
                        } else if !end.is_err_path()
                            || rt.router.read().unwrap().session_was_established(handle)
                        {
                            backoff_ms = 1_000;
                        } else {
                            backoff_ms = (backoff_ms * 2).min(30_000);
                        }
                        log_debug!(Component::Bgp, "peer {label}: reconnecting in {backoff_ms}ms");
                        sleep_interruptible_peer(&rt, &stop, Duration::from_millis(backoff_ms));
                    }
                    Err((e, fatal)) => {
                        if fatal {
                            log_error!(Component::Bgp, "peer {label}: {e}");
                            return;
                        }
                        log_warn!(
                            Component::Bgp,
                            "peer {label}: connect failed ({e}); retrying in {backoff_ms}ms"
                        );
                        sleep_interruptible_peer(&rt, &stop, Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(30_000);
                    }
                }
            }
        });
}

/// BGP-LS projection driver (issue #60 daemon wiring + End.X
/// follow-up, plus the Egress Peer Engineering follow-up that
/// projects the daemon's BGP peer sessions). Owned by the ticker
/// thread; one pass per 50 ms tick polls each configured OSPF area's
/// `topology_version` against the cached value and, on change, runs
/// [`DefaultRouter::bgpls_republish`] to push an incremental
/// MP_REACH / MP_UNREACH UPDATE of the plain NLRIs (Node / Link /
/// Prefix + SRv6 End SID) to every BGP-LS session, and
/// [`DefaultRouter::bgpls_republish_end_x`] to push the End.X /
/// LAN End.X NLRIs paired with their BGP-LS Attribute (RFC 9514 §7
/// SRv6 Endpoint Behavior) — one UPDATE per End.X NLRI since each
/// carries its own attribute.
///
/// After the area walk, the driver also polls the daemon's BGP
/// session identity hash ([`DefaultRouter::bgp_session_identity_hash`])
/// and, on change, runs [`DefaultRouter::bgpls_republish_epe`] to
/// push an incremental MP_REACH / MP_UNREACH UPDATE of the EPE Link
/// NLRI set (RFC 9086 §3 + §5 — one NLRI per Established BGP peer
/// session, paired with a BGP-LS Attribute carrying the PeerNode
/// SID) to every BGP-LS session. The EPE projection is router-wide
/// (not per-area) so it lives at the driver level, not in the
/// per-area cache.
///
/// `areas` is the configured subset (an empty list means "every area
/// the router holds"); `as_number` and `bgp_ls_id` are the BGP-LS
/// speaker identity from the `[bgp_ls]` config block. The per-area
/// cache holds the last `topology_version` seen and the last projected
/// NLRI set (plain NLRIs and End.X pairs separately) so the next pass
/// computes a true diff against the new projection (not a full
/// resend). The driver-level `epe_pairs` cache and `epe_session_hash`
/// mirror that for the EPE projection.
pub(crate) struct BgplsDriver {
    as_number: u32,
    bgp_ls_id: u32,
    /// RFC 9552 §3.2 BGP-LS Instance-ID — carried in every emitted
    /// NLRI's `identifier` field, sourced from the operator's
    /// `[bgp_ls] instance_id` configuration. Defaults to 0 (the
    /// RFC 9552 §3.2 single-instance recommendation).
    instance_id: u64,
    areas: Vec<u32>,
    cache: HashMap<u32, BgplsAreaCache>,
    /// Last projected EPE `(BgpLsNlri, BgpLsAttr)` pair set, so
    /// [`DefaultRouter::bgpls_republish_epe`] computes a true diff
    /// against it. Router-wide — the EPE projection is not per-area.
    epe_pairs: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )>,
    /// Last seen [`DefaultRouter::bgp_session_identity_hash`] value.
    /// The tick step re-projects the EPE NLRI set only when this
    /// changes — saves a per-tick full projection when the BGP
    /// session table is stable.
    epe_session_hash: u64,
}

/// Per-area BGP-LS driver cache. `version` is the last seen
/// `topology_version`; `nlris` is the last projected plain NLRI set
/// (Node / Link / Prefix + SRv6 End SID NLRIs) so
/// [`DefaultRouter::bgpls_republish`] computes the delta against it;
/// `end_x_pairs` is the last projected End.X `(BgpLsNlri, BgpLsAttr)`
/// pair set so [`DefaultRouter::bgpls_republish_end_x`] computes its
/// own delta against it. The two caches are independent — the plain
/// NLRI projection does not touch the End.X database, and the End.X
/// projection does not touch the LSA walk the plain projection runs.
struct BgplsAreaCache {
    version: u64,
    nlris: Vec<lr_bgp::path::bgp_ls::BgpLsNlri>,
    end_x_pairs: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )>,
}

impl BgplsDriver {
    /// Build a driver from the daemon's `[bgp_ls]` config. The daemon
    /// passes the `effective_as_number` (resolving the `0`-inherit
    /// sentinel against `local_as` before constructing).
    pub(crate) fn new(cfg: &crate::daemon_config::BgpLsSpec, local_as: u32) -> Self {
        Self {
            as_number: cfg.effective_as_number(local_as),
            bgp_ls_id: cfg.bgp_ls_id,
            instance_id: cfg.bgp_ls_instance_id,
            areas: cfg.areas.clone(),
            cache: HashMap::new(),
            epe_pairs: Vec::new(),
            epe_session_hash: 0,
        }
    }

    /// One driver pass. Walks the configured area set (or every area
    /// the router holds when `areas` is empty), compares each area's
    /// `topology_version` against the cached value, and runs
    /// `bgpls_republish` (plain NLRIs) and `bgpls_republish_end_x`
    /// (End.X NLRIs with attribute) on change. After the area walk,
    /// polls the daemon's BGP session identity hash and runs
    /// `bgpls_republish_epe` (EPE Link NLRIs with PeerNode SID
    /// attribute) when it changes.
    fn tick(&mut self, router: &mut DefaultRouter) {
        // Snapshot the area set under the write lock we already hold.
        // An empty configured list means "every area the router holds"
        // — a router that learns areas dynamically does not need them
        // listed up front.
        let areas: Vec<u32> = if self.areas.is_empty() {
            router.ospf_area_ids().to_vec()
        } else {
            self.areas.clone()
        };
        for area_id in areas {
            let version = router.ospf_area_topology_version(area_id).unwrap_or(0);
            let known = self
                .cache
                .get(&area_id)
                .map(|c| c.version)
                .unwrap_or(u64::MAX);
            if known == version {
                continue;
            }
            // First time we see this area: seed the cache with the
            // current projection so the first change is a delta, not
            // the full set. The version is set to the current
            // `topology_version`, so a subsequent bump triggers a real
            // republish.
            let entry = self.cache.entry(area_id).or_insert_with(|| BgplsAreaCache {
                version,
                nlris: Vec::new(),
                end_x_pairs: Vec::new(),
            });
            let diff = router.bgpls_republish(
                area_id,
                self.as_number,
                self.bgp_ls_id,
                self.instance_id,
                &mut entry.nlris,
            );
            // The End.X projection is a no-op for OSPFv2 areas (the
            // Srv6Database is empty); running it unconditionally keeps
            // the daemon loop simple and lets the End.X projection
            // reuse the same topology_version bump the plain
            // projection already gated on.
            let x_diff = router.bgpls_republish_end_x(
                area_id,
                self.as_number,
                self.bgp_ls_id,
                self.instance_id,
                &mut entry.end_x_pairs,
            );
            entry.version = version;
            if !diff.added.is_empty()
                || !diff.removed.is_empty()
                || !x_diff.added.is_empty()
                || !x_diff.removed.is_empty()
                || !x_diff.updated.is_empty()
            {
                log_info!(
                    Component::Bgp,
                    "bgp-ls republish area {}: +{} -{} ~{} | end.x +{} -{} ^{} ~{}",
                    area_id,
                    diff.added.len(),
                    diff.removed.len(),
                    diff.unchanged.len(),
                    x_diff.added.len(),
                    x_diff.removed.len(),
                    x_diff.updated.len(),
                    x_diff.unchanged,
                );
            }
        }
        // EPE projection: poll the daemon's BGP session identity
        // hash and re-project on change. The EPE projection is
        // router-wide (one NLRI per Established BGP peer session),
        // so it does not fit in the per-area cache. The hash gate
        // keeps the per-tick cost negligible when the BGP session
        // table is stable.
        let session_hash = router.bgp_session_identity_hash();
        if session_hash == self.epe_session_hash {
            return;
        }
        let epe_diff = router.bgpls_republish_epe(
            self.as_number,
            self.bgp_ls_id,
            self.instance_id,
            &mut self.epe_pairs,
        );
        self.epe_session_hash = session_hash;
        if !epe_diff.added.is_empty()
            || !epe_diff.removed.is_empty()
            || !epe_diff.updated.is_empty()
        {
            log_info!(
                Component::Bgp,
                "bgp-ls epe republish: +{} -{} ^{} ~{}",
                epe_diff.added.len(),
                epe_diff.removed.len(),
                epe_diff.updated.len(),
                epe_diff.unchanged,
            );
        }
    }
}

/// The kernel-mirror thread: the
/// Loc-RIB → kernel FIB path runs on its own thread subscribed to the
/// daemon's [`EventBus`], so kernel route I/O (netlink writes, the
/// IP Helper calls) never happens under the router's writer lock —
/// before the wiring the ticker applied the mirror inline while
/// holding `router.write()`, and a slow kernel stalled every session
/// pump.
///
/// The thread drains the bus in receive order; a batch the publisher
/// published between two `recv`s applies in publish order (the bus is
/// per-subscriber FIFO). The daemon has one publisher — the ticker
/// that drains `poll_events` — except the OSPF standalone daemons,
/// whose main loops also drain and publish; there the two publishers
/// interleave only between their own batches, so per-key
/// install-then-withdraw order is preserved within a publisher and
/// keyed installs are idempotent across publishers (the kernel
/// replace semantics both BIRD and FRR rely on too).
///
/// [`EventBus::close`] is the exit signal: after the daemon's exit
/// path publishes its last events and closes the bus, the mirror
/// drains its queue, observes `Disconnected`, and exits —
/// [`KernelMirrorThread::close_and_join`] then returns, so the
/// daemon's main thread knows every accepted route event was applied
/// (the shutdown withdrawals included) before the process exits.
pub(crate) struct KernelMirrorThread {
    bus: lr_router::event_bus::EventBus,
    join: Mutex<Option<thread::JoinHandle<()>>>,
}

impl KernelMirrorThread {
    /// Spawn the mirror thread. The subscription happens *before* the
    /// caller starts publishing (spawn the ticker right after this
    /// call, before anything that can produce router events) — the
    /// router accumulates its events in `pending_events` until
    /// `poll_events` drains them, so a subscriber that exists before
    /// the first drain misses nothing.
    fn spawn(
        bus: lr_router::event_bus::EventBus,
        install_kernel: bool,
        kernel_filter: Option<crate::daemon_policy::KernelFilter>,
        prefsrc: KernelPrefsrc,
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
                                // wake — loop once more.
                                continue;
                            }
                            // Deferred installs (next hop not in the FIB
                            // yet) are retried once a second — a BGP full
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
/// ([`KernelMirrorThread`]) — see its docs for the ordering and
/// shutdown contract.
///
/// When the BGP-LS slot holds a driver, the ticker additionally polls
/// each configured OSPF area's `topology_version` once per pass and
/// runs the BGP-LS projection's incremental republish driver on
/// change. The driver state (per-area `topology_version` cache and
/// the last projected NLRI set) lives inside the [`BgplsDriver`]
/// behind the shared `bgp_ls_slot` — the ticker polls the slot every
/// pass, so a speaker-identity reload that swaps the driver takes
/// effect at the next tick without restarting the ticker.
///
/// The caller owns the returned join handle and MUST join it at
/// shutdown before [`Runtime::shutdown_event_bus`] — the handle's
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
    // `local_address_v6` — see [`KernelPrefsrc`].
    let prefsrc = KernelPrefsrc::from_config(cfg);
    let _ = rt.kernel_mirror.set(KernelMirrorThread::spawn(
        rt.event_bus.clone(),
        cfg.install_kernel,
        kernel_filter,
        prefsrc,
    ));
    let rt = Arc::clone(rt);
    Ok(thread::Builder::new()
        .name("lr-ticker".into())
        .spawn(move || {
            let bgp_ls_slot = bgp_ls_slot;
            let start = WallClock::now();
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
                // routes in the table — a silent blackhole after the
                // next restart re-adds only its own set.
                r.flush_rib_for_shutdown();
                let events = r.poll_events();
                drop(r);
                publish_and_log(&rt.event_bus, events);
            }
            // The bus stays open: the owning daemon mode closes it
            // (after any final publishes of its own) and joins the
            // mirror thread — see `Runtime::shutdown_event_bus`.
        })
        .expect("spawn ticker thread"))
}

/// Log one event and hand it to every bus subscriber. Called by the
/// threads that drain `poll_events` — the ticker (BGP/Babel and the
/// multi-protocol supervisor) and the OSPF main loops. Logging keeps
/// its place in the batch order; the publish is a bounded
/// `try_send` per subscriber, never blocking the publisher.
pub(crate) fn publish_and_log(bus: &lr_router::event_bus::EventBus, events: Vec<RouterEvent>) {
    for ev in events {
        log_event(&ev);
        bus.publish(ev);
    }
}

/// The private `lr-bgp` attribute tag that carries an RFC 8277 label
/// stack through the Loc-RIB (never transmitted on the wire).
const LR_MPLS_LABEL_STACK_TAG: u8 = 255; // pinned to AttrType::LrMplsLabelStack by a test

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
///   specific interface — Linux netlink refuses RTM_NEWROUTE with a
///   link-local RTA_GATEWAY and no RTA_OIF (EINVAL), and Windows'
///   `GetBestRoute2` cannot resolve an unscoped link-local at all;
/// * a **v4 next hop over v6 transport** (RFC 5549-shaped Babel: AE 1
///   Updates with a v4 NextHop TLV) is on-link on the *session's*
///   interface only — the kernel's own longest-prefix resolution can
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
        return; // 0 means "unresolved" — never pin
    }
    if let Ok(mut m) = nexthop_oifs().lock() {
        m.insert(next_hop, if_index);
    }
}

/// The egress interface the protocols registered for `next_hop`, if
/// any. `0` (unresolved) when no protocol has claimed the address —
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
/// (RFC 8277 BGP-LU → Linux MPLS, W3-extra.3).
#[derive(Debug, Clone, PartialEq, Eq)]
enum LspDecision {
    /// LSP **tail**: a locally originated labelled route carries the
    /// label remote peers use to reach the prefix — install the AF_MPLS
    /// pop route (in-label → `lo`, local delivery; PHP-style tails
    /// originate implicit-null instead and never take this branch).
    PopLocal(lr_mpls::Label),
    /// LSP **head**: a peer-advertised labelled route — install the
    /// encap route pushing `stack` toward the BGP next hop, so locally
    /// generated / forwarded IP traffic enters the LSP.
    Push(lr_mpls::LabelStack),
    /// Nothing labelled: plain IP install (or nothing).
    Plain,
}

/// Classify a best route for the LSP mirror. Pure — no I/O.
///
/// The label stack rides the private `LrMplsLabelStack` attribute the
/// protocol layer attaches to BGP-LU routes (both originated and
/// received). An implicit-null top label (3, RFC 3032 §2.1) means
/// penultimate-hop popping: the head must NOT push, plain forwarding is
/// correct. Received routes without a resolvable next hop are left
/// alone — there is nothing to point the encap route at.
fn lsp_decision(route: &lr_core::rib::Route) -> LspDecision {
    let Some(attr) = route
        .attributes
        .get(lr_core::attr::AttrTag(LR_MPLS_LABEL_STACK_TAG))
    else {
        return LspDecision::Plain;
    };
    let Ok(stack) = lr_mpls::LabelStack::decode_4octet(&attr.value) else {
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
/// effort, failures retried on the next event) and — when the kernel
/// has MPLS routing enabled (Linux `mpls_router`) — the RFC 8277 LSP
/// endpoints for labelled routes: a pop route per locally originated
/// label (tail) and an encap route per received labelled prefix (head).
/// Withdrawals reverse both halves.
struct KernelMirror {
    ip_table: Option<Box<dyn lr_osroute::OsRouteTable<Error = lr_osroute::OsRouteError>>>,
    /// Prefixes the kernel itself owns — connected routes (`proto
    /// kernel` / `RouteProtocolLocal`), scanned once at connect. A
    /// learned route for the *exact* same prefix would atomically
    /// REPLACE the connected row (`NLM_F_REPLACE` / the IP Helper's
    /// delete+recreate), severing the link its own gateway resolves
    /// over — observed live: a peer re-advertising the link's subnet
    /// (`169.254.6.0/24 via 169.254.6.2`) replaced the on-link route
    /// and every later install failed with ENETUNREACH. BIRD and FRR
    /// keep the connected route because it wins preference 0; lr's
    /// Loc-RIB has no connected import, so the mirror refuses the
    /// install instead.
    connected: std::collections::HashSet<Prefix>,
    /// Compiled `[kernel] export_filter`, if any. A rejected route is
    /// never installed — the FIB half of BIRD's `protocol kernel {
    /// export filter ...; }`. Connected routes bypass it: they are the
    /// kernel's own rows and are skipped before this check.
    kernel_filter: Option<crate::daemon_policy::KernelFilter>,
    /// Preferred source (BIRD `krt_prefsrc`) stamped on the mirrored
    /// FIB rows — the per-family `local_address` / `local_address_v6`
    /// pair (see [`KernelPrefsrc`]). The mirror picks the entry by the
    /// FIB row's family.
    prefsrc: KernelPrefsrc,
    /// Plain IP prefixes this mirror actually installed. `RouteWithdrawn`
    /// carries only the key, and some Loc-RIB entries never reach the
    /// kernel on purpose (connected prefixes, filtered routes,
    /// aggregates without a gateway). Deleting unconditionally would
    /// remove a row this process does not own — including the kernel's
    /// connected row for a prefix whose Loc-RIB entry was replaced by
    /// a learned path.
    installed: std::collections::HashSet<Prefix>,
    /// Installs whose next hop had no FIB route yet (`ENETUNREACH`) —
    /// typically a BGP full table arriving before the IGP/Babel underlay
    /// has converged (or while the underlay is re-converging). The route
    /// is retried on the mirror thread's idle timer; a withdrawal drops
    /// the pending entry.
    pending: HashMap<Prefix, (IpAddr, lr_core::rib::Protocol)>,
    /// Locally originated in-labels currently installed, keyed by
    /// prefix — `RouteWithdrawn` carries only the key, so the tail half
    /// needs this side table to know which label to delete.
    #[cfg(target_os = "linux")]
    tails: HashMap<Prefix, lr_mpls::Label>,
    #[cfg(target_os = "linux")]
    mpls: Option<lr_osroute::mpls_route::MplsNetlink>,
}

/// The per-family preferred source (BIRD `krt_prefsrc`) the kernel
/// mirror stamps on the FIB rows it installs — the Linux `RTA_PREFSRC`
/// counterpart of the daemon config's `[bgp] local_address` and
/// `local_address_v6`. BIRD's `protocol kernel` sets
/// `krt_prefsrc = MAIN_V4` / `MAIN_V6` on every FIB-exported route via
/// its export filter; lr has no filter DSL for FIB attributes, so the
/// daemon applies its configured local addresses directly
/// ([`KernelPrefsrc::from_config`]).
///
/// `v4` is used for IPv4 rows (including the RFC 5549 shape — an IPv4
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
    /// back to a v6 value when `local_address_v6` is unset — the same
    /// family-matching order [`originate_next_hop`] uses.
    fn from_config(cfg: &DaemonConfig) -> Self {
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
    fn new(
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
                        "os route table connected — installing kernel routes"
                    );
                    let mut t = t;
                    // Snapshot the kernel-owned (connected) prefixes the
                    // mirror must never replace — see `connected`.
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
            // not always surface them — Linux's `RTM_GETROUTE` with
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
                        "mpls route table connected — installing BGP-LU LSPs"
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
            mpls,
        }
    }

    #[cfg(test)]
    fn with_ip_table(
        ip_table: Box<dyn lr_osroute::OsRouteTable<Error = lr_osroute::OsRouteError>>,
    ) -> Self {
        Self::with_ip_table_and_filter(ip_table, None)
    }

    /// Test helper with a mirror that stamps `prefsrc` on installs.
    #[cfg(test)]
    fn with_ip_table_and_prefsrc(
        ip_table: Box<dyn lr_osroute::OsRouteTable<Error = lr_osroute::OsRouteError>>,
        prefsrc: KernelPrefsrc,
    ) -> Self {
        let mut mirror = Self::with_ip_table(ip_table);
        mirror.prefsrc = prefsrc;
        mirror
    }

    #[cfg(test)]
    fn with_ip_table_and_filter(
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
            mpls: None,
        }
    }

    /// Install one plain (non-blackhole, non-LSP) route through the
    /// resolved underlay gateway. An unresolved next hop — no FIB route
    /// yet, or `ENETUNREACH` on the add — is parked in
    /// [`pending`](Self::pending) and retried by
    /// [`retry_pending`](Self::retry_pending).
    fn install_plain(&mut self, prefix: Prefix, nh: IpAddr, protocol: lr_core::rib::Protocol) {
        // The kernel-owned guard: a learned route for a prefix the
        // kernel holds as *connected* must not replace the on-link row
        // — see `KernelMirror::connected`.
        if self.connected.contains(&prefix) {
            log_info!(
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
        // interface — see NEXTHOP_OIFS). 0 means unresolved: BGP/OSPF
        // next hops are usually reachable only through an IGP route
        // (or are a v4 prefix over a v6 gateway, RFC 5549), which the
        // kernel cannot resolve at add time. Ask the FIB explicitly,
        // like BIRD's recursive BGP next-hop resolution, and install
        // through the resolved underlay gateway and interface.
        let mut nh = nh;
        let mut oif = nexthop_oif(&nh);
        // BIRD `krt_prefsrc` (BIRD `protocol kernel`'s export filter
        // sets `krt_prefsrc = MAIN_V4/MAIN_V6` on every FIB row) — the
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
                let src = prefsrc
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "(none)".into());
                log_info!(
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
    fn retry_pending(&mut self) {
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

    fn apply(&mut self, events: &[RouterEvent]) {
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
                    // shape — plain, blackhole and LSP — so a filter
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
                                        log_info!(
                                            Component::Osroute,
                                            "lsp: in-label {} -> pop (local delivery) for {}",
                                            label.value,
                                            r.key.prefix
                                        );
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
                                        log_info!(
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
                    // second — BIRD behaves the same way).
                    if !mirrored {
                        // A static route with `next_hop = None` is a
                        // blackhole (FRR `Null0`, BIRD `blackhole`) —
                        // the operator wrote `next_hop "blackhole"` or
                        // omitted `next_hop` entirely (the daemon's
                        // static-route parser normalises both to None).
                        // Install via the platform's native discard
                        // mechanism (RTN_BLACKHOLE / RTF_BLACKHOLE /
                        // loopback-with-zero-next-hop).
                        //
                        // Connected routes and BGP aggregates also
                        // have `next_hop = None` but a different
                        // `protocol` — skip them (the kernel already
                        // has connected routes from interface
                        // assignment; aggregates have no meaningful
                        // gateway to install).
                        let is_blackhole =
                            r.protocol == lr_core::rib::Protocol::Static && r.next_hop.is_none();
                        if is_blackhole {
                            // Skip the kernel blackhole install when the
                            // prefix is already a connected (local)
                            // route — i.e. one of the host's own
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
                                log_info!(
                                    Component::Osroute,
                                    "mirror: skipping blackhole install for {} — \
                                     kernel connected route covers it (own address)",
                                    r.key.prefix
                                );
                            } else if let Some(table) = self.ip_table.as_mut() {
                                let prefsrc = self.prefsrc.for_prefix(&r.key.prefix);
                                match table.add_blackhole_route_prefsrc(r.key.prefix, prefsrc) {
                                    Ok(()) => {
                                        self.installed.insert(r.key.prefix);
                                        log_info!(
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
                        // gateway and no blackhole marker — skip the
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
                    // (see the install arm), so a withdrawal for one —
                    // interface down, or a connected row replaced in
                    // the Loc-RIB by a learned path — must not delete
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
                                log_info!(Component::Osroute, "mirror: route removed {}", k.prefix)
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

/// BMP collector mode (`--protocol bmp --listen ADDR:PORT`): the
/// monitoring-station side of RFC 7854 — accept BMP sessions from
/// routers (BIRD's `protocol bmp`, FRR's bmpbgpd), decode Peer Up/Down
/// and Route Monitoring, and mirror the observed prefixes into the
/// Loc-RIB so the runtime API (`routes`, `mrt <path>`) serves them like
/// any other source. One thread per BMP connection; BGP UPDATEs are
/// decoded with the `lr-bgp` codec (the 19-byte header included) and
/// withdrawals retract the corresponding entries.
///
/// Scope note: the Loc-RIB keys routes by prefix, so a prefix monitored
/// through several peers keeps the last-received path — the collector
/// is an operational view, not a full Adj-RIB-In replay (W5.3's
/// wire-parity harness will build that).
fn run_bmp_collector(cfg: &DaemonConfig, rid: RouterId) -> ExitCode {
    let Some(listen) = cfg.listen_addr() else {
        log_error!(Component::Bmp, "--protocol bmp requires --listen ADDR:PORT");
        return ExitCode::from(2);
    };
    let addr = match resolve(listen) {
        Some(a) => a,
        None => {
            log_error!(Component::Bmp, "invalid --listen address: {}", listen);
            return ExitCode::from(2);
        }
    };
    let listener = match bind_tcp_reuse(addr) {
        Ok(l) => l,
        Err(e) => {
            log_error!(Component::Bmp, "bind {} failed: {}", addr, e);
            return ExitCode::from(1);
        }
    };
    log_info!(Component::Bmp, "collector listening on {}", addr);
    if let Err(sig) = signal::init() {
        log_error!(
            Component::Daemon,
            "cannot install signal handlers (signal {})",
            sig
        );
        return ExitCode::from(1);
    }
    let running = Arc::new(AtomicBool::new(true));
    let router = Arc::new(RwLock::new(DefaultRouter::new()));
    let runtime = Arc::new(Runtime {
        event_bus: lr_router::event_bus::EventBus::new(),
        kernel_mirror: std::sync::OnceLock::new(),
        reload_gate: Arc::new(Mutex::new(())),
        reload: Arc::new(|| {
            // BMP collector reload is not supported (the collector is a
            // passive listener that accepts BMP sessions from routers;
            // re-binding the listener would drop live sessions). The
            // log file is still re-opened so the operator's `logrotate`
            // postrotate SIGHUP works on the BMP daemon — the
            // `reopen_log_file` helper re-opens the path the live
            // `[logging] file` carries without touching the rest of
            // the configuration.
            let mut lines = vec!["bmp: configuration reload is not supported".to_string()];
            match daemon_logger::reopen_log_file() {
                Ok(()) => lines.push("bmp: log file re-opened (SIGHUP)".to_string()),
                Err(e) => lines.push(format!("bmp: log file reopen failed: {e}")),
            }
            lines
        }),
        router: Arc::clone(&router),
        running: Arc::clone(&running),
        status_lines: Arc::new(Vec::new),
        roa_len: None,
        roa_store: None,
        peer_health_table: None,
        filter_metrics: Mutex::new(None),
        session_labels: Arc::new(Mutex::new(HashMap::new())),
        engine_reloads: Arc::new(Mutex::new(Vec::new())),
        protocol_views: Arc::new(crate::proto_views::ProtoViews::new()),
        // BMP is a passive receiver; the drain posture does not apply
        // (no Loc-RIB to walk, no sessions to tear down beyond the
        // listener). `None` keeps the API's `shutdown drain` honest
        // ("drain not configured") instead of pretending to drain.
        shutdown: None,
        speaker_identity: RwLock::new((cfg.local_as, cfg.router_id.clone())),
    });
    if let Err(e) = spawn_api(cfg, &runtime) {
        log_error!(Component::Api, "{e}");
        return ExitCode::from(1);
    }
    if let Err(e) = spawn_metrics(cfg, &runtime) {
        log_error!(Component::Metrics, "{e}");
        return ExitCode::from(1);
    }
    let _ = rid;
    // Ticker: drains the events the originate/unoriginate calls emit,
    // logging and publishing them to the bus. The collector has no
    // kernel mirror (a passive receiver installs nothing in the
    // FIB); publishing keeps every daemon mode's event surface the
    // same shape, and the bus counters the metrics endpoint reports
    // reflect the collector's event stream.
    {
        let rt = Arc::clone(&runtime);
        thread::Builder::new()
            .name("lr-ticker".into())
            .spawn(move || {
                let start = WallClock::now();
                loop {
                    if !rt.running.load(Ordering::Relaxed) {
                        break;
                    }
                    let now_ms = start.elapsed().as_millis() as u64;
                    let events = {
                        let mut r = rt.router.write().unwrap();
                        r.tick(lr_core::time::Instant(now_ms));
                        r.poll_events()
                    };
                    publish_and_log(&rt.event_bus, events);
                    thread::sleep(Duration::from_millis(50));
                }
            })
            .expect("spawn ticker thread");
    }
    if let Err(e) = listener.set_nonblocking(true) {
        log_error!(Component::Bmp, "listener nonblocking: {e}");
        return ExitCode::from(1);
    }
    while running.load(Ordering::Relaxed) {
        dispatch_signals(&runtime);
        match listener.accept() {
            Ok((stream, peer)) => {
                log_info!(Component::Bmp, "station connected from {}", peer);
                let router = Arc::clone(&router);
                let running = Arc::clone(&running);
                thread::Builder::new()
                    .name("lr-bmp-station".into())
                    .spawn(move || serve_bmp_station(stream, &router, &running))
                    .expect("spawn bmp station thread");
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                log_error!(Component::Bmp, "accept: {e}");
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
    log_info!(Component::Bmp, "collector shutdown complete");
    // No kernel mirror runs in collector mode; the close still lets a
    // bus subscriber (a metrics scraper tailing the counters) see the
    // stream ended instead of waiting on a live channel forever.
    runtime.shutdown_event_bus();
    ExitCode::SUCCESS
}

/// Serve one connected BMP station until it disconnects or the daemon
/// stops. Decoded Route Monitoring messages install routes into the
/// shared router; Peer Up/Down are logged.
fn serve_bmp_station(
    mut stream: std::net::TcpStream,
    router: &Arc<RwLock<DefaultRouter>>,
    running: &Arc<AtomicBool>,
) {
    use lr_bmp::BmpCodec;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let mut bmp = BmpCodec::new();
    let mut bgp = lr_bgp::BgpCodec::new();
    let mut buf = [0u8; 65535];
    // Locally originated keys per prefix, so withdrawals can retract.
    let mut installed: std::collections::BTreeMap<lr_core::addr::Prefix, lr_core::rib::RouteKey> =
        std::collections::BTreeMap::new();
    while running.load(Ordering::Relaxed) {
        let n = match stream.read(&mut buf) {
            Ok(0) => break, // station disconnected
            Ok(n) => n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => {
                log_error!(Component::Bmp, "station read: {e}");
                break;
            }
        };
        // One read can carry several BMP messages: feed the bytes
        // once, then drain every complete buffered message.
        bmp.feed(&buf[..n]);
        loop {
            let message = match bmp.next_message() {
                Ok(Some(m)) => m,
                Ok(None) => break,
                Err(e) => {
                    log_error!(Component::Bmp, "decode: {e}");
                    break;
                }
            };
            handle_bmp_message(&message, &mut bgp, router, &mut installed);
        }
    }
    log_info!(Component::Bmp, "station disconnected");
}

/// Apply one decoded BMP message.
fn handle_bmp_message(
    message: &lr_bmp::BmpMessage,
    bgp: &mut lr_bgp::BgpCodec,
    router: &Arc<RwLock<DefaultRouter>>,
    installed: &mut std::collections::BTreeMap<lr_core::addr::Prefix, lr_core::rib::RouteKey>,
) {
    use lr_bmp::BmpMsgType;
    use lr_core::codec::Decoder;
    let peer_desc = message
        .peer
        .as_ref()
        .map(|p| format!("peer as={} bgp-id={}", p.peer_as, fmt_bgp_id(p.peer_bgp_id)))
        .unwrap_or_else(|| "station".to_string());
    match message.header.msg_type {
        BmpMsgType::RouteMonitoring => {
            // Payload: a complete BGP UPDATE (marker included).
            let mut r = lr_core::buf::ReadBuf::new(&message.payload);
            let update = match bgp.decode(&mut r) {
                Ok(Some(lr_bgp::message::BgpMessage::Update(u))) => u,
                Ok(Some(other)) => {
                    // KEEPALIVE / OPEN echoes inside monitoring are legal
                    // but carry no routes.
                    let _ = other;
                    return;
                }
                Ok(None) => return,
                Err(e) => {
                    log_error!(Component::Bmp, "monitored update decode: {e}");
                    return;
                }
            };
            let mut r = router.write().unwrap();
            for w in &update.withdrawn {
                if let Some(key) = installed.remove(&w.prefix) {
                    r.unoriginate(&key);
                }
            }
            for n in &update.nlri {
                let next_hop = update.attributes.next_hop().map(|nh| nh.to_ip());
                let key = r.originate_with_attributes(
                    n.prefix,
                    lr_core::nlri::NlriFamily::IPV4_UNICAST,
                    next_hop,
                    update.attributes.clone().into(),
                );
                installed.insert(n.prefix, key);
                log_info!(
                    Component::Bmp,
                    "route {} via {} ({})",
                    n.prefix,
                    next_hop
                        .map(|nh| nh.to_string())
                        .unwrap_or_else(|| "(none)".into()),
                    peer_desc
                );
            }
        }
        BmpMsgType::PeerUp => {
            log_info!(Component::Bmp, "peer up ({peer_desc})");
        }
        BmpMsgType::PeerDown => {
            log_info!(Component::Bmp, "peer down ({peer_desc})");
        }
        BmpMsgType::Initiation => {
            log_info!(Component::Bmp, "station initiated ({peer_desc})");
        }
        BmpMsgType::Termination => {
            log_info!(Component::Bmp, "station terminating ({peer_desc})");
        }
        _ => {}
    }
}

/// Format a BGP identifier as a dotted quad (shared log helper).
fn fmt_bgp_id(id: u32) -> String {
    std::net::Ipv4Addr::from(id).to_string()
}

fn lr_ip(addr: std::net::IpAddr) -> lr_core::addr::IpAddr {
    match addr {
        std::net::IpAddr::V4(v4) => lr_core::addr::IpAddr::V4(v4.octets()),
        std::net::IpAddr::V6(v6) => lr_core::addr::IpAddr::V6(v6.octets()),
    }
    .canonical()
}

/// Babel daemon mode: run the Babel protocol over UDP (RFC 8966 §4).
///
/// Two shapes share one loop:
///
/// * **Manual** — no `[[babel.interface]]` blocks: one session bound to
///   `--local-address` (IPv6 link-local with `%scope`, or IPv4). The
///   historical single-socket path, bit-for-bit.
/// * **Per-interface** — every `[[babel.interface]]` glob pattern is
///   resolved against the system's interfaces (first matching pattern
///   wins, BIRD semantics) and *each* match gets its own socket pair,
///   Babel session, router-id, RFC 8966 §A.2 parameters and key set.
///   Routes learned on one interface are re-advertised on the others
///   with the origin's (router-id, seqno) preserved (RFC 8966 §3.7.5),
///   split-horizoned per session.
///
/// Per-interface parameters (`hello_interval_ms`, `update_interval_ms`,
/// `rxcost`, the §A.2.4 RTT set, `next_hop_ipv4`/`next_hop_ipv6`,
/// `extended_next_hop`, `port`, `group`, `check_link`) all apply; the
/// BABEL-RTT delay measurement (RFC 8966 §A.2.4) runs when
/// `rtt_cost > 0` — timestamped Hellos, IHU echoes, and the §A.2.4
/// penalty added to every advertised metric. `check link` polls the
/// interface state once a second and withdraws a dead segment's routes
/// (`babel_flush_session`), re-learning them when the link returns.
///
/// Without keys this is the unsigned transport. With `[[babel.key]]` /
/// `--babel-key`, every datagram carries one MAC TLV per configured key
/// and inbound datagrams go through the full RFC 8967 §4.3 state
/// machine (MAC test, PC verification, Challenge Request/Reply
/// resynchronization, RFC 9467 §3.1 unicast/multicast PC split). Keys
/// with an `interface` pattern apply only to matching sessions.
///
/// Authenticated transport uses two sockets per interface so the
/// destination class of each datagram is exact (RFC 9467 §3.1 picks
/// PCm vs PCu by destination): a unicast socket bound to the local
/// address and a multicast socket bound to the group address.
/// Challenge traffic is unicast to the peer, per
/// RFC 8967 §4.3.1.1/§4.3.1.2.
///
/// Run the Babel engine. `host = None` is the classic standalone
/// daemon; `Some(host)` plugs it into the multi-protocol supervisor
/// (rc.3) — see [`run_bgp_daemon`] for the split.
fn run_babel_daemon(cfg: &DaemonConfig, host: Option<EngineHost>) -> ExitCode {
    // ---- resolve the interface set ----
    let ifaces: Vec<BabelIface> = match resolve_babel_interfaces(cfg) {
        Ok(v) => v,
        Err(e) => {
            log_warn!(Component::Babel, "babel {e}");
            return ExitCode::from(2);
        }
    };
    if ifaces.is_empty() {
        log_error!(
            Component::Babel,
            "--protocol babel requires --local-address (IPv6 link-local or IPv4) or a [[babel.interface]] block matching a system interface"
        );
        return ExitCode::from(2);
    }
    // The manual single-socket path keeps its exact historical log line.
    // The `manual` marker (set by `babel_iface_manual`) distinguishes it
    // from the per-interface spec path even when the device resolved and
    // `name` is populated.
    let manual = ifaces.len() == 1 && ifaces[0].manual;
    if manual {
        let t = &ifaces[0].transports[0];
        let uc_bind = match t.local {
            std::net::IpAddr::V4(v4) => std::net::SocketAddr::from((v4, t.port)),
            std::net::IpAddr::V6(v6) => {
                std::net::SocketAddr::V6(std::net::SocketAddrV6::new(v6, t.port, 0, t.scope_id))
            }
        };
        log_info!(
            Component::Babel,
            "babel listening on {} (group {})",
            uc_bind,
            t.group
        );
    }

    // Set up the router. Embedded: the supervisor's shared router
    // (every engine's sessions live in one instance).
    let router = match &host {
        Some(h) => Arc::clone(&h.runtime.router),
        None => Arc::new(RwLock::new(DefaultRouter::new())),
    };
    // Standalone: apply the cross-protocol config ([[static]],
    // [[aggregate]], [[redistribute]]) exactly like the BGP engine and
    // the multi-protocol supervisor do. Without this a
    // `--protocol babel` daemon silently ignored its [[static]] table —
    // the Loc-RIB stayed empty, nothing was ever announced, and the
    // blackhole/kernel checks only passed because the *test* pre-added
    // the routes by hand.
    if host.is_none() {
        let mut r = router.write().unwrap();
        if let Err(e) = apply_cross_protocol_config(
            cfg,
            &mut r,
            // The standalone Babel engine does not import the
            // kernel's connected routes unless the operator opted in
            // with `[babel] import_kernel_routes` — see
            // [`import_connected_routes_enabled`].
            import_connected_routes_enabled(cfg, true),
        ) {
            log_error!(Component::Bgp, "error: {e}");
            return ExitCode::from(2);
        }
    }
    let mut ifaces = ifaces;
    for iface in &mut ifaces {
        let sc = SessionConfig::babel(lr_ip(iface.transports[0].local));
        let h = {
            let mut r = router.write().unwrap();
            match r.add_session(sc) {
                Ok(h) => {
                    r.start_session(h).unwrap();
                    h
                }
                Err(e) => {
                    log_error!(Component::Babel, "babel add_session failed: {}", e);
                    return ExitCode::from(1);
                }
            }
        };
        iface.session = h;
        // RFC 8966 §3.3 + babeld parity: pin the announced router-id so
        // updates echoing our own claims back (a no-split-horizon peer
        // re-advertising them) are ignored instead of being learned as
        // Babel routes that displace the statics we originate them from.
        router
            .write()
            .unwrap()
            .set_babel_own_router_id(h, iface.router_id);
        // Reception-side link-cost parameters (§A.2.4 + §A.2.1): the
        // RTT bounds and maximum penalty applied on top of the txcost
        // learned from the peer's IHU when an Update's advertised metric
        // is folded into the local route metric, plus the interface's
        // `rxcost` — the nominal receive cost C the session's own
        // neighbours report while their Hello history passes k-out-of-j.
        // Without this the runtime keeps the babeld defaults (rtt_cost 0
        // — feature off; nominal cost 96) regardless of the interface's
        // `rtt_cost` / `rxcost` configuration.
        router.write().unwrap().set_babel_link_cost_params(
            h,
            iface.rtt_min_us,
            iface.rtt_max_us,
            iface.rtt_cost,
            iface.rxcost,
        );
        if !iface.auth_debug_line.is_empty() {
            log_info!(Component::Daemon, "{}", iface.auth_debug_line);
        }
        if !manual {
            log_info!(
                Component::Babel,
                "interface {} session {} — {} hello {}ms update {}ms rxcost {} router-id {}{}{}{}",
                iface.name,
                h.0,
                match iface.transports[0].local {
                    std::net::IpAddr::V4(_) => "v4",
                    std::net::IpAddr::V6(_) => "v6",
                },
                iface.hello_interval_ms,
                iface.update_interval_ms,
                iface.rxcost,
                format_router_id(iface.router_id),
                if iface.rtt_cost > 0 {
                    format!(" rtt-cost {}", iface.rtt_cost)
                } else {
                    String::new()
                },
                if iface.rtt_send { " rtt-send" } else { "" },
                if iface.check_link { " check-link" } else { "" },
            );
            // Diagnostic: list every transport bound to this interface
            // so operators can verify whether a v4 transport was created
            // alongside the v6 one. The 'v6 hello 1000ms ...' line above
            // only prints transports[0]; this addendum prints the full
            // picture, including the absence of a v4 transport (which
            // triggers the extended_next_hop auto-enable warning above).
            let summary = iface
                .transports
                .iter()
                .map(|t| match t.local {
                    std::net::IpAddr::V4(a) => format!("v4({})", a),
                    std::net::IpAddr::V6(a) => format!("v6({})", a),
                })
                .collect::<Vec<_>>()
                .join(", ");
            log_info!(
                Component::Babel,
                "interface {} transports: {}{}",
                iface.name,
                summary,
                if iface.extended_next_hop {
                    " [extended_next_hop on]"
                } else {
                    ""
                },
            );
        }
    }
    // Locally originated networks enter the Loc-RIB and are announced as
    // Babel Updates (RFC 8966 §3.7) on the periodic announcement tick.
    {
        let mut r = router.write().unwrap();
        for net in &cfg.networks {
            match Prefix::from_str(net) {
                Ok(p) => {
                    let (p, family) = originate_family_for(p);
                    let nh = originate_next_hop(cfg, family)
                        .or(Some(lr_ip(ifaces[0].transports[0].local)));
                    let _key = r.originate_family(p, family, nh);
                    log_info!(Component::Daemon, "originating {}", p);
                }
                Err(_) => log_error!(Component::Bgp, "invalid network '{}'", net),
            }
        }
        // MRT feed (issue #101 bench feed path) — the BGP daemon's
        // startup path carries the canonical install site; the Babel
        // daemon shares the same `--mrt-feed` flag through
        // `crate::mrt_feed` but installs here when running in
        // standalone Babel mode.
        if let Some(mrt_path) = cfg.mrt_feed.as_deref() {
            match crate::mrt_feed::load(mrt_path, cfg.mrt_feed_cap, 1) {
                Ok(feed) => {
                    let rib = r.rib_handle();
                    let installed = crate::mrt_feed::install(&rib, &feed);
                    log_info!(
                        Component::Daemon,
                        "mrt-feed: {} prefix(es), {} path(s) installed from {} \
                         ({} entries in dump)",
                        feed.sets.len(),
                        installed,
                        mrt_path,
                        feed.dump_paths
                    );
                }
                Err(e) => {
                    log_error!(
                        Component::Daemon,
                        "mrt-feed: failed to load {}: {}",
                        mrt_path,
                        e
                    );
                }
            }
        }
    }

    // ---- Babel import/export filters (RFC 8966 §3.7 / BIRD `protocol
    // babel { import filter ...; export filter ...; }`). The import
    // filter attaches to the router's import hook chain and only
    // evaluates against Babel-learned routes (the hook gates on
    // `Protocol::Babel`); the export filter is consulted directly in
    // `build_babel_announcement` against every Loc-RIB route the
    // daemon is about to advertise. Both fail closed — a typo'd
    // filter name stops the daemon at startup, not silently at first
    // UPDATE.
    //
    // The Babel daemon has no RPKI cache of its own, but the filter
    // DSL exposes `roa.state`; the daemon-side `RoaStore` is the
    // router-wide one a BGP+Babel multi-protocol daemon would share.
    // In standalone Babel mode the store is empty — `roa.state`
    // returns `NotFound` for every prefix, which is the RFC 6811
    // §2-correct answer when no ROAs are configured.
    // Embedded mode shares the supervisor's router-wide store (the BGP
    // engine's loaders populate it); standalone Babel has no RPKI
    // source, so its store stays empty and `roa.state` answers
    // `NotFound` per RFC 6811 §2.
    let roa_store = match &host {
        Some(h) => h
            .runtime
            .roa_store
            .clone()
            .unwrap_or_else(|| std::sync::Arc::new(lr_bgp::RoaStore::new())),
        None => std::sync::Arc::new(lr_bgp::RoaStore::new()),
    };
    let babel_export_filter =
        match daemon_policy::build_babel_filter(cfg, &cfg.babel_export_filter, &roa_store) {
            Ok(f) => f,
            Err(e) => {
                log_warn!(Component::Babel, "babel export filter: {e}");
                return ExitCode::from(2);
            }
        };
    let babel_import_filter =
        match daemon_policy::build_babel_filter(cfg, &cfg.babel_import_filter, &roa_store) {
            Ok(f) => f,
            Err(e) => {
                log_warn!(Component::Babel, "babel import filter: {e}");
                return ExitCode::from(2);
            }
        };
    if let Some(f) = &babel_import_filter {
        let hook = daemon_policy::BabelFilterImportHook {
            inner: daemon_policy::BabelFilter {
                name: f.name.clone(),
                compiled: f.compiled.clone(),
                ctx: std::sync::Arc::clone(&f.ctx),
            },
            stats: None,
        };
        router
            .write()
            .unwrap()
            .hooks_mut()
            .import
            .push(Box::new(hook));
        log_info!(
            Component::Babel,
            "babel import filter '{}' attached",
            f.name
        );
    }
    if let Some(f) = &babel_export_filter {
        log_info!(
            Component::Babel,
            "babel export filter '{}' attached",
            f.name
        );
    }

    // Signal handling (idempotent — the multi-protocol supervisor
    // already installed the handlers; re-registering the same static
    // handler is harmless).
    if let Err(sig) = signal::init() {
        log_error!(
            Component::Daemon,
            "cannot install signal handlers (signal {})",
            sig
        );
        return ExitCode::from(1);
    }

    // The reload coordination (issue #101): built from the startup
    // config's interface table and the LIVE unit set (a unit skipped
    // at startup — a bind failure — stays out, so a later SIGHUP
    // retries it); shared between the reload closure (standalone:
    // `runtime.reload`; embedded: the supervisor's engine-reload
    // registry) and the engine loop's drain.
    let babel_reload_coord = Arc::new(BabelReloadCoord::new(cfg, &ifaces));
    // The engine-reload closure (issue #101): validates the fresh
    // configuration, enumerates the system interfaces, builds every
    // new unit (the UDP binds) and queues the plan the loop applies.
    let babel_engine_reload: crate::EngineReloadFn = {
        let coord = Arc::clone(&babel_reload_coord);
        Arc::new(move |fresh: &DaemonConfig| plan_babel_reload(fresh, &coord))
    };
    // Standalone: own running flag, own runtime, own API socket and
    // ticker. Embedded: the supervisor's shared runtime (one running
    // flag, one reload closure, one status registry, one ticker), and
    // a startup gate between the UDP binds above and the main loop.
    let runtime = match &host {
        Some(h) => {
            // Embedded: register the engine reload onto the
            // supervisor's registry — the supervisor loads and
            // finalizes the fresh configuration itself and hands every
            // engine its slice.
            h.runtime
                .engine_reloads
                .lock()
                .unwrap()
                .push(Arc::clone(&babel_engine_reload));
            Arc::clone(&h.runtime)
        }
        None => Arc::new(Runtime {
            event_bus: lr_router::event_bus::EventBus::new(),
            kernel_mirror: std::sync::OnceLock::new(),
            reload_gate: Arc::new(Mutex::new(())),
            reload: Arc::new({
                let router = Arc::clone(&router);
                let config_path = cfg.config_path.clone();
                let config_dialect = cfg.config_dialect.clone();
                let current_networks = Arc::new(Mutex::new(network_reload_state(cfg)));
                let engine_reload = Arc::clone(&babel_engine_reload);
                // Babel does not install a damping hook (the `[damping]`
                // block is a BGP-only construct). Pass `None` so
                // `reload_config`'s damping toggle is skipped entirely
                // — the Babel daemon never has a `DampingController`
                // to flip. The engine-reload slice carries the babel
                // interface-set closure (issue #101): it runs before
                // the daemon-level sections and an `Err` from it
                // aborts the whole reload (nothing half-applied).
                move || {
                    let mut lines = reload_config(
                        config_path.as_deref(),
                        config_dialect.as_deref(),
                        &router,
                        &current_networks,
                        None,
                        None,
                        None,
                        &[],
                        None,
                        None,
                        std::slice::from_ref(&engine_reload),
                    );
                    // The babel engine reloads the interface set per
                    // unit (add / remove / re-tune; port or group
                    // changes restart the unit), the RFC 8967 auth
                    // surface swaps in place; the manual single-socket
                    // path, its transport surface and the configured
                    // router-id require a restart (reported honestly —
                    // see `plan_babel_reload`).
                    lines.push(
                        "reload: note: interface-set changes applied per unit; \
                         auth key changes swap in place; mode, manual-path and \
                         router-id changes require a restart"
                            .into(),
                    );
                    lines
                }
            }),
            router: Arc::clone(&router),
            running: Arc::new(AtomicBool::new(true)),
            status_lines: Arc::new(Vec::new),
            roa_len: None,
            roa_store: None,
            peer_health_table: None,
            filter_metrics: Mutex::new(None),
            session_labels: Arc::new(Mutex::new(HashMap::new())),
            engine_reloads: Arc::new(Mutex::new(Vec::new())),
            protocol_views: Arc::new(crate::proto_views::ProtoViews::new()),
            shutdown: build_shutdown(cfg, &router),
            speaker_identity: RwLock::new((cfg.local_as, cfg.router_id.clone())),
        }),
    };
    let running = Arc::clone(&runtime.running);
    let ticker = match &host {
        None => {
            // Privileged work is done: every interface's UDP unicast
            // and multicast sockets were bound (and the groups joined)
            // in `resolve_babel_interfaces` above. Standalone: drop
            // root, then create the management socket as the reduced
            // user — the same shape as the BGP, OSPF and LDP
            // standalone arms. Embedded: the supervisor does the drop
            // before releasing this engine's startup gate. The drop is
            // a no-op when `--user` is unset.
            if let Err(e) = do_privdrop(cfg) {
                log_error!(Component::Daemon, "{e}");
                return ExitCode::from(1);
            }
            if let Err(e) = spawn_api(cfg, &runtime) {
                log_warn!(Component::Daemon, "{}", e);
                return ExitCode::from(1);
            }
            if let Err(e) = spawn_metrics(cfg, &runtime) {
                log_warn!(Component::Daemon, "{}", e);
                return ExitCode::from(1);
            }

            // Use the same event consumer as BGP, OSPF, and supervised
            // multi-protocol mode. In particular, this is what connects
            // Babel Loc-RIB changes to --install-kernel-routes.
            Some(
                match spawn_ticker(
                    &runtime,
                    cfg,
                    Arc::new(AtomicUsize::new(0)),
                    Arc::new(Mutex::new(None)),
                ) {
                    Ok(handle) => handle,
                    Err(e) => return daemon_policy::policy_error(e),
                },
            )
        }
        Some(h) => {
            // Embedded: report the binds, wait for the supervisor's
            // release (privilege drop + API socket happen in between).
            let _ = h.report.send(EngineReport::Started);
            if h.gate.wait().is_err() {
                log_error!(Component::Babel, "babel engine startup aborted");
                return ExitCode::SUCCESS;
            }
            None
        }
    };

    // ---- the event loop (ROADMAP async-I/O) ----
    // One `mio::Poll` drives every Babel datagram socket. A readable
    // event drains that socket's receive queue; the poll timeout is
    // the earliest periodic deadline (the next announcement, the route
    // expiry sweep, the link poll, the auth garbage collection), so an
    // idle daemon sleeps in one `poll` until a datagram or a timer is
    // due instead of waking a hundred times a second on the old 10 ms
    // busy-idle cadence — and a datagram burst never spins the pass
    // loop hot.
    for iface in &ifaces {
        for t in iface.transports() {
            let _ = t.uc.set_nonblocking(true);
            if let Some(s) = &t.mc {
                let _ = s.set_nonblocking(true);
            }
        }
    }
    // Our own addresses: a datagram from any of them is ours (multicast
    // loop is on, and same-host veth pairs deliver our own multicasts to
    // our other interfaces' sockets).
    let mut locals: std::collections::HashSet<std::net::IpAddr> = ifaces
        .iter()
        .flat_map(|i| i.transports().map(|t| t.local).collect::<Vec<_>>())
        .collect();
    let mut buf = [0u8; 65535];
    let mut last_link_poll_ms: u64 = 0;
    let mut last_babel_gc_ms: u64 = 0;
    let mut dropped: u64 = 0;
    let start = WallClock::now();
    // The BABEL-RTT clock: one 32-bit microsecond counter shared by the
    // outgoing Hello timestamps and the receive bookkeeping (RFC 8966
    // §A.2.4 differences must stay single-clock; it wraps every ~71.6
    // minutes, which the wrapping arithmetic absorbs).
    let babel_clock = move || (start.elapsed().as_micros() & 0xffff_ffff) as u32;

    // Readiness registration: one *clone* of every datagram socket.
    // `try_clone` shares the kernel socket, so an event on the clone is
    // an event on the original this loop drains — and the send paths
    // keep their `std::net::UdpSocket`s untouched. Token = index into
    // `sock_table`; the reserved top token is the waker's.
    const WAKER_TOKEN: usize = usize::MAX;
    let mut poll = match mio::Poll::new() {
        Ok(p) => p,
        Err(e) => {
            log_error!(Component::Babel, "mio::Poll::new: {e}");
            return ExitCode::from(1);
        }
    };
    let registry = match poll.registry().try_clone() {
        Ok(r) => r,
        Err(e) => {
            log_error!(Component::Babel, "mio registry clone: {e}");
            return ExitCode::from(1);
        }
    };
    let waker = match mio::Waker::new(&registry, mio::Token(WAKER_TOKEN)) {
        Ok(w) => Arc::new(w),
        Err(e) => {
            log_error!(Component::Babel, "mio::Waker::new: {e}");
            return ExitCode::from(1);
        }
    };
    // (iface index, transport index, multicast?) — the token demux.
    // The reload (issue #101) rewrites this table in place: a removed
    // unit's slots die ([`BABEL_SOCK_TABLE_DEAD`], their registered
    // clones dropped) and added units append at the tail, so every
    // token's registration stays valid. `registered` mirrors the
    // table slot-for-slot; the `Option` carries the clone a removal
    // drops.
    let mut sock_table: Vec<(usize, usize, bool)> = Vec::new();
    let mut registered: Vec<Option<mio::net::UdpSocket>> = Vec::new();
    for (ii, iface) in ifaces.iter().enumerate() {
        for (ti, t) in iface.transports.iter().enumerate() {
            for (sock, is_mc) in
                std::iter::once((&t.uc, false)).chain(t.mc.as_ref().map(|s| (s, true)))
            {
                let Ok(dup) = sock.try_clone() else {
                    continue;
                };
                let mut mio_sock = mio::net::UdpSocket::from_std(dup);
                let token = mio::Token(sock_table.len());
                if let Err(e) = registry.register(&mut mio_sock, token, mio::Interest::READABLE) {
                    log_error!(Component::Babel, "mio register: {e}");
                    continue;
                }
                registered.push(Some(mio_sock));
                sock_table.push((ii, ti, is_mc));
            }
        }
    }
    // Signal and shutdown latency: the old loop dispatched signals on
    // every pass at its 10 ms cadence. This watcher thread keeps the
    // same latency class (100 ms — the cadence every other daemon
    // surface offers) by *peeking*, never taking (`dispatch_signals`
    // owns the consume), and waking the poll, which dispatches and
    // acts at its head.
    {
        let running = Arc::clone(&running);
        let waker = Arc::clone(&waker);
        let _ = thread::Builder::new()
            .name("lr-babel-waker".into())
            .spawn(move || {
                while running.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(100));
                    if !running.load(Ordering::Relaxed) || signal::peek_pending() {
                        let _ = waker.wake();
                    }
                }
            });
    }
    let mut events = mio::Events::with_capacity(256);

    while running.load(Ordering::Relaxed) {
        dispatch_signals(&runtime);
        if !running.load(Ordering::Relaxed) {
            break;
        }
        // Reload plans (issue #101): the closure validated the fresh
        // configuration and queued the unit ops; apply them before the
        // receive sweep so a newly added interface joins the same pass.
        // See [`drain_babel_reload`] for the socket-table contract.
        drain_babel_reload(
            &babel_reload_coord,
            &mut ifaces,
            &registry,
            &mut sock_table,
            &mut registered,
            &mut locals,
            &router,
        );
        let now_ms = start.elapsed().as_millis() as u64;
        // Sleep until the earliest periodic deadline (or a datagram).
        let timeout = babel_poll_timeout(&ifaces, last_link_poll_ms, last_babel_gc_ms, now_ms);
        events.clear();
        let _ = poll.poll(&mut events, Some(timeout));
        if !running.load(Ordering::Relaxed) {
            break;
        }
        // A readable event drains exactly that socket's queue; the
        // level-triggered registration re-reports anything that lands
        // between the drain and the next poll.
        let now_ms = start.elapsed().as_millis() as u64;
        let now_us = babel_clock();
        for event in events.iter() {
            if event.token() == mio::Token(WAKER_TOKEN) {
                // Signals or a spurious wake; the head dispatches.
                continue;
            }
            let Some(&(ii, ti, is_multicast)) = sock_table.get(event.token().0) else {
                continue;
            };
            if ii == BABEL_SOCK_TABLE_DEAD {
                // A removed unit's dead slot: its registered clone is
                // dropped, the fd closed — an in-flight event at most.
                continue;
            }
            if !event.is_readable() {
                continue;
            }
            let iface = &mut ifaces[ii];
            let transport = &mut iface.transports[ti];
            let sock = if is_multicast {
                transport.mc.as_ref().unwrap()
            } else {
                &transport.uc
            };
            // A down interface was flushed and must stay quiescent —
            // but its queue still drains, discarded: an undrained
            // readable socket would re-fire every poll (the loop would
            // spin), and draining into a scratch buffer re-learns
            // nothing. Babel's periodic re-announcement covers the loss
            // once the link returns.
            if !iface.link_up {
                let mut sink = [0u8; 4096];
                while sock.recv_from(&mut sink).is_ok() {}
                continue;
            }
            loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        if n == 0 {
                            continue;
                        }
                        // RFC 8966 §4.1: the source port MUST be
                        // the Babel port; our own datagrams are
                        // skipped.
                        if peer.port() != iface.port || locals.contains(&peer.ip()) {
                            continue;
                        }
                        // Register the neighbour's addresses
                        // against this transport's interface
                        // index: Babel next hops are the
                        // announcer's own addresses (RFC 8966
                        // §3.5.3) or the addresses it advertises
                        // in NextHop TLVs, and the kernel mirror
                        // needs the egress interface for either
                        // (Linux netlink refuses a link-local
                        // gateway without RTA_OIF; Windows'
                        // GetBestRoute2 cannot resolve an
                        // unscoped link-local at all, and its
                        // longest-prefix resolution of a v4
                        // over-v6 next hop can land on an
                        // unrelated adapter that happens to own
                        // a covering connected route).
                        match peer.ip() {
                            std::net::IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80 => {
                                // The v6 scope id is the Ipv6IfIndex
                                // on Windows (may differ from IfIndex);
                                // for v6 link-local gateways it is the
                                // valid egress index in both worlds.
                                if transport.scope_id != 0 {
                                    register_nexthop_oif(lr_ip(peer.ip()), transport.scope_id);
                                }
                            }
                            std::net::IpAddr::V4(_) if iface.if_index != 0 => {
                                register_nexthop_oif(lr_ip(peer.ip()), iface.if_index);
                            }
                            _ => {}
                        }
                        let dest = if is_multicast {
                            transport.group
                        } else {
                            transport.local
                        };
                        let ph = lr_babel::BabelPseudoHeader {
                            source: lr_ip(peer.ip()),
                            source_port: peer.port(),
                            destination: lr_ip(dest),
                            destination_port: iface.port,
                        };
                        let mut r = router.write().unwrap();
                        // RFC 8966 §3.5.3: the peer's source
                        // address is the next hop of last resort
                        // for Updates without a preceding
                        // NextHop TLV — BIRD's v6 announcements
                        // rely on exactly this rule.
                        r.babel_note_peer(iface.session, lr_ip(peer.ip()));
                        match &mut iface.auth {
                            Some(auth) => {
                                let out = auth.verify(&buf[..n], ph, now_ms);
                                for action in out.actions {
                                    if let Some(pkt) = build_challenge_packet(
                                        auth,
                                        &action,
                                        transport.local,
                                        peer.ip(),
                                        iface.port,
                                    ) {
                                        let dst = match peer {
                                            std::net::SocketAddr::V6(v6) => {
                                                std::net::SocketAddr::V6(
                                                    std::net::SocketAddrV6::new(
                                                        *v6.ip(),
                                                        iface.port,
                                                        0,
                                                        v6.scope_id(),
                                                    ),
                                                )
                                            }
                                            std::net::SocketAddr::V4(v4) => {
                                                std::net::SocketAddr::from((*v4.ip(), iface.port))
                                            }
                                        };
                                        let _ = transport.uc.send_to(&pkt, dst);
                                    }
                                }
                                match out.accepted {
                                    Some(plain) => {
                                        let _ =
                                            r.feed_input_at(iface.session, &plain, now_ms, now_us);
                                    }
                                    None => dropped += 1,
                                }
                            }
                            None => {
                                let _ = r.feed_input_at(iface.session, &buf[..n], now_ms, now_us);
                            }
                        }
                        // Egress pinning for the NextHop TLV
                        // values the peer's Updates carry (RFC
                        // 8966 §4.6.4): whatever v4/v6 address
                        // the peer advertises as next hop lives
                        // on *this* link (babeld installs
                        // through `neigh->ifp`, BIRD resolves
                        // through the neighbour's iface — the
                        // kernel's own next-hop resolution must
                        // not second-guess that). Refreshed on
                        // every datagram; the poll is a BTreeMap
                        // read away from the lock we already
                        // hold. Link-local v6 keeps the
                        // scope-id registration above (the
                        // Windows Ipv6IfIndex domain).
                        if iface.if_index != 0 {
                            if let Some((tlv_v4, tlv_v6)) = r.babel_egress_nexthops(iface.session) {
                                if let Some(nh) = tlv_v4 {
                                    register_nexthop_oif(nh, iface.if_index);
                                }
                                if let Some(nh) = tlv_v6 {
                                    let is_ll =
                                        matches!(nh, IpAddr::V6(a) if a[..2] == [0xfe, 0x80]);
                                    if !is_ll {
                                        register_nexthop_oif(nh, iface.if_index);
                                    }
                                }
                            }
                        }
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        break;
                    }
                    Err(e) => {
                        // Unexpected receive error: log it, rate
                        // limited. A silent `break` here hid real
                        // Windows receive failures (e.g. the
                        // WSAECONNRESET an earlier sendto to an
                        // unreachable destination queues on this
                        // socket) behind an empty routing table.
                        static RECV_ERRORS: std::sync::atomic::AtomicU64 =
                            std::sync::atomic::AtomicU64::new(0);
                        let n = RECV_ERRORS.fetch_add(1, Ordering::Relaxed);
                        if n.is_multiple_of(100) {
                            log_error!(
                                Component::Babel,
                                "recv on {} ({}): {}",
                                iface.name,
                                if is_multicast { "mc" } else { "uc" },
                                e
                            );
                        }
                        break;
                    }
                }
            }
        }
        // Fresh clock for the periodic work below — the receive sweep
        // above may have taken time.
        let now_ms = start.elapsed().as_millis() as u64;
        let now_us = babel_clock();
        // ---- check link (RFC 8966 §A.2 / BIRD `check link yes`) ----
        // Poll the interface state once a second; a segment that went
        // down loses its routes (withdrawn from Loc-RIB and from the
        // other interfaces' re-advertisements) and stops announcing
        // until it returns.
        if now_ms >= last_link_poll_ms + 1_000 && ifaces.iter().any(|i| i.check_link) {
            last_link_poll_ms = now_ms;
            if let Ok(sys) = lr_osroute::ospf_transport::list_interfaces() {
                for iface in &mut ifaces {
                    if !iface.check_link {
                        continue;
                    }
                    let up = sys
                        .iter()
                        .any(|i| i.name == iface.name && i.up && i.running);
                    if up != iface.link_up {
                        iface.link_up = up;
                        if up {
                            log_info!(
                                Component::Babel,
                                "interface {} link up — resuming announcements",
                                iface.name
                            );
                        } else {
                            log_warn!(
                                Component::Babel,
                                "interface {} link down — withdrawing its routes (check link)",
                                iface.name
                            );
                            let mut r = router.write().unwrap();
                            r.babel_flush_session(iface.session);
                        }
                    }
                }
            }
        }

        // ---- Babel route expiry (RFC 8966 §3.2.5) ----
        // Once a second: routes whose re-announcement hold time lapsed
        // and a dead neighbour's lessons leave the Loc-RIB (and with it
        // the other interfaces' re-advertisements).
        if now_ms >= last_babel_gc_ms + 1_000 {
            last_babel_gc_ms = now_ms;
            router.write().unwrap().babel_gc(now_ms);
        }

        // ---- periodic announcements (one per interface × family) ----
        // RFC 8966 §3.4 Hellos keep the adjacency alive; §3.7 Updates
        // advertise the Loc-RIB (originated networks and non-Babel
        // routes) plus the re-advertised routes learned on the *other*
        // interfaces — split horizon keeps this session's own lessons
        // from echoing back. A dual-stack interface announces on both
        // transports (§4.1: the IPv6 one and, for IPv4-only peers, the
        // IPv4 one).
        for iface in &mut ifaces {
            if !iface.link_up {
                continue;
            }
            // BIRD's catch-up Hello timer: instead of resetting
            // `last_announce_ms = now_ms` (which drifts forward every
            // time the loop runs late), advance it by a multiple of
            // `hello_interval_ms` so the schedule stays aligned to
            // the original epoch. BIRD:
            //   next_hello += period * (1 + (now - next_hello) / period)
            // This prevents drift that causes BIRD's receiver-side
            // Hello expiry (1.5× interval) to fire at the wrong time,
            // prematurely clearing bits from the 16-slot history —
            // the production symptom where BIRD with `limit 2` saw at
            // most 2 of lr's Hellos in its window and declared lr
            // unreachable whenever one Hello was slightly delayed.
            let next_hello = iface.last_announce_ms + iface.hello_interval_ms;
            if now_ms < next_hello {
                continue;
            }
            // Advance by the number of missed periods (at least 1).
            let periods_missed = 1 + (now_ms - next_hello) / iface.hello_interval_ms;
            iface.last_announce_ms += periods_missed * iface.hello_interval_ms;
            // §3.4.1: the Hello seqno advances by one with every Hello
            // — receivers count losses from its gaps. Bump now so the
            // Hello TLV carries the new value; if every send below
            // fails (a down interface whose check-link poll has not
            // caught up yet), `last_announce_ms` stays unset and the
            // next iteration retries within the 1 s poll cap instead
            // of waiting out a full Hello interval.
            iface.hello_seqno = iface.hello_seqno.wrapping_add(1);
            let rtt_echo = if iface.rtt_send {
                router.read().unwrap().babel_rtt_echo(iface.session, now_ms)
            } else {
                None
            };
            // RFC 8966 §3.7.1: the *Update* seqno tracks route changes,
            // not the refresh cadence — bump it only when the advertised
            // set (or any route's metric) moved since the last
            // announcement. A metric change without a seqno bump leaves
            // peers holding an infeasible higher-metric update they
            // cannot accept (same seqno, worse metric).
            {
                let r = router.read().unwrap();
                let sig = babel_announcement_signature(&r, iface);
                if sig != iface.last_sig {
                    iface.seqno = iface.seqno.wrapping_add(1);
                    iface.last_sig = sig;
                }
            }
            // Track whether at least one transport accepted the
            // announcement. `last_announce_ms` is committed only on
            // success — a fully failed send (ENETUNREACH on every
            // transport) leaves the deadline untouched so the next
            // loop iteration retries within the 1 s poll cap instead
            // of waiting out a full Hello interval with no Hello on
            // the wire (the production symptom where BIRD saw a Hello
            // seqno gap of 2+ after a transient send failure).
            let mut any_sent = false;
            for ti in 0..iface.transports.len() {
                let transport_local = iface.transports[ti].local;
                // `build_babel_announcement` now returns one or more
                // packet-sized encoded payloads (RFC 8966 §4 caps a
                // datagram body at 1496 octets; the Loc-RIB plus
                // re-advertised routes routinely exceed that on a
                // multi-NIC router). Each payload is sent in its own
                // UDP datagram; the Hello and IHU ride the first.
                let packets = {
                    let r = router.read().unwrap();
                    build_babel_announcement(
                        &r,
                        iface,
                        transport_local,
                        now_us,
                        rtt_echo,
                        babel_export_filter.as_ref(),
                    )
                };
                if packets.is_empty() {
                    continue;
                }
                let transport = &mut iface.transports[ti];
                let mut sent_here = false;
                for announce in packets {
                    let payload = match &mut iface.auth {
                        Some(auth) => {
                            let ph = lr_babel::BabelPseudoHeader {
                                source: lr_ip(transport.local),
                                source_port: iface.port,
                                destination: lr_ip(transport.group),
                                destination_port: iface.port,
                            };
                            match auth.authenticate_packet(&announce, ph) {
                                Ok(signed) => signed,
                                Err(e) => {
                                    log_error!(
                                        Component::Babel,
                                        "babel authenticate failed: {}",
                                        e
                                    );
                                    break;
                                }
                            }
                        }
                        None => announce,
                    };
                    match transport.uc.send_to(&payload, babel_mcast_dest(transport)) {
                        Ok(_) => sent_here = true,
                        Err(e) => {
                            // Routine during a link flap (ENETUNREACH
                            // until the 1 s check-link poll gates the
                            // interface): one line per failed
                            // announcement at most.
                            log_error!(
                                Component::Babel,
                                "babel send on {} failed: {}",
                                iface.name,
                                e
                            );
                            break;
                        }
                    }
                }
                if sent_here {
                    any_sent = true;
                }
            }
            if any_sent {
                iface.last_announce_ms = now_ms;
            }
        }

        // ---- periodic neighbour-state expiry (RFC 8967 §4.4) ----
        for iface in &mut ifaces {
            if iface.auth.is_some() && now_ms >= iface.last_gc_ms + 5_000 {
                iface.last_gc_ms = now_ms;
                if let Some(auth) = &mut iface.auth {
                    let _ = auth.gc(now_ms);
                }
            }
        }

        // ---- answer Route/Seqno Requests (RFC 8966 §3.2.6) ----
        // BIRD sends a wildcard Route Request at adjacency start; a
        // peer that remembers a higher seqno than our boot seed sends a
        // Seqno Request naming our router-id. Both are answered by an
        // immediate announcement instead of waiting out the periodic
        // tick; the seqno request additionally lifts the announcement
        // seqno to (at least) the requested value so the peer's
        // feasibility check accepts our routes again.
        for iface in &mut ifaces {
            if !iface.link_up {
                continue;
            }
            let (route_req, seqno_req) = {
                let mut r = router.write().unwrap();
                (
                    r.babel_take_route_request(iface.session),
                    r.babel_take_own_seqno_request(iface.session),
                )
            };
            if let Some(wanted) = seqno_req {
                let cur = iface.seqno;
                let delta = (wanted as i16).wrapping_sub(cur as i16);
                iface.seqno = if delta > 0 {
                    wanted
                } else {
                    cur.wrapping_add(1)
                };
                iface.last_sig = String::new(); // the announcement changes
                iface.last_announce_ms = 0;
                log_info!(
                    Component::Babel,
                    "seqno request on {} — seqno {} → {}",
                    iface.name,
                    cur,
                    iface.seqno
                );
            } else if route_req {
                iface.last_announce_ms = 0;
                log_info!(
                    Component::Babel,
                    "route request on {} — announcing now",
                    iface.name
                );
            }
        }

        // ---- drain outbound ----
        for iface in &mut ifaces {
            let out = {
                let mut r = router.write().unwrap();
                r.drain_output(iface.session)
            };
            if out.is_empty() {
                continue;
            }
            for ti in 0..iface.transports.len() {
                let transport = &mut iface.transports[ti];
                let payload = match &mut iface.auth {
                    Some(auth) => {
                        let ph = lr_babel::BabelPseudoHeader {
                            source: lr_ip(transport.local),
                            source_port: iface.port,
                            destination: lr_ip(transport.group),
                            destination_port: iface.port,
                        };
                        match auth.authenticate_packet(&out, ph) {
                            Ok(signed) => signed,
                            Err(e) => {
                                log_error!(Component::Babel, "babel authenticate failed: {}", e);
                                continue;
                            }
                        }
                    }
                    None => out.clone(),
                };
                let _ = transport.uc.send_to(&payload, babel_mcast_dest(transport));
            }
        }
        publish_babel_views(&runtime, &ifaces, now_ms);
    }
    if dropped > 0 {
        log_warn!(
            Component::Babel,
            "dropped {} unauthenticated/replayed datagrams",
            dropped
        );
    }
    if let Some(ticker) = ticker {
        let _ = ticker.join();
        // The bus handshake: the ticker's final drain (the babel route
        // withdrawals) was published; wait for the kernel-mirror thread
        // to apply them before the process exits. Standalone only — an
        // embedded engine leaves the shared bus to the supervisor.
        runtime.shutdown_event_bus();
    }
    log_info!(Component::Babel, "babel shutdown complete");
    ExitCode::SUCCESS
}

/// The Babel event loop's poll timeout: the earliest periodic deadline
/// minus `now` — the next announcement (per interface, at its Hello
/// interval), the route-expiry sweep and the link poll (both 1 s), the
/// auth garbage collection (5 s) — capped so a lost wake cannot pin
/// the loop. An idle daemon with the default 1 s Hello interval sleeps
/// one `poll` per second instead of waking a hundred times a second.
fn babel_poll_timeout(
    ifaces: &[BabelIface],
    last_link_poll_ms: u64,
    last_babel_gc_ms: u64,
    now_ms: u64,
) -> Duration {
    /// Cap on a single sleep.
    const CAP_MS: u64 = 1_000;
    let mut next = now_ms.saturating_add(CAP_MS);
    if ifaces.iter().any(|i| i.check_link) {
        next = next.min(last_link_poll_ms + 1_000);
    }
    next = next.min(last_babel_gc_ms + 1_000);
    for i in ifaces {
        if !i.link_up {
            continue;
        }
        next = next.min(i.last_announce_ms + i.hello_interval_ms);
        if i.auth.is_some() {
            next = next.min(i.last_gc_ms + 5_000);
        }
    }
    Duration::from_millis(next.saturating_sub(now_ms))
}

/// One resolved Babel interface runtime: transports,
/// session, authentication state and the per-interface RFC 8966 §A.2
/// parameters.
///
/// A dual-stack interface carries one transport per family (RFC 8966
/// §4.1: the IPv6 link-local transport on ff02::1:6, and the IPv4
/// transport on 224.0.0.111 for IPv4-only peers); both feed the same
/// Babel session, share one router-id and one authentication state.
struct BabelIface {
    /// Kernel interface name; empty for the manual single-socket path
    /// when the device did not resolve from the local address.
    name: String,
    /// True when built by `babel_iface_manual` (the single-socket path
    /// without a `[[babel.interface]]` block). The startup logger uses
    /// this instead of `name.is_empty()` to keep the manual-path log
    /// line even when the device resolved and `name` is populated
    /// (issue #39: the manual path now polls the link state when the
    /// device resolves, matching BIRD `check link` parity).
    manual: bool,
    /// The per-family transports (v6 first, then v4).
    transports: Vec<BabelTransport>,
    /// Per-interface port override (`[[babel.interface]] port`).
    port: u16,
    /// RFC 8966 §3.1: Hellos keep the adjacency alive. Default 1000 ms
    /// (the daemon's historical cadence; BIRD uses 4000 ms wired).
    hello_interval_ms: u64,
    /// RFC 8966 §3.1: the Update TLV's advertised interval. Defaults to
    /// three times the Hello interval.
    update_interval_ms: u64,
    /// RFC 8966 §A.2: the receive cost advertised in IHUs and used as
    /// the base of every advertised metric. Default 96 (babeld wired).
    rxcost: u16,
    /// RFC 8966 §A.2.4: the maximum RTT penalty (0 disables the
    /// metric penalty; tunnels default to 96, babeld parity). Does
    /// NOT control whether the interface sends BABEL-RTT timestamp
    /// sub-TLVs — see [`rtt_send`](Self::rtt_send).
    rtt_cost: u16,
    /// RFC 8966 §A.2.4 / BIRD `rtt send yes` / FRR `babel
    /// enable-timestamps`: send BABEL-RTT timestamp sub-TLVs in
    /// Hellos and echo them in IHUs so the peer can measure
    /// round-trip time. Defaults to off, matching both reference
    /// implementations. Implicitly enabled when `rtt_cost > 0`.
    rtt_send: bool,
    rtt_min_us: u32,
    rtt_max_us: u32,
    /// BIRD `check link yes` (default on): poll the interface state and
    /// withdraw a dead segment's routes.
    check_link: bool,
    /// Advertised next hops (§3.5.3): explicit `next_hop_ipv4` /
    /// `next_hop_ipv6` overrides, falling back to the interface's own
    /// addresses.
    next_hop_v4: Option<std::net::IpAddr>,
    next_hop_v6: Option<std::net::IpAddr>,
    /// RFC 8966 §3.5.3 extended next hop: IPv4 prefixes over an IPv6
    /// next hop.
    extended_next_hop: bool,
    /// The Babel session riding this interface.
    session: SessionHandle,
    /// The interface's kernel index (`if_nametoindex` semantics — the
    /// Windows IfIndex). 0 when unresolvable; the egress-pinning
    /// registry then simply stays unseeded for this interface and the
    /// kernel resolves next hops itself.
    if_index: u32,
    /// RFC 8967 authentication state, when keys apply to this interface.
    auth: Option<lr_babel::BabelAuthInterface>,
    /// Pre-rendered startup log line for the key set.
    auth_debug_line: String,
    /// The interface's source identity (RFC 8966 §3.3: unique within
    /// the routing domain; derived from the address + per-boot random).
    router_id: [u8; 8],
    /// Hello sequence number — advances by one with every Hello
    /// (RFC 8966 §3.4.1; babeld's `ifp->hello_seqno`). Seeded per boot.
    hello_seqno: u16,
    /// Announcement sequence number under `router_id`.
    seqno: u16,
    /// Signature of the last announcement's content: the seqno only
    /// advances when what this interface advertises changes (RFC 8966
    /// §3.7.1 — the seqno tracks route changes, not the refresh
    /// cadence; a per-refresh bump would churn every peer's table).
    last_sig: String,
    /// The foreign claims this interface last re-advertised, with the
    /// origin's seqno (RFC 8966 §3.7.5): a claim that is no longer
    /// reachable gets an explicit infinity-metric retraction on the
    /// next announcement instead of leaving peers to time it out.
    advertised: std::collections::BTreeMap<lr_babel::RouteKey, u16>,
    last_announce_ms: u64,
    last_gc_ms: u64,
    /// `check link` state — initialized from the enumerated state.
    link_up: bool,
}

/// One family's socket pair on one Babel interface.
struct BabelTransport {
    /// Bind address (the IPv6 link-local, or the interface's IPv4).
    local: std::net::IpAddr,
    /// Interface index — the IPv6 scope for binds, joins and sends.
    scope_id: u32,
    /// The Babel UDP port of the owning interface.
    port: u16,
    /// The multicast group of this transport's family.
    group: std::net::IpAddr,
    /// Unicast socket bound to the local address.
    uc: std::net::UdpSocket,
    /// Multicast socket bound to the group address (None when the bind
    /// failed — unicast traffic still works).
    mc: Option<std::net::UdpSocket>,
}

impl BabelIface {
    fn transports(&self) -> impl Iterator<Item = &BabelTransport> {
        self.transports.iter()
    }
}

/// Publish the daemon-owned Babel interface slice for `show babel`.
/// Neighbours and routes come from the router's public inspection
/// API; this snapshot carries names, timers and kernel link state.
fn publish_babel_views(runtime: &Runtime, ifaces: &[BabelIface], now_ms: u64) {
    let interfaces = ifaces
        .iter()
        .map(|iface| crate::proto_views::BabelIfaceView {
            name: iface.name.clone(),
            session: iface.session.0,
            hello_interval_ms: iface.hello_interval_ms,
            update_interval_ms: iface.update_interval_ms,
            rxcost: iface.rxcost,
            rtt_cost: iface.rtt_cost,
            link_up: iface.link_up,
            if_index: iface.if_index,
            local_addresses: iface.transports().map(|t| t.local.to_string()).collect(),
            next_hop_v4: iface.next_hop_v4.map(|a| a.to_string()),
            next_hop_v6: iface.next_hop_v6.map(|a| a.to_string()),
        })
        .collect();
    runtime
        .protocol_views
        .publish_babel(crate::proto_views::BabelViews {
            present: true,
            now_ms,
            interfaces,
        });
}

/// The multicast destination of one transport.
fn babel_mcast_dest(t: &BabelTransport) -> std::net::SocketAddr {
    match t.group {
        std::net::IpAddr::V4(g) => std::net::SocketAddr::from((g, t.port)),
        std::net::IpAddr::V6(g) => {
            std::net::SocketAddr::V6(std::net::SocketAddrV6::new(g, t.port, 0, t.scope_id))
        }
    }
}

/// Resolve the Babel interface set from the config.
///
/// `[[babel.interface]]` blocks: every system interface is matched
/// against the patterns in file order and takes the first match's
/// parameters (BIRD `interface` directive semantics); each match gets
/// one socket pair and one session. Without blocks this is the manual
/// single-socket path on `--local-address`, parameters defaulted.
fn resolve_babel_interfaces(cfg: &DaemonConfig) -> Result<Vec<BabelIface>, String> {
    // Per-boot random octets: every daemon instance is a fresh Babel
    // source identity (RFC 8966 §3.3).
    let mut boot_nonce = lr_babel::SystemNonceSource::new();
    use lr_babel::NonceSource;
    let mut boot_bytes = [0u8; 8];
    boot_nonce.fill(&mut boot_bytes);

    if cfg.babel_interfaces.is_empty() {
        // ---- manual path ----
        let local_str = cfg
            .local_address
            .as_deref()
            .or_else(|| cfg.listen_addr())
            .ok_or_else(|| {
                "requires --local-address (IPv6 link-local or IPv4) or a [[babel.interface]] block"
                    .to_string()
            })?
            .to_string();
        let iface = babel_iface_manual(cfg, &local_str, boot_bytes)?;
        return Ok(vec![iface]);
    }

    // ---- per-interface path ----
    let sys = match lr_osroute::ospf_transport::list_interfaces() {
        Ok(s) => s,
        Err(e) => {
            return Err(format!(
                "interface enumeration unavailable ({e}); cannot resolve [[babel.interface]] blocks"
            ));
        }
    };
    log_info!(
        Component::Babel,
        "{} interface pattern(s) configured; enumerating {} system interface(s)",
        cfg.babel_interfaces.len(),
        sys.len()
    );
    // Log every pattern's match count first (compat: the multi-NIC e2e
    // greps these lines), in file order.
    for spec in &cfg.babel_interfaces {
        let pat = spec.name.as_deref().unwrap_or("");
        let matched: Vec<&str> = sys
            .iter()
            .filter(|i| crate::daemon_config::glob_match(pat, &i.name))
            .map(|i| i.name.as_str())
            .collect();
        if matched.is_empty() {
            log_info!(
                Component::Babel,
                "babel interface pattern '{pat}' matched 0 interfaces"
            );
        } else {
            log_info!(
                Component::Babel,
                "interface pattern '{pat}' matched {} interface(s): {}",
                matched.len(),
                matched.join(", ")
            );
        }
    }
    // Then resolve one BabelIface per system interface — the first
    // matching spec in file order wins (BIRD semantics). An interface
    // whose sockets cannot bind is skipped with a warning (a partially
    // running daemon beats a dead one); zero usable interfaces is the
    // hard error.
    let mut out: Vec<BabelIface> = Vec::new();
    for entry in &sys {
        let spec = cfg.babel_interfaces.iter().find(|s| {
            crate::daemon_config::glob_match(s.name.as_deref().unwrap_or(""), &entry.name)
        });
        let Some(spec) = spec else {
            continue;
        };
        match babel_iface_from_spec(cfg, spec, entry, boot_bytes) {
            Ok(iface) => out.push(iface),
            Err(e) => log_warn!(Component::Babel, "interface {} skipped: {e}", entry.name),
        }
    }
    if out.is_empty() {
        return Err("no system interface matched any [[babel.interface]] pattern".to_string());
    }
    Ok(out)
}

/// Resolve the link-state polling parameters for the manual
/// single-socket path from the local address (issue #39: BIRD
/// `check link` parity).
///
/// The manual path has no `[[babel.interface]]` block to name a
/// device, but the device *is* resolvable out of the local address
/// — the constructor already resolves it to pin the transport
/// socket (`babel_transport_new`). When it resolves, the per-second
/// check-link poll in `run_babel_daemon` matches by `iface.name`
/// and fires; the egress-pinning registry is seeded with the real
/// `if_index` so multi-adapter hosts do not let the kernel pick
/// egress. When it does not resolve (a loopback test, an address
/// that left the system), the historical fallback applies: empty
/// name, no poll, `if_index` 0 — the daemon keeps running but
/// learns about carrier loss only through the RFC 8966 §3.2.5
/// route hold timer (30 s).
///
/// Returns `(name, check_link, if_index)`:
/// - `(name, true, if_index)` when the device resolved and its
///   kernel index is available.
/// - `(name, true, 0)` when the device resolved but `ifindex_of`
///   returned `None` — the poll still fires (the name matches), only
///   the egress-pinning registry stays unseeded.
/// - `("", false, 0)` when the device did not resolve (the safe
///   fallback that preserves the pre-#39 behaviour).
///
/// BIRD defaults `check link` to on (BIRD docs, Babel protocol
/// section); babeld watches interface state. `babel_iface_from_spec`
/// (the spec path) defaults `check_link: true` too — this helper
/// brings the manual path in line with both.
fn manual_iface_link_state(local: std::net::IpAddr) -> (String, bool, u32) {
    let Some(sys) = lr_osroute::ospf_transport::list_interfaces().ok() else {
        return (String::new(), false, 0);
    };
    let Some(entry) = sys.iter().find(|i| {
        (local.is_ipv4() && i.v4.iter().any(|a| a == &local))
            || (local.is_ipv6() && i.v6.iter().any(|a| std::net::IpAddr::V6(*a) == local))
    }) else {
        return (String::new(), false, 0);
    };
    let name = entry.name.clone();
    let if_index = lr_osroute::ospf_transport::ifindex_of(&name).unwrap_or(0);
    (name, true, if_index)
}

/// Build the manual-path interface: one transport on the given local
/// address, global parameters, unscoped keys. Keeps the historical
/// single-session daemon bit-for-bit, except the link-state poll now
/// fires when the device resolves from the local address.
fn babel_iface_manual(
    cfg: &DaemonConfig,
    local_str: &str,
    boot: [u8; 8],
) -> Result<BabelIface, String> {
    // Accept `fe80::1%eth0`, `[fe80::1%eth0]:6696`, and bare IPv4.
    let bare = local_str
        .trim_start_matches('[')
        .split(']')
        .next()
        .unwrap_or(local_str);
    let (addr_part, scope_part) = bare.split_once('%').unwrap_or((bare, ""));
    let mut scope_id: u32 = scope_part.parse().unwrap_or(0);
    let local: std::net::IpAddr = addr_part
        .parse()
        .map_err(|_| format!("invalid babel local address: {local_str}"))?;
    if local.is_unspecified() {
        return Err("babel local address must be a real interface address".to_string());
    }
    // A v6 link-local needs its interface: resolve the scope from the
    // %suffix, then from the kernel when the address is on link.
    if local.is_ipv6() && scope_id == 0 {
        if let Ok(sys) = lr_osroute::ospf_transport::list_interfaces() {
            if let Some(e) = sys.iter().find(|i| i.v6.iter().any(|a| a == &local)) {
                scope_id = lr_osroute::ospf_transport::ifindex_of(&e.name).unwrap_or(0);
            }
        }
    }
    // The manual path's advertised next hop is the local address of
    // its own family — the historical behaviour.
    let (nh_v4, nh_v6) = match local {
        std::net::IpAddr::V4(_) => (Some(local), None),
        std::net::IpAddr::V6(_) => (None, Some(local)),
    };
    // Resolve the device for transport pinning and link-state polling.
    // When the device resolves, `name` lets the per-second check-link
    // poll match this interface and `if_index` seeds the egress-pinning
    // registry; when it does not, the historical fallback (empty name,
    // no poll, if_index 0) keeps the daemon running.
    let (name, check_link, if_index) = manual_iface_link_state(local);
    let device: Option<&str> = if name.is_empty() { None } else { Some(&name) };
    let transport = babel_transport_new(local, scope_id, cfg.babel_port, None, "", device)?;
    let (auth, auth_debug_line) =
        build_babel_auth_interface_for(cfg, &cfg.babel_keys.iter().collect::<Vec<_>>(), "");
    Ok(BabelIface {
        name,
        manual: true,
        transports: vec![transport],
        port: cfg.babel_port,
        hello_interval_ms: 1_000,  // the historical cadence
        update_interval_ms: 3_000, // 3 × hello
        rxcost: 96,                // babeld wired default
        rtt_cost: 0,               // off on manual interfaces
        rtt_send: false,           // off on manual interfaces (BIRD `rtt send no`)
        rtt_min_us: 10_000,        // §A.2.4 defaults
        rtt_max_us: 120_000,
        check_link,
        next_hop_v4: nh_v4,
        next_hop_v6: nh_v6,
        extended_next_hop: false,
        session: SessionHandle(0), // assigned right after add_session
        if_index,
        auth,
        auth_debug_line,
        router_id: babel_router_id_for(local, boot, babel_router_id_from_config(cfg)),
        hello_seqno: u16::from_be_bytes([boot[0], boot[1]]),
        // RFC 8966 §3.1 + babeld parity: seed the announcement seqno
        // randomly. A fresh 0/1 with a *stable* configured router-id
        // makes every previously-announced route stale at the peers
        // after a restart (their remembered seqno is higher), and the
        // recovery path is the Seqno-Request handshake (§3.2.6.2).
        seqno: u16::from_be_bytes([boot[2], boot[3]]),
        last_sig: String::new(),
        advertised: std::collections::BTreeMap::new(),
        last_announce_ms: 0,
        last_gc_ms: 0,
        link_up: true,
    })
}

/// RFC 8966 §A.2: an interface without a spelled update interval runs
/// its periodic Update at three times the hello interval. Both come
/// in as u32 milliseconds, but the product belongs to the u64 the
/// engine keeps — the previous `3 * hello` computed in u32 panicked
/// in debug builds for a hello above ~24 days' worth of milliseconds
/// (1_431_655_766) and wrapped to ~0 in release, collapsing the
/// announce loop into a continuous stream.
fn babel_update_interval_ms(hello_ms: u32, update_ms: Option<u32>) -> u64 {
    match update_ms {
        Some(update) => u64::from(update),
        None => 3 * u64::from(hello_ms),
    }
}

/// Build one interface runtime from a `[[babel.interface]]` spec and the
/// enumerated system interface.
fn babel_iface_from_spec(
    cfg: &DaemonConfig,
    spec: &crate::daemon_config::BabelInterfaceSpec,
    entry: &lr_osroute::ospf_transport::InterfaceEntry,
    boot: [u8; 8],
) -> Result<BabelIface, String> {
    // §A.2 parameters with the babeld/BIRD defaults.
    let hello = u64::from(spec.hello_interval_ms.unwrap_or(1_000));
    let update = babel_update_interval_ms(
        spec.hello_interval_ms.unwrap_or(1_000),
        spec.update_interval_ms,
    );
    let rxcost = spec.rxcost.unwrap_or(96);
    let is_tunnel = spec.kind.as_deref() == Some("tunnel");
    let rtt_cost = spec.rtt_cost.unwrap_or(if is_tunnel { 96 } else { 0 });
    // BIRD `rtt send yes` / FRR `babel enable-timestamps`: the
    // operator opts into BABEL-RTT timestamp sub-TLVs explicitly,
    // matching both reference implementations' default-off stance.
    // `rtt_cost > 0` implies `rtt_send` — a config that only sets
    // the penalty must not also need to set the send flag to get
    // measurements.
    let rtt_send = spec.rtt_send.unwrap_or(rtt_cost > 0);
    let rtt_min = spec.rtt_min_us.unwrap_or(10_000);
    let rtt_max = spec.rtt_max_us.unwrap_or(120_000);
    let check_link = spec.check_link.unwrap_or(true);
    // extended_next_hop will be reconciled with the transport list
    // below — the spec default is false (matches BIRD), but a v6-only
    // tunnel cannot carry IPv4 routes without it, so auto-enable and
    // log a warning when that condition is detected.
    let extended_next_hop_requested = spec.extended_next_hop.unwrap_or(false);
    let port = spec.port.unwrap_or(cfg.babel_port);
    let group: Option<std::net::IpAddr> = match spec.group.as_deref() {
        Some(g) => Some(
            g.parse()
                .map_err(|_| format!("interface {}: invalid babel group address", entry.name))?,
        ),
        None => None,
    };

    // The per-family bind candidates (RFC 8966 §4.1): the IPv6
    // link-local first, then the other IPv6 addresses, then the IPv4
    // addresses. A candidate is skipped when its sockets cannot bind —
    // most commonly the link-local still being DAD-tentative.
    let is_ll = |a: &std::net::Ipv6Addr| (a.segments()[0] & 0xffc0) == 0xfe80;
    // The IPv6 scope id: on Windows the adapter's Ipv6IfIndex (which can
    // diverge from IfIndex — a membership joined on the wrong one is a
    // socket that never receives); elsewhere the plain kernel index.
    let scope_id = lr_osroute::ospf_transport::ipv6_ifindex_of(&entry.name).unwrap_or(0);
    let mut transports: Vec<BabelTransport> = Vec::new();
    let mut bind_errors: Vec<String> = Vec::new();
    for cand in entry
        .v6
        .iter()
        .filter(|a| is_ll(a))
        .chain(entry.v6.iter().filter(|a| !is_ll(a)))
        .map(|a| std::net::IpAddr::V6(*a))
    {
        match babel_transport_new(cand, scope_id, port, group, &entry.name, Some(&entry.name)) {
            Ok(t) => transports.push(t),
            Err(e) => bind_errors.push(format!("{cand}: {e}")),
        }
        // One v6 transport: the link-local when it binds, else the
        // next v6 candidate.
        if !transports.is_empty() {
            break;
        }
    }
    // Dual-stack: an IPv4 transport rides alongside (RFC 8966 §4.1 —
    // IPv4-only peers listen on 224.0.0.111, never on ff02::1:6).
    for a in &entry.v4 {
        match babel_transport_new(
            std::net::IpAddr::V4(*a),
            0,
            port,
            group,
            &entry.name,
            Some(&entry.name),
        ) {
            Ok(t) => transports.push(t),
            Err(e) => bind_errors.push(format!("{}: {e}", a)),
        }
        // One v4 transport: the first address that binds.
        if transports.last().is_some_and(|t| t.local.is_ipv4()) {
            break;
        }
    }
    if transports.is_empty() {
        return Err(format!(
            "interface {}: no address could be bound ({})",
            entry.name,
            bind_errors.join("; ")
        ));
    }
    let has_v4_transport = transports.iter().any(|t| t.local.is_ipv4());
    let has_v6_transport = transports.iter().any(|t| t.local.is_ipv6());
    // Reconcile extended_next_hop with the actual transport list. A
    // v6-only tunnel cannot carry IPv4 routes unless RFC 5549
    // extended-next-hop is enabled — the IPv4 prefix would have no
    // usable next hop. When the operator has not opted in but the
    // topology requires it (v6 transport, no v4 transport, tunnel
    // kind), auto-enable and log a one-shot warning so the operator
    // can either confirm the inference by setting the option
    // explicitly or disable it intentionally.
    let extended_next_hop = if extended_next_hop_requested {
        if !has_v4_transport {
            log_info!(
                Component::Babel,
                "interface {} extended_next_hop on (v4-over-v6)",
                entry.name
            );
        }
        true
    } else if has_v6_transport && !has_v4_transport && is_tunnel {
        log_warn!(
            Component::Babel,
            "interface {} no IPv4 transport — auto-enabling extended_next_hop \
             (RFC 5549) so IPv4 routes can ride the v6 next hop. Set 'extended_next_hop true' \
             explicitly to silence this, or 'extended_next_hop false' to disable the \
             auto-inference.",
            entry.name
        );
        true
    } else if has_v6_transport && !has_v4_transport {
        // Non-tunnel v6-only interface: keep the operator's choice but
        // make the consequence visible. Without extended_next_hop the
        // IPv4 routes in the RIB will be silently dropped at announce
        // time.
        log_warn!(
            Component::Babel,
            "interface {} no IPv4 transport and extended_next_hop is off — \
             IPv4 routes will not be announced on this interface. Set 'extended_next_hop true' \
             to enable RFC 5549 v4-over-v6 next hops.",
            entry.name
        );
        false
    } else {
        false
    };
    let _ = has_v4_transport;

    // Advertised next hops (§3.5.3): the explicit overrides, else the
    // bound addresses of the matching family.
    let next_hop_v4 = match spec.next_hop_ipv4.as_deref() {
        Some(s) => Some(
            s.parse::<std::net::IpAddr>()
                .map_err(|_| format!("interface {}: bad next_hop_ipv4 '{s}'", entry.name))?,
        ),
        None => entry.v4.first().map(|a| std::net::IpAddr::V4(*a)),
    };
    let next_hop_v6 = match spec.next_hop_ipv6.as_deref() {
        Some(s) => Some(
            s.parse::<std::net::IpAddr>()
                .map_err(|_| format!("interface {}: bad next_hop_ipv6 '{s}'", entry.name))?,
        ),
        None => entry
            .v6
            .iter()
            .find(|a| is_ll(a))
            .or_else(|| entry.v6.first())
            .map(|a| std::net::IpAddr::V6(*a)),
    };

    // Keys scoped to this interface: unscoped ones plus those whose
    // pattern matches the resolved name.
    let keys: Vec<&crate::daemon_config::BabelKeySpec> = cfg
        .babel_keys
        .iter()
        .filter(|k| match k.interface.as_deref() {
            None => true,
            Some(pat) => crate::daemon_config::glob_match(pat, &entry.name),
        })
        .collect();
    if !cfg.babel_keys.is_empty() && keys.is_empty() {
        log_warn!(
            Component::Babel,
            "interface {} runs unauthenticated (no key matches)",
            entry.name
        );
    }
    let (auth, auth_debug_line) = build_babel_auth_interface_for(cfg, &keys, &entry.name);

    let local = transports[0].local;
    // The interface's kernel index for egress pinning (routes learned on
    // this interface must egress it — see NEXTHOP_OIFS). Windows carries
    // a separate Ipv6IfIndex that can diverge; for route-row egress the
    // plain IfIndex is the row's InterfaceIndex domain.
    let if_index = lr_osroute::ospf_transport::ifindex_of(&entry.name).unwrap_or(0);
    Ok(BabelIface {
        name: entry.name.clone(),
        manual: false,
        transports,
        port,
        hello_interval_ms: hello,
        update_interval_ms: update,
        rxcost,
        rtt_cost,
        rtt_send,
        rtt_min_us: rtt_min,
        rtt_max_us: rtt_max,
        check_link,
        next_hop_v4,
        next_hop_v6,
        extended_next_hop,
        session: SessionHandle(0), // assigned right after add_session
        if_index,
        auth,
        auth_debug_line,
        router_id: babel_router_id_for(local, boot, babel_router_id_from_config(cfg)),
        hello_seqno: u16::from_be_bytes([boot[0], boot[1]]),
        // Random per-boot seed — see `babel_iface_manual` for the RFC
        // 8966 §3.1 rationale (restart staleness with a stable
        // router-id).
        seqno: u16::from_be_bytes([boot[2], boot[3]]),
        last_sig: String::new(),
        advertised: std::collections::BTreeMap::new(),
        last_announce_ms: 0,
        last_gc_ms: 0,
        link_up: entry.up && entry.running,
    })
}

// ---------------------------------------------------------------------
// Configuration reload — the interface set as units (issue #101).
//
// The unit model mirrors the OSPF daemons' interface reload:
//
// - **One resolved interface is one unit.** An interface added,
//   removed or re-tuned costs exactly that interface: a removal
//   flushes its session (`babel_flush_session` — the learned routes
//   leave the Loc-RIB and the other interfaces' re-advertisements)
//   and closes it; an add resolves against the kernel and starts
//   announcing from a fresh source identity (RFC 8966 §3.3 — a new
//   unit is a new speaker, the same semantics a restart carries); a
//   re-tune updates the §A.2 wire parameters in place with the
//   session, its neighbour state and its route cache kept. Every
//   other interface keeps running.
// - **Identity fields (port, multicast group) change = unit restart**
//   — a Remove + Add pair: they reshape the transports, and nothing
//   about the adjacency is worth preserving across a transport move.
// - **The interface-scoped auth surface (`[[babel.key]]` sets plus
//   the `[babel]` auth globals) swaps in place** — the fresh
//   `BabelAuthInterface` carries a fresh outbound Index (RFC 8967
//   §3.1), exactly what a restart would produce; peers must be
//   reconfigured in lockstep either way.
// - **Not reloadable (reported as requiring a restart, honestly)**:
//   the interface *mode* (manual single-socket ↔ `[[babel.interface]]`
//   blocks) and the configured router-id (it seeds every session's
//   source identity).
//
// Threading matches the OSPF shape: the reload closure (signal / API
// thread) validates the fresh configuration, enumerates the system
// interfaces, builds every new unit (the kernel work: address
// enumeration + UDP binds — a bind failure skips the unit and is
// retried on the next SIGHUP, the startup skip-with-warning
// semantics) and queues the plan; the engine loop drains it at the
// top of its next pass. The loop owns the poll registry: removals
// rewrite the socket table in place (tokens stay stable — the dead
// slots keep their mio registrations harmless, their clones dropped)
// and adds append their transports at the table's tail.
// ---------------------------------------------------------------------

/// The effective (resolved) parameters of one Babel interface unit —
/// the diff surface of the interface-set reload. The pure half of
/// [`babel_iface_from_spec`]: the first matching `[[babel.interface]]`
/// spec for one enumerated system interface (BIRD semantics) with the
/// §A.2 defaults filled. No kernel work beyond the enumeration the
/// caller already did — the same resolution the live interface was
/// built from, so an unchanged configuration diffs to an empty plan.
#[derive(Debug, Clone, PartialEq)]
struct BabelIfEffective {
    name: String,
    port: u16,
    group: Option<std::net::IpAddr>,
    hello_interval_ms: u64,
    update_interval_ms: u64,
    rxcost: u16,
    rtt_cost: u16,
    rtt_send: bool,
    rtt_min_us: u32,
    rtt_max_us: u32,
    check_link: bool,
    extended_next_hop: bool,
    next_hop_v4: Option<std::net::IpAddr>,
    next_hop_v6: Option<std::net::IpAddr>,
    /// The interface-scoped auth surface: the key specs whose
    /// `interface` pattern matches (unscoped included) plus the
    /// `[babel]` auth globals — all of it feeds
    /// `BabelAuthConfig` at build time, so any part changing is an
    /// auth retune. `None` = the unit runs unauthenticated (no key
    /// matches — the startup warn's shape).
    auth: Option<BabelAuthEffective>,
}

/// The auth diff surface (see [`BabelIfEffective::auth`]).
#[derive(Debug, Clone, PartialEq)]
struct BabelAuthEffective {
    keys: Vec<crate::daemon_config::BabelKeySpec>,
    accept_unauthenticated: bool,
    split_unicast_multicast: bool,
    pc_window: usize,
}

impl BabelIfEffective {
    /// Resolve one enumerated system interface against the config's
    /// `[[babel.interface]]` table (the caller has matched the pattern).
    fn resolve(cfg: &DaemonConfig, entry: &lr_osroute::ospf_transport::InterfaceEntry) -> Self {
        let spec = cfg
            .babel_interfaces
            .iter()
            .find(|s| {
                crate::daemon_config::glob_match(s.name.as_deref().unwrap_or(""), &entry.name)
            })
            .expect("caller matched the pattern");
        let hello = u64::from(spec.hello_interval_ms.unwrap_or(1_000));
        let update = babel_update_interval_ms(
            spec.hello_interval_ms.unwrap_or(1_000),
            spec.update_interval_ms,
        );
        let is_tunnel = spec.kind.as_deref() == Some("tunnel");
        let rtt_cost = spec.rtt_cost.unwrap_or(if is_tunnel { 96 } else { 0 });
        let is_ll = |a: &std::net::Ipv6Addr| (a.segments()[0] & 0xffc0) == 0xfe80;
        // The extended_next_hop reconciliation mirrors
        // `babel_iface_from_spec` (the topology inputs are the
        // enumerated address families; the transport-bind outcomes can
        // only narrow them at build time).
        let extended_next_hop = match spec.extended_next_hop {
            Some(true) => true,
            _ => entry.v6.len() > entry.v4.len() && entry.v4.is_empty() && is_tunnel,
        };
        let next_hop_v4 = match spec.next_hop_ipv4.as_deref() {
            Some(s) => s.parse::<std::net::IpAddr>().ok(),
            None => entry.v4.first().map(|a| std::net::IpAddr::V4(*a)),
        };
        let next_hop_v6 = match spec.next_hop_ipv6.as_deref() {
            Some(s) => s.parse::<std::net::IpAddr>().ok(),
            None => entry
                .v6
                .iter()
                .find(|a| is_ll(a))
                .or_else(|| entry.v6.first())
                .map(|a| std::net::IpAddr::V6(*a)),
        };
        let keys: Vec<crate::daemon_config::BabelKeySpec> = cfg
            .babel_keys
            .iter()
            .filter(|k| match k.interface.as_deref() {
                None => true,
                Some(pat) => crate::daemon_config::glob_match(pat, &entry.name),
            })
            .cloned()
            .collect();
        let auth = if keys.is_empty() {
            None
        } else {
            Some(BabelAuthEffective {
                keys,
                accept_unauthenticated: cfg.babel_accept_unauthenticated,
                split_unicast_multicast: cfg.babel_split_unicast_multicast,
                pc_window: cfg.babel_pc_window,
            })
        };
        Self {
            name: entry.name.clone(),
            port: spec.port.unwrap_or(cfg.babel_port),
            group: spec.group.as_deref().and_then(|g| g.parse().ok()),
            hello_interval_ms: hello,
            update_interval_ms: update,
            rxcost: spec.rxcost.unwrap_or(96),
            rtt_cost,
            rtt_send: spec.rtt_send.unwrap_or(rtt_cost > 0),
            rtt_min_us: spec.rtt_min_us.unwrap_or(10_000),
            rtt_max_us: spec.rtt_max_us.unwrap_or(120_000),
            check_link: spec.check_link.unwrap_or(true),
            extended_next_hop,
            next_hop_v4,
            next_hop_v6,
            auth,
        }
    }
}

/// In-place parameter deltas for one kept interface (identity — name,
/// port, group — unchanged): `None` fields keep the live value.
///
/// Not `Clone`/`PartialEq`: the auth delta carries the prebuilt
/// [`lr_babel::BabelAuthInterface`] (a nonce-seeded state machine —
/// neither clonable nor comparable). Equality matters only for
/// [`BabelIfRetune::is_empty`], which is field-wise.
#[derive(Debug, Default)]
struct BabelIfRetune {
    hello_interval_ms: Option<u64>,
    update_interval_ms: Option<u64>,
    rxcost: Option<u16>,
    rtt_cost: Option<u16>,
    rtt_send: Option<bool>,
    rtt_min_us: Option<u32>,
    rtt_max_us: Option<u32>,
    check_link: Option<bool>,
    extended_next_hop: Option<bool>,
    next_hop_v4: Option<Option<std::net::IpAddr>>,
    next_hop_v6: Option<Option<std::net::IpAddr>>,
    /// The freshly built auth interface (`None` inside = drop auth —
    /// the fresh key set no longer matches). Built by the planner, so
    /// the apply pass stays infallible.
    auth: Option<(Option<lr_babel::BabelAuthInterface>, String)>,
}

impl BabelIfRetune {
    fn is_empty(&self) -> bool {
        self.hello_interval_ms.is_none()
            && self.update_interval_ms.is_none()
            && self.rxcost.is_none()
            && self.rtt_cost.is_none()
            && self.rtt_send.is_none()
            && self.rtt_min_us.is_none()
            && self.rtt_max_us.is_none()
            && self.check_link.is_none()
            && self.extended_next_hop.is_none()
            && self.next_hop_v4.is_none()
            && self.next_hop_v6.is_none()
            && self.auth.is_none()
    }

    /// Whether the retune touches the session-side link-cost parameters
    /// (they ride `set_babel_link_cost_params`, not the iface struct):
    /// the RTT bounds and the nominal receive cost.
    fn link_cost_params_changed(&self) -> bool {
        self.rtt_cost.is_some()
            || self.rtt_min_us.is_some()
            || self.rtt_max_us.is_some()
            || self.rxcost.is_some()
    }

    /// One operator-facing summary of the changed fields.
    fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(v) = self.hello_interval_ms {
            parts.push(format!("hello -> {v}ms"));
        }
        if let Some(v) = self.update_interval_ms {
            parts.push(format!("update -> {v}ms"));
        }
        if let Some(v) = self.rxcost {
            parts.push(format!("rxcost -> {v}"));
        }
        if let Some(v) = self.rtt_cost {
            parts.push(format!("rtt-cost -> {v}"));
        }
        if let Some(v) = self.rtt_send {
            parts.push(format!("rtt-send -> {v}"));
        }
        if let Some(v) = self.rtt_min_us {
            parts.push(format!("rtt-min -> {v}us"));
        }
        if let Some(v) = self.rtt_max_us {
            parts.push(format!("rtt-max -> {v}us"));
        }
        if let Some(v) = self.check_link {
            parts.push(format!("check-link -> {v}"));
        }
        if let Some(v) = self.extended_next_hop {
            parts.push(format!("extended-next-hop -> {v}"));
        }
        if self.next_hop_v4.is_some() {
            parts.push("next-hop-v4 -> fresh".into());
        }
        if self.next_hop_v6.is_some() {
            parts.push("next-hop-v6 -> fresh".into());
        }
        if self.auth.is_some() {
            parts.push("auth -> fresh keys".into());
        }
        parts.join(", ")
    }
}

/// One planned interface-set operation, in apply order (removals and
/// replace-teardowns first, retunes next, installs last).
enum BabelIfOp {
    /// Install a newly built interface. The transports are already
    /// bound (the planner's fallible half); the apply pass creates the
    /// session, seeds the source identity and registers the sockets
    /// with the poll loop.
    Add(Box<BabelIface>),
    /// Tear one interface down by name: its session is flushed (the
    /// learned routes leave the Loc-RIB and the other interfaces'
    /// re-advertisements) and closed, its sockets dropped from the
    /// poll table.
    Remove(String),
    /// Update a kept interface's §A.2 parameters in place. The retune
    /// record is boxed: it is by far the largest variant (a dozen
    /// Option fields plus the freshly built auth interface), and the
    /// ops vector allocates anyway.
    Retune(String, Box<BabelIfRetune>),
}

/// One validated reload plan: everything the engine loop's apply pass
/// needs, with the fallible work already done. Queued by the planner,
/// drained in order by [`drain_babel_reload`].
struct BabelReloadPlan {
    ops: Vec<BabelIfOp>,
}

/// The reload coordination state shared between the reload closure
/// (signal / API thread) and the engine loop: the closure validates
/// the fresh configuration, enumerates the system interfaces, builds
/// every new unit and queues the plan; the loop applies it on its next
/// pass.
///
/// The target table is the diff base for the NEXT reload and is
/// updated at queue time, so consecutive SIGHUPs chain correctly even
/// when the loop has not drained the earlier plan yet (the same
/// contract the LDP daemon's `current_binds` and the OSPF daemons'
/// target tables carry).
struct BabelReloadCoord {
    /// Interface table the last queued reload targeted (name → effective).
    target: Mutex<std::collections::BTreeMap<String, BabelIfEffective>>,
    /// Whether the last targeted configuration was the manual
    /// single-socket path (`[[babel.interface]]` blocks absent).
    target_manual: Mutex<bool>,
    /// The startup manual-path surface, for the restart-required diff
    /// lines: local address, port, group, key set.
    manual_identity: (
        Option<String>,
        u16,
        Option<String>,
        Vec<crate::daemon_config::BabelKeySpec>,
    ),
    /// The startup configured router-id (the BIRD-derived IPv4) — its
    /// change re-seeds every session's source identity: restart.
    configured_router_id: Option<std::net::Ipv4Addr>,
    /// Queued plans, drained by the engine loop in order.
    queue: Mutex<Vec<BabelReloadPlan>>,
}

impl BabelReloadCoord {
    /// Snapshot the startup configuration's reload surface, keyed off
    /// the LIVE interface set (a unit skipped at startup — a bind
    /// failure — is not in the table, so the next reload retries it).
    /// The values resolve from the startup config so the planner's
    /// diff derives both sides through the same path.
    fn new(cfg: &DaemonConfig, ifaces: &[BabelIface]) -> Self {
        let manual = ifaces.len() == 1 && ifaces[0].manual;
        let mut target = std::collections::BTreeMap::new();
        if !manual {
            if let Ok(sys) = lr_osroute::ospf_transport::list_interfaces() {
                for iface in ifaces {
                    if let Some(entry) = sys.iter().find(|e| e.name == iface.name) {
                        target.insert(iface.name.clone(), BabelIfEffective::resolve(cfg, entry));
                    }
                }
            }
        }
        Self {
            target: Mutex::new(target),
            target_manual: Mutex::new(manual),
            manual_identity: (
                cfg.local_address.clone(),
                cfg.babel_port,
                cfg.babel_group.clone(),
                cfg.babel_keys.clone(),
            ),
            configured_router_id: babel_router_id_from_config(cfg),
            queue: Mutex::new(Vec::new()),
        }
    }

    /// Take every queued plan (the loop's drain side).
    fn take_plans(&self) -> Vec<BabelReloadPlan> {
        std::mem::take(&mut *self.queue.lock().unwrap())
    }
}

/// Build one reload-time interface unit (the planner's fallible half):
/// a fresh per-boot nonce seeds the new unit's source identity and
/// sequence numbers (RFC 8966 §3.3 — a new unit is a new speaker),
/// then the same construction the startup path uses.
fn build_babel_iface_unit(
    cfg: &DaemonConfig,
    entry: &lr_osroute::ospf_transport::InterfaceEntry,
) -> Result<BabelIface, String> {
    let spec = cfg
        .babel_interfaces
        .iter()
        .find(|s| crate::daemon_config::glob_match(s.name.as_deref().unwrap_or(""), &entry.name))
        .ok_or_else(|| {
            format!(
                "interface {}: no [[babel.interface]] pattern matches",
                entry.name
            )
        })?;
    let mut nonce = lr_babel::SystemNonceSource::new();
    use lr_babel::NonceSource;
    let mut boot = [0u8; 8];
    nonce.fill(&mut boot);
    babel_iface_from_spec(cfg, spec, entry, boot)
}

/// Validate the fresh configuration against the live target and queue
/// the plan. Everything fallible happens here (enumeration, the new
/// units' UDP binds); an `Err` aborts the whole reload with nothing
/// queued (the running configuration keeps running). A unit whose
/// build fails is skipped with a report line and stays out of the
/// target table — the next SIGHUP retries it (the startup
/// skip-with-warning semantics). Returns the operator-facing lines.
fn plan_babel_reload(
    fresh: &DaemonConfig,
    coord: &BabelReloadCoord,
) -> Result<Vec<String>, String> {
    let mut lines: Vec<String> = Vec::new();
    let mut ops: Vec<BabelIfOp> = Vec::new();

    // The configured router-id seeds every unit's source identity; its
    // change is a daemon-wide restart in both modes.
    if babel_router_id_from_config(fresh) != coord.configured_router_id {
        lines.push(
            "babel: router-id change requires a restart (every session's \
             RFC 8966 §3.3 source identity re-seeds)"
                .into(),
        );
    }

    let target_manual = *coord.target_manual.lock().unwrap();
    if fresh.babel_interfaces.is_empty() || target_manual {
        // The manual single-socket path (or a mode switch): no unit
        // ops. A mode switch and a manual-surface change are reported
        // as requiring a restart, honestly.
        if fresh.babel_interfaces.is_empty() != target_manual {
            lines.push(
                "babel: interface mode change (manual single-socket <-> \
                 [[babel.interface]] blocks) requires a restart"
                    .into(),
            );
        } else {
            let (old_local, old_port, old_group, old_keys) = &coord.manual_identity;
            if *old_local != fresh.local_address {
                lines.push(
                    "babel: local-address change requires a restart (the manual \
                     path's transport binds it)"
                        .into(),
                );
            }
            if *old_port != fresh.babel_port {
                lines.push(
                    "babel: [babel] port change requires a restart (the manual \
                     path's transport binds it)"
                        .into(),
                );
            }
            if *old_group != fresh.babel_group {
                lines.push(
                    "babel: [babel] group change requires a restart (the manual \
                     path's transport joins it)"
                        .into(),
                );
            }
            if *old_keys != fresh.babel_keys {
                lines.push(
                    "babel: key-set change requires a restart (the manual path \
                     builds its auth state once)"
                        .into(),
                );
            }
            // The targets advance so a repeat SIGHUP stays a no-op.
            *coord.target_manual.lock().unwrap() = true;
        }
        return Ok(lines);
    }

    // ---- per-interface path ----
    let sys = lr_osroute::ospf_transport::list_interfaces().map_err(|e| {
        format!(
            "babel: interface enumeration unavailable ({e}); \
             cannot reload the interface set"
        )
    })?;
    let mut fresh_eff: Vec<BabelIfEffective> = Vec::new();
    for entry in &sys {
        if fresh
            .babel_interfaces
            .iter()
            .any(|s| crate::daemon_config::glob_match(s.name.as_deref().unwrap_or(""), &entry.name))
        {
            fresh_eff.push(BabelIfEffective::resolve(fresh, entry));
        }
    }

    let target = coord.target.lock().unwrap().clone();
    // Removals (and the teardown half of a replace) first, so a unit
    // restarted under the same name lands in a clean slot.
    for name in target.keys() {
        if !fresh_eff.iter().any(|f| f.name == *name) {
            ops.push(BabelIfOp::Remove(name.clone()));
            lines.push(format!(
                "babel: interface {name} removed (session flushed, routes withdrawn)"
            ));
        }
    }

    // Adds, identity restarts and retunes. `accepted` names the units
    // the plan will actually carry — a skipped build stays out of the
    // target so the next reload retries it.
    let mut accepted: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for eff in &fresh_eff {
        let entry = sys
            .iter()
            .find(|e| e.name == eff.name)
            .expect("fresh_eff was built from this enumeration");
        let Some(old) = target.get(&eff.name) else {
            match build_babel_iface_unit(fresh, entry) {
                Ok(iface) => {
                    ops.push(BabelIfOp::Add(Box::new(iface)));
                    accepted.insert(eff.name.clone());
                    lines.push(format!(
                        "babel: interface {} added (hello {}ms rxcost {})",
                        eff.name, eff.hello_interval_ms, eff.rxcost,
                    ));
                }
                Err(e) => {
                    lines.push(format!(
                        "babel: interface {} skipped ({e}) — retried on the next reload",
                        eff.name
                    ));
                }
            }
            continue;
        };
        if old.port != eff.port || old.group != eff.group {
            // Identity change: restart the unit. The teardown half
            // rides the same Remove op shape (a replace under one
            // name is a Remove followed by an Add).
            let teardown = matches!(
                ops.last(),
                Some(BabelIfOp::Remove(n)) if n == &eff.name
            );
            if !teardown {
                ops.push(BabelIfOp::Remove(eff.name.clone()));
            }
            match build_babel_iface_unit(fresh, entry) {
                Ok(iface) => {
                    ops.push(BabelIfOp::Add(Box::new(iface)));
                    accepted.insert(eff.name.clone());
                    lines.push(format!(
                        "babel: interface {} restarted (transport identity change \
                         — port/group)",
                        eff.name
                    ));
                }
                Err(e) => {
                    lines.push(format!(
                        "babel: interface {} skipped ({e}) — retried on the next reload",
                        eff.name
                    ));
                }
            }
            continue;
        }
        // Same unit identity: diff the parameters.
        let mut retune = BabelIfRetune {
            hello_interval_ms: (old.hello_interval_ms != eff.hello_interval_ms)
                .then_some(eff.hello_interval_ms),
            update_interval_ms: (old.update_interval_ms != eff.update_interval_ms)
                .then_some(eff.update_interval_ms),
            rxcost: (old.rxcost != eff.rxcost).then_some(eff.rxcost),
            rtt_cost: (old.rtt_cost != eff.rtt_cost).then_some(eff.rtt_cost),
            rtt_send: (old.rtt_send != eff.rtt_send).then_some(eff.rtt_send),
            rtt_min_us: (old.rtt_min_us != eff.rtt_min_us).then_some(eff.rtt_min_us),
            rtt_max_us: (old.rtt_max_us != eff.rtt_max_us).then_some(eff.rtt_max_us),
            check_link: (old.check_link != eff.check_link).then_some(eff.check_link),
            extended_next_hop: (old.extended_next_hop != eff.extended_next_hop)
                .then_some(eff.extended_next_hop),
            next_hop_v4: (old.next_hop_v4 != eff.next_hop_v4).then_some(eff.next_hop_v4),
            next_hop_v6: (old.next_hop_v6 != eff.next_hop_v6).then_some(eff.next_hop_v6),
            auth: None,
        };
        if old.auth != eff.auth {
            // The fresh auth surface: rebuild the interface's auth
            // state the same way the startup path did. A fresh
            // `BabelAuthInterface` carries a fresh outbound Index
            // (RFC 8967 §3.1) — the same surface a restart produces.
            let keys: Vec<&crate::daemon_config::BabelKeySpec> = fresh
                .babel_keys
                .iter()
                .filter(|k| match k.interface.as_deref() {
                    None => true,
                    Some(pat) => crate::daemon_config::glob_match(pat, &eff.name),
                })
                .collect();
            let (auth, debug) = build_babel_auth_interface_for(fresh, &keys, &eff.name);
            retune.auth = Some((auth, debug));
        }
        if !retune.is_empty() {
            let summary = retune.summary();
            ops.push(BabelIfOp::Retune(eff.name.clone(), Box::new(retune)));
            lines.push(format!(
                "babel: interface {} re-tuned ({})",
                eff.name, summary
            ));
        }
        accepted.insert(eff.name.clone());
    }

    // Queue the plan and advance the target tables: accepted units to
    // their fresh effective values, so the next reload diffs against
    // what this one will produce (chaining — see the struct doc). A
    // unit whose build was skipped stays on the old (absent) slot and
    // is retried.
    if !ops.is_empty() {
        coord.queue.lock().unwrap().push(BabelReloadPlan { ops });
        lines.push(format!(
            "babel: interface-set reload queued ({} unit(s) — applied on the next loop pass)",
            // Count from the last plan's ops.
            match coord.queue.lock().unwrap().last() {
                Some(p) => p.ops.len(),
                None => 0,
            }
        ));
    }
    let mut new_target = target;
    for eff in &fresh_eff {
        if accepted.contains(&eff.name) {
            new_target.insert(eff.name.clone(), eff.clone());
        } else {
            new_target.remove(&eff.name);
        }
    }
    *coord.target.lock().unwrap() = new_target;
    *coord.target_manual.lock().unwrap() = false;
    Ok(lines)
}

/// Apply every reload plan the reload closure queued since the last
/// pass, in order (issue #101). The plans were fully validated and
/// built by [`plan_babel_reload`]; this pass is infallible by
/// construction.
///
/// Runs on the engine loop's thread (the loop owns `ifaces`, the poll
/// registry clones and the socket table). The withdrawal deltas a
/// teardown flushes are NOT drained here — the ticker thread owns
/// `poll_events` in this daemon (the OSPFv3 inbound path's rationale:
/// a racing drain would steal `RouteInstalled` events before the
/// kernel mirror sees them); the ticker's next pass publishes them
/// within its one-second cadence.
fn drain_babel_reload(
    coord: &BabelReloadCoord,
    ifaces: &mut Vec<BabelIface>,
    registry: &mio::Registry,
    sock_table: &mut Vec<(usize, usize, bool)>,
    registered: &mut Vec<Option<mio::net::UdpSocket>>,
    locals: &mut std::collections::HashSet<std::net::IpAddr>,
    router: &Arc<RwLock<DefaultRouter>>,
) {
    for plan in coord.take_plans() {
        for op in plan.ops {
            match op {
                BabelIfOp::Remove(name) => {
                    let Some(pos) = ifaces.iter().position(|i| i.name == name) else {
                        continue;
                    };
                    let iface = ifaces.remove(pos);
                    log_info!(
                        Component::Babel,
                        "babel interface {} removed — flushing its session",
                        name
                    );
                    {
                        let mut r = router.write().unwrap();
                        r.babel_flush_session(iface.session);
                        if let Err(e) = r.remove_session(iface.session) {
                            log_warn!(Component::Babel, "babel remove_session: {e}");
                        }
                    }
                    // Rewrite the socket table in place: the removed
                    // unit's slots die (their registered clones drop,
                    // closing the fds), later units' indices shift
                    // down. Tokens index the table, not the units —
                    // the mio registrations stay valid.
                    for (idx, entry) in sock_table.iter_mut().enumerate() {
                        if entry.0 == pos {
                            *entry = (BABEL_SOCK_TABLE_DEAD, usize::MAX, false);
                            registered[idx] = None;
                        } else if entry.0 != BABEL_SOCK_TABLE_DEAD && entry.0 > pos {
                            entry.0 -= 1;
                        }
                    }
                }
                BabelIfOp::Add(mut iface) => {
                    // Session + source identity + link-cost params —
                    // the same sequence the startup path runs.
                    let sc = SessionConfig::babel(lr_ip(iface.transports[0].local));
                    let h = {
                        let mut r = router.write().unwrap();
                        match r.add_session(sc) {
                            Ok(h) => {
                                if let Err(e) = r.start_session(h) {
                                    log_error!(Component::Babel, "babel reload start_session: {e}");
                                    continue;
                                }
                                h
                            }
                            Err(e) => {
                                log_error!(Component::Babel, "babel add_session failed: {e}");
                                continue;
                            }
                        }
                    };
                    iface.session = h;
                    router
                        .write()
                        .unwrap()
                        .set_babel_own_router_id(h, iface.router_id);
                    router.write().unwrap().set_babel_link_cost_params(
                        h,
                        iface.rtt_min_us,
                        iface.rtt_max_us,
                        iface.rtt_cost,
                        iface.rxcost,
                    );
                    if !iface.auth_debug_line.is_empty() {
                        log_info!(Component::Daemon, "{}", iface.auth_debug_line);
                    }
                    log_info!(
                        Component::Babel,
                        "babel interface {} session {} — {} hello {}ms update {}ms rxcost {} \
                         router-id {} (reload)",
                        iface.name,
                        h.0,
                        match iface.transports[0].local {
                            std::net::IpAddr::V4(_) => "v4",
                            std::net::IpAddr::V6(_) => "v6",
                        },
                        iface.hello_interval_ms,
                        iface.update_interval_ms,
                        iface.rxcost,
                        format_router_id(iface.router_id),
                    );
                    // Register the new unit's transports at the
                    // socket table's tail: tokens are append-only, so
                    // the existing registrations keep their demux.
                    let ii = ifaces.len();
                    for (ti, t) in iface.transports.iter().enumerate() {
                        for (sock, is_mc) in
                            std::iter::once((&t.uc, false)).chain(t.mc.as_ref().map(|s| (s, true)))
                        {
                            let Ok(dup) = sock.try_clone() else {
                                continue;
                            };
                            let mut mio_sock = mio::net::UdpSocket::from_std(dup);
                            let token = mio::Token(sock_table.len());
                            if let Err(e) =
                                registry.register(&mut mio_sock, token, mio::Interest::READABLE)
                            {
                                log_error!(Component::Babel, "babel reload register: {e}");
                                continue;
                            }
                            registered.push(Some(mio_sock));
                            sock_table.push((ii, ti, is_mc));
                        }
                    }
                    ifaces.push(*iface);
                }
                BabelIfOp::Retune(name, retune) => {
                    let retune = *retune;
                    let Some(iface) = ifaces.iter_mut().find(|i| i.name == name) else {
                        continue;
                    };
                    if let Some(v) = retune.hello_interval_ms {
                        iface.hello_interval_ms = v;
                    }
                    if let Some(v) = retune.update_interval_ms {
                        iface.update_interval_ms = v;
                    }
                    if let Some(v) = retune.rxcost {
                        iface.rxcost = v;
                    }
                    if let Some(v) = retune.rtt_cost {
                        iface.rtt_cost = v;
                    }
                    if let Some(v) = retune.rtt_send {
                        iface.rtt_send = v;
                    }
                    if let Some(v) = retune.rtt_min_us {
                        iface.rtt_min_us = v;
                    }
                    if let Some(v) = retune.rtt_max_us {
                        iface.rtt_max_us = v;
                    }
                    if let Some(v) = retune.check_link {
                        iface.check_link = v;
                    }
                    if let Some(v) = retune.extended_next_hop {
                        iface.extended_next_hop = v;
                    }
                    if let Some(v) = retune.next_hop_v4 {
                        iface.next_hop_v4 = v;
                    }
                    if let Some(v) = retune.next_hop_v6 {
                        iface.next_hop_v6 = v;
                    }
                    if retune.link_cost_params_changed() {
                        router.write().unwrap().set_babel_link_cost_params(
                            iface.session,
                            iface.rtt_min_us,
                            iface.rtt_max_us,
                            iface.rtt_cost,
                            iface.rxcost,
                        );
                    }
                    // Announce the fresh parameters promptly: the next
                    // pass re-renders the announcement content (the
                    // signature covers the interface's parameters) and
                    // bumps the seqno.
                    iface.last_sig = String::new();
                    iface.last_announce_ms = 0;
                    let summary = retune.summary();
                    if let Some((auth, debug)) = retune.auth {
                        iface.auth = auth;
                        if !debug.is_empty() {
                            log_info!(Component::Daemon, "{debug}");
                        }
                    }
                    log_info!(
                        Component::Babel,
                        "babel interface {} re-tuned ({})",
                        name,
                        summary
                    );
                }
            }
        }
        // Recompute the own-address set: a removed unit's addresses
        // must stop filtering its peers' datagrams once another unit
        // could legitimately receive from them, and an added unit's
        // must start.
        *locals = ifaces
            .iter()
            .flat_map(|i| i.transports.iter().map(|t| t.local))
            .collect();
    }
}

/// The socket-table slot of a removed unit (the demux skips it).
const BABEL_SOCK_TABLE_DEAD: usize = usize::MAX;

/// Bind one transport's socket pair: the unicast socket on the local
/// address (TTL 255, multicast loopback on) and the multicast socket on
/// the group address, joining the group on this interface.
///
/// `group` overrides the family default (`ff02::1:6` / `224.0.0.111`,
/// RFC 8966 §4.1); a family mismatch with `local` is an error.
fn babel_transport_new(
    local: std::net::IpAddr,
    scope_id: u32,
    port: u16,
    group: Option<std::net::IpAddr>,
    label: &str,
    device: Option<&str>,
) -> Result<BabelTransport, String> {
    let default_group = if local.is_ipv4() {
        "224.0.0.111"
    } else {
        "ff02::1:6"
    };
    let group = group.unwrap_or_else(|| {
        default_group
            .parse()
            .expect("literal group address is valid")
    });
    if group.is_ipv4() != local.is_ipv4() {
        return Err(format!(
            "babel group and local address families differ ({group} vs {local})"
        ));
    }
    let uc_bind = match local {
        std::net::IpAddr::V4(v4) => std::net::SocketAddr::from((v4, port)),
        std::net::IpAddr::V6(v6) => {
            std::net::SocketAddr::V6(std::net::SocketAddrV6::new(v6, port, 0, scope_id))
        }
    };
    let uc = bind_babel_socket(uc_bind, true)
        .map_err(|e| format!("babel bind {uc_bind} on {label} failed: {e}"))?;
    let _ = uc.set_ttl(255);
    if local.is_ipv6() {
        let _ = uc.set_multicast_loop_v6(true);
        // Also join the group on the unicast socket itself. On Linux a
        // socket bound to a unicast address never receives multicast, so
        // the join is inert there (delivery still comes through the
        // wildcard mc socket below). On Windows delivery *requires* the
        // membership on the receiving socket — relying on the separate
        // wildcard mc socket left the daemon deaf on wintun-style
        // adapters: hellos went out (peers saw the adjacency) while
        // nothing that came back was ever read.
        if let std::net::IpAddr::V6(g) = group {
            let _ = uc.join_multicast_v6(&g, scope_id);
        }
    } else if let std::net::IpAddr::V4(v4) = local {
        // Keep multicast egress on this interface when several v4
        // interfaces carry Babel (the bound source address usually
        // suffices; the explicit interface is belt-and-braces).
        if let Ok(sock) = uc.try_clone() {
            let _ = socket2::Socket::from(sock).set_multicast_if_v4(&v4);
        }
    }
    // Pin the unicast socket to the interface when it is known: on a
    // same-host multi-segment setup (veth labs, VMs with several
    // bridged NICs) the explicit device keeps egress and unicast
    // reception on its own segment. SO_BINDTODEVICE is Linux-only in
    // socket2; other platforms rely on the bound address.
    #[cfg(target_os = "linux")]
    if let Some(dev) = device {
        if let Ok(sock) = uc.try_clone() {
            if let Err(e) = socket2::Socket::from(sock).bind_device(Some(dev.as_bytes())) {
                log_error!(Component::Babel, "babel {label} cannot bind to device: {e}");
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = device;
    // Multicast socket: bound to the wildcard address (a socket bound to
    // a unicast address does not receive multicast on Linux, and one
    // bound to the *group* address cannot share the port across
    // interfaces). The wildcard bind's isolation is NOT the bind — it is
    // the per-interface membership join, and two Linux safeguards keep
    // it exact: a wildcard socket with IP_MULTICAST_ALL (default 1)
    // receives every datagram for any group joined by ANY socket of the
    // namespace, so it is switched off, and SO_BINDTODEVICE pins the
    // socket to its own segment as belt-and-braces. Together: a
    // datagram arriving on a segment this transport did not join is
    // not delivered to it, and the daemon knows which socket saw the
    // datagram, so the RFC 9467 §3.1 destination class stays exact.
    // The interface is mandatory for the membership join: v6 uses the
    // %scope ifindex, v4 the local address as the membership interface.
    let mc_bind = match local {
        std::net::IpAddr::V4(_) => std::net::SocketAddr::from(([0, 0, 0, 0], port)),
        std::net::IpAddr::V6(_) => std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv6Addr::UNSPECIFIED,
            port,
            0,
            0,
        )),
    };
    let mc = match bind_babel_socket(mc_bind, true) {
        Ok(s) => {
            let sock = socket2::Socket::from(
                s.try_clone()
                    .map_err(|e| format!("babel multicast socket clone on {label} failed: {e}"))?,
            );
            // The mc_all wildcard would otherwise feed this socket
            // every other transport's group traffic (Linux
            // IP_MULTICAST_ALL; babeld/BIRD set 0 too).
            #[cfg(target_os = "linux")]
            if local.is_ipv4() {
                let _ = sock.set_multicast_all_v4(false);
            }
            #[cfg(target_os = "linux")]
            if let Some(dev) = device {
                if let Err(e) = sock.bind_device(Some(dev.as_bytes())) {
                    log_error!(Component::Babel, "babel {label} cannot bind to device: {e}");
                }
            }
            let s = std::net::UdpSocket::from(sock);
            let joined = match (group, local) {
                (std::net::IpAddr::V4(g), std::net::IpAddr::V4(l)) => {
                    s.join_multicast_v4(&g, &l).is_ok()
                }
                (std::net::IpAddr::V6(g), _) => s.join_multicast_v6(&g, scope_id).is_ok(),
                _ => false,
            };
            if !joined {
                log_error!(
                    Component::Babel,
                    "babel multicast join failed on {label} (group {group})"
                );
                // Non-fatal: unicast traffic still works.
            }
            Some(s)
        }
        Err(e) => {
            return Err(format!(
                "babel multicast bind {mc_bind} on {label} failed: {e}"
            ));
        }
    };
    Ok(BabelTransport {
        local,
        scope_id,
        port,
        group,
        uc,
        mc,
    })
}

/// Build the RFC 8967 authentication interface from the keys applying to
/// one interface. Returns the interface and
/// the startup log line (empty when unsigned).
fn build_babel_auth_interface_for(
    cfg: &DaemonConfig,
    keys: &[&crate::daemon_config::BabelKeySpec],
    label: &str,
) -> (Option<lr_babel::BabelAuthInterface>, String) {
    if keys.is_empty() {
        return (None, String::new());
    }
    let mut mac_keys: Vec<lr_babel::BabelMacKey> = Vec::new();
    for spec in keys {
        let Some(secret) = &spec.secret else {
            log_error!(
                Component::Babel,
                "[[babel.key]] without 'secret' on {label} (fail closed)"
            );
            return (None, String::new());
        };
        let algorithm = spec
            .algorithm
            .as_deref()
            .and_then(lr_babel::BabelMacAlgorithm::from_name)
            .unwrap_or(lr_babel::BabelMacAlgorithm::HmacSha256);
        mac_keys.push(lr_babel::BabelMacKey {
            algorithm,
            secret: secret.clone().into_bytes(),
        });
    }
    let algorithms: Vec<&str> = mac_keys.iter().map(|k| k.algorithm.as_str()).collect();
    // The manual path keeps the historical prefix verbatim; interface
    // mode names the interface.
    let label_part = if label.is_empty() {
        String::new()
    } else {
        format!(" {label}")
    };
    let debug = format!(
        "babel{label_part} MAC auth enabled ({} key(s): {}), RFC 9467 split {}, window {}",
        algorithms.len(),
        algorithms.join(","),
        if cfg.babel_split_unicast_multicast {
            "on"
        } else {
            "off"
        },
        cfg.babel_pc_window,
    );
    let first = mac_keys.remove(0);
    let mut acfg = lr_babel::BabelAuthConfig::new(first);
    acfg.keys.extend(mac_keys);
    acfg.accept_unauthenticated = cfg.babel_accept_unauthenticated;
    acfg.split_unicast_multicast = cfg.babel_split_unicast_multicast;
    acfg.pc_window = if cfg.babel_pc_window > 0 {
        Some(cfg.babel_pc_window)
    } else {
        None
    };
    let mut nonce = lr_babel::SystemNonceSource::new();
    // The outbound Index must be fresh (RFC 8967 §3.1): draw it from the
    // OS-entropy nonce source.
    use lr_babel::NonceSource;
    let mut index = [0u8; 8];
    nonce.fill(&mut index);
    match lr_babel::BabelAuthInterface::new(acfg, index.to_vec(), 0, Box::new(nonce)) {
        Ok(iface) => (Some(iface), debug),
        Err(e) => {
            log_error!(
                Component::Babel,
                "babel auth config rejected on {label}: {e} (fail closed)"
            );
            (None, String::new())
        }
    }
}

/// Bind one Babel UDP socket. `reuse` sets SO_REUSEADDR, which several
/// Babel speakers on one host need to share the multicast group address
/// and port (RFC 8966 §4: every speaker binds the same port).
fn bind_babel_socket(
    addr: std::net::SocketAddr,
    reuse: bool,
) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = match addr {
        std::net::SocketAddr::V4(_) => Domain::IPV4,
        std::net::SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if reuse {
        sock.set_reuse_address(true)?;
    }
    sock.set_nonblocking(false)?;
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

/// Router-Id for the babel transport.
///
/// The precedence matches BIRD's Babel implementation (and the
/// daemon's documented `router-id` semantics): when the operator
/// configures `--router-id A.B.C.D` (the universal case — BIRD's
/// `router id` directive, FRR's `bgp router-id`, etc.), the 8-octet
/// Babel router-id is the IPv4 in network-byte order zero-padded to
/// 8 bytes (`00:00:00:00:ac:17:0a:66` for `172.23.10.102`). Peers
/// observing the Router-Id TLV then see the same value BIRD would
/// advertise for the same configured router-id, which makes the
/// `show babel routes` output and feasibility comparisons line up
/// across implementations.
///
/// When the operator did not configure a router-id the function
/// derives a per-boot value from the bound local address plus a
/// random nonce (the historical behaviour, RFC 8966 §3.3 only
/// requires uniqueness inside the routing domain). IPv4 transports
/// mix the IPv4 with the last four random octets; IPv6 transports
/// fall back to a fully random 8-byte value (an EUI-64 with the
/// universal/local bit cleared). The mix keeps the value unique
/// across daemon restarts while never colliding with a configured
/// router-id on the same link.
fn babel_router_id_for(
    local: std::net::IpAddr,
    boot: [u8; 8],
    configured: Option<std::net::Ipv4Addr>,
) -> [u8; 8] {
    if let Some(v4) = configured {
        // BIRD parity: the configured IPv4 router-id zero-padded to
        // 8 bytes goes on the wire as the Router-Id TLV value.
        let mut id = [0u8; 8];
        id[4..].copy_from_slice(&v4.octets());
        return id;
    }
    let mut id = [0u8; 8];
    match local {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            id[..4].copy_from_slice(&o);
            id[4..].copy_from_slice(&boot[4..8]);
        }
        std::net::IpAddr::V6(_) => {
            id.copy_from_slice(&boot);
        }
    }
    id
}

/// Parse the daemon's configured `router-id` (`--router-id` /
/// `bgp.router_id`) into the IPv4 BIRD-derives its Babel router-id
/// from. Returns `None` when no router-id is configured or the
/// string is not a literal IPv4 (the daemon requires an IPv4 for
/// the BGP BGP-IDENTIFIER, so the parse should only fail when the
/// operator left the field empty).
fn babel_router_id_from_config(cfg: &DaemonConfig) -> Option<std::net::Ipv4Addr> {
    cfg.router_id.split(':').next().unwrap_or("").parse().ok()
}

/// Format an 8-octet Babel router-id for the daemon's startup banner
/// — `xx:xx:xx:xx:xx:xx:xx:xx`, matching BIRD's `show babel routes`
/// second column so the operator can correlate the daemon's advertised
/// source against the peer's view without doing the hex dance in their
/// head. The BIRD-derived form for a configured IPv4 (e.g.
/// `172.23.10.102` ⇒ `00:00:00:00:ac:17:0a:66`) is the common case.
fn format_router_id(id: [u8; 8]) -> String {
    id.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// The content signature of one interface's next announcement: the
/// originated Loc-RIB contributions plus the re-advertised source
/// claims, each with the metric this interface would advertise. Equal
/// signatures ⇒ equal announcements ⇒ the seqno must not advance
/// (RFC 8966 §3.7.1).
fn babel_announcement_signature(router: &DefaultRouter, iface: &BabelIface) -> String {
    let mut parts: Vec<String> = Vec::new();
    for r in router.rib_snapshot() {
        if r.protocol != lr_core::rib::Protocol::Babel {
            // Originated routes announce metric 0 (babeld's redistribute
            // default / BIRD's `ea_babel_metric` default), so the route's
            // own metric no longer influences the announcement — only
            // the prefix set belongs in the signature.
            parts.push(format!("o{}", r.key.prefix));
        }
    }
    for r in router.babel_reachable(iface.session) {
        parts.push(format!(
            "r{}:{:02x?}{}",
            r.key.destination, r.key.router_id, r.metric
        ));
    }
    parts.sort();
    parts.join("|")
}

/// The Babel body budget that keeps every datagram under the IPv6
/// minimum MTU (RFC 8200 §5: 1280 octets). A Babel datagram is 4
/// (Babel header) + body; the UDP and IPv6 headers add 48, so a
/// 1228-octet body yields a 1280-octet packet. RFC 8966 §4 permits up
/// to 1496, but tunnel interfaces commonly run a 1420-octet MTU, and
/// fragmenting the first frame loses the Hello/IHU and the
/// router-originated Updates on peers that do not reassemble tunnel
/// fragments — the production churn where BIRD sent Route Requests
/// for lr's own prefixes and its Hello history expired. Staying under
/// the IPv6 minimum MTU avoids fragmentation on every conforming
/// link.
const BABEL_SAFE_BODY_LENGTH: usize = 1228;

/// Build one periodic announcement datagram for one interface:
/// Hello + IHU + Router-Id + Next-Hop + Updates.
///
/// * Hello (§3.4) carries the interface's interval and, when the
///   interface measures delay, its BABEL-RTT timestamp (§A.2.4).
/// * IHU (§3.5) tells the peers the receive cost we assign to them,
///   echoing the BABEL-RTT pair from their last timestamped Hello.
/// * Updates advertise the Loc-RIB routes this speaker originates with
///   metric 0 — babeld's redistribute default and BIRD's
///   `ea_babel_metric` default; the operator's static `metric` stays a
///   kernel/RIB property exactly as in BIRD, where it never flows into
///   the Babel metric either — and re-advertise the routes learned on
///   the speaker's *other* Babel interfaces with the origin's
///   (router-id, seqno) preserved (§3.7.5) and the route's full local
///   metric (which already includes the upstream link cost) unchanged,
///   grouped per source claim so each Router-Id TLV (§4.6.7) applies to
///   exactly its Updates. Per-session split horizon comes from
///   `babel_reachable(exclude)`.
///
/// Neither kind of Update adds this interface's own cost: the RECEIVER
/// folds the link cost into its route metric (babeld
/// `route_metric + neighbour_cost`, BIRD `babel_compute_metric`) from
/// the txcost our IHU announces plus its measured RTT. Adding our
/// rxcost to the advertised metric made every hop double-count the
/// link — the production symptom where BIRD showed metric 394 for
/// lr-originated routes (192 in the announcement + 192 re-added on
/// reception) while every BIRD peer's route showed just its link cost.
///
/// The packets are returned WITHOUT the MAC trailer; the caller
/// authenticates each one when keys are configured.
fn build_babel_announcement(
    router: &DefaultRouter,
    iface: &mut BabelIface,
    transport_local: std::net::IpAddr,
    now_us: u32,
    rtt_echo: Option<(u32, u32)>,
    export_filter: Option<&daemon_policy::BabelFilter>,
) -> Vec<Vec<u8>> {
    use lr_babel::message::{Hello, Ihu, NextHop, RouterId as RouterIdTlv, Update};
    use lr_babel::tlv::{Tlv, TlvType};

    let mut frame = lr_babel::BabelFrame::empty();

    // §3.4 Hello with the advertised interval in centiseconds; the
    // BABEL-RTT timestamp rides as a sub-TLV when the interface
    // measures delay (RFC 8966 §A.2.4 / BIRD `rtt send yes`).
    let hello_cs = u16::try_from(iface.hello_interval_ms / 10).unwrap_or(u16::MAX);
    let mut hello = Hello::new(iface.hello_seqno, hello_cs);
    if iface.rtt_send {
        hello = hello.with_timestamp(now_us);
    }
    frame.body.push(Tlv::new(TlvType::Hello, hello.encode()));

    // §3.5 IHU: our receive cost toward the peers on this interface.
    // The *advertised* interval is three times the Hello interval
    // (babeld's `ihu_interval`); we send an IHU with every announcement,
    // which is more often than promised and keeps the RTT echo inside
    // its freshness window (§A.2.4) — sending earlier than the
    // advertised interval is always legal.
    let ihu_cs = u16::try_from((iface.hello_interval_ms * 3) / 10).unwrap_or(u16::MAX);
    let mut ihu = Ihu::new(iface.rxcost, ihu_cs);
    if iface.rtt_send {
        if let Some((send, recv)) = rtt_echo {
            ihu = ihu.with_timestamp_echo(send, recv);
        }
    }
    frame.body.push(Tlv::new(TlvType::Ihu, ihu.encode()));

    let update_cs = u16::try_from(iface.update_interval_ms / 10).unwrap_or(u16::MAX);

    // What to advertise: our Loc-RIB contributions (anything not
    // learned over Babel) plus the other interfaces' lessons. The
    // operator's export filter (BIRD `protocol babel { export filter
    // ...; }`) scopes the Loc-RIB half — a route the filter rejects
    // is held back from this announcement and the §3.7 seqno does not
    // bump for it. The babel_reachable set already passed the import
    // filter when it was learned on another interface, so re-running
    // the export filter on those would double-apply (the operator's
    // intent for "export filter" is "what routes from elsewhere in
    // the Loc-RIB should Babel advertise", matching BIRD semantics).
    let snapshot: Vec<Prefix> = router
        .rib_snapshot()
        .into_iter()
        .filter(|r| r.protocol != lr_core::rib::Protocol::Babel)
        .filter(|r| export_filter.is_none_or(|f| f.accepts(r)))
        .map(|r| r.key.prefix)
        .collect();
    let reachable = router.babel_reachable(iface.session);

    // Next hops per family (§4.6.8 precedes the Updates using it),
    // gated by what *this transport* can carry. The v6 transport carries
    // BOTH families — that is how BIRD and babeld listen (they never
    // join 224.0.0.111): IPv4 Updates ride it with an AE 1 NextHop TLV
    // when this interface has an IPv4 address (babeld's dual-stack
    // shape), or as AE 4 IPv4-via-IPv6 Updates over the v6 next hop
    // when `extended_next_hop` is on (RFC 9229 §2.4). The v4 transport
    // carries IPv4 destinations only (an IPv6 next hop is useless over
    // an IPv4-only link) and exists for IPv4-only peers.
    let on_v4_transport = transport_local.is_ipv4();
    let want_v4 = snapshot.iter().any(|p| p.addr.is_ipv4())
        || reachable.iter().any(|r| r.key.destination.addr.is_ipv4());
    let want_v6 = snapshot.iter().any(|p| p.addr.is_ipv6())
        || reachable.iter().any(|r| r.key.destination.addr.is_ipv6());
    // v4 routes are carried on the v6 transport either through an AE 1
    // NextHop TLV (dual-stack interface) or via AE 4 (extended next hop).
    let v4_on_v6 =
        iface.next_hop_v4.is_some() || (iface.extended_next_hop && iface.next_hop_v6.is_some());
    let (v4_ok, v6_ok) = if on_v4_transport {
        (want_v4 && iface.next_hop_v4.is_some(), false)
    } else {
        (want_v4 && v4_on_v6, want_v6 && iface.next_hop_v6.is_some())
    };
    // The AE a v4 destination uses on THIS transport: 1 (plain IPv4)
    // when we advertise a v4 next hop alongside, 4 (IPv4-via-IPv6,
    // RFC 9229) when only a v6 next hop carries it. Emitting an AE 1
    // Update with only an AE 2 NextHop before it makes BIRD abort the
    // whole datagram ("Update must have next hop") — one malformed TLV
    // poisons every Update behind it in the same packet.
    let v4_ae = if iface.next_hop_v4.is_some() { 1 } else { 4 };
    // What THIS transport can carry for *retractions* — a transport
    // capability (does it have a usable next hop for the family?), not
    // gated by `want_v4`/`want_v6`. Those flags track what we have to
    // ANNOUNCE right now; the moment the last route of a family
    // vanishes (link-down flush, origin retraction) they collapse to
    // false — exactly when the §3.5.5 retraction must go out. Gating
    // the retraction on them deferred it to a transport that never
    // carried it, leaving peers to hold the stale route until its hold
    // time lapsed (the outage window the retraction exists to cut).
    let (v4_retract_ok, v6_retract_ok) = if on_v4_transport {
        (iface.next_hop_v4.is_some(), false)
    } else {
        (v4_on_v6, iface.next_hop_v6.is_some())
    };
    // Detect the retracted claims up front so the Next Hop TLVs below
    // also cover the retraction families (§4.6.7/§4.6.8: a Next Hop or
    // Router-Id TLV precedes the Updates using it).
    let current: std::collections::BTreeMap<lr_babel::RouteKey, u16> =
        reachable.iter().map(|r| (r.key.clone(), r.seqno)).collect();
    let previous = std::mem::take(&mut iface.advertised);
    let mut new_advertised = current.clone();
    let mut retracted: Vec<(lr_babel::RouteKey, u16)> = Vec::new();
    for (k, seqno) in previous {
        if current.contains_key(&k) {
            continue; // still reachable — refreshed below
        }
        let v4 = k.destination.addr.is_ipv4();
        let carried = if v4 { v4_retract_ok } else { v6_retract_ok };
        if carried {
            retracted.push((k, seqno));
        } else {
            new_advertised.insert(k, seqno); // retry on the other transport
        }
    }
    iface.advertised = new_advertised;
    let any_v4_retract = retracted.iter().any(|(k, _)| k.destination.addr.is_ipv4());
    let any_v6_retract = retracted.iter().any(|(k, _)| !k.destination.addr.is_ipv4());
    // A v6 NextHop is required by v6 Updates and by AE 4 Updates
    // (IPv4-via-IPv6, RFC 9229 §2.4) — including when the only
    // destinations are v4 and `v6_ok` is false. This is the production
    // shape on a v6-only tunnel with `extended_next_hop`: `v4_ok` is
    // true, `v4_ae` is 4, and without this clause the frame carried an
    // AE 4 Update with no NextHop, which BIRD rejects ("Update must
    // have next hop") and every Update behind it is lost.
    let need_v6_nh = v6_ok
        || (v4_ok && v4_ae == 4)
        || (any_v6_retract && v6_retract_ok)
        // An AE 4 (IPv4-via-IPv6) retraction rides the v6 next hop.
        || (any_v4_retract && v4_retract_ok && v4_ae == 4);
    // A v4 NextHop is only useful to AE 1 Updates; when v4 rides the
    // v6 next hop (v4_ae == 4) emitting it would be dead weight.
    let need_v4_nh = (v4_ok && v4_ae == 1) || (any_v4_retract && v4_retract_ok && v4_ae == 1);
    if need_v6_nh {
        let nh = iface.next_hop_v6.expect("need_v6_nh implies a v6 next hop");
        frame.body.push(Tlv::new(
            TlvType::NextHop,
            NextHop {
                ae: 2,
                address: lr_ip(nh),
            }
            .encode(),
        ));
    }
    if need_v4_nh {
        if let Some(nh) = iface.next_hop_v4 {
            frame.body.push(Tlv::new(
                TlvType::NextHop,
                NextHop {
                    ae: 1,
                    address: lr_ip(nh),
                }
                .encode(),
            ));
        }
    }

    // Our own claim group (§4.6.7 Router-Id precedes the Updates using
    // it): originated prefixes under this interface's router-id and
    // announcement seqno.
    frame.body.push(Tlv::new(
        TlvType::RouterId,
        RouterIdTlv {
            id: iface.router_id,
        }
        .encode()
        .to_vec(),
    ));
    for prefix in &snapshot {
        let v4 = prefix.addr.is_ipv4();
        if !(if v4 { v4_ok } else { v6_ok }) {
            continue; // no usable next hop for this family
        }
        // The advertised metric of an originated (redistributed) route
        // is 0 — babeld's redistribute-filter default (`add_metric` 0)
        // and BIRD's `ea_babel_metric` default; the static protocol's
        // `metric` stays a kernel/RIB property, exactly the split BIRD
        // makes between the generic `metric` attribute and
        // `babel_metric`. The receiver adds the link cost itself from
        // the txcost our IHU announces (babeld
        // `route_metric + neighbour_cost`, BIRD `babel_compute_metric`);
        // folding our own rxcost in here double-counts the link on
        // every hop.
        let metric = 0u16;
        frame.body.push(Tlv::new(
            TlvType::Update,
            Update {
                ae: if v4 { v4_ae } else { 2 },
                flags: 0,
                prefix_len: prefix.prefix_len,
                omitted: 0,
                interval_cs: update_cs,
                seqno: iface.seqno,
                metric,
                prefix: prefix_octets(prefix),
                src_prefix_len: 0,
                src_prefix: Vec::new(),
            }
            .encode(),
        ));
    }

    // Foreign claim groups — RFC 8966 §3.7.5: a re-advertised Update
    // carries the *source's* router-id and seqno (never ours) and the
    // route's full local metric — which already includes the cost of
    // the link it was learned over (folded in at reception, babeld
    // `route_metric(route)`, BIRD `e->metric`) — unchanged, so the
    // receivers' feasibility conditions keep working, loops stay
    // impossible and the metric keeps accumulating the true path cost.
    // The receiver adds the cost of ITS link toward us; adding our own
    // interface cost here would double-count a hop the receiver never
    // traverses.
    let mut groups: std::collections::BTreeMap<[u8; 8], Vec<&lr_babel::BabelRoute>> =
        std::collections::BTreeMap::new();
    for r in &reachable {
        groups.entry(r.key.router_id).or_default().push(r);
    }
    for (router_id, routes) in groups {
        frame.body.push(Tlv::new(
            TlvType::RouterId,
            RouterIdTlv { id: router_id }.encode().to_vec(),
        ));
        for r in routes {
            let dest = &r.key.destination;
            let v4 = dest.addr.is_ipv4();
            if !(if v4 { v4_ok } else { v6_ok }) {
                continue;
            }
            let metric = r.metric.min(0xfffe) as u16;
            let (src_prefix_len, src_prefix) = match &r.key.source {
                Some(src) => {
                    let p = &src.prefix;
                    (p.prefix_len, prefix_octets(p))
                }
                None => (0, Vec::new()),
            };
            frame.body.push(Tlv::new(
                TlvType::Update,
                Update {
                    ae: if v4 { v4_ae } else { 2 },
                    flags: 0,
                    prefix_len: dest.prefix_len,
                    omitted: 0,
                    interval_cs: update_cs,
                    seqno: r.seqno,
                    metric,
                    prefix: prefix_octets(dest),
                    src_prefix_len,
                    src_prefix,
                }
                .encode(),
            ));
        }
    }

    // Retractions (RFC 8966 §3.5.5): a claim this interface previously
    // re-advertised that is no longer reachable — the origin retracted
    // it, or the session it was learned on went down — is announced as
    // withdrawn with an infinity-metric Update under the origin's
    // Router-Id, so the peers drop it immediately instead of timing it
    // out (babeld's `route_changed` → `send_update`). The retracted set
    // was detected before the header TLVs above (so the Next Hop TLVs
    // cover the retraction families); carrying is a transport-capability
    // decision, deliberately NOT gated by `want_v4`/`want_v6` — those
    // collapse to false the moment the family's last route vanishes,
    // which is precisely when the retraction must go out.
    let mut rgroups: std::collections::BTreeMap<[u8; 8], Vec<(lr_babel::RouteKey, u16)>> =
        std::collections::BTreeMap::new();
    for (k, seqno) in retracted {
        rgroups.entry(k.router_id).or_default().push((k, seqno));
    }
    for (router_id, claims) in rgroups {
        frame.body.push(Tlv::new(
            TlvType::RouterId,
            RouterIdTlv { id: router_id }.encode().to_vec(),
        ));
        for (k, seqno) in claims {
            let v4 = k.destination.addr.is_ipv4();
            let (src_prefix_len, src_prefix) = match &k.source {
                Some(src) => {
                    let p = &src.prefix;
                    (p.prefix_len, prefix_octets(p))
                }
                None => (0, Vec::new()),
            };
            frame.body.push(Tlv::new(
                TlvType::Update,
                Update {
                    ae: if v4 { v4_ae } else { 2 },
                    flags: 0,
                    prefix_len: k.destination.prefix_len,
                    omitted: 0,
                    interval_cs: update_cs,
                    seqno,
                    metric: 0xFFFF, // infinity — the retraction (§3.5.5)
                    prefix: prefix_octets(&k.destination),
                    src_prefix_len,
                    src_prefix,
                }
                .encode(),
            ));
        }
    }
    // RFC 8966 §4: a Babel datagram body MUST NOT exceed 1500 octets.
    // The Loc-RIB plus re-advertised routes can easily exceed a single
    // packet on a multi-NIC router whose peers flood hundreds of
    // Updates per cycle. `pack_frames` splits the announcement into
    // packet-sized frames, re-emitting Router-Id and NextHop TLVs at
    // the start of each trailing frame so the receiver applies every
    // Update with the right source and next hop. The Hello and IHU
    // stay in the first frame.
    //
    // RFC 8966 §4 allows a 1496-octet body, but the datagram must also
    // fit the path MTU. `BABEL_SAFE_BODY_LENGTH` keeps the total IPv6
    // packet at the 1280-octet minimum, so no first frame is
    // fragmented behind the Hello/IHU on a 1420-MTU tunnel. Encode each
    // packed frame into its own exactly-sized buffer so a single
    // oversized TLV (which should not exist — Babel TLV values are
    // capped at 255 octets) surfaces as an error instead of a silent
    // empty-payload send.
    let codec = lr_babel::BabelCodec::new();
    codec
        .pack_frames(&frame, BABEL_SAFE_BODY_LENGTH)
        .into_iter()
        .map(|f| codec.encode_vec_sized(&f))
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_default()
}

/// The in-band octets of a prefix: `ceil(plen/8)` bytes, big-endian
/// (RFC 8966 §4.5.2 — the omitted-octet compression is not used).
fn prefix_octets(prefix: &Prefix) -> Vec<u8> {
    let used = (prefix.prefix_len as usize).div_ceil(8);
    match prefix.addr {
        IpAddr::V4(o) => o[..used].to_vec(),
        IpAddr::V6(o) => o[..used].to_vec(),
    }
}

/// Build one authenticated unicast control datagram (Challenge Request or
/// Challenge Reply) to `peer` — RFC 8967 §4.3.1.1/§4.3.1.2 require these to
/// be sent promptly to the peer's unicast address, MAC-protected like any
/// other packet. The pseudo-header source is the local (bound) address.
fn build_challenge_packet(
    iface: &mut lr_babel::BabelAuthInterface,
    action: &lr_babel::BabelAuthAction,
    local: std::net::IpAddr,
    peer: std::net::IpAddr,
    port: u16,
) -> Option<Vec<u8>> {
    let mut frame = lr_babel::BabelFrame::empty();
    match action {
        lr_babel::BabelAuthAction::SendChallengeRequest(n) => {
            frame.body.push(lr_babel::challenge_request_tlv(n));
        }
        lr_babel::BabelAuthAction::SendChallengeReply(n) => {
            frame.body.push(lr_babel::challenge_reply_tlv(n));
        }
    }
    let raw = lr_babel::BabelCodec::new().encode_vec(&frame).ok()?;
    let ph = lr_babel::BabelPseudoHeader {
        source: lr_ip(local),
        source_port: port,
        destination: lr_ip(peer),
        destination_port: port,
    };
    iface.authenticate_packet(&raw, ph).ok()
}

/// Spawn the BMP sender thread: connects to `target` (host:port) and
/// forwards every BMP message the router emits. Reconnects with
/// backoff; messages produced while disconnected are dropped (BMP is
/// best-effort monitoring).
fn spawn_bmp_sender(target: &str, router: &Arc<RwLock<DefaultRouter>>) -> Result<(), String> {
    use std::sync::mpsc;
    let addr = resolve(target).ok_or_else(|| format!("invalid address: {target}"))?;
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    {
        let mut r = router.write().unwrap();
        r.set_bmp_sink(move |bytes| {
            // Channel send is non-blocking enough for the router lock;
            // unbounded queueing under a stuck collector is bounded by
            // dropping when the receiver is gone.
            let _ = tx.send(bytes.to_vec());
        });
    }
    thread::Builder::new()
        .name("lr-bmp-sender".into())
        .spawn(move || {
            let mut backoff_ms = 500u64;
            loop {
                match std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                    Ok(mut stream) => {
                        log_info!(Component::Bmp, "bmp station {} connected", addr);
                        backoff_ms = 500; // a good connect resets the timer
                        let mut station_alive = true;
                        while let Ok(bytes) = rx.recv() {
                            use std::io::Write;
                            if stream.write_all(&bytes).is_err() {
                                station_alive = false;
                                break;
                            }
                        }
                        if !station_alive {
                            continue; // station dropped — reconnect
                        }
                        // recv() only fails when the sink is dropped,
                        // i.e. the router is gone: exit.
                        return;
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(backoff_ms));
                        backoff_ms = (backoff_ms * 2).min(10_000);
                    }
                }
            }
        })
        .map_err(|e| format!("spawn bmp sender: {e}"))?;
    Ok(())
}

/// Write the Loc-RIB as an RFC 6396 TABLE_DUMP_V2 dump (one peer index
/// table + one RIB record per prefix). Peers come from the session
/// summaries (BGP-learned routes reference their session's peer); local,
/// OSPF and Babel routes reference the synthetic local peer 0, exactly
/// how BIRD's `protocol mrt` represents non-BGP sources. Returns the
/// number of RIB records written.
/// Available wherever the runtime API runs (Unix sockets on Unix,
/// named pipes on Windows) — the MRT dump is a pure filesystem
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
    let mut session_peer: std::collections::BTreeMap<u64, u16> = std::collections::BTreeMap::new();
    for s in summaries {
        if s.kind != "bgp" {
            continue;
        }
        if !routes
            .iter()
            .any(|r| r.origin.peer == s.handle.0 && r.protocol == Protocol::Bgp)
        {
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

/// Convert an `lr_core` address into its `std::net` counterpart
/// (for sockets and transport modules).
fn to_std_ip(ip: IpAddr) -> std::net::IpAddr {
    match ip {
        IpAddr::V4(o) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(o)),
        IpAddr::V6(o) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(o)),
    }
}

/// Bind a TCP listener with `SO_REUSEADDR` set (socket2, pre-bind).
///
/// Daemons restart frequently (test suites, SIGHUP-driven
/// supervisors, crash loops) and rebind the same port while the old
/// daemon's connections linger in TIME_WAIT. Linux tolerates that
/// only with the flag set; macOS rejects the rebind outright without
/// it ("Address already in use", os error 48). The Babel and LDP
/// sockets already set the flag for exactly this reason — the BGP
/// and BMP TCP listeners get the same treatment.
pub(crate) fn bind_tcp_reuse(addr: std::net::SocketAddr) -> std::io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.bind(&addr.into())?;
    sock.listen(128)?;
    Ok(sock.into())
}

fn resolve(addr: &str) -> Option<std::net::SocketAddr> {
    // `to_socket_addrs` accepts both `host:port` and `[v6]:port`,
    // including a *numeric* scope id (`[fe80::1%3]:179`). Try the
    // verbatim form first; a *named* zone (`[fe80::1%eth0]:179`,
    // `fe80::1%eth0`) needs the scope resolved by hand below.
    if let Ok(mut it) = addr.to_socket_addrs() {
        if let Some(a) = it.next() {
            return Some(a);
        }
    }
    if let Some(a) = resolve_scoped_ipv6(addr) {
        return Some(a);
    }
    if !addr.starts_with('[') && addr.contains("::") {
        let bracketed = format!("[{}]", addr);
        if let Some(port) = bracketed.rfind(']') {
            let host = &bracketed[1..port];
            // Default to BGP port 179 when no port was specified.
            let port_str = if bracketed[port..].starts_with("]:") {
                &bracketed[port + 2..]
            } else {
                "179"
            };
            if let Ok(port) = port_str.parse::<u16>() {
                use std::net::Ipv6Addr;
                if let Ok(v6) = host.parse::<Ipv6Addr>() {
                    return Some(std::net::SocketAddr::new(v6.into(), port));
                }
            }
        }
    }
    None
}

/// Parse an IPv6 literal that carries a `%zone` suffix — the spelling
/// the standard library's resolvers reject (`Ipv6Addr::from_str`
/// refuses any zone, and `to_socket_addrs` only understands a numeric
/// one). The zone becomes the socket's scope id (RFC 4007 §2):
/// a numeric zone is the interface index itself, an interface name
/// resolves through `if_nametoindex`. Accepted shapes: `[v6%zone]:port`,
/// `[v6%zone]`, and a bare `v6%zone` — the port defaults to 179 like
/// the bracketless fallback above. Returns `None` for every input
/// without a zone (the caller's other paths handle those) and for a
/// zone that names no interface.
fn resolve_scoped_ipv6(addr: &str) -> Option<std::net::SocketAddr> {
    use std::net::{Ipv6Addr, SocketAddrV6};
    let (host, port) = if let Some(rest) = addr.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let tail = &rest[close + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if tail.is_empty() {
            179
        } else {
            return None;
        };
        (host, port)
    } else {
        // A bare IPv6 literal cannot carry an unambiguous `:port`
        // suffix (every hextet separator is a colon); the whole
        // string is the address, the port is the BGP default.
        (addr, 179)
    };
    let (ip_part, zone) = host.split_once('%')?;
    let ip: Ipv6Addr = ip_part.parse().ok()?;
    // A numeric zone is the scope id itself (the `ipv6_scopeid_pton`
    // spelling); anything else is an interface name.
    let scope = match zone.parse::<u32>() {
        Ok(id) => id,
        Err(_) => lr_osroute::ospf_transport::ipv6_ifindex_of(zone)?,
    };
    Some(std::net::SocketAddr::V6(SocketAddrV6::new(
        ip, port, 0, scope,
    )))
}

#[cfg(test)]
mod resolve_tests {
    use super::*;

    /// The `%zone` suffix — an interface name — resolves to the
    /// interface's scope id in every spelling the connector accepts.
    /// The expected scope comes from the same `if_nametoindex` helper
    /// the daemon's transport layer uses, so the test pins the wiring
    /// (zone spelling → scope id), not the platform's index numbers.
    #[test]
    fn interface_name_zone_resolves_to_the_scope_id() {
        let Some(entry) = lr_osroute::ospf_transport::list_interfaces()
            .ok()
            .and_then(|ifs| ifs.into_iter().next())
        else {
            // No enumerable interface (an exotic sandbox): the
            // unknown-zone test below still covers the None path.
            return;
        };
        let Some(scope) = lr_osroute::ospf_transport::ipv6_ifindex_of(&entry.name) else {
            return;
        };

        let bracketed =
            resolve(&format!("[fe80::1%{}]:179", entry.name)).expect("bracketed zone resolves");
        match bracketed {
            std::net::SocketAddr::V6(v6) => {
                assert_eq!(v6.scope_id(), scope);
                assert_eq!(v6.port(), 179);
            }
            other => panic!("expected a V6 socket address, got {other:?}"),
        }

        let bare = resolve(&format!("fe80::1%{}", entry.name)).expect("bare zone resolves");
        match bare {
            std::net::SocketAddr::V6(v6) => {
                assert_eq!(v6.scope_id(), scope);
                assert_eq!(v6.port(), 179, "the bare form defaults to the BGP port");
            }
            other => panic!("expected a V6 socket address, got {other:?}"),
        }
    }

    /// A zone that names no interface cannot be scoped; the resolver
    /// reports the failure instead of guessing scope 0.
    #[test]
    fn unknown_zone_name_fails_to_resolve() {
        assert!(resolve("[fe80::1%lr-no-such-interface]:179").is_none());
        assert!(resolve("fe80::1%lr-no-such-interface").is_none());
    }

    /// A numeric zone keeps its `to_socket_addrs` meaning: the number
    /// is the scope id itself.
    #[test]
    fn numeric_zone_still_resolves() {
        let a = resolve("[fe80::1%3]:179").expect("numeric zone resolves");
        match a {
            std::net::SocketAddr::V6(v6) => assert_eq!(v6.scope_id(), 3),
            other => panic!("expected a V6 socket address, got {other:?}"),
        }
    }
}

/// Extract the IP component of a `host:port` or `[v6]:port` string.
/// Returns `None` when the address cannot be parsed — the caller treats
/// this as "no derivable local address" and falls back to other sources.
///
/// A bare IPv6 literal must be parsed whole *before* the `host:port`
/// split: every hextet separator is a colon, so splitting on the last
/// one would leave `fe80:` for `fe80::1` and silently return `None`.
/// That made a peer with `address = "fe80::1"` invisible to
/// [`match_inbound_peer`]. An optional `%zone` suffix is stripped
/// because `IpAddr` has no scope-id field: the kernel reports the zone
/// in the `SocketAddrV6` scope id on `accept()`, not in the address.
fn transport_ip(addr: &str) -> Option<IpAddr> {
    // Bracketed IPv6 form: `[v6]:port`, `[v6]`, optionally `%zone`.
    if addr.starts_with('[') {
        let end = addr.find(']')?;
        return parse_ip_literal(&addr[1..end]);
    }
    // A bare literal (IPv4, or IPv6 with an optional `%zone`) has no
    // port. This must come before the `host:port` split because an
    // IPv6 literal's last colon belongs to the address.
    if let Some(ip) = parse_ip_literal(addr) {
        return Some(ip);
    }
    // Plain `host:port` — last colon separates port (IPv4 or hostname).
    if let Some((host, _port)) = addr.rsplit_once(':') {
        return parse_ip_literal(host);
    }
    None
}

/// Parse an IP literal, ignoring an optional `%zone` suffix. The
/// result is canonical: an IPv4-mapped IPv6 spelling yields the plain
/// IPv4 address, so every configured address this helper feeds into
/// comparisons is one spelling per address.
fn parse_ip_literal(s: &str) -> Option<IpAddr> {
    let host = s.split_once('%').map_or(s, |(host, _zone)| host);
    IpAddr::from_str(host).ok().map(|ip| ip.canonical())
}

/// Parse a labelled-network entry of the form `"<prefix> <labels>"` where
/// `labels` is a comma-separated list of 20-bit values. Used by both
/// `--labeled-network` and the `labeled_networks` TOML key.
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
/// family. IPv4 prefixes → IPv4 unicast (the historical default); IPv6
/// prefixes → IPv6 unicast (requires `--mp-family ipv6-unicast` on the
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
/// preserve — an UPDATE without the attribute is discarded by the
/// peer (RFC 4271 §6.3).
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
    /// The daemon's router-event bus (issue #101 — the event-bus
    /// wiring). The ticker publishes every event it drains from
    /// `poll_events`; subscribers (the kernel-mirror thread, a
    /// metrics scraper's bus counters) consume without taking the
    /// `Arc<RwLock<DefaultRouter>>` read. Clone-cheap (an `Arc`
    /// inside).
    event_bus: lr_router::event_bus::EventBus,
    /// The kernel-mirror thread [`spawn_ticker`] spawned — the bus
    /// subscriber that owns the Loc-RIB → kernel FIB path. `None`
    /// until a ticker exists (the BMP collector mode runs without
    /// one) and never re-set (one mirror per daemon). The exit path
    /// closes the bus and joins the mirror through
    /// [`Runtime::shutdown_event_bus`].
    kernel_mirror: std::sync::OnceLock<Arc<KernelMirrorThread>>,
    /// Re-apply the configuration file (SIGHUP / API `reload`).
    reload: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Serializes reload executions (issue #101). Both reload paths —
    /// SIGHUP on the main loop and the runtime API's `reload` command
    /// on a per-connection thread — call the same [`Self::reload`]
    /// closure, and a reload plans against a snapshot of the live
    /// state (the peer registry) before applying that plan to the
    /// live state itself: two overlapping reloads would apply one
    /// reload's plan to a registry the other had already reordered.
    /// [`Self::run_reload`] holds this gate for the whole execution.
    reload_gate: Arc<Mutex<()>>,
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
    /// Live ROA store (issue #52 follow-up — `lrctl roa list` /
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
    /// hooks are built, before the supervisor spawns metrics — a
    /// single write at start-up, a single read per scrape.
    filter_metrics: Mutex<Option<Arc<metrics::FilterMetricsRegistry>>>,
    /// Session handle → configured peer label, the `peer` label of
    /// `lr_bgp_updates_total`. Filled once by the BGP engine
    /// (standalone or embedded) after its sessions exist; other
    /// engines leave it empty (they emit no BGP series).
    session_labels: Arc<Mutex<HashMap<u64, String>>>,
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
    /// whole reload (nothing is applied — atomic replacement). The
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
/// reloads the configuration file. Safe to call from any thread —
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
    /// The live speaker identity — see the field doc. Read per
    /// connection by the API, per scrape by metrics.
    pub(crate) fn speaker_identity(&self) -> (u32, String) {
        self.speaker_identity.read().unwrap().clone()
    }

    /// Run one reload through [`Self::reload`], serialized against
    /// every concurrent reload by [`Self::reload_gate`]. A poisoned
    /// gate — a reload that panicked midway — still admits the next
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
    /// router-touching action — after its final publish and after
    /// joining its ticker — so the shutdown withdrawals reach the
    /// kernel before the process exits. Idempotent.
    pub(crate) fn shutdown_event_bus(&self) {
        match self.kernel_mirror.get() {
            Some(mirror) => mirror.close_and_join(),
            None => self.event_bus.close(),
        }
    }
}

/// Consume and act on pending signals unconditionally — the
/// multi-protocol supervisor's dispatch (engines go through the
/// [`dispatch_signals`] guard above).
fn dispatch_pending_signals(rt: &Runtime) {
    while let Some(sig) = signal::take_pending() {
        match sig {
            signal::SIGTERM | signal::SIGINT => {
                log_info!(Component::Daemon, "signal {} received — shutting down", sig);
                rt.running.store(false, Ordering::Relaxed);
            }
            signal::SIGHUP => {
                log_info!(
                    Component::Daemon,
                    "SIGHUP received — reloading configuration"
                );
                for line in rt.run_reload() {
                    log_info!(Component::Daemon, "{}", line);
                }
            }
            _ => {}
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
/// A failed drop is fatal — never continue as root by accident.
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
        // The shared Loc-RIB handle (issue #101 — the multi-threaded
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
        session_labels: Arc::clone(&rt.session_labels),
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
/// or the safety net sees it — fail-closed at the front, exactly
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
        // startup — the cost is irrelevant.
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
/// failure is fatal — the operator asked for a metrics endpoint;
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
            let labels = Arc::clone(&rt.session_labels);
            move |h| {
                labels
                    .lock()
                    .unwrap()
                    .get(&h)
                    .cloned()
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

/// A stable-ish digest of the policy-carrying config sections — the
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

#[allow(clippy::too_many_arguments)]
fn reload_config(
    path: Option<&str>,
    dialect: Option<&str>,
    router: &Arc<RwLock<DefaultRouter>>,
    network_state: &Arc<Mutex<NetworkReloadState>>,
    roa_store: Option<&Arc<lr_bgp::RoaStore>>,
    rpki: Option<&daemon_rpki::RpkiHandle>,
    // Advanced ROA loading: the registry holds the
    // inline `[[roa]]` tables and the per-source entry sets. The
    // reload path re-applies the inline layer via the registry
    // (NOT `roa_store.replace_static` directly — that would
    // clobber the loader threads' contributions) and re-points /
    // shuts down loader threads based on the fresh `[[bgp.roa_source]]`
    // list. `None` for the Babel daemon and the BMP collector.
    roa_layer_registry: Option<&Arc<Mutex<daemon_roa_loader::RoaLayerRegistry>>>,
    roa_loader_handles: &[daemon_roa_loader::RoaLoaderHandle],
    // `Some` for the standalone BGP daemon: the reload re-syncs the
    // live damping toggle to the freshly-reloaded `[damping]` block
    // (on↔off transitions, decay-interval re-spawn). `None` for the
    // standalone Babel daemon (damping is a BGP-only construct — no
    // hook is installed) and for the multi-protocol supervisor (the
    // BGP engine owns its own `DampingController` but does not
    // surface it to the supervisor's reload closure; toggling
    // damping on a multi-protocol daemon is a per-engine reload
    // tracked as future work).
    damping_state: Option<&Arc<Mutex<Option<DampingController>>>>,
    // `Some` when the daemon installed a `PeerHealthTable` at startup
    // (i.e. `[bgp.peer_health]` rollout != `off`). The reload re-syncs
    // the live rollout mode to the freshly-reloaded `[bgp.peer_health]`
    // block via `PeerHealthTable::set_rollout_mode` — session state
    // (baselines, counters, tiers) is preserved across the transition
    //. `None` for the Babel
    // daemon and the multi-protocol supervisor (peer-health is a
    // BGP-only construct owned by the BGP engine).
    peer_health_table: Option<&Arc<Mutex<lr_peer_health::PeerHealthTable>>>,
    // Engine-level reload closures (issue #101): each receives the
    // freshly loaded, finalized configuration, validates it against
    // its live state and applies it (the BGP engine's peer-set
    // reload: peer add/remove/replace, policy swap, BFD membership,
    // listener replacement). An `Err` from any engine aborts the
    // whole reload before the daemon-level sections run — atomic
    // replacement. Empty for daemon modes without an engine reload
    // (Babel, BMP, OSPF, LDP binds reload through their own paths).
    engine_reloads: &[EngineReloadFn],
) -> Vec<String> {
    let Some(path) = path else {
        return vec!["reload: no config file in use; nothing to reload".into()];
    };
    // The base carries the field defaults that differ from
    // `Default::default()` (hold time 90, BFD timers 100/100/3, …) —
    // the same base the startup path uses, so a file that leaves a
    // key unset reloads to the startup semantics rather than zeros.
    let mut fresh = DaemonConfig::with_defaults();
    // The reload goes through the same dialect path as startup: a
    // config loaded from a BIRD/FRR file re-parses as BIRD/FRR, so a
    // compat-mode daemon does not break on SIGHUP. The name here is
    // the effective dialect `load_config_file` stamped at startup, so
    // resolve it through `Dialect::from_flag` — the same parser the
    // `--config-dialect` flag uses. (A hand-rolled match stood here
    // and was exactly how the match drifted from the frontend work:
    // the native `.lr` dialect landed in Phase 2 but reload kept
    // reporting "unknown config dialect 'lr'".) `load_config_file` is
    // the shared entry point — startup, reload
    // and `config check` cannot drift apart. No stamped dialect (an
    // empty file) keeps the historical TOML-subset fallback shape.
    let forced = match dialect {
        Some(name) => match crate::compat::Dialect::from_flag(name) {
            Ok(d) => Some(d),
            Err(e) => {
                return vec![format!("reload: {e} (keeping current config)")];
            }
        },
        None => Some(crate::compat::Dialect::Toml),
    };
    if let Err(e) = daemon_config::load_config_file(path, forced, &mut fresh) {
        return vec![format!("reload: {} (keeping current config)", e)];
    }
    // Finalize exactly like startup: the reload path
    // consumes the RPKI section, whose intervals and cache address are
    // only validated in `finalize` — without this, a SIGHUP'd config
    // with `retry_interval = 0` would reach the RTR thread and turn
    // its backoff into a busy reconnect loop. A validation failure
    // keeps the current configuration running (never half-apply).
    if let Err(e) = fresh.finalize() {
        return vec![format!("reload: {} (keeping current config)", e)];
    }
    // Engine-level reloads run first and validate-before-apply: an
    // engine that cannot honour the fresh configuration aborts the
    // whole reload (nothing below runs — the daemon-level sections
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
    // TOML deprecation window: the reload reports
    // the notice through the same channel as its parse warnings, so a
    // daemon kept running on the deprecated dialect keeps showing the
    // window on every SIGHUP / API reload.
    if let Some(notice) = daemon_config::deprecation_notice(fresh.config_dialect.as_deref()) {
        lines.push(format!("reload: config deprecation: {notice}"));
    }

    // SIGHUP-driven log rotation (issue #92 defects.txt
    // daemon_logger.rs:L272 future-work item): re-finalise the fresh
    // `[logging]` block and re-open the file destination so the
    // standard `logrotate` postrotate contract holds — the daemon
    // drops the old fd and re-opens the path so the next record lands
    // in the new file.
    //
    // Two cases:
    // 1. The fresh config *has* a `[logging] file` set (or a
    //    `--log-file` flag was carried into the config block). Re-call
    //    `init_logger` with the full fresh `LogConfig` so the path can
    //    change too (an operator who edits the file path on SIGHUP
    //    sees the new path take effect).
    // 2. The fresh config has *no* `[logging] file` (the operator
    //    passed `--log-file` on the command line at startup, and the
    //    config file does not re-set it). The fresh `LogConfig.file`
    //    is `None`, which `init_logger` would treat as "stop logging
    //    to a file" — closing the destination the operator just
    //    rotated. Instead, fall back to `reopen_log_file`, which
    //    re-opens the path the *live* `LOG_CONFIG` carries (the
    //    startup `--log-file` path) without touching the rest of
    //    the configuration. This is the operator's expected
    //    behaviour: `logrotate`'s postrotate SIGHUP re-opens the
    //    file the daemon was started with.
    //
    // A failure to open the new file does NOT abort the reload: the
    // rest of the configuration is already valid (passed
    // `fresh.finalize()`), and the operator's investigation path is
    // the `reload: log destination ...` line in the old log stream /
    // stderr. The pre-existing file destination (if any) stays open,
    // so the daemon keeps logging to the old fd.
    match fresh.logging.finalise() {
        Ok(log_cfg) if log_cfg.file.is_some() => {
            if let Err(e) = daemon_logger::init_logger(log_cfg) {
                lines.push(format!(
                    "reload: log destination rejected ({e}) — keeping current file"
                ));
            } else {
                lines.push("reload: log destination re-opened (SIGHUP)".to_string());
            }
        }
        Ok(_) => {
            // Fresh config has no `file` set; the operator's startup
            // `--log-file` is what we should re-open.
            match daemon_logger::reopen_log_file() {
                Ok(()) => lines.push("reload: log destination re-opened (SIGHUP)".to_string()),
                Err(e) => lines.push(format!(
                    "reload: log destination reopen failed ({e}) — keeping current file"
                )),
            }
        }
        Err(e) => {
            lines.push(format!(
                "reload: log destination rejected ({e}) — keeping current file"
            ));
        }
    }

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
    // route-map binding or route-map content changed — the previous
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
                                "reload: originating {} (route-map {} not found — originate unchanged)",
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
    // Static ROA re-application:
    // the fresh config's `[[roa]]` tables replace the registry's
    // inline layer (NOT `roa_store.replace_static` directly — that
    // would clobber the loader threads' contributions). The
    // registry recomputes the union (inline + every loader
    // source) and swaps the merged table into the live store
    // atomically. The RTR cache layer is untouched (the cache
    // does not stop talking because the operator edited a local
    // table). The validation hooks see the new table on their
    // next evaluation — no recompilation, no route churn.
    if let Some(store) = roa_store {
        match daemon_policy::build_roa_table(&fresh) {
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
                if new_count > 0 || applied_count != store.len() {
                    lines.push(format!(
                        "reload: roa table: {new_count} inline entries (merged total: {applied_count})"
                    ));
                }
            }
            Err(e) => lines.push(format!(
                "reload: roa table rejected ({e}) — keeping current entries"
            )),
        }
    }
    // Advanced ROA loader re-pointing: diff the fresh
    // `[[bgp.roa_source]]` list against the live loader threads.
    // * A source present in both (matched by path / URL) is
    //   re-pointed: any change in `format`, `interval` or
    //   `user_agent` is forwarded to the thread via `Repoint`.
    // * A source removed from the config is shut down (the
    //   thread tears down, its contribution is dropped from the
    //   registry).
    // * A new source is logged as future work — the daemon must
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
                    // Same source — re-point with the fresh spec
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
                    "reload: roa-source '{name}' added — restart the daemon to spawn its loader thread"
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
                "reload: roa-source '{name}' added — restart the daemon to spawn its loader thread"
            ));
        }
    }
    // RTR cache re-pointing: an address change drops
    // the transport, resets the session memory (the old cache's
    // serial is meaningless) and withdraws the old cache's records;
    // a same-address reload forces a fresh incremental query with the
    // reloaded intervals. Removing the cache entirely tears the live
    // RTR thread down: the transport closes, the RTR-sourced ROAs
    // are withdrawn from the store, and the thread exits — restart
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
                // reload was not honoured — the import hook then
                // kept validating against the withdrawn-but-still-
                // resident ROAs until the daemon restarted. The
                // thread exits after this; a subsequent reload that
                // re-adds `[bgp.rpki] cache` would find the channel
                // disconnected and report "client thread is gone"
                // (the operator restarts the daemon to re-enable
                // RPKI from a fresh config).
                lines.push(handle.shutdown());
                lines.push(
                    "reload: rpki cache removed — RTR thread stopped, \
                     RTR-sourced ROAs withdrawn"
                        .to_string(),
                );
            }
        }
    }
    // Static routes re-application (BIRD `protocol static` reload, FRR
    // `ip route` re-application). The fresh config's `[[static.route]]`
    // tables are diffed against the router's currently-installed static
    // routes: added routes are installed, removed routes are withdrawn,
    // identical routes are left alone. Per-route identity is the
    // (prefix, family) key — a next-hop or metric change replaces the
    // entry wholesale.
    {
        let mut r = router.write().unwrap();
        let mut installed: Vec<lr_core::rib::RouteKey> =
            r.static_routes().keys().cloned().collect();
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
    }
    // RFC 2439 damping toggle: the daemon
    // installs the `DampingImportHook` at startup when `[damping]
    // enabled = true`; the hook carries a shared `enabled` flag the
    // SIGHUP path can flip in-place. This block re-syncs the live
    // toggle to the freshly-reloaded `[damping]` block:
    //
    // * **off → on**: install a new hook on the router's import
    //   chain (the startup path did not install one), create a fresh
    //   FoM table and spawn a decay ticker. The FoM starts from
    //   zero — no history survives a disable→enable cycle that
    //   crosses a daemon start.
    // * **on → off**: flip the shared `enabled` flag to `false` so
    //   the installed hook pass-throughs on every import, signal
    //   the decay ticker to stop at its next iteration and drop
    //   the controller (so the next reload sees `None`).
    // * **on → on** (config change): the table re-points to the
    //   fresh tuning through `DampingTable::update_config` — the
    //   figure-of-merit history is preserved (a re-tune, not a
    //   reset) and every future computation reads the fresh
    //   parameters — and a fresh decay ticker is spawned with the
    //   reloaded `decay_interval_s` so a tuned interval takes effect
    //   immediately.
    // * **off → off**: no-op.
    //
    // The lock window is the field-swap on `damping_state`; the
    // router's I/O paths never take this mutex (they touch the hook
    // directly through `hooks.run_import`).
    //
    // Skipped entirely when `damping_state` is `None` (the Babel
    // daemon and the multi-protocol supervisor pass `None` because
    // they do not own the BGP engine's `DampingController`).
    if let Some(damping_state) = damping_state {
        let mut state = damping_state.lock().unwrap();
        let was_enabled = state.is_some();
        let is_enabled = fresh.damping.enabled;
        match (was_enabled, is_enabled) {
            (false, true) => {
                // Off → on: install hook + spawn decay thread. An
                // invalid fresh config aborts the arm and keeps
                // damping off rather than starting a table that
                // would misbehave — the rest of the reload (the
                // peer-health re-sync below, the caller's receipt)
                // still runs: a bad `[damping]` block must not
                // half-apply the reload.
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
                // On → off: pass-through the hook + stop the decay
                // thread. The hook stays on the import chain so a
                // later re-enable does not need to push a new one
                // (the off→on arm above handles the case where it was
                // never installed; this arm handles the more common
                // disable→enable cycle that keeps the hook in
                // place). Routes held while their prefixes were
                // suppressed are re-imported first — with the hook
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
                            "reload: damping disabled — re-imported {n} held route(s)"
                        ));
                    }
                    controller.decay_stop.store(true, Ordering::Relaxed);
                }
                lines.push(
                    "reload: damping disabled (hook pass-through, decay thread stopping)".into(),
                );
            }
            (true, true) => {
                // On → on: the live table re-points to the fresh
                // tuning (`update_config` keeps the figure-of-merit
                // history — the reload is a re-tune, not a reset) and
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
    }

    // Peer-health rollout-mode reload: when the
    // daemon installed a `PeerHealthTable` at startup, a SIGHUP that
    // changes `[bgp.peer_health] rollout` flips the live mode via
    // `set_rollout_mode` — session state (baselines, counters, tiers,
    // stale sets) is preserved across the transition. Window lengths,
    // budgets, and other tuning parameters are NOT changed here
    // (issue #99: "online parameters should remain stable during
    // comparison windows"); a restart is required to re-tune.
    //
    // If the table was NOT installed at startup (rollout was `off`
    // when the daemon started) and the fresh config enables it, the
    // reload reports that a restart is required — installing the
    // import hook, selection hook, and lookup on the live router
    // mid-run is not supported (the hook chain is append-only and
    // the lookup is set once at startup).
    if let Some(table) = peer_health_table {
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
    } else if fresh.peer_health.is_enabled() {
        lines.push(
            "reload: peer-health enabled in config but not running (restart required to install the hook)".into(),
        );
    }

    if lines.is_empty() {
        lines.push("reload: no network changes".into());
    }
    // The per-daemon reload-surface note lives with the CALLER (each
    // daemon appends its own honest summary — the same function serves
    // the BGP daemon, the Babel daemon and the multi-protocol
    // supervisor, and their reload surfaces differ). The daemon-level
    // sections above report their own diffs; what the caller adds is
    // the engine-level posture.
    lines
}

fn log_event(ev: &RouterEvent) {
    match ev {
        RouterEvent::PeerStateChange { session, state } => {
            log_info!(Component::Bgp, "session #{} → {}", session.0, state);
        }
        RouterEvent::RouteInstalled(r) => {
            log_info!(
                Component::Rib,
                "route installed {} via {}",
                r.key.prefix,
                r.next_hop
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "(none)".into())
            );
        }
        RouterEvent::RouteWithdrawn(k) => {
            log_info!(Component::Rib, "route withdrawn {}", k.prefix);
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
