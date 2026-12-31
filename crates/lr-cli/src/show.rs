//! `show <subsystem>` command family - the BIRD-style operational
//! visibility surface.
//!
//! The runtime API's legacy commands (`status`, `sessions`, `routes`)
//! stay where they are; this module adds a parallel `show ...` family
//! that mirrors the BIRD console's `show status` / `show protocols` /
//! `show route count` shape, so an operator's BIRD muscle memory
//! transfers.
//!
//! The dispatch is shared by the Unix and Windows `serve_connection`
//! implementations (both construct a [`ShowCtx`] from their own
//! `ConnDeps` and call [`dispatch`]). The renderer is platform-
//! independent: it walks the router under the same `RwLock` the
//! legacy commands hold, for the same short scope.
//!
//! # Wire shape
//!
//! ```text
//! show status               daemon summary (extended: per-protocol
//!                           session counts, route counts, memory)
//! show sessions             one line per neighbour - a bidirectional
//!                           peer's two directions merge into the row of
//!                           the live one (RFC 4271 section 6.8), carrying the
//!                           `name=` / `direction=` fields plus the
//!                           `transitions=` / `uptime-ms=` /
//!                           `last-error=` fields
//! show sessions directions  one line per session direction (the
//!                           challenger slot is visible again)
//! show sessions [directions] detail   multi-line per-session block
//!                           (BIRD style)
//! show session <name>       deep dive - the configured peer name or
//!                           the numeric session handle
//! show routes count         Loc-RIB grouped by protocol
//! show memory               process RSS / virtual size
//! ```
//!
//! Each handler renders its full body into a `String` and returns it
//! (the caller adds a trailing newline if the body does not end with
//! one). An unknown `show <sub>` returns `None` so the caller can fall
//! back to the unknown-command reply.

use crate::usage::usage_line;
use std::fmt::Write as _;
use std::sync::{Arc, RwLock};

use lr_core::addr::{IpAddr, Prefix};
use lr_core::rib::{Protocol, Route};
use lr_ospf::lsa::{Lsa, LsaTypeV2};
use lr_ospf::spf::{self, V3VertexId, VertexId};
use lr_router::{
    BabelNeighborInfo, BabelRouteInfo, DefaultRouter, OspfNeighborInfo, SessionSummary,
};

use crate::api::DaemonInfo;
use crate::proto_views::{BabelViews, OspfHeardView, OspfIfaceView, OspfViews};

/// Which side of a bidirectional peer pair one session belongs to.
///
/// A peer that both dials out and accepts inbound connections carries
/// two router sessions while RFC 4271 section 6.8 resolves the collision:
/// the outbound one the connector owns, and the challenger slot the
/// accept loop binds an accepted transport to. The default session
/// views merge the two into one neighbour row; the `directions`
/// variant splits them apart again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SessionDirection {
    /// The session that dials out.
    Outbound,
    /// The RFC 4271 section 6.8 challenger slot an accepted connection binds
    /// to, or the single session of an inbound-only peer.
    Inbound,
}

impl SessionDirection {
    /// The `direction=` wire value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Outbound => "out",
            Self::Inbound => "in",
        }
    }
}

/// Operational identity of one router session: the configured peer
/// name plus the session's direction within its pair. The name is
/// the operator's stable handle on the neighbour - it survives
/// reconnects and reloads (the numeric session handle does not) and
/// doubles as the BIRD `show protocols <name>` selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionIdent {
    /// The configured peer name - explicit `name`, else `remote`,
    /// else the expected inbound `address` (`PeerSpec::label`).
    pub name: String,
    /// Which side of the pair this session is.
    pub direction: SessionDirection,
    /// Handle of the pair's outbound session - the merge key for the
    /// neighbour views. Equal to the session's own handle for
    /// outbound sessions and single-direction peers.
    pub pair: u64,
}

impl SessionIdent {
    /// The metrics `peer=` label: the configured name, with a
    /// bidirectional peer's challenger slot disambiguated - the exact
    /// string the metrics exposition has always carried.
    pub fn metrics_label(&self, handle: u64) -> String {
        if self.direction == SessionDirection::Inbound && self.pair != handle {
            format!("{} (inbound)", self.name)
        } else {
            self.name.clone()
        }
    }
}

/// Session handle -> operational identity, shared by the runtime API,
/// the `show` family and the metrics endpoint.
pub type SessionIdents = Arc<std::sync::Mutex<std::collections::HashMap<u64, SessionIdent>>>;

/// One rendered session row - one neighbour in the merged views, one
/// session direction in the `directions` view.
#[derive(Debug, Clone)]
pub struct SessionRow {
    /// The session whose state the row reports: the live (established)
    /// direction of the pair when the views merge, every direction
    /// when they split.
    pub summary: SessionSummary,
    /// The neighbour's stable name.
    pub name: String,
    /// Which side of the pair the reported session is. `None` for
    /// sessions without pairing data (OSPF and Babel engine
    /// sessions, whose handles never appear in the ident map).
    pub direction: Option<SessionDirection>,
}

/// Group the session snapshots into rendered rows.
///
/// With `directions = false`, a bidirectional peer's two sessions
/// merge into one row: the row reports the live direction - the
/// established one when exactly one is up (RFC 4271 section 6.8 keeps one
/// transport), the outbound one otherwise. The loser's permanent
/// `Idle` / `Active` line disappears from the default view, so a
/// hundred-peer box shows a hundred rows, not two hundred with a
/// hundred that never come up.
///
/// With `directions = true`, every session keeps its own row, named
/// by the neighbour it belongs to and tagged with `direction=`.
///
/// Sessions without an ident (OSPF, Babel) pass through one row each
/// under a `kind<handle>` fallback name.
pub fn session_rows(
    summaries: &[SessionSummary],
    idents: &std::collections::HashMap<u64, SessionIdent>,
    directions: bool,
) -> Vec<SessionRow> {
    // Pair groups, keyed by the outbound handle (BTreeMap: rows come
    // out in a deterministic order even before the final sort).
    let mut by_pair: std::collections::BTreeMap<u64, Vec<&SessionSummary>> =
        std::collections::BTreeMap::new();
    let mut standalone: Vec<SessionRow> = Vec::new();
    for s in summaries {
        match idents.get(&s.handle.0) {
            Some(ident) => by_pair.entry(ident.pair).or_default().push(s),
            None => standalone.push(SessionRow {
                summary: s.clone(),
                name: format!("{}{}", s.kind, s.handle.0),
                direction: None,
            }),
        }
    }

    let mut rows = standalone;
    for (_, group) in by_pair {
        if directions {
            // Outbound first, then the challenger - reading order for
            // a pair.
            let mut group = group;
            group.sort_by_key(|s| {
                idents
                    .get(&s.handle.0)
                    .map(|i| i.direction)
                    .unwrap_or(SessionDirection::Outbound)
            });
            for s in group {
                let ident = idents.get(&s.handle.0).expect("grouped by ident");
                rows.push(SessionRow {
                    summary: s.clone(),
                    name: ident.name.clone(),
                    direction: Some(ident.direction),
                });
            }
            continue;
        }
        // Merged: pick the live session - the established direction;
        // on a tie (both up mid-collision, or both down) prefer the
        // outbound one, which the connector keeps dialing.
        let live = group
            .iter()
            .max_by_key(|s| {
                let outbound = idents
                    .get(&s.handle.0)
                    .map(|i| i.direction == SessionDirection::Outbound)
                    .unwrap_or(false);
                (s.established, outbound)
            })
            .expect("a pair group has at least one member");
        let ident = idents.get(&live.handle.0).expect("grouped by ident");
        rows.push(SessionRow {
            summary: (*live).clone(),
            name: ident.name.clone(),
            direction: Some(ident.direction),
        });
    }

    // Rows read by name first, handle second - the operator's eye and
    // a name sort agree, and the sort is stable for scripts.
    rows.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then(a.summary.handle.0.cmp(&b.summary.handle.0))
    });
    rows
}

/// Resolve an operator-supplied session target - the configured peer
/// name or the numeric session handle - to the handle the write-side
/// commands (`session <id> <op>`, `show session <id>`) act on.
///
/// A name resolves through the merged neighbour view: one match
/// resolves to the live direction's handle, several matches name the
/// candidates and refuse, none matches as no such session. A numeric
/// target must name a live session (either direction).
pub fn resolve_session_target(
    summaries: &[SessionSummary],
    idents: &std::collections::HashMap<u64, SessionIdent>,
    target: &str,
) -> Result<u64, String> {
    if let Ok(handle) = target.parse::<u64>() {
        if summaries.iter().any(|s| s.handle.0 == handle) {
            return Ok(handle);
        }
        return Err(format!("no session with handle {handle}"));
    }
    let matches: Vec<SessionRow> = session_rows(summaries, idents, false)
        .into_iter()
        .filter(|r| r.name == target)
        .collect();
    match matches.len() {
        0 => Err(format!("no session with handle or name '{target}'")),
        1 => Ok(matches[0].summary.handle.0),
        _ => Err(format!(
            "ambiguous session name '{target}' (matches {})",
            matches
                .iter()
                .map(|r| format!("#{}", r.summary.handle.0))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// Identity of a Babel route in the per-interface cache: the session,
/// destination, optional source-specific prefix, origin router-id and
/// advertising neighbour. Used to mark the best path in `show babel
/// entries`.
type BabelBestKey = (u64, Prefix, Option<Prefix>, [u8; 8], IpAddr);

/// Borrowed view of the daemon state the `show` family needs. Built
/// cheaply from either platform's `ConnDeps` per command.
pub struct ShowCtx<'a> {
    pub info: &'a DaemonInfo,
    pub router: &'a Arc<RwLock<DefaultRouter>>,
    /// The shared Loc-RIB handle (issue #101 - the multi-threaded RIB
    /// read path): the route-dumping `show` sub-commands read through
    /// the per-family shard locks instead of the router's `RwLock`.
    pub rib: &'a Arc<lr_rib::LocRib>,
    pub status_lines: &'a Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    /// Session handle -> configured peer identity (`show protocols`,
    /// the session views, the metrics `peer=` label).
    pub session_idents: &'a SessionIdents,
    /// Daemon-published OSPF/Babel interface snapshots.
    pub protocol_views: &'a Arc<crate::proto_views::ProtoViews>,
    pub started: std::time::Instant,
}

/// Try to handle a `show ...` command. `rest` is the full command
/// line (e.g. `show status`, `show session 1`). Returns `Some(body)`
/// when the command matched - the body is the full reply, including
/// any trailing newline. Returns `None` when `rest` is not a `show`
/// command, so the caller can dispatch it through the legacy match.
pub fn dispatch(rest: &str, ctx: &ShowCtx<'_>) -> Option<String> {
    let sub = rest.strip_prefix("show ")?.trim();
    let body = match sub {
        "" | "status" => render_show_status(ctx),
        // `show sessions` merges a bidirectional peer's two directions
        // into the live one's row; `directions` splits every pair
        // apart again. `detail` appends the per-session block.
        "sessions" => render_show_sessions(ctx, false, false),
        "sessions detail" => render_show_sessions(ctx, false, true),
        "sessions directions" => render_show_sessions(ctx, true, false),
        "sessions directions detail" => render_show_sessions(ctx, true, true),
        "memory" => render_show_memory(ctx),
        "routes count" => render_show_routes_count(ctx),
        _ if sub == "route" || sub.starts_with("route ") => {
            render_show_route(ctx, sub["route".len()..].trim())
        }
        _ if sub == "protocols" || sub.starts_with("protocols ") => {
            render_show_protocols(ctx, sub["protocols".len()..].trim())
        }
        _ if sub == "ospf" || sub.starts_with("ospf ") => {
            render_show_ospf(ctx, sub["ospf".len()..].trim())
        }
        _ if sub == "babel" || sub.starts_with("babel ") => {
            render_show_babel(ctx, sub["babel".len()..].trim())
        }
        _ if sub.starts_with("session ") => {
            let target = sub["session ".len()..].trim();
            if target.is_empty() {
                return Some(format!(
                    "{}\n",
                    usage_line!("show", "session", "<name | handle>").error()
                ));
            }
            render_show_session(ctx, target)
        }
        other => format!("error: unknown show sub-command '{other}'"),
    };
    let mut out = body;
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Some(out)
}

/// `show route [<prefix>] [all] [protocol <name>]` - the BIRD-style
/// Loc-RIB view. `all` walks the full ranked path set (Add-Path);
/// without it, only the best path per prefix is printed. `count`
/// keeps the `show routes count` shape for muscle memory.
///
/// A bare prefix selects that exact prefix through the Loc-RIB's
/// point read (one range seek per family shard) - a prefix query
/// never walks the table, whatever its size.
fn render_show_route(ctx: &ShowCtx<'_>, args: &str) -> String {
    let mut all = false;
    let mut prefix: Option<Prefix> = None;
    let mut proto: Option<String> = None;
    let tokens: Vec<&str> = args.split_whitespace().collect();
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i] {
            "all" => all = true,
            "count" => return render_show_routes_count(ctx),
            "protocol" | "proto" => {
                i += 1;
                match tokens.get(i) {
                    Some(name) => proto = Some((*name).to_string()),
                    None => return "error: 'show route protocol' needs a protocol name".into(),
                }
            }
            other => match other.parse::<Prefix>() {
                Ok(p) => {
                    let addr = p.network();
                    prefix = Some(match addr {
                        IpAddr::V4(a) => Prefix::new_v4(a, p.prefix_len),
                        IpAddr::V6(a) => Prefix::new_v6(a, p.prefix_len),
                    });
                }
                Err(_) => return format!("error: unknown route selector '{other}'"),
            },
        }
        i += 1;
    }

    let matches = |route: &Route| {
        proto
            .as_deref()
            .is_none_or(|name| route.protocol.matches_selector(name))
    };

    let mut out = String::with_capacity(256);
    let mut printed = 0usize;
    if let Some(p) = prefix {
        // Point read: every ranked set on exactly this prefix -
        // plain and source-specific keys, every family.
        for (_key, set) in ctx.rib.sets_for_prefix(&p) {
            if all {
                for (rank, route) in set.iter().enumerate() {
                    if !matches(route) {
                        continue;
                    }
                    push_route_line(&mut out, route, Some(rank == 0));
                    printed += 1;
                }
            } else if let Some(best) = set.first() {
                if matches(best) {
                    push_route_line(&mut out, best, None);
                    printed += 1;
                }
            }
        }
    } else if all {
        for (_key, set) in ctx.rib.iter_sets() {
            for (rank, route) in set.iter().enumerate() {
                if !matches(route) {
                    continue;
                }
                push_route_line(&mut out, route, Some(rank == 0));
                printed += 1;
            }
        }
    } else {
        for route in ctx.rib.iter_best() {
            if !matches(&route) {
                continue;
            }
            push_route_line(&mut out, &route, None);
            printed += 1;
        }
    }
    if printed == 0 {
        if let Some(p) = prefix {
            return format!("error: no route for {p}");
        }
    }
    out
}

/// `show protocols [<name>]` - one line per BGP session plus one per
/// OSPF/Babel engine, in the BIRD `show protocols` spirit.
fn render_show_protocols(ctx: &ShowCtx<'_>, args: &str) -> String {
    let filter = if args.is_empty() {
        None
    } else if args.split_whitespace().count() == 1 {
        Some(args)
    } else {
        return usage_line!("show", "protocols", "[name]")
            .error()
            .to_string();
    };

    struct Row {
        name: String,
        proto: &'static str,
        state: String,
        since_ms: Option<u64>,
        info: String,
    }

    let mut rows = Vec::new();
    {
        // The BGP rows come from the merged neighbour view: a
        // bidirectional peer is one protocol named by its configured
        // name, reporting the live direction - BIRD's `show protocols`
        // shape, not one row per TCP direction.
        let idents = ctx.session_idents.lock().unwrap();
        let router = ctx.router.read().unwrap();
        let summaries = router.session_summaries();
        for row in session_rows(&summaries, &idents, false) {
            if row.summary.kind != "bgp" {
                continue;
            }
            let s = row.summary;
            let name = row.name;
            let info = format!(
                "peer-id={},hold-time={},adj-rib-in={},updates-rx={},updates-tx={}",
                s.peer_bgp_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| "-".into()),
                s.negotiated_hold_time,
                s.adj_rib_in_len,
                s.updates_received,
                s.updates_sent,
            );
            // `direction=` records which side of the pair the reported
            // state belongs to (BIRD has no analogue; the collision
            // loser is invisible there).
            let info = match row.direction {
                Some(d) => format!("{info},direction={}", d.as_str()),
                None => info,
            };
            rows.push(Row {
                name,
                proto: s.kind,
                state: s.state.to_string(),
                since_ms: Some(s.stats.established_at_ms),
                info,
            });
        }

        let ospf = ctx.protocol_views.ospf();
        let areas = router.ospf_area_ids();
        if ospf.present || !areas.is_empty() {
            let proto = if ospf.present {
                ospf.protocol
            } else if areas
                .iter()
                .any(|a| router.ospf_area_protocol(*a) == Some(Protocol::Ospfv3))
            {
                "ospf3"
            } else {
                "ospf"
            };
            let neighbors = router.ospf_neighbor_infos();
            rows.push(Row {
                name: proto.to_string(),
                proto,
                state: if ospf.present && ospf.interfaces.is_empty() {
                    "down".to_string()
                } else {
                    "up".to_string()
                },
                since_ms: None,
                info: format!(
                    "areas={},interfaces={},neighbors={},full={}",
                    areas.len(),
                    ospf.interfaces.len(),
                    neighbors.len(),
                    neighbors
                        .iter()
                        .filter(|n| n.state == lr_ospf::neighbor::NeighborState::Full)
                        .count(),
                ),
            });
        }

        let babel = ctx.protocol_views.babel();
        let babel_neighbors = router.babel_neighbor_infos();
        let babel_routes = router.babel_best_routes();
        let babel_running = babel.present
            || !babel_neighbors.is_empty()
            || !babel_routes.is_empty()
            || router.session_summaries().iter().any(|s| s.kind == "babel");
        if babel_running {
            rows.push(Row {
                name: "babel".to_string(),
                proto: "babel",
                state: if babel.present && babel.interfaces.iter().all(|i| !i.link_up) {
                    "down".to_string()
                } else {
                    "up".to_string()
                },
                since_ms: None,
                info: format!(
                    "interfaces={},neighbors={},routes={}",
                    babel.interfaces.len(),
                    babel_neighbors.len(),
                    babel_routes.len(),
                ),
            });
        }
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    if let Some(name) = filter {
        if !rows.iter().any(|r| r.name == name) {
            return format!("error: no protocol named '{name}'");
        }
    }

    let mut out = String::with_capacity(rows.len() * 96);
    for r in rows {
        if filter.is_some_and(|name| name != r.name.as_str()) {
            continue;
        }
        let _ = write!(
            out,
            "name={} proto={} state={}",
            crate::display_escape::escape_display(&r.name),
            r.proto,
            r.state
        );
        if let Some(since) = r.since_ms {
            let _ = write!(out, " since-ms={since}");
        }
        let _ = writeln!(out, " info={}", r.info);
    }
    out
}

/// `show ospf [<name>]` and its subcommands.
fn render_show_ospf(ctx: &ShowCtx<'_>, args: &str) -> String {
    let mut parts = args.split_whitespace();
    let sub = parts.next().unwrap_or("");
    let rest: Vec<&str> = parts.collect();
    match sub {
        "" => render_ospf_summary(ctx, None),
        "neighbors" | "neighbor" => render_ospf_neighbors(ctx, rest.first().copied()),
        "interface" | "interfaces" => render_ospf_interfaces(ctx, rest.first().copied()),
        "topology" => render_ospf_topology(ctx, rest.first().copied()),
        "state" => render_ospf_state(ctx, rest.first().copied()),
        "lsadb" => render_ospf_lsadb(ctx, rest.first().copied()),
        other if rest.is_empty() => render_ospf_summary(ctx, Some(other)),
        _ => usage_line!(
            "show",
            "ospf [name] | neighbors [iface] | interface [iface] | topology | state | lsadb"
        )
        .error()
        .to_string(),
    }
}

fn ospf_views(ctx: &ShowCtx<'_>) -> OspfViews {
    ctx.protocol_views.ospf()
}

fn ospf_area_protocol(ctx: &ShowCtx<'_>, area: u32) -> Protocol {
    ctx.router
        .read()
        .unwrap()
        .ospf_area_protocol(area)
        .unwrap_or(Protocol::Ospfv2)
}

fn ospf_any(ctx: &ShowCtx<'_>, views: &OspfViews) -> bool {
    views.present || !ctx.router.read().unwrap().ospf_area_ids().is_empty()
}

fn ospf_name_matches(ctx: &ShowCtx<'_>, views: &OspfViews, name: Option<&str>) -> bool {
    let Some(name) = name else {
        return true;
    };
    let running = if views.present {
        views.protocol
    } else {
        let areas = ctx.router.read().unwrap().ospf_area_ids();
        let has_v3 = areas
            .iter()
            .any(|a| ospf_area_protocol(ctx, *a) == Protocol::Ospfv3);
        if has_v3 {
            "ospf3"
        } else {
            "ospf"
        }
    };
    name == running || (running == "ospf" && name == "ospf1")
}

fn render_ospf_summary(ctx: &ShowCtx<'_>, name: Option<&str>) -> String {
    let views = ospf_views(ctx);
    if !ospf_any(ctx, &views) {
        return "error: OSPF is not running".into();
    }
    if !ospf_name_matches(ctx, &views, name) {
        return format!(
            "error: no OSPF protocol named '{}'",
            name.unwrap_or_default()
        );
    }
    let (areas, router_id, neighbors) = {
        let r = ctx.router.read().unwrap();
        (
            r.ospf_area_ids(),
            if views.present {
                views.router_id
            } else {
                r.ospf_router_id().unwrap_or(0)
            },
            r.ospf_neighbor_infos(),
        )
    };
    let proto = if views.present {
        views.protocol
    } else {
        "ospf"
    };
    let mut out = String::with_capacity(128 + areas.len() * 80);
    let _ = writeln!(
        out,
        "protocol={} router-id={} areas={} interfaces={} neighbors={} full={}",
        proto,
        fmt_rid(router_id),
        areas.len(),
        views.interfaces.len(),
        neighbors.len(),
        neighbors
            .iter()
            .filter(|n| n.state == lr_ospf::neighbor::NeighborState::Full)
            .count(),
    );
    for area in areas {
        let protocol = ospf_area_protocol(ctx, area);
        let kind = ctx
            .router
            .read()
            .unwrap()
            .ospf_area_type(area)
            .map(area_type_name)
            .unwrap_or("normal");
        let ifaces = views.interfaces.iter().filter(|i| i.area == area).count();
        let nbrs = neighbors.iter().filter(|n| n.area_id == area).count();
        let lsas = ctx
            .router
            .read()
            .unwrap()
            .ospf_area_lsa_count(area)
            .unwrap_or(0);
        let _ = writeln!(
            out,
            "area={} version={} type={} interfaces={} neighbors={} lsas={}",
            fmt_area(area),
            if protocol == Protocol::Ospfv3 { 3 } else { 2 },
            kind,
            ifaces,
            nbrs,
            lsas,
        );
    }
    out
}

fn render_ospf_interfaces(ctx: &ShowCtx<'_>, iface: Option<&str>) -> String {
    let views = ospf_views(ctx);
    if !ospf_any(ctx, &views) {
        return "error: OSPF is not running".into();
    }
    if views.interfaces.is_empty() {
        return "error: no OSPF interfaces".into();
    }
    let iface = iface.filter(|i| !i.is_empty());
    let mut found = false;
    let mut out = String::with_capacity(views.interfaces.len() * 160);
    for i in &views.interfaces {
        if iface.is_some_and(|name| name != i.name) {
            continue;
        }
        found = true;
        push_ospf_iface(&mut out, &views, i);
    }
    if !found {
        return format!("error: no OSPF interface '{}'", iface.unwrap_or_default());
    }
    out
}

fn push_ospf_iface(out: &mut String, views: &OspfViews, i: &OspfIfaceView) {
    let _ = writeln!(
        out,
        "area={} interface={} state={} network-type={} cost={} priority={} \
         hello={} dead={} rxmt-ms={} dr={} bdr={} addresses={} last-hello-ms={}",
        fmt_area(i.area),
        crate::display_escape::escape_display(&i.name),
        i.state,
        i.network_type,
        i.cost,
        i.priority,
        i.hello_interval,
        i.dead_interval,
        i.rxmt_interval_ms,
        fmt_rid(i.dr),
        fmt_rid(i.bdr),
        if i.addresses.is_empty() {
            "-".to_string()
        } else {
            i.addresses.join(",")
        },
        i.last_hello_ms,
    );
    for h in &i.heard {
        push_ospf_heard(out, views, i, h);
    }
}

fn push_ospf_heard(out: &mut String, views: &OspfViews, i: &OspfIfaceView, h: &OspfHeardView) {
    let dead_ms = u64::from(i.dead_interval)
        .saturating_mul(1_000)
        .saturating_sub(views.now_ms.saturating_sub(h.last_ms));
    let _ = writeln!(
        out,
        "  neighbor={} address={} priority={} stated-dr={} stated-bdr={} \
         dead-ms={} bidirectional={}",
        fmt_rid(h.router_id),
        h.address,
        h.priority,
        fmt_rid(h.stated_dr),
        fmt_rid(h.stated_bdr),
        dead_ms,
        h.bidirectional,
    );
}

fn render_ospf_neighbors(ctx: &ShowCtx<'_>, iface: Option<&str>) -> String {
    let views = ospf_views(ctx);
    if !ospf_any(ctx, &views) {
        return "error: OSPF is not running".into();
    }
    let iface = iface.filter(|i| !i.is_empty());
    let infos = ctx.router.read().unwrap().ospf_neighbor_infos();
    let mut by_session: std::collections::BTreeMap<u64, &OspfNeighborInfo> =
        std::collections::BTreeMap::new();
    for info in &infos {
        by_session.insert(info.session.0, info);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = String::with_capacity(256);
    let mut found = false;
    for i in &views.interfaces {
        if iface.is_some_and(|name| name != i.name) {
            continue;
        }
        for h in &i.heard {
            let info = h
                .session
                .and_then(|s| by_session.get(&s).copied())
                .or_else(|| {
                    infos
                        .iter()
                        .find(|n| n.area_id == i.area && n.router_id == h.router_id)
                });
            if let Some(info) = info {
                seen.insert(info.session.0);
            }
            found = true;
            push_ospf_neighbor_line(&mut out, &views, i, h, info);
        }
    }
    // Adjacencies the daemon has no Hello record for (virtual links,
    // for example) still show up: the router is their source of truth.
    for info in &infos {
        if seen.contains(&info.session.0) {
            continue;
        }
        if iface.is_some_and(|name| {
            views
                .interfaces
                .iter()
                .find(|i| i.heard.iter().any(|h| h.session == Some(info.session.0)))
                .is_none_or(|i| i.name != name)
        }) {
            continue;
        }
        found = true;
        let _ = writeln!(
            out,
            "area={} router-id={} address={} state={} priority={} dr={} bdr={} interface=-",
            fmt_area(info.area_id),
            fmt_rid(info.router_id),
            fmt_rid(info.neighbor_ip),
            info.state.name(),
            info.priority,
            fmt_rid(info.dr),
            fmt_rid(info.bdr),
        );
    }
    if !found {
        return match iface {
            Some(name) => format!("error: no OSPF neighbor on interface '{name}'"),
            None => "no-ospf-neighbors".into(),
        };
    }
    out
}

fn push_ospf_neighbor_line(
    out: &mut String,
    views: &OspfViews,
    i: &OspfIfaceView,
    h: &OspfHeardView,
    info: Option<&OspfNeighborInfo>,
) {
    let state =
        info.map(|n| n.state.name())
            .unwrap_or(if h.bidirectional { "2-Way" } else { "Init" });
    let priority = info.map(|n| n.priority).unwrap_or(h.priority);
    let dr = info.map(|n| n.dr).unwrap_or(h.stated_dr);
    let bdr = info.map(|n| n.bdr).unwrap_or(h.stated_bdr);
    let dead_ms = u64::from(i.dead_interval)
        .saturating_mul(1_000)
        .saturating_sub(views.now_ms.saturating_sub(h.last_ms));
    let _ = writeln!(
        out,
        "area={} router-id={} address={} state={} priority={} dr={} bdr={} \
         interface={} dead-ms={}",
        fmt_area(i.area),
        fmt_rid(h.router_id),
        h.address,
        state,
        priority,
        fmt_rid(dr),
        fmt_rid(bdr),
        crate::display_escape::escape_display(&i.name),
        dead_ms,
    );
}

fn render_ospf_topology(ctx: &ShowCtx<'_>, name: Option<&str>) -> String {
    let views = ospf_views(ctx);
    if !ospf_any(ctx, &views) {
        return "error: OSPF is not running".into();
    }
    if !ospf_name_matches(ctx, &views, name) {
        return format!(
            "error: no OSPF protocol named '{}'",
            name.unwrap_or_default()
        );
    }
    let (areas, router_id) = {
        let r = ctx.router.read().unwrap();
        (r.ospf_area_ids(), r.ospf_router_id().unwrap_or(0))
    };
    let mut out = String::with_capacity(256);
    for area in areas {
        let protocol = ospf_area_protocol(ctx, area);
        let lsas = ctx.router.read().unwrap().ospf_area_lsas(area);
        let lsdb = lsdb_from_lsas(&lsas);
        if protocol == Protocol::Ospfv3 {
            let extended = ctx.router.read().unwrap().ospf_v3_extended_lsas();
            let result = if extended {
                spf::run_spf_v3_extended(&lsdb, router_id)
            } else {
                spf::run_spf_v3(&lsdb, router_id)
            };
            for (vertex, distance) in &result.vertices {
                let next = result
                    .next_hops
                    .get(vertex)
                    .and_then(|v| v.first())
                    .map(|n| n.link_local.to_string())
                    .unwrap_or_else(|| "-".into());
                let _ = writeln!(
                    out,
                    "area={} vertex={} distance={} next-hop={}",
                    fmt_area(area),
                    v3_vertex_name(vertex),
                    distance,
                    next,
                );
            }
        } else {
            let result = spf::run_spf(&lsdb, router_id);
            for (vertex, distance) in &result.vertices {
                let next = result
                    .next_hops
                    .get(vertex)
                    .and_then(|v| v.first())
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into());
                let _ = writeln!(
                    out,
                    "area={} vertex={} distance={} next-hop={}",
                    fmt_area(area),
                    v2_vertex_name(vertex),
                    distance,
                    next,
                );
            }
        }
    }
    out
}

fn render_ospf_state(ctx: &ShowCtx<'_>, name: Option<&str>) -> String {
    let views = ospf_views(ctx);
    if !ospf_any(ctx, &views) {
        return "error: OSPF is not running".into();
    }
    if !ospf_name_matches(ctx, &views, name) {
        return format!(
            "error: no OSPF protocol named '{}'",
            name.unwrap_or_default()
        );
    }
    let (areas, router_id) = {
        let r = ctx.router.read().unwrap();
        (r.ospf_area_ids(), r.ospf_router_id().unwrap_or(0))
    };
    let mut out = String::with_capacity(512);
    for area in areas {
        let protocol = ospf_area_protocol(ctx, area);
        let lsas = ctx.router.read().unwrap().ospf_area_lsas(area);
        let lsdb = lsdb_from_lsas(&lsas);
        if protocol == Protocol::Ospfv3 {
            let extended = ctx.router.read().unwrap().ospf_v3_extended_lsas();
            let result = if extended {
                spf::run_spf_v3_extended(&lsdb, router_id)
            } else {
                spf::run_spf_v3(&lsdb, router_id)
            };
            for (vertex, distance) in &result.vertices {
                let _ = writeln!(
                    out,
                    "area={} node={} distance={}",
                    fmt_area(area),
                    v3_vertex_name(vertex),
                    distance,
                );
            }
            for route in &result.routes {
                let next = route
                    .next_hop
                    .first()
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into());
                let _ = writeln!(
                    out,
                    "area={} prefix={} metric={} next-hop={} router-id={}",
                    fmt_area(area),
                    route.prefix,
                    route.metric,
                    next,
                    route.router_id.map(fmt_rid).unwrap_or_else(|| "-".into()),
                );
            }
        } else {
            let result = spf::run_spf(&lsdb, router_id);
            for (vertex, distance) in &result.vertices {
                let _ = writeln!(
                    out,
                    "area={} node={} distance={}",
                    fmt_area(area),
                    v2_vertex_name(vertex),
                    distance,
                );
            }
            for route in result
                .stub_routes
                .iter()
                .chain(result.transit_routes.iter())
            {
                let next = route
                    .next_hop
                    .first()
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into());
                let _ = writeln!(
                    out,
                    "area={} prefix={} metric={} next-hop={} router-id={}",
                    fmt_area(area),
                    route.prefix,
                    route.metric,
                    next,
                    route.router_id.map(fmt_rid).unwrap_or_else(|| "-".into()),
                );
            }
        }
    }
    out
}

fn render_ospf_lsadb(ctx: &ShowCtx<'_>, name: Option<&str>) -> String {
    let views = ospf_views(ctx);
    if !ospf_any(ctx, &views) {
        return "error: OSPF is not running".into();
    }
    if !ospf_name_matches(ctx, &views, name) {
        return format!(
            "error: no OSPF protocol named '{}'",
            name.unwrap_or_default()
        );
    }
    let areas = ctx.router.read().unwrap().ospf_area_ids();
    let mut out = String::with_capacity(area_lsa_capacity(ctx, &areas));
    for area in areas {
        for lsa in ctx.router.read().unwrap().ospf_area_lsas(area) {
            let h = &lsa.header;
            let _ = writeln!(
                out,
                "area={} type={} ls-id={} adv-router={} age={} seq=0x{:08x} \
                 checksum=0x{:04x} length={}",
                fmt_area(area),
                lsa_type_name(h.ls_type),
                fmt_rid(h.link_state_id),
                fmt_rid(h.advertising_router),
                h.ls_age,
                h.ls_sequence_number,
                h.ls_checksum,
                h.length,
            );
        }
    }
    out
}

fn area_lsa_capacity(ctx: &ShowCtx<'_>, areas: &[u32]) -> usize {
    let r = ctx.router.read().unwrap();
    areas
        .iter()
        .map(|a| r.ospf_area_lsa_count(*a).unwrap_or(0))
        .sum::<usize>()
        * 96
}

/// `show babel [<name>]` and its subcommands.
fn render_show_babel(ctx: &ShowCtx<'_>, args: &str) -> String {
    let mut parts = args.split_whitespace();
    let sub = parts.next().unwrap_or("");
    let rest: Vec<&str> = parts.collect();
    match sub {
        "" => render_babel_summary(ctx, None),
        "interfaces" | "interface" => render_babel_interfaces(ctx, rest.first().copied()),
        "neighbors" | "neighbor" => render_babel_neighbors(ctx, rest.first().copied()),
        "entries" | "entry" => render_babel_routes(ctx, rest.first().copied(), false),
        "routes" | "route" => render_babel_routes(ctx, rest.first().copied(), true),
        other if rest.is_empty() => render_babel_summary(ctx, Some(other)),
        _ => usage_line!(
            "show",
            "babel [name] | interfaces | neighbors | entries | routes"
        )
        .error()
        .to_string(),
    }
}

fn babel_views(ctx: &ShowCtx<'_>) -> BabelViews {
    ctx.protocol_views.babel()
}

fn babel_any(ctx: &ShowCtx<'_>, views: &BabelViews) -> bool {
    if views.present {
        return true;
    }
    let r = ctx.router.read().unwrap();
    r.session_summaries().iter().any(|s| s.kind == "babel")
        || !r.babel_neighbor_infos().is_empty()
        || !r.babel_route_entries().is_empty()
}

fn babel_name_matches(name: Option<&str>) -> bool {
    match name {
        None => true,
        Some("babel" | "babel1") => true,
        Some(_) => false,
    }
}

fn render_babel_summary(ctx: &ShowCtx<'_>, name: Option<&str>) -> String {
    let views = babel_views(ctx);
    if !babel_any(ctx, &views) {
        return "error: Babel is not running".into();
    }
    if !babel_name_matches(name) {
        return format!(
            "error: no Babel protocol named '{}'",
            name.unwrap_or_default()
        );
    }
    let (neighbors, best, entries) = {
        let r = ctx.router.read().unwrap();
        (
            r.babel_neighbor_infos(),
            r.babel_best_routes(),
            r.babel_route_entries(),
        )
    };
    let mut out = String::with_capacity(160);
    let _ = writeln!(
        out,
        "protocol=babel state={} interfaces={} neighbors={} routes={} entries={}",
        if views.present && views.interfaces.iter().all(|i| !i.link_up) {
            "down"
        } else {
            "up"
        },
        views.interfaces.len(),
        neighbors.len(),
        best.len(),
        entries.len(),
    );
    for i in &views.interfaces {
        push_babel_iface(&mut out, i);
    }
    out
}

fn push_babel_iface(out: &mut String, i: &crate::proto_views::BabelIfaceView) {
    let _ = writeln!(
        out,
        "interface={} session={} link={} hello-ms={} update-ms={} rxcost={} \
         rtt-cost={} ifindex={} addresses={} next-hop-v4={} next-hop-v6={}",
        crate::display_escape::escape_display(&i.name),
        i.session,
        if i.link_up { "up" } else { "down" },
        i.hello_interval_ms,
        i.update_interval_ms,
        i.rxcost,
        i.rtt_cost,
        i.if_index,
        if i.local_addresses.is_empty() {
            "-".to_string()
        } else {
            i.local_addresses.join(",")
        },
        i.next_hop_v4.as_deref().unwrap_or("-"),
        i.next_hop_v6.as_deref().unwrap_or("-"),
    );
}

fn babel_iface_for(
    views: &BabelViews,
    session: u64,
) -> Option<&crate::proto_views::BabelIfaceView> {
    views.interfaces.iter().find(|i| i.session == session)
}

fn render_babel_interfaces(ctx: &ShowCtx<'_>, iface: Option<&str>) -> String {
    let views = babel_views(ctx);
    if !babel_any(ctx, &views) {
        return "error: Babel is not running".into();
    }
    if views.interfaces.is_empty() {
        return "error: no Babel interfaces".into();
    }
    let iface = iface.filter(|i| !i.is_empty());
    let mut found = false;
    let mut out = String::with_capacity(views.interfaces.len() * 140);
    for i in &views.interfaces {
        if iface.is_some_and(|name| name != i.name) {
            continue;
        }
        found = true;
        push_babel_iface(&mut out, i);
    }
    if !found {
        return format!("error: no Babel interface '{}'", iface.unwrap_or_default());
    }
    out
}

fn render_babel_neighbors(ctx: &ShowCtx<'_>, iface: Option<&str>) -> String {
    let views = babel_views(ctx);
    if !babel_any(ctx, &views) {
        return "error: Babel is not running".into();
    }
    let iface = iface.filter(|i| !i.is_empty());
    let neighbors = ctx.router.read().unwrap().babel_neighbor_infos();
    let mut found = false;
    let mut out = String::with_capacity(neighbors.len() * 160);
    for n in &neighbors {
        let name = babel_iface_for(&views, n.session.0)
            .map(|i| i.name.as_str())
            .unwrap_or("-");
        if iface.is_some_and(|wanted| wanted != name) {
            continue;
        }
        found = true;
        push_babel_neighbor(&mut out, views.now_ms, name, n);
    }
    if !found {
        return match iface {
            Some(name) => format!("error: no Babel neighbor on interface '{name}'"),
            None => "no-babel-neighbors".into(),
        };
    }
    out
}

fn push_babel_neighbor(out: &mut String, now_ms: u64, iface: &str, n: &BabelNeighborInfo) {
    let _ = writeln!(
        out,
        "interface={} address={} router-id={} rxcost={} txcost={} rtt-us={} \
         hello-map=0x{:04x}/{} last-hello-ms={} last-ihu-ms={} announced={} \
         next-hop-v4={} next-hop-v6={} hello-age-ms={}",
        crate::display_escape::escape_display(iface),
        n.address,
        fmt_babel_rid(n.router_id),
        n.rxcost,
        n.txcost,
        n.rtt_us
            .map(|r| r.to_string())
            .unwrap_or_else(|| "-".into()),
        n.hello_map,
        n.hello_cnt,
        n.last_hello_ms,
        n.last_ihu_ms,
        n.announced,
        n.next_hop_v4
            .map(|a| a.to_string())
            .unwrap_or_else(|| "-".into()),
        n.next_hop_v6
            .map(|a| a.to_string())
            .unwrap_or_else(|| "-".into()),
        now_ms.saturating_sub(n.last_hello_ms),
    );
}

fn render_babel_routes(ctx: &ShowCtx<'_>, iface: Option<&str>, best_only: bool) -> String {
    let views = babel_views(ctx);
    if !babel_any(ctx, &views) {
        return "error: Babel is not running".into();
    }
    let iface = iface.filter(|i| !i.is_empty());
    let (routes, best): (Vec<BabelRouteInfo>, Vec<BabelRouteInfo>) = {
        let r = ctx.router.read().unwrap();
        (r.babel_route_entries(), r.babel_best_routes())
    };
    let best_keys: std::collections::BTreeSet<BabelBestKey> = best
        .iter()
        .map(|r| {
            (
                r.session.0,
                r.destination,
                r.source,
                r.router_id,
                r.neighbor,
            )
        })
        .collect();
    let source = if best_only { &best } else { &routes };
    let mut found = false;
    let mut out = String::with_capacity(source.len() * 160);
    for r in source {
        let name = babel_iface_for(&views, r.session.0)
            .map(|i| i.name.as_str())
            .unwrap_or("-");
        if iface.is_some_and(|wanted| wanted != name) {
            continue;
        }
        found = true;
        let is_best = best_keys.contains(&(
            r.session.0,
            r.destination,
            r.source,
            r.router_id,
            r.neighbor,
        ));
        push_babel_route(&mut out, name, r, is_best);
    }
    if !found {
        return match iface {
            Some(name) => format!("error: no Babel route on interface '{name}'"),
            None => "no-babel-routes".into(),
        };
    }
    out
}

fn push_babel_route(out: &mut String, iface: &str, r: &BabelRouteInfo, best: bool) {
    let _ = write!(
        out,
        "interface={} prefix={} source={} router-id={} neighbor={} seqno={} \
         advertised-metric={} metric={} next-hop={} feasible={} interval-cs={} best={}",
        crate::display_escape::escape_display(iface),
        r.destination,
        r.source
            .as_ref()
            .map(|p| p.to_string())
            .unwrap_or_else(|| "-".into()),
        fmt_babel_rid(r.router_id),
        r.neighbor,
        r.seqno,
        r.advertised_metric,
        r.metric,
        r.next_hop,
        r.feasible,
        r.interval_cs,
        best,
    );
    out.push('\n');
}

fn push_route_line(out: &mut String, route: &Route, best: Option<bool>) {
    let _ = write!(
        out,
        "{} family={}/{} proto={} pref={} metric={} via={} age-ms={} path-id={}",
        route.key.prefix,
        route.key.family.afi,
        route.key.family.safi,
        route.protocol.bird_name(),
        route.preference.admin_distance,
        route.preference.metric,
        route
            .next_hop
            .map(|n| n.to_string())
            .unwrap_or_else(|| "-".into()),
        route.age_ms,
        route.path_id,
    );
    if let Some(source) = &route.key.source {
        let _ = write!(out, " source={source}");
    }
    if let Some(tag) = route.tag {
        let _ = write!(out, " tag={tag}");
    }
    if let Some(label) = route_label(route) {
        let _ = write!(out, " label={label}");
    }
    if let Some(best) = best {
        let _ = write!(out, " best={best}");
    }
    // The live path attributes ride last: every key is a single
    // token, so the line's `key=value` shape survives downstream
    // parsers.
    out.push_str(&route_attr_tail(route));
    out.push('\n');
}

/// The top MPLS label of a route's private label stack, for the
/// `show route` line. Mirrors the runtime API's `routes` renderer.
fn route_label(route: &Route) -> Option<u32> {
    let attr = route.attributes.get(lr_core::attr::AttrTag(
        lr_bgp::path::AttrType::LrMplsLabelStack.to_u8(),
    ))?;
    let stack = lr_mpls::LabelStack::decode_4octet(attr.value).ok()?;
    stack.labels().first().map(|l| l.value)
}

/// The live BGP path attributes of a route, for the tail of the
/// `show route` and `routes` lines: `as-path=`, `origin=`,
/// `local-pref=`, `med=`, `communities=`, `large-communities=` -
/// every key present only when the route carries the attribute, so
/// an OSPF or Babel row (whose bag holds the private ingress tags,
/// never the well-known BGP set) stays unchanged. The values are
/// single tokens (AS list and community list comma-joined) so the
/// line's `key=value` shape survives the `lrctl` parsers that split
/// on whitespace.
///
/// This is the visibility the RIB otherwise hides: without it an
/// operator cannot see what a peer actually advertised - or why a
/// candidate lost the election - short of an offline MRT dump.
///
/// The AS list carries bare numbers (`Asn`'s Display spells the
/// `AS<n>` error-message form): the line stays machine-greppable the
/// way `ip as-path` listings are.
pub(crate) fn route_attr_tail(route: &Route) -> String {
    use lr_bgp::path::{AsPath, AttrType, Community, LargeCommunity, Origin, OriginKind};
    let bag = &route.attributes;
    let tag = |t: AttrType| lr_core::attr::AttrTag(t.to_u8());
    let mut out = String::new();
    if let Some(a) = bag.get(tag(AttrType::AsPath)) {
        if let Some(path) = AsPath::decode_4(a.value) {
            let rendered = path
                .segments
                .iter()
                .map(|seg| match seg.kind {
                    lr_bgp::path::AsPathType::Set | lr_bgp::path::AsPathType::ConfedSet => {
                        // A set renders braced, the same spelling the
                        // `AsPath` Display uses inside braces.
                        format!(
                            "{{{}}}",
                            seg.ases
                                .iter()
                                .map(|a| a.0.to_string())
                                .collect::<Vec<_>>()
                                .join(",")
                        )
                    }
                    _ => seg
                        .ases
                        .iter()
                        .map(|a| a.0.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                })
                .collect::<Vec<_>>()
                .join(",");
            if !rendered.is_empty() {
                let _ = write!(out, " as-path={rendered}");
            }
        }
    }
    if let Some(a) = bag.get(tag(AttrType::Origin)) {
        if let Some(origin) = Origin::decode(a.value) {
            let name = match origin.0 {
                OriginKind::Igp => "igp",
                OriginKind::Egp => "egp",
                OriginKind::Incomplete => "incomplete",
            };
            let _ = write!(out, " origin={name}");
        }
    }
    if let Some(lp) = bag.get_u32_be(tag(AttrType::LocalPref)) {
        let _ = write!(out, " local-pref={lp}");
    }
    if let Some(med) = bag.get_u32_be(tag(AttrType::MultiExitDisc)) {
        let _ = write!(out, " med={med}");
    }
    if let Some(a) = bag.get(tag(AttrType::Communities)) {
        let set = Community::decode_set(a.value);
        if !set.is_empty() {
            let rendered = set
                .iter()
                .map(|c| c.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let _ = write!(out, " communities={rendered}");
        }
    }
    if let Some(a) = bag.get(tag(AttrType::LargeCommunities)) {
        let set = LargeCommunity::decode_set(a.value);
        if !set.is_empty() {
            let rendered = set
                .iter()
                .map(|c| c.to_string())
                .collect::<Vec<_>>()
                .join(",");
            let _ = write!(out, " large-communities={rendered}");
        }
    }
    out
}

fn lsdb_from_lsas(lsas: &[Lsa]) -> lr_ospf::lsdb::Lsdb {
    let mut lsdb = lr_ospf::lsdb::Lsdb::new();
    for lsa in lsas {
        let _ = lsdb.install(lsa.clone(), 0);
    }
    lsdb
}

fn fmt_rid(rid: u32) -> String {
    std::net::Ipv4Addr::from(rid).to_string()
}

fn fmt_area(area: u32) -> String {
    fmt_rid(area)
}

fn fmt_babel_rid(rid: [u8; 8]) -> String {
    rid.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn area_type_name(kind: lr_router::OspfAreaType) -> &'static str {
    if kind.is_nssa() {
        if kind.no_summary() {
            "nssa-no-summary"
        } else {
            "nssa"
        }
    } else if kind.is_stub() {
        if kind.no_summary() {
            "stub-no-summary"
        } else {
            "stub"
        }
    } else {
        "normal"
    }
}

fn lsa_type_name(t: u16) -> &'static str {
    match t {
        x if x == LsaTypeV2::RouterLsa as u16 => "router",
        x if x == LsaTypeV2::NetworkLsa as u16 => "network",
        x if x == LsaTypeV2::SummaryIpLsa as u16 => "summary-ip",
        x if x == LsaTypeV2::SummaryAsbrLsa as u16 => "summary-asbr",
        x if x == LsaTypeV2::AsExternalLsa as u16 => "as-external",
        x if x == LsaTypeV2::NssaExternalLsa as u16 => "nssa-external",
        x if x == LsaTypeV2::OpaqueLinkLsa as u16 => "opaque-link",
        x if x == LsaTypeV2::OpaqueAreaLsa as u16 => "opaque-area",
        x if x == LsaTypeV2::OpaqueAsLsa as u16 => "opaque-as",
        0x2001 => "router",
        0x2002 => "network",
        0x2003 => "inter-area-prefix",
        0x2004 => "inter-area-router",
        0x4005 => "as-external",
        0x2007 => "nssa-external",
        0x0008 => "link",
        0x2009 => "intra-area-prefix",
        0xA021 => "e-router",
        0xA022 => "e-network",
        0xA023 => "e-inter-area-prefix",
        0xA024 => "e-inter-area-router",
        0xC025 => "e-as-external",
        0xA027 => "e-nssa-external",
        0x8028 => "e-link",
        0xA029 => "e-intra-area-prefix",
        0xA00C => "router-information",
        0xA02A => "srv6-locator",
        _ => "unknown",
    }
}

fn v2_vertex_name(vertex: &VertexId) -> String {
    match vertex {
        VertexId::Router(rid) => format!("router/{}", fmt_rid(*rid)),
        VertexId::Network(lsid) => format!("network/{}", fmt_rid(*lsid)),
    }
}

fn v3_vertex_name(vertex: &V3VertexId) -> String {
    match vertex {
        V3VertexId::Router(rid) => format!("router/{}", fmt_rid(*rid)),
        V3VertexId::Network(dr, iface) => {
            format!("network/{}/{}", fmt_rid(*dr), iface)
        }
    }
}

/// `show status` - extended version of the legacy `status` command.
/// Adds per-protocol session breakdown (BIRD `show protocols` summary
/// shape) and the daemon's resident memory.
fn render_show_status(ctx: &ShowCtx<'_>) -> String {
    // The RIB count reads through the shared handle's per-family shard
    // locks; the session summaries need the router (the sessions table
    // is not sharded).
    let summaries = {
        let r = ctx.router.read().unwrap();
        r.session_summaries()
    };
    let rib_len = ctx.rib.len();
    let sessions = summaries.len() as u64;
    let established = summaries.iter().filter(|s| s.established).count() as u64;
    let mut by_kind: std::collections::BTreeMap<&'static str, (u64, u64)> =
        std::collections::BTreeMap::new();
    for s in &summaries {
        let e = s.established as u64;
        by_kind
            .entry(s.kind)
            .and_modify(|(n, e_)| {
                *n += 1;
                *e_ += e;
            })
            .or_insert((1, e));
    }
    let mem = crate::sysinfo::process_memory();

    let mut out = String::with_capacity(512);
    let _ = writeln!(out, "version {}", ctx.info.version);
    let _ = writeln!(out, "local-as {}", ctx.info.local_as);
    let _ = writeln!(out, "peer-as {}", ctx.info.peer_as);
    let _ = writeln!(out, "router-id {}", ctx.info.router_id);
    // The path is a filesystem value the operator's arguments chose,
    // not a spelling the daemon made itself - the display-escape
    // contract applies (a newline would forge a reply line), the
    // same way the legacy `status` command escapes it.
    let _ = writeln!(
        out,
        "config {}",
        crate::display_escape::escape_display(ctx.info.config_path.as_deref().unwrap_or("(none)"))
    );
    if let Some(d) = ctx.info.config_dialect.as_deref() {
        let _ = writeln!(out, "config-dialect {}", d);
        // Keep `show status` in lock-step with `status`: both surface
        // the config-dialect line when a translated dialect is loaded.
    }
    let _ = writeln!(out, "uptime-secs {}", ctx.started.elapsed().as_secs());
    let _ = writeln!(out, "sessions {} established {}", sessions, established);
    let _ = writeln!(out, "rib-entries {}", rib_len);
    for (kind, (n, e)) in &by_kind {
        let _ = writeln!(out, "  kind={} total={} established={}", kind, n, e);
    }
    let _ = writeln!(
        out,
        "memory rss-bytes={} vsize-bytes={}",
        crate::sysinfo::fmt_bytes(mem.rss_bytes),
        crate::sysinfo::fmt_bytes(mem.vsize_bytes)
    );
    for line in (ctx.status_lines)() {
        let _ = writeln!(out, "{line}");
    }
    out
}

/// `show sessions [directions] [detail]` - one line per neighbour
/// (or per direction), plus an optional multi-line deep dive per row
/// when `detail` is set. The one-line shape extends the legacy
/// `sessions` command with the `name=` / `direction=` identity fields
/// and the `transitions=` / `uptime-ms=` / `last-error=` /
/// `last-error-at-ms=` fields.
fn render_show_sessions(ctx: &ShowCtx<'_>, directions: bool, detail: bool) -> String {
    let (summaries, idents) = {
        let idents = ctx.session_idents.lock().unwrap();
        let router = ctx.router.read().unwrap();
        (router.session_summaries(), idents.clone())
    };
    let rows = session_rows(&summaries, &idents, directions);
    let mut out = String::with_capacity(rows.len() * 160);
    for row in &rows {
        write_session_summary_line(&mut out, row, true);
        if detail {
            render_session_detail(&mut out, &row.summary);
        }
    }
    out
}

/// One `#<handle> name=... direction=... ...` line - the shared wire shape
/// of the legacy `sessions` command and the `show sessions` family.
/// `extended` adds the `transitions=` / `uptime-ms=` / `last-error=`
/// / `last-keepalive-rx-ms=` fields the `show` views carry.
pub fn write_session_summary_line(out: &mut String, row: &SessionRow, extended: bool) {
    let s = &row.summary;
    // The configured name is operator input: it reaches the reply
    // through the display escape so a newline or a non-ASCII glyph
    // cannot forge or break the line (see `display_escape`).
    let _ = write!(
        out,
        "#{handle} name={name} ",
        handle = s.handle.0,
        name = crate::display_escape::escape_display(&row.name),
    );
    if let Some(direction) = row.direction {
        let _ = write!(out, "direction={d} ", d = direction.as_str());
    }
    let _ = write!(
        out,
        "kind={kind} local-as={la} peer-as={pa} \
         state={state} established={est} peer-id={id} \
         hold-time={hold} adj-rib-in={ar} \
         updates-rx={urx} updates-tx={utx}",
        kind = s.kind,
        la = s.local_as.0,
        pa = s.peer_as.0,
        state = s.state,
        est = s.established,
        id = s
            .peer_bgp_id
            .map(|i| i.to_string())
            .unwrap_or_else(|| "-".into()),
        hold = s.negotiated_hold_time,
        ar = s.adj_rib_in_len,
        urx = s.updates_received,
        utx = s.updates_sent,
    );
    if extended {
        let _ = write!(
            out,
            " transitions={tr} uptime-ms={up} \
             last-error={err} last-error-at-ms={err_at} \
             last-keepalive-rx-ms={ka_rx}",
            tr = s.stats.state_transitions,
            up = s.uptime_ms,
            err = s.stats.last_error.as_str(),
            err_at = s.stats.last_error_at_ms,
            ka_rx = s.stats.last_keepalive_received_ms,
        );
    }
    out.push('\n');
}

/// `show session <name | handle>` - deep dive for one session. A name
/// resolves through the merged neighbour view to the live direction;
/// a handle must name a live session. Returns an error line when the
/// target does not match a configured session.
fn render_show_session(ctx: &ShowCtx<'_>, target: &str) -> String {
    let (summaries, idents) = {
        let idents = ctx.session_idents.lock().unwrap();
        let router = ctx.router.read().unwrap();
        (router.session_summaries(), idents.clone())
    };
    let handle = match resolve_session_target(&summaries, &idents, target) {
        Ok(h) => h,
        Err(msg) => return format!("error: {msg}"),
    };
    let Some(s) = summaries.iter().find(|s| s.handle.0 == handle) else {
        return format!("error: no session with handle {handle}");
    };
    let rows = session_rows(&summaries, &idents, false);
    let name = rows
        .iter()
        .find(|r| r.summary.handle.0 == handle)
        .map(|r| r.name.clone())
        .unwrap_or_else(|| format!("{}{}", s.kind, s.handle.0));
    let mut out = String::with_capacity(384);
    let _ = writeln!(out, "handle {}", s.handle.0);
    let _ = writeln!(out, "name {}", crate::display_escape::escape_display(&name));
    let _ = writeln!(out, "kind {}", s.kind);
    let _ = writeln!(out, "local-as {}", s.local_as.0);
    let _ = writeln!(out, "peer-as {}", s.peer_as.0);
    let _ = writeln!(out, "state {}", s.state);
    let _ = writeln!(out, "established {}", s.established);
    if let Some(id) = s.peer_bgp_id {
        let _ = writeln!(out, "peer-bgp-id {}", id);
    }
    let _ = writeln!(out, "negotiated-hold-time {}", s.negotiated_hold_time);
    let _ = writeln!(out, "adj-rib-in {}", s.adj_rib_in_len);
    let _ = writeln!(out, "updates-received {}", s.updates_received);
    let _ = writeln!(out, "updates-sent {}", s.updates_sent);
    render_session_detail(&mut out, s);
    out
}

/// `show routes count` - Loc-RIB size grouped by `Route::protocol`.
/// Mirrors BIRD `show route count` and FRR `show ip route summary`.
fn render_show_routes_count(ctx: &ShowCtx<'_>) -> String {
    // The counts read through the shared Loc-RIB handle (per-family
    // shard locks) - no router lock, no wait behind the writer's
    // tick, and no walk over the table: the shards maintain the
    // per-protocol totals at install time, so a full-table count
    // answers in O(families + protocols) instead of cloning every
    // route.
    let by_proto = ctx.rib.paths_len_by_protocol();
    let total: u64 = by_proto.values().sum();
    let mut out = String::with_capacity(128);
    let _ = writeln!(out, "total {}", total);
    for (proto, n) in &by_proto {
        let _ = writeln!(out, "  proto={} routes={}", proto, n);
    }
    out
}

/// `show memory` - process RSS and virtual size. Returns "unknown"
/// on platforms without a discoverable value (matches BIRD's
/// `show memory` "not available" stance).
fn render_show_memory(ctx: &ShowCtx<'_>) -> String {
    let mem = crate::sysinfo::process_memory();
    let mut out = String::with_capacity(96);
    let _ = writeln!(out, "uptime-secs {}", ctx.started.elapsed().as_secs());
    let _ = writeln!(
        out,
        "rss-bytes {}",
        crate::sysinfo::fmt_bytes(mem.rss_bytes)
    );
    let _ = writeln!(
        out,
        "vsize-bytes {}",
        crate::sysinfo::fmt_bytes(mem.vsize_bytes)
    );
    out
}

/// Multi-line detail block appended under a session line in `show
/// sessions detail` and rendered standalone in `show session <h>`.
fn render_session_detail(out: &mut String, s: &SessionSummary) {
    let _ = writeln!(
        out,
        "  stats: established-at-ms={} uptime-ms={} last-transition-at-ms={} \
         state-transitions={}",
        s.stats.established_at_ms,
        s.uptime_ms,
        s.stats.last_transition_at_ms,
        s.stats.state_transitions,
    );
    let _ = writeln!(
        out,
        "  last-error: kind={} at-ms={}",
        s.stats.last_error.as_str(),
        s.stats.last_error_at_ms,
    );
    let _ = writeln!(
        out,
        "  last-keepalive-rx-ms={}",
        s.stats.last_keepalive_received_ms,
    );
    // draft-walton-bgp-hostname-capability-02 and
    // draft-abraitis-bgp-version-capability-18: name the peer and its
    // software so an operator can audit the mix without packet capture.
    // Both strings are peer-supplied, so they reach the reply through
    // the display escape - the peer sees its own odd bytes reflected
    // as `\u{...}` spellings instead of forging lines or glyphs.
    if let Some((hostname, domain)) = &s.peer_fqdn {
        let fqdn = if domain.is_empty() {
            hostname.clone()
        } else {
            format!("{hostname}.{domain}")
        };
        let _ = writeln!(
            out,
            "  peer-fqdn {}",
            crate::display_escape::escape_display(&fqdn)
        );
    }
    if let Some(version) = &s.peer_software_version {
        let _ = writeln!(
            out,
            "  peer-software-version {}",
            crate::display_escape::escape_display(version)
        );
    }
    // Full per-PDU BGP message breakdown (BIRD `show protocols all
    // <name>` parity). OSPF and Babel sessions carry a zeroed
    // PeerMessageStats - the line still prints so the surface stays
    // uniform across protocol kinds (an operator grepping for
    // `messages:` does not have to special-case non-BGP rows).
    let m = &s.message_stats;
    let _ = writeln!(
        out,
        "  messages: open rx={} tx={} update rx={} tx={} \
         notification rx={} tx={} keepalive rx={} tx={} \
         route-refresh rx={} tx={}",
        m.open_received,
        m.open_sent,
        m.update_received,
        m.update_sent,
        m.notification_received,
        m.notification_sent,
        m.keepalive_received,
        m.keepalive_sent,
        m.route_refresh_received,
        m.route_refresh_sent,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::DaemonInfo;
    use lr_core::addr::Asn;
    use lr_router::{DefaultRouter, RouterInstance as _, SessionConfig};
    use std::sync::{Arc, RwLock};

    /// Split a drained output buffer into individual BGP messages
    /// (marker + 2-byte length framing). Drains can coalesce messages
    /// exactly like TCP does; the in-test wire feeds per message.
    fn split_bgp_messages(buf: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 19 <= buf.len() {
            let len = u16::from_be_bytes([buf[i + 16], buf[i + 17]]) as usize;
            let end = i + len;
            if end > buf.len() || buf[i..i + 16].iter().any(|b| *b != 0xff) {
                break; // torn tail or garbage - buffer like TCP would
            }
            out.push(buf[i..end].to_vec());
            i = end;
        }
        out
    }

    /// Build a `ShowCtx` from a stack-allocated status-lines closure.
    /// The closure is wrapped in an `Arc` so the `ShowCtx` borrows a
    /// real `Arc<dyn Fn()...>` like the daemon's runtime API thread.
    fn ctx<'a>(
        router: &'a Arc<RwLock<DefaultRouter>>,
        rib: &'a Arc<lr_rib::LocRib>,
        info: &'a DaemonInfo,
        status_lines: &'a Arc<dyn Fn() -> Vec<String> + Send + Sync>,
        started: std::time::Instant,
    ) -> ShowCtx<'a> {
        static IDENTS: std::sync::OnceLock<SessionIdents> = std::sync::OnceLock::new();
        static VIEWS: std::sync::OnceLock<Arc<crate::proto_views::ProtoViews>> =
            std::sync::OnceLock::new();
        ShowCtx {
            info,
            router,
            rib,
            status_lines,
            session_idents: IDENTS
                .get_or_init(|| Arc::new(std::sync::Mutex::new(Default::default()))),
            protocol_views: VIEWS.get_or_init(|| Arc::new(crate::proto_views::ProtoViews::new())),
            started,
        }
    }

    fn make_router_with_session() -> Arc<RwLock<DefaultRouter>> {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        {
            let mut r = router.write().unwrap();
            r.add_session(SessionConfig::bgp(
                Asn(64512),
                Asn(64513),
                lr_core::addr::RouterId::from_v4([10, 0, 0, 1]),
            ))
            .unwrap();
            r.originate(
                lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
                Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            );
        }
        router
    }

    /// The config path is a filesystem value the operator's arguments
    /// chose; a newline in it must not forge a reply line. The
    /// legacy `status` command escapes it - `show status` did not.
    #[test]
    fn show_status_escapes_the_config_path() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: Some("/etc/lr/a\u{a}daemon.lr".into()),
            config_dialect: None,
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show status", &cx).expect("show status matched");
        assert!(
            body.contains("config /etc/lr/a\\u{a}daemon.lr"),
            "the newline must arrive as an escape, not a forged line: {body}"
        );
        assert!(
            !body.lines().any(|line| line.trim() == "daemon.lr"),
            "a raw newline would forge a reply line: {body}"
        );
    }

    #[test]
    fn dispatch_returns_none_for_non_show_command() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        assert!(dispatch("status", &cx).is_none());
        assert!(dispatch("sessions", &cx).is_none());
        assert!(dispatch("routes", &cx).is_none());
        assert!(dispatch("shutdown", &cx).is_none());
    }

    #[test]
    fn show_status_renders_extended_fields() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show status", &cx).expect("show status matched");
        assert!(body.contains("version test"), "body: {body}");
        assert!(body.contains("sessions 1 established 0"), "body: {body}");
        assert!(body.contains("rib-entries 1"), "body: {body}");
        assert!(
            body.contains("kind=bgp total=1 established=0"),
            "body: {body}"
        );
        assert!(body.contains("memory rss-bytes="), "body: {body}");
        // No dialect stamped -> no deprecation line.
        assert!(
            !body.contains("config-deprecation"),
            "no deprecation without a dialect: {body}"
        );
        assert!(
            !body.contains("config-dialect"),
            "no dialect line without a dialect: {body}"
        );
    }

    /// `show status` stamps the resolved dialect of the loaded config
    /// so an operator inspecting a running daemon sees which dialect
    /// it is running on. The TOML deprecation window closed when the
    /// dialect stopped loading, so the stamp never carries a
    /// deprecation note with it - the assertions below pin that
    /// absence as well as the stamp itself.
    #[test]
    fn show_status_stamps_the_dialect() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: Some("/etc/lr/daemon.lr".into()),
            config_dialect: Some("lr".into()),
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show status", &cx).expect("show status matched");
        assert!(
            body.contains("config-dialect lr"),
            "dialect stamped: {body}"
        );
        // The TOML deprecation window closed when the dialect stopped
        // loading; a stale `config-deprecation` line would claim a
        // deprecation that can no longer occur.
        assert!(
            !body.contains("config-deprecation"),
            "no deprecation line post-removal: {body}"
        );
    }

    /// The native `.lr` DSL stamps the dialect without a deprecation
    /// line - it is the migration target, not the deprecated dialect.
    #[test]
    fn show_status_dsl_dialect_has_no_deprecation() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: Some("/etc/lr/daemon.lr".into()),
            config_dialect: Some("lr".into()),
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show status", &cx).expect("show status matched");
        assert!(
            body.contains("config-dialect lr"),
            "dialect stamped: {body}"
        );
        assert!(
            !body.contains("config-deprecation"),
            "DSL has no deprecation: {body}"
        );
    }

    /// `uptime-ms=` must read as an age that grows with the router's
    /// logical clock, not the establishment timestamp: the one-line
    /// summary previously printed `established_at_ms` under the
    /// `uptime-ms=` label, so a session established at tick 0 showed
    /// `uptime-ms=0` forever while the detail view showed the same
    /// number under `established-at-ms=`.
    #[test]
    fn show_sessions_uptime_grows_with_the_clock() {
        // Two-router OPEN/KEEPALIVE handshake so the session really
        // latches `established_at_ms` (at the default logical now, 0).
        let a = Arc::new(RwLock::new({
            let mut r = DefaultRouter::new();
            r.set_ebgp_requires_policy(false);
            r
        }));
        let mut b = DefaultRouter::new();
        b.set_ebgp_requires_policy(false);
        let (ha, hb);
        {
            let mut a = a.write().unwrap();
            ha = a
                .add_session(SessionConfig::bgp(
                    Asn(64512),
                    Asn(64513),
                    lr_core::addr::RouterId::from_v4([10, 0, 0, 1]),
                ))
                .unwrap();
            hb = b
                .add_session(SessionConfig::bgp(
                    Asn(64513),
                    Asn(64512),
                    lr_core::addr::RouterId::from_v4([10, 0, 0, 2]),
                ))
                .unwrap();
            a.start_session(ha).unwrap();
            b.start_session(hb).unwrap();
            // Wire the handshake: each side drains, the other feeds.
            // The arrival time is threaded through `feed_input_at` the
            // way the reactor does, so the establishment latches a
            // real timestamp (time 0 is the "never established"
            // sentinel in `SessionStats::uptime_ms`).
            for _ in 0..4 {
                let out_a = a.drain_output(ha);
                for msg in split_bgp_messages(&out_a) {
                    b.feed_input_at(hb, &msg, 1_000, 0).unwrap();
                }
                let out_b = b.drain_output(hb);
                for msg in split_bgp_messages(&out_b) {
                    a.feed_input_at(ha, &msg, 1_000, 0).unwrap();
                }
            }
        }
        // Advance the logical clock five seconds past the latch.
        a.write().unwrap().tick(lr_core::time::Instant(6_000));
        let rib = a.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(&a, &rib, &info, &status_lines, std::time::Instant::now());
        let body = dispatch("show sessions", &cx).expect("show sessions matched");
        // The age (5000) is the uptime; the establishment timestamp
        // (0) stays where it belongs - under established-at-ms in the
        // detail block.
        assert!(body.contains("uptime-ms=5000"), "body: {body}");
        assert!(!body.contains("uptime-ms=0"), "body: {body}");
        let detail = dispatch("show sessions detail", &cx).expect("detail matched");
        assert!(
            detail.contains("established-at-ms=1000 uptime-ms=5000"),
            "detail: {detail}"
        );
    }

    #[test]
    fn show_sessions_extends_legacy_output() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show sessions", &cx).expect("show sessions matched");
        // Legacy fields preserved.
        assert!(body.contains("kind=bgp"), "body: {body}");
        assert!(body.contains("local-as=64512"), "body: {body}");
        assert!(body.contains("peer-as=64513"), "body: {body}");
        // New issue #52 fields present.
        assert!(body.contains("transitions="), "body: {body}");
        assert!(body.contains("uptime-ms="), "body: {body}");
        assert!(body.contains("last-error="), "body: {body}");
        assert!(body.contains("last-error-at-ms="), "body: {body}");
        assert!(body.contains("last-keepalive-rx-ms="), "body: {body}");
    }

    /// One OPEN + KEEPALIVE exchange between `a[h]` and `b[hb]`,
    /// leaving `a[h]` Established - the same wire-level dance the
    /// `lr-router` instance tests use, minus the assertions.
    fn establish_bgp_pair(
        a: &mut DefaultRouter,
        h: lr_router::SessionHandle,
        b: &mut DefaultRouter,
        hb: lr_router::SessionHandle,
    ) {
        use lr_router::RouterInstance as _;
        a.start_session(h).unwrap();
        b.start_session(hb).unwrap();
        let a_open = a.drain_output(h);
        let b_open = b.drain_output(hb);
        a.feed_input(h, &b_open).unwrap();
        b.feed_input(hb, &a_open).unwrap();
        let a_keepalive = a.drain_output(h);
        let b_keepalive = b.drain_output(hb);
        a.feed_input(h, &b_keepalive).unwrap();
        b.feed_input(hb, &a_keepalive).unwrap();
    }

    /// A `ShowCtx` whose ident map the test owns. The shared `ctx`
    /// helper's OnceLock map does not fit pairing tests, which need
    /// per-test identity.
    fn owned_ident_ctx<'a>(
        router: &'a Arc<RwLock<DefaultRouter>>,
        rib: &'a Arc<lr_rib::LocRib>,
        info: &'a DaemonInfo,
        status_lines: &'a Arc<dyn Fn() -> Vec<String> + Send + Sync>,
        idents: &'a SessionIdents,
    ) -> ShowCtx<'a> {
        static VIEWS: std::sync::OnceLock<Arc<crate::proto_views::ProtoViews>> =
            std::sync::OnceLock::new();
        ShowCtx {
            info,
            router,
            rib,
            status_lines,
            session_idents: idents,
            protocol_views: VIEWS.get_or_init(|| Arc::new(crate::proto_views::ProtoViews::new())),
            started: std::time::Instant::now(),
        }
    }

    /// Build the bidirectional-pair fixture: router `a` carries the
    /// outbound session (`outbound`, never started - it lost the
    /// RFC 4271 section 6.8 collision and the connector is holding off) and
    /// the challenger slot (`inbound`, Established against `b`).
    /// Both carry the configured name `transit-a` under the outbound
    /// handle's pair key.
    #[allow(clippy::type_complexity)]
    fn bidirectional_fixture() -> (
        Arc<RwLock<DefaultRouter>>,
        Arc<lr_rib::LocRib>,
        DaemonInfo,
        Arc<dyn Fn() -> Vec<String> + Send + Sync>,
        SessionIdents,
        lr_router::SessionHandle,
        lr_router::SessionHandle,
    ) {
        use crate::show::{SessionDirection, SessionIdent};

        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let peer = Arc::new(RwLock::new(DefaultRouter::new()));
        let outbound = router
            .write()
            .unwrap()
            .add_session(SessionConfig::bgp(
                Asn(64512),
                Asn(64513),
                lr_core::addr::RouterId::from_v4([10, 0, 0, 1]),
            ))
            .unwrap();
        let inbound = router
            .write()
            .unwrap()
            .add_session(SessionConfig::bgp(
                Asn(64512),
                Asn(64513),
                lr_core::addr::RouterId::from_v4([10, 0, 0, 1]),
            ))
            .unwrap();
        let peer_session = peer
            .write()
            .unwrap()
            .add_session(SessionConfig::bgp(
                Asn(64513),
                Asn(64512),
                lr_core::addr::RouterId::from_v4([10, 0, 0, 2]),
            ))
            .unwrap();
        establish_bgp_pair(
            &mut router.write().unwrap(),
            inbound,
            &mut peer.write().unwrap(),
            peer_session,
        );
        let idents: SessionIdents = Arc::new(std::sync::Mutex::new(
            [
                (
                    outbound.0,
                    SessionIdent {
                        name: "transit-a".into(),
                        direction: SessionDirection::Outbound,
                        pair: outbound.0,
                    },
                ),
                (
                    inbound.0,
                    SessionIdent {
                        name: "transit-a".into(),
                        direction: SessionDirection::Inbound,
                        pair: outbound.0,
                    },
                ),
            ]
            .into_iter()
            .collect(),
        ));
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        };
        (
            router,
            rib,
            info,
            Arc::new(Vec::new),
            idents,
            outbound,
            inbound,
        )
    }

    #[test]
    fn show_sessions_merges_a_bidirectional_pair_into_one_row() {
        let (router, rib, info, status_lines, idents, _outbound, _inbound) =
            bidirectional_fixture();
        let cx = owned_ident_ctx(&router, &rib, &info, &status_lines, &idents);

        let body = dispatch("show sessions", &cx).expect("show sessions matched");
        assert_eq!(
            body.lines().count(),
            1,
            "the pair renders as one neighbour row; body:\n{body}"
        );
        assert!(
            body.contains("name=transit-a"),
            "the row carries the configured name; body: {body}"
        );
        assert!(
            body.contains("state=Established"),
            "the row reports the live direction; body: {body}"
        );
        assert!(
            body.contains("direction=in"),
            "the row names the live side; body: {body}"
        );
        assert!(
            !body.contains("state=Idle"),
            "the collision loser's state is not a second row; body: {body}"
        );

        // The `directions` view splits the pair apart again.
        let body =
            dispatch("show sessions directions", &cx).expect("show sessions directions matched");
        assert_eq!(
            body.lines().count(),
            2,
            "one row per direction; body:\n{body}"
        );
        assert!(
            body.contains("direction=out"),
            "the outbound row is present; body: {body}"
        );
        assert!(
            body.contains("state=Idle"),
            "the outbound direction's real state is visible again; body: {body}"
        );
    }

    #[test]
    fn show_session_resolves_the_configured_name() {
        let (router, rib, info, status_lines, idents, _outbound, inbound) = bidirectional_fixture();
        let cx = owned_ident_ctx(&router, &rib, &info, &status_lines, &idents);

        let body = dispatch("show session transit-a", &cx).expect("show session matched");
        assert!(
            body.contains(&format!("handle {}", inbound.0)),
            "the name resolves to the live direction's handle; body: {body}"
        );
        assert!(
            body.contains("name transit-a"),
            "the deep dive carries the name; body: {body}"
        );

        // An ambiguous name (two neighbours sharing it) refuses and
        // names the candidates rather than guessing. The third session
        // forms its own pair under the same configured name.
        let third = router
            .write()
            .unwrap()
            .add_session(SessionConfig::bgp(
                Asn(64512),
                Asn(64514),
                lr_core::addr::RouterId::from_v4([10, 0, 0, 1]),
            ))
            .unwrap();
        idents.lock().unwrap().insert(
            third.0,
            crate::show::SessionIdent {
                name: "transit-a".into(),
                direction: crate::show::SessionDirection::Outbound,
                pair: third.0,
            },
        );
        let body = dispatch("show session transit-a", &cx).expect("show session matched");
        assert!(
            body.contains("ambiguous session name"),
            "a name matching two neighbours is refused; body: {body}"
        );
    }

    #[test]
    fn show_sessions_detail_appends_stats_block() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show sessions detail", &cx).expect("show sessions detail matched");
        assert!(body.contains("stats: established-at-ms="), "body: {body}");
        assert!(body.contains("last-error: kind="), "body: {body}");
        assert!(body.contains("last-keepalive-rx-ms="), "body: {body}");
    }

    #[test]
    fn show_session_handle_renders_deep_dive() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show session 1", &cx).expect("show session matched");
        assert!(body.contains("handle 1"), "body: {body}");
        assert!(body.contains("kind bgp"), "body: {body}");
        assert!(body.contains("negotiated-hold-time"), "body: {body}");
        assert!(body.contains("stats: established-at-ms="), "body: {body}");
        assert!(body.contains("last-keepalive-rx-ms="), "body: {body}");
    }

    #[test]
    fn show_session_unknown_handle_reports_error() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show session 999", &cx).expect("show session matched");
        assert!(
            body.contains("error: no session with handle 999"),
            "body: {body}"
        );
    }

    #[test]
    fn show_routes_count_groups_by_protocol() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show routes count", &cx).expect("show routes count matched");
        // The originated route is local - its `protocol` field is
        // whatever `Route::protocol` the router assigns to originated
        // routes; the count surface is what we are testing here, not
        // the protocol mapping.
        assert!(body.contains("total 1"), "body: {body}");
        assert!(body.contains("proto="), "body: {body}");
    }

    #[test]
    fn show_memory_renders_uptime_and_rss() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show memory", &cx).expect("show memory matched");
        assert!(body.contains("uptime-secs "), "body: {body}");
        assert!(body.contains("rss-bytes "), "body: {body}");
        assert!(body.contains("vsize-bytes "), "body: {body}");
    }

    #[test]
    fn show_unknown_subcommand_returns_error() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show bogus", &cx).expect("show bogus matched (as error)");
        assert!(
            body.contains("error: unknown show sub-command 'bogus'"),
            "body: {body}"
        );
    }

    #[test]
    fn show_session_non_numeric_handle_returns_error() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        };
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show session not-a-number", &cx).expect("show session matched");
        assert!(
            body.contains("error: no session with handle or name 'not-a-number'"),
            "an unknown session name reports the resolver error; body: {body}"
        );
    }

    fn make_router_with_protocols() -> Arc<RwLock<DefaultRouter>> {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        {
            let mut r = router.write().unwrap();
            r.add_session(SessionConfig::bgp(
                Asn(64512),
                Asn(64513),
                lr_core::addr::RouterId::from_v4([10, 0, 0, 1]),
            ))
            .unwrap();
            r.add_session(SessionConfig::ospfv2(
                lr_core::addr::RouterId::from_v4([10, 0, 0, 1]),
                0,
            ))
            .unwrap();
            r.add_session(SessionConfig::babel(lr_core::addr::IpAddr::V4([
                192, 0, 2, 1,
            ])))
            .unwrap();
            r.originate(
                lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
                Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            );
        }
        router
    }

    fn test_info() -> DaemonInfo {
        DaemonInfo {
            version: "test".into(),
            local_as: 64512,
            peer_as: 64513,
            router_id: "10.0.0.1".into(),
            config_path: None,
            config_dialect: None,
        }
    }

    #[test]
    fn show_route_renders_best_path() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = test_info();
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show route", &cx).expect("show route matched");
        assert!(body.contains("203.0.113.0/24"), "body: {body}");
        assert!(body.contains("family=1/1"), "body: {body}");
        assert!(body.contains("proto=bgp"), "body: {body}");
        assert!(body.contains("via=192.0.2.1"), "body: {body}");
    }

    #[test]
    fn show_route_all_marks_the_best_path() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = test_info();
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show route all", &cx).expect("show route all matched");
        assert!(body.contains("best=true"), "body: {body}");
    }

    /// A BGP route carrying the live attribute bag renders its path
    /// attributes on the `show route` line: the AS list (a sequence
    /// and a set), the origin, LOCAL_PREF, MED and the community
    /// sets. Without the tail an operator cannot read what a peer
    /// advertised short of an offline MRT dump.
    #[test]
    fn show_route_carries_the_live_path_attributes() {
        use lr_bgp::path::{
            AsPath, AsPathSegment, AsPathType, AttrType, Community, LargeCommunity, LocalPref, Med,
            Origin, OriginKind, PathAttrFlags, PathAttribute, PathAttributes,
        };
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        // The bag a session's Adj-RIB-In produces: a two-AS sequence
        // plus an AS set, IGP origin, LOCAL_PREF, MED, a custom and a
        // well-known community, and one large community.
        let mut path =
            AsPath::from_sequence([lr_core::addr::Asn(64512), lr_core::addr::Asn(65001)]);
        path.segments.push(AsPathSegment {
            kind: AsPathType::Set,
            ases: vec![lr_core::addr::Asn(65002), lr_core::addr::Asn(65003)],
        });
        let wk = PathAttrFlags::new().set_transitive(true);
        let mut bag = PathAttributes::new();
        bag.insert(PathAttribute::new(wk, AttrType::AsPath, path.encode_4()));
        bag.insert(PathAttribute::new(
            wk,
            AttrType::Origin,
            Origin::new(OriginKind::Igp).encode().to_vec(),
        ));
        bag.insert(PathAttribute::new(
            wk,
            AttrType::LocalPref,
            LocalPref(100).encode().to_vec(),
        ));
        bag.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true),
            AttrType::MultiExitDisc,
            Med(10).encode().to_vec(),
        ));
        bag.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true).set_transitive(true),
            AttrType::Communities,
            Community::encode_set(&[Community::new(65000, 1), Community::NO_EXPORT]),
        ));
        bag.insert(PathAttribute::new(
            PathAttrFlags::new().set_optional(true).set_transitive(true),
            AttrType::LargeCommunities,
            LargeCommunity::encode_set(&[LargeCommunity::new(65000, 1, 2)]),
        ));
        let route = Route {
            key: lr_core::rib::RouteKey::new(
                Prefix::new_v4([198, 51, 100, 0], 24),
                lr_core::nlri::NlriFamily::IPV4_UNICAST,
            ),
            origin: lr_core::rib::RouteOrigin { proto: 0, peer: 1 },
            protocol: Protocol::Bgp,
            preference: lr_core::rib::Preference::new(20, 0),
            next_hop: Some(IpAddr::V4([192, 0, 2, 1])),
            attributes: bag.into(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        rib.install(route);
        let info = test_info();
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show route 198.51.100.0/24", &cx).expect("show route matched");
        assert!(
            body.contains(
                "as-path=64512,65001,{65002,65003} origin=igp local-pref=100 med=10 \
                 communities=65000:1,no-export large-communities=65000:1:2"
            ),
            "body: {body}"
        );
        // The originated 203.0.113.0/24 row carries no BGP bag: its
        // line stays free of the tail.
        let body2 = dispatch("show route 203.0.113.0/24", &cx).expect("show route 2 matched");
        assert!(!body2.contains("as-path="), "body2: {body2}");
    }

    #[test]
    fn show_route_filters_by_prefix_and_protocol() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = test_info();
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show route 203.0.113.0/24", &cx).expect("show route prefix");
        assert!(body.contains("203.0.113.0/24"), "body: {body}");
        let body = dispatch("show route protocol bgp", &cx).expect("show route protocol");
        assert!(body.contains("203.0.113.0/24"), "body: {body}");
        // The daemon's own spelling - the `proto=` token the `routes`
        // line prints - selects the same routes as the BIRD name, so
        // an operator can paste what they just read.
        let body = dispatch("show route protocol Bgp", &cx).expect("show route protocol Bgp");
        assert!(body.contains("203.0.113.0/24"), "body: {body}");
        // A spelling neither surface prints selects nothing (the
        // same empty view FRR's `show ip route` gives an unknown
        // kind), not a case-folded match.
        let body = dispatch("show route protocol BGP", &cx).expect("show route protocol BGP");
        assert!(!body.contains("203.0.113.0/24"), "body: {body}");
        let body = dispatch("show route 198.51.100.0/24", &cx).expect("show route missing");
        assert!(body.contains("error: no route for"), "body: {body}");
    }

    #[test]
    fn show_protocols_lists_every_protocol() {
        let router = make_router_with_protocols();
        let rib = router.read().unwrap().rib_handle();
        let info = test_info();
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show protocols", &cx).expect("show protocols matched");
        assert!(body.contains("proto=bgp"), "body: {body}");
        assert!(body.contains("proto=ospf"), "body: {body}");
        assert!(body.contains("proto=babel"), "body: {body}");
        let body = dispatch("show protocols ospf", &cx).expect("show protocols ospf");
        assert!(body.contains("name=ospf"), "body: {body}");
        assert!(!body.contains("proto=babel"), "filtered: {body}");
    }

    #[test]
    fn show_ospf_summary_and_empty_neighbors() {
        let router = make_router_with_protocols();
        let rib = router.read().unwrap().rib_handle();
        let info = test_info();
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show ospf", &cx).expect("show ospf matched");
        assert!(body.contains("protocol=ospf"), "body: {body}");
        assert!(body.contains("router-id=10.0.0.1"), "body: {body}");
        assert!(body.contains("area=0.0.0.0"), "body: {body}");
        let body = dispatch("show ospf neighbors", &cx).expect("show ospf neighbors");
        assert!(body.contains("no-ospf-neighbors"), "body: {body}");
        let body = dispatch("show ospf lsadb", &cx).expect("show ospf lsadb");
        assert!(body.trim().is_empty(), "empty LSDB renders nothing: {body}");
    }

    #[test]
    fn show_ospf_interface_uses_published_views() {
        let router = make_router_with_protocols();
        let rib = router.read().unwrap().rib_handle();
        let info = test_info();
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let views = Arc::new(crate::proto_views::ProtoViews::new());
        views.publish_ospf(OspfViews {
            present: true,
            protocol: "ospf",
            router_id: lr_core::addr::RouterId::from_v4([10, 0, 0, 1]).as_u32(),
            now_ms: 5_000,
            interfaces: vec![OspfIfaceView {
                name: "eth0".into(),
                area: 0,
                state: "PointToPoint".into(),
                network_type: "point-to-point".into(),
                cost: 10,
                priority: 1,
                hello_interval: 10,
                dead_interval: 40,
                rxmt_interval_ms: 5_000,
                dr: 0,
                bdr: 0,
                addresses: vec!["192.0.2.1".into()],
                last_hello_ms: 4_000,
                heard: vec![OspfHeardView {
                    router_id: lr_core::addr::RouterId::from_v4([10, 0, 0, 2]).as_u32(),
                    address: "192.0.2.2".into(),
                    priority: 1,
                    stated_dr: 0,
                    stated_bdr: 0,
                    last_ms: 3_000,
                    bidirectional: true,
                    session: None,
                }],
            }],
        });
        let idents: SessionIdents = Arc::new(std::sync::Mutex::new(Default::default()));
        let cx = ShowCtx {
            info: &info,
            router: &router,
            rib: &rib,
            status_lines: &status_lines,
            session_idents: &idents,
            protocol_views: &views,
            started: std::time::Instant::now(),
        };
        let body = dispatch("show ospf interface", &cx).expect("show ospf interface");
        assert!(body.contains("interface=eth0"), "body: {body}");
        assert!(body.contains("neighbor=10.0.0.2"), "body: {body}");
        assert!(body.contains("dead-ms=38000"), "dead-ms: {body}");
        let body = dispatch("show ospf neighbors", &cx).expect("show ospf neighbors");
        assert!(body.contains("state=2-Way"), "body: {body}");
        assert!(body.contains("interface=eth0"), "body: {body}");
    }

    #[test]
    fn show_babel_summary_and_empty_views() {
        let router = make_router_with_protocols();
        let rib = router.read().unwrap().rib_handle();
        let info = test_info();
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show babel", &cx).expect("show babel matched");
        assert!(body.contains("protocol=babel"), "body: {body}");
        let body = dispatch("show babel neighbors", &cx).expect("show babel neighbors");
        assert!(body.contains("no-babel-neighbors"), "body: {body}");
        let body = dispatch("show babel entries", &cx).expect("show babel entries");
        assert!(body.contains("no-babel-routes"), "body: {body}");
    }

    #[test]
    fn show_babel_interfaces_uses_published_views() {
        let router = make_router_with_protocols();
        let rib = router.read().unwrap().rib_handle();
        let info = test_info();
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let views = Arc::new(crate::proto_views::ProtoViews::new());
        views.publish_babel(crate::proto_views::BabelViews {
            present: true,
            now_ms: 2_000,
            interfaces: vec![crate::proto_views::BabelIfaceView {
                name: "eth0".into(),
                session: 3,
                hello_interval_ms: 1_000,
                update_interval_ms: 3_000,
                rxcost: 96,
                rtt_cost: 0,
                link_up: true,
                if_index: 2,
                local_addresses: vec!["fe80::1".into()],
                next_hop_v4: None,
                next_hop_v6: None,
            }],
        });
        let idents: SessionIdents = Arc::new(std::sync::Mutex::new(Default::default()));
        let cx = ShowCtx {
            info: &info,
            router: &router,
            rib: &rib,
            status_lines: &status_lines,
            session_idents: &idents,
            protocol_views: &views,
            started: std::time::Instant::now(),
        };
        let body = dispatch("show babel interfaces", &cx).expect("show babel interfaces");
        assert!(body.contains("interface=eth0"), "body: {body}");
        assert!(body.contains("link=up"), "body: {body}");
    }

    #[test]
    fn show_ospf_reports_not_running_without_ospf() {
        let router = make_router_with_session();
        let rib = router.read().unwrap().rib_handle();
        let info = test_info();
        let status_lines: Arc<dyn Fn() -> Vec<String> + Send + Sync> = Arc::new(Vec::new);
        let cx = ctx(
            &router,
            &rib,
            &info,
            &status_lines,
            std::time::Instant::now(),
        );
        let body = dispatch("show ospf", &cx).expect("show ospf matched");
        assert!(body.contains("error: OSPF is not running"), "body: {body}");
        let body = dispatch("show babel", &cx).expect("show babel matched");
        assert!(body.contains("error: Babel is not running"), "body: {body}");
    }

    /// A session whose configured name and peer-supplied strings carry
    /// characters that would break the line-oriented reply - a newline
    /// that forges a line (one starting with `error:` flips `lrctl`'s
    /// exit code), an ESC that opens a terminal sequence, a non-ASCII
    /// glyph - renders through the display escape: every reply line
    /// stays printable ASCII, and the odd characters read as `\u{...}`
    /// spellings the client decodes back.
    #[test]
    fn session_lines_escape_hostile_characters() {
        let summary = SessionSummary {
            handle: lr_router::SessionHandle(7),
            kind: "bgp",
            local_as: Asn(64512),
            peer_as: Asn(64513),
            state: "Established",
            established: true,
            peer_bgp_id: Some(lr_core::addr::RouterId::from_v4([10, 0, 0, 2])),
            negotiated_hold_time: 180,
            adj_rib_in_len: 3,
            updates_received: 4,
            updates_sent: 2,
            message_stats: lr_bgp::PeerMessageStats::default(),
            stats: Default::default(),
            uptime_ms: 1_000,
            peer_fqdn: Some((
                "edge-1\nerror: session down".into(),
                "\u{4f8b}\u{3048}.net".into(),
            )),
            peer_software_version: Some("lr/2.0\u{202e}".into()),
        };
        let row = SessionRow {
            summary,
            name: "edge\nerror: injected-\u{8fb9}\u{1b}[31m".into(),
            direction: None,
        };

        // The one-line summary: the name lands on the wire as one
        // field of one line, with every odd character escaped.
        let mut line = String::new();
        super::write_session_summary_line(&mut line, &row, true);
        // Exactly one newline: the line terminator. The forged
        // newline inside the name did not create a second line.
        assert_eq!(
            line.matches('\n').count(),
            1,
            "the forged newline does not split the reply line: {line:?}"
        );
        assert!(
            line.contains("name=edge\\u{a}error: injected-\\u{8fb9}\\u{1b}[31m"),
            "the name renders as escape spellings: {line:?}"
        );
        assert!(!line.contains('\r'), "no raw carriage return: {line:?}");

        // The detail block: the peer-supplied FQDN and Software
        // Version strings render the same way, and a client can
        // decode the spellings back to the raw strings.
        let mut detail = String::new();
        super::render_session_detail(&mut detail, &row.summary);
        assert!(
            detail.contains("  peer-fqdn edge-1\\u{a}error: session down.\\u{4f8b}\\u{3048}.net"),
            "the FQDN pair renders as escape spellings: {detail:?}"
        );
        assert!(
            detail.contains("  peer-software-version lr/2.0\\u{202e}"),
            "the software version renders as an escape spelling: {detail:?}"
        );
        let fqdn_line = detail
            .lines()
            .find(|l| l.starts_with("  peer-fqdn "))
            .expect("peer-fqdn line");
        let wire_value = fqdn_line.trim_start_matches("  peer-fqdn ");
        assert_eq!(
            crate::display_escape::unescape_display(wire_value),
            "edge-1\nerror: session down.\u{4f8b}\u{3048}.net",
            "the escape round-trips to the raw string"
        );
    }
}
