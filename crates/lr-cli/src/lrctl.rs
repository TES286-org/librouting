//! `lrctl` - the librouting operational CLI.
//!
//! Connects to a running `lr-daemon` over its Unix API socket (the
//! same line-oriented protocol `socat - UNIX-CONNECT:...` speaks) and
//! proxies the command, returning the daemon's reply verbatim to
//! stdout. A small set of subcommands (`filter compile`) run
//! client-side and never touch the daemon - they reuse the
//! `lr-policy` library directly so the operator can validate a
//! filter body before deploying it.
//!
//! The binary intentionally mirrors the existing `lr` / `lr-daemon`
//! style: hand-rolled `env::args()` parsing, no clap dependency,
//! `ExitCode` returns, platform-split modules. The default socket
//! path matches `templates/daemon.lr` (`/run/lr-daemon.api`) so a
//! stock daemon install works without flags.
//!
//! ```text
//! $ lrctl status
//! version ...
//! local-as 64512
//! ...
//! $ lrctl sessions
//! #1 kind=bgp local-as=64512 peer-as=64513 state=Established ...
//! $ lrctl routes show 203.0.113.0/24
//! 203.0.113.0/24 via 192.0.2.1 proto=Bgp metric=0 path-id=0
//! $ lrctl filter compile 'if net ~ 10.0.0.0/8 then accept; reject;'
//! ok
//! ```

use std::env;
use std::io::IsTerminal;
use std::process::ExitCode;

use usage::{usage_doc, usage_line, Stream};

// The display escape is shared with the `lr-daemon` binary, which
// links this file's sibling `display_escape.rs` under its own crate
// root: the daemon renders (escape), this client decodes and
// highlights (unescape, next_escape_span). The daemon-only helpers
// read as dead code under this root.
#[allow(dead_code)]
mod display_escape;
mod lrctl_json;
mod lrctl_pretty;
mod pipe_name;
mod usage;

use lrctl_json::{JArray, JObject, JValue};
use lrctl_pretty::{Format, JsonFormat, Output};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default API socket path shown in `templates/daemon.lr`.
const DEFAULT_SOCKET: &str = "/run/lr-daemon.api";

/// Candidate daemon configurations whose top-level `api_socket`
/// names the management socket: `daemon.lr` in the working directory
/// first (the operator running next to their config), then the
/// conventional mount point of a container or systemd install (see
/// `docker/README.md`). Windows keeps the local file only.
#[cfg(unix)]
const DEFAULT_CONFIG_SEARCH: &[&str] = &["daemon.lr", "/etc/lr-daemon/daemon.lr"];
#[cfg(windows)]
const DEFAULT_CONFIG_SEARCH: &[&str] = &["daemon.lr"];

/// Resolve the API socket when `--socket` was not given.
///
/// Precedence: the `LRCTL_SOCKET` environment variable (a one-shot
/// override for scripts and sidecars), then the first top-level
/// `api_socket` value found in [`DEFAULT_CONFIG_SEARCH`] (the daemon
/// opens its management socket exactly where its config says, so a
/// config-driven install needs no flag here either), then the
/// compiled [`DEFAULT_SOCKET`].
fn resolve_default_socket() -> String {
    if let Ok(env) = std::env::var("LRCTL_SOCKET") {
        let env = env.trim();
        if !env.is_empty() {
            return env.to_string();
        }
    }
    for cfg in DEFAULT_CONFIG_SEARCH {
        if let Ok(text) = std::fs::read_to_string(cfg) {
            if let Some(socket) = scan_api_socket(&text) {
                return socket;
            }
        }
    }
    DEFAULT_SOCKET.to_string()
}

/// Extract a top-level `api_socket "<path>";` value from an lr DSL
/// config body. Top level means outside every `block { ... }` - a peer
/// named `api_socket` must not shadow the key. Braces are counted
/// outside comments and quoted strings only; a BIRD or FRR dialect
/// file has no such key and yields nothing.
fn scan_api_socket(text: &str) -> Option<String> {
    let mut depth = 0usize;
    for raw in text.lines() {
        // Strip comments and quoted string bodies (a value may carry
        // `#` or braces); braces outside them adjust the depth.
        let mut code = String::with_capacity(raw.len());
        let mut in_str = false;
        let mut escaped = false;
        for ch in raw.chars() {
            if in_str {
                code.push(ch);
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_str = false;
                }
                continue;
            }
            match ch {
                '#' => break, // comment runs to end of line
                '"' => {
                    in_str = true;
                    code.push(ch);
                }
                '{' => {
                    depth += 1;
                    code.push(ch);
                }
                '}' => {
                    depth = depth.saturating_sub(1);
                    code.push(ch);
                }
                _ => code.push(ch),
            }
        }
        // The line is top level when its braces have not opened a
        // block yet (a header line opens one, but its own key is the
        // block name - `api_socket` never appears there).
        if depth != 0 {
            continue;
        }
        let line = code.trim();
        let mut tokens = line.split_whitespace();
        if tokens.next() != Some("api_socket") {
            continue;
        }
        // Accept both `api_socket "path";` and `api_socket = "path";`.
        let value = tokens.next().unwrap_or("").trim_end_matches(';');
        let value = value.strip_prefix('=').unwrap_or(value).trim();
        if let Some(path) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            if !path.is_empty() {
                return Some(path.to_string());
            }
        }
    }
    None
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return ExitCode::from(1);
    }
    // Strip a leading `--socket PATH` / `--socket=PATH` from anywhere
    // in the args so `lrctl --socket /tmp/x status` and
    // `lrctl status --socket /tmp/x` both work. The first occurrence
    // wins (matches the daemon's flag parsing).
    let (socket, cmd_args) = extract_socket_flag(&args[1..]);
    let socket = socket.unwrap_or_else(resolve_default_socket);
    // Pull the `--json` / `--json=FORMAT` flag (or its short
    // equivalent `-j`) out of the arg list. Like `--socket`, it
    // may appear anywhere in the args after the command. The flag
    // is *consumed* here so sub-command handlers see the same
    // reduced `rest` they always did - the JSON wrapping is
    // applied centrally in `proxy_raw`/`proxy` rather than per
    // sub-command.
    let (json, cmd_args) = extract_json_flag(&cmd_args);
    // Pull `--format=plain|pretty|json[:pretty]` out of the arg
    // list. Takes precedence over `--json` so an operator can
    // force the plain wire form even after a stale `--json` shell
    // alias.
    let (format, cmd_args) = lrctl_pretty::extract_format_flag(&cmd_args);
    // Pull `--color=auto|always|never` out of the arg list. Only
    // affects the pretty path; the plain and JSON paths never carry
    // colour.
    let (color, cmd_args) = lrctl_pretty::extract_color_flag(&cmd_args);
    // Resolve the final output format + colour flag. The default
    // is `Pretty` when stdout is a TTY (a human at a terminal gets
    // the readable view) and `Plain` otherwise (a shell pipeline
    // gets the scriptable wire form). This keeps the existing
    // test suite - which runs `lrctl` under `Command::output()`
    // (stdout piped, not a TTY) - on the plain path it asserted
    // against, while an operator typing `lrctl status` at a
    // terminal gets the new pretty view.
    let is_tty = std::io::stdout().is_terminal();
    let output = lrctl_pretty::resolve_output(format, json, color, is_tty);
    if cmd_args.is_empty() {
        print_usage();
        return ExitCode::from(1);
    }
    // `birdc` accepts the whole command as one quoted argument
    // (`birdc "show route"`) as well as one argument per word, and a
    // script migrating from BIRD passes exactly that shape here.
    // Split the COMMAND argument on its spaces so both spellings
    // reach the same dispatcher. The words of a data argument are not
    // re-split - an argument after the command stays verbatim, so a
    // newline or a tab inside one keeps its `wire_token_err`
    // rejection and a space inside a data token (a dump path) is
    // refused rather than silently changing what the wire would
    // carry. Only U+0020 separates: a newline smuggled into the
    // command string cannot ride the split into a data argument.
    let cmd_args: Vec<String> = match cmd_args.split_first() {
        Some((first, rest)) if first.contains(' ') => first
            .split(' ')
            .filter(|word| !word.is_empty())
            .map(str::to_string)
            .chain(rest.iter().cloned())
            .collect(),
        _ => cmd_args,
    };
    let cmd = cmd_args[0].as_str();
    let rest = &cmd_args[1..];
    match cmd {
        "version" | "--version" | "-v" => {
            println!("lrctl {}", VERSION);
            ExitCode::SUCCESS
        }
        "help" | "--help" | "-h" => {
            print_usage();
            ExitCode::SUCCESS
        }
        "status" => proxy_with_output(&socket, "status", output, parse_status_body, {
            fn r(body: &str, color: bool) -> String {
                lrctl_pretty::render_status(body, color)
            }
            r
        }),
        "sessions" => {
            // `sessions` / `sessions list` render one row per
            // neighbour - the daemon merges a bidirectional peer's
            // two directions into the live one's row. `sessions
            // directions` splits every pair apart again (the RFC
            // 4271 section 6.8 challenger slot is visible once more).
            let wire = match rest {
                [] => "sessions",
                [a] if a == "list" => "sessions",
                [a] if a == "directions" => "sessions directions",
                [a, b] if a == "list" && b == "directions" => "sessions directions",
                _ => {
                    eprintln!(
                        "{}",
                        usage_line!("lrctl", "sessions", "[list | directions]")
                            .render_for(Stream::Stderr)
                    );
                    return ExitCode::from(2);
                }
            };
            proxy_with_output(&socket, wire, output, parse_sessions_body, {
                fn r(body: &str, color: bool) -> String {
                    lrctl_pretty::render_sessions(body, color)
                }
                r
            })
        }
        // BIRD-style alias: `neighbor` / `neighbors` is the
        // operator's muscle-memory word for "show me the peers". The
        // daemon's wire keyword stays `sessions`; the alias just
        // routes there. `neighbor <handle>` is a thin alias for
        // `show session <handle>` so the BIRD `show protocols all
        // <name>` operator gets the deep dive from the same verb.
        "neighbor" | "neighbors" => neighbor(&socket, rest, output),
        // `ping` round-trips the API socket with the cheapest
        // command the daemon answers (`help`): success means the
        // daemon is up, the API socket is reachable, and the
        // round-trip latency is a proxy for "the daemon's event
        // loop is not wedged". BIRD has no direct equivalent;
        // FRR's `vtysh -c 'show version'` is the closest analogue.
        "ping" => ping(&socket, output),
        // `metrics` connects to the daemon's HTTP /metrics
        // endpoint and proxies the scrape to stdout. The address
        // defaults to the daemon's documented default
        // (127.0.0.1:9119) and is overridable with
        // `--metrics-addr ADDR` (kept distinct from `--socket`
        // because the metrics endpoint is TCP, not the Unix API
        // socket).
        "metrics" => metrics(&socket, rest),
        "routes" => routes(&socket, rest, output),
        "roa" => roa(&socket, rest, output),
        "session" => session(&socket, rest),
        "show" => show(&socket, rest, output),
        // `memory` - the top-level alias of `show memory` (the
        // command table in docs/lr-cli.md documents both spellings).
        "memory" => show_memory(&socket, output),
        "reload" => proxy(&socket, "reload"),
        "shutdown" => shutdown(&socket, rest, output),
        "filter" => filter(rest),
        other => {
            eprintln!("error: unknown command '{other}'");
            print_usage();
            ExitCode::from(2)
        }
    }
}

/// Pull a `--json` / `--json=FORMAT` / `-j` flag out of the arg list.
/// Returns the JSON mode (None / Some(Json)) and the remaining args
/// in their original order. The flag may appear anywhere - same
/// rule as `--socket`.
///
/// `--json` with no argument defaults to a compact JSON object. The
/// optional `=pretty` form (e.g. `--json=pretty`) pretty-prints with
/// a 2-space indent. Other forms are rejected so a typo is loud
/// rather than silently defaulting.
fn extract_json_flag(args: &[String]) -> (Option<JsonFormat>, Vec<String>) {
    let mut json: Option<JsonFormat> = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--json" || a == "-j" {
            if json.is_none() {
                json = Some(JsonFormat::Compact);
            }
            i += 1;
            continue;
        } else if let Some(v) = a.strip_prefix("--json=") {
            if json.is_none() {
                json = match v {
                    "compact" | "" => Some(JsonFormat::Compact),
                    "pretty" => Some(JsonFormat::Pretty),
                    other => {
                        eprintln!(
                            "error: --json={other} is not a valid format (try --json or --json=pretty)"
                        );
                        std::process::exit(2);
                    }
                };
            }
            i += 1;
            continue;
        }
        rest.push(a.clone());
        i += 1;
    }
    (json, rest)
}

/// Pull a `--socket PATH` / `--socket=PATH` flag out of the arg list.
/// Returns the socket value (when present) and the remaining args in
/// their original order.
fn extract_socket_flag(args: &[String]) -> (Option<String>, Vec<String>) {
    let mut socket: Option<String> = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--socket" || a == "-s" {
            if i + 1 < args.len() {
                socket = Some(args[i + 1].clone());
                i += 2;
                continue;
            } else {
                eprintln!("error: --socket requires a path argument");
                std::process::exit(2);
            }
        } else if let Some(v) = a.strip_prefix("--socket=") {
            socket = Some(v.to_string());
            i += 1;
            continue;
        }
        rest.push(a.clone());
        i += 1;
    }
    (socket, rest)
}

/// The `lrctl` usage banner, declared as data and rendered by
/// `crate::usage`.
fn usage() -> crate::usage::UsageDoc {
    usage_doc! {
        title: ["lrctl", VERSION, "- librouting operational CLI"],
        synopsis: [
            "lrctl [--socket PATH] [--format FORMAT] [--color MODE] [--json[=pretty]] <command> [args]",
        ],
        lead: [
            format!(
                "The default socket is {DEFAULT_SOCKET} (see templates/daemon.lr). Without \
                 --socket the path resolves from LRCTL_SOCKET, then the api_socket key of \
                 ./daemon.lr or /etc/lr-daemon/daemon.lr."
            ),
        ],
        section "GLOBAL FLAGS" {
            "--socket PATH" => format!(
                "API socket path (default: LRCTL_SOCKET, then the api_socket of \
                 ./daemon.lr or /etc/lr-daemon/daemon.lr, then {DEFAULT_SOCKET})"
            ),
            "--format FORMAT" =>
                "Output format: plain | pretty | json | json:pretty (default: pretty when stdout is a TTY, plain otherwise)",
            "--color MODE" =>
                "Colour output (pretty only): auto | always | never (default: auto - colour when stdout is a TTY)",
            "--json" => "Alias for --format=json (machine-readable JSON)",
            "--json=pretty" => "Alias for --format=json:pretty (2-space indent)",
            "-j" => "Alias for --json",
        }
        section "DAEMON COMMANDS (proxy the runtime API)" {
            "status" => "Daemon summary (version, identity, uptime, counters)",
            "sessions [list]" =>
                "One line per neighbour (a bidirectional peer's two directions merge into the live one's row)",
            "sessions directions" =>
                "One line per session direction (the challenger slot is visible again)",
            "neighbor [name]" => "BIRD-style alias for sessions / show session",
            "ping" => "Round-trip the API socket (health check)",
            "metrics [--metrics-addr ADDR]" => "Scrape the daemon's /metrics HTTP endpoint",
            "routes show [prefix]" => "Loc-RIB dump, optionally filtered by prefix",
            "routes count" => "Loc-RIB grouped by protocol (alias for show routes count)",
            "routes dump <path>" => "Write the Loc-RIB as an MRT dump (RFC 6396)",
            "show status" => "Extended summary (per-protocol session counts, memory)",
            "memory" => "Alias of show memory (uptime, RSS, vsize)",
            "show sessions [directions] [detail]" =>
                "Per-neighbour stats (name, direction, transitions, uptime, last error)",
            "show session <name>" =>
                "Deep dive for one session (configured peer name or the numeric session handle)",
            "show routes [prefix]" => "Alias for routes show",
            "show routes count" => "Loc-RIB grouped by protocol",
            "show memory" => "Process RSS and virtual size",
            "show peer-health" =>
                "Per-session peer-health state (rollout tier, flap counters, suppression tier)",
            "show roa [count]" => "ROA table dump, or its summary line only",
            "roa list" => "ROA table dump (BIRD `show roa` parity)",
            "roa count" => "ROA table summary line only",
            "session <name> soft-in" => "Re-evaluate import policy (FRR `clear ip bgp * soft in`)",
            "session <name> refresh-in [family]" => "RFC 2918 route-refresh request",
            "reload" => "Re-apply configuration (SIGHUP equivalent)",
            "shutdown" => "Graceful shutdown (immediate)",
            "shutdown drain" =>
                "Issue #53: rate-limited drain (stop accepting new routes, withdraw Loc-RIB at the configured rate, exit when empty)",
            "shutdown status" => "Drain lifecycle (running | draining | drained)",
            "shutdown abort" => "Cancel a drain in progress (best-effort)",
        }
        section "CLIENT-SIDE COMMANDS (no daemon required)" {
            "filter compile <body>" => "Validate a filter DSL body",
        }
        section "OTHER" {
            "version" => "Print lrctl version",
            "help" => "Show this message",
        }
        section "OUTPUT FORMATS" {
            "plain" => "The daemon's line-oriented wire shape (key value / key=value). The default when stdout is not a TTY - what scripts and pipes see.",
            "pretty" => "Section headings, aligned tables, colour-coded state, human-friendly uptime and memory. The default when stdout is a TTY.",
            "json" => "A JSON value per the shapes in docs/bindings/lrctl-json.md. Use --json=pretty for a 2-space indent.",
        }
    }
}

fn print_usage() {
    println!("{}", usage().render_for(Stream::Stdout));
}

/// Validate one operator-supplied token before it becomes part of a
/// wire command. The daemon's runtime API reads commands line by
/// line, so a newline inside a token would smuggle in a second,
/// unauthenticated command (`routes dump $'/tmp/x\nshutdown'` would
/// write the dump and then shut the daemon down); a space would
/// split the argument mid-token. The `show session` / `neighbor`
/// paths enforced this rule first; it now lives in one place.
fn wire_token_err(token: &str, usage: &usage::UsageLine) -> Option<ExitCode> {
    if token.is_empty() || token.contains(char::is_whitespace) {
        eprintln!("error: invalid argument '{token}' (expected one token without whitespace)");
        eprintln!("{}", usage.render_for(Stream::Stderr));
        return Some(ExitCode::from(2));
    }
    None
}

/// `lrctl routes <show|count|dump> ...` - split out because the
/// sub-commands have different argument shapes.
fn routes(socket: &str, rest: &[String], output: Output) -> ExitCode {
    if rest.is_empty() {
        eprintln!(
            "{}",
            usage_line!("lrctl", "routes", "<show [prefix] | count | dump <path>>")
                .render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    }
    match rest[0].as_str() {
        "show" if rest.len() <= 2 => routes_show(socket, rest.get(1).map(String::as_str), output),
        "show" => {
            eprintln!(
                "{}",
                usage_line!("lrctl", "routes", "show", "[prefix]").render_for(Stream::Stderr)
            );
            ExitCode::from(2)
        }
        // `routes count` is a BIRD-style alias for `show routes
        // count`. The daemon's wire command stays `show routes
        // count`; the alias just routes there. The `--json` flag
        // is honoured: the daemon's `total N / proto=P routes=M`
        // body is parsed into `{"total": N, "by_protocol": [{"protocol": P, "routes": M}, ...]}`.
        "count" => routes_count(socket, output),
        "dump" => {
            if rest.len() < 2 {
                eprintln!(
                    "{}",
                    usage_line!("lrctl", "routes", "dump", "<path>").render_for(Stream::Stderr)
                );
                return ExitCode::from(2);
            }
            let path = &rest[1];
            if let Some(code) =
                wire_token_err(path, &usage_line!("lrctl", "routes", "dump", "<path>"))
            {
                return code;
            }
            // The daemon expects `mrt <path>` on the wire - `dump` is
            // the operator-facing verb (FRR `dump bgp updates ...`
            // lineage), `mrt` is the on-the-wire protocol keyword.
            proxy(socket, &format!("mrt {path}"))
        }
        other => {
            eprintln!("error: unknown routes subcommand '{other}'");
            ExitCode::from(2)
        }
    }
}

fn routes_show(socket: &str, prefix: Option<&str>, output: Output) -> ExitCode {
    // A prefix narrows the query server-side (`routes <prefix>` -
    // the daemon's exact-prefix point read): only the named
    // prefix's paths cross the socket, where the previous shape
    // dragged the whole table over it and filtered the reply
    // client-side, line by line. A malformed prefix is rejected
    // here - the daemon's reply shape is for missing routes, not
    // for typos, and a loud usage error beats a silent "no route".
    let wire = match prefix {
        Some(p) => match p.parse::<lr_core::addr::Prefix>() {
            Ok(_) => format!("routes {p}"),
            Err(_) => {
                eprintln!("error: invalid prefix '{p}'");
                eprintln!(
                    "{}",
                    usage_line!("lrctl", "routes", "show", "[prefix]").render_for(Stream::Stderr)
                );
                return ExitCode::from(2);
            }
        },
        None => "routes".to_string(),
    };
    print_reply(transport::route_dump(socket, &wire), output, |body| {
        if let Some(p) = prefix {
            if body.is_empty() && matches!(output.format, Format::Plain) {
                eprintln!("no route for {p}");
            }
        }
        if matches!(output.format, Format::Plain) {
            print!("{body}");
        } else {
            print_formatted_body(body, output, parse_routes_body, lrctl_pretty::render_routes);
        }
    })
}

fn routes_count(socket: &str, output: Output) -> ExitCode {
    proxy_with_output(
        socket,
        "show routes count",
        output,
        parse_routes_count_body,
        lrctl_pretty::render_routes_count,
    )
}

/// `lrctl roa <list|count>` - ROADMAP "lrctl roa list"
/// follow-up. Both sub-commands are thin proxies to the daemon's
/// `show roa` runtime API command. The client only validates the
/// argument shape so a typo is loud locally rather than round-tripped.
///
/// `roa list` proxies the full `show roa` output (summary line + one
/// line per entry, BIRD `show roa` parity). `roa count` extracts just
/// the summary line - `roa-total N static S rtr R` - so a script can
/// poll the table size without parsing the entry list.
fn roa(socket: &str, rest: &[String], output: Output) -> ExitCode {
    if rest.is_empty() {
        eprintln!(
            "{}",
            usage_line!("lrctl", "roa", "<list | count>").render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    }
    match rest[0].as_str() {
        "list" => match output.format {
            Format::Pretty => {
                // Pretty-view of `show roa`: the daemon's `roa_view`
                // body already groups the summary + per-entry table;
                // the pretty renderer colour-codes the summary line.
                proxy_pretty(socket, "show roa", output, {
                    fn r(body: &str, color: bool) -> String {
                        lrctl_pretty::render_show_roa(body, color)
                    }
                    r
                })
            }
            _ => proxy(socket, "show roa"),
        },
        "count" => {
            // The daemon's `show roa count` replies with the summary
            // line alone - `roa-total N static S rtr R` - so a script
            // polls the table size without parsing the entry list.
            proxy(socket, "show roa count")
        }
        other => {
            eprintln!("error: unknown roa subcommand '{other}'");
            eprintln!(
                "{}",
                usage_line!("lrctl", "roa", "<list | count>").render_for(Stream::Stderr)
            );
            ExitCode::from(2)
        }
    }
}

/// `lrctl shutdown [drain|status|abort|now]` - issue #53 daemon-wide
/// graceful drain. The bare `lrctl shutdown` (no args) preserves the
/// historical behaviour: proxy the `shutdown` command and exit
/// immediately. The sub-commands map 1:1 to the runtime API's
/// `shutdown drain`, `shutdown status`, `shutdown abort` and plain
/// `shutdown` keywords, with the same on-the-wire framing (the
/// daemon's line protocol already parses them).
///
/// Under the Pretty view, `shutdown status` formats the
/// `state=X remaining=N` line with colour-coded state; the other
/// sub-commands proxy the daemon's short reply verbatim (their
/// bodies are a single line like `drain started (state=draining)`).
fn shutdown(socket: &str, rest: &[String], output: Output) -> ExitCode {
    if rest.is_empty() {
        // `lrctl shutdown` (no subcommand) - immediate.
        return proxy(socket, "shutdown");
    }
    match rest[0].as_str() {
        "drain" => proxy(socket, "shutdown drain"),
        "status" => {
            // Pretty-view of `shutdown status`: the daemon's
            // `state=X remaining=N` reply gets a colour-coded state.
            match output.format {
                Format::Pretty => proxy_pretty(socket, "shutdown status", output, {
                    fn r(body: &str, color: bool) -> String {
                        lrctl_pretty::render_shutdown_status(body, color)
                    }
                    r
                }),
                _ => proxy(socket, "shutdown status"),
            }
        }
        "abort" => proxy(socket, "shutdown abort"),
        "now" => proxy(socket, "shutdown"),
        other => {
            eprintln!("error: unknown shutdown subcommand '{other}'");
            eprintln!(
                "{}",
                usage_line!("lrctl", "shutdown", "[drain | status | abort | now]")
                    .render_for(Stream::Stderr)
            );
            ExitCode::from(2)
        }
    }
}

/// `lrctl show <subsystem>` - issue #52 BIRD-style operational
/// visibility. Each sub-command is a thin proxy to the daemon's
/// matching `show ...` runtime API command, so the wire framing stays
/// in one place (the daemon's `serve_connection`). The client only
/// validates the argument shape so a typo is loud locally rather
/// than round-tripped as `error: unknown show sub-command`.
///
/// `lrctl show` (no sub) maps to `show status`, mirroring BIRD's
/// `show` shortcut.
///
/// `--format=json` is honoured for `status`, `sessions`, `routes`,
/// `memory` and `peer-health` (the key=value line shapes). For
/// `session <handle>` the JSON view falls back to
/// the raw body - the per-session block is multi-line key=value with
/// nested `stats:` / `last-error:` / `messages:` lines that do not
/// round-trip cleanly into a flat object, so the line-oriented form
/// is preserved verbatim under `--format=json` (an operator trading
/// off fidelity for JSON-parsability can use the `sessions` JSON
/// view plus a client-side handle filter instead).
fn show(socket: &str, rest: &[String], output: Output) -> ExitCode {
    if rest.is_empty() {
        return proxy_with_output(socket, "show status", output, parse_show_status_body, {
            fn r(body: &str, color: bool) -> String {
                lrctl_pretty::render_show_status(body, color)
            }
            r
        });
    }
    match rest[0].as_str() {
        "status" => proxy_with_output(socket, "show status", output, parse_show_status_body, {
            fn r(body: &str, color: bool) -> String {
                lrctl_pretty::render_show_status(body, color)
            }
            r
        }),
        "sessions" => {
            // `show sessions`, `show sessions directions` and their
            // `detail` forms map to distinct daemon commands (the
            // daemon's renderer chooses the per-session block shape
            // based on the trailing keywords). `list` is rejected to
            // keep the surface unambiguous - `sessions list` belongs
            // to the legacy `lrctl sessions` command.
            if rest.len() == 1 {
                proxy_with_output(socket, "show sessions", output, parse_sessions_body, {
                    fn r(body: &str, color: bool) -> String {
                        lrctl_pretty::render_sessions(body, color)
                    }
                    r
                })
            } else if rest.len() == 2 && rest[1] == "directions" {
                proxy_with_output(
                    socket,
                    "show sessions directions",
                    output,
                    parse_sessions_body,
                    {
                        fn r(body: &str, color: bool) -> String {
                            lrctl_pretty::render_sessions(body, color)
                        }
                        r
                    },
                )
            } else if rest.len() == 3 && rest[1] == "directions" && rest[2] == "detail" {
                // The directions view under Pretty renders the grouped
                // per-direction rows; the plain and JSON paths proxy the
                // daemon's per-direction lines verbatim (the JSON view
                // of `sessions directions` is one object per session).
                match output.format {
                    Format::Pretty => {
                        proxy_pretty(socket, "show sessions directions detail", output, {
                            fn r(body: &str, color: bool) -> String {
                                lrctl_pretty::render_sessions_detail(body, color)
                            }
                            r
                        })
                    }
                    _ => proxy(socket, "show sessions directions detail"),
                }
            } else if rest.len() == 2 && rest[1] == "detail" {
                // `show sessions detail` carries the multi-line
                // per-session block. The pretty renderer regroups the
                // per-session detail blocks; the JSON view falls back
                // to the raw body for the same reason as `show session
                // <handle>` (see above). The plain `show sessions`
                // one-line form round-trips cleanly.
                match output.format {
                    Format::Pretty => proxy_pretty(socket, "show sessions detail", output, {
                        fn r(body: &str, color: bool) -> String {
                            lrctl_pretty::render_sessions_detail(body, color)
                        }
                        r
                    }),
                    _ => proxy(socket, "show sessions detail"),
                }
            } else {
                eprintln!(
                    "{}",
                    usage_line!("lrctl", "show", "sessions", "[directions]", "[detail]")
                        .render_for(Stream::Stderr)
                );
                ExitCode::from(2)
            }
        }
        "session" => {
            if rest.len() != 2 {
                eprintln!(
                    "{}",
                    usage_line!("lrctl", "show", "session", "<name | handle>")
                        .render_for(Stream::Stderr)
                );
                return ExitCode::from(2);
            }
            // The target is the configured peer name or the numeric
            // handle; the daemon's resolver validates it and reports
            // `error: no session with handle or name '<t>'` for
            // unknown ones, so the client does not duplicate the
            // lookup - it forwards the single token.
            let target = &rest[1];
            if let Some(code) = wire_token_err(
                target,
                &usage_line!("lrctl", "show", "session", "<name | handle>"),
            ) {
                return code;
            }
            match output.format {
                Format::Pretty => {
                    proxy_pretty(socket, &format!("show session {target}"), output, {
                        fn r(body: &str, color: bool) -> String {
                            lrctl_pretty::render_show_session(body, color)
                        }
                        r
                    })
                }
                _ => proxy(socket, &format!("show session {target}")),
            }
        }
        "routes" => match &rest[1..] {
            [sub] if sub == "count" => routes_count(socket, output),
            [] => routes_show(socket, None, output),
            [prefix] => routes_show(socket, Some(prefix), output),
            _ => {
                eprintln!(
                    "{}",
                    usage_line!("lrctl", "show", "routes", "[prefix | count]")
                        .render_for(Stream::Stderr)
                );
                ExitCode::from(2)
            }
        },
        // BIRD-style protocol views. The daemon renders the full body;
        // the client forwards every argument verbatim (plain and JSON
        // both preserve the daemon's line-oriented contract). Every
        // argument must be one whitespace-free token: the joined
        // command is a single wire line, and a newline inside an
        // argument would smuggle a second daemon command.
        "route" | "protocols" | "ospf" | "babel" => {
            for arg in &rest[1..] {
                if let Some(code) = wire_token_err(
                    arg,
                    &usage_line!(
                        "lrctl",
                        "show",
                        "route | protocols | ospf | babel",
                        "[args]"
                    ),
                ) {
                    return code;
                }
            }
            let cmd = format!("show {}", rest.join(" "));
            // `show route` walks the whole Loc-RIB - the same
            // multi-write dump `lrctl routes` reads, so it takes the
            // dump budget. The short-command budget timed the alias
            // out on a loaded machine while the target command
            // (`routes show`, already on the dump budget) succeeded
            // on the same table. The protocol and interface views
            // answer one line per session and stay on the
            // short-command budget.
            let proxy = if rest[0] == "route" {
                proxy_dump_with_output
            } else {
                proxy_with_output
            };
            proxy(socket, &cmd, output, parse_key_value_lines, {
                fn r(body: &str, color: bool) -> String {
                    lrctl_pretty::render_verbatim(body, color)
                }
                r
            })
        }
        // `show peer-health` - the per-session peer-health view the
        // daemon renders (rollout mode, tier, flap counters, the
        // suppression tier a route's export currently takes). The
        // daemon answers with a summary line even when peer-health
        // flap suppression is off (the state an unconfigured daemon
        // reports), so the proxy needs no client-side gating.
        "peer-health" => match output.format {
            Format::Pretty => proxy_pretty(socket, "show peer-health", output, {
                fn r(body: &str, color: bool) -> String {
                    lrctl_pretty::render_verbatim(body, color)
                }
                r
            }),
            _ => proxy_with_output(socket, "show peer-health", output, parse_key_value_lines, {
                fn r(body: &str, color: bool) -> String {
                    lrctl_pretty::render_verbatim(body, color)
                }
                r
            }),
        },
        "memory" => show_memory(socket, output),
        // `show roa [count]` - the BIRD-style spelling of `roa
        // [list|count]`. Both map to the daemon's runtime API
        // commands; the pretty renderer colour-codes the summary
        // line of the full dump.
        "roa" => match &rest[1..] {
            [] => match output.format {
                Format::Pretty => proxy_pretty(socket, "show roa", output, {
                    fn r(body: &str, color: bool) -> String {
                        lrctl_pretty::render_show_roa(body, color)
                    }
                    r
                }),
                _ => proxy(socket, "show roa"),
            },
            [sub] if sub == "count" => proxy(socket, "show roa count"),
            _ => {
                eprintln!("error: unknown roa subcommand");
                eprintln!(
                    "{}",
                    usage_line!("lrctl", "show", "roa", "[count]").render_for(Stream::Stderr)
                );
                ExitCode::from(2)
            }
        },
        other => {
            eprintln!("error: unknown show subcommand '{other}'");
            eprintln!(
                "{}",
                usage_line!(
                    "lrctl",
                    "show",
                    "[status | sessions [detail] | session <handle> | route [prefix] [all] \
                     [protocol <name>] | protocols [name] | ospf \
                     [name|neighbors|interface|topology|state|lsadb] | babel \
                     [name|interfaces|neighbors|entries|routes] | routes [prefix | count] | \
                     memory | peer-health | roa [count]]"
                )
                .render_for(Stream::Stderr)
            );
            ExitCode::from(2)
        }
    }
}

/// `show memory` - the shared body of the `lrctl show memory` arm
/// and the top-level `lrctl memory` alias: uptime, RSS and virtual
/// size, parsed into JSON under `--format=json`.
fn show_memory(socket: &str, output: Output) -> ExitCode {
    proxy_with_output(socket, "show memory", output, parse_show_memory_body, {
        fn r(body: &str, color: bool) -> String {
            lrctl_pretty::render_show_memory(body, color)
        }
        r
    })
}

/// `lrctl neighbor [target]` - BIRD-style alias. With no argument,
/// maps to `sessions` (the daemon's `sessions` wire keyword). With a
/// configured peer name or a numeric handle, maps to `show session
/// <target>` for the deep dive. The output format is honoured for
/// the no-argument form (the target form falls back to the raw `show
/// session` body under JSON - see `show`'s doc comment for why).
fn neighbor(socket: &str, rest: &[String], output: Output) -> ExitCode {
    if rest.is_empty() {
        return proxy_with_output(socket, "sessions", output, parse_sessions_body, {
            fn r(body: &str, color: bool) -> String {
                lrctl_pretty::render_sessions(body, color)
            }
            r
        });
    }
    // `neighbor <target>` - alias for `show session <target>`. The
    // daemon resolves the name (or validates the handle).
    let target = &rest[0];
    if let Some(code) = wire_token_err(target, &usage_line!("lrctl", "neighbor", "[name | handle]"))
    {
        return code;
    }
    match output.format {
        Format::Pretty => proxy_pretty(socket, &format!("show session {target}"), output, {
            fn r(body: &str, color: bool) -> String {
                lrctl_pretty::render_show_session(body, color)
            }
            r
        }),
        _ => proxy(socket, &format!("show session {target}")),
    }
}

/// `lrctl ping` - round-trip the API socket with the cheapest
/// command the daemon answers (`help`). The reply is discarded; the
/// exit code carries the result. The wall-clock latency is measured
/// around the round-trip and printed as `ok Nms` (or `{"ok": true,
/// "round_trip_ms": N}` under `--json`) so a health-check loop has a
/// single number to alert on.
///
/// The daemon's `help` command is the cheapest always-succeeding
/// reply: it does not touch the router state, it just emits the
/// command list. `status` would also work, but `help` is faster
/// (no router read-lock) and is the canonical "is anyone home"
/// probe in the BIRD / vtysh lineage.
fn ping(socket: &str, output: Output) -> ExitCode {
    let start = std::time::Instant::now();
    match transport::round_trip(socket, "help") {
        Ok(body) => {
            let ms = start.elapsed().as_millis();
            // A `help` reply starts with "commands:". Anything else
            // means the daemon is in an unexpected state - surface it
            // as a non-zero exit so a health-check loop sees it.
            let is_help = body.starts_with("commands:") || body.contains("commands:");
            if !is_help {
                return emit_ping_result(output, false, ms, Some(&body));
            }
            emit_ping_result(output, true, ms, None)
        }
        Err(e) => {
            let ms = start.elapsed().as_millis();
            emit_ping_result(output, false, ms, Some(&e))
        }
    }
}

/// Format the `ping` result for stdout according to the output
/// format. Returns the exit code (SUCCESS when ok=true, FAILURE
/// otherwise). Under JSON, the result is `{"ok":...,"round_trip_ms":N}`
/// (plus `"detail"` on failure). Under Pretty, the result is
/// `+ ok Nms` / `x fail Nms - <detail>` with colour. Under Plain,
/// the legacy `ok Nms` / `fail Nms: <detail>` shape.
fn emit_ping_result(output: Output, ok: bool, ms: u128, detail: Option<&str>) -> ExitCode {
    match output.format {
        Format::Json(fmt) => {
            let mut o = JObject::new();
            o.push_bool("ok", ok).push_uint("round_trip_ms", ms as u64);
            if let Some(d) = detail {
                o.push_str("detail", d);
            }
            let v = JValue::Object(o);
            print_json(&v, fmt);
        }
        Format::Pretty => {
            let rendered = lrctl_pretty::render_ping(ok, ms, detail, output.color);
            print!("{rendered}");
        }
        Format::Plain => match detail {
            Some(d) => println!("fail {ms}ms: {d}"),
            None => println!("ok {ms}ms"),
        },
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Read the metrics reply into a buffer, failing loudly on silence.
///
/// The reply's end is EOF (HTTP/1.0 with `Connection: close`); the
/// silence budget only fires when the daemon stops writing before
/// that. The deadline resets on every chunk, so a slow-but-alive
/// scrape completes. The old loop broke out of a quiet read as soon
/// as any body bytes had arrived, handing a mid-body stall to the
/// caller as a complete reply - a truncated exposition under an
/// already-received ` 200 ` status line, printed in full and
/// answered with exit 0. [`read_reply_silence`] is the API-socket
/// sibling of this shape.
fn read_metrics_reply_silence(
    mut stream: impl std::io::Read,
    silence: std::time::Duration,
) -> Result<Vec<u8>, String> {
    use std::io::ErrorKind;
    use std::time::{Duration, Instant};

    let mut deadline = Instant::now() + silence;
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                deadline = Instant::now() + silence;
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= deadline {
                    return Err("read: timed out before the daemon finished the reply".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(format!("read: {error}")),
        }
    }
    Ok(out)
}

/// `lrctl metrics [--metrics-addr ADDR]` - scrape the daemon's
/// HTTP /metrics endpoint and proxy the body to stdout. The address
/// defaults to `127.0.0.1:9119` (the daemon's documented default);
/// `--metrics-addr ADDR` overrides it. `--socket` is unused here -
/// the metrics endpoint is TCP, not the Unix API socket.
///
/// The body is the full Prometheus text exposition, returned
/// verbatim. A 5 s connect+write+read silence budget matches the
/// daemon-side `set_read_timeout(500ms)` per connection - a hung
/// daemon surfaces as a transport error rather than a hang, and a
/// reply that stalls mid-body fails loudly instead of passing a
/// truncated exposition off as complete (see
/// [`read_metrics_reply_silence`]).
fn metrics(_socket: &str, rest: &[String]) -> ExitCode {
    let mut addr = DEFAULT_METRICS_ADDR.to_string();
    let mut i = 0;
    while i < rest.len() {
        let a = &rest[i];
        if a == "--metrics-addr" {
            if i + 1 >= rest.len() {
                eprintln!("error: --metrics-addr requires an argument");
                return ExitCode::from(2);
            }
            addr = rest[i + 1].clone();
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("--metrics-addr=") {
            addr = v.to_string();
            i += 1;
            continue;
        }
        eprintln!("error: unexpected argument '{a}'");
        eprintln!(
            "{}",
            usage_line!("lrctl", "metrics", "[--metrics-addr ADDR]").render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    }
    // A plain TCP `GET /metrics HTTP/1.0` - the daemon's metrics
    // module answers this exact shape (`serve_connection`).
    use std::io::Write;
    use std::net::TcpStream;
    use std::time::Duration;
    let mut conn = match TcpStream::connect(&addr) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lrctl: connect {addr}: {e}");
            return ExitCode::from(1);
        }
    };
    let _ = conn.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = conn.set_write_timeout(Some(Duration::from_secs(5)));
    if let Err(e) = write!(
        conn,
        "GET /metrics HTTP/1.0\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    ) {
        eprintln!("lrctl: write: {e}");
        return ExitCode::from(1);
    }
    let _ = conn.flush();
    let out = match read_metrics_reply_silence(&mut conn, REPLY_SILENCE) {
        Ok(body) => body,
        Err(e) => {
            eprintln!("lrctl: {e}");
            return ExitCode::from(1);
        }
    };
    let body = String::from_utf8_lossy(&out);
    // The HTTP/1.0 response is `HTTP/1.0 200 OK\r\n<headers>\r\n\r\n<body>`.
    // Surface the status line so the operator sees a non-200 scrape
    // (the daemon returns 404 on unknown paths, 200 on /metrics).
    let (status_line, body_part) = match body.find("\r\n\r\n") {
        Some(idx) => {
            let head = &body[..idx];
            let bdy = &body[idx + 4..];
            (head.lines().next().unwrap_or(""), bdy)
        }
        None => ("", body.as_ref()),
    };
    if !status_line.contains(" 200 ") {
        eprintln!("lrctl: {status_line}");
        // Still print the body so the operator sees the error reply.
        print!("{body_part}");
        return ExitCode::from(1);
    }
    print!("{body_part}");
    ExitCode::SUCCESS
}

/// The default metrics HTTP address (matches the daemon's documented
/// default). Kept here rather than read from the daemon so the CLI
/// works on a stock install without consulting the daemon's config.
const DEFAULT_METRICS_ADDR: &str = "127.0.0.1:9119";

/// `lrctl session <target> <op> [args]` - write-side fine-grained
/// operations on one session (issue #52 follow-up: "the lrctl
/// controller must support fine-grained operations on the running
/// daemon"). Both sub-commands are thin proxies to the daemon's
/// `session <target> <op>` runtime API command; the client validates
/// the argument shape locally so a typo is loud rather than
/// round-tripped. The target is the configured peer name - the daemon
/// resolves it to the pair's live direction, BIRD `clear protocols
/// <name>` style - or the numeric session handle.
///
/// - `session <target> soft-in` - re-evaluate the import policy
///   against the pre-policy Adj-RIB-In (FRR `clear ip bgp * soft in`).
/// - `session <target> refresh-in [family]` - send an RFC 2918
///   ROUTE-REFRESH request to the peer for the given family
///   (default `ipv4-unicast`).
fn session(socket: &str, rest: &[String]) -> ExitCode {
    if rest.is_empty() {
        eprintln!(
            "{}",
            usage_line!(
                "lrctl",
                "session",
                "<name | handle>",
                "<soft-in | refresh-in [family]>"
            )
            .render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    }
    // `rest[0]` is the target; `rest[1]` is the op; `rest[2..]` is
    // op-specific. A single-token target passes through untouched so
    // the daemon's resolver decides - it holds the session table, so
    // an unknown name or handle is its error to report.
    let target = &rest[0];
    if let Some(code) = wire_token_err(
        target,
        &usage_line!(
            "lrctl",
            "session",
            "<name | handle>",
            "<soft-in | refresh-in [family]>"
        ),
    ) {
        return code;
    }
    if rest.len() < 2 {
        eprintln!(
            "error: session {target} requires an op (try 'soft-in' or 'refresh-in [family]')"
        );
        return ExitCode::from(2);
    }
    let op = rest[1].as_str();
    match op {
        "soft-in" => {
            // No extra args expected.
            if rest.len() != 2 {
                eprintln!(
                    "{}",
                    usage_line!("lrctl", "session", &target, "soft-in").render_for(Stream::Stderr)
                );
                return ExitCode::from(2);
            }
            proxy(socket, &format!("session {target} soft-in"))
        }
        "refresh-in" => {
            // Optional family argument (default ipv4-unicast).
            let family = if rest.len() == 2 {
                "ipv4-unicast"
            } else if rest.len() == 3 {
                if let Some(code) = wire_token_err(
                    &rest[2],
                    &usage_line!(
                        "lrctl",
                        "session",
                        "<name | handle>",
                        "refresh-in",
                        "[family]"
                    ),
                ) {
                    return code;
                }
                rest[2].as_str()
            } else {
                eprintln!(
                    "{}",
                    usage_line!("lrctl", "session", &target, "refresh-in", "[family]")
                        .render_for(Stream::Stderr)
                );
                return ExitCode::from(2);
            };
            proxy(socket, &format!("session {target} refresh-in {family}"))
        }
        other => {
            eprintln!("error: unknown session op '{other}'");
            eprintln!(
                "{}",
                usage_line!(
                    "lrctl",
                    "session",
                    "<name | handle>",
                    "<soft-in | refresh-in [family]>"
                )
                .render_for(Stream::Stderr)
            );
            ExitCode::from(2)
        }
    }
}

/// `lrctl filter compile <body>` - client-side filter validation.
/// Compiles the body through `lr_policy::filter::compile` and reports
/// `ok` on success or the parse error (with 1-indexed line/column) on
/// failure. No daemon connection is needed: this is the same path the
/// daemon runs at startup, so an `ok` here means the body will compile
/// when the daemon reloads.
fn filter(rest: &[String]) -> ExitCode {
    if rest.is_empty() {
        eprintln!(
            "{}",
            usage_line!("lrctl", "filter", "compile", "<body>").render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    }
    match rest[0].as_str() {
        "compile" => {
            if rest.len() < 2 {
                eprintln!(
                    "{}",
                    usage_line!("lrctl", "filter", "compile", "<body>").render_for(Stream::Stderr)
                );
                return ExitCode::from(2);
            }
            // The body is a single shell-quoted argument. Multiple
            // args after `compile` are joined with spaces so the
            // operator does not have to wrap multi-statement bodies
            // in extra quotes (`lrctl filter compile 'if net ~ 10/8 then accept;'`
            // and `lrctl filter compile if net ~ 10/8 then accept;`
            // both work - the shell tokenises the latter into one arg
            // per word, we re-join).
            let body = rest[1..].join(" ");
            match lr_policy::filter::compile("lrctl", &body) {
                Ok(f) => {
                    let n_stmts = f.body.stmts.len();
                    let n_fns = f.functions.len();
                    println!(
                        "ok ({n_stmts} statement(s){})",
                        if n_fns > 0 {
                            format!(", {n_fns} function(s)")
                        } else {
                            String::new()
                        }
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    // Phase 0: positioned diagnostic with a
                    // caret snippet under the offending source line.
                    eprintln!(
                        "{}",
                        lr_policy::filter::render_snippet(
                            &body,
                            e.span,
                            &format!("parse error at {}:{}: {}", e.line, e.col, e.kind),
                        )
                    );
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("error: unknown filter subcommand '{other}'");
            eprintln!(
                "{}",
                usage_line!("lrctl", "filter", "compile", "<body>").render_for(Stream::Stderr)
            );
            ExitCode::from(2)
        }
    }
}

// ---------------------------------------------------------------------------
// Transport - Unix domain socket client on Unix; Windows named-pipe client
// on Windows. Both expose the same `round_trip` shape so the proxy layer
// above stays platform-agnostic.
// ---------------------------------------------------------------------------

/// The inter-write silence budget for short request/reply commands.
/// Every request pipelines `quit` behind the command (see the
/// transports), so the reply's end is EOF and the budget only guards
/// a daemon that hangs mid-reply or never answers; 5 s covers a
/// loaded runner's slowest slice between two writes.
#[cfg(any(unix, windows))]
const REPLY_SILENCE: std::time::Duration = std::time::Duration::from_secs(5);

/// The inter-write silence budget for route dumps. The daemon streams
/// a whole Loc-RIB - the client's own socket buffer holds only a slice
/// of it, so the gap between two writes is the daemon iterating the
/// next slice. On a loaded machine (a benchmark feed running
/// concurrently, a starved CI runner) that gap can exceed a
/// short-command budget, so the dump gets its own, larger budget; the
/// reply's end is still EOF after the pipelined `quit`.
#[cfg(any(unix, windows))]
const DUMP_SILENCE: std::time::Duration = std::time::Duration::from_secs(60);

#[cfg(any(unix, windows))]
fn read_reply(stream: impl std::io::Read, silence: std::time::Duration) -> Result<String, String> {
    read_reply_silence(stream, silence)
}

/// [`read_reply`] with the silence budget injected, so the timeout
/// path is testable in milliseconds instead of the real budgets.
/// The reply's end is EOF (the daemon closes after the pipelined
/// `quit`); the budget only fires for a daemon that stopped writing
/// -- a hang mid-reply or one that never answered.
#[cfg(any(unix, windows))]
fn read_reply_silence(
    mut stream: impl std::io::Read,
    silence: std::time::Duration,
) -> Result<String, String> {
    use std::io::ErrorKind;
    use std::time::{Duration, Instant};

    let mut deadline = Instant::now() + silence;
    let mut body = Vec::new();
    let mut chunk = [0; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(size) => {
                body.extend_from_slice(&chunk[..size]);
                deadline = Instant::now() + silence;
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= deadline {
                    return Err("read: timed out before the daemon finished the reply".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(format!("read: {error}")),
        }
    }
    String::from_utf8(body).map_err(|error| format!("non-utf8 reply: {error}"))
}

#[cfg(unix)]
mod transport {
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    pub fn round_trip(socket: &str, cmd: &str) -> Result<String, String> {
        request(socket, cmd, super::REPLY_SILENCE)
    }

    /// Send a command whose reply spans many writes (the bare
    /// `routes` dump, its `routes <prefix>` point form, the BIRD-style
    /// `show route` views) and read its whole reply. The dump budget
    /// applies to all of them: a full table's reply reaches the
    /// client in slices.
    pub fn route_dump(socket: &str, cmd: &str) -> Result<String, String> {
        request(socket, cmd, super::DUMP_SILENCE)
    }

    /// Send one command and read its whole reply. The command is
    /// pipelined with a trailing `quit`: the daemon answers the
    /// command, reads the `quit` and closes the connection, so the
    /// reply's end is EOF - not a client-side guess. The old read
    /// stopped at the first quiet read on the assumption that the
    /// daemon's whole reply lands in one write, which only holds
    /// while the reply fits the socket buffer; a `show roa` dump
    /// larger than the buffer arrives in several writes, and the
    /// client silently returned the first slice under a zero exit
    /// code. The `silence` budget only fires when the daemon stops
    /// writing before EOF.
    fn request(socket: &str, cmd: &str, silence: std::time::Duration) -> Result<String, String> {
        let mut conn = UnixStream::connect(socket).map_err(|e| format!("connect {socket}: {e}"))?;
        let wire = if cmd.ends_with('\n') {
            format!("{cmd}quit\n")
        } else {
            format!("{cmd}\nquit\n")
        };
        conn.write_all(wire.as_bytes())
            .map_err(|e| format!("write: {e}"))?;
        conn.flush().map_err(|e| format!("flush: {e}"))?;
        conn.set_nonblocking(true)
            .map_err(|e| format!("nonblocking: {e}"))?;
        super::read_reply(conn, silence)
    }
}

// ---------------------------------------------------------------------------
// Windows named-pipe client - the counterpart of `api_windows.rs`'s
// server. `lr-daemon` already listens on `\\.\pipe\<name>`; without this
// transport `lrctl` could not talk to it (issue #43: the runtime API was
// inconsistent across the CLI binaries - the daemon listened, the client
// refused). The shape mirrors the Unix transport: write the command plus
// the pipelined `quit`, then read until the pipe breaks (EOF) with a
// silence deadline that guards a hung daemon.
//
// `PIPE_NOWAIT` (the legacy non-blocking mode from LAN Manager 2.0) is
// the same knob the server already uses for its idle read loop; we keep
// the two ends symmetric rather than reaching for overlapped I/O, which
// would not buy anything for a single-shot request/response client.
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod transport {
    use std::io::{Read, Write};
    use std::thread;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;

    /// Windows system error codes returned by `GetLastError` that the
    /// read loop needs to interpret. Named so the `Read` impl below
    /// does not carry magic numbers.
    ///
    /// `ERROR_BROKEN_PIPE` (109): the server closed its end cleanly - EOF.
    /// `ERROR_NO_DATA` (232): the pipe is in a closing state - also
    /// EOF. Windows returns this variant transiently when the server
    /// has called `CloseHandle` on its end of the pipe but the kernel
    /// has not yet torn down the client's view. Treating it as EOF
    /// (rather than a hard error) lets the client observe the
    /// `shutdown` reply the daemon flushed just before closing.
    /// `ERROR_PIPE_BUSY` (231): all pipe instances are in use; the
    /// client retries (see `connect_with_retry`).
    /// `ERROR_FILE_NOT_FOUND` (2): no pipe instance with the name is
    /// currently listening - the server's accept loop hands out
    /// instances one at a time and a transient zero-instance window
    /// can occur while it recycles a failed instance (the pipe name
    /// exists only while an instance handle is open). The client
    /// retries for a short bounded window before failing (see
    /// `connect_with_retry`).
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_NO_DATA: u32 = 232;
    const ERROR_PIPE_BUSY: u32 = 231;
    const ERROR_FILE_NOT_FOUND: u32 = 2;

    pub fn round_trip(socket: &str, cmd: &str) -> Result<String, String> {
        request(socket, cmd, super::REPLY_SILENCE)
    }

    /// Send a command whose reply spans many writes and read its
    /// whole reply - the same dump budget and EOF contract the Unix
    /// transport documents.
    pub fn route_dump(socket: &str, cmd: &str) -> Result<String, String> {
        request(socket, cmd, super::DUMP_SILENCE)
    }

    /// Send one command and read its whole reply, pipelining `quit`
    /// behind the command so the reply's end is the pipe's EOF - the
    /// same contract the Unix transport documents (a reply larger
    /// than the pipe buffer spans several writes, and a first-silence
    /// read would return only the first slice under a zero exit
    /// code).
    fn request(socket: &str, cmd: &str, silence: std::time::Duration) -> Result<String, String> {
        let pipe_name = crate::pipe_name::normalize_pipe_name(socket);
        let name_wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = connect_with_retry(&name_wide, &pipe_name)?;
        let mut stream = NamedPipeClientStream::new(handle);

        // Send the command plus the pipelined `quit` - the server
        // answers the command, reads the `quit` and closes its end,
        // which surfaces to this client as EOF.
        let wire = if cmd.ends_with('\n') {
            format!("{cmd}quit\n")
        } else {
            format!("{cmd}\nquit\n")
        };
        stream
            .write_all(wire.as_bytes())
            .map_err(|e| format!("write: {e}"))?;
        stream.flush().map_err(|e| format!("flush: {e}"))?;

        super::read_reply(stream, silence)
    }

    /// Open an existing named pipe via `CreateFileW`. The server hands
    /// out instances one at a time from its accept loop, so two
    /// transient errors are retried rather than reported:
    ///
    /// - `ERROR_PIPE_BUSY` - all instances are in use; the server will
    ///   have one free momentarily. Retried against the 5 s deadline.
    /// - `ERROR_FILE_NOT_FOUND` - no listening instance exists *right
    ///   now*. The server's accept loop recycles a failed instance
    ///   within one loop turn, so a name that stays missing longer
    ///   means the daemon is gone or its accept loop is wedged; retried
    ///   only for a short bounded window so the daemon-gone case fails
    ///   fast with the crisp `CreateFileW failed (error 2)` message
    ///   instead of burning the full 5 s per attempt. The window is
    ///   2 s: the accept loop's 50-100 ms recycle sleeps stretch on a
    ///   CPU-saturated runner, and a 500 ms window was observed
    ///   expiring during such a stall. The durable fix for the longer
    ///   name-gone windows (a `CreateNamedPipeW` failing for seconds
    ///   under kernel nonpaged-pool exhaustion) is server-side - the
    ///   accept loop retries the creation while the daemon runs (see
    ///   `api_windows.rs::create_listening_instance`); this
    ///   client window only absorbs the short handoff stalls.
    ///
    /// Windows docs recommend `WaitNamedPipe`, but a bounded sleep is
    /// simpler and adequate for the accept cadence.
    fn connect_with_retry(name_wide: &[u16], pipe_name: &str) -> Result<isize, String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let not_found_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let handle = unsafe {
                CreateFileW(
                    name_wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    0 as HANDLE,
                ) as isize
            };
            if handle != INVALID_HANDLE_VALUE as isize {
                return Ok(handle);
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_BUSY {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "connect {pipe_name}: pipe busy (timed out waiting for server)"
                    ));
                }
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            if err == ERROR_FILE_NOT_FOUND && Instant::now() < not_found_deadline {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            return Err(format!(
                "connect {pipe_name}: CreateFileW failed (error {err})"
            ));
        }
    }

    /// One end of an established named-pipe client connection. `Read`
    /// and `Write` delegate to `ReadFile`/`WriteFile` on the
    /// underlying handle. The handle is closed when the stream is
    /// dropped. Mirrors `api_windows.rs::NamedPipeStream` on the
    /// server side.
    struct NamedPipeClientStream {
        handle: isize,
    }

    // Named-pipe handles are safe to move between threads - the kernel
    // serializes access. We never share one across threads though;
    // `round_trip` is synchronous.
    unsafe impl Send for NamedPipeClientStream {}

    impl NamedPipeClientStream {
        fn new(handle: isize) -> Self {
            Self { handle }
        }
    }

    impl Read for NamedPipeClientStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            // Probe the pipe's input buffer without blocking - the
            // modern alternative to the legacy `PIPE_NOWAIT` mode
            // (which fails with `ERROR_PIPE_BUSY` on some handles).
            // `PeekNamedPipe` returns immediately with the number of
            // bytes the next `ReadFile` would yield; 0 means the read
            // would block, which surfaces as `WouldBlock` so the
            // caller's idle-silence read loop can poll on its own
            // cadence.
            let mut available: u32 = 0;
            let rc = unsafe {
                PeekNamedPipe(
                    self.handle as HANDLE,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut available,
                    std::ptr::null_mut(),
                )
            };
            if rc == 0 {
                let err = unsafe { GetLastError() };
                // ERROR_BROKEN_PIPE / ERROR_NO_DATA: the server closed
                // (or is closing) its end - EOF.
                if matches!(
                    err,
                    ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED
                ) {
                    return Ok(0);
                }
                return Err(std::io::Error::from_raw_os_error(err as i32));
            }
            if available == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
            }
            // Data is buffered - `ReadFile` returns immediately with
            // up to `buf.len()` of it (capped at `available` by the
            // kernel, but the cap does not matter: any non-zero read
            // advances the loop).
            let mut bytes_read: u32 = 0;
            let rc = unsafe {
                ReadFile(
                    self.handle as HANDLE,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut bytes_read,
                    std::ptr::null_mut(),
                )
            };
            if rc == 0 {
                let err = unsafe { GetLastError() };
                if matches!(
                    err,
                    ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED
                ) {
                    return Ok(0);
                }
                return Err(std::io::Error::from_raw_os_error(err as i32));
            }
            Ok(bytes_read as usize)
        }
    }

    impl Write for NamedPipeClientStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut bytes_written: u32 = 0;
            let rc = unsafe {
                WriteFile(
                    self.handle as HANDLE,
                    buf.as_ptr(),
                    buf.len() as u32,
                    &mut bytes_written,
                    std::ptr::null_mut(),
                )
            };
            if rc == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(bytes_written as usize)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            // Named pipes transmit on write; the server's BufWriter
            // flushes per response. FlushFileBuffers would block until
            // the server drains, which we do not want here.
            Ok(())
        }
    }

    impl Drop for NamedPipeClientStream {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.handle as HANDLE);
            }
        }
    }
}

// Fallback for platforms with neither Unix domain sockets nor Windows
// named pipes - the original stance that a pretend API is worse than a
// clear refusal. Every platform the project targets (Linux, macOS, the
// BSDs, Windows) is covered above; this is the theoretical remainder.
#[cfg(not(any(unix, windows)))]
mod transport {
    pub fn route_dump(socket: &str, cmd: &str) -> Result<String, String> {
        round_trip(socket, cmd)
    }

    pub fn round_trip(_socket: &str, _cmd: &str) -> Result<String, String> {
        Err(
            "runtime API requires Unix domain sockets or Windows named pipes (not supported here)"
                .to_string(),
        )
    }
}

/// Send one command to the daemon, print the reply to stdout, and
/// return the appropriate `ExitCode`. A transport failure or a daemon
/// `error:` line is a non-zero exit; everything else is success.
fn proxy(socket: &str, cmd: &str) -> ExitCode {
    match transport::round_trip(socket, cmd) {
        Ok(body) => {
            // The daemon emits `error: <reason>` for unknown commands
            // and malformed arguments. Surface those as a non-zero
            // exit so scripts can branch on them, but still print the
            // body so the operator sees the reason.
            let is_error = body.lines().any(|l| l.starts_with("error:"));
            print!("{body}");
            // Ensure a trailing newline so chained shell pipelines see
            // clean output even when the daemon omitted one.
            if !body.ends_with('\n') {
                println!();
            }
            if is_error {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            eprintln!("lrctl: {e}");
            ExitCode::from(1)
        }
    }
}

/// Like [`proxy`] but returns the raw reply body instead of printing
/// it. Used by [`proxy_pretty`], whose renderer needs the unprinted
/// body. A transport failure prints the reason and maps to exit 1;
/// a daemon `error:` reply stays `Ok` here - the caller decides how
/// it renders.
fn proxy_raw(socket: &str, cmd: &str) -> Result<String, ExitCode> {
    match transport::round_trip(socket, cmd) {
        Ok(body) => Ok(body),
        Err(e) => {
            eprintln!("lrctl: {e}");
            Err(ExitCode::from(1))
        }
    }
}

/// [`proxy_raw`] plus a pretty renderer, with the same daemon-error
/// contract as [`proxy_with_output`]: a reply carrying an `error:`
/// line marks a daemon-side refusal, renders through
/// [`lrctl_pretty::render_error`] and exits 1, instead of feeding the
/// refusal to the command's success renderer under a zero exit code.
/// The default format on a TTY is `Pretty`, so without this check the
/// exit code of `lrctl show session <unknown>` silently depended on
/// whether stdout was a terminal - a scripted `--format=pretty` run
/// reported success where the plain run reported failure.
fn proxy_pretty(
    socket: &str,
    cmd: &str,
    output: Output,
    render: fn(&str, bool) -> String,
) -> ExitCode {
    match proxy_raw(socket, cmd) {
        Ok(body) => {
            if body.lines().any(|line| line.starts_with("error:")) {
                print!("{}", lrctl_pretty::render_error(&body, output.color));
                return ExitCode::from(1);
            }
            let rendered = render(&body, output.color);
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }
            ExitCode::SUCCESS
        }
        Err(code) => code,
    }
}

/// Like [`proxy`] but with the full output-format machinery. The
/// daemon's reply is dispatched through three paths:
///
/// - `Format::Plain` - printed verbatim (the legacy wire shape
///   scripts parse).
/// - `Format::Pretty` - passed through `pretty(body, color)` for
///   the human-readable view (section headings, aligned tables,
///   colour-coded session states).
/// - `Format::Json(fmt)` - passed through `parser(body)` to produce
///   a [`JValue`], then serialized in the requested JSON format.
///
/// A transport failure or a daemon `error:` line is a non-zero exit
/// in every mode. Under JSON, a daemon error surfaces as
/// `{"ok":false,"error":"..."}` so a JSON-consuming script sees the
/// same shape across success and failure. Under Pretty, an error
/// gets a bold-red `Error:` prefix. Under Plain, the error body is
/// printed verbatim.
fn proxy_with_output(
    socket: &str,
    cmd: &str,
    output: Output,
    parser: fn(&str) -> JValue,
    pretty: fn(&str, bool) -> String,
) -> ExitCode {
    print_reply(transport::round_trip(socket, cmd), output, |body| {
        print_formatted_body(body, output, parser, pretty);
    })
}

/// [`proxy_with_output`] with the dump budget: the reply spans many
/// writes (a whole-table view), so a loaded daemon's slice between
/// two writes gets the [`DUMP_SILENCE`] budget instead of the
/// short-command one. See [`transport::route_dump`].
fn proxy_dump_with_output(
    socket: &str,
    cmd: &str,
    output: Output,
    parser: fn(&str) -> JValue,
    pretty: fn(&str, bool) -> String,
) -> ExitCode {
    print_reply(transport::route_dump(socket, cmd), output, |body| {
        print_formatted_body(body, output, parser, pretty);
    })
}

fn print_reply(
    reply: Result<String, String>,
    output: Output,
    on_success: impl FnOnce(&str),
) -> ExitCode {
    match reply {
        Ok(body) => {
            if let Some(reason) = body.lines().find_map(|line| line.strip_prefix("error:")) {
                match output.format {
                    Format::Json(fmt) => print_json_error(reason.trim(), fmt),
                    Format::Pretty => print!("{}", lrctl_pretty::render_error(&body, output.color)),
                    Format::Plain => print_line_body(&body),
                }
                return ExitCode::from(1);
            }
            on_success(&body);
            ExitCode::SUCCESS
        }
        Err(error) => {
            if let Format::Json(fmt) = output.format {
                print_json_error(&error, fmt);
            } else {
                eprintln!("lrctl: {error}");
            }
            ExitCode::from(1)
        }
    }
}

fn print_json_error(reason: &str, fmt: JsonFormat) {
    let mut error = JObject::new();
    error.push_bool("ok", false).push_str("error", reason);
    print_json(&JValue::Object(error), fmt);
}

fn print_formatted_body(
    body: &str,
    output: Output,
    parser: fn(&str) -> JValue,
    pretty: fn(&str, bool) -> String,
) {
    match output.format {
        Format::Json(fmt) => print_json(&parser(body), fmt),
        Format::Pretty => print_line_body(&pretty(body, output.color)),
        Format::Plain => print_line_body(body),
    }
}

fn print_line_body(body: &str) {
    print!("{body}");
    if !body.ends_with('\n') {
        println!();
    }
}

/// Serialise a [`JValue`] to stdout in the requested format, with a
/// trailing newline so shell pipelines see clean output. Lives here
/// (not on `JValue` itself) so the serializer module does not pull
/// `std::io::Write` for a single helper.
fn print_json(v: &JValue, fmt: JsonFormat) {
    let s = match fmt {
        JsonFormat::Compact => v.to_json(),
        JsonFormat::Pretty => v.to_pretty(),
    };
    println!("{s}");
}

// ---------------------------------------------------------------------------
// JSON parsers - one per daemon command. Each parser takes the raw
// line-oriented daemon reply and produces a [`JValue`] that captures
// the same information. The shapes are documented in
// docs/bindings/lrctl-json.md.
// ---------------------------------------------------------------------------

fn parse_routes_body(body: &str) -> JValue {
    let mut routes = JArray::new();
    let (rows, skipped) = lrctl_pretty::parse_route_rows(body);
    lrctl_pretty::warn_unparsed_route_lines(skipped);
    for row in rows {
        let mut route = JObject::new();
        route.push_str("prefix", row.prefix);
        if row.next_hop == "(none)" {
            route.push("next_hop", JValue::Null);
        } else {
            route.push_str("next_hop", row.next_hop);
        }
        route.push_str("protocol", row.proto);
        push_typed(&mut route, "metric", row.metric);
        push_typed(&mut route, "path_id", row.path_id);
        if let Some(label) = row.label {
            push_typed(&mut route, "label", label);
        } else {
            route.push("label", JValue::Null);
        }
        // The BGP path-attribute tail: each `key=value` token becomes
        // its own field (`as_path`, `origin`, `local_pref`, `med`,
        // `communities`, `large_communities`) - a row without
        // attributes (OSPF, Babel, static) carries none of them.
        for field in row.attrs {
            if let Some((key, value)) = field.split_once('=') {
                push_typed(&mut route, &key.replace('-', "_"), value);
            }
        }
        routes.push(JValue::Object(route));
    }
    JValue::Array(routes)
}

/// Parse the daemon's `status` reply (`key value\n` lines) into a
/// JSON object. The keys are normalised to `snake_case` (the daemon
/// uses `local-as`, the JSON shape uses `local_as`) so a JSON
/// consumer does not have to deal with hyphens-as-key-characters.
/// Parse a line-oriented `key=value ...` body (the `show route` /
/// `show protocols` / `show ospf` / `show babel` shape) into a JSON
/// array with one object per line. The first token of a line is
/// treated as the `prefix` field when it carries no `=` (the
/// `show route` line shape); every other token splits on the first
/// `=`.
fn parse_key_value_lines(body: &str) -> JValue {
    let mut arr = JArray::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut entry = JObject::new();
        for (idx, token) in line.split_whitespace().enumerate() {
            if let Some((key, value)) = token.split_once('=') {
                push_typed(&mut entry, &key.replace('-', "_"), value);
            } else if idx == 0 {
                entry.push_str("prefix", token);
            }
        }
        arr.push(JValue::Object(entry));
    }
    JValue::Array(arr)
}

fn parse_status_body(body: &str) -> JValue {
    let mut o = JObject::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // The status body is `key value` (one space). The first
        // space splits the key from the value; the value keeps its
        // own internal spacing.
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        let key = key.replace('-', "_");
        push_typed(&mut o, &key, value);
    }
    JValue::Object(o)
}

/// Parse the daemon's `show status` reply. Same shape as `status`
/// plus a `kind=` summary block and a `memory` line - but the
/// `kind=KIND total=N established=M` lines are nested under a
/// `by_protocol` array, and the `memory rss-bytes=N vsize-bytes=M`
/// line is nested under a `memory` object. The `sessions N
/// established M` line carries two counters and splits into two
/// number fields, the shape `docs/bindings/lrctl-json.md` documents.
fn parse_show_status_body(body: &str) -> JValue {
    let mut o = JObject::new();
    let mut by_protocol = JArray::new();
    let mut memory = JObject::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Indented `  kind=... total=... established=...` line -> push to
        // `by_protocol`. The leading spaces were stripped above; the
        // distinguishing token is `kind=`.
        if let Some(rest) = line.strip_prefix("kind=") {
            // rest = "bgp total=1 established=0"
            let mut entry = JObject::new();
            let mut tokens = rest.split_whitespace();
            if let Some(kind) = tokens.next() {
                entry.push_str("kind", kind);
            }
            for tok in tokens {
                if let Some((k, v)) = tok.split_once('=') {
                    push_typed(&mut entry, &k.replace('-', "_"), v);
                }
            }
            by_protocol.push(JValue::Object(entry));
            continue;
        }
        if let Some(rest) = line.strip_prefix("memory ") {
            // rest = "rss-bytes=N vsize-bytes=M"
            for tok in rest.split_whitespace() {
                if let Some((k, v)) = tok.split_once('=') {
                    push_typed(&mut memory, &k.replace('-', "_"), v);
                }
            }
            continue;
        }
        // `sessions N established M` - two counters on one line. A
        // plain `key value` split would stuff them into one string
        // (`"sessions": "1 established 0"`) and lose the number
        // fields the JSON contract documents.
        if let Some(rest) = line.strip_prefix("sessions ") {
            // rest = "N established M"
            let mut tokens = rest.split_whitespace();
            if let Some(total) = tokens.next() {
                push_typed(&mut o, "sessions", total);
            }
            if let Some(established) = tokens
                .next()
                .and_then(|tok| tok.strip_prefix("established="))
            {
                push_typed(&mut o, "established", established);
            }
            continue;
        }
        // Fallback: a `key value` line, like the plain `status`
        // command.
        if let Some((key, value)) = line.split_once(' ') {
            let key = key.replace('-', "_");
            push_typed(&mut o, &key, value);
        }
    }
    if !by_protocol.is_empty() {
        // Surface the protocol count as a top-level integer field
        // alongside the per-protocol array - a monitoring/alerting
        // consumer can read `protocol_count` to alert on "expected
        // 3 protocols, got N" without parsing the array. Uses
        // `JArray::len` (the previously-dead-code accessor on
        // `JArray`) so the count is read off the same array the
        // serializer iterates, not a hand-maintained counter that
        // could drift if the parsing loop ever grows more push
        // sites.
        o.push_uint("protocol_count", by_protocol.len() as u64);
        o.push("by_protocol", JValue::Array(by_protocol));
    }
    if !memory.is_empty() {
        o.push("memory", JValue::Object(memory));
    }
    JValue::Object(o)
}

/// Parse the daemon's `sessions` reply (one `#N key=value key=value ...`
/// line per session) into a JSON array of objects. Each `key=value`
/// pair becomes a field on the per-session object. Keys are
/// normalised to `snake_case`.
fn parse_sessions_body(body: &str) -> JValue {
    let mut a = JArray::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // A session line starts with `#N ` where N is the numeric
        // handle. The leading `#` is NOT a comment marker (unlike
        // the daemon's `# route installed ...` lines, which are
        // routing-log lines and not part of `sessions`). The
        // distinguishing rule: `#` immediately followed by a digit
        // is a session line; `#` followed by anything else is a
        // comment line.
        let line = match line
            .strip_prefix('#')
            .filter(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
        {
            Some(rest) => rest,
            None => continue,
        };
        let mut entry = JObject::new();
        let mut tokens = line.split_whitespace();
        if let Some(handle) = tokens.next() {
            entry.push_str("handle", handle);
        }
        for tok in tokens {
            if let Some((k, v)) = tok.split_once('=') {
                push_typed(&mut entry, &k.replace('-', "_"), v);
            }
        }
        a.push(JValue::Object(entry));
    }
    JValue::Array(a)
}

/// Parse the daemon's `show routes count` reply (`total N\n  proto=P
/// routes=M` lines) into a JSON object with `total` and `by_protocol`
/// fields.
fn parse_routes_count_body(body: &str) -> JValue {
    let mut o = JObject::new();
    let mut by_protocol = JArray::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("total ") {
            push_typed(&mut o, "total", rest);
            continue;
        }
        if let Some(rest) = line.strip_prefix("proto=") {
            // rest = "bgp routes=N"
            let mut entry = JObject::new();
            let mut tokens = rest.split_whitespace();
            if let Some(proto) = tokens.next() {
                entry.push_str("protocol", proto);
            }
            for tok in tokens {
                if let Some((k, v)) = tok.split_once('=') {
                    push_typed(&mut entry, &k.replace('-', "_"), v);
                }
            }
            by_protocol.push(JValue::Object(entry));
            continue;
        }
    }
    if !by_protocol.is_empty() {
        // Surface the protocol count alongside the per-protocol
        // array - same rationale as `parse_show_status_body`:
        // `JArray::len` reads off the same array the serializer
        // iterates, so a monitoring consumer can alert on a count
        // delta without parsing the array.
        o.push_uint("protocol_count", by_protocol.len() as u64);
        o.push("by_protocol", JValue::Array(by_protocol));
    }
    JValue::Object(o)
}

/// Parse the daemon's `show memory` reply (`uptime-secs N\nrss-bytes
/// N\nvsize-bytes N` lines) into a JSON object. Same key-normalisation
/// as `parse_status_body`.
fn parse_show_memory_body(body: &str) -> JValue {
    let mut o = JObject::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(' ') {
            push_typed(&mut o, &k.replace('-', "_"), v);
        }
    }
    JValue::Object(o)
}

/// Push a typed `JValue` for `key`/`value` onto `o`. Numeric values
/// parse to `UInt` (so an AS number like `64512` renders as a JSON
/// number, not a string); `true`/`false` parse to `Bool`; the
/// sentinel `unknown` (BIRD parity for "no value available")
/// becomes a JSON `null` so a consumer can distinguish "no value"
/// from the string `"unknown"`. A value that carries a decimal
/// point or an exponent (`12.3`, `1.5e-3`, `load-average 1.5`) and
/// parses as a finite `f64` is pushed through
/// [`JObject::push_float`](lrctl_json::JObject::push_float), so the
/// JSON output carries the number as a number rather than the
/// quoted string the previous shape silently fell back to.
/// Non-finite `f64` values (`NaN`, `+/-Infinity`) - which
/// `f64::parse` accepts for the strings `"NaN"` / `"inf"` /
/// `"-inf"` - stay as `Str` so the writer never has to emit invalid
/// JSON for a status line the daemon did not actually intend to be
/// numeric. Anything else stays a `Str`.
///
/// The value arrives in the daemon's wire spelling - free-form
/// values carry the display escape's `\\u{...}` spellings for
/// non-printable and non-ASCII characters - so the spellings are
/// decoded back to the raw string first and the JSON encoder
/// applies its own escaping. A value with no backslash is borrowed;
/// the route-dump hot path never allocates.
fn push_typed(o: &mut JObject, key: &str, value: &str) {
    let decoded;
    let value = if value.contains('\\') {
        decoded = crate::display_escape::unescape_display(value);
        decoded.as_ref()
    } else {
        value
    };
    if value == "unknown" {
        o.push(key, JValue::Null);
    } else if value == "true" {
        o.push_bool(key, true);
    } else if value == "false" {
        o.push_bool(key, false);
    } else if let Ok(n) = value.parse::<u64>() {
        o.push_uint(key, n);
    } else if let Ok(n) = value.parse::<i64>() {
        o.push(key, JValue::Int(n));
    } else if looks_numeric(value) {
        // Only attempt a float parse when the value carries a
        // decimal point or an exponent - this avoids surprising
        // coercions like `"0"` (already covered by `u64` above)
        // or `"NaN"` / `"inf"` being silently turned into a
        // JSON `null`. The `f64::parse` call below still rejects
        // non-finite values (which `looks_numeric` would
        // otherwise admit for `"inf"` / `"nan"` strings), so the
        // writer never sees a `JValue::Float(f64::NAN)`.
        match value.parse::<f64>() {
            Ok(f) if f.is_finite() => o.push_float(key, f),
            _ => o.push_str(key, value),
        };
    } else {
        o.push_str(key, value);
    }
}

/// Heuristic: does `value` carry a decimal point or an exponent
/// marker that signals "this is a fractional number, not an
/// integer"? `u64` and `i64` parsing already absorbed the integer
/// forms before `push_typed` reaches the float arm, so this gate's
/// only job is to keep strings like `"NaN"` / `"inf"` / `"-inf"`
/// (which `f64::parse` accepts and would otherwise produce a
/// non-finite `f64`) out of the float path entirely. The set is
/// small enough that a linear scan beats a regex; the strings are
/// short (status-line tokens are at most a few dozen bytes).
fn looks_numeric(value: &str) -> bool {
    value.bytes().any(|b| matches!(b, b'.' | b'e' | b'E'))
}

#[cfg(test)]
mod show_status_json_tests {
    use super::parse_show_status_body;

    /// The `sessions N established M` line must split into two number
    /// fields, the shape `docs/bindings/lrctl-json.md` documents - a
    /// `key value` fallback would emit `"sessions": "3 established 1"`.
    #[test]
    fn sessions_line_splits_into_two_number_fields() {
        let body = concat!(
            "version 1.0.0\n",
            "local-as 64512\n",
            "uptime-secs 42\n",
            "sessions 3 established 1\n",
            "rib-entries 7\n",
            "  kind=bgp total=1 established=1\n",
            "memory rss-bytes=1000 vsize-bytes=2000\n",
        );
        let json = parse_show_status_body(body).to_json();
        assert!(
            json.contains(r#""sessions":3"#),
            "sessions should be its own number field: {json}"
        );
        assert!(
            json.contains(r#""established":1"#),
            "established should be its own number field: {json}"
        );
        assert!(
            !json.contains(r#""sessions":""#),
            "sessions must never degrade to a string: {json}"
        );
        // The surrounding fields keep their shapes.
        assert!(
            json.contains(r#""local_as":64512"#),
            "local_as stays a number: {json}"
        );
        assert!(
            json.contains(r#""by_protocol":[{"kind":"bgp","total":1,"established":1}]"#),
            "the kind= breakdown keeps its shape: {json}"
        );
    }

    /// A body without the sessions line (a future or trimmed shape)
    /// parses without inventing fields.
    #[test]
    fn body_without_sessions_line_parses_cleanly() {
        let json = parse_show_status_body("version 1.0.0\n").to_json();
        assert_eq!(json, r#"{"version":"1.0.0"}"#);
    }
}

#[cfg(test)]
mod route_output_tests {
    use super::parse_routes_body;

    /// Multiple paths of one prefix - the exact-prefix point read's
    /// reply shape (`routes <prefix>`: one line per stored path,
    /// RFC 7911 Add-Path identifiers included) - parses into one
    /// object per path.
    #[test]
    fn every_path_of_a_prefix_parses_into_its_own_object() {
        let body = concat!(
            "203.0.113.0/24 via 192.0.2.1 proto=Bgp metric=100 path-id=1 label=16000\n",
            "203.0.113.0/24 via (none) proto=Bgp metric=200 path-id=4294967295\n",
        );
        assert_eq!(
            parse_routes_body(body).to_json(),
            concat!(
                r#"[{"prefix":"203.0.113.0/24","next_hop":"192.0.2.1","protocol":"Bgp","#,
                r#""metric":100,"path_id":1,"label":16000},"#,
                r#"{"prefix":"203.0.113.0/24","next_hop":null,"protocol":"Bgp","#,
                r#""metric":200,"path_id":4294967295,"label":null}]"#,
            ),
        );
    }

    /// The BGP path-attribute tail becomes one JSON field per
    /// attribute (`as_path` numeric-joined, `local_pref` typed), a
    /// labelled row keeps both label and tail, and a tail-less row
    /// carries none of the keys.
    #[test]
    fn attribute_tail_becomes_json_fields() {
        let body = concat!(
            "203.0.113.0/24 via 192.0.2.1 proto=Bgp metric=0 path-id=0 label=16000 ",
            "as-path=64512,65001,{65002,65003} origin=igp local-pref=100 med=10 ",
            "communities=65000:1,no-export large-communities=65000:1:2\n",
            "198.51.100.0/24 via 192.0.2.2 proto=Ospfv2 metric=20 path-id=0\n",
        );
        let json = parse_routes_body(body).to_json();
        assert!(
            json.contains(concat!(
                r#""label":16000,"as_path":"64512,65001,{65002,65003}","#,
                r#""origin":"igp","local_pref":100,"med":10,"#,
                r#""communities":"65000:1,no-export","#,
                r#""large_communities":"65000:1:2"}"#
            )),
            "json: {json}"
        );
        assert!(
            json.contains(
                r#"{"prefix":"198.51.100.0/24","next_hop":"192.0.2.2","protocol":"Ospfv2""#
            ),
            "the bare row still parses: {json}"
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn complete_dump_waits_through_a_gap_between_writes() {
        use std::io::{self, Read};
        use std::time::Duration;

        struct Chunks<'a>(std::slice::Iter<'a, Option<&'a [u8]>>);

        impl Read for Chunks<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                match self.0.next() {
                    Some(Some(chunk)) => {
                        buffer[..chunk.len()].copy_from_slice(chunk);
                        Ok(chunk.len())
                    }
                    Some(None) => Err(io::ErrorKind::WouldBlock.into()),
                    None => Ok(0),
                }
            }
        }

        let chunks: [Option<&[u8]>; 3] = [Some(b"first\n"), None, Some(b"second\n")];
        assert_eq!(
            super::read_reply(Chunks(chunks.iter()), Duration::from_millis(200)).unwrap(),
            "first\nsecond\n",
        );
    }

    /// Every reply ends at EOF (the daemon closes after the
    /// pipelined `quit`), so a producer that goes silent mid-reply is
    /// a hung daemon and the read fails loudly - the old read stopped
    /// at the first quiet read and silently returned the partial
    /// body under a zero exit code. Exercises the budget through
    /// [`super::read_reply_silence`] with a millisecond-scale
    /// deadline so the test does not wait the real budgets out.
    #[cfg(any(unix, windows))]
    #[test]
    fn silence_past_the_budget_ends_the_read() {
        use std::io::{self, Read};
        use std::time::Duration;

        /// Yields the scripted chunks, then `WouldBlock` forever.
        struct SlowDead<'a> {
            chunks: std::slice::Iter<'a, &'a [u8]>,
        }

        impl Read for SlowDead<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                match self.chunks.next() {
                    Some(chunk) => {
                        buffer[..chunk.len()].copy_from_slice(chunk);
                        Ok(chunk.len())
                    }
                    None => Err(io::ErrorKind::WouldBlock.into()),
                }
            }
        }

        // A reply that stops mid-body - the daemon hung between two
        // writes. The read must fail: returning the partial body
        // would truncate a multi-write reply (the regression this
        // test pins).
        let dump_line: &[u8] = b"203.0.113.0/24 via 192.0.2.1 proto=Bgp metric=100 path-id=1\n";
        let dump_chunks = [dump_line];
        let dumped = SlowDead {
            chunks: dump_chunks.iter(),
        };
        assert_eq!(
            super::read_reply_silence(dumped, Duration::from_millis(40)),
            Err("read: timed out before the daemon finished the reply".to_string()),
            "a reply that stops mid-body fails loudly, never truncates"
        );

        /// Never yields a chunk - the daemon hung before answering.
        struct Silent;
        impl Read for Silent {
            fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }
        assert_eq!(
            super::read_reply_silence(Silent, Duration::from_millis(40)),
            Err("read: timed out before the daemon finished the reply".to_string()),
            "a daemon that never answers fails loudly"
        );
    }

    /// The metrics scrape shares the loud-failure contract: a reply
    /// that stalls mid-body must not surface its partial body as a
    /// complete scrape. The old loop broke out of a quiet read as
    /// soon as any body bytes had arrived, so a stalled daemon
    /// handed a truncated exposition under an already-received 200
    /// status line to the caller - printed in full, exit 0.
    #[test]
    fn a_metrics_reply_that_stalls_mid_body_fails_loudly() {
        use std::io::Read;
        use std::time::Duration;

        /// Yields the chunks it was given, then stalls the way a
        /// socket does on a daemon that stopped writing.
        struct Stalled<'a> {
            chunks: std::slice::Iter<'a, &'a [u8]>,
        }
        impl Read for Stalled<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                match self.chunks.next() {
                    Some(chunk) => {
                        buffer[..chunk.len()].copy_from_slice(chunk);
                        Ok(chunk.len())
                    }
                    None => Err(std::io::ErrorKind::WouldBlock.into()),
                }
            }
        }

        // The status line and half the exposition arrive; the rest
        // never does.
        let partial: &[&[u8]] = &[b"HTTP/1.0 200 OK\r\n\r\n# HELP lr_sessions"];
        let stalled = Stalled {
            chunks: partial.iter(),
        };
        assert_eq!(
            super::read_metrics_reply_silence(stalled, Duration::from_millis(40)),
            Err("read: timed out before the daemon finished the reply".to_string()),
            "a scrape that stalls mid-body fails loudly, never truncates"
        );
    }

    /// The dump budget must stay well above the short-command budget:
    /// a route dump is terminated by EOF, and the silence budget only
    /// guards a hung daemon - a single short-command budget (the old
    /// fixed 5 s) discarded every route already received the first
    /// time a loaded machine made the daemon's next slice slower than
    /// the budget. Pin the relationship so a refactor cannot quietly
    /// fold the two budgets back together.
    #[cfg(any(unix, windows))]
    #[test]
    fn dump_silence_budget_outrides_a_slow_slice() {
        use std::time::Duration;
        assert!(
            super::DUMP_SILENCE >= Duration::from_secs(60),
            "a full-table dump must ride out slow slices on a loaded machine"
        );
        assert!(
            super::DUMP_SILENCE > super::REPLY_SILENCE,
            "the dump budget is strictly more generous than the short-command one"
        );
    }
}

#[cfg(test)]
mod push_typed_tests {
    use super::{looks_numeric, push_typed, JArray, JObject, JValue};

    /// A plain decimal-fraction value (the canonical `cpu-percent
    /// 12.3` shape the `JValue::Float` variant exists for) parses
    /// through to `JValue::Float` and renders as a JSON number -
    /// not a quoted string. The previous shape fell back to `Str`
    /// here, so a downstream JSON consumer would have seen
    /// `"cpu-percent":"12.3"` (string) instead of
    /// `"cpu-percent":12.3` (number).
    #[test]
    fn decimal_fraction_becomes_float_not_string() {
        let mut o = JObject::new();
        push_typed(&mut o, "cpu-percent", "12.3");
        let v = JValue::Object(o);
        assert_eq!(v.to_json(), r#"{"cpu-percent":12.3}"#);
    }

    /// Scientific-notation forms (a hypothetical `load-average
    /// 1.5e-1`) parse the same way; the resulting JSON uses the
    /// `Display` form Rust chooses for the parsed `f64` (so `0.15`
    /// rather than `1.5e-1`), which is still a valid JSON number.
    #[test]
    fn scientific_notation_becomes_float() {
        let mut o = JObject::new();
        push_typed(&mut o, "load-average", "1.5e-1");
        let v = JValue::Object(o);
        // Rust's `Display` for `0.15_f64` round-trips to `0.15`.
        assert_eq!(v.to_json(), r#"{"load-average":0.15}"#);
    }

    /// A negative fractional value (e.g. `offset -0.5`) lands in
    /// the float arm too - `i64::parse` rejects the `-0.5` form
    /// (it has a fractional part), so the float arm picks it up.
    #[test]
    fn negative_fraction_becomes_float() {
        let mut o = JObject::new();
        push_typed(&mut o, "offset", "-0.5");
        let v = JValue::Object(o);
        assert_eq!(v.to_json(), r#"{"offset":-0.5}"#);
    }

    /// `NaN` and `+/-Infinity` are *not* legal JSON numbers (ECMA-404
    /// section 9), and `f64::parse` accepts the strings `"NaN"` / `"inf"`
    /// / `"-inf"` - the `looks_numeric` gate keeps these strings
    /// out of the float path entirely (they do not carry `.` or
    /// `e`/`E`), so the parser falls back to `Str` and the writer
    /// never sees a `JValue::Float(f64::NAN)`.
    #[test]
    fn nan_and_infinity_stay_as_strings() {
        // None of these carry a `.` or `e`/`E`, so `looks_numeric`
        // returns false and `push_typed` falls through to `Str`
        // without ever calling `f64::parse`.
        for s in &["NaN", "nan", "inf", "-inf", "Infinity", "-Infinity"] {
            assert!(
                !looks_numeric(s),
                "looks_numeric({s:?}) must be false so NaN/Inf stays a Str"
            );
            let mut o = JObject::new();
            push_typed(&mut o, "value", s);
            let v = JValue::Object(o);
            // Quoted string - the JSON consumer sees a string the
            // daemon actually emitted, not a JSON number that
            // violates ECMA-404.
            let expected = format!(r#"{{"value":"{s}"}}"#);
            assert_eq!(v.to_json(), expected, "for s = {s:?}");
        }
    }

    /// Integer values still take the `UInt`/`Int` paths (the float
    /// arm only fires for values that fail both integer parses) -
    /// the previous shape's behaviour is preserved so existing
    /// JSON consumers do not see `64512` become `64512.0`.
    #[test]
    fn integer_values_stay_as_integers() {
        let mut o = JObject::new();
        push_typed(&mut o, "as", "64512");
        push_typed(&mut o, "neg", "-42");
        let v = JValue::Object(o);
        assert_eq!(v.to_json(), r#"{"as":64512,"neg":-42}"#);
    }

    /// `JArray::len` (the previously-dead-code accessor) returns
    /// the number of items pushed - used by tests that assert an
    /// exact count, and by the empty-array short-circuit in
    /// `parse_show_status_body`.
    #[test]
    fn jarray_len_counts_items() {
        let mut a = JArray::new();
        assert_eq!(a.len(), 0);
        a.push(JValue::UInt(1)).push(JValue::UInt(2));
        assert_eq!(a.len(), 2);
    }

    /// A value carrying the display escape's spellings (the daemon
    /// escaped a non-printable or non-ASCII character in a free-form
    /// string) decodes back to the raw string before the JSON type
    /// is chosen, so the JSON consumer sees the real character and
    /// the JSON encoder applies its own escaping - the wire's
    /// backslash spellings never leak into the JSON output.
    #[test]
    fn escape_spellings_decode_to_the_raw_string() {
        let mut o = JObject::new();
        push_typed(&mut o, "name", "edge-\\u{8fb9}-1");
        push_typed(&mut o, "config", "/etc/lr/\\u{8fb9}.lr");
        let v = JValue::Object(o);
        assert_eq!(
            v.to_json(),
            "{\"name\":\"edge-\u{8fb9}-1\",\"config\":\"/etc/lr/\u{8fb9}.lr\"}",
            "the spellings decode; the JSON encoder re-escapes per JSON rules"
        );
    }

    /// A literal backslash in the source value doubles on the wire
    /// (`\\`) and decodes back to one backslash - the round trip is
    /// unambiguous, and a value that contains the literal text
    /// `\u{41}` never decodes as the character U+0041.
    #[test]
    fn backslash_spellings_round_trip() {
        // The wire carries `a\\b` for a raw `a\b` (the display
        // escape doubles the backslash); the JSON consumer sees one
        // backslash, JSON-escaped by the encoder.
        let mut o = JObject::new();
        push_typed(&mut o, "path", "a\\\\b");
        assert_eq!(JValue::Object(o).to_json(), r#"{"path":"a\\b"}"#);

        // A raw value that literally contains the text `\u{41}`
        // arrives on the wire as `\\u{41}` (the backslash doubled,
        // the rest literal) and decodes back to that 6-character
        // text - never as the character U+0041.
        let mut o = JObject::new();
        push_typed(&mut o, "text", "\\\\u{41}");
        assert_eq!(JValue::Object(o).to_json(), r#"{"text":"\\u{41}"}"#);
    }
}

#[cfg(test)]
mod key_value_lines_tests {
    use super::parse_key_value_lines;

    #[test]
    fn route_line_keeps_the_prefix_and_types_the_fields() {
        let body = "203.0.113.0/24 family=1/1 proto=bgp pref=20 metric=0 via=192.0.2.1 age-ms=7 path-id=0\n";
        let json = parse_key_value_lines(body).to_json();
        assert_eq!(
            json,
            r#"[{"prefix":"203.0.113.0/24","family":"1/1","proto":"bgp","pref":20,"metric":0,"via":"192.0.2.1","age_ms":7,"path_id":0}]"#
        );
    }

    #[test]
    fn protocol_line_keeps_name_state_and_typed_info() {
        let body = "name=ospf proto=ospf state=up info=areas=1,interfaces=2,neighbors=0,full=0\n";
        let json = parse_key_value_lines(body).to_json();
        assert!(json.contains(r#""name":"ospf""#), "json: {json}");
        assert!(json.contains(r#""proto":"ospf""#), "json: {json}");
        assert!(json.contains(r#""state":"up""#), "json: {json}");
        assert!(json.contains(r#""info":"areas=1,interfaces=2,neighbors=0,full=0""#));
    }

    #[test]
    fn empty_body_is_an_empty_array() {
        assert_eq!(parse_key_value_lines("").to_json(), "[]");
    }
}

#[cfg(test)]
mod socket_discovery_tests {
    use super::{scan_api_socket, DEFAULT_CONFIG_SEARCH};

    #[test]
    fn top_level_api_socket_is_found() {
        let text = "local_as 64512;\napi_socket \"/run/custom.api\";\nbgp {\n  local_as 1;\n}\n";
        assert_eq!(
            scan_api_socket(text).as_deref(),
            Some("/run/custom.api"),
            "the top-level key wins"
        );
    }

    #[test]
    fn a_key_inside_a_block_is_ignored() {
        let text = "bgp {\n  api_socket \"/inside.api\";\n}\n";
        assert!(
            scan_api_socket(text).is_none(),
            "a block-scoped key is not the daemon socket"
        );
    }

    #[test]
    fn comments_and_string_hashes_do_not_confuse_the_scan() {
        // `#` inside a quoted value is not a comment; a commented
        // `api_socket` line is not a key.
        let text =
            "desc \"a # not a comment\";\n# api_socket \"/nope.api\";\napi_socket \"/real.api\";\n";
        assert_eq!(scan_api_socket(text).as_deref(), Some("/real.api"));
    }

    #[test]
    fn closed_blocks_return_to_top_level() {
        let text = "bgp {\n  local_as 1;\n}\napi_socket \"/after.api\";\n";
        assert_eq!(scan_api_socket(text).as_deref(), Some("/after.api"));
    }

    #[test]
    fn bird_and_frr_dialects_yield_nothing() {
        assert!(
            scan_api_socket("router bgp 64512;\n neighbor 10.0.0.1 remote-as 64513;\n").is_none()
        );
    }

    #[test]
    fn every_search_path_is_relative_or_absolute() {
        // The list must stay deterministic and readable: no env
        // expansion, no user-tilde (neither is available to a
        // non-interactive CLI run and both would make the resolution
        // depend on the caller).
        for path in DEFAULT_CONFIG_SEARCH {
            assert!(
                path.starts_with('/') || !path.contains(std::path::MAIN_SEPARATOR),
                "unexpected search path {path:?}"
            );
        }
    }
}

/// The banner pins the command surface the dispatcher actually
/// serves, so an operator who reads only the banner meets every
/// door the binary opens.
#[cfg(test)]
mod usage_banner_tests {
    use super::usage;
    use crate::usage::RenderOptions;

    #[test]
    fn banner_lists_the_primary_commands() {
        let rendered = usage().render(&RenderOptions::default());
        for sub in [
            "status",
            "sessions [list]",
            "neighbor [name]",
            "ping",
            "metrics [--metrics-addr ADDR]",
            "routes show [prefix]",
            "show status",
            "show session <name>",
            "show peer-health",
            "roa list",
            "session <name> soft-in",
            "reload",
            "shutdown drain",
            "filter compile <body>",
            "version",
            "help",
        ] {
            assert!(rendered.contains(sub), "banner misses {sub}");
        }
    }

    #[test]
    fn banner_stays_within_the_plain_width() {
        for line in usage().render(&RenderOptions::default()).lines() {
            assert!(line.chars().count() <= 80, "line over the width: {line:?}");
        }
    }
}
