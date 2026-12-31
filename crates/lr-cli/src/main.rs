//! `lr` - the librouting CLI tool.
//!
//! Subcommands:
//!
//! - `lr decode <kind> <hex>` - decode a wire message and print its fields.
//!   `<kind>` is one of `bgp-open`, `bgp-keepalive`, `bfd`.
//! - `lr version` - print the library version + feature flags.
//! - `lr routes list` - dump the kernel routing table (Linux only).
//! - `lr routes add <prefix> <gw> <if_index>` - add a route to the kernel.
//! - `lr routes del <prefix>` - delete a route from the kernel.
//! - `lr mrt parse <file>` - decode an MRT dump file (RFC 6396) record
//!   by record: TABLE_DUMP_V2 peer tables / RIB records and BGP4MP
//!   state changes / messages.
//! - `lr mrt rib <file>` - print the routing table an MRT RIB dump
//!   carries (prefix, peer, AS path, next hop).
//! - `lr mrt diff <a> <b>` - compare two MRT RIB dumps on route
//!   content (per prefix: AS path, next hop, local-pref, MED,
//!   communities); exit 1 when they differ.
//! - `lr parity-replay ...` - wire-level parity harness: replay a
//!   captured BGP message stream into an offline router and dump the
//!   resulting Loc-RIB as MRT, ready to diff against the reference
//!   implementation's own dump.
//!
//! This is a *demonstration* CLI - it intentionally has no dependencies on
//! argument-parsing libraries (clap, structopt) to keep the build fast.
//! Operators looking for a production BGP daemon should look at FRR / BIRD /
//! OpenBGPD; this CLI is for inspecting the librouting library itself.

use std::env;
use std::process::ExitCode;

use lr_core::buf::ReadBuf;
use lr_core::codec::Decoder;

mod bench;
mod mrt_feed;
mod parity;
mod usage;

use usage::{usage_doc, usage_line, Stream};

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The workspace crate list, emitted by `build.rs` from the workspace
/// manifest so that it cannot drift from the members that exist.
const CRATE_LIST: &str = env!("LR_CRATE_LIST");

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return ExitCode::from(1);
    }
    let cmd = args[1].as_str();
    let rest = &args[2..];
    match cmd {
        "version" | "--version" | "-v" => {
            println!("librouting {}", VERSION);
            println!("crates: {}", CRATE_LIST);
            ExitCode::SUCCESS
        }
        "decode" => decode(rest),
        "routes" => routes(rest),
        "mrt" => mrt(rest),
        "parity-replay" => parity::cmd_parity_replay(rest),
        "bench" => bench::cmd_bench(rest),
        "help" | "--help" | "-h" => {
            print_usage();
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("error: unknown command '{}'", cmd);
            print_usage();
            ExitCode::from(2)
        }
    }
}

/// The `lr` usage banner, declared as data and rendered by
/// `crate::usage`.
fn usage() -> crate::usage::UsageDoc {
    usage_doc! {
        title: ["librouting", VERSION, "- CLI tool"],
        synopsis: ["lr <command> [args]"],
        section "COMMANDS" {
            "version" => "Print library version + crate list",
            "decode <kind> <hex>" =>
                "Decode a wire message (kind: bgp-open|bgp-keepalive|bfd)",
            "routes list" => "Dump kernel routing table",
            "routes add <prefix> <gw> <if_index>" => "Add a route to the kernel",
            "routes del <prefix>" => "Delete a route from the kernel",
            "mrt parse <file>" => "Decode an MRT dump record by record",
            "mrt rib <file>" => "Print the RIB an MRT dump carries",
            "mrt diff <a> <b>" => "Content-diff two MRT RIB dumps",
            "mrt diff --prefixes <a> <b>" => "Prefix-set diff of two MRT RIB dumps",
            "mrt to-bird <file>" => "Render an MRT RIB dump as bird-format rows",
            "mrt diff-frr <json> <mrt>..." =>
                "Compare FRR's selected paths to MRT dumps",
            "parity-replay" =>
                "Replay a captured BGP stream into an offline router, dump the Loc-RIB as MRT",
            "bench replay --mrt <file>" =>
                "Replay a real MRT RIB dump into a fresh Loc-RIB, report processing time, memory and path-selection correctness",
            "bench fetch <url>" => "Download a bench source to the cache",
            "bench diff <a> <b>" => "Compare two bench runs' reports",
            "help" => "Show this message",
        }
    }
}

fn print_usage() {
    println!("{}", usage().render_for(Stream::Stdout));
}

fn decode(args: &[String]) -> ExitCode {
    if args.len() < 2 {
        eprintln!(
            "{}",
            usage_line!("lr", "decode", "<kind>", "<hex>").render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    }
    let kind = args[0].as_str();
    let hex = &args[1];
    let bytes = match decode_hex(hex) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("hex parse error: {}", e);
            return ExitCode::from(1);
        }
    };
    match kind {
        "bgp-open" | "bgp-keepalive" => {
            // Use the lr-bgp codec.
            let mut codec = lr_bgp::BgpCodec::new();
            let mut r = ReadBuf::new(&bytes);
            match codec.decode(&mut r) {
                Ok(Some(msg)) => {
                    println!("{:#?}", msg);
                    ExitCode::SUCCESS
                }
                Ok(None) => {
                    eprintln!("error: not enough bytes to decode");
                    ExitCode::from(1)
                }
                Err(e) => {
                    eprintln!("decode error: {}", e);
                    ExitCode::from(1)
                }
            }
        }
        "bfd" => {
            let mut codec = lr_bfd::BfdCodec::new();
            let mut r = ReadBuf::new(&bytes);
            match codec.decode(&mut r) {
                Ok(Some(p)) => {
                    println!("{:#?}", p);
                    ExitCode::SUCCESS
                }
                Ok(None) => {
                    eprintln!("error: not enough bytes to decode");
                    ExitCode::from(1)
                }
                Err(e) => {
                    eprintln!("decode error: {}", e);
                    ExitCode::from(1)
                }
            }
        }
        _ => {
            eprintln!("error: unknown kind '{}'", kind);
            ExitCode::from(2)
        }
    }
}

fn routes(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!(
            "{}",
            usage_line!("lr", "routes", "<list|add|del>").render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    }
    let sub = args[0].as_str();
    match sub {
        "list" => {
            let mut rt = match lr_osroute::RtNetlink::connect() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("rtnetlink connect: {}", e);
                    return ExitCode::from(1);
                }
            };
            use lr_osroute::OsRouteTable;
            let routes = match rt.list_routes() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("list_routes: {}", e);
                    return ExitCode::from(1);
                }
            };
            println!("prefix                            next_hop             if   metric proto");
            for r in routes {
                println!(
                    "{:<32} {:<20} {:<4} {:<6} {:?}",
                    r.prefix.to_string(),
                    r.next_hop
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "(none)".to_string()),
                    r.if_index.unwrap_or(0),
                    r.metric,
                    r.protocol,
                );
            }
            ExitCode::SUCCESS
        }
        "add" => {
            if args.len() < 4 {
                eprintln!(
                    "{}",
                    usage_line!("lr", "routes", "add", "<prefix>", "<gw>", "<if_index>")
                        .render_for(Stream::Stderr)
                );
                return ExitCode::from(2);
            }
            let prefix: lr_core::addr::Prefix = match args[1].parse() {
                Ok(p) => p,
                Err(_) => {
                    eprintln!("invalid prefix: {}", args[1]);
                    return ExitCode::from(1);
                }
            };
            let gw: lr_core::addr::IpAddr = match args[2].parse() {
                Ok(a) => a,
                Err(_) => {
                    eprintln!("invalid gw: {}", args[2]);
                    return ExitCode::from(1);
                }
            };
            let if_index: u32 = match args[3].parse() {
                Ok(i) => i,
                Err(_) => {
                    eprintln!("invalid if_index: {}", args[3]);
                    return ExitCode::from(1);
                }
            };
            let mut rt = match lr_osroute::RtNetlink::connect() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("rtnetlink connect: {}", e);
                    return ExitCode::from(1);
                }
            };
            use lr_osroute::OsRouteTable;
            if let Err(e) = rt.add_route(prefix, gw, if_index) {
                eprintln!("add_route: {}", e);
                return ExitCode::from(1);
            }
            println!("added: {} via {} dev {}", prefix, gw, if_index);
            ExitCode::SUCCESS
        }
        "del" | "delete" => {
            if args.len() < 2 {
                eprintln!(
                    "{}",
                    usage_line!("lr", "routes", "del", "<prefix>").render_for(Stream::Stderr)
                );
                return ExitCode::from(2);
            }
            let prefix: lr_core::addr::Prefix = match args[1].parse() {
                Ok(p) => p,
                Err(_) => {
                    eprintln!("invalid prefix: {}", args[1]);
                    return ExitCode::from(1);
                }
            };
            let mut rt = match lr_osroute::RtNetlink::connect() {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("rtnetlink connect: {}", e);
                    return ExitCode::from(1);
                }
            };
            use lr_osroute::OsRouteTable;
            if let Err(e) = rt.delete_route(prefix) {
                eprintln!("delete_route: {}", e);
                return ExitCode::from(1);
            }
            println!("deleted: {}", prefix);
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("error: unknown routes subcommand '{}'", sub);
            ExitCode::from(2)
        }
    }
}

/// `lr mrt <parse|rib> <file>` - MRT dump tooling on top of `lr-mrt`.
fn mrt(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!(
            "{}",
            usage_line!(
                "lr",
                "mrt",
                "<parse|rib|diff|diff --prefixes|diff-frr|to-bird>",
                "<files...>"
            )
            .render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    }
    let sub = args[0].as_str();
    if sub == "diff" {
        // `diff --prefixes A B` compares the prefix sets only - the
        // mode the reverse bench leg uses, where the source's
        // locally-originated routes carry no fingerprints.
        if args.get(1).map(String::as_str) == Some("--prefixes") {
            if args.len() < 4 {
                eprintln!(
                    "{}",
                    usage_line!("lr", "mrt", "diff", "--prefixes", "<a.mrt>", "<b.mrt>")
                        .render_for(Stream::Stderr)
                );
                return ExitCode::from(2);
            }
            return parity::cmd_mrt_diff_prefixes(&args[2], &args[3]);
        }
        if args.len() < 3 {
            eprintln!(
                "{}",
                usage_line!("lr", "mrt", "diff", "<a.mrt>", "<b.mrt>").render_for(Stream::Stderr)
            );
            return ExitCode::from(2);
        }
        return parity::cmd_mrt_diff(&args[1], &args[2]);
    }
    if sub == "to-bird" {
        return parity::cmd_mrt_to_bird(&args[1..]);
    }
    if sub == "diff-frr" {
        if args.len() < 3 {
            eprintln!(
                "{}",
                usage_line!("lr", "mrt", "diff-frr", "<frr.json>", "<reference.mrt>...")
                    .render_for(Stream::Stderr)
            );
            return ExitCode::from(2);
        }
        return parity::cmd_frr_diff(&args[1], &args[2..]);
    }
    // `parse` and `rib` take exactly one file; anything else - an
    // unknown subcommand, `--help`, a missing operand - answers with
    // the usage line instead of indexing past the argument list.
    if sub != "parse" && sub != "rib" {
        eprintln!("error: unknown mrt subcommand '{}'", sub);
        eprintln!(
            "{}",
            usage_line!(
                "lr",
                "mrt",
                "<parse|rib|diff|diff --prefixes|diff-frr|to-bird>",
                "<files...>"
            )
            .render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    }
    let Some(path) = args.get(1) else {
        eprintln!(
            "{}",
            usage_line!("lr", "mrt", &sub, "<file.mrt>").render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    };
    let path = path.as_str();
    let records = match lr_mrt::parse_file(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("mrt parse error: {}", e);
            return ExitCode::from(1);
        }
    };
    match sub {
        "parse" => {
            for record in &records {
                print_record(record);
            }
            println!("{} record(s)", records.len());
            ExitCode::SUCCESS
        }
        _ => print_rib(&records),
    }
}

/// One summary line per record (the `parse` view).
fn print_record(record: &lr_mrt::MrtRecord) {
    use lr_mrt::MrtRecord;
    match record {
        MrtRecord::PeerIndexTable(pit) => println!(
            "peer-index-table collector={} view=\"{}\" peers={}",
            fmt_bgp_id(pit.collector_bgp_id),
            pit.view_name,
            pit.peers.len()
        ),
        MrtRecord::Rib(t) => println!(
            "rib seq={} prefix={} entries={}",
            t.sequence,
            t.prefix,
            t.entries.len()
        ),
        MrtRecord::Bgp4MpStateChange(sc) => println!(
            "bgp4mp state-change peer-as={} local-as={} {} -> {}",
            sc.common.peer_as, sc.common.local_as, sc.old_state, sc.new_state
        ),
        MrtRecord::Bgp4MpMessage(m) => println!(
            "bgp4mp message peer-as={} local-as={} len={} type={}",
            m.common.peer_as,
            m.common.local_as,
            m.message.len(),
            bgp_msg_type(m)
        ),
        MrtRecord::Unknown { msg_type, subtype } => {
            println!("unknown record type={} subtype={}", msg_type, subtype)
        }
    }
}

/// The `rib` view: peer table + one line per (prefix, entry).
fn print_rib(records: &[lr_mrt::MrtRecord]) -> ExitCode {
    use lr_mrt::MrtRecord;
    // RIB entries reference the most recent peer index table.
    let mut peers: Option<&lr_mrt::PeerIndexTable> = None;
    let mut rib_count = 0usize;
    for record in records {
        match record {
            MrtRecord::PeerIndexTable(pit) => peers = Some(pit),
            MrtRecord::Rib(table) => {
                if rib_count == 0 {
                    if let Some(pit) = peers {
                        println!(
                            "view \"{}\" collector={}",
                            pit.view_name,
                            fmt_bgp_id(pit.collector_bgp_id)
                        );
                        for (i, p) in pit.peers.iter().enumerate() {
                            println!(
                                "  peer[{}] {} asn={} ip={}",
                                i,
                                fmt_bgp_id(p.bgp_id),
                                p.asn,
                                p.ip
                            );
                        }
                    }
                    println!(
                        "{:<20} {:<14} {:<28} {:<15} PATH-ID",
                        "PREFIX", "PEER", "AS-PATH", "NEXT-HOP"
                    );
                }
                rib_count += 1;
                for entry in &table.entries {
                    let summary = lr_mrt::walk_attributes(entry);
                    let peer = peers
                        .and_then(|pit| pit.peers.get(entry.peer_index as usize))
                        .map(|p| fmt_bgp_id(p.bgp_id))
                        .unwrap_or_else(|| "?".into());
                    println!(
                        "{:<20} {:<14} {:<28} {:<15} {}",
                        table.prefix.to_string(),
                        peer,
                        if summary.as_path.is_empty() {
                            "-".to_string()
                        } else {
                            summary.as_path
                        },
                        summary
                            .next_hop
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "-".into()),
                        if table.add_path {
                            entry.path_id.to_string()
                        } else {
                            "-".to_string()
                        }
                    );
                }
            }
            _ => {}
        }
    }
    if rib_count == 0 {
        eprintln!("no RIB records found in dump");
        return ExitCode::from(1);
    }
    println!("{} rib record(s)", rib_count);
    ExitCode::SUCCESS
}

/// The BGP message type byte of a BGP4MP payload (offset 18 in the
/// complete message; 0 when too short).
fn bgp_msg_type(m: &lr_mrt::Bgp4MpMessage) -> u8 {
    m.message.get(18).copied().unwrap_or(0)
}

/// Format a BGP identifier the way every NOS does: dotted quad.
fn fmt_bgp_id(id: u32) -> String {
    std::net::Ipv4Addr::from(id).to_string()
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim().trim_start_matches("0x");
    if !s.len().is_multiple_of(2) {
        return Err("odd-length hex".to_string());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16)
            .map_err(|e| format!("hex digit {}..{}: {}", i, i + 2, e))?;
        out.push(byte);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{usage, CRATE_LIST, VERSION};
    use crate::usage::RenderOptions;

    /// The banner names every subcommand `main` dispatches. A missing
    /// entry makes an operator read the source to learn a door exists.
    #[test]
    fn banner_lists_every_dispatched_subcommand() {
        let rendered = usage().render(&RenderOptions::default());
        for sub in [
            "version",
            "decode <kind> <hex>",
            "routes list",
            "routes add <prefix> <gw> <if_index>",
            "routes del <prefix>",
            "mrt parse <file>",
            "mrt rib <file>",
            "mrt diff <a> <b>",
            "mrt diff --prefixes <a> <b>",
            "mrt to-bird <file>",
            "mrt diff-frr <json> <mrt>...",
            "parity-replay",
            "bench replay --mrt <file>",
            "bench fetch <url>",
            "bench diff <a> <b>",
            "help",
        ] {
            assert!(rendered.contains(sub), "banner misses {sub}");
        }
    }

    /// The banner's title carries the version, and the rendered lines
    /// stay within the plain width.
    #[test]
    fn banner_carries_the_version_and_stays_in_width() {
        let rendered = usage().render(&RenderOptions::default());
        assert!(rendered.starts_with(&format!("librouting {VERSION}")));
        for line in rendered.lines() {
            assert!(line.chars().count() <= 80, "line over the width: {line:?}");
        }
    }

    /// The list comes from the workspace manifest; these members must
    /// always be present.
    #[test]
    fn crate_list_covers_every_workspace_member() {
        let names: Vec<&str> = CRATE_LIST.split(", ").collect();
        assert!(names.len() >= 18, "suspiciously short list: {CRATE_LIST}");
        for expected in ["lr-core", "lr-srv6", "lr-ffi", "lr-cli", "lr-tests"] {
            assert!(
                names.contains(&expected),
                "{expected} missing from {CRATE_LIST}"
            );
        }
        assert!(
            names.iter().all(|n| n.starts_with("lr-")),
            "unexpected entry in {CRATE_LIST}"
        );
    }
}
