//! `lr-daemon config check <file>` - validate a configuration file and
//! report what it resolves to, without starting the daemon.
//! `lr-daemon config to-dsl <file>` - the TOML->DSL converter - lives
//! here too: both subcommands share the same load entry, usage
//! conventions and exit codes.
//!
//! The checker loads through [`crate::daemon_config::load_config_file`]
//! -- the same entry point startup and reload use - then runs
//! [`DaemonConfig::finalize`] and compiles the policy plane through
//! [`crate::daemon_policy::build_policy_set`] and
//! [`crate::daemon_policy::build_filters`], so "check passes" is
//! exactly "a daemon would accept this file": template inheritance,
//! cross-section name references (route-map -> prefix-list, peer ->
//! filter), RPKI intervals, the route-map list bodies and every other
//! `finalize` invariant are exercised here at config-editing time
//! instead of at boot - and so is the compilation of each `[[filter]]`
//! and `[[filter_function]]` body, which the daemon performs at boot
//! and at reload. A filter that does not compile fails the check with
//! the same positioned diagnostic the daemon would print.
//!
//! This also pins the IR-equality property the DSL migration relies
//! on: whatever frontend produced the file (the TOML subset today, the
//! native DSL from Phase 2 on), the resulting [`DaemonConfig`] is the
//! single typed IR the rest of the daemon consumes.

use std::process::ExitCode;

use crate::usage::{usage_line, Stream};

use crate::compat::Dialect;
use crate::daemon_config::{load_config_file, DaemonConfig};

pub(super) fn config_check(args: &[String]) -> ExitCode {
    // Dispatch shape: `lr-daemon config <check|to-dsl> [options]
    // <file>` - `args[0]` is the subcommand word itself.
    match args.first().map(String::as_str) {
        Some("check") => config_check_cmd(&args[1..]),
        Some("to-dsl") => config_to_dsl(&args[1..]),
        _ => {
            eprintln!("error: unknown config subcommand (expected 'check' or 'to-dsl')");
            eprintln!(
                "{}",
                usage_line!(
                    "lr-daemon",
                    "config",
                    "check",
                    "[--dialect lr|toml|bird|frr]",
                    "<config-file>"
                )
                .render_for(Stream::Stderr)
            );
            eprintln!(
                "{}",
                usage_line!(
                    "lr-daemon",
                    "config",
                    "to-dsl",
                    "[--dialect lr|toml|bird|frr]",
                    "<config-file>"
                )
                .render_for(Stream::Stderr)
            );
            ExitCode::from(2)
        }
    }
}

/// `lr-daemon config check [options] <file>`.
fn config_check_cmd(args: &[String]) -> ExitCode {
    // The outer dispatch already consumed the `check` word.
    let mut path: Option<&str> = None;
    let mut forced: Option<Dialect> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--dialect" || a == "--config-dialect" {
            if i + 1 >= args.len() {
                eprintln!("config check: {a} needs a value (lr | toml | bird | frr)");
                return ExitCode::from(2);
            }
            match Dialect::from_flag(&args[i + 1]) {
                Ok(d) => forced = Some(d),
                Err(e) => {
                    eprintln!("config check: {e}");
                    return ExitCode::from(2);
                }
            }
            i += 2;
        } else if a.starts_with('-') && a != "-" {
            eprintln!("config check: unknown option '{a}'");
            eprintln!(
                "{}",
                usage_line!(
                    "lr-daemon",
                    "config",
                    "check",
                    "[--dialect lr|toml|bird|frr]",
                    "<config-file>"
                )
                .render_for(Stream::Stderr)
            );
            return ExitCode::from(2);
        } else if path.is_some() {
            eprintln!("config check: unexpected extra argument '{a}'");
            eprintln!(
                "{}",
                usage_line!(
                    "lr-daemon",
                    "config",
                    "check",
                    "[--dialect lr|toml|bird|frr]",
                    "<config-file>"
                )
                .render_for(Stream::Stderr)
            );
            return ExitCode::from(2);
        } else {
            path = Some(a);
            i += 1;
        }
    }
    let Some(path) = path else {
        eprintln!(
            "{}",
            usage_line!(
                "lr-daemon",
                "config",
                "check",
                "[--dialect lr|toml|bird|frr]",
                "<config-file>"
            )
            .render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    };

    // Seed with the same defaults the daemon itself starts from
    // (`parse_args`), not the derived `Default::default()`: the two
    // differ (hold_time 90 vs 0, bfd_multiplier 3 vs 0, babel_port
    // 6696 vs 0, ...), and a check seeded with the derived zeros
    // validates a config the daemon never sees - the exact "OK" the
    // doc comment above promises can never produce.
    let mut cfg = DaemonConfig::with_defaults();
    if let Err(e) = load_config_file(path, forced, &mut cfg, crate::compat::TomlLoad::Reject) {
        eprintln!("config check: {path}: {e}");
        return ExitCode::from(1);
    }
    // Finalize exactly like startup: merges peer templates, resolves
    // the cross-section references and validates every section's
    // invariants. A failure here would fail the daemon at boot.
    if let Err(e) = cfg.finalize() {
        eprintln!("config check: {path}: {e}");
        return ExitCode::from(1);
    }
    // The per-peer daemon gates the BGP engine runs at startup and the
    // reload validation pass re-runs: a peer without a reachable
    // address, without a peer AS, or an inbound peer without a
    // listener boots nothing. The check names the same defects with
    // the same messages - a file that passes here is one the daemon
    // accepts.
    if let Err(e) = cfg.validate_peer_startup_gates() {
        eprintln!("config check: {path}: {e}");
        return ExitCode::from(1);
    }
    // The safety block's own finalisation - the validation
    // `daemon_peer_reload::safety_net_of` runs at startup and on every
    // reload (a bad ASN or prefix spelling in an exception list fails
    // both). The check names the same defect instead of passing a
    // config the daemon would refuse.
    if let Err(e) = crate::daemon_peer_reload::safety_net_of(&cfg) {
        eprintln!("config check: {path}: {e}");
        return ExitCode::from(1);
    }
    // Compile the policy plane exactly like startup and the reload
    // pre-check do (`daemon_peer_reload` runs the same pair before
    // applying any unit): the route-map half (list bodies, regex
    // patterns, per-entry validation) and the filter half (every
    // `[[filter]]` body, with the shared `[[filter_function]]`
    // preamble in front of it). A body that does not compile fails
    // the check here - with the same sentence the daemon's wiring
    // reports - instead of passing the check and stopping the boot.
    if let Err(e) = crate::daemon_policy::build_policy_set(&cfg) {
        eprintln!("config check: {path}: {e}");
        return ExitCode::from(1);
    }
    if let Err(e) = crate::daemon_policy::build_filters(&cfg) {
        eprintln!("config check: {path}: {e}");
        return ExitCode::from(1);
    }

    let dialect = cfg
        .config_dialect
        .clone()
        .unwrap_or_else(|| "lr".to_string());
    println!("config check: {path}: OK (dialect {dialect})");
    println!("  protocols: {}", cfg.protocol_set().join(","));
    if cfg.explicit_peers {
        println!(
            "  peers: {} explicit, {} templates",
            cfg.peers.len(),
            cfg.peer_templates.len()
        );
    } else {
        println!(
            "  peers: {} (legacy single-peer, 0 templates)",
            cfg.peers.len()
        );
    }
    println!(
        "  networks: {} originated, {} labeled",
        cfg.networks.len(),
        cfg.labeled_networks.len()
    );
    println!(
        "  policy: {} filters, {} route-maps, {} prefix-lists, {} as-path-lists, {} community-lists",
        cfg.filters.len(),
        cfg.route_maps.len(),
        cfg.prefix_lists.len(),
        cfg.as_path_lists.len(),
        cfg.community_lists.len()
    );
    println!(
        "  babel: {} interfaces, {} keys | ospf: {} areas, {} interfaces | roa: {} static entries | redistribute: {} pipes, {} aggregates",
        cfg.babel_interfaces.len(),
        cfg.babel_keys.len(),
        cfg.ospf_areas.len(),
        cfg.ospf_interfaces.len(),
        cfg.roas.len(),
        cfg.redistributes.len(),
        cfg.aggregates.len()
    );
    if cfg.warnings.is_empty() {
        println!("  warnings: 0");
    } else {
        println!("  warnings: {}", cfg.warnings.len());
        for w in &cfg.warnings {
            println!("    warning: {w}");
        }
    }
    ExitCode::SUCCESS
}

/// `lr-daemon config to-dsl [--dialect lr|toml|bird|frr] <file>` -
/// print the config as an equivalent `.lr` program. Loads through the
/// same entry as startup and `check`, so
/// anything the daemon accepts converts; conversion is deterministic
/// and refuses input it cannot represent faithfully (parse warnings,
/// filter descriptions), never silently dropping semantics. Works on
/// the pre-finalize IR: finalization merges peer templates and would
/// destroy source-level structure.
fn config_to_dsl(args: &[String]) -> ExitCode {
    let mut path: Option<&str> = None;
    let mut forced: Option<Dialect> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--dialect" || a == "--config-dialect" {
            if i + 1 >= args.len() {
                eprintln!("config to-dsl: {a} needs a value (lr | toml | bird | frr)");
                return ExitCode::from(2);
            }
            match Dialect::from_flag(&args[i + 1]) {
                Ok(d) => forced = Some(d),
                Err(e) => {
                    eprintln!("config to-dsl: {e}");
                    return ExitCode::from(2);
                }
            }
            i += 2;
        } else if a.starts_with('-') && a != "-" {
            eprintln!("config to-dsl: unknown option '{a}'");
            eprintln!(
                "{}",
                usage_line!(
                    "lr-daemon",
                    "config",
                    "to-dsl",
                    "[--dialect lr|toml|bird|frr]",
                    "<config-file>"
                )
                .render_for(Stream::Stderr)
            );
            return ExitCode::from(2);
        } else if path.is_some() {
            eprintln!("config to-dsl: unexpected extra argument '{a}'");
            eprintln!(
                "{}",
                usage_line!(
                    "lr-daemon",
                    "config",
                    "to-dsl",
                    "[--dialect lr|toml|bird|frr]",
                    "<config-file>"
                )
                .render_for(Stream::Stderr)
            );
            return ExitCode::from(2);
        } else {
            path = Some(a);
            i += 1;
        }
    }
    let Some(path) = path else {
        eprintln!(
            "{}",
            usage_line!(
                "lr-daemon",
                "config",
                "to-dsl",
                "[--dialect lr|toml|bird|frr]",
                "<config-file>"
            )
            .render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    };

    // Seed with the same defaults the daemon itself starts from -
    // the `config check` path above states why: the derived
    // `Default::default()` zeros differ from the shipped defaults
    // (hold_time 90 vs 0, graceful_shutdown on vs off, ...), and a
    // converter seeded with the zeros cannot tell "unset" apart from
    // an explicit off/zero posture. `to_dsl` diffs against the same
    // baseline, so a key the file sets explicitly survives the
    // conversion even when its value is the zero the derived default
    // would have swallowed.
    let mut cfg = DaemonConfig::with_defaults();
    if let Err(e) = load_config_file(path, forced, &mut cfg, crate::compat::TomlLoad::Convert) {
        eprintln!("config to-dsl: {path}: {e}");
        return ExitCode::from(1);
    }
    match crate::config_dsl::to_dsl(&cfg) {
        Ok(dsl) => {
            print!("{dsl}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("config to-dsl: {path}: {e}");
            ExitCode::from(1)
        }
    }
}
