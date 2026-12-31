//! End-to-end coverage for fail-closed CLI flag values.
//!
//! The numeric CLI flags silently fell back to their defaults on a
//! typo (`--hold-time 9O` became 90, `--local-as 64S12` became AS 0,
//! `--gtsm 300` fell back to single-hop while stranding the token),
//! and `--max-prefixes 0` reached `Gtsm`-style build-time asserts or
//! silently removed the limit. The flags now fail the parse with a
//! `bad --flag` diagnostic and exit code 2, the same posture the
//! config-file surface documents. These tests spawn the real
//! `lr-daemon` binary; the parse fails before any socket work, so no
//! privileges are needed.

#![cfg(unix)]

use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_lr-daemon");

/// Run the daemon with `args`; return (exit code, combined output).
fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run lr-daemon");
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        ),
    )
}

/// A representative numeric typo must fail the parse with a
/// `bad --flag` diagnostic naming the flag and the value.
#[test]
fn cli_numeric_typo_fails_the_parse() {
    for (flag, value) in [
        ("--hold-time", "9O"),
        ("--local-as", "64S12"),
        ("--peer-as", "64S13"),
        ("--bfd-multiplier", "three"),
        ("--tcp-ao-maclen", "eight"),
        ("--ospf-grace-period", "forever"),
    ] {
        let (code, out) = run(&[flag, value]);
        assert_eq!(code, 2, "{flag} {value}: {out}");
        assert!(
            out.contains(&format!("bad {flag} '{value}'")),
            "{flag} {value}: {out}"
        );
    }
}

/// `--max-prefixes 0` must not silently remove the limit (the lenient
/// parse mapped it to "no limit", exactly like a typo did).
#[test]
fn cli_max_prefixes_zero_fails() {
    let (code, out) = run(&["--max-prefixes", "0"]);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("bad --max-prefixes '0'") && out.contains("must be >= 1"),
        "{out}"
    );
    let (code, out) = run(&["--max-prefixes", "many"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("bad --max-prefixes 'many'"), "{out}");
}

/// `--gtsm N` with a value that cannot be a hop count must fail
/// instead of silently arming the single-hop filter (and stranding
/// the token as an unknown argument); 0 and 255 fall into
/// `Gtsm::multihop`'s 1..=254 assert, so they are rejected here.
#[test]
fn cli_gtsm_bad_value_fails() {
    let (code, out) = run(&["--gtsm", "300"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("bad --gtsm '300'"), "{out}");
    for value in ["0", "255"] {
        let (code, out) = run(&["--gtsm", value]);
        assert_eq!(code, 2, "{value}: {out}");
        assert!(
            out.contains(&format!("bad --gtsm '{value}'")),
            "{value}: {out}"
        );
    }
}

/// A typo'd boolean-ish value on `--allow-local-as` fails too (the
/// lenient parse turned it into N=1 silently).
#[test]
fn cli_allow_local_as_typo_fails() {
    let (code, out) = run(&["--allow-local-as", "anY"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("bad --allow-local-as 'anY'"), "{out}");
}

/// RFC 6286 section 2.2: a BGP Identifier of 0.0.0.0 is reserved - every
/// FRR or BIRD peer answers the resulting OPEN with Bad BGP
/// Identifier (2/3), so the session can never form. The daemon names
/// the mistake at startup instead of running into a dead session
/// (the arg-synthesized config runs the same identity gate the
/// file-based path runs).
#[test]
fn cli_zero_router_id_fails() {
    let (code, out) = run(&[
        "--local-as",
        "64512",
        "--peer-as",
        "64513",
        "--router-id",
        "0.0.0.0",
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("0.0.0.0 is reserved (RFC 6286"), "{out}");
}

/// A value-taking flag as the last argument is a *missing value*, not
/// an unknown flag: the parse names the flag and the missing value
/// instead of the old "unknown arg: --config", which sent the
/// operator looking for a flag-name typo. The three flags with a
/// value vocabulary keep their richer message; one representative
/// from every other flag family rides the generic list-driven path
/// (the unit suite pins the list against the parse's guarded arms).
#[test]
fn cli_value_flag_as_last_argument_needs_a_value() {
    for (flag, needle) in [
        ("--config", "--config needs a value"),
        ("--config-dialect", "--config-dialect needs a value"),
        ("--protocol", "--protocol needs a value"),
        ("--local-as", "--local-as needs a value"),
        ("--peer", "--peer needs a value"),
        ("--network", "--network needs a value"),
        ("--hold-time", "--hold-time needs a value"),
        ("--md5-key", "--md5-key needs a value"),
        ("--metrics-addr", "--metrics-addr needs a value"),
        ("--ospf-interface", "--ospf-interface needs a value"),
        ("--babel-port", "--babel-port needs a value"),
        ("--ldp-bind", "--ldp-bind needs a value"),
        ("--rpki-cache", "--rpki-cache needs a value"),
        ("--tcp-ao-key", "--tcp-ao-key needs a value"),
        ("--user", "--user needs a value"),
    ] {
        let (code, out) = run(&[flag]);
        assert_eq!(code, 2, "{flag}: {out}");
        assert!(out.contains(needle), "{flag}: {out}");
        assert!(!out.contains("unknown arg"), "{flag}: {out}");
    }
}

/// `--ospf-rxmt-interval 0` is rejected exactly like the config-file
/// spelling. The CLI once clamped it to 1 silently, so the same
/// directive behaved differently per frontend and a 0 was almost
/// certainly a typo (it would busy-spin the retransmit poll loop).
#[test]
fn cli_ospf_rxmt_interval_zero_fails_like_the_dsl() {
    for flag in ["--ospf-rxmt-interval", "--ospf-retransmit-interval"] {
        let (code, out) = run(&[flag, "0"]);
        assert_eq!(code, 2, "{flag}: {out}");
        assert!(
            out.contains("0 is invalid") && out.contains("positive whole-seconds"),
            "{flag}: {out}"
        );
    }
}

/// `--max-prefix-threshold` is a percentage: the session layer clamps
/// anything above 100 to 100, so the file surface rejects the value
/// at the source and the CLI does the same instead of accepting it
/// and running a different threshold than the one configured.
#[test]
fn cli_max_prefix_threshold_above_100_fails() {
    let (code, out) = run(&["--max-prefix-threshold", "150"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("percentage") && out.contains("150"), "{out}");
    // 0 stays valid (it disables the early warning): the flag alone
    // still exits 2 for the missing identity arguments, but the
    // threshold itself must not be the reason.
    let (code, out) = run(&["--max-prefix-threshold", "0"]);
    assert_eq!(code, 2, "{out}");
    assert!(
        !out.contains("--max-prefix-threshold is a percentage"),
        "{out}"
    );
}
