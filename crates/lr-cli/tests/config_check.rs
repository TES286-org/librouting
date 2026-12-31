//! End-to-end tests for `lr-daemon config check <file>` (ROADMAP-v3
//! D16 Phase 1, GitHub #18).
//!
//! Each test runs the real `lr-daemon` binary as a subprocess and
//! asserts the exit code plus the stdout/stderr report. `config check`
//! never starts a daemon - it loads through the same
//! `load_config_file` + `finalize` path startup uses, so a passing
//! check is exactly "a daemon would accept this file".
//!
//! Coverage: a valid multi-section `.lr` config (the full resolved
//! report), the shipped `templates/daemon.toml` golden file through
//! the `config to-dsl` converter, a parse error, a cross-section
//! reference error that only `finalize` catches, the BIRD compat
//! dialect, dialect forcing, the TOML refusal, and the usage-error
//! paths.

#![cfg(unix)]

use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_lr-daemon");

/// Run `lr-daemon config check ...`; return (exit_code, stdout, stderr).
fn check(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run lr-daemon config check");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Write `text` to a uniquely named temp file; return its path.
fn fixture(tag: &str, text: &str) -> std::path::PathBuf {
    let path =
        std::env::temp_dir().join(format!("lr-config-check-{tag}-{}.lr", std::process::id()));
    std::fs::write(&path, text).expect("write fixture");
    path
}

#[test]
fn valid_config_reports_resolved_ir() {
    let path = fixture(
        "valid",
        "bgp {\n\
         local_as 64512;\n\
         peer_as 64513;\n\
         router_id \"10.0.0.1\";\n\
         peer_addr \"192.0.2.2:179\";\n\
         }\n\
         networks [\"203.0.113.0/24\"];\n\
         prefix-list customer {\n\
         prefix \"203.0.113.0/24\";\n\
         }\n\
         route-map to-customer {\n\
         entry 10;\n\
         match_prefix customer;\n\
         permit true;\n\
         }\n",
    );
    let (code, stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("OK (dialect lr)"), "stdout: {stdout}");
    assert!(stdout.contains("protocols: bgp"), "stdout: {stdout}");
    // The legacy single peer is synthesised at finalize.
    assert!(
        stdout.contains("peers: 1 (legacy single-peer, 0 templates)"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("networks: 1 originated, 0 labeled"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("1 route-maps, 1 prefix-lists"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("warnings: 0"), "stdout: {stdout}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn shipped_template_passes() {
    // The standing golden file: whatever the TOML template documents
    // must stay convertible, and its conversion must be checkable -
    // the migration path the removal error points at. The template
    // itself no longer loads (see `toml_file_is_refused`).
    let template =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/daemon.toml");
    let out = Command::new(BIN)
        .args(["config", "to-dsl", template.to_str().unwrap()])
        .stdin(Stdio::null())
        .output()
        .expect("run lr-daemon config to-dsl");
    assert!(
        out.status.success(),
        "to-dsl on the shipped template: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let dsl_path = std::env::temp_dir().join(format!(
        "lr-config-check-template-{}.lr",
        std::process::id()
    ));
    std::fs::write(&dsl_path, &out.stdout).expect("write converted template");
    let (code, stdout, stderr) = check(&["config", "check", dsl_path.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("OK (dialect lr)"), "stdout: {stdout}");
    assert!(stdout.contains("warnings: 0"), "stdout: {stdout}");
    let _ = std::fs::remove_file(&dsl_path);
}

#[test]
fn toml_file_is_refused_with_the_migration_error() {
    // The TOML dialect no longer loads: `check` (like startup and
    // reload) answers with the one-line removal error naming the
    // converter, and nothing parses.
    let path = fixture("refused-toml", "[bgp]\nlocal_as = 64512\n");
    let (code, stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 1, "stdout: {stdout}");
    assert!(stderr.contains("no longer loadable"), "stderr: {stderr}");
    assert!(
        stderr.contains("config to-dsl"),
        "the error must name the migration command; stderr: {stderr}"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn shipped_lr_template_passes() {
    // Phase 3's DSL-first twin: the native dialect the daemon prefers
    // must be checkable out of the box - content detection (no
    // --config-dialect flag) recognises the .lr block grammar.
    let template =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../templates/daemon.lr");
    let (code, stdout, stderr) = check(&["config", "check", template.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("OK (dialect lr)"), "stdout: {stdout}");
    assert!(stdout.contains("protocols: bgp"), "stdout: {stdout}");
    assert!(
        stdout.contains("peers: 1 (legacy single-peer, 0 templates)"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("2 route-maps, 1 prefix-lists"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("warnings: 0"), "stdout: {stdout}");
    // The native dialect is the migration target - no deprecation
    // notice fires on .lr loads.
    assert!(!stdout.contains("deprecation:"), "stdout: {stdout}");
}

#[test]
fn lr_dialect_forcing_still_works_on_filter_only_files() {
    // A file whose top-level statements are only `filter` blocks rides
    // BIRD's detection heuristic (`filter f { ... }` is ambiguous with
    // BIRD), so an explicit `--dialect lr` must force the native
    // frontend - the documented flag contract from Phase 2.
    let path = std::env::temp_dir().join(format!(
        "lr-config-check-lr-forced-{}.lr",
        std::process::id()
    ));
    std::fs::write(&path, "filter \"in\" {\n    accept;\n}\n").expect("write fixture");
    let (code, stdout, stderr) =
        check(&["config", "check", "--dialect", "lr", path.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("OK (dialect lr)"), "stdout: {stdout}");
    assert!(stdout.contains("warnings: 0"), "stdout: {stdout}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn parse_error_fails_with_position() {
    let path = fixture(
        "parse-error",
        "bgp {\n    local_as 64512;\n    this is not the dsl\n",
    );
    let (code, stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 1, "stdout: {stdout}");
    assert!(stderr.contains("config check:"), "stderr: {stderr}");
    // The DSL parser reports `path:line:` positions.
    assert!(stderr.contains(":3:"), "stderr: {stderr}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn cross_section_reference_error_is_caught() {
    // Parses fine, fails finalize: the peer references a
    // peer-template that does not exist - exactly the class of error
    // that previously surfaced only at daemon start.
    let path = fixture(
        "cross-section",
        "bgp {\n\
         local_as 64512;\n\
         peer_as 64513;\n\
         router_id \"10.0.0.1\";\n\
         }\n\
         peer {\n\
         remote \"192.0.2.2:179\";\n\
         extends missing-template;\n\
         }\n",
    );
    let (code, _stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("unknown peer-template 'missing-template'"),
        "stderr: {stderr}"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn bird_dialect_is_detected_and_reported() {
    let path = fixture(
        "bird",
        "router id 10.0.0.1;\n\
         protocol device {}\n",
    );
    let (code, stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("OK (dialect bird)"), "stdout: {stdout}");
    // BIRD files are adoption inputs, not an lr authoring dialect -
    // no deprecation notice.
    assert!(!stdout.contains("deprecation:"), "stdout: {stdout}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn forced_dialect_overrides_detection() {
    let path = fixture("forced", "router id 10.0.0.1;\nprotocol device {}\n");
    // BIRD content forced through the TOML arm fails closed - the
    // dialect no longer loads, forced or detected...
    let (code, _stdout, stderr) = check(&[
        "config",
        "check",
        "--dialect",
        "toml",
        path.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "stderr: {stderr}");
    // ...and a bad dialect name is a usage error.
    let (code, _stdout, stderr) = check(&[
        "config",
        "check",
        "--dialect",
        "juniper",
        path.to_str().unwrap(),
    ]);
    assert_eq!(code, 2);
    assert!(stderr.contains("bad --config-dialect"), "stderr: {stderr}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn usage_errors_exit_two() {
    // No file at all.
    let (code, _stdout, stderr) = check(&["config", "check"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("usage:"), "stderr: {stderr}");
    // Unknown subcommand word.
    let (code, _stdout, stderr) = check(&["config", "reformat", "x.toml"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("expected 'check'"), "stderr: {stderr}");
    // Unknown option.
    let (code, _stdout, stderr) = check(&["config", "check", "--json", "x.toml"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("unknown option"), "stderr: {stderr}");
    // Extra positional argument.
    let (code, _stdout, stderr) = check(&["config", "check", "a.toml", "b.toml"]);
    assert_eq!(code, 2);
    assert!(
        stderr.contains("unexpected extra argument"),
        "stderr: {stderr}"
    );
}

#[test]
fn missing_file_fails_cleanly() {
    let (code, _stdout, stderr) = check(&["config", "check", "/nonexistent/lr-test.toml"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("cannot read config /nonexistent/lr-test.toml"),
        "stderr: {stderr}"
    );
}

/// A typo'd numeric value fails the check with the key named - the
/// fail-closed posture every other key family documents. The daemon
/// startup path and `config check` share `load_config_file`, so this
/// pins the whole load path end to end.
#[test]
fn typoed_numeric_value_fails_the_check() {
    let path = fixture(
        "typo-numeric",
        "bgp {\n  local_as 64512;\n  peer_as 64513;\n  hold_time \"9O\";\n}\n",
    );
    // The fixture is a native-dialect file; detection is
    // content-based (the file name never selects a reader).
    let (code, stdout, stderr) = check(&[
        "config",
        "check",
        path.to_str().unwrap(),
        "--config-dialect",
        "lr",
    ]);
    assert_ne!(code, 0, "{stdout}{stderr}");
    assert!(
        format!("{stdout}{stderr}").contains("bad bgp.hold_time"),
        "{stdout}{stderr}"
    );
    let _ = std::fs::remove_file(&path);
}

/// A Babel-only file without a `protocol` key reports the babel
/// engine and needs no router-id: the protocol set follows the
/// configured content, so the check names the engine the file
/// actually wires (it used to report `protocols: bgp` and demand the
/// router-id the Babel engine does not need - RFC 8966 section 3.3 derives
/// its router-id from the local address).
#[test]
fn babel_only_file_reports_the_babel_engine_and_needs_no_router_id() {
    let path = fixture(
        "babel-only",
        "babel {\n\
         interface eth0 {\n\
         hello_interval_ms 4000;\n\
         }\n\
         }\n",
    );
    let (code, stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("OK (dialect lr)"), "stdout: {stdout}");
    assert!(stdout.contains("protocols: babel"), "stdout: {stdout}");
    assert!(stdout.contains("babel: 1 interfaces"), "stdout: {stdout}");
    assert!(
        stdout.contains("warnings: 0"),
        "stdout: {stdout} - the Babel-only file carries no router-id warning"
    );
    let _ = std::fs::remove_file(&path);

    // The same file with a spelled `protocol = "bgp"` keeps the
    // operator's choice: the babel tables are warned about, not
    // silently re-interpreted.
    let path = fixture(
        "babel-spelled",
        "protocol bgp;\n\
         bgp {\n\
         router_id \"10.0.0.1\";\n\
         local_as 64512;\n\
         }\n\
         babel {\n\
         interface eth0 {\n\
         }\n\
         }\n",
    );
    let (code, stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("protocols: bgp"), "stdout: {stdout}");
    assert!(
        stdout.contains("Babel tables present but the protocol set"),
        "stdout: {stdout}"
    );
    let _ = std::fs::remove_file(&path);
}

/// The policy-name references the daemon resolves at startup
/// (`daemon_policy.rs`): a typo'd filter, route-map or match-list
/// name fails the check with the same sentence the daemon's own
/// wiring reports. Before the finalize gate these sailed through the
/// check and killed the boot - the "check passes, daemon refuses"
/// gap.
#[test]
fn policy_name_references_fail_the_check() {
    // A peer naming a filter the file does not declare.
    let path = fixture(
        "policy-filter",
        "bgp {\n\
         local_as 64512;\n\
         peer_as 64513;\n\
         router_id \"10.0.0.1\";\n\
         }\n\
         peer {\n\
         remote \"192.0.2.2:179\";\n\
         import_filter does-not-exist;\n\
         }\n",
    );
    let (code, _stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("unknown filter 'does-not-exist'"),
        "stderr: {stderr}"
    );
    let _ = std::fs::remove_file(&path);

    // A peer naming a route-map the file does not declare.
    let path = fixture(
        "policy-map",
        "bgp {\n\
         local_as 64512;\n\
         peer_as 64513;\n\
         router_id \"10.0.0.1\";\n\
         }\n\
         peer {\n\
         remote \"192.0.2.2:179\";\n\
         import no-such-map;\n\
         }\n",
    );
    let (code, _stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("unknown route-map 'no-such-map'"),
        "stderr: {stderr}"
    );
    let _ = std::fs::remove_file(&path);

    // A route-map entry naming a prefix-list the file does not
    // declare.
    let path = fixture(
        "policy-list",
        "bgp {\n\
         local_as 64512;\n\
         peer_as 64513;\n\
         router_id \"10.0.0.1\";\n\
         }\n\
         route-map broken {\n\
         entry 10;\n\
         match_prefix no-such-list;\n\
         permit true;\n\
         }\n",
    );
    let (code, _stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("unknown prefix-list 'no-such-list'"),
        "stderr: {stderr}"
    );
    let _ = std::fs::remove_file(&path);

    // A declared reference passes: the same three shapes with the
    // names present.
    let path = fixture(
        "policy-good",
        "bgp {\n\
         local_as 64512;\n\
         peer_as 64513;\n\
         router_id \"10.0.0.1\";\n\
         }\n\
         peer {\n\
         remote \"192.0.2.2:179\";\n\
         import to-customer;\n\
         import_filter in;\n\
         }\n\
         prefix-list customer {\n\
         prefix \"203.0.113.0/24\";\n\
         }\n\
         route-map to-customer {\n\
         entry 10;\n\
         match_prefix customer;\n\
         permit true;\n\
         }\n\
         filter in {accept;}\n",
    );
    let (code, stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("OK (dialect lr)"), "stdout: {stdout}");
    let _ = std::fs::remove_file(&path);
}

/// The filter bodies the daemon compiles at boot and at reload
/// (`daemon_policy::build_filters`): a body that does not parse used
/// to pass the check - the check only resolved names - and kill the
/// daemon at startup with a positioned diagnostic the operator never
/// saw at editing time.
#[test]
fn filter_body_compile_error_fails_the_check() {
    // A filter body with a syntax error: the route-field assignment
    // has no right-hand side.
    let path = fixture(
        "filter-body",
        "bgp {\n\
         local_as 64512;\n\
         peer_as 64513;\n\
         router_id \"10.0.0.1\";\n\
         }\n\
         filter in {\n\
         bgp.local_pref = ;\n\
         accept;\n\
         }\n",
    );
    let (code, stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 1, "stdout: {stdout}");
    assert!(
        stderr.contains("filter 'in'"),
        "the diagnostic names the filter: {stderr}"
    );
    assert!(!stdout.contains("OK"), "no success report: {stdout}");
    let _ = std::fs::remove_file(&path);

    // The same shape compiles: the check stays green for a body the
    // daemon would accept.
    let path = fixture(
        "filter-body-good",
        "bgp {\n\
         local_as 64512;\n\
         peer_as 64513;\n\
         router_id \"10.0.0.1\";\n\
         }\n\
         filter in {\n\
         bgp.local_pref = 200;\n\
         accept;\n\
         }\n",
    );
    let (code, stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(stdout.contains("OK (dialect lr)"), "stdout: {stdout}");
    let _ = std::fs::remove_file(&path);
}

/// The list bodies the daemon compiles into the policy set
/// (`daemon_policy::build_policy_set`): an `as-path-list` pattern the
/// matcher rejects fails the check here instead of at boot. The
/// name-resolution half is covered above; this is the value half.
#[test]
fn route_map_list_body_error_fails_the_check() {
    let path = fixture(
        "as-path-body",
        "bgp {\n\
         local_as 64512;\n\
         peer_as 64513;\n\
         router_id \"10.0.0.1\";\n\
         }\n\
         as-path-list bad {\n\
         pattern \"_6451[\";\n\
         }\n",
    );
    let (code, _stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("as-path-list 'bad'"),
        "the diagnostic names the list: {stderr}"
    );
    let _ = std::fs::remove_file(&path);
}

/// The per-peer daemon gates and the safety block's finalisation run
/// at startup and at every reload; the check runs them too, so a file
/// that passes is one the daemon accepts - the exact contract this
/// file's header states. Before the shared gates, a peer without a
/// reachable address, without a peer AS or an inbound peer without a
/// listener - and a safety block with a bad exception spelling -
/// passed the check and stopped the boot (or the SIGHUP) instead.
#[test]
fn daemon_startup_gates_and_safety_finalisation_fail_the_check() {
    // A peer with no peer AS (neither per-peer nor global).
    let path = fixture(
        "gates-no-as",
        "bgp {\n\
         local_as 64512;\n\
         router_id \"10.0.0.1\";\n\
         }\n\
         peer {\n\
         remote \"192.0.2.2:179\";\n\
         }\n",
    );
    let (code, _stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("no peer AS configured"),
        "the diagnostic names the gate: {stderr}"
    );
    let _ = std::fs::remove_file(&path);

    // An inbound peer with no listener.
    let path = fixture(
        "gates-no-listen",
        "bgp {\n\
         local_as 64512;\n\
         peer_as 64513;\n\
         router_id \"10.0.0.1\";\n\
         }\n\
         peer {\n\
         address \"192.0.2.2\";\n\
         }\n",
    );
    let (code, _stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("inbound peers require --listen"),
        "the diagnostic names the gate: {stderr}"
    );
    let _ = std::fs::remove_file(&path);

    // A safety block whose exception list has a bad ASN spelling.
    let path = fixture(
        "gates-bad-safety",
        "bgp {\n\
         local_as 64512;\n\
         peer_as 64513;\n\
         router_id \"10.0.0.1\";\n\
         }\n\
         safety {\n\
         as_loop_exceptions [ \"not-an-as\" ];\n\
         }\n",
    );
    let (code, _stdout, stderr) = check(&["config", "check", path.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("as_loop_exceptions"),
        "the diagnostic names the bad spelling: {stderr}"
    );
    let _ = std::fs::remove_file(&path);
}
