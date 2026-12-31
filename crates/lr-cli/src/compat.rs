//! Native BIRD / FRR configuration loading - the compat surface.
//!
//! `lr-daemon --config bird.conf` (or an FRR file) parses the source
//! dialect directly and runs the daemon in the *compatible form*: the
//! source implementation's semantics (accept-all eBGP policy, FRR's
//! enforce-first-as default, BIRD channel families) apply without the
//! operator writing lr DSL. Internally the same parse/render pipeline
//! as `lr-daemon translate` feeds the rendered `.lr` DSL into the
//! daemon's regular loader, so compat mode and the converter can
//! never drift apart - there is exactly one mapping.
//!
//! The `.lr` DSL is the supported authoring dialect and the
//! converter's rendering target. The TOML subset (see
//! [`crate::daemon_config::parse_toml_subset`]) is no longer loadable
//! -- every load path answers with [`TOML_LOAD_REMOVAL_ERROR`]; only
//! the one-way `config to-dsl` migration converter still reads it
//! ([`TomlLoad::Convert`]). BIRD and FRR files
//! are adoption inputs: a one-way translation into the typed IR, not
//! an authoring surface. The four dialects share one
//! [`DaemonConfig`] IR so the loader and the daemon's downstream
//! consumers cannot drift apart.
//!
//! lr-specific extensions ride the `lr:` comment directives (see
//! `translate::LrDirective`): invisible to real BIRD / FRR, so a
//! config carrying them still loads in the reference implementations.
//!
//! Detection: [`detect_dialect`] recognises BIRD 2 (`router id`,
//! `protocol ...` stanzas), FRR (`router bgp`, `hostname`, `!`
//! comments, `neighbor ... remote-as`), the native `.lr` DSL
//! (block headers only the DSL uses), and lr TOML (`[bgp]`,
//! `[[peer]]`, `key = value`). An unrecognised file fails closed -
//! `--config-dialect bird|frr|toml|lr` forces an interpretation.

use crate::daemon_config::DaemonConfig;

/// The configuration dialects the daemon loader understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Dialect {
    /// The deprecated native TOML subset. It no longer loads: startup,
    /// reload and `config check` answer with [`TOML_LOAD_REMOVAL_ERROR`]
    /// and only `config to-dsl` (and the YANG renderer, which shares
    /// its reader) still parses it - the one-way migration into
    /// [`Dialect::Lr`]. Detection still recognises it so the error can
    /// name the dialect and the migration command.
    Toml,
    /// The native `.lr` DSL - the primary
    /// authoring dialect and the migration target for TOML configs.
    Lr,
    /// BIRD 2 configuration (BGP control plane). Adoption input only;
    /// a one-way translation into the typed IR.
    Bird,
    /// FRR (bgpd) configuration (BGP control plane). Adoption input
    /// only; a one-way translation into the typed IR.
    Frr,
}

impl Dialect {
    /// Parse a `--config-dialect` value.
    pub(super) fn from_flag(value: &str) -> Result<Dialect, String> {
        match value {
            "toml" => Ok(Dialect::Toml),
            "lr" => Ok(Dialect::Lr),
            "bird" => Ok(Dialect::Bird),
            "frr" => Ok(Dialect::Frr),
            other => Err(format!(
                "bad --config-dialect '{other}' (expected lr | toml | bird | frr)"
            )),
        }
    }

    /// Name used in warnings and `status` output.
    pub(super) fn name(self) -> &'static str {
        match self {
            Dialect::Toml => "toml",
            Dialect::Lr => "lr",
            Dialect::Bird => "bird",
            Dialect::Frr => "frr",
        }
    }
}

/// Recognise the dialect of a configuration file's content. Returns
/// `None` when no marker matches (the caller fails closed with a
/// pointer to `--config-dialect`).
///
/// The heuristics key on lines only the respective dialect uses:
/// - FRR: `router <proto>` / `hostname` / `address-family` /
///   `neighbor ADDR remote-as` / `!` comment lines (`frr version`,
///   `log ...` shapes ride along under the strong markers).
/// - BIRD: `router id` / `protocol <kind>` stanzas / `filter` /
///   `function` definitions.
/// - TOML: lr's own section headers (`[bgp]`, `[[peer]]`, ...) and
///   `key = value` assignments.
pub(super) fn detect_dialect(text: &str) -> Option<Dialect> {
    let mut toml_assignments = 0usize;
    // The lr DSL pre-pass: block headers only the native dialect
    // uses (`bgp {`, `peer "x" {`, `ospf {`, ...). `filter` is
    // deliberately absent - BIRD files open filter blocks the same
    // way, so `filter f { ... }` alone stays with the BIRD heuristic
    // and filter-only `.lr` files need `--config-dialect lr`.
    for raw in text.lines() {
        let line = raw.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if lr_block_header(line) {
            return Some(Dialect::Lr);
        }
        // lr includes usually carry the `.lr` extension; BIRD
        // `include` markers keep their existing meaning otherwise.
        if line.starts_with("include") && line.contains(".lr") {
            return Some(Dialect::Lr);
        }
        // The protocol-set top-level keys are lr's signature and are
        // semicolon-terminated with no body: `protocol bgp;`,
        // `protocol "bgp,ospf";`, `protocols [bgp, ospf];`. A BIRD
        // protocol stanza always opens a `{ ... }` body, so the bare
        // `;` spelling cannot be BIRD - without this arm, a `.lr`
        // file led by `protocol bgp;` (a form the grammar and the
        // shipped template document) was detected as BIRD, and the
        // BIRD reader dropped the statement silently: the daemon
        // started from an emptied config with only a generic
        // defaults-applied warning.
        if lr_protocol_set_statement(line) {
            return Some(Dialect::Lr);
        }
    }
    for raw in text.lines() {
        let line = raw.trim_start();
        if line.is_empty() {
            continue;
        }
        // FRR `!` comment separator - no other dialect uses a
        // bare `!` line.
        if line.starts_with('!') {
            return Some(Dialect::Frr);
        }
        let mut tokens = line.split_whitespace();
        let t0 = tokens.next().unwrap_or("");
        let t1 = tokens.next().unwrap_or("");
        match (t0, t1) {
            // FRR: router contexts, vtysh furniture, the
            // `neighbor ADDR remote-as` shape.
            ("router", "bgp")
            | ("router", "ospf")
            | ("router", "isis")
            | ("router", "babel")
            | ("router", "static")
            | ("router", "rip") => return Some(Dialect::Frr),
            ("hostname", _) | ("address-family", _) | ("frr", _) => return Some(Dialect::Frr),
            ("neighbor", _) => {
                if line.contains(" remote-as ") {
                    return Some(Dialect::Frr);
                }
            }
            // BIRD: the router id statement, protocol stanzas and
            // filter/function/define definitions.
            ("router", "id") => return Some(Dialect::Bird),
            // The `=` guard keeps TOML assignments (`protocol = "bgp"`,
            // the documented multi-protocol spelling) from being
            // mistaken for BIRD statements - they carry a value
            // assignment, which BIRD's directive syntax never does.
            ("protocol", _) | ("filter", _) | ("function", _) | ("define", _) | ("include", _)
                if !t1.starts_with('=') =>
            {
                return Some(Dialect::Bird)
            }
            _ => {}
        }
        // TOML shapes: section headers and assignments (BIRD/FRR
        // comments excluded).
        if (line.starts_with('[') && line.ends_with(']'))
            || (line.contains('=') && !line.starts_with('#'))
        {
            toml_assignments += 1;
        }
    }
    if toml_assignments > 0 {
        return Some(Dialect::Toml);
    }
    None
}

/// Recognise an lr-DSL block header line: an lr-exclusive block name
/// followed by `{`, a quoted identity or a bare identity - never `=`,
/// so TOML assignments like `peer = "x"` cannot false-positive.
fn lr_block_header(line: &str) -> bool {
    let word: &str = line
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .next()
        .unwrap_or("");
    let strong = matches!(
        word,
        "bgp"
            | "ospf"
            | "babel"
            | "ldp"
            | "damping"
            | "peer"
            | "peer-template"
            | "prefix-list"
            | "as-path-list"
            | "community-list"
            | "route-map"
            | "roa"
            | "redistribute"
            | "aggregate"
    );
    if !strong {
        return false;
    }
    let rest = line[word.len()..].trim_start();
    // `{` opens a bare block; `"` opens an identity argument. An `=`
    // means this is a TOML assignment (`peer = "x"`) - not ours.
    rest.starts_with('{') || rest.starts_with('"')
}

/// Recognise the lr protocol-set top-level statement: `protocol
/// <names>;` or `protocols [<list>];` - semicolon-terminated, no `{`
/// body. BIRD protocol definitions always open a `{ ... }` body and TOML
/// assignments carry `=` and no `;`, so the spelling is unambiguously
/// the native dialect's.
fn lr_protocol_set_statement(line: &str) -> bool {
    let is_protocol = line == "protocol" || line.starts_with("protocol ");
    let is_protocols = line == "protocols" || line.starts_with("protocols ");
    if !is_protocol && !is_protocols {
        return false;
    }
    // A BIRD stanza opens a body; the lr key never does. TOML
    // assignments (`protocol = "bgp"`) are excluded by the `=`.
    let trimmed = line.trim_end();
    !trimmed.contains('{') && !trimmed.contains('=') && trimmed.ends_with(';')
}

/// Load a native BIRD/FRR config: parse the dialect, render the
/// `.lr` DSL through the shared converter, and return the DSL text
/// plus the operator-facing warnings (ignored non-BGP protocols,
/// unmapped constructs). The returned DSL is exactly what
/// `lr-daemon translate <dialect>` prints - feeding it through the
/// regular `.lr` loader keeps compat mode on the round-trip-tested
/// path.
///
/// `src_dir` is the directory the BIRD/FRR text was read from. A
/// BIRD config's `include` directives resolve against it (the same
/// expansion `lr-daemon translate bird` runs - BIRD splices the
/// referenced files at the directive's line, and a daemon that
/// started without its included peer tables would be running a
/// silently smaller config); FRR has no include directive, so the
/// directory is unused for it.
pub(super) fn load_native(
    dialect: Dialect,
    text: &str,
    src_dir: Option<&std::path::Path>,
) -> Result<(String, Vec<String>), String> {
    let text = match (dialect, src_dir) {
        (Dialect::Bird, Some(dir)) => crate::translate::expand_bird_includes_source(text, dir)?,
        _ => text.to_string(),
    };
    let out = match dialect {
        Dialect::Bird => crate::translate::parse_bird_config(&text),
        Dialect::Frr => crate::translate::parse_frr_config(&text),
        Dialect::Toml | Dialect::Lr => {
            return Err("load_native is only for the bird/frr dialects".into())
        }
    };
    let mut warnings: Vec<String> = out
        .ignored_protocols
        .iter()
        .map(|p| format!("{p}: ignored - the compat surface runs the BGP control plane only"))
        .collect();
    let dsl = crate::translate::render_config(&out)?;
    // In converter mode the UNMAPPED comments are the report the
    // operator reviews; in native-run mode there is no DSL file to
    // read, so every note becomes a startup warning instead.
    for line in dsl.lines() {
        if let Some(note) = line.trim().strip_prefix("# UNMAPPED: ") {
            warnings.push(format!("unmapped: {note}"));
        }
    }
    // The dialect-defaults line states exactly which set the
    // conversion applied, so an operator sees the policy the source
    // implementation would have run (BIRD: accept-all; FRR:
    // traditional default-deny unless the config opts out).
    if dialect == Dialect::Frr {
        warnings.push(format!(
            "frr dialect defaults applied: enforce-first-as on, {} eBGP policy",
            if out.ebgp_policy_accept_all {
                "accept-all"
            } else {
                "rfc8212 (default deny)"
            }
        ));
    } else {
        warnings.push("bird dialect defaults applied: accept-all eBGP policy".to_string());
    }
    Ok((dsl, warnings))
}

/// What a load path does with the deprecated TOML dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TomlLoad {
    /// Refuse the file with [`TOML_LOAD_REMOVAL_ERROR`]. Every path
    /// that runs a daemon on the config - startup, SIGHUP / API
    /// reload, `config check` - takes this arm.
    Reject,
    /// Parse the subset through `parse_toml_subset`. Only the one-way
    /// `config to-dsl` migration converter (and the YANG renderer
    /// that shares its reader) takes this arm.
    Convert,
}

/// The error every TOML load answers with. One line, naming the
/// migration command and the manual: `docs/config_dsl_grammar.md`
/// documents the target dialect.
pub(crate) const TOML_LOAD_REMOVAL_ERROR: &str = "the TOML configuration dialect is no \
    longer loadable - convert the file once with `lr-daemon config to-dsl <file> > \
    <file>.lr` and load the .lr file (see docs/config_dsl_grammar.md)";

/// Load `--config` content in whatever dialect it turns out to be:
/// explicit override first (`--config-dialect`), else detection, else
/// fail closed. The native `.lr` DSL is the primary authoring
/// dialect - detection checks DSL block headers first (see
/// [`lr_block_header`]) so a `.lr` file never falls through to the
/// TOML heuristic. BIRD and FRR files render through the shared
/// converter and the rendered `.lr` DSL feeds
/// `config_dsl::parse_dsl_text`, so every compat-mode config follows
/// the same parse path as a native one; the deprecated TOML dialect
/// answers with [`TOML_LOAD_REMOVAL_ERROR`] unless `toml` allows the
/// one-way conversion reader ([`TomlLoad::Convert`]).
///
/// `source` carries the file's display name and path when the config
/// was read from disk - the native `.lr` dialect needs the path to
/// resolve `include` directives; inline text (tests) passes `None`.
pub(super) fn load_config_text(
    text: &str,
    forced: Option<Dialect>,
    source: Option<(&str, &std::path::Path)>,
    cfg: &mut DaemonConfig,
    toml: TomlLoad,
) -> Result<(), String> {
    let dialect = match forced {
        Some(d) => d,
        None => detect_dialect(text)
            .or_else(|| {
                // Content no dialect recognises - an empty or
                // comment-only legacy file, the shapes no detection
                // rule covers - falls back to the `.toml` extension:
                // a file the operator names as TOML resolves to the
                // legacy dialect and answers with the one-line
                // migration error (or, for `config to-dsl`, the
                // Convert reader) instead of the generic "cannot
                // recognise" failure. A detected shape always wins
                // over the extension, and unrecognisable content in a
                // non-`.toml` file keeps the generic failure.
                source
                    .filter(|(_, p)| {
                        p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
                    })
                    .map(|_| Dialect::Toml)
            })
            .ok_or_else(|| {
                "cannot recognise the config dialect (expected the .lr DSL, lr TOML, \
                 BIRD 2 or FRR); force one with --config-dialect lr|toml|bird|frr"
                    .to_string()
            })?,
    };
    if dialect == Dialect::Lr {
        return crate::config_dsl::parse_dsl_text(text, source, cfg);
    }
    if dialect == Dialect::Toml {
        if toml == TomlLoad::Reject {
            return Err(TOML_LOAD_REMOVAL_ERROR.to_string());
        }
        crate::daemon_config::parse_toml_subset(text, cfg)?;
        return Ok(());
    }
    let (dsl, warnings) = load_native(dialect, text, source.and_then(|(_, p)| p.parent()))?;
    for w in &warnings {
        cfg.warnings.push(w.clone());
    }
    // The rendered DSL is generated (no `include` directives), so it
    // parses without a source path.
    crate::config_dsl::parse_dsl_text(&dsl, None, cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_bird() {
        let text = "router id 10.0.0.1;\nprotocol device {}\n";
        assert_eq!(detect_dialect(text), Some(Dialect::Bird));
    }

    #[test]
    fn detects_bird_by_protocol_stanza() {
        let text = "protocol bgp uplink {\n    local as 64512;\n}\n";
        assert_eq!(detect_dialect(text), Some(Dialect::Bird));
    }

    #[test]
    fn detects_frr() {
        let text =
            "frr version 10.3\n!\nrouter bgp 64512\n neighbor 192.0.2.2 remote-as 64513\n!\n";
        assert_eq!(detect_dialect(text), Some(Dialect::Frr));
    }

    #[test]
    fn detects_frr_by_hostname() {
        let text = "hostname r1\n!\n";
        assert_eq!(detect_dialect(text), Some(Dialect::Frr));
    }

    #[test]
    fn detects_frr_by_neighbor_remote_as() {
        let text = "neighbor 192.0.2.2 remote-as 64513\n";
        assert_eq!(detect_dialect(text), Some(Dialect::Frr));
    }

    #[test]
    fn detects_toml() {
        let text = "[bgp]\nlocal_as = 64512\nrouter_id = \"10.0.0.1\"\n";
        assert_eq!(detect_dialect(text), Some(Dialect::Toml));
    }

    #[test]
    fn detects_toml_peer_tables() {
        let text = "[[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\n";
        assert_eq!(detect_dialect(text), Some(Dialect::Toml));
    }

    /// The protocol-set top-level keys are lr's signature: a `.lr`
    /// file led by `protocol bgp;` is the native dialect, not a BIRD
    /// file whose reader silently drops the statement and every weak
    /// block that follows it.
    #[test]
    fn detects_lr_by_protocol_set_statement() {
        // The three documented spellings, each over otherwise-weak
        // blocks a `.lr` file may consist of.
        let plain = "protocol bgp;\nlogging { level info; }\n";
        let quoted = "protocol \"bgp,ospf\";\nsafety { rfc8212 true; }\n";
        let list = "protocols [bgp, ospf];\nlogging { level info; }\n";
        assert_eq!(detect_dialect(plain), Some(Dialect::Lr));
        assert_eq!(detect_dialect(quoted), Some(Dialect::Lr));
        assert_eq!(detect_dialect(list), Some(Dialect::Lr));
    }

    /// A BIRD protocol stanza opens a `{ ... }` body, so the body form
    /// keeps its BIRD reading - with or without a name.
    #[test]
    fn bird_protocol_stanza_keeps_bird_reading() {
        let named = "protocol bgp uplink {\n    local as 64512;\n}\n";
        let unnamed = "protocol bgp {\n    local as 64512;\n}\n";
        assert_eq!(detect_dialect(named), Some(Dialect::Bird));
        assert_eq!(detect_dialect(unnamed), Some(Dialect::Bird));
    }

    /// A TOML `protocol = "bgp"` assignment keeps its TOML reading.
    #[test]
    fn toml_protocol_assignment_keeps_toml_reading() {
        let text = "protocol = \"bgp\"\nlocal_as = 64512\n";
        assert_eq!(detect_dialect(text), Some(Dialect::Toml));
    }

    #[test]
    fn unknown_content_fails_closed() {
        assert_eq!(detect_dialect("hello world\n"), None);
        assert_eq!(detect_dialect(""), None);
    }

    #[test]
    fn bird_comments_do_not_trigger_frr() {
        // A BIRD file full of `#` comments must not detect as TOML
        // (assignments) or anything else.
        let text = "# librouting test config\n# just comments\n";
        assert_eq!(detect_dialect(text), None);
    }

    /// An empty or comment-only `.toml` file carries no shape
    /// `detect_dialect` recognises, but the extension names the
    /// legacy dialect: the load must answer with the one-line
    /// migration error, not the generic "cannot recognise" failure.
    #[test]
    fn empty_toml_file_answers_the_migration_error() {
        for text in ["", "# a legacy config whose keys were all removed\n"] {
            let mut cfg = DaemonConfig::with_defaults();
            let err = load_config_text(
                text,
                None,
                Some(("daemon.toml", std::path::Path::new("daemon.toml"))),
                &mut cfg,
                TomlLoad::Reject,
            )
            .expect_err("an empty .toml file is the legacy dialect");
            assert!(
                err.contains("config to-dsl"),
                "the migration command is the answer, got: {err}"
            );
        }
    }

    /// The same shape under the one-way converter reads as an empty
    /// TOML config and converts, instead of failing detection -
    /// `config to-dsl empty.toml` produces an empty `.lr` file.
    #[test]
    fn empty_toml_file_converts_to_an_empty_dsl() {
        let mut cfg = DaemonConfig::default();
        load_config_text(
            "",
            None,
            Some(("daemon.toml", std::path::Path::new("daemon.toml"))),
            &mut cfg,
            TomlLoad::Convert,
        )
        .expect("the Convert reader takes the empty legacy file");
    }

    /// The extension is the tie-breaker only when detection fails:
    /// content no dialect recognises keeps the generic failure when
    /// the file is not `.toml`-named, and the extension never
    /// overrides a recognised dialect.
    #[test]
    fn toml_extension_never_overrides_detection() {
        // Undetectable content without the legacy extension: the
        // generic four-dialect failure, as before.
        let mut cfg = DaemonConfig::default();
        let err = load_config_text(
            "hello world\n",
            None,
            Some(("config", std::path::Path::new("config"))),
            &mut cfg,
            TomlLoad::Reject,
        )
        .expect_err("unknown content with no shape fails closed");
        assert!(
            err.contains("cannot recognise the config dialect"),
            "no shape and no legacy extension: {err}"
        );
        // A recognised shape wins over the extension: BIRD content
        // in a .toml-named file loads as BIRD.
        let mut cfg = DaemonConfig::with_defaults();
        load_config_text(
            "router id 10.0.0.1;\n",
            None,
            Some(("bird.toml", std::path::Path::new("bird.toml"))),
            &mut cfg,
            TomlLoad::Reject,
        )
        .expect("detection wins over the extension");
        assert_eq!(cfg.router_id, "10.0.0.1");
    }

    #[test]
    fn native_bird_config_resolves_includes_against_its_source() {
        // A BIRD config whose peer table lives in `include`d files
        // (the standing deployment shape) loads with every included
        // peer present: the include resolves against the file's own
        // directory, the same way BIRD's lexer does. The daemon must
        // not start from a silently smaller config.
        let dir = std::env::temp_dir().join(format!(
            "lr-bird-include-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("peers")).expect("mkdir");
        std::fs::write(
            dir.join("bird.conf"),
            "router id 10.0.0.1;\ninclude \"peers/*.conf\";\n",
        )
        .expect("write main");
        std::fs::write(
            dir.join("peers/alpha.conf"),
            "protocol bgp alpha {\n local as 64512;\n neighbor 192.0.2.1 as 64513;\n }\n",
        )
        .expect("write alpha");
        let path = dir.join("bird.conf");
        let mut cfg = DaemonConfig::with_defaults();
        load_config_text(
            &std::fs::read_to_string(&path).expect("read"),
            Some(Dialect::Bird),
            Some(("bird.conf", &path)),
            &mut cfg,
            TomlLoad::Reject,
        )
        .expect("compat load");
        cfg.finalize().expect("finalize");
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peers[0].name.as_deref(), Some("alpha"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_bird_config_missing_include_fails_the_load() {
        // BIRD answers an unreadable plain include with a
        // configuration error; the compat surface must refuse the
        // start instead of bringing the daemon up without the
        // included peers.
        let dir = std::env::temp_dir().join(format!(
            "lr-bird-include-missing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("bird.conf");
        std::fs::write(&path, "router id 10.0.0.1;\ninclude \"not-there.conf\";\n")
            .expect("write main");
        let mut cfg = DaemonConfig::with_defaults();
        let err = load_config_text(
            &std::fs::read_to_string(&path).expect("read"),
            Some(Dialect::Bird),
            Some(("bird.conf", &path)),
            &mut cfg,
            TomlLoad::Reject,
        )
        .expect_err("a missing include must fail the load");
        assert!(
            err.contains("not-there.conf"),
            "the error names the missing file: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_bird_config_loads_into_daemon_config() {
        let text = r#"
router id 10.0.0.1;

protocol bgp uplink {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    ipv4 { import all; export all; };
    # lr: max-prefixes 5000
}

# lr: listen 127.0.0.1:1179
# lr: install-kernel
"#;
        let mut cfg = DaemonConfig::with_defaults();
        load_config_text(text, Some(Dialect::Bird), None, &mut cfg, TomlLoad::Reject)
            .expect("compat load");
        cfg.finalize().expect("finalize");
        assert_eq!(cfg.router_id, "10.0.0.1");
        assert_eq!(cfg.local_as, 64512);
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peers[0].peer_as, 64513);
        assert_eq!(cfg.peers[0].max_prefixes, Some(5000));
        assert_eq!(cfg.listen_addr(), Some("127.0.0.1:1179"));
        assert!(cfg.install_kernel);
        // Dialect default: accept-all eBGP policy.
        assert_eq!(cfg.ebgp_policy, "accept-all");
        // BIRD has no enforce-first-as concept: stays off.
        assert!(!cfg.enforce_first_as);
    }

    #[test]
    fn native_frr_config_loads_with_frr_defaults() {
        let text = "frr version 10.3\n\
                   !\n\
                    router bgp 64512\n\
                     bgp router-id 10.0.0.2\n\
                     neighbor 192.0.2.2 remote-as 64513\n\
                     neighbor 192.0.2.2 password 0 s3cret\n\
                    !\n\
                    # lr: neighbor 192.0.2.2 add-path\n";
        let mut cfg = DaemonConfig::with_defaults();
        load_config_text(text, Some(Dialect::Frr), None, &mut cfg, TomlLoad::Reject)
            .expect("compat load");
        cfg.finalize().expect("finalize");
        assert_eq!(cfg.local_as, 64512);
        assert_eq!(cfg.router_id, "10.0.0.2");
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peers[0].peer_as, 64513);
        assert_eq!(cfg.peers[0].md5_key.as_deref(), Some("s3cret"));
        assert_eq!(cfg.peers[0].add_path, Some(true));
        // FRR dialect defaults: enforce-first-as ON (FRR's documented
        // default), the traditional profile's default-deny eBGP policy
        // (FRR >=7.4 compiled-in default - what a config without
        // `frr defaults` runs).
        assert!(cfg.enforce_first_as);
        assert_eq!(cfg.ebgp_policy, "rfc8212");
    }

    #[test]
    fn native_frr_config_opting_out_of_requires_policy_runs_accept_all() {
        let text = "frr version 10.3\n\
                    !\n\
                     router bgp 64512\n\
                      bgp router-id 10.0.0.2\n\
                      no bgp ebgp-requires-policy\n\
                      neighbor 192.0.2.2 remote-as 64513\n\
                     !\n";
        let mut cfg = DaemonConfig::with_defaults();
        load_config_text(text, Some(Dialect::Frr), None, &mut cfg, TomlLoad::Reject)
            .expect("compat load");
        cfg.finalize().expect("finalize");
        assert_eq!(cfg.ebgp_policy, "accept-all");
    }

    #[test]
    fn native_frr_global_directives_apply() {
        let text = "router bgp 64512\n\
                     neighbor 192.0.2.2 remote-as 64513\n\
                     ! lr: api-socket /tmp/lr-api.sock\n\
                     # lr: graceful-restart 300\n\
                     ! lr: user nobody\n";
        let mut cfg = DaemonConfig::with_defaults();
        load_config_text(text, Some(Dialect::Frr), None, &mut cfg, TomlLoad::Reject)
            .expect("compat load");
        assert_eq!(cfg.api_socket.as_deref(), Some("/tmp/lr-api.sock"));
        assert_eq!(cfg.gr_restart_time, 300);
        assert_eq!(cfg.user.as_deref(), Some("nobody"));
    }

    #[test]
    fn non_bgp_protocols_surface_as_warnings() {
        // OSPF and Babel are translated (their area/interface blocks
        // carry over to [[ospf.*]] / [[babel.interface]]); a protocol
        // the converter does not cover at all (RIP) is the one that
        // surfaces as an "ignored" warning.
        let text = "router id 10.0.0.1\n\
                    protocol rip my_rip {\n\
                        interface \"eth0\";\n\
                    }\n\
                    protocol bgp p1 {\n\
                        local as 64512;\n\
                        neighbor 192.0.2.2 as 64513;\n\
                    }\n";
        let mut cfg = DaemonConfig::with_defaults();
        load_config_text(text, Some(Dialect::Bird), None, &mut cfg, TomlLoad::Reject)
            .expect("compat load");
        assert!(cfg
            .warnings
            .iter()
            .any(|w| w.starts_with("protocol rip my_rip: ignored")));
    }

    #[test]
    fn unknown_directives_are_reported_not_applied() {
        let text = "router bgp 64512\n\
                     neighbor 192.0.2.2 remote-as 64513\n\
                     # lr: warp-drive enabled\n";
        let mut cfg = DaemonConfig::with_defaults();
        load_config_text(text, Some(Dialect::Frr), None, &mut cfg, TomlLoad::Reject)
            .expect("compat load");
        // The unknown directive must appear in the warnings.
        assert!(cfg
            .warnings
            .iter()
            .any(|w| w.contains("unknown") && w.contains("warp_drive")));
    }

    #[test]
    fn forced_toml_dialect_skips_detection() {
        let mut cfg = DaemonConfig::with_defaults();
        // Not valid BIRD/FRR either - forcing toml makes it parse as
        // TOML (which errors on the garbage) rather than fail on
        // detection.
        let err = load_config_text(
            "plainly not a config",
            Some(Dialect::Toml),
            None,
            &mut cfg,
            TomlLoad::Convert,
        );
        assert!(err.is_err());
        // The default policy is refusal: a TOML file never reaches the
        // parser on a load path.
        let err = load_config_text(
            "[bgp]\nlocal_as = 64512\n",
            Some(Dialect::Toml),
            None,
            &mut cfg,
            TomlLoad::Reject,
        );
        assert_eq!(err.err().as_deref(), Some(TOML_LOAD_REMOVAL_ERROR));
    }

    #[test]
    fn frr_translate_and_compat_produce_identical_dsl() {
        // Compat mode must ride the exact converter output - no
        // second mapping to drift.
        let text = "router bgp 64512\n\
                     bgp router-id 10.0.0.2\n\
                     neighbor 192.0.2.2 remote-as 64513\n\
                     neighbor 192.0.2.2 update-source 10.9.9.9\n";
        let (dsl, _) = load_native(Dialect::Frr, text, None).expect("load_native");
        let converted = crate::translate::render_config(&crate::translate::parse_frr_config(text))
            .expect("render_config");
        assert_eq!(dsl, converted);
    }
}
