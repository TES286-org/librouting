//! Parser and IR lowering for the native `.lr` configuration DSL
//!.
//!
//! The parser is a single recursive descent over the token stream of
//! [`crate::config_dsl::lexer`]; there is no intermediate AST. Every
//! `key value;` statement lowers *immediately* into
//! [`crate::daemon_config::apply_config_key`] - the dispatch the
//! deprecated TOML subset parser also drives, so both frontends
//! share one fail-closed key schema and cannot drift. The block
//! table below is the only new vocabulary: DSL block names (kebab-case,
//! optionally nested) map to the dotted section paths the dispatch
//! already knows.

use std::path::{Path, PathBuf};

use super::lexer::{lex, Tok, TokKind, Unit};
use crate::daemon_config::{
    apply_config_key, escape_string, AggregateSpec, BabelInterfaceSpec, BabelKeySpec, DaemonConfig,
    FilterSpec, LdpBindSpec, LdpIfSpec, LdpTargetedSpec, NetworkRouteMapSpec, OspfAreaSpec,
    OspfIfSpec, OspfMappingServerSpec, OspfPrefixSidSpec, OspfSrv6LocatorSpec, PeerSpec,
    RedistributeSpec, RoaSpec, StaticRouteSpec,
};
use crate::daemon_policy::{AsPathListSpec, CommunityListSpec, PrefixListSpec, RouteMapSpec};

/// Maximum `include` nesting depth (cycle detection runs too, but a
/// depth bound keeps even a fan-out attack bounded).
const MAX_INCLUDE_DEPTH: usize = 16;

// ---------------------------------------------------------------------------
// Block table
// ---------------------------------------------------------------------------

/// What entering a block does to the IR.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Entry {
    /// `[section]` - merge into the single table.
    Single,
    /// `[[section]]` - push a new default spec; `identity` names the
    /// key the block header's argument is sugar for (if any).
    Array { identity: Option<&'static str> },
    /// `[peer-template.<name>]` - the header argument is the template
    /// name itself.
    Template,
    /// `[[filter]]` - identity is the filter name and the body is
    /// captured verbatim between braces.
    Filter,
}

#[derive(Debug, Clone, Copy)]
struct BlockDef {
    /// Dotted section path handed to `apply_config_key`.
    section: &'static str,
    entry: Entry,
}

/// Resolve `(parent block name, block name)` to a block definition.
/// `parent` is `""` at top level. Sub-blocks are only valid inside
/// their parent - the mapping below is the whole grammar, so an
/// unknown or misplaced block name fails closed here.
fn block_def(parent: &str, name: &str) -> Option<BlockDef> {
    let single = |section: &'static str| BlockDef {
        section,
        entry: Entry::Single,
    };
    let array = |section: &'static str, identity: Option<&'static str>| BlockDef {
        section,
        entry: Entry::Array { identity },
    };
    match (parent, name) {
        ("", "bgp") => Some(single("bgp")),
        ("bgp", "rpki") => Some(single("bgp.rpki")),
        // Per-peer BGP flap suppression. Same single-section shape as
        // `rpki`; keys dispatch through `apply_peer_health_key`.
        ("bgp", "peer-health") => Some(single("bgp.peer_health")),
        ("", "logging") => Some(single("logging")),
        ("", "safety") => Some(single("safety")),
        // BIRD `protocol kernel { export filter ...; }` parity. lr
        // names a `[[filter]]` rather than inlining the body:
        // `kernel { export_filter "no-static"; }`.
        ("", "kernel") => Some(single("kernel")),
        // Graceful-shutdown drain (CLI mirror: `--shutdown-mode`,
        // `--shutdown-drain-rate`, `--shutdown-drain-max-wait`).
        ("", "shutdown") => Some(single("shutdown")),
        // RFC 7752 BGP-LS speaker block. A
        // single section - keys merge in file order like `[safety]` /
        // `[logging]`. The CLI mirror is `--bgp-ls` + `--bgp-ls-as` /
        // `--bgp-ls-id` / `--bgp-ls-area`.
        ("", "bgp-ls") => Some(single("bgp_ls")),
        ("", "ospf") => Some(single("ospf")),
        ("ospf", "area") => Some(array("ospf.area", Some("id"))),
        ("ospf", "interface") => Some(array("ospf.interface", Some("name"))),
        ("ospf", "prefix-sid") => Some(array("ospf.prefix_sid", Some("prefix"))),
        ("ospf", "mapping-server") => Some(array("ospf.mapping_server", Some("prefix"))),
        ("ospf", "srv6-locator") => Some(array("ospf.srv6_locator", Some("prefix"))),
        // OSPFv2 authentication (RFC 2328 section D) - a single-table block
        // (only one auth strategy per OSPFv2 daemon; per-area auth is
        // a follow-up). The TOML form is `[ospf.auth]`; the DSL form
        // is `ospf_auth { ... }` (underscore, matching the CLI's
        // `--ospf-auth-*` flag spelling). Keys dispatch through the
        // same `apply_config_key` entry the TOML frontend uses, so
        // both frontends share the fail-closed key schema and the
        // `OspfAuthSpec` struct.
        ("", "ospf_auth") => Some(single("ospf.auth")),
        ("", "babel") => Some(single("babel")),
        ("babel", "key") => Some(array("babel.key", None)),
        ("babel", "interface") => Some(array("babel.interface", Some("name"))),
        ("", "static") => Some(single("static")),
        ("static", "route") => Some(array("static.route", Some("prefix"))),
        ("", "ldp") => Some(single("ldp")),
        ("ldp", "interface") => Some(array("ldp.interface", Some("name"))),
        ("ldp", "targeted") => Some(array("ldp.targeted", Some("address"))),
        ("ldp", "bind") => Some(array("ldp.bind", Some("prefix"))),
        ("", "damping") => Some(single("damping")),
        ("", "peer") => Some(array("peer", Some("name"))),
        ("", "peer-template") => Some(BlockDef {
            section: "",
            entry: Entry::Template,
        }),
        ("", "prefix-list") => Some(array("prefix-list", Some("name"))),
        ("", "as-path-list") => Some(array("as-path-list", Some("name"))),
        ("", "community-list") => Some(array("community-list", Some("name"))),
        ("", "route-map") => Some(array("route-map", Some("name"))),
        ("", "filter") => Some(BlockDef {
            section: "filter",
            entry: Entry::Filter,
        }),
        // `filter-function` - reusable functions prepended to every
        // filter body. Same array-table shape as `[[filter]]`
        // but without the verbatim-body carve-out: the body is a normal
        // string key.
        ("", "filter-function") => Some(array("filter_function", Some("name"))),
        ("", "roa") => Some(array("roa", None)),
        ("", "redistribute") => Some(array("redistribute", None)),
        ("", "aggregate") => Some(array("aggregate", None)),
        // `bgp.roa_source`. The
        // DSL form is a top-level flat block (no enclosing `bgp { ... }`),
        // mirroring `bgp.network_route_map` above and the TOML
        // `[[bgp.roa_source]]` table. Keys dispatch through the shared
        // `apply_roa_source_key` so both frontends share the fail-closed
        // schema and the `RoaSourceSpec` struct.
        ("", "bgp.roa_source") => Some(array("bgp.roa_source", None)),
        // `[[bgp.network_route_map]]`:
        // FRR `network PREFIX route-map NAME` qualifier applied at
        // origination. The DSL emits these as a top-level
        // `bgp.network_route_map { prefix = "..."; route_map = "..." }`
        // block (mirrors the TOML shape - flat, no enclosing `bgp { ... }`
        // block).
        ("", "bgp.network_route_map") => Some(array("bgp.network_route_map", None)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Unit suffix whitelist
// ---------------------------------------------------------------------------

/// What physical quantity a key's value carries - decides which unit
/// suffixes are legal and their multipliers.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Scale {
    /// seconds (s x1, m x60, h x3600)
    Secs,
    /// milliseconds (ms x1, s x1000)
    Millis,
    /// microseconds (us x1, ms x1000)
    Micros,
    /// plain counts (k x1000, M x1_000_000)
    Count,
}

/// The (section, key) -> scale whitelist. Scoped by section where the
/// same key name carries different units in different sections:
/// `hello_interval` is seconds under OSPF (RFC 2328) but an alias of
/// the millisecond `hello_interval_ms` inside a Babel interface.
fn unit_scale(section: &str, key: &str) -> Option<Scale> {
    match (section, key) {
        ("babel.interface", "hello_interval" | "update_interval") => Some(Scale::Millis),
        ("babel.interface", "rtt_min" | "rtt_max") => Some(Scale::Micros),
        _ => match key {
            "hold_time"
            | "graceful_restart_time"
            | "llgr_stale_time"
            | "llgr_max_stale_time"
            | "grace_period"
            | "helper_grace_cap"
            | "dead_interval"
            | "hello_interval"
            | "rxmt_interval"
            | "retransmit_interval"
            | "keepalive_time"
            | "link_hold_time"
            | "targeted_hold_time"
            | "decay_interval_s" => Some(Scale::Secs),
            "bfd_min_rx_ms" | "bfd_min_tx_ms" | "gr_reconnect_ms" | "gr_recovery_ms"
            | "hello_interval_ms" | "update_interval_ms" | "mrai_ms" => Some(Scale::Millis),
            "max_prefixes" | "add_path_max_paths" | "label_max" | "label_min" => Some(Scale::Count),
            _ => None,
        },
    }
}

/// Expand a suffixed literal (`90s`) into the plain decimal string the
/// shared dispatch expects. A suffix on a key outside the whitelist is
/// a hard error - the DSL never guesses a unit.
fn expand_unit(
    section: &str,
    key: &str,
    digits: &str,
    unit: &Unit,
    where_: &str,
) -> Result<String, String> {
    let scale = unit_scale(section, key).ok_or_else(|| {
        format!(
            "{where_}: key '{key}' does not take a unit suffix \
             (unit suffixes are reserved for duration/scale keys)"
        )
    })?;
    let (mult, expected): (u128, &str) = match (scale, unit) {
        (Scale::Secs, Unit::S) => (1, "s | m | h"),
        (Scale::Secs, Unit::M) => (60, "s | m | h"),
        (Scale::Secs, Unit::H) => (3600, "s | m | h"),
        (Scale::Millis, Unit::Ms) => (1, "ms | s"),
        (Scale::Millis, Unit::S) => (1000, "ms | s"),
        (Scale::Micros, Unit::Us) => (1, "us | ms"),
        (Scale::Micros, Unit::Ms) => (1000, "us | ms"),
        (Scale::Count, Unit::K) => (1000, "k | M"),
        (Scale::Count, Unit::BigM) => (1_000_000, "k | M"),
        (scale, _) => {
            return Err(format!(
                "{where_}: unit not valid for key '{key}' (expected {})",
                match scale {
                    Scale::Secs => "s | m | h",
                    Scale::Millis => "ms | s",
                    Scale::Micros => "us | ms",
                    Scale::Count => "k | M",
                }
            ))
        }
    };
    let _ = expected;
    let base: u128 = digits
        .parse()
        .map_err(|_| format!("{where_}: bad number '{digits}'"))?;
    let value = base
        .checked_mul(mult)
        .ok_or_else(|| format!("{where_}: '{digits}' overflows with the unit multiplier"))?;
    Ok(value.to_string())
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/// One file on the include stack: its source text, tokens, cursor and
/// the directory relative includes resolve against. `closes_include`
/// marks the frame whose pop ends one `include` statement's nesting
/// level - the first frame that statement pushed (a glob include
/// pushes one frame per match, all belonging to one level).
struct Frame {
    src: String,
    toks: Vec<Tok>,
    pos: usize,
    file_id: usize,
    dir: PathBuf,
    closes_include: bool,
}

/// A parsed scalar value, still unlowered.
enum Value {
    /// Quoted string, escapes already processed by the lexer.
    Str(String),
    /// Number / bare-ident raw text.
    Raw(String),
    Bool(bool),
    /// Number with unit suffix.
    Suff(String, Unit),
    /// `[a, b, ...]` - string arrays only.
    List(Vec<Value>),
}

impl Value {
    /// The string a scalar renders to, if it has one (lists and
    /// unit-suffixed values need context to lower).
    fn scalar_text(&self) -> Option<&str> {
        match self {
            Value::Str(s) | Value::Raw(s) => Some(s),
            Value::Bool(true) => Some("true"),
            Value::Bool(false) => Some("false"),
            Value::Suff(..) | Value::List(..) => None,
        }
    }
}

pub(super) struct Parser<'a> {
    cfg: &'a mut DaemonConfig,
    frames: Vec<Frame>,
    /// Source display names for diagnostics, indexed by `file_id`.
    files: Vec<String>,
    /// Canonical paths of the active include chain, for cycle
    /// detection (top-level file first).
    chain: Vec<PathBuf>,
    /// Nesting depth of `include` statements currently being parsed -
    /// one level per include statement, not per spliced file (a glob
    /// include's N matches all belong to the same level). Compare
    /// against [`MAX_INCLUDE_DEPTH`] in [`Parser::parse_include`].
    include_depth: usize,
    /// Dotted section path stack; the back is what `apply_config_key`
    /// sees. Empty means top level (section `""`).
    sections: Vec<String>,
    /// DSL block-name stack, parallel to `sections`; the back is the
    /// parent a nested block resolves against.
    parents: Vec<String>,
    /// (file, scope, key) -> line of the first `key value;` statement
    /// that set it, for the duplicate-key warning. Single-table
    /// sections share one scope across repeated blocks (they merge -
    /// a re-set silently overrides); array-table entries get a
    /// `path#N` scope so two peers setting the same key are not
    /// duplicates. Scoped per file so a snippet that deliberately
    /// overrides its includer's value through `include` stays silent.
    seen_keys: std::collections::BTreeMap<(usize, String, String), usize>,
    /// Open count per array-table section path: `peer#1`, `peer#2`.
    array_instances: std::collections::BTreeMap<String, usize>,
}

/// Entry point: parse `.lr` configuration text and lower it into
/// `cfg`. `source` is `Some((display_name, path_of_file))` for real
/// files (drives include resolution and diagnostics); tests pass
/// `None` for inline snippets (includes resolve against the process
/// working directory).
pub(super) fn parse_dsl_text(
    text: &str,
    source: Option<(&str, &Path)>,
    cfg: &mut DaemonConfig,
) -> Result<(), String> {
    let (name, dir, canonical): (String, PathBuf, Option<PathBuf>) = match source {
        Some((name, path)) => (
            name.to_string(),
            path.parent().unwrap_or(Path::new(".")).to_path_buf(),
            std::fs::canonicalize(path).ok(),
        ),
        None => (
            "inline".to_string(),
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            None,
        ),
    };
    let toks = lex(text).map_err(|e| format!("{name}: {e}"))?;
    let chain = canonical.into_iter().collect();
    let mut parser = Parser {
        cfg,
        frames: vec![Frame {
            src: text.to_string(),
            toks,
            pos: 0,
            file_id: 0,
            dir,
            closes_include: false,
        }],
        files: vec![name],
        chain,
        include_depth: 0,
        sections: Vec::new(),
        parents: Vec::new(),
        seen_keys: std::collections::BTreeMap::new(),
        array_instances: std::collections::BTreeMap::new(),
    };
    parser.run()
}

impl<'a> Parser<'a> {
    fn frame(&self) -> &Frame {
        self.frames
            .last()
            .expect("frame stack is never empty while parsing")
    }

    fn frame_mut(&mut self) -> &mut Frame {
        self.frames
            .last_mut()
            .expect("frame stack is never empty while parsing")
    }

    fn peek(&self) -> Option<&Tok> {
        self.frame().toks.get(self.frame().pos)
    }

    fn peek_at(&self, ahead: usize) -> Option<&Tok> {
        self.frame().toks.get(self.frame().pos + ahead)
    }

    fn bump(&mut self) -> Option<Tok> {
        let tok = self.frame().toks.get(self.frame().pos).cloned();
        if tok.is_some() {
            self.frame_mut().pos += 1;
        }
        tok
    }

    /// Diagnostics location of the current cursor. At the end of the
    /// frame (an unexpected-EOF diagnostic) the last token's line is
    /// the closest statement to name.
    fn where_(&self) -> String {
        let frame = self.frame();
        let line = frame
            .toks
            .get(frame.pos)
            .map(|t| t.line)
            .or_else(|| frame.toks.last().map(|t| t.line))
            .unwrap_or(1);
        format!("{}:{}", self.files[frame.file_id], line)
    }

    fn err(&self, msg: impl std::fmt::Display) -> String {
        format!("{}: {msg}", self.where_())
    }

    /// Parse statements until every frame (including includes) is
    /// exhausted. Block context spans frames: an `include` spliced
    /// mid-block continues that block, matching BIRD's textual
    /// include semantics.
    fn run(&mut self) -> Result<(), String> {
        while !self.frames.is_empty() {
            match self.peek() {
                None => {
                    let frame = self.frames.pop();
                    self.chain.pop();
                    self.close_include_level(frame);
                }
                Some(Tok {
                    kind: TokKind::RBrace,
                    ..
                }) => {
                    return Err(self.err("unexpected '}' (no open block)"));
                }
                Some(_) => self.parse_statement()?,
            }
        }
        // parse_block errors on EOF inside a block, so the stacks are
        // empty here by construction; the assert documents it.
        debug_assert!(self.sections.is_empty() && self.parents.is_empty());
        Ok(())
    }

    fn parse_statement(&mut self) -> Result<(), String> {
        let Some(Tok {
            kind: TokKind::Ident(name),
            ..
        }) = self.peek().cloned()
        else {
            return Err(self.err("expected a block or 'key value;' statement"));
        };
        if name == "include" {
            return self.parse_include();
        }
        let parent = self.parents.last().cloned().unwrap_or_default();
        // Block or key statement? Lookahead from the name token:
        // `name {` is a block, `name value {` is a block with
        // identity, anything else a key statement.
        let is_block = match (self.peek_at(1), self.peek_at(2)) {
            (
                Some(Tok {
                    kind: TokKind::LBrace,
                    ..
                }),
                _,
            ) => true,
            (
                Some(t1),
                Some(Tok {
                    kind: TokKind::LBrace,
                    ..
                }),
            ) => matches!(
                t1.kind,
                TokKind::Str(_) | TokKind::Ident(_) | TokKind::Number(_)
            ),
            _ => false,
        };
        if is_block {
            self.parse_block(&parent, &name)
        } else {
            self.parse_key_stmt(&name)
        }
    }

    fn parse_include(&mut self) -> Result<(), String> {
        self.bump(); // the `include` ident
        let path = match self.bump() {
            Some(Tok {
                kind: TokKind::Str(p),
                ..
            }) => p,
            Some(_) => return Err(self.err("include needs a quoted path")),
            None => return Err(self.err("unexpected end of file after 'include'")),
        };
        if !matches!(self.peek().map(|t| &t.kind), Some(TokKind::Semi)) {
            return Err(self.err("expected ';' after include"));
        }
        // Consume the ';'.
        self.bump();
        // The nesting limit counts include STATEMENTS, not spliced
        // frames: a glob include pushes one frame per match, and all
        // of them belong to the single nesting level of the include
        // that spliced them. Counting frames made a peers-directory
        // include with sixteen or more matches report "nesting deeper
        // than 16" for a real nesting depth of one.
        if self.include_depth >= MAX_INCLUDE_DEPTH {
            return Err(self.err(format!("include nesting deeper than {MAX_INCLUDE_DEPTH}")));
        }
        self.include_depth += 1;
        // Glob include (e.g. `include "peers/*.lr";`): the path's
        // basename contains a shell-like pattern that should match
        // multiple files in the parent directory. We enumerate the
        // directory, sort the matches for deterministic include
        // order, and splice each one in turn. Each file goes through
        // the same cycle-check and depth-limit guards as a plain
        // single-file include.
        if Self::path_has_glob(&path) {
            let base = self.frames.len();
            let r = self.parse_glob_include(&path);
            // The first frame the glob pushed is the last one popped
            // (the matches parse in sorted order), so it owns the
            // level this include statement opened. An error aborts
            // the whole parse, so the flag only matters on success.
            if r.is_ok() {
                if let Some(frame) = self.frames.get_mut(base) {
                    frame.closes_include = true;
                }
            }
            return r;
        }
        self.splice_include(&path)?;
        self.frames
            .last_mut()
            .expect("splice_include pushes a frame")
            .closes_include = true;
        Ok(())
    }

    /// True when `path` contains a shell-like glob metacharacter that
    /// `glob_match` would interpret specially. Used to decide between
    /// the single-file include path and the multi-file glob path.
    fn path_has_glob(path: &str) -> bool {
        // A literal backslash escapes the next char, so a `*`/`?`
        // after a `\` is not a metacharacter - skip past the escape.
        let bytes = path.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i = i.saturating_add(2),
                b'*' | b'?' | b'[' => return true,
                _ => i += 1,
            }
        }
        false
    }

    /// Enumerate every file in the include's parent directory whose
    /// basename matches the glob pattern, sorted lexicographically
    /// for deterministic include order. Each match goes through the
    /// same splice as a plain single-file include.
    fn parse_glob_include(&mut self, pattern: &str) -> Result<(), String> {
        // Resolve the parent directory and the basename glob pattern
        // against the current frame. This block scopes the immutable
        // borrow of `self.frame()` so the empty-match warning below
        // can take a fresh mutable borrow of `self.cfg`.
        let (dir, file_pattern) = {
            let frame = self.frame();
            let path = Path::new(pattern);
            match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => {
                    let dir = if parent.is_absolute() {
                        parent.to_path_buf()
                    } else {
                        frame.dir.join(parent)
                    };
                    let file_pattern = path
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    (dir, file_pattern)
                }
                _ => (frame.dir.clone(), pattern.to_string()),
            }
        };
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                return Err(self.err(format!(
                    "cannot read include directory '{}': {e}",
                    dir.display()
                )));
            }
        };
        // Collect matching file paths, sorted for deterministic
        // include order. Subdirectories are skipped - glob include
        // is one level deep (BIRD's `include` has the same
        // restriction; the operator who wants recursion can write
        // the includes out explicitly).
        let mut matches: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    return Err(self.err(format!(
                        "include directory '{}': entry read failed: {e}",
                        dir.display()
                    )));
                }
            };
            let ftype = match entry.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if !ftype.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if crate::daemon_config::glob_match(&file_pattern, &name) {
                matches.push(entry.path());
            }
        }
        matches.sort();
        if matches.is_empty() {
            // An empty glob is not an error - operators write
            // `include "peers/*.lr";` before any peers exist and
            // expect the daemon to start cleanly. Log a warning
            // through the config's warning channel so the operator
            // sees the no-op, but keep going.
            self.cfg
                .warnings
                .push(format!("include '{pattern}' matched 0 files"));
            return Ok(());
        }
        // Push the matching frames in reverse lexicographic order so
        // the parser's LIFO frame stack pops them in forward order
        // (file `a.lr` is processed before `b.lr` before `c.lr`).
        // Each file goes through the same cycle-check and depth-limit
        // guards as a plain single-file include.
        for path in matches.into_iter().rev() {
            let p_str = path.to_string_lossy().into_owned();
            self.splice_include(&p_str)?;
        }
        Ok(())
    }

    /// Splice one resolved-or-relative include path into the parser's
    /// frame stack. Called by [`parse_include`] for single-file
    /// includes and by [`parse_glob_include`] for each match of a
    /// glob include. The path is resolved relative to the current
    /// frame's directory (or used as-is when absolute).
    ///
    /// Depth and cycle checks are NOT done here - the cycle check is
    /// done via `self.chain` below, and the depth check lives in
    /// `parse_include` against the include-statement counter (a glob
    /// include's N matches count as one nesting level, not N). The
    /// pushed frame is NOT flagged: the caller flags the one frame
    /// whose pop ends its include statement's level.
    fn splice_include(&mut self, path: &str) -> Result<(), String> {
        let frame = self.frame();
        let resolved = if Path::new(path).is_absolute() {
            PathBuf::from(path)
        } else {
            frame.dir.join(path)
        };
        let display = resolved.display().to_string();
        let canonical = std::fs::canonicalize(&resolved)
            .map_err(|e| format!("{}: cannot include '{path}': {e}", self.where_()))?;
        if self.chain.contains(&canonical) {
            return Err(self.err(format!("include cycle via '{path}'")));
        }
        let text = std::fs::read_to_string(&resolved)
            .map_err(|e| format!("{}: cannot read include '{path}': {e}", self.where_()))?;
        let toks = lex(&text).map_err(|e| format!("{display}: {e}"))?;
        let file_id = self.files.len();
        self.files.push(display);
        self.chain.push(canonical);
        self.frames.push(Frame {
            src: text,
            toks,
            pos: 0,
            file_id,
            dir: resolved.parent().unwrap_or(Path::new(".")).to_path_buf(),
            closes_include: false,
        });
        Ok(())
    }

    /// Pop accounting shared by both frame-drain sites: the frame
    /// flagged `closes_include` is the last one belonging to its
    /// include statement (a glob's first-pushed match), and its pop
    /// ends that statement's nesting level.
    fn close_include_level(&mut self, frame: Option<Frame>) {
        if frame.is_some_and(|f| f.closes_include) {
            self.include_depth = self.include_depth.saturating_sub(1);
        }
    }

    /// `name [identity] { ... }` - `name` is still under the cursor
    /// when called.
    fn parse_block(&mut self, parent: &str, name: &str) -> Result<(), String> {
        let header_line = self.peek().map(|t| t.line).unwrap_or(1);
        let def = block_def(parent, name).ok_or_else(|| {
            if parent.is_empty() {
                self.err(format!(
                    "unknown block '{name}' (see docs/config_dsl_grammar.md for the block list)"
                ))
            } else {
                self.err(format!("'{name}' is not a valid block inside '{parent}'"))
            }
        })?;
        self.bump(); // the block name
                     // Optional identity argument (string, bare word or number).
        let identity: Option<String> = match self.peek().map(|t| &t.kind) {
            Some(TokKind::Str(_) | TokKind::Ident(_) | TokKind::Number(_)) => {
                let v = self.bump().expect("peeked");
                match v.kind {
                    TokKind::Str(s) | TokKind::Ident(s) => Some(s),
                    TokKind::Number(n) => Some(n),
                    _ => unreachable!("identity tokens are matched above"),
                }
            }
            _ => None,
        };
        let open = match self.bump() {
            Some(
                t @ Tok {
                    kind: TokKind::LBrace,
                    ..
                },
            ) => t,
            Some(_) => unreachable!("is_block lookahead guarantees a brace"),
            None => return Err(self.err(format!("unexpected end of file in '{name}' block"))),
        };

        if def.entry == Entry::Filter {
            return self.parse_filter_block(open, identity);
        }

        // An identity argument is only accepted where the block's
        // grammar defines it (sugar for an identity key, a template
        // name, or a filter name). Silently dropping one would let
        // `babel { key "eth0" { ... } }` look interface-scoped while
        // installing a global key (RFC 8967 section 4.1); fail closed.
        if identity.is_some()
            && matches!(def.entry, Entry::Single | Entry::Array { identity: None })
        {
            return Err(self.err(format!("block '{name}' does not take an identity argument")));
        }

        match def.entry {
            Entry::Single => {
                self.sections.push(def.section.to_string());
            }
            Entry::Template => {
                let Some(tname) = identity.clone() else {
                    return Err(self.err("peer-template needs a name"));
                };
                if tname.is_empty() || tname.contains('.') {
                    return Err(self.err(format!("bad peer-template name '{tname}'")));
                }
                self.cfg.peer_templates.entry(tname.clone()).or_default();
                self.sections.push(format!("peer-template.{tname}"));
            }
            Entry::Array { identity: id_key } => {
                self.enter_array(def.section, name)?;
                // Every array-table open is a fresh key space: the
                // duplicate-key scope for statements inside this
                // block is `path#N`, not the shared single-table path.
                *self
                    .array_instances
                    .entry(def.section.to_string())
                    .or_insert(0) += 1;
                self.sections.push(def.section.to_string());
                if let (Some(id_key), Some(value)) = (id_key, identity) {
                    // Identity sugar: `peer "core-1"` behaves exactly
                    // like `name "core-1";` as the first statement.
                    let section = def.section.to_string();
                    self.apply(&section, id_key, &value, header_line)?;
                }
            }
            Entry::Filter => unreachable!("handled above"),
        }
        self.parents.push(name.to_string());

        // Statements until the matching close brace. Frame
        // exhaustion inside a block pops back to the includer: an
        // `include` spliced mid-block continues that block, so EOF
        // only ends the block when every frame is gone.
        loop {
            if self.frames.is_empty() {
                let file = self.files.last().cloned().unwrap_or_default();
                return Err(format!(
                    "{file}: unexpected end of file inside '{name}' block (missing '}}')"
                ));
            }
            match self.peek() {
                None => {
                    let frame = self.frames.pop();
                    self.chain.pop();
                    self.close_include_level(frame);
                }
                Some(Tok {
                    kind: TokKind::RBrace,
                    ..
                }) => {
                    self.bump();
                    break;
                }
                Some(_) => self.parse_statement()?,
            }
        }
        self.parents.pop();
        self.sections.pop();
        Ok(())
    }

    /// `filter [NAME] { ... }` - the body is the verbatim source text
    /// between the braces. Brace matching rides the token stream
    /// (string- and comment-aware because the lexer already folded
    /// both into their tokens), so filter syntax such as `case`
    /// blocks, prefix ranges, `#` comments and quoted strings needs no
    /// escaping. The body lowers through the same `body` key the
    /// shared dispatch knows, escaped into the string channel that
    /// `apply_config_key` unescapes - escape then unescape is identity,
    /// so the stored body is byte-identical to the source slice.
    fn parse_filter_block(&mut self, open: Tok, identity: Option<String>) -> Result<(), String> {
        let mut depth = 0usize;
        let close_offset = loop {
            match self.peek() {
                Some(Tok {
                    kind: TokKind::LBrace,
                    ..
                }) => {
                    depth += 1;
                    self.bump();
                }
                Some(
                    tok @ Tok {
                        kind: TokKind::RBrace,
                        ..
                    },
                ) if depth == 0 => {
                    let offset = tok.offset;
                    self.bump(); // consume the closing brace
                    break offset;
                }
                Some(Tok {
                    kind: TokKind::RBrace,
                    ..
                }) => {
                    depth -= 1;
                    self.bump();
                }
                Some(_) => {
                    self.bump();
                }
                None => {
                    return Err(format!(
                        "{}: unterminated filter body (missing '}}')",
                        self.files[self.frame().file_id]
                    ));
                }
            }
        };
        let body = self.frame().src[open.offset + 1..close_offset].to_string();
        self.enter_array("filter", "filter")?;
        if let Some(name) = identity {
            self.apply("filter", "name", &name, open.line)?;
        }
        self.apply("filter", "body", &escape_string(&body), open.line)?;
        Ok(())
    }

    fn enter_array(&mut self, section: &str, block: &str) -> Result<(), String> {
        let cfg = &mut *self.cfg;
        match section {
            "peer" => {
                cfg.peers.push(PeerSpec::default());
                cfg.explicit_peers = true;
            }
            "prefix-list" => cfg.prefix_lists.push(PrefixListSpec::default()),
            "as-path-list" => cfg.as_path_lists.push(AsPathListSpec::default()),
            "community-list" => cfg.community_lists.push(CommunityListSpec::default()),
            "route-map" => cfg.route_maps.push(RouteMapSpec::default()),
            "ospf.area" => cfg.ospf_areas.push(OspfAreaSpec::default()),
            "ospf.interface" => cfg.ospf_interfaces.push(OspfIfSpec::default()),
            "ospf.prefix_sid" => cfg.ospf_prefix_sids.push(OspfPrefixSidSpec::default()),
            "ospf.mapping_server" => cfg
                .ospf_mapping_servers
                .push(OspfMappingServerSpec::default()),
            "ospf.srv6_locator" => cfg.ospf_srv6_locators.push(OspfSrv6LocatorSpec::default()),
            "babel.key" => cfg.babel_keys.push(BabelKeySpec::default()),
            "babel.interface" => cfg.babel_interfaces.push(BabelInterfaceSpec::default()),
            "static.route" => cfg.static_routes.push(StaticRouteSpec::default()),
            "ldp.interface" => cfg.ldp_interfaces.push(LdpIfSpec::default()),
            "ldp.targeted" => cfg.ldp_targeted.push(LdpTargetedSpec::default()),
            "ldp.bind" => cfg.ldp_binds.push(LdpBindSpec::default()),
            "roa" => cfg.roas.push(RoaSpec::default()),
            "filter" => cfg.filters.push(FilterSpec::default()),
            // `[[filter_function]]` - the array-table backing the
            // top-level `filter-function "name" { ... }` block. The
            // shared dispatch (`apply_filter_function_key`) writes
            // `name`, `params`/`param`, `return_type` and `body`
            // into the spec this arm pushes.
            "filter_function" => cfg
                .filter_functions
                .push(crate::daemon_config::FilterFunctionSpec::default()),
            "redistribute" => cfg.redistributes.push(RedistributeSpec::default()),
            "aggregate" => cfg.aggregates.push(AggregateSpec::default()),
            "bgp.network_route_map" => cfg.network_route_maps.push(NetworkRouteMapSpec::default()),
            "bgp.roa_source" => cfg
                .roa_sources
                .push(crate::daemon_roa_loader::RoaSourceSpec {
                    path: None,
                    url: None,
                    format: None,
                    interval: None,
                    user_agent: None,
                    program: None,
                    program_file: None,
                }),
            _ => {
                return Err(self.err(format!(
                    "internal: unhandled array section '{section}' for block '{block}'"
                )));
            }
        }
        Ok(())
    }

    fn parse_key_stmt(&mut self, key: &str) -> Result<(), String> {
        let stmt_line = self.peek().map(|t| t.line).unwrap_or(1);
        self.bump(); // the key ident
        let value = self.parse_value()?;
        if !matches!(self.peek().map(|t| &t.kind), Some(TokKind::Semi)) {
            let shown = value_text(&value);
            return Err(self.err(format!("expected ';' after '{key} {shown}'")));
        }
        self.bump();
        let section = self.sections.last().cloned().unwrap_or_default();
        // The duplicate-key warning fires before the dispatch: a
        // re-set is not an error (the merge is documented TOML
        // array-table parity) but it silently overrides, and the
        // first-set line is only reachable while this pass runs.
        self.warn_if_duplicate(&section, key, stmt_line);
        let lowered = match value {
            Value::Suff(digits, unit) => {
                expand_unit(&section, key, &digits, &unit, &self.where_())?
            }
            other => render_value(&other)
                .ok_or_else(|| self.err("array values must be strings or bare words"))?,
        };
        self.apply(&section, key, &lowered, stmt_line)
    }

    /// Warn when `(section, key)` was already set: single-table
    /// sections merge across repeated blocks, so a second statement
    /// for the same key overrides the first without a trace - the
    /// warning names both lines. Array-table entries scope per
    /// instance (`peer#2`), and the identity sugar (`peer "p1"`)
    /// bypasses this entirely: it does not flow through
    /// [`Parser::parse_key_stmt`].
    fn warn_if_duplicate(&mut self, section: &str, key: &str, line: usize) {
        let scope = match self.array_instances.get(section) {
            Some(&n) => format!("{section}#{n}"),
            None => section.to_string(),
        };
        let file = self.frame().file_id;
        match self.seen_keys.entry((file, scope, key.to_string())) {
            std::collections::btree_map::Entry::Occupied(first) => {
                self.cfg.warnings.push(format!(
                    "line {line}: key '{key}' is set again (first set on line {}) \
                     - the later value wins",
                    first.get()
                ));
            }
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(line);
            }
        }
    }

    /// Hand one `(section, key, value)` triple to the shared dispatch.
    /// `line` is the 1-based source line of the statement the triple
    /// came from - the key token's line (captured before the parser
    /// consumed the statement) so the diagnostic names the statement
    /// that carries the problem, not whatever follows it. It is
    /// converted to the 0-based convention `apply_config_key`
    /// reports from.
    fn apply(&mut self, section: &str, key: &str, value: &str, line: usize) -> Result<(), String> {
        let file = self.files[self.frame().file_id].clone();
        apply_config_key(self.cfg, section, key, value, line.saturating_sub(1))
            .map_err(|e| format!("{file}:{line}: {e}"))
    }

    fn parse_value(&mut self) -> Result<Value, String> {
        let tok = self.bump().ok_or_else(|| self.err("expected a value"))?;
        match tok.kind {
            TokKind::Str(s) => Ok(Value::Str(s)),
            TokKind::Number(n) => Ok(Value::Raw(n)),
            TokKind::Suffixed { digits, unit } => Ok(Value::Suff(digits, unit)),
            TokKind::Bool(b) => Ok(Value::Bool(b)),
            TokKind::Ident(name) => Ok(Value::Raw(name)),
            TokKind::LBracket => self.parse_list(),
            other => Err(self.err(format!("expected a value, found {other:?}"))),
        }
    }

    fn parse_list(&mut self) -> Result<Value, String> {
        let mut items = Vec::new();
        loop {
            match self.peek().map(|t| &t.kind) {
                Some(TokKind::RBracket) => {
                    self.bump();
                    return Ok(Value::List(items));
                }
                None => return Err(self.err("unterminated value list (missing ']')")),
                _ => {}
            }
            let value = self.parse_value()?;
            match value {
                Value::Str(_) | Value::Raw(_) => items.push(value),
                _ => return Err(self.err("array values must be strings or bare words")),
            }
            match self.peek().map(|t| &t.kind) {
                Some(TokKind::Comma) => {
                    self.bump();
                }
                Some(TokKind::RBracket) => {}
                _ => return Err(self.err("expected ',' or ']' in value list")),
            }
        }
    }
}

fn value_text(value: &Value) -> String {
    match value {
        Value::Str(s) => format!("\"{s}\""),
        Value::Raw(s) | Value::Suff(s, _) => s.clone(),
        Value::Bool(true) => "true".into(),
        Value::Bool(false) => "false".into(),
        Value::List(_) => "[...]".into(),
    }
}

/// Render a lowered value into the exact string form the shared
/// dispatch expects (raw inner text, arrays as bracketed text).
fn render_value(value: &Value) -> Option<String> {
    match value {
        Value::Str(s) => Some(s.clone()),
        Value::Raw(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Suff(..) => None, // expanded by the caller
        Value::List(items) => {
            let mut out = String::from("[");
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let text = item.scalar_text()?;
                out.push('"');
                out.push_str(&text.replace('\\', "\\\\").replace('"', "\\\""));
                out.push('"');
            }
            out.push(']');
            Some(out)
        }
    }
}
