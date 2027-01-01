//! Process-wide logger for `lr-daemon`.
//!
//! The daemon has one thread per transport plus ticker, API, and metrics
//! threads. Standard output and standard error have independent locks, so
//! writes to the two streams can otherwise be interleaved by the console.
//!
//! Two surfaces live here:
//!
//! - **Raw console output** ([`write_line`], used by the daemon-local
//!   `println!` / `eprintln!` macros) for one-shot operational lines that
//!   must always appear: the usage banner, the startup summary, the
//!   `status` reply. These are not log records.
//! - **Categorised log records** ([`log_record`], used by the `log_*!`
//!   macros) for diagnostic output that carries a [`Severity`] and a
//!   [`Component`]. The runtime [`LogConfig`] (installed once by
//!   [`init_logger`]) decides which records reach the console, in what
//!   format, and whether they are mirrored to a file.
//!
//! Filter precedence: a per-component level (e.g. `bgp=debug`) overrides
//! the global default level; records below the effective level are
//! dropped before formatting, so a quiet deployment pays nothing for the
//! disabled paths.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

static CONSOLE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy)]
pub(crate) enum Stream {
    Stdout,
    Stderr,
}

/// Write exactly one complete console record while holding the
/// process-wide output lock. A poisoned lock must not disable
/// operational diagnostics.
pub(crate) fn write_line(stream: Stream, args: fmt::Arguments<'_>) {
    let _guard = CONSOLE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match stream {
        Stream::Stdout => {
            let mut out = io::stdout().lock();
            let _ = writeln!(out, "{args}");
        }
        Stream::Stderr => {
            let mut out = io::stderr().lock();
            let _ = writeln!(out, "{args}");
        }
    }
}

// ---------------------------------------------------------------------------
// Severity, Component and configuration
// ---------------------------------------------------------------------------

/// Log severity, in increasing order of verbosity. Ordering matters:
/// `severity <= level_for(component)` is the filter test, so `Error` is
/// always emitted when `Info` is enabled, and `Debug` is dropped when
/// only `Info` is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(crate) enum Severity {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl Severity {
    pub(crate) fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "error" | "err" => Some(Self::Error),
            "warn" | "warning" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" | "dbg" => Some(Self::Debug),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
            Self::Trace => "TRACE",
        }
    }
}

/// The component a record belongs to. Each maps to a short string used
/// both as the on-the-wire category tag and as the key the operator
/// uses in `--log-target bgp=debug` / `[logging.targets]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Component {
    Bgp,
    Ospf,
    Ospfv3,
    Babel,
    Ldp,
    Bfd,
    Bmp,
    Rib,
    Policy,
    Router,
    Daemon,
    Api,
    Metrics,
    Config,
    Rpki,
    Osroute,
    Interop,
}

impl Component {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Bgp => "bgp",
            Self::Ospf => "ospf",
            Self::Ospfv3 => "ospfv3",
            Self::Babel => "babel",
            Self::Ldp => "ldp",
            Self::Bfd => "bfd",
            Self::Bmp => "bmp",
            Self::Rib => "rib",
            Self::Policy => "policy",
            Self::Router => "router",
            Self::Daemon => "daemon",
            Self::Api => "api",
            Self::Metrics => "metrics",
            Self::Config => "config",
            Self::Rpki => "rpki",
            Self::Osroute => "osroute",
            Self::Interop => "interop",
        }
    }

    pub(crate) fn from_str(s: &str) -> Option<Self> {
        match s {
            "bgp" => Some(Self::Bgp),
            "ospf" => Some(Self::Ospf),
            "ospfv3" => Some(Self::Ospfv3),
            "babel" => Some(Self::Babel),
            "ldp" => Some(Self::Ldp),
            "bfd" => Some(Self::Bfd),
            "bmp" => Some(Self::Bmp),
            "rib" => Some(Self::Rib),
            "policy" => Some(Self::Policy),
            "router" => Some(Self::Router),
            "daemon" => Some(Self::Daemon),
            "api" => Some(Self::Api),
            "metrics" => Some(Self::Metrics),
            "config" => Some(Self::Config),
            "rpki" => Some(Self::Rpki),
            "osroute" => Some(Self::Osroute),
            "interop" => Some(Self::Interop),
            _ => None,
        }
    }

    /// Every variant, in declaration order - used by `--help` and by
    /// config validators that need to enumerate the recognised names.
    pub(crate) fn all() -> &'static [Component] {
        &[
            Self::Bgp,
            Self::Ospf,
            Self::Ospfv3,
            Self::Babel,
            Self::Ldp,
            Self::Bfd,
            Self::Bmp,
            Self::Rib,
            Self::Policy,
            Self::Router,
            Self::Daemon,
            Self::Api,
            Self::Metrics,
            Self::Config,
            Self::Rpki,
            Self::Osroute,
            Self::Interop,
        ]
    }
}

/// Output format for categorised records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum LogFormat {
    /// `2026-10-08T12:34:56Z INFO  [bgp] peer up ...`
    #[default]
    Plain,
    /// `{"ts":"...","level":"INFO","component":"bgp","msg":"..."}` - one
    /// object per line, suitable for structured log shippers.
    Json,
}

impl LogFormat {
    pub(crate) fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "plain" | "text" => Some(Self::Plain),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}

/// ANSI colour policy. `Auto` enables colour when stderr is a TTY.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ColorMode {
    Auto,
    On,
    #[default]
    Off,
}

impl ColorMode {
    pub(crate) fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "on" | "yes" | "true" | "always" => Some(Self::On),
            "off" | "no" | "false" | "never" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Logger configuration. Installed once at startup by [`init_logger`];
/// read on every [`log_record`] call.
#[derive(Debug, Clone, Default)]
pub(crate) struct LogConfig {
    /// Minimum severity emitted for components without an explicit
    /// override (default: [`Severity::Info`]).
    pub default_level: Severity,
    /// Per-component severity overrides. A component missing from this
    /// map falls back to `default_level`.
    pub component_levels: BTreeMap<Component, Severity>,
    /// Output format (default: [`LogFormat::Plain`]).
    pub format: LogFormat,
    /// ANSI colour policy (default: [`ColorMode::Off`]).
    pub color: ColorMode,
    /// Optional file mirrored in addition to the console. The file is
    /// opened append-only and re-opened on a SIGHUP-driven reload:
    /// every daemon replays its freshly-parsed logging block through
    /// [`replay_logging`](crate::replay_logging), which re-calls
    /// [`init_logger`] when the fresh block names a file and falls
    /// back to [`reopen_log_file`] otherwise. The standard
    /// log-rotation workflow is therefore `logrotate`'
    /// `postrotate`/`prerotate` sending SIGHUP - the daemon drops
    /// the old fd and re-opens the path so the new file receives the
    /// next record (no in-place rename tracking, no inode games).
    pub file: Option<PathBuf>,
}

impl LogConfig {
    /// Effective severity for `component`: the per-component override
    /// when set, otherwise the default level.
    pub fn level_for(&self, component: Component) -> Severity {
        self.component_levels
            .get(&component)
            .copied()
            .unwrap_or(self.default_level)
    }

    /// Parse a `component=level` directive (e.g. `bgp=debug`,
    /// `*=warn`). `*` sets the default level. Returns `Err(message)`
    /// on an unknown component or level so the caller can surface the
    /// bad input instead of silently dropping it.
    pub fn apply_target_directive(&mut self, directive: &str) -> Result<(), String> {
        let (name, level_str) = directive
            .split_once('=')
            .ok_or_else(|| format!("bad log target '{directive}' (expected name=level)"))?;
        let level = Severity::from_str(level_str).ok_or_else(|| {
            format!(
                "bad log level '{level_str}' in '{directive}' (expected error|warn|info|debug|trace)"
            )
        })?;
        if name == "*" {
            self.default_level = level;
            return Ok(());
        }
        let component = Component::from_str(name).ok_or_else(|| {
            format!(
                "unknown log component '{name}' in '{directive}' (recognised: {})",
                Component::all()
                    .iter()
                    .map(|c| c.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?;
        self.component_levels.insert(component, level);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Installed state
// ---------------------------------------------------------------------------

static LOG_CONFIG: OnceLock<Mutex<LogConfig>> = OnceLock::new();
static LOG_FILE: Mutex<Option<fs::File>> = Mutex::new(None);

/// Serializes every test that installs a logger configuration or
/// writes through the LOG_FILE destination. The tests inside this
/// module and any other test module that captures log output share
/// the one mutex: `cargo test` runs tests in parallel, and the static
/// destination is process-wide.
#[cfg(test)]
pub(crate) static LOGGER_TEST_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Install the logger configuration. Call once at startup, before any
/// `log_*!` macro fires. Re-call on a config reload to replace the
/// active configuration and reopen the file destination - every
/// daemon mode replays its fresh `[logging]` block through
/// [`replay_logging`](crate::replay_logging), which calls this when
/// the block names a file destination and falls back to
/// [`reopen_log_file`] otherwise.
///
/// Returns `Err(message)` if the file destination cannot be opened;
/// the caller decides whether that is fatal.
pub(crate) fn init_logger(cfg: LogConfig) -> Result<(), String> {
    if let Some(path) = &cfg.file {
        let f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("cannot open log file {}: {e}", path.display()))?;
        *LOG_FILE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(f);
    } else {
        *LOG_FILE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
    // Replace the live config. The first call installs the
    // `Mutex<LogConfig>`; subsequent calls (reload) lock and replace
    // the inner value. `OnceLock::set` returns `Err(value)` when the
    // cell is already occupied, which is the reload path.
    if LOG_CONFIG.get().is_none() {
        let _ = LOG_CONFIG.set(Mutex::new(cfg));
    } else if let Some(m) = LOG_CONFIG.get() {
        *m.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = cfg;
    }
    Ok(())
}

/// Re-open the log file at the path the live [`LogConfig`] carries,
/// leaving the rest of the configuration (severity, format, color,
/// per-component overrides) untouched. The operator's `logrotate`
/// `postrotate`/`prerotate` script sends SIGHUP and the daemon
/// re-opens the file so the new file receives the next record (no
/// in-place rename tracking, no inode games - the old fd is dropped).
///
/// [`replay_logging`](crate::replay_logging) uses this as the fallback
/// when the fresh `[logging]` block names no file (preserving a
/// startup `--log-file`) and [`reopen_logging`](crate::reopen_logging)
/// calls it when a reload cannot parse or apply the fresh config
/// (no config file, parse/finalize failure, or a daemon mode whose
/// full reload is unsupported). When the fresh block names a file,
/// `replay_logging` calls [`init_logger`] instead so the path and the
/// rest of the block can change too.
///
/// Returns `Ok(())` when the file was re-opened (or there was no file
/// configured - the `Option::None` case is a successful no-op). On
/// `Err(message)` the existing file destination is left in place so
/// the daemon keeps logging to the old fd; the caller surfaces the
/// error in its reload report so the operator can investigate.
pub(crate) fn reopen_log_file() -> Result<(), String> {
    let cfg = current_config();
    let Some(path) = cfg.file.as_ref().cloned() else {
        // No file destination configured. Drop any stale handle (the
        // previous configuration may have had a file) and return Ok so
        // a no-file config reload is a clean no-op.
        *LOG_FILE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        return Ok(());
    };
    let f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("cannot reopen log file {}: {e}", path.display()))?;
    // Flush the prior handle before swapping it out: a std::fs::File
    // opened with O_APPEND writes through to the kernel page cache on
    // every `write(2)`, but `writeln!`'s `write_fmt` may have left the
    // libc FILE* equivalent (none here - Rust's `File` is unbuffered,
    // but a `BufWriter` upstream or a future refactor could reintroduce
    // one) with unflushed bytes. Calling `flush()` on the new handle is
    // a no-op (it just opened), but flushing the OLD handle before
    // `drop` closes it ensures any in-flight line reaches the rotated
    // file before the new handle takes over. The swap is then atomic
    // from the poller's perspective: the next `log_record` writes to
    // the new fd, and the new fd's first write goes to the new path.
    let mut guard = LOG_FILE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(old) = guard.as_mut() {
        let _ = old.flush();
    }
    *guard = Some(f);
    Ok(())
}

fn current_config() -> LogConfig {
    match LOG_CONFIG.get() {
        Some(m) => m
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
        None => LogConfig::default(),
    }
}

/// Whether `log_record` would emit a record for this (severity,
/// component). The log macros call this before evaluating their
/// format arguments, so a filtered call site pays one level lookup
/// instead of the argument evaluation - the per-route Debug records
/// (`log_debug!("route installed {} via {}", ...` with a
/// `next_hop.to_string()`) otherwise pay a String allocation per
/// event on every filtered daemon, a full-table sync being ~1.4M of
/// them.
pub(crate) fn level_allows(severity: Severity, component: Component) -> bool {
    match LOG_CONFIG.get() {
        Some(m) => {
            let cfg = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            severity <= cfg.level_for(component)
        }
        None => severity <= LogConfig::default().level_for(component),
    }
}

/// Emit a categorised log record. Filtered by the live [`LogConfig`];
/// records below the component's effective level return without doing
/// any formatting work.
pub(crate) fn log_record(severity: Severity, component: Component, args: fmt::Arguments<'_>) {
    let cfg = current_config();
    if severity > cfg.level_for(component) {
        return;
    }
    let ts = format_timestamp(SystemTime::now());
    let msg = args.to_string();
    let line = match cfg.format {
        LogFormat::Plain => format_plain(&ts, severity, component, &msg, cfg.color),
        LogFormat::Json => format_json(&ts, severity, component, &msg),
    };
    // Errors and warnings go to stderr; info and below to stdout. This
    // matches the daemon's historical split and keeps `lr-daemon |
    // grep -v daemon:` style pipelines useful.
    let stream = if severity <= Severity::Warn {
        Stream::Stderr
    } else {
        Stream::Stdout
    };
    write_line(stream, format_args!("{line}"));
    // Mirror to the file destination, if any. The file always
    // receives the uncoloured form: structured shippers parse the
    // JSON variant, and a plain log aggregator does not want ANSI
    // escapes in the text.
    let file_line = match cfg.format {
        LogFormat::Plain => format_plain(&ts, severity, component, &msg, ColorMode::Off),
        LogFormat::Json => line,
    };
    let mut guard = LOG_FILE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(f) = guard.as_mut() {
        let _ = writeln!(f, "{file_line}");
    }
}

fn format_plain(
    ts: &str,
    severity: Severity,
    component: Component,
    msg: &str,
    color: ColorMode,
) -> String {
    let level_str = severity.as_str();
    let component_str = component.as_str();
    if color_enabled(color) {
        let level_coloured = colour_level(severity, level_str);
        format!("{ts} {level_coloured:<21} [{component_str}] {msg}")
    } else {
        format!("{ts} {level_str:<5} [{component_str}] {msg}")
    }
}

fn color_enabled(mode: ColorMode) -> bool {
    match mode {
        ColorMode::On => true,
        ColorMode::Off => false,
        ColorMode::Auto => {
            // Auto: colour only when stderr is a terminal. We check
            // stderr because that is where warnings/errors land (the
            // common interactive case); stdout-bound info records
            // inherit the same decision for consistency.
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                let fd = io::stderr().as_raw_fd();
                unsafe { libc_isatty(fd) }
            }
            #[cfg(not(unix))]
            {
                false
            }
        }
    }
}

#[cfg(unix)]
unsafe extern "C" {
    fn isatty(fd: i32) -> i32;
}

#[cfg(unix)]
unsafe fn libc_isatty(fd: i32) -> bool {
    // Direct extern binding avoids a libc dependency just for one
    // call. The signature matches POSIX `isatty`.
    unsafe { isatty(fd) != 0 }
}

fn colour_level(severity: Severity, label: &str) -> String {
    // ANSI colour codes. The labels are padded to five characters
    // before colouring so the uncoloured columns line up.
    match severity {
        Severity::Error => format!("\x1b[31m{label}\x1b[0m"), // red
        Severity::Warn => format!("\x1b[33m{label}\x1b[0m"),  // yellow
        Severity::Info => format!("\x1b[32m{label}\x1b[0m"),  // green
        Severity::Debug => format!("\x1b[36m{label}\x1b[0m"), // cyan
        Severity::Trace => format!("\x1b[35m{label}\x1b[0m"), // magenta
    }
}

fn format_json(ts: &str, severity: Severity, component: Component, msg: &str) -> String {
    // Hand-rolled JSON: avoids a serde dependency for the logger path,
    // and the shape is fixed (three known strings + one user string).
    let level = match severity {
        Severity::Error => "error",
        Severity::Warn => "warn",
        Severity::Info => "info",
        Severity::Debug => "debug",
        Severity::Trace => "trace",
    };
    let escaped = json_escape(msg);
    format!(
        r#"{{"ts":"{ts}","level":"{level}","component":"{comp}","msg":"{escaped}"}}"#,
        comp = component.as_str(),
    )
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Format `now` as an RFC 3339 / ISO 8601 UTC timestamp:
/// `2026-10-08T12:34:56Z`. Carried in every record so a log shipper
/// can sort and correlate without parsing the message body.
fn format_timestamp(now: SystemTime) -> String {
    let dur = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = dur.as_secs();
    let (year, month, day, hour, minute, second) = civil_from_unix(secs);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Convert a Unix second count to a (year, month, day, hour, minute,
/// second) tuple in UTC. Implemented after the well-known
/// `days_from_civil` algorithm (Howard Hinnant) - no `chrono`
/// dependency, no allocation, O(1).
fn civil_from_unix(secs: u64) -> (i32, u8, u8, u8, u8, u8) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's `civil_from_days` algorithm: converts a count
    // of days since 1970-01-01 to a (y, m, d) triple.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    let year = if m <= 2 { y + 1 } else { y } as i32;
    let hour = (rem / 3_600) as u8;
    let minute = ((rem % 3_600) / 60) as u8;
    let second = (rem % 60) as u8;
    (year, m, d, hour, minute, second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logger_accepts_records_from_many_threads() {
        let handles: Vec<_> = (0..4)
            .map(|worker| {
                std::thread::spawn(move || {
                    for record in 0..2 {
                        write_line(
                            Stream::Stdout,
                            format_args!("logger-test worker={worker} record={record}"),
                        );
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    }

    #[test]
    fn severity_parses_aliases() {
        assert_eq!(Severity::from_str("error"), Some(Severity::Error));
        assert_eq!(Severity::from_str("ERR"), Some(Severity::Error));
        assert_eq!(Severity::from_str("warn"), Some(Severity::Warn));
        assert_eq!(Severity::from_str("warning"), Some(Severity::Warn));
        assert_eq!(Severity::from_str("INFO"), Some(Severity::Info));
        assert_eq!(Severity::from_str("dbg"), Some(Severity::Debug));
        assert_eq!(Severity::from_str("trace"), Some(Severity::Trace));
        assert_eq!(Severity::from_str("nope"), None);
    }

    #[test]
    fn severity_ordering_filters_verbose_levels() {
        // Info is more verbose than Warn, so a record at Warn passes
        // an Info filter; a Debug record does not.
        assert!(Severity::Warn <= Severity::Info);
        assert!(Severity::Debug > Severity::Info);
        assert!(Severity::Error <= Severity::Error);
    }

    #[test]
    fn component_round_trips() {
        for c in Component::all() {
            assert_eq!(Component::from_str(c.as_str()), Some(*c));
        }
        assert_eq!(Component::from_str("unknown"), None);
    }

    #[test]
    fn default_level_is_info() {
        let cfg = LogConfig::default();
        assert_eq!(cfg.default_level, Severity::Info);
        assert_eq!(cfg.level_for(Component::Bgp), Severity::Info);
    }

    #[test]
    fn per_component_override_beats_default() {
        let mut cfg = LogConfig::default();
        cfg.apply_target_directive("bgp=debug").unwrap();
        assert_eq!(cfg.level_for(Component::Bgp), Severity::Debug);
        assert_eq!(cfg.level_for(Component::Ospf), Severity::Info);
    }

    #[test]
    fn wildcard_sets_default_level() {
        let mut cfg = LogConfig::default();
        cfg.apply_target_directive("*=warn").unwrap();
        assert_eq!(cfg.default_level, Severity::Warn);
        assert_eq!(cfg.level_for(Component::Bgp), Severity::Warn);
    }

    #[test]
    fn bad_directives_fail_loud() {
        let mut cfg = LogConfig::default();
        assert!(cfg.apply_target_directive("bgp").is_err());
        assert!(cfg.apply_target_directive("bgp=verbose").is_err());
        assert!(cfg.apply_target_directive("unknown=debug").is_err());
    }

    #[test]
    fn json_format_escapes_special_characters() {
        let line = format_json(
            "2026-10-08T00:00:00Z",
            Severity::Info,
            Component::Bgp,
            "peer \"up\"\nnewline",
        );
        // The message field must escape the embedded quotes and
        // newline so the resulting line is valid JSON.
        assert!(line.contains("\"msg\":\"peer \\\"up\\\"\\nnewline\""));
        assert!(line.contains("\"level\":\"info\""));
        assert!(line.contains("\"component\":\"bgp\""));
    }

    #[test]
    fn plain_format_columns_align_without_colour() {
        let a = format_plain(
            "2026-10-08T00:00:00Z",
            Severity::Info,
            Component::Bgp,
            "msg",
            ColorMode::Off,
        );
        let b = format_plain(
            "2026-10-08T00:00:00Z",
            Severity::Warn,
            Component::Bgp,
            "msg",
            ColorMode::Off,
        );
        // The level column is fixed-width; the component column starts
        // at the same offset in both lines.
        let a_comp = a.find("[bgp]").unwrap();
        let b_comp = b.find("[bgp]").unwrap();
        assert_eq!(a_comp, b_comp);
    }

    #[test]
    fn civil_from_unix_matches_known_dates() {
        // 1970-01-01 00:00:00 UTC.
        assert_eq!(civil_from_unix(0), (1970, 1, 1, 0, 0, 0));
        // 2024-10-07 12:00:00 UTC = 1_728_302_400. Cross-checked
        // against Python's `datetime.datetime(2024,10,7,12,tzinfo=utc).timestamp()`.
        let (y, m, d, h, mi, s) = civil_from_unix(1_728_302_400);
        assert_eq!(y, 2024);
        assert_eq!(m, 10);
        assert_eq!(d, 7);
        assert_eq!(h, 12);
        assert_eq!(mi, 0);
        assert_eq!(s, 0);
        // Leap-year boundary: 2000-03-01 00:00:00 UTC.
        let (y, m, d, _, _, _) = civil_from_unix(951_868_800);
        assert_eq!((y, m, d), (2000, 3, 1));
    }

    #[test]
    fn log_record_respects_filter() {
        let _guard = LOG_FILE_TEST_GUARD.lock().unwrap();
        // Install a config that drops Debug for the Daemon component,
        // then call log_record at Debug and Info and verify only Info
        // produces output. We cannot easily capture stdout here, so
        // the test is structural: the call must not panic and must
        // return without formatting when filtered.
        let _ = init_logger(LogConfig {
            default_level: Severity::Info,
            ..Default::default()
        });
        // Both calls are no-ops at the console level for Debug when
        // the level is Info; the test asserts they return cleanly.
        log_record(Severity::Debug, Component::Daemon, format_args!("debug"));
        log_record(Severity::Info, Component::Daemon, format_args!("info"));
    }

    // -----------------------------------------------------------------
    // SIGHUP-driven log rotation coverage (issue #92 defects.txt
    // daemon_logger.rs:L272 future-work item: the file is opened
    // append-only and never re-opened, so a log rotation tool must
    // signal the daemon to reopen).
    //
    // `init_logger` and `reopen_log_file` both target the same
    // `LOG_FILE` static - the tests serialize through a process-wide
    // mutex so a parallel test runner does not see one test's handle
    // through another test's `LOG_FILE` slot (a SIGHUP-driven reopen
    // in one test would close the file another test just opened).
    // -----------------------------------------------------------------

    /// Process-wide serializer for the LOG_FILE-touching tests.
    /// `cargo test` runs tests in parallel by default; the static
    /// `LOG_FILE` is shared across tests in the same binary, so a
    /// file-touching test that re-opens the file would close the fd
    /// another test just opened. Holding this guard for the whole
    /// test body keeps the file-touching tests strictly serial - and
    /// the same file-scope [`LOGGER_TEST_GUARD`] covers the other
    /// test modules that capture log output, so every LOG_FILE
    /// consumer serializes on one mutex.
    use super::LOGGER_TEST_GUARD as LOG_FILE_TEST_GUARD;

    fn unique_log_path(label: &str) -> std::path::PathBuf {
        // The tempdir name carries the test name; the file name
        // carries the pid so two test processes (or two runs in the
        // same workspace) do not collide on the same leaf.
        let mut p = std::env::temp_dir().join(format!(
            "lr-daemon-logger-test-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        p.set_extension("log");
        p
    }

    #[test]
    fn init_logger_replacement_reopens_file_destination() {
        let _guard = LOG_FILE_TEST_GUARD.lock().unwrap();
        // First config: log to file A.
        let path_a = unique_log_path("reopen-a");
        let _ = std::fs::remove_file(&path_a);
        let cfg_a = LogConfig {
            default_level: Severity::Info,
            file: Some(path_a.clone()),
            ..Default::default()
        };
        init_logger(cfg_a).expect("init_logger opens file A");
        log_record(
            Severity::Info,
            Component::Daemon,
            format_args!("first message to A"),
        );
        // The static LOG_FILE handle is now the fd for path_a.

        // Re-call init_logger with a fresh config pointing at file B.
        // This is the BGP / Babel / multi-protocol daemon's SIGHUP
        // path - `reload_config` re-parses the logging block and
        // re-calls init_logger with it.
        let path_b = unique_log_path("reopen-b");
        let _ = std::fs::remove_file(&path_b);
        let cfg_b = LogConfig {
            default_level: Severity::Info,
            file: Some(path_b.clone()),
            ..Default::default()
        };
        init_logger(cfg_b).expect("init_logger re-opens file B");
        log_record(
            Severity::Info,
            Component::Daemon,
            format_args!("second message to B"),
        );

        // The new message landed in file B (the new fd), not file A.
        let a = std::fs::read_to_string(&path_a).unwrap_or_default();
        let b = std::fs::read_to_string(&path_b).unwrap_or_default();
        assert!(a.contains("first message to A"), "file A: {a}");
        assert!(!a.contains("second message to B"), "file A: {a}");
        assert!(b.contains("second message to B"), "file B: {b}");
        assert!(!b.contains("first message to A"), "file B: {b}");

        // Reset the logger to no-file so a later test does not write
        // into the handles we just opened. The cleanup also drops the
        // fds (Rust closes the File on drop).
        let _ = init_logger(LogConfig::default());
        let _ = std::fs::remove_file(&path_a);
        let _ = std::fs::remove_file(&path_b);
    }

    #[test]
    fn reopen_log_file_drops_old_fd_and_opens_a_fresh_one() {
        let _guard = LOG_FILE_TEST_GUARD.lock().unwrap();
        // This is the fallback SIGHUP path: the daemon re-opens the
        // configured log file at the same path so log rotation tools
        // (logrotate postrotate) work even when the fresh block
        // names no file or the reload cannot apply a fresh config.
        let path = unique_log_path("rotate");
        let _ = std::fs::remove_file(&path);
        let cfg = LogConfig {
            default_level: Severity::Info,
            file: Some(path.clone()),
            ..Default::default()
        };
        init_logger(cfg).expect("init_logger opens the file");
        log_record(
            Severity::Info,
            Component::Daemon,
            format_args!("before rotation"),
        );

        // Simulate logrotate: move the file aside (the daemon still
        // holds the old fd and writes there) and re-open the path
        // (a new fd that picks up subsequent records). `reopen_log_file`
        // is what the daemon calls when it gets SIGHUP.
        let rotated = path.with_extension("log.1");
        let _ = std::fs::remove_file(&rotated);
        std::fs::rename(&path, &rotated).expect("logrotate rename");
        reopen_log_file().expect("reopen_log_file reopens the path");
        log_record(
            Severity::Info,
            Component::Daemon,
            format_args!("after rotation"),
        );

        // The "before rotation" line is in the rotated file (the old
        // fd, captured by the rename); the "after rotation" line is
        // in the freshly-opened path. The reopen must have dropped
        // the old fd so the next write lands in the new file.
        let rotated_text = std::fs::read_to_string(&rotated).unwrap_or_default();
        let new_text = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            rotated_text.contains("before rotation"),
            "rotated file should carry the pre-SIGHUP records: {rotated_text}"
        );
        assert!(
            !rotated_text.contains("after rotation"),
            "rotated file should NOT carry post-SIGHUP records: {rotated_text}"
        );
        assert!(
            new_text.contains("after rotation"),
            "new file should carry post-SIGHUP records: {new_text}"
        );
        assert!(
            !new_text.contains("before rotation"),
            "new file should NOT carry pre-SIGHUP records: {new_text}"
        );

        let _ = init_logger(LogConfig::default());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&rotated);
    }

    #[test]
    fn reopen_log_file_returns_ok_when_no_file_configured() {
        let _guard = LOG_FILE_TEST_GUARD.lock().unwrap();
        // A daemon that did not configure a file destination at all
        // (logging only to stdout/stderr) re-opens to "no file" - the
        // call must be a clean no-op rather than an error so a SIGHUP
        // on a no-file daemon does not produce a bogus "cannot
        // reopen" diagnostic.
        let _ = init_logger(LogConfig::default());
        reopen_log_file().expect("no-file reopen is Ok(())");
        // The static handle is None after the call.
        let guard = LOG_FILE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(
            guard.is_none(),
            "LOG_FILE should be None after reopen with no path"
        );
    }

    #[test]
    fn reopen_log_file_returns_err_when_path_is_unopenable() {
        let _guard = LOG_FILE_TEST_GUARD.lock().unwrap();
        // The path is a non-existent directory: open(2) returns
        // ENOENT. `reopen_log_file` must surface the error rather
        // than silently succeed and lose the file destination.
        let bad = std::env::temp_dir()
            .join("lr-daemon-logger-test-no-such-dir-7142")
            .join("x.log");
        let _ = std::fs::remove_dir_all(bad.parent().unwrap());
        let cfg = LogConfig {
            default_level: Severity::Info,
            file: Some(bad.clone()),
            ..Default::default()
        };
        // `init_logger` fails first - the path's parent does not
        // exist, so `OpenOptions::open` returns ENOENT. The reload
        // path mirrors this when the fresh logging block points at a
        // bad path.
        let err = init_logger(cfg).expect_err("init_logger rejects an unopenable path");
        assert!(err.contains("cannot open log file"), "err: {err}");
        assert!(err.contains(&bad.display().to_string()), "err: {err}");

        // The LOG_FILE slot stays at its prior state (the test
        // process never installed a file). Reset to default for
        // downstream tests.
        let _ = init_logger(LogConfig::default());
    }

    #[test]
    fn replay_logging_applies_a_named_fresh_block() {
        let _guard = LOG_FILE_TEST_GUARD.lock().unwrap();
        let path = unique_log_path("replay-fresh");
        let _ = std::fs::remove_file(&path);
        let mut fresh = crate::daemon_config::DaemonConfig::with_defaults();
        fresh.logging.level = "debug".into();
        fresh.logging.format = "json".into();
        fresh.logging.file = Some(path.display().to_string());
        let lines = crate::replay_logging("ospf", &fresh);
        assert_eq!(
            lines,
            vec!["ospf: log destination re-opened (SIGHUP)".to_string()]
        );
        let live = current_config();
        assert_eq!(live.default_level, Severity::Debug);
        assert_eq!(live.format, LogFormat::Json);
        assert_eq!(live.file.as_deref(), Some(path.as_path()));
        let _ = init_logger(LogConfig::default());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn replay_logging_falls_back_to_the_live_file_when_fresh_names_none() {
        let _guard = LOG_FILE_TEST_GUARD.lock().unwrap();
        let path = unique_log_path("replay-fallback");
        let _ = std::fs::remove_file(&path);
        init_logger(LogConfig {
            default_level: Severity::Info,
            file: Some(path.clone()),
            ..Default::default()
        })
        .expect("init_logger opens the live file");
        let fresh = crate::daemon_config::DaemonConfig::with_defaults();
        let lines = crate::replay_logging("ldp", &fresh);
        assert_eq!(
            lines,
            vec!["ldp: log destination re-opened (SIGHUP)".to_string()]
        );
        assert_eq!(
            current_config().file.as_deref(),
            Some(path.as_path()),
            "the startup --log-file destination survives a fresh block with no file"
        );
        let _ = init_logger(LogConfig::default());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn reopen_logging_reports_the_live_reopen_outcome() {
        let _guard = LOG_FILE_TEST_GUARD.lock().unwrap();
        let _ = init_logger(LogConfig::default());
        let lines = crate::reopen_logging("bmp");
        assert_eq!(lines, vec!["bmp: log file re-opened (SIGHUP)".to_string()]);
    }

    #[test]
    fn level_allows_matches_the_record_filter() {
        let _guard = LOG_FILE_TEST_GUARD.lock().unwrap();
        // The macro-level guard and log_record's own filter must
        // agree: whatever the guard admits, log_record emits, and
        // whatever it rejects, log_record would have dropped.
        let _ = init_logger(LogConfig {
            default_level: Severity::Info,
            ..Default::default()
        });
        assert!(level_allows(Severity::Error, Component::Daemon));
        assert!(level_allows(Severity::Info, Component::Daemon));
        assert!(!level_allows(Severity::Debug, Component::Daemon));
        assert!(!level_allows(Severity::Trace, Component::Daemon));
        // A per-component override lifts exactly that component.
        let _ = init_logger(LogConfig {
            default_level: Severity::Info,
            component_levels: [(Component::Rib, Severity::Debug)].into_iter().collect(),
            ..Default::default()
        });
        assert!(level_allows(Severity::Debug, Component::Rib));
        assert!(!level_allows(Severity::Debug, Component::Daemon));
    }

    #[test]
    fn filtered_macro_arguments_are_not_evaluated() {
        let _guard = LOG_FILE_TEST_GUARD.lock().unwrap();
        // The macros evaluate their arguments only when the record
        // will emit: a filtered `log_debug!` costs one level lookup,
        // never the `to_string()` its arguments carry. The side
        // effect counter proves the argument expression never ran.
        // The default config drops Debug for the Daemon component
        // (Info default), so the debug call must not evaluate.
        let _ = init_logger(LogConfig {
            default_level: Severity::Info,
            ..Default::default()
        });
        use std::sync::atomic::{AtomicUsize, Ordering};
        static EVALS: AtomicUsize = AtomicUsize::new(0);
        let bump = || -> String {
            EVALS.fetch_add(1, Ordering::Relaxed);
            "evaluated".to_string()
        };
        // The macro lives in the daemon module; replicate its guarded
        // shape against the same helper the macro calls.
        if level_allows(Severity::Debug, Component::Daemon) {
            log_record(
                Severity::Debug,
                Component::Daemon,
                format_args!("{}", bump()),
            );
        }
        assert_eq!(
            EVALS.load(Ordering::Relaxed),
            0,
            "the filtered record never evaluated its arguments"
        );
        if level_allows(Severity::Info, Component::Daemon) {
            log_record(
                Severity::Info,
                Component::Daemon,
                format_args!("{}", bump()),
            );
        }
        assert_eq!(
            EVALS.load(Ordering::Relaxed),
            1,
            "the admitted record evaluated its arguments once"
        );
    }
}
