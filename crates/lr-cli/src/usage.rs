//! Declarative usage banners for the `lr`, `lrctl` and `lr-daemon`
//! binaries.
//!
//! A usage banner is declared as data - a title, usage synopsis lines,
//! prose paragraphs and sections of `label => help` entries - through
//! the [`usage_doc!`] macro. The renderer computes the column positions
//! and the line wrapping from that data, so an entry can be added or
//! reworded without re-counting spaces or re-breaking continuation
//! lines by hand. The declaration lists what the help says; the
//! renderer decides where every byte lands.
//!
//! Rendering has two variants. The plain variant is plain text wrapped
//! at the requested width. The pretty variant adds ANSI emphasis -
//! bold title, bold section headings, grey labels - and is what a
//! terminal receives by default: [`Stream::render_options`] enables it
//! only when the destination is a terminal whose `TERM` names a real
//! terminal type (not `dumb`) and `NO_COLOR` is unset (the
//! <https://no-color.org> convention). Wire surfaces - the runtime
//! API's replies - always render plain; their bytes are protocol.
//!
//! Short one-line usage strings (`usage: lr mrt diff <a> <b>`) are
//! built with the [`usage_line!`] macro, which joins its parts with
//! single spaces behind the fixed `usage:` prefix (an `error:` prefix
//! variant serves refusal replies) and paints the program name in
//! bold in the pretty variant.
//!
//! Both macros expand to an expression, so a binary's banner function
//! stays one screen:
//!
//! ```rust,ignore
//! fn print_usage() {
//!     let doc = usage_doc! {
//!         title: ["librouting", VERSION, "- CLI tool"],
//!         synopsis: ["lr <command> [args]"],
//!         section "COMMANDS" {
//!             "version" => "Print library version + crate list",
//!             "decode <kind> <hex>" =>
//!                 "Decode a wire message (kind: bgp-open|bgp-keepalive|bfd)",
//!         }
//!     };
//!     println!("{}", doc.render_for(Stream::Stdout));
//! }
//! ```

use std::fmt;

// ---------------------------------------------------------------------------
// Document model
// ---------------------------------------------------------------------------

/// One usage banner: a title, synopsis lines, prose paragraphs and
/// labelled sections, in render order. Built by the [`usage_doc!`]
/// macro; every field is optional in the macro grammar, so the same
/// renderer serves full banners (title + synopsis + sections) and
/// bare command tables (sections only - the runtime API `help`
/// reply).
#[derive(Clone, Debug, Default)]
pub struct UsageDoc {
    /// First line. The macro joins the declared segments with single
    /// spaces, so a version constant interpolates between two
    /// literals: `["lrctl", VERSION, "- operational CLI"]`.
    pub title: Vec<String>,
    /// Lines under the `USAGE:` heading - one per invocation form.
    pub synopsis: Vec<String>,
    /// Prose paragraphs between the synopsis and the first section.
    pub lead: Vec<String>,
    /// Labelled command / option tables.
    pub sections: Vec<Section>,
    /// Prose paragraphs after the last section.
    pub trailer: Vec<String>,
}

/// One `HEADING:` block of a [`UsageDoc`] - a list of entries whose
/// labels align in one column and whose help text wraps in another.
/// The heading renders exactly as declared plus a `:`, so a banner
/// spells `COMMANDS` where the runtime API's reply spells `commands`.
#[derive(Clone, Debug, Default)]
pub struct Section {
    /// The block's heading, without the `:` the renderer appends.
    pub heading: String,
    /// Entries in declaration order.
    pub entries: Vec<Entry>,
}

/// One row of a [`Section`]: the invocation on the left, the summary
/// on the right.
#[derive(Clone, Debug, Default)]
pub struct Entry {
    /// Left column: `version`, `--config PATH`, `mrt PATH`.
    pub label: String,
    /// Right column, wrapped by the renderer.
    pub help: String,
}

/// A short one-line usage string. The parts join with single spaces
/// behind the `usage:` prefix; the [`usage_line!`] macro is the usual
/// constructor. `render` paints the program name in bold when pretty;
/// `to_string` stays plain for wire surfaces and error paths that
/// never colour.
#[derive(Clone, Debug)]
pub struct UsageLine {
    /// Emit the `error:` prefix (the runtime API refusal shape)
    /// instead of plain `usage:`.
    error: bool,
    /// Parts in order; `parts[0]` is the program name.
    parts: Vec<String>,
}

// ---------------------------------------------------------------------------
// Declaration macros
// ---------------------------------------------------------------------------

/// Declare a [`UsageDoc`] as an expression. The clauses are optional
/// and must appear in render order: `title:`, `synopsis:`, `lead:`,
/// any number of `section "HEADING" { ... }` blocks, `trailer:`.
///
/// Every element position takes an expression that converts into
/// `String`, so a binary's version constant or a computed default can
/// stand between string literals.
///
/// The clauses are comma-tolerant: a comma after a list clause or a
/// trailing comma inside a bracket list or a section block is
/// accepted and optional.
///
/// ```rust,ignore
/// usage_doc! {
///     title: ["lrctl", VERSION, "- librouting operational CLI"],
///     synopsis: ["lrctl [--socket PATH] <command> [args]"],
///     lead: ["The default socket is /run/lr-daemon.api."],
///     section "COMMANDS" {
///         "status" => "Daemon summary",
///         "filter compile <body>" => "Validate a filter DSL body",
///     }
///     trailer: ["The plain wire format stays scriptable."],
/// }
/// ```
macro_rules! usage_doc {
    (
        $(title: [$($title:expr),* $(,)?] $(,)?)?
        $(synopsis: [$($synopsis:expr),* $(,)?] $(,)?)?
        $(lead: [$($lead:expr),* $(,)?] $(,)?)?
        $(section $heading:literal {
            $($label:expr => $help:expr),* $(,)?
        })*
        $(trailer: [$($trailer:expr),* $(,)?] $(,)?)?
    ) => {
        $crate::usage::UsageDoc {
            title: vec![$($(String::from($title)),*)?],
            synopsis: vec![$($(String::from($synopsis)),*)?],
            lead: vec![$($(String::from($lead)),*)?],
            sections: vec![
                $(
                    $crate::usage::Section {
                        heading: String::from($heading),
                        entries: vec![
                            $($crate::usage::Entry {
                                label: String::from($label),
                                help: String::from($help),
                            }),*
                        ],
                    },
                )*
            ],
            trailer: vec![$($(String::from($trailer)),*)?],
        }
    };
}

pub(crate) use usage_doc;

/// Declare a [`UsageLine`]: the program name literal first, then one
/// expression per argument, joined with single spaces behind the
/// `usage:` prefix.
///
/// ```rust,ignore
/// eprintln!("{}", usage_line!("lr", "mrt", "diff", "<a.mrt>", "<b.mrt>"));
/// // usage: lr mrt diff <a.mrt> <b.mrt>
/// eprintln!("{}", usage_line!("lrctl", "mrt", sub, "<file.mrt>").error());
/// // error: usage: lrctl mrt rib <file.mrt>   (sub = "rib")
/// ```
macro_rules! usage_line {
    ($program:literal $(, $arg:expr)* $(,)?) => {
        $crate::usage::UsageLine::new($program)$(.arg($arg))*
    };
}

pub(crate) use usage_line;

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/// How a [`UsageDoc`] renders.
///
/// `width` caps every line (a word longer than the remaining span
/// overflows rather than splitting - a URL or a flag spelling stays
/// whole). `pretty` adds ANSI emphasis. `indent` is the left margin
/// of synopsis lines and entry labels; the label column cap and the
/// two-space minimum gap are fixed layout constants.
#[derive(Clone, Debug)]
pub struct RenderOptions {
    /// Maximum line width in columns.
    pub width: usize,
    /// ANSI emphasis variant.
    pub pretty: bool,
    /// Left margin for synopsis lines and entry labels.
    pub indent: usize,
}

impl Default for RenderOptions {
    fn default() -> Self {
        RenderOptions {
            width: DEFAULT_WIDTH,
            pretty: false,
            indent: 4,
        }
    }
}

/// The width every plain-text render falls back to: the conventional
/// terminal width, and the wrap the documentation lints hold prose
/// to.
pub const DEFAULT_WIDTH: usize = 80;

/// Widest label that still shares its line with the help column; a
/// longer label moves its help to the next line at the description
/// column (the hanging-indent form). The cap keeps a section's
/// description column from chasing its longest flag off the page.
const LABEL_COLUMN_CAP: usize = 24;

/// Minimum spaces between the label column and the help column.
const COLUMN_GAP: usize = 2;

/// ANSI SGR codes the pretty variant uses - the same subset the
/// lrctl pretty view paints status output with (`ansi::BOLD` for
/// headings, `ansi::GREY` for row labels).
mod ansi {
    pub const RESET: &str = "\x1b[0m";
    pub const BOLD: &str = "\x1b[1m";
    pub const GREY: &str = "\x1b[90m";
}

/// Wrap `text` in `prefix` + RESET when `pretty`, else pass it
/// through. Padding is computed from the plain form everywhere, so
/// the wrapped shape is identical with and without colour.
fn paint(pretty: bool, prefix: &str, text: &str) -> String {
    if pretty {
        format!("{prefix}{text}{}", ansi::RESET)
    } else {
        text.to_string()
    }
}

/// Terminal columns `text` occupies: characters, not bytes - the
/// descriptions carry em dashes and `str::len` would count each as
/// three.
fn columns(text: &str) -> usize {
    text.chars().count()
}

/// One wrapped line: the column it starts at and its text.
struct Line {
    col: usize,
    text: String,
}

/// Word-wrap `text`: the first line starts at column `first`,
/// continuations at `cont`, no line extends past `width`, and a word
/// longer than the remaining span sits alone and overflows. Runs of
/// spaces collapse; the declarations' help text is prose.
fn wrap(text: &str, width: usize, first: usize, cont: usize) -> Vec<Line> {
    let mut lines: Vec<Line> = Vec::new();
    let mut cur = String::new();
    let mut cur_col = first;
    for word in text.split(' ').filter(|w| !w.is_empty()) {
        if cur.is_empty() {
            cur.push_str(word);
        } else if cur_col + columns(&cur) + 1 + columns(word) <= width {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(Line {
                col: cur_col,
                text: std::mem::take(&mut cur),
            });
            cur_col = cont;
            cur.push_str(word);
        }
    }
    if !cur.is_empty() {
        lines.push(Line {
            col: cur_col,
            text: cur,
        });
    }
    lines
}

impl UsageDoc {
    /// Render the document. Blocks (title, usage, each lead
    /// paragraph, each section, each trailer paragraph) separate
    /// with one blank line; there is no trailing blank line, so the
    /// caller's `println!` or `writeln!` ends the text.
    pub fn render(&self, opts: &RenderOptions) -> String {
        let mut blocks: Vec<String> = Vec::new();
        if self.title.len() > 1 || self.title.first().is_some_and(|t| !t.is_empty()) {
            blocks.push(paint(opts.pretty, ansi::BOLD, &self.title.join(" ")));
        }
        if !self.synopsis.is_empty() {
            let mut block = String::from("USAGE:\n");
            for form in &self.synopsis {
                // Continuations indent past the first line so a long
                // form reads as one invocation.
                for line in wrap(form, opts.width, opts.indent, opts.indent + 4) {
                    push_padded(&mut block, &line);
                    block.push('\n');
                }
            }
            block.pop();
            blocks.push(block);
        }
        for para in &self.lead {
            blocks.push(wrap_paragraph(para, opts.width));
        }
        blocks.extend(self.sections.iter().map(|s| render_section(s, opts)));
        for para in &self.trailer {
            blocks.push(wrap_paragraph(para, opts.width));
        }
        blocks.join("\n\n")
    }

    /// Render with the options a destination stream picks for itself
    /// (see [`Stream::render_options`]).
    pub fn render_for(&self, stream: Stream) -> String {
        self.render(&stream.render_options())
    }
}

/// A prose paragraph wrapped flat at `width`, no indent - the lead and
/// trailer form.
fn wrap_paragraph(text: &str, width: usize) -> String {
    let mut block = String::new();
    for line in wrap(text, width, 0, 0) {
        push_padded(&mut block, &line);
        block.push('\n');
    }
    block.pop();
    block
}

/// Push `line` into `out` padded to its start column.
fn push_padded(out: &mut String, line: &Line) {
    out.push_str(&" ".repeat(line.col));
    out.push_str(&line.text);
}

/// Render one section: heading, then the entry table with the
/// description column computed from the section's own labels - every
/// label shorter than the widest label that fits the cap shares its
/// line with its help; a longer one hangs its help to the next line.
fn render_section(section: &Section, opts: &RenderOptions) -> String {
    let mut block = paint(opts.pretty, ansi::BOLD, &format!("{}:", section.heading));
    block.push('\n');
    let label_w = section
        .entries
        .iter()
        .map(|e| columns(&e.label))
        .max()
        .unwrap_or(0)
        .min(LABEL_COLUMN_CAP);
    let desc_col = opts.indent + label_w + COLUMN_GAP;
    for entry in &section.entries {
        let label_field = paint(opts.pretty, ansi::GREY, &entry.label);
        let help_lines = wrap(&entry.help, opts.width, desc_col, desc_col);
        block.push_str(&" ".repeat(opts.indent));
        block.push_str(&label_field);
        let same_line = columns(&entry.label) <= label_w
            && help_lines.first().is_some_and(|l| !l.text.is_empty());
        if same_line {
            block.push_str(&" ".repeat(desc_col - opts.indent - columns(&entry.label)));
            // The first help line continues the label's line; the
            // renderer sits at `desc_col` after the padding.
            block.push_str(&help_lines[0].text);
            block.push('\n');
            for line in &help_lines[1..] {
                push_padded(&mut block, line);
                block.push('\n');
            }
        } else {
            block.push('\n');
            for line in &help_lines {
                push_padded(&mut block, line);
                block.push('\n');
            }
        }
    }
    block.pop();
    block
}

impl UsageLine {
    /// Start a line for `program` (`usage: program`).
    pub fn new(program: &str) -> Self {
        UsageLine {
            error: false,
            parts: vec![program.to_string()],
        }
    }

    /// Append one argument part.
    pub fn arg(mut self, part: impl AsRef<str>) -> Self {
        self.parts.push(part.as_ref().to_string());
        self
    }

    /// Prefix the line with `error:` - the runtime API's refusal
    /// shape, `error: usage: show session <name | handle>`.
    ///
    /// Only the `lr-daemon` bin renders this form (the runtime API's
    /// replies are single lines, so the refusal carries its usage
    /// hint inline); the `lr` and `lrctl` bins print the reason and
    /// the usage line separately. The allow covers exactly that
    /// split - a bin that never renders refusals sees the method as
    /// dead.
    #[allow(dead_code)]
    pub fn error(mut self) -> Self {
        self.error = true;
        self
    }

    /// The rendered line. Pretty paints the program name in bold.
    pub fn render(&self, pretty: bool) -> String {
        let mut parts = self.parts.iter();
        let mut out = String::from(if self.error {
            "error: usage: "
        } else {
            "usage: "
        });
        if let Some(program) = parts.next() {
            out.push_str(&paint(pretty, ansi::BOLD, program));
        }
        for part in parts {
            out.push(' ');
            out.push_str(part);
        }
        out
    }

    /// Render with the pretty answer a destination stream picks for
    /// itself (see [`Stream::render_options`]).
    pub fn render_for(&self, stream: Stream) -> String {
        self.render(stream.render_options().pretty)
    }
}

impl fmt::Display for UsageLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render(false))
    }
}

// ---------------------------------------------------------------------------
// Terminal detection
// ---------------------------------------------------------------------------

/// The destination a usage surface renders for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// Standard output - the `--help` paths.
    Stdout,
    /// Standard error - the usage-error paths.
    Stderr,
}

impl Stream {
    /// Render options for this stream: the terminal's own width when
    /// the stream is a terminal (the conventional 80 otherwise - the
    /// width the wire surfaces wrap to), and the pretty variant only
    /// when the terminal also advertises colour support.
    pub fn render_options(self) -> RenderOptions {
        let is_tty = self.is_terminal();
        let mut opts = RenderOptions::default();
        if is_tty {
            if let Some(width) = self.window_width() {
                // A floor keeps a pathological report (a detached
                // pane, a 1-column stub) from zeroing the layout.
                opts.width = width.max(40);
            }
        }
        opts.pretty = supports_color(is_tty);
        opts
    }

    fn is_terminal(self) -> bool {
        use std::io::IsTerminal;
        match self {
            Stream::Stdout => std::io::stdout().is_terminal(),
            Stream::Stderr => std::io::stderr().is_terminal(),
        }
    }

    fn window_width(self) -> Option<usize> {
        match self {
            Stream::Stdout => terminal_width(1),
            Stream::Stderr => terminal_width(2),
        }
    }
}

/// Whether a stream that is (or is not) a terminal should carry the
/// pretty variant, from the environment's own answers.
fn supports_color(is_tty: bool) -> bool {
    color_from(
        is_tty,
        std::env::var_os("TERM").as_deref(),
        std::env::var_os("NO_COLOR").as_deref(),
    )
}

/// The decision behind [`supports_color`] as a pure function of the
/// environment's answers, so tests pin it without touching the
/// process environment. `TERM` unset or `dumb` means no colour is
/// expected of the terminal; `NO_COLOR` set to a non-empty value opts
/// out per <https://no-color.org>. Windows consoles do not carry
/// `TERM`, so the check is Unix-only.
fn color_from(
    is_tty: bool,
    term: Option<&std::ffi::OsStr>,
    no_color: Option<&std::ffi::OsStr>,
) -> bool {
    if !is_tty {
        return false;
    }
    if no_color.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if cfg!(unix) {
        term.is_some_and(|t| t != std::ffi::OsStr::new("dumb"))
    } else {
        true
    }
}

/// The width of the terminal open on `fd` (1 = stdout, 2 = stderr),
/// when the ioctl answers. The declaration is the no-libc FFI
/// pattern the other OS surfaces in this workspace use
/// (`crates/lr-osroute/src/gtsm.rs`); the request constant is per-OS
/// because its value is not standardised.
#[cfg(unix)]
fn terminal_width(fd: i32) -> Option<usize> {
    #[cfg(target_os = "linux")]
    const TIOCGWINSZ: usize = 0x5413;
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    const TIOCGWINSZ: usize = 0x4008_7468;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    const TIOCGWINSZ: usize = 0;

    #[repr(C)]
    #[derive(Default)]
    struct Winsize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }

    extern "C" {
        fn ioctl(fd: i32, request: usize, ...) -> i32;
    }

    // SAFETY: `ioctl` with TIOCGWINSZ writes a `Winsize` and reads
    // nothing but plain values; an error leaves the struct untouched,
    // which the caller reads as unknown rather than zero.
    let mut ws = Winsize::default();
    let rc = unsafe { ioctl(fd, TIOCGWINSZ, &mut ws as *mut Winsize) };
    if rc == 0 && ws.ws_col > 0 {
        Some(ws.ws_col as usize)
    } else {
        None
    }
}

/// Windows: the console screen buffer width of the standard handle
/// for `fd` (1 = stdout, 2 = stderr).
#[cfg(windows)]
fn terminal_width(fd: i32) -> Option<usize> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        GetConsoleScreenBufferInfo, GetStdHandle, CONSOLE_SCREEN_BUFFER_INFO, STD_ERROR_HANDLE,
        STD_OUTPUT_HANDLE,
    };

    let handle_id = match fd {
        1 => STD_OUTPUT_HANDLE,
        _ => STD_ERROR_HANDLE,
    };
    // SAFETY: both calls take plain values; the info struct is an
    // out-parameter of the documented shape.
    unsafe {
        let handle = GetStdHandle(handle_id);
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return None;
        }
        let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
        if GetConsoleScreenBufferInfo(handle, &mut info) == 0 {
            return None;
        }
        let width = (info.srWindow.Right - info.srWindow.Left + 1).max(0) as usize;
        if width > 0 {
            Some(width)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> UsageDoc {
        usage_doc! {
            title: ["prog", "1.2.3", "- test banner"],
            synopsis: ["prog <command> [args]"],
            lead: ["A lead paragraph that is long enough to wrap at least once when the width is small."],
            section "COMMANDS" {
                "version" => "Print the version",
                "decode <kind> <hex>" => "Decode a wire message",
            }
            section "SUBCOMMANDS" {
                "very-long-label-here" => "A label under the cap",
                "run <file>" => "Run it",
            }
            trailer: ["A trailer paragraph."],
        }
    }

    #[test]
    fn title_joins_segments_with_single_spaces() {
        let rendered = doc().render(&RenderOptions::default());
        assert!(rendered.starts_with("prog 1.2.3 - test banner\n"));
    }

    #[test]
    fn synopsis_gets_the_usage_heading() {
        let rendered = doc().render(&RenderOptions::default());
        assert!(rendered.contains("USAGE:\n    prog <command> [args]\n"));
    }

    #[test]
    fn a_long_synopsis_form_wraps_and_continues_indented() {
        let d = usage_doc! {
            synopsis: ["prog --alpha a --beta b --gamma c --delta d --epsilon e"],
        };
        let rendered = d.render(&RenderOptions {
            width: 40,
            ..Default::default()
        });
        assert!(
            rendered.contains("\n    prog --alpha a --beta b --gamma c\n"),
            "{rendered}"
        );
        assert!(
            rendered.contains("\n        --delta d --epsilon e"),
            "{rendered}"
        );
    }

    #[test]
    fn entries_align_one_description_column_per_section() {
        let rendered = doc().render(&RenderOptions::default());
        // COMMANDS: labels 7 and 18 wide; the column sits at
        // 4 + 18 + 2 = 24.
        assert!(rendered.contains("    version              Print the version\n"));
        assert!(rendered.contains("    decode <kind> <hex>  Decode a wire message\n"));
        // SUBCOMMANDS: the column sits at 4 + 20 + 2 = 26.
        assert!(rendered.contains("    very-long-label-here  A label under the cap\n"));
        assert!(rendered.contains("    run <file>            Run it\n"));
    }

    #[test]
    fn a_label_past_the_cap_hangs_its_help() {
        let d = usage_doc! {
            section "OPTS" {
                "--a-very-long-option-name ARG" => "Its help goes below.",
            }
        };
        let rendered = d.render(&RenderOptions::default());
        assert!(
            rendered.contains("    --a-very-long-option-name ARG\n"),
            "{rendered}"
        );
        // The description column stays at 4 + 24 + 2 = 30.
        assert!(rendered.contains("\n                              Its help goes below."));
    }

    #[test]
    fn help_wraps_at_the_width_and_continues_at_the_description_column() {
        let d = usage_doc! {
            section "OPTS" {
                "run" => "one two three four five six seven eight nine ten eleven twelve",
            }
        };
        // Column at 4 + 3 + 2 = 9; width 40 leaves 31 columns of help.
        let rendered = d.render(&RenderOptions {
            width: 40,
            ..Default::default()
        });
        for line in rendered.lines() {
            assert!(columns(line) <= 40, "line over the width: {line:?}");
        }
        assert!(
            rendered.contains("    run  one two three four five six\n"),
            "the first help line continues the label's line: {rendered}"
        );
        assert!(
            rendered.contains("\n         seven eight nine ten eleven\n"),
            "continuations indent to the description column: {rendered}"
        );
        assert!(
            rendered.ends_with("\n         twelve"),
            "a word that no longer fits starts the next line: {rendered}"
        );
    }

    #[test]
    fn a_word_longer_than_the_span_overflows_instead_of_splitting() {
        let d = usage_doc! {
            lead: ["short one-two-three-four-five-six-seven-eight-nine-ten-eleven"],
        };
        let rendered = d.render(&RenderOptions {
            width: 30,
            ..Default::default()
        });
        assert!(
            rendered.contains("one-two-three-four-five-six-seven-eight-nine-ten-eleven"),
            "the long word stays whole: {rendered}"
        );
    }

    #[test]
    fn lead_and_trailer_wrap_flat_at_the_width() {
        let rendered = doc().render(&RenderOptions {
            width: 50,
            ..Default::default()
        });
        for line in rendered.lines() {
            assert!(columns(line) <= 50, "over width: {line:?}");
        }
        assert!(rendered.ends_with("A trailer paragraph."));
    }

    #[test]
    fn plain_render_carries_no_escape_bytes() {
        let rendered = doc().render(&RenderOptions::default());
        assert!(!rendered.contains('\x1b'), "ESC in plain render");
    }

    #[test]
    fn pretty_render_emphasises_and_keeps_the_plain_shape() {
        let plain = doc().render(&RenderOptions::default());
        let pretty = doc().render(&RenderOptions {
            pretty: true,
            ..Default::default()
        });
        assert!(pretty.contains("\x1b[1mprog 1.2.3"));
        assert!(pretty.contains("\x1b[1mCOMMANDS:"));
        assert!(pretty.contains("\x1b[90mversion"));
        // Stripping the SGR codes yields the plain render: colour
        // never moves a column.
        let stripped = pretty
            .replace("\x1b[1m", "")
            .replace("\x1b[90m", "")
            .replace(ansi::RESET, "");
        assert_eq!(stripped, plain);
    }

    #[test]
    fn sections_separate_with_one_blank_line() {
        let rendered = doc().render(&RenderOptions::default());
        assert!(rendered.contains("Decode a wire message\n\nSUBCOMMANDS:"));
    }

    #[test]
    fn a_doc_of_only_sections_renders_the_heading_as_declared() {
        // The runtime API help reply: a bare command table whose
        // heading is lower-case on the wire.
        let d = usage_doc! {
            section "commands" {
                "status" => "daemon summary",
                "quit" => "close this connection",
            }
        };
        let rendered = d.render(&RenderOptions {
            indent: 2,
            ..Default::default()
        });
        assert_eq!(
            rendered,
            "commands:\n  status  daemon summary\n  quit    close this connection"
        );
    }

    #[test]
    fn an_empty_section_renders_its_heading() {
        let d = usage_doc! {
            section "EMPTY" {}
        };
        assert_eq!(d.render(&RenderOptions::default()), "EMPTY:");
    }

    #[test]
    fn an_entry_with_no_help_occupies_one_line() {
        let d = usage_doc! {
            section "OPTS" {
                "bare" => "",
            }
        };
        assert_eq!(d.render(&RenderOptions::default()), "OPTS:\n    bare");
    }

    #[test]
    fn usage_line_joins_parts_behind_the_usage_prefix() {
        let line = usage_line!("lr", "mrt", "diff", "<a.mrt>", "<b.mrt>");
        assert_eq!(line.render(false), "usage: lr mrt diff <a.mrt> <b.mrt>");
        assert_eq!(line.to_string(), "usage: lr mrt diff <a.mrt> <b.mrt>");
    }

    #[test]
    fn usage_line_takes_runtime_parts() {
        let sub = "rib";
        let line = usage_line!("lr", "mrt", sub, "<file.mrt>");
        assert_eq!(line.render(false), "usage: lr mrt rib <file.mrt>");
    }

    #[test]
    fn usage_line_error_prefix_and_pretty() {
        let line = usage_line!("show", "session", "<name | handle>").error();
        assert_eq!(
            line.render(false),
            "error: usage: show session <name | handle>"
        );
        let pretty = line.render(true);
        assert!(pretty.starts_with("error: usage: \x1b[1mshow"));
        assert!(pretty.ends_with("session <name | handle>"));
    }

    #[test]
    fn color_support_follows_the_tty_term_and_no_color_answers() {
        use std::ffi::OsStr;
        let support = |tty: bool, term: Option<&str>, no_color: Option<&str>| {
            color_from(tty, term.map(OsStr::new), no_color.map(OsStr::new))
        };
        assert!(!support(false, Some("xterm-256color"), None));
        assert!(support(true, Some("xterm-256color"), None));
        assert!(support(true, Some("xterm"), Some("")));
        assert!(!support(true, Some("xterm-256color"), Some("1")));
        // The TERM consultation is Unix-only (a Windows console does
        // not carry TERM), so the unset/dumb answers are asserted on
        // Unix where the check runs.
        #[cfg(unix)]
        {
            assert!(!support(true, Some("dumb"), None));
            assert!(!support(true, None, None));
        }
        #[cfg(not(unix))]
        {
            assert!(support(true, Some("dumb"), None));
            assert!(support(true, None, None));
        }
    }

    #[test]
    fn width_counts_columns_not_bytes() {
        // The em dash is three bytes and one column.
        assert_eq!(columns("a - b"), 5);
        let d = usage_doc! {
            section "OPTS" {
                "flag" => "a a-b",
            }
        };
        // The description column sits at 10; width 15 admits the
        // 5-column "a a-b" (10 + 5 = 15) but a byte counter, seeing
        // 7 bytes, would break the line after "a".
        let rendered = d.render(&RenderOptions {
            width: 15,
            ..Default::default()
        });
        assert!(rendered.ends_with("    flag  a a-b"), "{rendered}");
    }
}
