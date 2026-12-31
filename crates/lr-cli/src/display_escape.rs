//! Display escaping for the daemon's line-oriented reply surface.
//!
//! The runtime API's replies are line-oriented text: one record per
//! line, fields separated by spaces. Values the daemon did not spell
//! itself - a configured peer name, a peer-advertised hostname or
//! software version, a filesystem path - can carry characters that
//! break that shape. A newline forges a whole reply line (one
//! starting with `error:` flips `lrctl`'s exit code), a tab splits a
//! field, an ESC opens a terminal escape sequence, and a non-ASCII
//! glyph renders differently on every terminal.
//!
//! [`escape_display`] renders every such character as a `\u{...}`
//! escape before the daemon writes a value into a reply, so the wire
//! stays printable ASCII whatever the source carried. The backslash
//! is escaped as `\\` so the spellings are unambiguous: a value that
//! literally contains the text `\u{41}` arrives as `\\u{41}`, and no
//! reader can mistake it for the escaped character U+0041.
//!
//! [`unescape_display`] is the inverse. `lrctl` runs it on the
//! values it parses out of a reply before re-encoding them as JSON,
//! so a JSON consumer receives the raw string and the JSON encoder
//! applies its own escaping. Both functions return a borrowed
//! [`Cow`] when the input needs no work - the hot paths (route
//! dumps) never allocate.
//!
//! The pretty view keeps the escape spellings visible and highlights
//! them in colour mode (see `lrctl_pretty::paint_value_escapes`), so
//! an operator sees exactly where a source carried something unusual
//! instead of a glyph or a broken line.

use std::borrow::Cow;
use std::fmt::Write as _;

/// True when `c` passes through [`escape_display`] unchanged: the
/// printable ASCII range. Everything else - the C0 controls, DEL,
/// the C1 controls, and every non-ASCII character - is escaped.
fn printable_ascii(c: char) -> bool {
    c.is_ascii_graphic() || c == ' '
}

/// Escape `s` for a reply line: printable ASCII passes through, the
/// backslash doubles, and every other character renders as `\u{...}`
/// (lowercase hex, no padding - the spelling Rust's own
/// `char::escape_debug` uses).
pub fn escape_display(s: &str) -> Cow<'_, str> {
    if !s.chars().any(|c| c == '\\' || !printable_ascii(c)) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            c if printable_ascii(c) => out.push(c),
            c => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
        }
    }
    Cow::Owned(out)
}

/// Decode the escape spellings [`escape_display`] produces (`\\` and
/// `\u{...}`) back to the raw string. Anything that is not a well-formed
/// spelling passes through unchanged, so a value from a daemon that
/// did not escape a site (or a future spelling this build does not
/// know) is never corrupted - only the exact spellings this module
/// emits are decoded.
pub fn unescape_display(s: &str) -> Cow<'_, str> {
    if !s.contains('\\') {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('\\') {
        out.push_str(&rest[..pos]);
        rest = &rest[pos + 1..]; // past the backslash
        let mut it = rest.chars();
        match it.next() {
            Some('\\') => {
                out.push('\\');
                rest = it.as_str();
            }
            Some('u') => match parse_u_escape(it.as_str()) {
                Some((c, consumed)) => {
                    out.push(c);
                    rest = &rest[1 + consumed..]; // past `u` + the brace group
                }
                None => {
                    out.push('\\');
                }
            },
            _ => {
                // A lone backslash (or one before an unknown escape
                // letter): keep it and continue after it.
                out.push('\\');
            }
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

/// Parse the `{...}` body of a `\u` escape: `{`, one to six hex digits,
/// `}`. Returns the decoded character and the number of bytes
/// consumed (the brace group, without the leading `u`).
fn parse_u_escape(s: &str) -> Option<(char, usize)> {
    let s = s.strip_prefix('{')?;
    let end = s.find('}')?;
    let hex = &s[..end];
    if hex.is_empty() || hex.len() > 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let n = u32::from_str_radix(hex, 16).ok()?;
    let c = char::from_u32(n)?;
    Some((c, 1 + end + 1))
}

/// The byte range of the next `\u{...}` spelling in `s` at or after
/// `from`. The `\\` backslash spelling is not reported: a backslash is
/// a printable character and needs no emphasis. The scan walks the
/// spellings left to right (it does not jump at every `\u`
/// substring), so the escaped-literal form `\\u{41}` - a literal
/// backslash before the text `u{41}` - is not misread as the
/// character U+0041. Used by the pretty view to highlight the
/// spellings; the scan is cheap because it only runs on values that
/// contain a backslash at all.
pub fn next_escape_span(s: &str, from: usize) -> Option<std::ops::Range<usize>> {
    let mut at = from;
    while at < s.len() {
        let start = at + s[at..].find('\\')?;
        if s[start + 1..].starts_with('\\') {
            // The backslash spelling: both bytes decode to one
            // literal backslash, and the text after them is literal.
            at = start + 2;
            continue;
        }
        if s[start + 1..].starts_with('u') {
            if let Some((_, consumed)) = parse_u_escape(&s[start + 2..]) {
                return Some(start..start + 2 + consumed);
            }
        }
        // A lone backslash or a malformed spelling: nothing to
        // highlight here; keep scanning after the backslash.
        at = start + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Printable ASCII needs no work: the input is borrowed back
    /// unchanged.
    #[test]
    fn printable_ascii_is_borrowed_verbatim() {
        let s = "edge-1 (up) 203.0.113.0/24";
        assert!(matches!(escape_display(s), Cow::Borrowed(_)));
        assert_eq!(escape_display(s), s);
    }

    /// Every non-printable and non-ASCII character becomes a
    /// `\u{...}` spelling; the common controls use their hex form.
    #[test]
    fn controls_and_non_ascii_become_spellings() {
        assert_eq!(escape_display("a\nb"), "a\\u{a}b");
        assert_eq!(escape_display("a\tb"), "a\\u{9}b");
        assert_eq!(escape_display("a\rb"), "a\\u{d}b");
        assert_eq!(escape_display("\x1b[31m"), "\\u{1b}[31m");
        assert_eq!(escape_display("a\x7fb"), "a\\u{7f}b");
        // C1 control (U+0085, NEL).
        assert_eq!(escape_display("a\u{85}b"), "a\\u{85}b");
        // Non-ASCII: a Latin-1 letter, a CJK char, an emoji.
        assert_eq!(escape_display("\u{e9}"), "\\u{e9}");
        assert_eq!(escape_display("\u{8fb9}\u{7f18}"), "\\u{8fb9}\\u{7f18}");
        assert_eq!(escape_display("\u{1f980}"), "\\u{1f980}");
        // Unicode format characters (zero-width space, a bidi mark).
        assert_eq!(escape_display("a\u{200b}b"), "a\\u{200b}b");
        assert_eq!(escape_display("a\u{202e}b"), "a\\u{202e}b");
    }

    /// The backslash doubles so a literal `\u{41}` in the source
    /// cannot be read back as the escaped character U+0041.
    #[test]
    fn backslash_doubles_and_stays_unambiguous() {
        assert_eq!(escape_display("a\\b"), "a\\\\b");
        assert_eq!(escape_display("\\u{41}"), "\\\\u{41}");
        assert_eq!(unescape_display("a\\\\b"), "a\\b");
        assert_eq!(unescape_display("\\\\u{41}"), "\\u{41}");
    }

    /// `unescape_display` inverts `escape_display` for every input.
    #[test]
    fn unescape_inverts_escape() {
        let cases = [
            "",
            "plain",
            "a\nb\tc\rd",
            "\x00\x01\x1b\x7f",
            "h\u{e9}llo \u{8fb9}\u{7f18} \u{1f980}",
            "back\\slash",
            "literal \\u{41} spelling",
            "mixed \u{202e}rtl\n\\",
        ];
        for case in cases {
            let escaped = escape_display(case);
            assert_eq!(
                unescape_display(&escaped),
                case,
                "round-trip failed for {case:?} (escaped: {escaped:?})"
            );
        }
    }

    /// A `\u{...}` with an out-of-range value, an empty body, or a
    /// missing brace is not a spelling: it passes through unchanged
    /// instead of corrupting the value.
    #[test]
    fn malformed_spellings_pass_through() {
        assert_eq!(unescape_display("a\\u{}b"), "a\\u{}b");
        assert_eq!(unescape_display("a\\u{110000}b"), "a\\u{110000}b");
        assert_eq!(unescape_display("a\\u{d800}b"), "a\\u{d800}b");
        assert_eq!(unescape_display("a\\u{4zb"), "a\\u{4zb");
        assert_eq!(unescape_display("a\\u"), "a\\u");
        // Uppercase hex decodes - `from_str_radix` and
        // `is_ascii_hexdigit` accept both cases.
        assert_eq!(unescape_display("a\\u{1B}b"), "a\u{1b}b");
    }

    /// `next_escape_span` finds the spellings the pretty view
    /// highlights and skips the `\\` backslash spelling.
    #[test]
    fn next_escape_span_finds_spellings() {
        let s = "a\\u{1b}b\\\\c\\u{e9}";
        let first = next_escape_span(s, 0).expect("first spelling");
        assert_eq!(&s[first.clone()], "\\u{1b}");
        let second = next_escape_span(s, first.end).expect("second spelling");
        assert_eq!(&s[second.clone()], "\\u{e9}");
        assert!(next_escape_span(s, second.end).is_none());
        // The `\\u{41}` form - an escaped literal backslash before
        // `u{41}` - reports nothing: the backslash spelling is not a
        // highlight, and what follows it is literal text.
        let lit = "a\\\\u{41}b";
        assert!(next_escape_span(lit, 0).is_none());
    }

    /// An escape-free string is borrowed back by `unescape_display`
    /// (the JSON parse path stays allocation-free for clean values).
    #[test]
    fn unescape_borrows_clean_input() {
        assert!(matches!(
            unescape_display("203.0.113.0/24"),
            Cow::Borrowed(_)
        ));
        // A backslash-free value with non-ASCII is still borrowed:
        // nothing to decode.
        assert!(matches!(
            unescape_display("\u{8fb9}\u{7f18}"),
            Cow::Borrowed(_)
        ));
    }
}
