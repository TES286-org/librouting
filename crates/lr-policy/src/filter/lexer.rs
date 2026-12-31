//! Hand-rolled lexer for the filter DSL.
//!
//! No regex dependency. The lexer is `&[u8]`-based and produces a
//! flat `Vec<Token>` for the parser; the parser handles Pratt
//! precedence. Whitespace and `#` line comments are dropped at lex
//! time. String literals support `\\`, `\"`, `\n`, `\t` escapes
//! (BIRD's filter DSL strings use the same conventions as C).

use core::fmt;
use core::str::FromStr;

use lr_core::addr::{IpAddr, Prefix};

use super::span::Span;

/// A lexed token: kind + source position (byte span, plus the
/// 1-indexed line and column of its first byte for diagnostics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    /// Byte span of the token in the source (`[start, end)`). The
    /// span of the `Eof` token is the point at the end of input.
    pub span: Span,
    /// 1-indexed line of the token's first byte.
    pub line: u32,
    /// 1-indexed (byte) column of the token's first byte.
    pub col: u32,
}

/// Token kinds. `Int`, `Str`, `Ip`, `Prefix` carry the parsed
/// literal; punctuation and keywords are bare variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    // --- Literals ---
    Int(i64),
    Str(String),
    Ip(IpAddr),
    Prefix(Prefix),
    Ident(String),

    // --- Punctuation ---
    LParen,     // (
    RParen,     // )
    LBrace,     // {
    RBrace,     // }
    LBracket,   // [
    RBracket,   // ]
    Comma,      // ,
    Semicolon,  // ;
    Colon,      // :
    Dot,        // .
    Plus,       // +
    Minus,      // -
    Star,       // *
    Slash,      // /
    Percent,    // %
    Bang,       // !
    Tilde,      // ~
    Amp,        // &
    Pipe,       // |
    Caret,      // ^
    Lt,         // <
    Gt,         // >
    Eq,         // =
    Underscore, // _ (BIRD AS-path wildcard)

    // Multi-char
    EqEq,      // ==
    NotEq,     // !=
    LtEq,      // <=
    GtEq,      // >=
    AndAnd,    // &&
    OrOr,      // ||
    Shl,       // <<
    Shr,       // >>
    PlusEq,    // +=
    Arrow,     // =>
    BangTilde, // !~ (BIRD/RFC-style non-match operator)

    // --- Keywords ---
    If,
    Then,
    Else,
    Let,
    Var,
    Accept,
    Reject,
    With,
    Case,
    Default,
    True,
    False,
    Net,
    Proto,
    Source,
    Bgp,
    Roa,
    Ospf,
    /// `babel` - opens the `babel.{metric,seqno,router_id}` dotted
    /// field surface (RFC 8966 - the Babel per-route attributes
    /// BIRD's filter language exposes under the `babel_*` prefix).
    /// The BIRD translator renames `babel_metric` to `babel.metric`,
    /// `babel_seqno` to `babel.seqno`, and `babel_router_id` to
    /// `babel.router_id` so the canonical BIRD idioms translate
    /// faithfully. The lexer emits a dedicated keyword token so
    /// `babel` cannot be shadowed by an operator-named variable.
    Babel,

    Eof,
}

/// Lexer error: always fatal - the parser does not try to recover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LexerError {
    /// Byte span of the offending lexeme (point spans for
    /// end-of-input errors).
    pub span: Span,
    /// 1-indexed line of the error position.
    pub line: u32,
    /// 1-indexed byte column of the error position.
    pub col: u32,
    pub kind: LexerErrorKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LexerErrorKind {
    UnterminatedString,
    UnknownEscape(char),
    InvalidNumber(String),
    UnexpectedChar(char),
}

impl fmt::Display for LexerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "lexer error at line {} col {}: {}",
            self.line, self.col, self.kind
        )
    }
}

impl fmt::Display for LexerErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LexerErrorKind::UnterminatedString => write!(f, "unterminated string literal"),
            LexerErrorKind::UnknownEscape(c) => write!(f, "unknown escape \\{c}"),
            LexerErrorKind::InvalidNumber(s) => write!(f, "invalid number '{s}'"),
            LexerErrorKind::UnexpectedChar(c) => write!(f, "unexpected character '{c}'"),
        }
    }
}

/// The lexer: a `&[u8]` cursor.
pub struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
    line: u32,
    col: u32,
}

impl<'a> Lexer<'a> {
    pub fn new(src: &'a str) -> Self {
        Self {
            src: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    /// Lex the entire source into a flat token list. The final token
    /// is always `TokenKind::Eof` so the parser can loop without an
    /// off-by-one.
    pub fn tokenize(mut self) -> Result<Vec<Token>, LexerError> {
        let mut out = Vec::new();
        loop {
            let tok = self.next_token()?;
            let is_eof = tok.kind == TokenKind::Eof;
            out.push(tok);
            if is_eof {
                break;
            }
        }
        Ok(out)
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    /// Byte span from `start` to the current cursor.
    fn span_since(&self, start: usize) -> Span {
        Span::new(start, self.pos)
    }

    fn advance(&mut self) -> Option<u8> {
        let b = self.src.get(self.pos).copied()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn skip_whitespace_and_comments(&mut self) {
        loop {
            match self.peek() {
                Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') => {
                    self.advance();
                }
                Some(b'#') => {
                    // Line comment - skip to end of line.
                    while let Some(b) = self.peek() {
                        if b == b'\n' {
                            break;
                        }
                        self.advance();
                    }
                }
                _ => break,
            }
        }
    }

    fn next_token(&mut self) -> Result<Token, LexerError> {
        self.skip_whitespace_and_comments();
        let start = self.pos;
        let line = self.line;
        let col = self.col;
        let Some(b) = self.peek() else {
            return Ok(self.token(TokenKind::Eof, self.span_since(start), line, col));
        };

        // Identifiers / keywords (start with letter or underscore),
        // plus the structured-literal peek: an IPv6 literal whose
        // first hextet starts with a letter (a-f) - `fd00:1234:56ab::/48`,
        // `dead::/64` - is recognized by the whole-run parse before the
        // identifier path runs, so the address is one token and not an
        // `Ident` + `Colon` + ... split. A run that does not parse leaves
        // the cursor untouched and falls through to `lex_ident` as
        // before.
        if b == b'_' || b.is_ascii_alphabetic() {
            if let Some(tok) = self.try_lex_structured_literal(start, line, col)? {
                return Ok(tok);
            }
            return self.lex_ident(start, line, col);
        }

        // Numbers - integers, possibly followed by an address / prefix
        // (e.g. `10.0.0.0` or `2001:db8::/32`). The lexer is greedy
        // here: it collects the whole run of digits / dots / colons /
        // hex digits / `/` so the parser gets one token; the value
        // decides whether it's an Int, Ip, Prefix, or Asn literal.
        if b.is_ascii_digit() {
            return self.lex_numeric_or_address(start, line, col);
        }

        // `::`-prefixed IPv6 literals (RFC 4291 section 2.2): `::`, `::1`,
        // `::ffff:192.0.2.1`. A leading `:` cannot be a community
        // pattern (those always start with an `Int` or `*`), and the
        // grammar uses `::` only inside IPv6 text. Peek the run; if
        // it parses as an IPv6 address or prefix, take it as one
        // token. Otherwise fall through to `Colon` punctuation so
        // community-pattern dispatch (`int : int`) keeps working.
        if b == b':' {
            if let Some(tok) = self.try_lex_leading_colon_ipv6(start, line, col)? {
                return Ok(tok);
            }
        }

        // String literals.
        if b == b'"' {
            return self.lex_string(start, line, col);
        }

        // A bare `?` is the `_` synonym the grammar documents (section 1.5):
        // both spell the AS-path wildcard token, and neither carries
        // regex meaning in the DSL.
        if b == b'?' {
            self.advance();
            return Ok(self.token(TokenKind::Underscore, self.span_since(start), line, col));
        }

        // Multi-char operators and single-char punctuation.
        self.lex_punctuation(start, line, col)
    }

    /// Peek a run starting with `:` and try to parse it as an IPv6
    /// address or prefix. Returns `Ok(Some(token))` when the run
    /// parses (the cursor advances past the run), `Ok(None)` when
    /// the run does not parse (the cursor stays at the `:` so
    /// `lex_punctuation` produces a `Colon`).
    ///
    /// The run only starts here when `next_token` saw `:` followed
    /// by another `:` (e.g. `::1`) or by a hex digit (e.g. `:1` is
    /// not standard IPv6 text, so this path only fires for `::`
    /// shapes); the caller has not consumed the `:` yet.
    fn try_lex_leading_colon_ipv6(
        &mut self,
        start: usize,
        line: u32,
        col: u32,
    ) -> Result<Option<Token>, LexerError> {
        // Only `::` is unambiguously an IPv6 prefix - a lone `:`
        // followed by a hex digit is not valid IPv6 text on its own
        // (an IPv6 address must have eight hextets or `::`).
        if self.src.get(self.pos) != Some(&b':') || self.src.get(self.pos + 1) != Some(&b':') {
            return Ok(None);
        }
        // Peek the full run that could be an IPv6 address or prefix
        // (hex digits, `.`, `:`, `/`).
        let mut peek_end = start;
        while let Some(&b) = self.src.get(peek_end) {
            if b.is_ascii_hexdigit() || b == b'.' || b == b':' || b == b'/' {
                peek_end += 1;
            } else {
                break;
            }
        }
        if peek_end == start {
            return Ok(None);
        }
        // SAFETY: the run is ASCII (hex digits and `.`/`:`/`/`), so
        // it is valid UTF-8.
        let raw = std::str::from_utf8(&self.src[start..peek_end]).unwrap_or("");
        if let Ok(prefix) = Prefix::from_str(raw) {
            while self.pos < peek_end {
                self.advance();
            }
            return Ok(Some(self.token(
                TokenKind::Prefix(prefix),
                self.span_since(start),
                line,
                col,
            )));
        }
        if let Ok(ip) = IpAddr::from_str(raw) {
            while self.pos < peek_end {
                self.advance();
            }
            return Ok(Some(self.token(
                TokenKind::Ip(ip),
                self.span_since(start),
                line,
                col,
            )));
        }
        Ok(None)
    }

    fn token(&self, kind: TokenKind, span: Span, line: u32, col: u32) -> Token {
        Token {
            kind,
            span,
            line,
            col,
        }
    }

    fn lex_ident(&mut self, start: usize, line: u32, col: u32) -> Result<Token, LexerError> {
        while let Some(b) = self.peek() {
            if b == b'_' || b.is_ascii_alphanumeric() {
                self.advance();
            } else {
                break;
            }
        }
        let text = std::str::from_utf8(&self.src[start..self.pos]).map_err(|_| LexerError {
            span: self.span_since(start),
            line,
            col,
            kind: LexerErrorKind::UnexpectedChar('\0'),
        })?;
        let kind = match text {
            "if" => TokenKind::If,
            "then" => TokenKind::Then,
            "else" => TokenKind::Else,
            "let" => TokenKind::Let,
            "var" => TokenKind::Var,
            "accept" => TokenKind::Accept,
            "reject" => TokenKind::Reject,
            "with" => TokenKind::With,
            "case" => TokenKind::Case,
            "default" => TokenKind::Default,
            "true" => TokenKind::True,
            "false" => TokenKind::False,
            "net" => TokenKind::Net,
            "proto" => TokenKind::Proto,
            "source" => TokenKind::Source,
            "bgp" => TokenKind::Bgp,
            "roa" => TokenKind::Roa,
            "ospf" => TokenKind::Ospf,
            "babel" => TokenKind::Babel,
            "_" => TokenKind::Underscore,
            other => TokenKind::Ident(other.to_string()),
        };
        Ok(self.token(kind, self.span_since(start), line, col))
    }

    /// Peek the run of characters a numeric / IPv4 / IPv6 / prefix
    /// literal can span starting at `start` (`[0-9a-fA-F.:/]*`). When
    /// the run parses as a single `Prefix` or `IpAddr` token, advance
    /// the cursor past the run and return the token; otherwise return
    /// `Ok(None)` with the cursor unchanged so the caller can fall
    /// back to the community-pair heuristic or the identifier path.
    ///
    /// The structured parses let `2001:1::1`, `2606:4700:4700::1111`,
    /// `1:2:3:4:5:6:7:8`, `0:0:0:0:0:0:0:0` and `fd00:1234:56ab::/48`
    /// lex as one token even though every hextet may be purely
    /// decimal - the fallbacks only fire when the run does NOT parse
    /// as an IPv6 address or prefix. The grammar's `int:int`
    /// community shape and `int:int:int` large-community shape are
    /// still produced as separate `Int` / `Colon` tokens by the
    /// fallbacks, so the parser's set-item dispatch is unchanged.
    fn try_lex_structured_literal(
        &mut self,
        start: usize,
        line: u32,
        col: u32,
    ) -> Result<Option<Token>, LexerError> {
        let mut peek_end = start;
        while let Some(&b) = self.src.get(peek_end) {
            if b.is_ascii_hexdigit() || b == b'.' || b == b':' || b == b'/' {
                peek_end += 1;
            } else {
                break;
            }
        }
        if peek_end == start {
            return Ok(None);
        }
        // SAFETY: the run is ASCII (hex digits and `.`/`:`/`/`), so
        // it is valid UTF-8.
        let raw_peek = std::str::from_utf8(&self.src[start..peek_end]).unwrap_or("");
        if !raw_peek.is_empty() {
            if let Ok(prefix) = Prefix::from_str(raw_peek) {
                while self.pos < peek_end {
                    self.advance();
                }
                return Ok(Some(self.token(
                    TokenKind::Prefix(prefix),
                    self.span_since(start),
                    line,
                    col,
                )));
            }
            if let Ok(ip) = IpAddr::from_str(raw_peek) {
                while self.pos < peek_end {
                    self.advance();
                }
                return Ok(Some(self.token(
                    TokenKind::Ip(ip),
                    self.span_since(start),
                    line,
                    col,
                )));
            }
        }
        Ok(None)
    }

    fn lex_numeric_or_address(
        &mut self,
        start: usize,
        line: u32,
        col: u32,
    ) -> Result<Token, LexerError> {
        // The structured peek runs before the community-pair
        // heuristic; any run that parses as a single IPv6 address,
        // IPv4 address or prefix has already consumed here.
        if let Some(tok) = self.try_lex_structured_literal(start, line, col)? {
            return Ok(tok);
        }

        // Community-pair / large-community fallback. Scan the run with
        // the original `:`-break heuristic so `64512:100` stays two
        // tokens (`Int(64512)`, `Colon`, `Int(100)`) and `64512:*`
        // stays three (`Int(64512)`, `Colon`, `Star`). The structured
        // peek above already consumed any run that parses as a single
        // IPv6 address, IPv4 address or prefix, so this path only
        // reaches input the structured parses rejected.
        //
        // The run stops at the FIRST `:` when no `.` has been seen
        // yet AND the segment after the `:` is purely decimal - that
        // distinguishes a community pair `64512:100` from an IPv6
        // address whose second hextet happens to be decimal (handled
        // by the structured peek above).
        let mut saw_dot = false;
        let mut saw_colon = false;
        while let Some(b) = self.peek() {
            if b.is_ascii_hexdigit() || b == b'/' {
                self.advance();
                continue;
            }
            if b == b'.' {
                saw_dot = true;
                self.advance();
                continue;
            }
            if b == b':' {
                if !saw_dot && !saw_colon {
                    // Peek the segment after the `:`. If it's purely
                    // decimal digits terminated by a non-hex /
                    // non-address char (`,`, `]`, `;`, ...), treat
                    // this as a community pair - stop here.
                    // `64512:*` (D3.4 wildcard pattern) is a pair
                    // too - the value component is the `*`.
                    if self.src.get(self.pos + 1) == Some(&b'*') {
                        break;
                    }
                    let mut p = self.pos + 1;
                    let mut all_decimal = true;
                    let mut any_digit = false;
                    while let Some(nb) = self.src.get(p).copied() {
                        if nb.is_ascii_digit() {
                            any_digit = true;
                            p += 1;
                        } else if nb.is_ascii_hexdigit() && nb.is_ascii_alphabetic() {
                            // a-f -> could be IPv6
                            all_decimal = false;
                            break;
                        } else {
                            break;
                        }
                    }
                    if all_decimal && any_digit {
                        // Community pair - break before `:`.
                        break;
                    }
                }
                saw_colon = true;
                self.advance();
                continue;
            }
            break;
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos]).map_err(|_| LexerError {
            span: self.span_since(start),
            line,
            col,
            kind: LexerErrorKind::UnexpectedChar('\0'),
        })?;

        // Try as prefix (`a.b.c.d/n` or `2001:db8::/n`).
        if let Ok(prefix) = Prefix::from_str(raw) {
            return Ok(self.token(TokenKind::Prefix(prefix), self.span_since(start), line, col));
        }
        // Try as bare IP address (no `/`).
        if let Ok(ip) = IpAddr::from_str(raw) {
            return Ok(self.token(TokenKind::Ip(ip), self.span_since(start), line, col));
        }
        // The DSL accepts bare integers as AS numbers in context;
        // the evaluator coerces to `Asn` when needed.
        if let Ok(n) = raw.parse::<i64>() {
            return Ok(self.token(TokenKind::Int(n), self.span_since(start), line, col));
        }
        Err(LexerError {
            span: self.span_since(start),
            line,
            col,
            kind: LexerErrorKind::InvalidNumber(raw.to_string()),
        })
    }

    fn lex_string(&mut self, start: usize, line: u32, col: u32) -> Result<Token, LexerError> {
        // Opening `"` already at self.pos.
        self.advance(); // consume `"`
        let mut buf = Vec::new();
        loop {
            match self.peek() {
                None => {
                    return Err(LexerError {
                        span: self.span_since(start),
                        line,
                        col,
                        kind: LexerErrorKind::UnterminatedString,
                    });
                }
                Some(b'"') => {
                    self.advance();
                    break;
                }
                Some(b'\\') => {
                    self.advance();
                    let Some(esc) = self.peek() else {
                        return Err(LexerError {
                            span: self.span_since(start),
                            line,
                            col,
                            kind: LexerErrorKind::UnterminatedString,
                        });
                    };
                    self.advance();
                    match esc {
                        b'\\' | b'"' => buf.push(esc),
                        b'n' => buf.push(b'\n'),
                        b't' => buf.push(b'\t'),
                        b'r' => buf.push(b'\r'),
                        b'0' => buf.push(b'\0'),
                        other => {
                            return Err(LexerError {
                                span: Span::point(self.pos - 1),
                                line,
                                col,
                                kind: LexerErrorKind::UnknownEscape(other as char),
                            });
                        }
                    }
                }
                Some(b) => {
                    self.advance();
                    buf.push(b);
                }
            }
        }
        let value = String::from_utf8(buf).expect("only ASCII escapes are replaced in UTF-8 input");
        Ok(self.token(TokenKind::Str(value), self.span_since(start), line, col))
    }

    fn lex_punctuation(&mut self, start: usize, line: u32, col: u32) -> Result<Token, LexerError> {
        let b = self.advance().unwrap();
        let kind = match b {
            b'(' => TokenKind::LParen,
            b')' => TokenKind::RParen,
            b'{' => TokenKind::LBrace,
            b'}' => TokenKind::RBrace,
            b'[' => TokenKind::LBracket,
            b']' => TokenKind::RBracket,
            b',' => TokenKind::Comma,
            b';' => TokenKind::Semicolon,
            b':' => TokenKind::Colon,
            b'.' => TokenKind::Dot,
            b'+' => match self.peek() {
                Some(b'=') => {
                    self.advance();
                    TokenKind::PlusEq
                }
                _ => TokenKind::Plus,
            },
            b'-' => TokenKind::Minus,
            b'*' => TokenKind::Star,
            b'/' => TokenKind::Slash,
            b'%' => TokenKind::Percent,
            b'!' => match self.peek() {
                Some(b'=') => {
                    self.advance();
                    TokenKind::NotEq
                }
                Some(b'~') => {
                    self.advance();
                    TokenKind::BangTilde
                }
                _ => TokenKind::Bang,
            },
            b'~' => TokenKind::Tilde,
            b'&' => match self.peek() {
                Some(b'&') => {
                    self.advance();
                    TokenKind::AndAnd
                }
                _ => TokenKind::Amp,
            },
            b'|' => match self.peek() {
                Some(b'|') => {
                    self.advance();
                    TokenKind::OrOr
                }
                _ => TokenKind::Pipe,
            },
            b'^' => TokenKind::Caret,
            b'<' => match self.peek() {
                Some(b'<') => {
                    self.advance();
                    TokenKind::Shl
                }
                Some(b'=') => {
                    self.advance();
                    TokenKind::LtEq
                }
                _ => TokenKind::Lt,
            },
            b'>' => match self.peek() {
                Some(b'>') => {
                    self.advance();
                    TokenKind::Shr
                }
                Some(b'=') => {
                    self.advance();
                    TokenKind::GtEq
                }
                _ => TokenKind::Gt,
            },
            b'=' => match self.peek() {
                Some(b'=') => {
                    self.advance();
                    TokenKind::EqEq
                }
                Some(b'>') => {
                    self.advance();
                    TokenKind::Arrow
                }
                _ => TokenKind::Eq,
            },
            other => {
                return Err(LexerError {
                    span: Span::point(self.pos - 1),
                    line,
                    col,
                    kind: LexerErrorKind::UnexpectedChar(other as char),
                });
            }
        };
        Ok(self.token(kind, self.span_since(start), line, col))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<TokenKind> {
        Lexer::new(src)
            .tokenize()
            .unwrap()
            .into_iter()
            .map(|t| t.kind)
            .collect()
    }

    #[test]
    fn simple_punctuation() {
        assert_eq!(
            kinds("(){}[];:,."),
            vec![
                TokenKind::LParen,
                TokenKind::RParen,
                TokenKind::LBrace,
                TokenKind::RBrace,
                TokenKind::LBracket,
                TokenKind::RBracket,
                TokenKind::Semicolon,
                TokenKind::Colon,
                TokenKind::Comma,
                TokenKind::Dot,
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn operators_two_char() {
        assert_eq!(
            kinds("== != <= >= && || << >> += => !~"),
            vec![
                TokenKind::EqEq,
                TokenKind::NotEq,
                TokenKind::LtEq,
                TokenKind::GtEq,
                TokenKind::AndAnd,
                TokenKind::OrOr,
                TokenKind::Shl,
                TokenKind::Shr,
                TokenKind::PlusEq,
                TokenKind::Arrow,
                TokenKind::BangTilde,
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn bang_tilde_distinguished_from_bang() {
        // `! ~` (with whitespace) is two tokens; `!~` is one. BIRD
        // spells both forms and the lexer must mirror it so the
        // parser can build a `NotMatch` node only when the user
        // actually meant non-match.
        assert_eq!(
            kinds("!~ ! ~"),
            vec![
                TokenKind::BangTilde,
                TokenKind::Bang,
                TokenKind::Tilde,
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn operators_single_char() {
        assert_eq!(
            kinds("+ - * / % ! ~ & | ^ < > ="),
            vec![
                TokenKind::Plus,
                TokenKind::Minus,
                TokenKind::Star,
                TokenKind::Slash,
                TokenKind::Percent,
                TokenKind::Bang,
                TokenKind::Tilde,
                TokenKind::Amp,
                TokenKind::Pipe,
                TokenKind::Caret,
                TokenKind::Lt,
                TokenKind::Gt,
                TokenKind::Eq,
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn keywords() {
        assert_eq!(
            kinds("if then else let var accept reject with case default true false net proto source bgp roa ospf babel"),
            vec![
                TokenKind::If,
                TokenKind::Then,
                TokenKind::Else,
                TokenKind::Let,
                TokenKind::Var,
                TokenKind::Accept,
                TokenKind::Reject,
                TokenKind::With,
                TokenKind::Case,
                TokenKind::Default,
                TokenKind::True,
                TokenKind::False,
                TokenKind::Net,
                TokenKind::Proto,
                TokenKind::Source,
                TokenKind::Bgp,
                TokenKind::Roa,
                TokenKind::Ospf,
                TokenKind::Babel,
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn identifiers() {
        let toks = kinds("foo bar_1 myVar");
        assert_eq!(
            toks,
            vec![
                TokenKind::Ident("foo".into()),
                TokenKind::Ident("bar_1".into()),
                TokenKind::Ident("myVar".into()),
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn integer_literals() {
        let toks = kinds("0 42 65535 -7");
        // Negative numbers are lexed as Minus + Int - the parser
        // folds them via UnaryOp::Neg.
        assert_eq!(
            toks,
            vec![
                TokenKind::Int(0),
                TokenKind::Int(42),
                TokenKind::Int(65535),
                TokenKind::Minus,
                TokenKind::Int(7),
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn ipv4_address_literal() {
        let toks = kinds("10.0.0.1");
        match toks.as_slice() {
            [TokenKind::Ip(ip), TokenKind::Eof] => {
                assert!(matches!(ip, IpAddr::V4([10, 0, 0, 1])));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn ipv6_address_literal() {
        let toks = kinds("2001:db8::1");
        match toks.as_slice() {
            [TokenKind::Ip(_), TokenKind::Eof] => {}
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// Regression: every hextet of an IPv6 address can be purely
    /// decimal. The community-pair break heuristic used to fire at
    /// the first `:` for these inputs (because the segment after
    /// `:` was all decimal digits), mis-lexing `2001:1::1` as
    /// `Int(2001) Colon Ip(1::1)`. The structured peek tries the
    /// full run as an IPv6 address first, so any run that parses as
    /// one wins over the community fallback.
    #[test]
    fn ipv6_with_decimal_hextets_is_one_ip_token() {
        for src in [
            "2001:1::1",
            "2001:0:0:0:0:0:0:1",
            "2606:4700:4700::1111",
            "1:2:3:4:5:6:7:8",
            "0:0:0:0:0:0:0:0",
            // Mixed IPv4-embedded form: a dotted quad in the last
            // hextet (RFC 4291 section 2.2.3).
            "::ffff:192.0.2.1",
            "::1",
            "::",
        ] {
            let toks = kinds(src);
            assert!(
                matches!(
                    toks.as_slice(),
                    [TokenKind::Ip(_) | TokenKind::Prefix(_), TokenKind::Eof]
                ),
                "input {src:?} lexed as {toks:?} (expected a single Ip/Prefix)"
            );
        }
    }

    /// IPv6 prefixes with decimal-only hextets likewise round-trip
    /// as a single `Prefix` token.
    #[test]
    fn ipv6_prefix_with_decimal_hextets_is_one_prefix_token() {
        for src in [
            "2001:1::/32",
            "2606:4700:4700::1111/64",
            "0:0:0:0:0:0:0:0/0",
            "::/0",
        ] {
            let toks = kinds(src);
            assert!(
                matches!(toks.as_slice(), [TokenKind::Prefix(_), TokenKind::Eof]),
                "input {src:?} lexed as {toks:?} (expected a single Prefix)"
            );
        }
    }

    /// Community pairs and large communities must continue to lex as
    /// separate `Int` / `Colon` tokens so the parser's set-item
    /// dispatch can build `Value::CommPattern` and
    /// `Value::LargeCommunities` from the token shape.
    #[test]
    fn community_pairs_stay_split_after_ipv6_fix() {
        // `asn:value` - two Int tokens separated by a Colon.
        let toks = kinds("64512:100");
        assert_eq!(
            toks,
            vec![
                TokenKind::Int(64512),
                TokenKind::Colon,
                TokenKind::Int(100),
                TokenKind::Eof,
            ]
        );
        // `g:d1:d2` - three Int tokens separated by two Colons.
        let toks = kinds("64512:100:200");
        assert_eq!(
            toks,
            vec![
                TokenKind::Int(64512),
                TokenKind::Colon,
                TokenKind::Int(100),
                TokenKind::Colon,
                TokenKind::Int(200),
                TokenKind::Eof,
            ]
        );
        // `asn:*` - the `*` is a wildcard value component.
        let toks = kinds("64512:*");
        assert_eq!(
            toks,
            vec![
                TokenKind::Int(64512),
                TokenKind::Colon,
                TokenKind::Star,
                TokenKind::Eof,
            ]
        );
        // `*:value` - the `*` is a wildcard ASN component. The `*`
        // is not part of the numeric run, so the lexer emits Star
        // first, then `:` as Colon, then the value.
        let toks = kinds("*:100");
        assert_eq!(
            toks,
            vec![
                TokenKind::Star,
                TokenKind::Colon,
                TokenKind::Int(100),
                TokenKind::Eof,
            ]
        );
        // Zeroes - `0:0` is a community pair, not a partial IPv6.
        let toks = kinds("0:0");
        assert_eq!(
            toks,
            vec![
                TokenKind::Int(0),
                TokenKind::Colon,
                TokenKind::Int(0),
                TokenKind::Eof,
            ]
        );
        // `0:0:0` is a large community triple.
        let toks = kinds("0:0:0");
        assert_eq!(
            toks,
            vec![
                TokenKind::Int(0),
                TokenKind::Colon,
                TokenKind::Int(0),
                TokenKind::Colon,
                TokenKind::Int(0),
                TokenKind::Eof,
            ]
        );
    }

    /// Regression: an IPv6 literal whose FIRST hextet starts with a
    /// letter used to lex as `Ident` + `Colon` + ... - the letter path
    /// dispatched on the first byte before any address parse ran.
    /// The structured peek now runs on the letter path too, so the
    /// whole address/prefix is one token. The user-reported shape is
    /// `fd00:1234:56ab::/48{48,128}`.
    #[test]
    fn ipv6_with_letter_first_hextet_is_one_token() {
        for src in [
            "fd00:1234:56ab::/48",
            "fd00:1234::/64",
            "fd00::/32",
            "dead::/64",
            "dead:beef::/48",
            "abcd::/48",
            "cafe:1234::/32",
            "feed:face::1",
        ] {
            let toks = kinds(src);
            assert!(
                matches!(
                    toks.as_slice(),
                    [TokenKind::Ip(_) | TokenKind::Prefix(_), TokenKind::Eof]
                ),
                "input {src:?} lexed as {toks:?} (expected a single Ip/Prefix)"
            );
        }
    }

    /// The user-reported shape: the prefix-set range rides the
    /// `prefix_set := prefix [ "{" range "}" ]` grammar after the
    /// single Prefix token.
    #[test]
    fn user_example_prefix_set_range_after_letter_first_prefix() {
        let toks = kinds("fd00:1234:56ab::/48{48,128}");
        match toks.as_slice() {
            [TokenKind::Prefix(p), TokenKind::LBrace, TokenKind::Int(48), TokenKind::Comma, TokenKind::Int(128), TokenKind::RBrace, TokenKind::Eof] =>
            {
                assert_eq!(p.prefix_len, 48)
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    /// Guard the flip side of the fix: identifiers whose spelling is
    /// hex-letter-shaped must still lex as identifiers - the
    /// `IpAddr` / `Prefix` parses of them fail on hextet-count or
    /// `/` grounds, so the identifier path is unchanged for them.
    #[test]
    fn identifier_shaped_like_hex_letters_stays_an_ident() {
        for word in ["dead", "face", "cafe", "feed", "add", "beef", "d"] {
            assert_eq!(
                kinds(word),
                vec![TokenKind::Ident(word.into()), TokenKind::Eof],
                "{word}"
            );
        }
        // `bgp` is the keyword - the peek must not swallow it as an
        // address (`IpAddr::from_str("bgp")` fails on hextet count;
        // this pins the dispatch order).
        assert_eq!(kinds("bgp"), vec![TokenKind::Bgp, TokenKind::Eof]);
    }

    /// The lexer honours the longest-match rule: a trailing `,` or
    /// `]` ends the numeric run so the community pair inside a set
    /// literal is parsed cleanly.
    #[test]
    fn ipv6_address_does_not_eat_trailing_punctuation() {
        let toks = kinds("2001:1::1,");
        match toks.as_slice() {
            [TokenKind::Ip(_), TokenKind::Comma, TokenKind::Eof] => {}
            other => panic!("unexpected: {other:?}"),
        }
        let toks = kinds("2001:1::1]");
        match toks.as_slice() {
            [TokenKind::Ip(_), TokenKind::RBracket, TokenKind::Eof] => {}
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn prefix_literal_v4() {
        let toks = kinds("10.0.0.0/8");
        match toks.as_slice() {
            [TokenKind::Prefix(p), TokenKind::Eof] => {
                assert_eq!(p.prefix_len, 8);
                assert!(matches!(p.addr, IpAddr::V4([10, 0, 0, 0])));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn prefix_literal_v6() {
        let toks = kinds("2001:db8::/32");
        match toks.as_slice() {
            [TokenKind::Prefix(_), TokenKind::Eof] => {}
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn string_literal_basic() {
        let toks = kinds("\"hello world\"");
        match toks.as_slice() {
            [TokenKind::Str(s), TokenKind::Eof] => assert_eq!(s, "hello world"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn string_literal_escapes() {
        let toks = kinds("\"a\\nb\\\"c\"");
        match toks.as_slice() {
            [TokenKind::Str(s), TokenKind::Eof] => assert_eq!(s, "a\nb\"c"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn unterminated_string_is_an_error() {
        let err = Lexer::new("\"oops").tokenize().unwrap_err();
        assert_eq!(err.kind, LexerErrorKind::UnterminatedString);
    }

    #[test]
    fn unknown_escape_is_an_error() {
        let err = Lexer::new("\"a\\xb\"").tokenize().unwrap_err();
        assert_eq!(err.kind, LexerErrorKind::UnknownEscape('x'));
    }

    #[test]
    fn line_comments_are_dropped() {
        let toks = kinds("foo # this is a comment\nbar");
        assert_eq!(
            toks,
            vec![
                TokenKind::Ident("foo".into()),
                TokenKind::Ident("bar".into()),
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn underscore_token() {
        // BIRD uses `_` in AS-path patterns to mean "any separator".
        // The lexer treats a bare `_` as the Underscore token so the
        // parser can build AS-path patterns.
        let toks = kinds("_");
        assert_eq!(toks, vec![TokenKind::Underscore, TokenKind::Eof]);
    }

    #[test]
    fn question_mark_is_the_underscore_synonym() {
        // The grammar (section 1.5) documents the bare `?` byte as the `_`
        // synonym; before this arm it was a fatal UnexpectedChar and
        // a filter using it reported a misleading EmptyFilterBody.
        let toks = kinds("?");
        assert_eq!(toks, vec![TokenKind::Underscore, TokenKind::Eof]);
        // Both spellings inside one set literal lex identically.
        assert_eq!(kinds("[ 65000 ? ]"), kinds("[ 65000 _ ]"));
    }

    #[test]
    fn token_spans_cover_lexemes() {
        let src = "let x = 10.0.0.0/8; accept";
        let toks = Lexer::new(src).tokenize().unwrap();
        // (text, line, col) for the interesting tokens.
        let span_of = |i: usize| toks[i].span.slice(src);
        assert_eq!(span_of(0), Some("let"));
        assert_eq!((toks[0].line, toks[0].col), (1, 1));
        assert_eq!(span_of(1), Some("x"));
        assert_eq!((toks[1].line, toks[1].col), (1, 5));
        assert_eq!(span_of(3), Some("10.0.0.0/8"));
        assert_eq!(span_of(5), Some("accept"));
        // EOF is a point span at the end of input.
        let eof = toks.last().unwrap();
        assert_eq!(eof.kind, TokenKind::Eof);
        assert!(eof.span.is_empty());
        assert_eq!(eof.span.start as usize, src.len());
    }

    #[test]
    fn token_spans_across_lines_and_comments() {
        let src = "# comment line\nif net {\n  accept; # trailing\n}";
        let toks = Lexer::new(src).tokenize().unwrap();
        assert_eq!(toks[0].kind, TokenKind::If);
        assert_eq!((toks[0].line, toks[0].col), (2, 1));
        assert_eq!(toks[0].span.slice(src), Some("if"));
        // `accept` on line 3, indented two bytes.
        let acc = &toks[3];
        assert_eq!(acc.kind, TokenKind::Accept);
        assert_eq!((acc.line, acc.col), (3, 3));
        // `}` on line 4.
        let rbrace = &toks[5];
        assert_eq!(rbrace.kind, TokenKind::RBrace);
        assert_eq!((rbrace.line, rbrace.col), (4, 1));
    }

    #[test]
    fn string_token_span_covers_quotes() {
        let src = "\"a b\"";
        let toks = Lexer::new(src).tokenize().unwrap();
        assert_eq!(toks[0].span.slice(src), Some("\"a b\""));
    }

    #[test]
    fn lexer_error_carries_span() {
        // Unknown escape: point span at the escape character (`x` at
        // byte offset 3 of "a\xb").
        let err = Lexer::new("\"a\\xb\"").tokenize().unwrap_err();
        assert_eq!((err.span.start, err.span.end), (3, 4));
        // Unterminated string: span from the opening quote to EOF.
        let err = Lexer::new("ab \"oops").tokenize().unwrap_err();
        assert_eq!((err.span.start, err.span.end), (3, 8));
        assert_eq!((err.line, err.col), (1, 4));
    }
}
