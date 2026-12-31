//! Pratt-style parser for the filter DSL.
//!
//! The parser consumes a flat `Vec<Token>` from [`crate::filter::lexer::Lexer`]
//! and produces a [`crate::filter::ast::Filter`]. Statement parsing is
//! recursive descent (with `;` separators); expression parsing is a
//! Pratt loop driven by [`crate::filter::ast::BinaryOp::precedence`].

use core::fmt;

use lr_bgp::path::communities::ExtendedCommunity;
use lr_core::addr::IpAddr;

use crate::filter::ast::{
    BinaryOp, CaseArm, Expr, Filter, FilterBody, FunctionDecl, RouteField, RouteFieldKind, Stmt,
    UnaryOp, Value,
};
use crate::filter::lexer::{Lexer, LexerError, Token, TokenKind};
use crate::filter::span::{LineIndex, Span};

/// Parse error - always fatal. Carries the source span of the
/// offending token for diagnostics (plus its 1-indexed start
/// line/column for callers that never see the source text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// Byte span of the offending construct in the filter source.
    pub span: Span,
    /// 1-indexed line of the error position.
    pub line: u32,
    /// 1-indexed byte column of the error position.
    pub col: u32,
    pub kind: ParseErrorKind,
}

/// Categorisation of filter parser errors.
///
/// `#[non_exhaustive]` allows new variants (e.g. `UnknownOspfField`,
/// `UnknownBabelField`) to land on `main` between releases without
/// forcing every `match ParseErrorKind { ... }` site to grow a new arm
/// at every minor.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseErrorKind {
    Lexer(LexerError),
    UnexpectedToken {
        expected: &'static str,
        found: TokenKind,
    },
    UnexpectedEof,
    /// The filter nests expressions or statements deeper than
    /// [`MAX_EXPR_DEPTH`]. Rejected instead of overflowing the stack
    /// (the nightly fuzz target found the unbounded-recursion crash).
    RecursionLimitExceeded,
    UnknownRouteField(String),
    ReadOnlyField(String),
    UnknownBgpField(String),
    UnknownOspfField(String),
    /// An unknown `babel.<field>` reference at parse time
    /// (e.g. `babel.foo`). The field name is carried in the
    /// `String` so the diagnostic surfaces the offending name -
    /// mirrors [`UnknownBgpField`] / [`UnknownOspfField`] for the
    /// BGP / OSPF arms. Used by the Babel arm of
    /// `try_parse_route_field` for any `babel.<field>` that does
    /// not match `metric` / `seqno` / `router_id`.
    UnknownBabelField(String),
    InvalidPrefixRange(String),
    InvalidCommunity(String),
    EmptyFilterBody,
    DuplicateArm,
    /// A function-style construct was given the wrong number of
    /// arguments at parse time (currently `defined` / `exists`, which
    /// take exactly one).
    BadArgCount {
        name: String,
        got: usize,
    },
    /// Two user functions share a name, or a user function shadows a
    /// built-in.
    DuplicateFunction(String),
    /// A call names neither a built-in nor a declared user function.
    /// Caught at compile time so a typo fails at startup instead of
    /// silently falling through at route time (D3.1).
    UnknownFunctionCall,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "parse error at line {} col {}: {}",
            self.line, self.col, self.kind
        )
    }
}

impl fmt::Display for ParseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseErrorKind::BadArgCount { name, got } => {
                write!(f, "function '{name}' takes exactly one argument, got {got}")
            }
            ParseErrorKind::DuplicateFunction(name) => {
                write!(
                    f,
                    "function '{name}' is declared twice or shadows a built-in"
                )
            }
            ParseErrorKind::UnknownFunctionCall => {
                write!(
                    f,
                    "call to an undeclared function (not a built-in, not user-defined)"
                )
            }
            ParseErrorKind::Lexer(e) => write!(f, "{e}"),
            ParseErrorKind::UnexpectedToken { expected, found } => {
                write!(f, "expected {expected}, found {found:?}")
            }
            ParseErrorKind::UnexpectedEof => write!(f, "unexpected end of input"),
            ParseErrorKind::RecursionLimitExceeded => write!(
                f,
                "expression nests deeper than the maximum of {MAX_EXPR_DEPTH} levels"
            ),
            ParseErrorKind::UnknownRouteField(s) => write!(f, "unknown route field '{s}'"),
            ParseErrorKind::ReadOnlyField(s) => {
                write!(f, "field '{s}' is read-only (cannot assign)")
            }
            ParseErrorKind::UnknownBgpField(s) => write!(f, "unknown bgp field '{s}'"),
            ParseErrorKind::UnknownOspfField(s) => write!(f, "unknown ospf field '{s}'"),
            ParseErrorKind::UnknownBabelField(s) => write!(f, "unknown babel field '{s}'"),
            ParseErrorKind::InvalidPrefixRange(s) => write!(f, "invalid prefix range '{s}'"),
            ParseErrorKind::InvalidCommunity(s) => write!(f, "invalid community '{s}'"),
            ParseErrorKind::EmptyFilterBody => write!(f, "filter body is empty"),
            ParseErrorKind::DuplicateArm => write!(f, "duplicate case arm pattern"),
        }
    }
}

impl From<LexerError> for ParseError {
    fn from(e: LexerError) -> Self {
        ParseError {
            span: e.span,
            line: e.line,
            col: e.col,
            kind: ParseErrorKind::Lexer(e),
        }
    }
}

/// Maximum expression / statement nesting depth the parser will
/// descend before bailing out with
/// [`ParseErrorKind::RecursionLimitExceeded`].
///
/// Every real-world BIRD-style filter nests a handful of levels deep
/// (parens, `if` chains, set literals); the bound leaves two orders
/// of magnitude of head-room while keeping the parser's and the
/// evaluator's recursive walk comfortably inside the thread stack in
/// *every* build profile (debug frames are several times fatter than
/// release ones - the limit must be safe under `cargo test` too).
/// Without this bound an input like `[[[[[...` (thousands of set
/// opens) or `!!!!...` overflows the stack - found by the nightly
/// `filter_parser` fuzz target (AddressSanitizer stack-overflow on a
/// 3 911-byte input of nested `[`). The limit bounds parse recursion,
/// the built AST's height (so recursive `Drop` glue is safe too) and
/// the evaluator's recursive walk, which mirrors the tree shape. The
/// value is calibrated against the worst-case per-level frame chain
/// (a nested set literal descends through six parser frames per
/// level) measured on the debug build; the statement funnel shares
/// the same counter, so a 100-level parenthesised expression plus
/// its statement entry lands at 101.
pub const MAX_EXPR_DEPTH: usize = 108;

/// The parser - a token cursor.
pub struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    /// Current nesting depth, shared by [`Self::parse_unary`] (every
    /// expression descent passes through it) and [`Self::parse_stmt`]
    /// (every statement descent passes through it). Bounded by
    /// [`MAX_EXPR_DEPTH`].
    depth: usize,
    /// Offset -> (line, col) table for the parsed source, attached to
    /// the produced [`Filter`] so evaluation errors can render
    /// positions without the source text.
    line_index: LineIndex,
    /// Byte length of the parsed source - the EOF position.
    src_len: usize,
}

impl Parser {
    pub fn new(src: &str) -> Self {
        let line_index = LineIndex::new(src);
        let src_len = src.len();
        let tokens = Lexer::new(src).tokenize().unwrap_or_else(|e| {
            // Tokenize failed - surface a single-token Eof so the
            // parser produces a clear ParseError on the first call.
            vec![Token {
                kind: TokenKind::Eof,
                span: e.span,
                line: e.line,
                col: e.col,
            }]
        });
        Self {
            tokens,
            pos: 0,
            depth: 0,
            line_index,
            src_len,
        }
    }

    /// The span of the most recently consumed token (point at 0
    /// before the first token is consumed).
    fn last_consumed_span(&self) -> Span {
        if self.pos == 0 {
            Span::default()
        } else {
            self.tokens[self.pos - 1].span
        }
    }

    /// The end-of-input span (a point at the source end).
    fn eof_span(&self) -> Span {
        Span::point(self.src_len)
    }

    /// Build a [`ParseError`] with line/col derived from the span.
    fn err(&self, span: Span, kind: ParseErrorKind) -> ParseError {
        let (line, col) = self.line_index.line_col(span.start);
        ParseError {
            span,
            line,
            col,
            kind,
        }
    }

    /// Enter one level of nested parsing. Every recursive-descent
    /// funnel (expressions via `parse_unary`, statements via
    /// `parse_stmt`) calls this on entry and
    /// [`Self::leave`] on the way out.
    fn enter(&mut self, span: Span) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > MAX_EXPR_DEPTH {
            return Err(self.err(span, ParseErrorKind::RecursionLimitExceeded));
        }
        Ok(())
    }

    /// Leave one level of nested parsing (mirrors [`Self::enter`]).
    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Entry point: parse a filter body (with or without outer braces).
    pub fn parse_filter(&mut self, name: &str) -> Result<Filter, ParseError> {
        // The lexer failed in `new` - surface a clean error.
        if self.tokens.len() == 1 {
            if let TokenKind::Eof = self.tokens[0].kind {
                let t = &self.tokens[0];
                return Err(self.err(t.span, ParseErrorKind::EmptyFilterBody));
            }
        }
        //: user-defined functions come first, BIRD
        // style (`function name(...) { ... }`), before the filter body.
        let mut functions = Vec::new();
        let mut fn_names = std::collections::BTreeSet::new();
        loop {
            if let Some(TokenKind::Ident(n)) = self.peek_kind().cloned() {
                if n == "function" {
                    let kw_span = self.peek().map(|t| t.span).unwrap_or_default();
                    let decl = self.parse_function_decl()?;
                    if fn_names.contains(&decl.name)
                        || BUILTIN_FUNCTIONS.contains(&decl.name.as_str())
                    {
                        return Err(self.err(
                            kw_span,
                            ParseErrorKind::DuplicateFunction(decl.name.clone()),
                        ));
                    }
                    fn_names.insert(decl.name.clone());
                    functions.push(decl);
                    continue;
                }
            }
            break;
        }
        let body = if matches!(self.peek_kind(), Some(TokenKind::LBrace)) {
            self.parse_block_body()?
        } else {
            self.parse_stmt_list_until_eof()?
        };
        if body.stmts.is_empty() {
            let span = self
                .peek()
                .map(|t| t.span)
                .unwrap_or_else(|| self.eof_span());
            return Err(self.err(span, ParseErrorKind::EmptyFilterBody));
        }
        if !matches!(self.peek_kind(), Some(TokenKind::Eof) | None) {
            let tok = self.peek().cloned().unwrap();
            return Err(self.err(
                tok.span,
                ParseErrorKind::UnexpectedToken {
                    expected: "end of input",
                    found: tok.kind.clone(),
                },
            ));
        }
        // Compile-time call validation: every call in the filter body
        // and every function body must name a built-in or a declared
        // user function - a typo must fail at startup, not silently
        // fall through at route time.
        validate_calls(&body, &fn_names, &self.line_index)?;
        for f in &functions {
            validate_calls(&f.body, &fn_names, &self.line_index)?;
        }
        Ok(Filter {
            name: name.to_string(),
            body,
            functions,
            line_index: self.line_index.clone(),
        })
    }

    /// Parse one `function name(a, b) -> ret { ... }` declaration.
    fn parse_function_decl(&mut self) -> Result<FunctionDecl, ParseError> {
        let tok = self.advance().cloned().unwrap(); // `function`
        let name_tok = self.peek().cloned();
        let Some(Token {
            kind: TokenKind::Ident(name),
            ..
        }) = name_tok
        else {
            return Err(self.err(
                tok.span,
                ParseErrorKind::UnexpectedToken {
                    expected: "function name",
                    found: self
                        .peek()
                        .map(|t| t.kind.clone())
                        .unwrap_or(TokenKind::Eof),
                },
            ));
        };
        self.advance();
        self.expect(TokenKind::LParen, "`(`")?;
        let mut params = Vec::new();
        if !matches!(self.peek_kind(), Some(TokenKind::RParen)) {
            loop {
                let p = self.peek().cloned();
                match p.map(|t| t.kind) {
                    Some(TokenKind::Ident(pn)) => {
                        self.advance();
                        params.push(pn);
                    }
                    _ => {
                        let t = self.peek().cloned();
                        let span = t
                            .as_ref()
                            .map(|t| t.span)
                            .unwrap_or_else(|| self.eof_span());
                        return Err(self.err(
                            span,
                            ParseErrorKind::UnexpectedToken {
                                expected: "parameter name",
                                found: t.map(|t| t.kind).unwrap_or(TokenKind::Eof),
                            },
                        ));
                    }
                }
                if matches!(self.peek_kind(), Some(TokenKind::Comma)) {
                    self.advance();
                } else {
                    break;
                }
            }
        }
        self.expect(TokenKind::RParen, "`)`")?;
        // Optional `-> type` documentation annotation.
        let return_type = if matches!(self.peek_kind(), Some(TokenKind::Arrow)) {
            self.advance();
            let t = self.peek().cloned();
            let t_span = t.as_ref().map(|t| t.span);
            match t.map(|t| t.kind) {
                Some(TokenKind::Ident(ty)) => {
                    self.advance();
                    Some(ty)
                }
                _ => {
                    let span = t_span.unwrap_or_else(|| self.eof_span());
                    return Err(self.err(
                        span,
                        ParseErrorKind::UnexpectedToken {
                            expected: "return type name",
                            found: self
                                .peek()
                                .map(|t| t.kind.clone())
                                .unwrap_or(TokenKind::Eof),
                        },
                    ));
                }
            }
        } else {
            None
        };
        let body = self.parse_block_body()?;
        Ok(FunctionDecl {
            name,
            params,
            return_type,
            body,
        })
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_kind(&self) -> Option<&TokenKind> {
        self.tokens.get(self.pos).map(|t| &t.kind)
    }

    fn advance(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.pos);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected_kind: TokenKind, label: &'static str) -> Result<(), ParseError> {
        let tok = self.peek().cloned();
        match tok {
            None => Err(self.err(self.eof_span(), ParseErrorKind::UnexpectedEof)),
            Some(t) if t.kind == expected_kind => {
                self.advance();
                Ok(())
            }
            Some(t) => Err(self.err(
                t.span,
                ParseErrorKind::UnexpectedToken {
                    expected: label,
                    found: t.kind.clone(),
                },
            )),
        }
    }

    fn parse_block_body(&mut self) -> Result<FilterBody, ParseError> {
        self.expect(TokenKind::LBrace, "`{`")?;
        let stmts = self.parse_stmts_until(TokenKind::RBrace)?;
        self.expect(TokenKind::RBrace, "`}`")?;
        Ok(FilterBody { stmts })
    }

    fn parse_stmt_list_until_eof(&mut self) -> Result<FilterBody, ParseError> {
        let stmts = self.parse_stmts_until(TokenKind::Eof)?;
        Ok(FilterBody { stmts })
    }

    fn parse_stmts_until(&mut self, end: TokenKind) -> Result<Vec<Stmt>, ParseError> {
        let mut stmts = Vec::new();
        loop {
            match self.peek_kind() {
                None => break,
                Some(k) if *k == end => break,
                _ => stmts.push(self.parse_stmt()?),
            }
        }
        Ok(stmts)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, ParseError> {
        let tok = self.peek().cloned();
        let Some(tok) = tok else {
            return Err(self.err(self.eof_span(), ParseErrorKind::UnexpectedEof));
        };
        // Guard the statement-recursion funnel (`if ... then if ...`,
        // nested `{ ... }` blocks, `case` arms). See `MAX_EXPR_DEPTH`.
        self.enter(tok.span)?;
        let out = self.parse_stmt_inner();
        self.leave();
        out
    }

    fn parse_stmt_inner(&mut self) -> Result<Stmt, ParseError> {
        let tok = self.peek().cloned();
        let Some(tok) = tok else {
            return Err(self.err(self.eof_span(), ParseErrorKind::UnexpectedEof));
        };
        match tok.kind {
            TokenKind::If => self.parse_if(),
            TokenKind::Case => self.parse_case(),
            TokenKind::Let | TokenKind::Var => self.parse_let(),
            TokenKind::Ident(name) if name == "return" => {
                // D3.1: `return expr;` / `return;` inside user
                // functions.
                self.advance();
                let value = if matches!(self.peek_kind(), Some(TokenKind::Semicolon)) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect(TokenKind::Semicolon, "`;`")?;
                let span = tok.span.merge(self.last_consumed_span());
                Ok(Stmt::Return(value, span))
            }
            TokenKind::Accept => {
                self.advance();
                self.expect(TokenKind::Semicolon, "`;`")?;
                Ok(Stmt::Accept(tok.span))
            }
            TokenKind::Reject => {
                self.advance();
                let reason = if matches!(self.peek_kind(), Some(TokenKind::Str(_))) {
                    if let Some(Token {
                        kind: TokenKind::Str(s),
                        span: s_span,
                        ..
                    }) = self.advance().cloned()
                    {
                        self.expect(TokenKind::Semicolon, "`;`")?;
                        Some(Expr::Lit(Value::Str(s), s_span))
                    } else {
                        unreachable!()
                    }
                } else if matches!(self.peek_kind(), Some(TokenKind::With)) {
                    self.advance();
                    let e = self.parse_expr()?;
                    self.expect(TokenKind::Semicolon, "`;`")?;
                    Some(e)
                } else {
                    self.expect(TokenKind::Semicolon, "`;`")?;
                    None
                };
                let span = tok.span.merge(self.last_consumed_span());
                Ok(Stmt::Reject(reason, span))
            }
            TokenKind::LBrace => {
                let body = self.parse_block_body()?;
                let span = tok.span.merge(self.last_consumed_span());
                Ok(Stmt::Block(body.stmts, span))
            }
            _ => self.parse_expr_or_assign(),
        }
    }

    fn parse_if(&mut self) -> Result<Stmt, ParseError> {
        let start = self.advance().map(|t| t.span).unwrap_or_default(); // `if`
        let cond = self.parse_expr()?;
        self.expect(TokenKind::Then, "`then`")?;
        let then = self.parse_stmt()?;
        let els = if matches!(self.peek_kind(), Some(TokenKind::Else)) {
            self.advance();
            let s = self.parse_stmt()?;
            Some(Box::new(s))
        } else {
            None
        };
        let span = start.merge(self.last_consumed_span());
        Ok(Stmt::If {
            cond,
            then: Box::new(then),
            els,
            span,
        })
    }

    fn parse_case(&mut self) -> Result<Stmt, ParseError> {
        let start = self.advance().map(|t| t.span).unwrap_or_default(); // `case`
        let scrutinee = self.parse_expr()?;
        self.expect(TokenKind::LBrace, "`{`")?;
        let mut arms = Vec::new();
        while !matches!(self.peek_kind(), Some(TokenKind::RBrace) | None) {
            let patterns: Vec<Expr> = if matches!(self.peek_kind(), Some(TokenKind::Default)) {
                self.advance();
                Vec::new()
            } else {
                let mut v = vec![self.parse_expr()?];
                while matches!(self.peek_kind(), Some(TokenKind::Comma)) {
                    self.advance();
                    v.push(self.parse_expr()?);
                }
                v
            };
            self.expect(TokenKind::Arrow, "`=>`")?;
            let body_stmt = self.parse_stmt()?;
            let body = match body_stmt {
                Stmt::Block(inner, _) => inner,
                other => vec![other],
            };
            arms.push(CaseArm { patterns, body });
            if matches!(self.peek_kind(), Some(TokenKind::Semicolon)) {
                self.advance();
            }
        }
        self.expect(TokenKind::RBrace, "`}`")?;
        let span = start.merge(self.last_consumed_span());
        Ok(Stmt::Case {
            scrutinee,
            arms,
            span,
        })
    }

    fn parse_let(&mut self) -> Result<Stmt, ParseError> {
        let start = self.advance().map(|t| t.span).unwrap_or_default(); // `let` or `var`
        let name = self.parse_ident()?;
        self.expect(TokenKind::Eq, "`=`")?;
        let value = self.parse_expr()?;
        self.expect(TokenKind::Semicolon, "`;`")?;
        let span = start.merge(self.last_consumed_span());
        Ok(Stmt::Let { name, value, span })
    }

    fn parse_ident(&mut self) -> Result<String, ParseError> {
        let tok = self.peek().cloned();
        match tok {
            Some(Token {
                kind: TokenKind::Ident(s),
                ..
            }) => {
                let name = s.clone();
                self.advance();
                Ok(name)
            }
            Some(t) => Err(self.err(
                t.span,
                ParseErrorKind::UnexpectedToken {
                    expected: "identifier",
                    found: t.kind.clone(),
                },
            )),
            None => Err(self.err(self.eof_span(), ParseErrorKind::UnexpectedEof)),
        }
    }

    fn parse_expr_or_assign(&mut self) -> Result<Stmt, ParseError> {
        let tok = self.peek().cloned();
        let Some(tok) = tok else {
            return Err(self.err(self.eof_span(), ParseErrorKind::UnexpectedEof));
        };
        let saved_pos = self.pos;
        // Try to parse as a route field. If successful and the next
        // token is `=` or `+=`, this is an assignment to the field.
        // Otherwise we backtrack and parse as an expression.
        if let Some(field) = self.try_parse_route_field()? {
            match self.peek_kind() {
                Some(TokenKind::Eq) => {
                    self.advance();
                    if !field.kind.is_settable() {
                        return Err(self.err(
                            tok.span,
                            ParseErrorKind::ReadOnlyField(field.kind.to_string()),
                        ));
                    }
                    let value = self.parse_expr()?;
                    self.expect(TokenKind::Semicolon, "`;`")?;
                    let span = tok.span.merge(self.last_consumed_span());
                    return Ok(Stmt::AssignRouteField { field, value, span });
                }
                Some(TokenKind::PlusEq) => {
                    self.advance();
                    if !matches!(
                        field.kind,
                        RouteFieldKind::BgpCommunities
                            | RouteFieldKind::BgpLargeCommunities
                            | RouteFieldKind::BgpExtCommunities
                    ) {
                        return Err(self.err(
                            tok.span,
                            ParseErrorKind::ReadOnlyField(field.kind.to_string()),
                        ));
                    }
                    let value = self.parse_expr()?;
                    self.expect(TokenKind::Semicolon, "`;`")?;
                    let span = tok.span.merge(self.last_consumed_span());
                    return Ok(Stmt::AppendRouteField { field, value, span });
                }
                _ => {
                    self.pos = saved_pos;
                }
            }
        } else {
            self.pos = saved_pos;
        }
        // Variable assignment: `ident = expr;`
        if let Some(Token {
            kind: TokenKind::Ident(name),
            span: name_span,
            ..
        }) = self.peek().cloned()
        {
            if matches!(
                self.tokens.get(self.pos + 1).map(|t| &t.kind),
                Some(TokenKind::Eq)
            ) {
                self.advance(); // ident
                self.advance(); // =
                let value = self.parse_expr()?;
                self.expect(TokenKind::Semicolon, "`;`")?;
                let span = name_span.merge(self.last_consumed_span());
                return Ok(Stmt::Assign {
                    name: name.clone(),
                    value,
                    span,
                });
            }
        }
        // Plain expression statement.
        let e = self.parse_expr()?;
        self.expect(TokenKind::Semicolon, "`;`")?;
        let span = e.span();
        Ok(Stmt::Expr(e, span))
    }

    fn try_parse_route_field(&mut self) -> Result<Option<RouteField>, ParseError> {
        let tok = self.peek().cloned();
        let Some(tok) = tok else {
            return Ok(None);
        };
        let field = match tok.kind {
            TokenKind::Net => {
                self.advance();
                RouteField::new(RouteFieldKind::Net)
            }
            TokenKind::Proto => {
                self.advance();
                RouteField::new(RouteFieldKind::Proto)
            }
            TokenKind::Source => {
                self.advance();
                RouteField::new(RouteFieldKind::Source)
            }
            TokenKind::Bgp => {
                self.advance();
                self.expect(TokenKind::Dot, "`.`")?;
                let field_tok = self.peek().cloned();
                let Some(field_tok) = field_tok else {
                    return Err(self.err(tok.span, ParseErrorKind::UnexpectedEof));
                };
                let kind = match field_tok.kind {
                    TokenKind::Ident(s) => match s.as_str() {
                        "local_pref" => RouteFieldKind::BgpLocalPref,
                        "med" => RouteFieldKind::BgpMed,
                        "next_hop" => RouteFieldKind::BgpNextHop,
                        "as_path" => RouteFieldKind::BgpAsPath,
                        "communities" => RouteFieldKind::BgpCommunities,
                        "ext_communities" => RouteFieldKind::BgpExtCommunities,
                        "large_communities" => RouteFieldKind::BgpLargeCommunities,
                        "origin" => RouteFieldKind::BgpOrigin,
                        // RFC 4271 section 5.1.6 + RFC 4456 section 8 -
                        // read-only attributes surfaced to the filter DSL for
                        // loop detection and aggregation-aware policy. BIRD
                        // spells them `bgp_atomic_aggregate`,
                        // `bgp_originator_id`, `bgp_cluster_list`; the BIRD
                        // translator renames them to these lr spellings.
                        "atomic_aggregate" => RouteFieldKind::BgpAtomicAggregate,
                        "originator_id" => RouteFieldKind::BgpOriginatorId,
                        "cluster_list" => RouteFieldKind::BgpClusterList,
                        // RFC 9234 section 3.1 - OTC ("Only To Customer")
                        // surfaces as an integer (the AS number that
                        // last tagged the route). BIRD spells it
                        // `bgp_otc`; the BIRD translator renames it
                        // to `bgp.otc`.
                        "otc" => RouteFieldKind::BgpOtc,
                        // RFC 7311 - AIGP ("Accumulated IGP Metric")
                        // surfaces as an integer (the accumulated
                        // metric from the attribute's type-1 TLV).
                        // BIRD spells it `bgp_aigp`; the BIRD
                        // translator renames it to `bgp.aigp`.
                        "aigp" => RouteFieldKind::BgpAigp,
                        // RFC 4271 section 5.1.7 - AGGREGATOR is a
                        // structured `(asn, speaker)` pair; the lr
                        // DSL decomposes it into two fields
                        // (`bgp.aggregator.asn`, `bgp.aggregator.speaker`).
                        // BIRD spells it `bgp_aggregator`; the BIRD
                        // translator renames it to
                        // `bgp.aggregator.asn` (the canonical probe
                        // for `defined()`).
                        "aggregator" => return self.parse_aggregator_field(tok.span).map(Some),
                        // RFC 6514 section 5 - PMSI Tunnel is an opaque
                        // bytestring in BIRD's filter language
                        // (`EAF_TYPE_OPAQUE` + `T_ENUM_EMPTY`); the
                        // only meaningful operation is
                        // `defined(bgp_pmsi_tunnel)` ("does the
                        // route carry a PMSI Tunnel binding?").
                        // lr's DSL mirrors that surface as a
                        // read-only `Bool` field `bgp.pmsi_tunnel`
                        // - `true` when present, `false` when
                        // absent. BIRD spells it `bgp_pmsi_tunnel`;
                        // the BIRD translator renames it to
                        // `bgp.pmsi_tunnel`.
                        "pmsi_tunnel" => RouteFieldKind::BgpPmsiTunnel,
                        // LRXP exchange-plane surface.
                        // `bgp.lrxp` opens a three-segment dotted
                        // path (`bgp.lrxp.<class>.<field>`), plus
                        // two bare predicates (`bgp.lrxp.verified`,
                        // `bgp.lrxp.partial_transit`). The parser
                        // only accepts the field when the
                        // `exchange-plane` feature is on; otherwise
                        // `lrxp` falls through to the
                        // `UnknownBgpField` error so a filter that
                        // references the LRXP surface on a
                        // feature-less build fails fast at parse
                        // time.
                        #[cfg(feature = "exchange-plane")]
                        "lrxp" => return self.parse_lrxp_field(tok.span).map(Some),
                        other => {
                            return Err(self.err(
                                field_tok.span,
                                ParseErrorKind::UnknownBgpField(other.to_string()),
                            ));
                        }
                    },
                    other => {
                        return Err(self.err(
                            field_tok.span,
                            ParseErrorKind::UnexpectedToken {
                                expected: "bgp field name",
                                found: other.clone(),
                            },
                        ));
                    }
                };
                self.advance();
                RouteField::new(kind)
            }
            TokenKind::Roa => {
                self.advance();
                self.expect(TokenKind::Dot, "`.`")?;
                let state_tok = self.peek().cloned();
                let Some(state_tok) = state_tok else {
                    return Err(self.err(tok.span, ParseErrorKind::UnexpectedEof));
                };
                match &state_tok.kind {
                    TokenKind::Ident(s) if s == "state" => {
                        self.advance();
                        RouteField::new(RouteFieldKind::RoaState)
                    }
                    other => {
                        return Err(self.err(
                            state_tok.span,
                            ParseErrorKind::UnexpectedToken {
                                expected: "roa.state",
                                found: other.clone(),
                            },
                        ));
                    }
                }
            }
            TokenKind::Ospf => {
                self.advance();
                self.expect(TokenKind::Dot, "`.`")?;
                let field_tok = self.peek().cloned();
                let Some(field_tok) = field_tok else {
                    return Err(self.err(tok.span, ParseErrorKind::UnexpectedEof));
                };
                let kind = match field_tok.kind {
                    TokenKind::Ident(s) => match s.as_str() {
                        // RFC 2328 section 16 / RFC 5340 section 4.1 - the
                        // primary OSPF metric (the SPF cost for intra-area and
                        // inter-area routes; cost + external metric for type-1
                        // external routes; cost alone for type-2 external
                        // routes). BIRD spells it `ospf_metric1`; the BIRD
                        // translator renames it to `ospf.metric1`. Read-only;
                        // surfaces as an `Int` (`0` when the route is not OSPF,
                        // so the canonical idiom
                        // `if ospf.metric1 > 100 then reject;` no-ops on
                        // non-OSPF routes the same way it does in BIRD).
                        "metric1" => RouteFieldKind::OspfMetric1,
                        // RFC 2328 section 16.4 / RFC 5340 section 4.8.5 - the
                        // type-2 external OSPF metric (the E-bit-set
                        // LSA metric the section 16.4 (6) type-2 preference
                        // ranks against - alone; the cost to the
                        // ASBR breaks the tie, and that cost lives in
                        // `ospf.metric1` for type-2 externals). BIRD
                        // spells it `ospf_metric2`; the BIRD
                        // translator renames it to `ospf.metric2`.
                        // Read-only; surfaces as an `Int` (`0` when
                        // the route is not a type-2 external, so the
                        // canonical idiom `if defined(ospf.metric2) &&
                        // ospf.metric2 > 100 then reject;` no-ops on
                        // non-type-2-external routes the same way it
                        // does in BIRD).
                        "metric2" => RouteFieldKind::OspfMetric2,
                        // RFC 2328 section A.4.5 bullet h / RFC 3101 section
                        // 2.3 / RFC 5340 section A.4.7 T bit / RFC 8362 section
                        // 3.6 External-Prefix sub-TLV 3 - the 32-bit external
                        // route tag carried in type-5 / type-7 AS-external-LSA
                        // bodies. BIRD spells it `ospf_tag`; the BIRD
                        // translator renames it to `ospf.tag`. Read-only;
                        // surfaces as an `Int` (`0` when the route carries no
                        // tag, so the canonical idiom
                        // `if defined(ospf.tag) && ospf.tag == 0xdead_beef then accept;`
                        // no-ops on routes without a tag the same way it does
                        // in BIRD). The v2 LSA body always carries a 4-byte tag
                        // field (zero is well-formed per RFC 2328 section
                        // A.4.5), so a v2 external always surfaces `Some(t)`
                        // and `defined(ospf.tag)` is true even when the tag is
                        // zero; the v3 form's T bit distinguishes "no tag" from
                        // "tag of zero"
                        // - a v3 external without the T bit set
                        // reads as `0` / not defined.
                        "tag" => RouteFieldKind::OspfTag,
                        // RFC 2328 section A.4 `Advertising Router` field /
                        // RFC 5340 section A.4 the same field on every v3
                        // LSA - the 32-bit OSPF Router-ID of the
                        // router that originated the LSA the route
                        // was computed from (the Router-LSA's
                        // advertising router for intra-area stub
                        // routes; the Network-LSA's advertising
                        // router - the DR - for intra-area transit
                        // routes; the summary-LSA's advertising
                        // router - the ABR - for inter-area routes;
                        // the AS-external-LSA's advertising router
                        // - the ASBR - for external routes). BIRD
                        // spells it `ospf_router_id`; the BIRD
                        // translator renames it to `ospf.router_id`.
                        // Read-only; surfaces as an `Int` (`0` when
                        // the route carries no OSPF router-id
                        // attribute - a non-OSPF route, or an OSPF
                        // route whose computation could not identify
                        // the originating LSA's advertising router
                        // - so the canonical idiom
                        // `if defined(ospf.router_id) &&
                        // ospf.router_id == 192.0.2.1 then accept;`
                        // no-ops on non-OSPF routes the same way it
                        // does in BIRD). RFC 2328 section 3.1.b recommends
                        // a non-zero Router-ID but does not forbid
                        // 0.0.0.0, so an OSPF route with Router-ID
                        // 0.0.0.0 reads as `0` and
                        // `defined(ospf.router_id)` is true.
                        "router_id" => RouteFieldKind::OspfRouterId,
                        other => {
                            return Err(self.err(
                                field_tok.span,
                                ParseErrorKind::UnknownOspfField(other.to_string()),
                            ));
                        }
                    },
                    other => {
                        return Err(self.err(
                            field_tok.span,
                            ParseErrorKind::UnexpectedToken {
                                expected: "ospf field name",
                                found: other.clone(),
                            },
                        ));
                    }
                };
                self.advance();
                RouteField::new(kind)
            }
            TokenKind::Babel => {
                self.advance();
                self.expect(TokenKind::Dot, "`.`")?;
                let field_tok = self.peek().cloned();
                let Some(field_tok) = field_tok else {
                    return Err(self.err(tok.span, ParseErrorKind::UnexpectedEof));
                };
                let kind = match field_tok.kind {
                    TokenKind::Ident(s) => match s.as_str() {
                        // RFC 8966 section 3.2 + section 3.4.3 - the route's
                        // primary Babel metric (the value the
                        // Update TLV advertised, folded into
                        // `route.preference.metric` by the Babel
                        // route computation after applying the
                        // receiver-side link cost - the field the
                        // decision process ranks against,
                        // lowest-metric feasible route wins per
                        // RFC 8966 section 3.5.1). BIRD spells it
                        // `babel_metric`; the BIRD translator
                        // renames it to `babel.metric`. Read-only;
                        // surfaces as an `Int` (`0` when the route
                        // is not Babel, so the canonical idiom
                        // `if babel.metric > 100 then reject;`
                        // no-ops on non-Babel routes the same way
                        // it does in BIRD).
                        "metric" => RouteFieldKind::BabelMetric,
                        // RFC 8966 section 3.2 + section 4.6.9 - the route's
                        // 16-bit unsigned Babel sequence number
                        // (the source's sequence number the
                        // feasibility machinery ranks against
                        // per RFC 8966 section 3.4.2). BIRD spells it
                        // `babel_seqno`; the BIRD translator
                        // renames it to `babel.seqno`. Read-only;
                        // surfaces as an `Int` (`0` when the
                        // route is not Babel, mirroring BIRD's
                        // eattr default for an unattached
                        // `babel_seqno` reference). The
                        // `defined(babel.seqno)` predicate
                        // distinguishes "non-Babel route" from
                        // "Babel route with seqno 0" via
                        // `has_seqno`.
                        "seqno" => RouteFieldKind::BabelSeqno,
                        // RFC 8966 section 3.2 + section 4.6.8 - the route's
                        // 64-bit Babel Router-ID (the EUI-64-style
                        // value the route's source claims;
                        // carried in every Update TLV's Router-Id
                        // TLV so the receiver pairs the route
                        // with its source). BIRD spells it
                        // `babel_router_id`; the BIRD translator
                        // renames it to `babel.router_id`.
                        // Read-only; surfaces as an `Int` (`0`
                        // when the route is not Babel, mirroring
                        // BIRD's eattr default for an unattached
                        // `babel_router_id` reference - though
                        // BIRD stores the value as an opaque
                        // 8-byte bytestring under
                        // `EAF_TYPE_OPAQUE`, lr's DSL exposes it
                        // as a 64-bit `Int` for the canonical
                        // `defined(babel.router_id)` idiom and
                        // for direct equality against the
                        // route's i64-form literal). The
                        // `defined(babel.router_id)` predicate
                        // distinguishes "no attribute" from
                        // "attribute present but zero" via
                        // `has_router_id`.
                        "router_id" => RouteFieldKind::BabelRouterId,
                        other => {
                            return Err(self.err(
                                field_tok.span,
                                ParseErrorKind::UnknownBabelField(other.to_string()),
                            ));
                        }
                    },
                    other => {
                        return Err(self.err(
                            field_tok.span,
                            ParseErrorKind::UnexpectedToken {
                                expected: "babel field name",
                                found: other.clone(),
                            },
                        ));
                    }
                };
                self.advance();
                RouteField::new(kind)
            }
            _ => return Ok(None),
        };
        Ok(Some(field))
    }

    /// RFC 4271 section 5.1.7 - parse the `bgp.aggregator.<field>` surface.
    /// The `bgp.aggregator` prefix has already been consumed by
    /// [`try_parse_route_field`]; this method reads the remaining
    /// `.field` tail (`asn` or `speaker`) and dispatches to the
    /// matching [`RouteFieldKind`]. Always compiled - the AGGREGATOR
    /// attribute is a standard well-known attribute with no feature
    /// gate.
    fn parse_aggregator_field(
        &mut self,
        bgp_span: crate::filter::span::Span,
    ) -> Result<RouteField, ParseError> {
        // Consume the `aggregator` identifier.
        self.advance();
        self.expect(TokenKind::Dot, "`.`")?;
        let field_tok = self.peek().cloned();
        let Some(field_tok) = field_tok else {
            return Err(self.err(bgp_span, ParseErrorKind::UnexpectedEof));
        };
        let TokenKind::Ident(field) = &field_tok.kind else {
            return Err(self.err(
                field_tok.span,
                ParseErrorKind::UnexpectedToken {
                    expected: "aggregator field name (asn, speaker)",
                    found: field_tok.kind.clone(),
                },
            ));
        };
        let kind = match field.as_str() {
            "asn" => RouteFieldKind::BgpAggregatorAsn,
            "speaker" => RouteFieldKind::BgpAggregatorSpeaker,
            other => {
                return Err(self.err(
                    field_tok.span,
                    ParseErrorKind::UnknownBgpField(format!("bgp.aggregator.{other}")),
                ));
            }
        };
        self.advance();
        Ok(RouteField::new(kind))
    }

    /// parse the `bgp.lrxp.<class>.<field>` surface (and
    /// the two bare predicates `bgp.lrxp.verified` /
    /// `bgp.lrxp.partial_transit`). The `bgp.lrxp` prefix has already
    /// been consumed by [`try_parse_route_field`]; this method reads
    /// the remaining `.segment` tail and dispatches to the matching
    /// [`RouteFieldKind`]. Only compiled when the `exchange-plane`
    /// feature is on - the `lrxp` arm in `try_parse_route_field` is
    /// itself feature-gated, so a feature-less build rejects
    /// `bgp.lrxp.*` at parse time with `UnknownBgpField("lrxp")`.
    #[cfg(feature = "exchange-plane")]
    fn parse_lrxp_field(
        &mut self,
        bgp_span: crate::filter::span::Span,
    ) -> Result<RouteField, ParseError> {
        // Consume the `lrxp` identifier.
        self.advance();
        self.expect(TokenKind::Dot, "`.`")?;
        let class_tok = self.peek().cloned();
        let Some(class_tok) = class_tok else {
            return Err(self.err(bgp_span, ParseErrorKind::UnexpectedEof));
        };
        let TokenKind::Ident(class) = &class_tok.kind else {
            return Err(self.err(
                class_tok.span,
                ParseErrorKind::UnexpectedToken {
                    expected: "lrxp class name (verified, partial_transit, hint, policy, origin)",
                    found: class_tok.kind.clone(),
                },
            ));
        };
        let kind = match class.as_str() {
            // Bare predicates - no further `.<field>`.
            "verified" => {
                self.advance();
                return Ok(RouteField::new(RouteFieldKind::LrxpVerified));
            }
            "partial_transit" => {
                self.advance();
                return Ok(RouteField::new(RouteFieldKind::LrxpPartialTransit));
            }
            // Three-segment paths - `bgp.lrxp.<class>.<field>`.
            "hint" | "policy" | "origin" => {
                self.advance();
                self.expect(TokenKind::Dot, "`.`")?;
                let field_tok = self.peek().cloned();
                let Some(field_tok) = field_tok else {
                    return Err(self.err(bgp_span, ParseErrorKind::UnexpectedEof));
                };
                let TokenKind::Ident(field) = &field_tok.kind else {
                    return Err(self.err(
                        field_tok.span,
                        ParseErrorKind::UnexpectedToken {
                            expected: "lrxp field name",
                            found: field_tok.kind.clone(),
                        },
                    ));
                };
                let k = match (class.as_str(), field.as_str()) {
                    ("hint", "rank") => RouteFieldKind::LrxpHintRank,
                    ("hint", "damp_fom") => RouteFieldKind::LrxpHintDampFom,
                    ("hint", "igp_cost") => RouteFieldKind::LrxpHintIgpCost,
                    ("policy", "role") => RouteFieldKind::LrxpPolicyRole,
                    ("policy", "import_digest") => RouteFieldKind::LrxpPolicyImportDigest,
                    ("policy", "export_digest") => RouteFieldKind::LrxpPolicyExportDigest,
                    ("origin", "origin_as") => RouteFieldKind::LrxpOriginAs,
                    ("origin", "max_valid_len") => RouteFieldKind::LrxpOriginMaxValidLen,
                    ("origin", "expiry") => RouteFieldKind::LrxpOriginExpiry,
                    _ => {
                        return Err(self.err(
                            field_tok.span,
                            ParseErrorKind::UnknownBgpField(format!(
                                "bgp.lrxp.{}.{}",
                                class, field
                            )),
                        ));
                    }
                };
                k
            }
            other => {
                return Err(self.err(
                    class_tok.span,
                    ParseErrorKind::UnknownBgpField(format!("bgp.lrxp.{other}")),
                ));
            }
        };
        self.advance();
        Ok(RouteField::new(kind))
    }

    // --- Expression parsing (Pratt) ---

    fn parse_expr(&mut self) -> Result<Expr, ParseError> {
        self.parse_binary(0)
    }

    fn parse_binary(&mut self, min_prec: u8) -> Result<Expr, ParseError> {
        let mut lhs = self.parse_unary()?;
        // The loop has multiple break paths inside the match (`_ => break`
        // and `if prec < min_prec { break; }`), so a `while let` form
        // would be less readable. Keep the explicit `loop`.
        #[allow(clippy::while_let_loop)]
        loop {
            // Peek the operator kind without cloning the whole token:
            // this frame stays live across the recursive descent, and
            // its stack slot is part of the recursion guard's budget.
            let op = match self.peek_kind() {
                Some(TokenKind::Plus) => BinaryOp::Add,
                Some(TokenKind::Minus) => BinaryOp::Sub,
                Some(TokenKind::Star) => BinaryOp::Mul,
                Some(TokenKind::Slash) => BinaryOp::Div,
                Some(TokenKind::Percent) => BinaryOp::Mod,
                Some(TokenKind::EqEq) => BinaryOp::Eq,
                Some(TokenKind::NotEq) => BinaryOp::Ne,
                Some(TokenKind::Lt) => BinaryOp::Lt,
                Some(TokenKind::LtEq) => BinaryOp::Le,
                Some(TokenKind::Gt) => BinaryOp::Gt,
                Some(TokenKind::GtEq) => BinaryOp::Ge,
                Some(TokenKind::AndAnd) => BinaryOp::And,
                Some(TokenKind::OrOr) => BinaryOp::Or,
                Some(TokenKind::Amp) => BinaryOp::BitAnd,
                Some(TokenKind::Pipe) => BinaryOp::BitOr,
                Some(TokenKind::Caret) => BinaryOp::BitXor,
                Some(TokenKind::Shl) => BinaryOp::Shl,
                Some(TokenKind::Shr) => BinaryOp::Shr,
                Some(TokenKind::Tilde) => BinaryOp::Match,
                Some(TokenKind::BangTilde) => BinaryOp::NotMatch,
                _ => break,
            };
            let prec = op.precedence();
            if prec < min_prec {
                break;
            }
            self.advance();
            let next_min = if op.right_associative() {
                prec
            } else {
                prec + 1
            };
            let rhs = self.parse_binary(next_min)?;
            let span = lhs.span().merge(rhs.span());
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, ParseError> {
        let tok_span = self.peek().map(|t| t.span).unwrap_or_default();
        let tok_kind = self.peek_kind().cloned();
        let Some(tok_kind) = tok_kind else {
            return Err(self.err(self.eof_span(), ParseErrorKind::UnexpectedEof));
        };
        // Guard the expression-recursion funnel. Every nested
        // expression (parens, set literals, unary chains, call args)
        // descends through `parse_binary` into `parse_unary`, so one
        // counter here bounds the whole expression grammar. See
        // `MAX_EXPR_DEPTH`.
        self.enter(tok_span)?;
        // The unary body is inlined here (not a separate function):
        // this frame sits on the stack once per nesting level of
        // every deep expression, and the debug-build stack margin of
        // the recursion guard is computed against this shape.
        let out = match tok_kind {
            TokenKind::Bang => {
                self.advance();
                let e = self.parse_unary()?;
                let span = tok_span.merge(e.span());
                Ok(Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(e),
                    span,
                })
            }
            TokenKind::Minus => {
                self.advance();
                let e = self.parse_unary()?;
                let span = tok_span.merge(e.span());
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(e),
                    span,
                })
            }
            _ => self.parse_postfix(),
        };
        self.leave();
        out
    }

    fn parse_postfix(&mut self) -> Result<Expr, ParseError> {
        let mut expr = self.parse_primary()?;
        // The span of the whole postfix chain (`a.b(c).d(e)`) -
        // extended by every `.` suffix in the loop below.
        let receiver_start = expr.span();
        // The loop has a `_ => break` inside the match, so a `while let`
        // form would be less readable. Keep the explicit `loop`.
        #[allow(clippy::while_let_loop)]
        loop {
            match self.peek_kind() {
                Some(TokenKind::Dot) => {
                    self.advance();
                    let method_tok = self.peek().cloned();
                    let Some(method_tok) = method_tok else {
                        return Err(self.err(self.eof_span(), ParseErrorKind::UnexpectedEof));
                    };
                    let method = match method_tok.kind {
                        TokenKind::Ident(s) => s,
                        other => {
                            return Err(self.err(
                                method_tok.span,
                                ParseErrorKind::UnexpectedToken {
                                    expected: "method name",
                                    found: other.clone(),
                                },
                            ));
                        }
                    };
                    self.advance();
                    let args = if matches!(self.peek_kind(), Some(TokenKind::LParen)) {
                        self.advance();
                        let mut v = Vec::new();
                        if !matches!(self.peek_kind(), Some(TokenKind::RParen)) {
                            v.push(self.parse_expr()?);
                            while matches!(self.peek_kind(), Some(TokenKind::Comma)) {
                                self.advance();
                                v.push(self.parse_expr()?);
                            }
                        }
                        self.expect(TokenKind::RParen, "`)`")?;
                        v
                    } else {
                        Vec::new()
                    };
                    expr = Expr::Method {
                        receiver: Box::new(expr),
                        method,
                        args,
                        span: receiver_start.merge(self.last_consumed_span()),
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr, ParseError> {
        let tok = self.peek().cloned();
        let Some(tok) = tok else {
            return Err(self.err(self.eof_span(), ParseErrorKind::UnexpectedEof));
        };
        match tok.kind {
            TokenKind::Int(n) => {
                self.advance();
                Ok(Expr::Lit(Value::Int(n), tok.span))
            }
            TokenKind::True => {
                self.advance();
                Ok(Expr::Lit(Value::Bool(true), tok.span))
            }
            TokenKind::False => {
                self.advance();
                Ok(Expr::Lit(Value::Bool(false), tok.span))
            }
            TokenKind::Str(s) => {
                self.advance();
                Ok(Expr::Lit(Value::Str(s), tok.span))
            }
            TokenKind::Ip(ip) => {
                self.advance();
                Ok(Expr::Lit(Value::Ip(ip), tok.span))
            }
            TokenKind::Prefix(p) => {
                self.advance();
                // Optional `{ge,le}` range - only valid inside a set
                // literal but we accept it here too for ergonomic use.
                if matches!(self.peek_kind(), Some(TokenKind::LBrace)) {
                    let brace_tok = self.peek().cloned().unwrap();
                    self.advance();
                    let start = self.pos;
                    while let Some(t) = self.tokens.get(self.pos) {
                        if matches!(t.kind, TokenKind::RBrace) {
                            break;
                        }
                        self.pos += 1;
                    }
                    let range_tokens: Vec<Token> = self.tokens[start..self.pos].to_vec();
                    let (ge, le) = parse_range_from_tokens(&range_tokens).map_err(|e| {
                        self.err(brace_tok.span, ParseErrorKind::InvalidPrefixRange(e))
                    })?;
                    // BIRD rejects an impossible range at parse time
                    // ("Invalid prefix set range"): a lower bound above
                    // the upper bound can never match, and a bound past
                    // the family's maximum prefix length is the same
                    // dead range wearing a wider number.
                    let family_max = if p.is_ipv4() { 32 } else { 128 };
                    for (label, bound) in [("ge", ge), ("le", le)] {
                        if let Some(b) = bound {
                            if b > family_max {
                                return Err(self.err(
                                    brace_tok.span,
                                    ParseErrorKind::InvalidPrefixRange(format!(
                                        "{label} {b} exceeds the family maximum {family_max}"
                                    )),
                                ));
                            }
                        }
                    }
                    if let (Some(lo), Some(hi)) = (ge, le) {
                        if lo > hi {
                            return Err(self.err(
                                brace_tok.span,
                                ParseErrorKind::InvalidPrefixRange(format!(
                                    "ge {lo} is above le {hi}"
                                )),
                            ));
                        }
                    }
                    self.expect(TokenKind::RBrace, "`}`")?;
                    let span = tok.span.merge(self.last_consumed_span());
                    Ok(Expr::PrefixSet {
                        prefix: p,
                        ge,
                        le,
                        span,
                    })
                } else {
                    Ok(Expr::PrefixSet {
                        prefix: p,
                        ge: None,
                        le: None,
                        span: tok.span,
                    })
                }
            }
            TokenKind::LParen => {
                self.advance();
                let e = self.parse_expr()?;
                self.expect(TokenKind::RParen, "`)`")?;
                Ok(e)
            }
            TokenKind::LBracket => {
                self.advance();
                let mut items = Vec::new();
                if !matches!(self.peek_kind(), Some(TokenKind::RBracket)) {
                    items.push(self.parse_set_item()?);
                    while matches!(self.peek_kind(), Some(TokenKind::Comma)) {
                        self.advance();
                        items.push(self.parse_set_item()?);
                    }
                }
                self.expect(TokenKind::RBracket, "`]`")?;
                let span = tok.span.merge(self.last_consumed_span());
                Ok(Expr::Set(items, span))
            }
            TokenKind::Ident(name) => {
                self.advance();
                if matches!(self.peek_kind(), Some(TokenKind::LParen)) {
                    self.advance();
                    let mut args = Vec::new();
                    if !matches!(self.peek_kind(), Some(TokenKind::RParen)) {
                        args.push(self.parse_expr()?);
                        while matches!(self.peek_kind(), Some(TokenKind::Comma)) {
                            self.advance();
                            args.push(self.parse_expr()?);
                        }
                    }
                    self.expect(TokenKind::RParen, "`)`")?;
                    let span = tok.span.merge(self.last_consumed_span());
                    // `defined(x)` / `exists(x)` are structural, not
                    // ordinary calls: the evaluator needs the argument
                    // *expression* (unevaluated) to decide presence.
                    if name == "defined" || name == "exists" {
                        if args.len() != 1 {
                            return Err(self.err(
                                tok.span,
                                ParseErrorKind::BadArgCount {
                                    name,
                                    got: args.len(),
                                },
                            ));
                        }
                        return Ok(Expr::Defined(
                            Box::new(args.into_iter().next().unwrap()),
                            span,
                        ));
                    }
                    Ok(Expr::Call { name, args, span })
                } else {
                    Ok(Expr::Var(name, tok.span))
                }
            }
            TokenKind::Net
            | TokenKind::Proto
            | TokenKind::Source
            | TokenKind::Bgp
            | TokenKind::Roa
            | TokenKind::Ospf
            | TokenKind::Babel => {
                let field = self.try_parse_route_field()?.ok_or_else(|| {
                    self.err(
                        tok.span,
                        ParseErrorKind::UnexpectedToken {
                            expected: "route field",
                            found: tok.kind.clone(),
                        },
                    )
                })?;
                Ok(Expr::RouteField(field, tok.span))
            }
            TokenKind::Underscore => {
                // The AS-path wildcard token (both spellings, `_` and
                // `?`, per the grammar doc section 1.5). Lift to a `Var("_")`
                // which evaluates to `true` (section 3.4: the AS-path `~` is
                // a flat membership test with no separator pattern,
                // so a `_` element is accepted and skipped rather
                // than erroring).
                self.advance();
                Ok(Expr::Var("_".to_string(), tok.span))
            }
            other => Err(self.err(
                tok.span,
                ParseErrorKind::UnexpectedToken {
                    expected: "expression",
                    found: other.clone(),
                },
            )),
        }
    }

    fn parse_set_item(&mut self) -> Result<Expr, ParseError> {
        // A set item can be a prefix, an integer, a community pair
        // (`asn:value`), or an `_` wildcard. The primary parser
        // handles prefixes and integers; communities are detected
        // by the `:` after an integer literal.
        let tok_span = self.peek().map(|t| t.span).unwrap_or_default();
        let tok_kind = self.peek_kind().cloned();
        let Some(tok_kind) = tok_kind else {
            return Err(self.err(self.eof_span(), ParseErrorKind::UnexpectedEof));
        };
        // Large community triple FIRST: `int : int : int` (RFC 8092;
        // roadmap D3.2 syntax `bgp.large_communities += [ 64512:100:200 ]`).
        // The pair arm below would otherwise swallow `a:b` from the
        // triple and leave `:c` dangling.
        if matches!(tok_kind, TokenKind::Int(_))
            && matches!(
                self.tokens.get(self.pos + 1).map(|t| &t.kind),
                Some(TokenKind::Colon)
            )
            && matches!(
                self.tokens.get(self.pos + 2).map(|t| &t.kind),
                Some(TokenKind::Int(_))
            )
            && matches!(
                self.tokens.get(self.pos + 3).map(|t| &t.kind),
                Some(TokenKind::Colon)
            )
            && matches!(
                self.tokens.get(self.pos + 4).map(|t| &t.kind),
                Some(TokenKind::Int(_))
            )
        {
            let comps: Vec<i64> = (0..3)
                .map(
                    |i| match self.tokens.get(self.pos + i * 2).map(|t| &t.kind) {
                        Some(TokenKind::Int(n)) => *n,
                        _ => unreachable!("shape checked above"),
                    },
                )
                .collect();
            if !comps.iter().all(|n| (0..=u32::MAX as i64).contains(n)) {
                return Err(self.err(
                    tok_span,
                    ParseErrorKind::InvalidCommunity(format!(
                        "large community {}:{}:{} has a component out of u32 range",
                        comps[0], comps[1], comps[2]
                    )),
                ));
            }
            let triple_span = self
                .tokens
                .get(self.pos)
                .map(|t| t.span)
                .unwrap_or_default()
                .merge(
                    self.tokens
                        .get(self.pos + 4)
                        .map(|t| t.span)
                        .unwrap_or_default(),
                );
            self.pos += 5; // 3 ints + 2 colons
            return Ok(Expr::Lit(
                Value::LargeCommunities(vec![(comps[0] as u32, comps[1] as u32, comps[2] as u32)]),
                triple_span,
            ));
        }
        // Community pair: `int : int`, plus the wildcard forms
        // `int : *`, `* : int`, `* : *` used by delete / filter
        // patterns (BIRD `f_pair` semantics - `None` = wildcard).
        let wildcard_asn = matches!(tok_kind, TokenKind::Star);
        if (matches!(tok_kind, TokenKind::Int(_)) || wildcard_asn)
            && matches!(
                self.tokens.get(self.pos + 1).map(|t| &t.kind),
                Some(TokenKind::Colon)
            )
        {
            let asn_tok = self.advance().cloned().unwrap();
            self.advance(); // colon
            let val_tok = self.peek().cloned();
            let Some(val_tok) = val_tok else {
                return Err(self.err(
                    asn_tok.span,
                    ParseErrorKind::InvalidCommunity("(missing value)".to_string()),
                ));
            };
            // Value component: integer, or `*` wildcard.
            let val: Option<u16> = match val_tok.kind {
                TokenKind::Int(n) if (0..=u16::MAX as i64).contains(&n) => Some(n as u16),
                TokenKind::Star => None,
                _ => {
                    return Err(self.err(
                        val_tok.span,
                        ParseErrorKind::InvalidCommunity(format!(
                            "expected integer value or '*', found {:?}",
                            val_tok.kind
                        )),
                    ));
                }
            };
            self.advance();
            // ASN component: integer within the two octets an RFC 1997
            // community carries, or the `*` wildcard that opened the
            // pattern. An ASN past 65535 is rejected at parse time:
            // no well-known community can hold it (the wire form is
            // two octets), so a match with the pattern could never
            // fire and an assignment of it could never land - the
            // spelling is dead in both directions, and failing it at
            // parse surfaces the mistake at `config check` instead of
            // as a filter that silently passes or drops everything.
            let asn: Option<u32> = match (asn_tok.kind, wildcard_asn) {
                (TokenKind::Star, true) => None,
                (TokenKind::Int(asn), false) => {
                    if asn > u16::MAX as i64 {
                        let val_text = match val {
                            Some(v) => v.to_string(),
                            None => "*".to_string(),
                        };
                        return Err(self.err(
                            asn_tok.span,
                            ParseErrorKind::InvalidCommunity(format!(
                                "{asn}:{val_text} - the AS half of an RFC 1997 \
                                 community is at most 65535"
                            )),
                        ));
                    }
                    Some(asn as u32)
                }
                _ => {
                    return Err(self.err(
                        asn_tok.span,
                        ParseErrorKind::InvalidCommunity("(mixed wildcard)".to_string()),
                    ));
                }
            };
            let span = asn_tok.span.merge(self.last_consumed_span());
            return Ok(Expr::Lit(Value::CommPattern { asn, val }, span));
        }
        // Extended community tuple (RFC 4360, BIRD syntax):
        // `(rt, <asn|ip>, <local>)` / `(ro, ...)` / `(soo, ...)`.
        // The global-administrator literal selects the wire form,
        // as BIRD's `f_new_ec_item` does: an IPv4 literal takes the
        // IPv4-address-specific form (RFC 4360 section 3.2), an integer
        // that fits two octets takes the two-octet-AS form (RFC 4360
        // section 3.1, with a four-byte local administrator) and a larger
        // integer takes the four-octet-AS form (RFC 5668 section 2). All
        // spell here are transitive - RT and RO are transitive
        // communities (RFC 4360 section 4/section 5).
        if matches!(tok_kind, TokenKind::LParen) {
            let save = self.pos;
            self.advance(); // (
            let name_tok = self.peek().cloned();
            if let Some(TokenKind::Ident(name)) = name_tok.map(|t| t.kind) {
                let subtype = match name.as_str() {
                    "rt" | "target" => 0x02u8,         // Route Target
                    "ro" | "soo" | "origin" => 0x03u8, // Route Origin / SoO
                    _ => {
                        self.pos = save;
                        return self.parse_expr();
                    }
                };
                self.advance(); // name
                if matches!(self.peek_kind(), Some(TokenKind::Comma)) {
                    self.advance();
                    // Global administrator: integer (AS) or IPv4.
                    let global_tok = self.peek().cloned();
                    let community_head = match global_tok.map(|t| t.kind) {
                        Some(TokenKind::Int(n)) if (0..=u32::MAX as i64).contains(&n) => {
                            if n <= u16::MAX as i64 {
                                // Two-octet AS specific, transitive
                                // (RFC 4360 section 3.1: the kind byte is
                                // 0x00; 0x40 would be the
                                // non-transitive spelling).
                                ExtendedCommunityHead::TwoOctetAs(n as u16)
                            } else {
                                // Four-octet AS specific, transitive
                                // (RFC 5668 section 2: the kind byte is
                                // 0x02; 0x42 would be the
                                // non-transitive spelling).
                                ExtendedCommunityHead::FourOctetAs(n as u32)
                            }
                        }
                        Some(TokenKind::Ip(IpAddr::V4(octets))) => {
                            // IPv4 specific, transitive (RFC 4360
                            // section 3.2: the kind byte is 0x01; 0x41
                            // would be the non-transitive spelling).
                            ExtendedCommunityHead::Ipv4(octets)
                        }
                        Some(TokenKind::Ip(IpAddr::V6(_))) => {
                            return Err(self.err(
                                tok_span,
                                ParseErrorKind::InvalidCommunity(
                                    "extended communities have no IPv6 administrator form"
                                        .to_string(),
                                ),
                            ));
                        }
                        _ => {
                            self.pos = save;
                            return self.parse_expr();
                        }
                    };
                    self.advance();
                    if matches!(self.peek_kind(), Some(TokenKind::Comma)) {
                        self.advance();
                        let local_tok = self.peek().cloned();
                        let local_span = local_tok.as_ref().map(|t| t.span).unwrap_or(tok_span);
                        let local = match local_tok.map(|t| t.kind) {
                            Some(TokenKind::Int(n)) if (0..=u32::MAX as i64).contains(&n) => {
                                n as u32
                            }
                            _ => {
                                return Err(self.err(
                                    tok_span,
                                    ParseErrorKind::InvalidCommunity(
                                        "extended community local part must be 0..=4294967295"
                                            .to_string(),
                                    ),
                                ));
                            }
                        };
                        self.advance();
                        if matches!(self.peek_kind(), Some(TokenKind::RParen)) {
                            self.advance(); // )
                            let span = tok_span.merge(self.last_consumed_span());
                            let community = match community_head {
                                ExtendedCommunityHead::TwoOctetAs(asn) => {
                                    ExtendedCommunity::two_octet_as(0x00, subtype, asn, local)
                                }
                                ExtendedCommunityHead::Ipv4(addr) => {
                                    if local > u16::MAX as u32 {
                                        return Err(self.err(
                                            local_span,
                                            ParseErrorKind::InvalidCommunity(
                                                "the IPv4 administrator form's local part must be 0..=65535"
                                                    .to_string(),
                                            ),
                                        ));
                                    }
                                    ExtendedCommunity::ipv4(0x01, subtype, addr, local as u16)
                                }
                                ExtendedCommunityHead::FourOctetAs(asn) => {
                                    if local > u16::MAX as u32 {
                                        return Err(self.err(
                                            local_span,
                                            ParseErrorKind::InvalidCommunity(
                                                "the four-octet AS form's local part must be 0..=65535"
                                                    .to_string(),
                                            ),
                                        ));
                                    }
                                    ExtendedCommunity::four_octet_as(
                                        0x02,
                                        subtype,
                                        asn,
                                        local as u16,
                                    )
                                }
                            };
                            return Ok(Expr::Lit(Value::ExtCommunities(vec![community]), span));
                        }
                    }
                }
            }
            // Not an extended-community tuple - rewind and parse as
            // a grouped expression.
            self.pos = save;
        }
        self.parse_expr()
    }
}

/// The global-administrator half of an extended-community tuple
/// literal - the literal's shape picks the RFC 4360 wire form, as
/// BIRD's `f_new_ec_item` picks `ec_as2` / `ec_ip4` / `ec_as4`.
enum ExtendedCommunityHead {
    /// An integer that fits two octets - the two-octet-AS form.
    TwoOctetAs(u16),
    /// An IPv4 literal - the IPv4-address-specific form.
    Ipv4([u8; 4]),
    /// A larger integer - the four-octet-AS form.
    FourOctetAs(u32),
}

/// Built-in function names the evaluator resolves in
/// `eval_call`. User functions must not
/// shadow these, and call validation accepts either set.
pub(crate) const BUILTIN_FUNCTIONS: &[&str] =
    &["len", "delete", "filter", "empty", "count", "first", "last"];

/// Compile-time call validation (D3.1): walk the statement tree and
/// reject `Call { name }` nodes that name neither a built-in nor a
/// declared user function. The error carries the offending call's
/// span so a typo fails with a position.
fn validate_calls(
    body: &FilterBody,
    user_functions: &std::collections::BTreeSet<String>,
    index: &LineIndex,
) -> Result<(), ParseError> {
    const MAX_DEPTH: u32 = 512;
    fn go_expr(e: &Expr, uf: &std::collections::BTreeSet<String>, d: u32) -> Result<(), Span> {
        if d > MAX_DEPTH {
            return Err(e.span());
        }
        match e {
            Expr::Call { name, args, span } => {
                if !BUILTIN_FUNCTIONS.contains(&name.as_str()) && !uf.contains(name) {
                    return Err(*span);
                }
                for a in args {
                    go_expr(a, uf, d + 1)?;
                }
                Ok(())
            }
            Expr::Defined(inner, _) => go_expr(inner, uf, d + 1),
            Expr::Method { receiver, args, .. } => {
                go_expr(receiver, uf, d + 1)?;
                for a in args {
                    go_expr(a, uf, d + 1)?;
                }
                Ok(())
            }
            Expr::Binary { lhs, rhs, .. } => {
                go_expr(lhs, uf, d + 1)?;
                go_expr(rhs, uf, d + 1)
            }
            Expr::Unary { expr, .. } => go_expr(expr, uf, d + 1),
            Expr::Set(items, _) => {
                for i in items {
                    go_expr(i, uf, d + 1)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    fn go_stmt(st: &Stmt, uf: &std::collections::BTreeSet<String>, d: u32) -> Result<(), Span> {
        if d > MAX_DEPTH {
            return Err(st.span());
        }
        match st {
            Stmt::If {
                cond, then, els, ..
            } => {
                go_expr(cond, uf, d + 1)?;
                go_stmt(then, uf, d + 1)?;
                if let Some(e) = els {
                    go_stmt(e, uf, d + 1)?;
                }
                Ok(())
            }
            Stmt::Case {
                scrutinee, arms, ..
            } => {
                go_expr(scrutinee, uf, d + 1)?;
                for arm in arms {
                    for pat in &arm.patterns {
                        go_expr(pat, uf, d + 1)?;
                    }
                    for s in &arm.body {
                        go_stmt(s, uf, d + 1)?;
                    }
                }
                Ok(())
            }
            Stmt::Let { value, .. } | Stmt::Assign { value, .. } => go_expr(value, uf, d + 1),
            Stmt::AssignRouteField { value, .. } | Stmt::AppendRouteField { value, .. } => {
                go_expr(value, uf, d + 1)
            }
            Stmt::Expr(e, _) => go_expr(e, uf, d + 1),
            Stmt::Block(body, _) => {
                for s in body {
                    go_stmt(s, uf, d + 1)?;
                }
                Ok(())
            }
            Stmt::Return(Some(e), _) => go_expr(e, uf, d + 1),
            Stmt::Return(None, _) | Stmt::Accept(_) | Stmt::Reject(..) => Ok(()),
        }
    }
    for st in &body.stmts {
        if let Err(span) = go_stmt(st, user_functions, 0) {
            let (line, col) = index.line_col(span.start);
            return Err(ParseError {
                span,
                line,
                col,
                kind: ParseErrorKind::UnknownFunctionCall,
            });
        }
    }
    Ok(())
}

/// Reconstruct a `(ge, le)` pair from the tokens between `{` and `}`.
///
/// The documented shape (docs/filter_dsl_grammar.md section 2.2) is
/// `INTEGER [ "," [ INTEGER ] ]` plus the omitted-lower-bound form:
/// `{N}` is sugar for `{N,N}`, `{N,}` leaves the upper bound open and
/// `{,M}` the lower, and a range carrying no bound at all (`{}` or
/// `{,}`) is rejected. A token that is not an integer where a bound
/// belongs is an error - a non-integer first token used to be
/// swallowed silently, so `10.0.0.0/8{foo,32}` parsed as the plain
/// `{,32}` range and `10.0.0.0/8{foo}` evaporated into a boundless
/// set.
fn parse_range_from_tokens(tokens: &[Token]) -> Result<(Option<u8>, Option<u8>), String> {
    if tokens.is_empty() {
        return Err("empty range".to_string());
    }
    let bound = |n: i64| -> Result<u8, String> {
        if !(0..=u8::MAX as i64).contains(&n) {
            return Err(format!("range bound {n} out of u8"));
        }
        Ok(n as u8)
    };
    let mut iter = tokens.iter();
    // The lower bound: an integer, or a leading comma (the `{,M}`
    // form with the lower bound omitted).
    let ge = match iter.next() {
        Some(Token {
            kind: TokenKind::Int(n),
            ..
        }) => Some(bound(*n)?),
        Some(Token {
            kind: TokenKind::Comma,
            ..
        }) => None,
        Some(other) => {
            return Err(format!("expected a length bound, found {:?}", other.kind));
        }
        None => unreachable!("the empty-token case returned above"),
    };
    // With a lower bound present: `{N}` pins both ends; `{N,` and
    // `{N,M` continue past the comma. With the lower bound omitted,
    // the upper bound must follow immediately (`{,M}`) - a lone comma
    // (`{,}`) carries no bound at all.
    match (ge, iter.next()) {
        (Some(n), None) => return Ok((Some(n), Some(n))),
        (None, None) => return Err("a range needs at least one bound".to_string()),
        (
            Some(_),
            Some(Token {
                kind: TokenKind::Comma,
                ..
            }),
        ) => {}
        (
            None,
            Some(Token {
                kind: TokenKind::Int(n),
                ..
            }),
        ) => {
            let le = bound(*n)?;
            if iter.next().is_some() {
                return Err("trailing tokens after range".to_string());
            }
            return Ok((None, Some(le)));
        }
        (Some(_), Some(other)) => {
            return Err(format!("expected `,`, found {:?}", other.kind));
        }
        (None, Some(other)) => {
            return Err(format!("expected a length bound, found {:?}", other.kind));
        }
    }
    // The optional upper bound after the comma (`{N,}` leaves it
    // open).
    match iter.next() {
        Some(Token {
            kind: TokenKind::Int(n),
            ..
        }) => {
            let le = bound(*n)?;
            if iter.next().is_some() {
                return Err("trailing tokens after range".to_string());
            }
            Ok((ge, Some(le)))
        }
        None => Ok((ge, None)),
        Some(other) => Err(format!("expected a length bound, found {:?}", other.kind)),
    }
}

#[cfg(test)]
#[path = "parser_tests.rs"]
mod tests;
