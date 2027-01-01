//! AST types for the BIRD-like filter DSL.
//!
//! The AST is the contract between the parser and the evaluator.
//! Every node is `Clone + Send + Sync` so a compiled [`Filter`] can
//! be shared across sessions.

use core::fmt;

use lr_bgp::path::communities::ExtendedCommunity;
use lr_core::addr::{Asn, IpAddr, Prefix};
use lr_core::rib::Protocol;

use crate::filter::eval::RoaStateLit;
use crate::filter::span::{LineIndex, Span};

/// A compiled filter: its name (referenced by `[[peer]] import_filter`
/// / `export_filter`) and the body AST.
#[derive(Debug, Clone)]
pub struct Filter {
    /// Filter name - the key the operator references from peers.
    pub name: String,
    /// Body - the top-level statement list.
    pub body: FilterBody,
    /// User-defined functions declared before the
    /// body. BIRD-syntax `function name(params) { ... }`; callable
    /// from anywhere in this filter.
    pub functions: Vec<FunctionDecl>,
    /// Byte-offset -> (line, col) translation table for the source
    /// this filter was parsed from. Carried so evaluation-time errors
    /// (which only have spans) can render `line:col` without keeping
    /// the source text alive.
    pub line_index: LineIndex,
}

/// A user-defined function: `function name(a, b) -> ret { ... }`.
/// The DSL is dynamically typed, so `return_type` is documentation -
/// parsed when present, never enforced.
#[derive(Debug, Clone)]
pub struct FunctionDecl {
    pub name: String,
    /// Formal parameter names. Arguments bind positionally.
    pub params: Vec<String>,
    /// Optional `-> type` annotation. Documentation only.
    pub return_type: Option<String>,
    pub body: FilterBody,
}

/// A list of statements executed in order; the first `accept` /
/// `reject` exits with that verdict, otherwise the filter falls
/// through (returns [`crate::filter::eval::EvalResult::Fallthrough`]).
#[derive(Debug, Clone, Default)]
pub struct FilterBody {
    pub stmts: Vec<Stmt>,
}

/// A statement - the imperative side of the DSL.
///
/// Every variant carries the byte [`Span`] of the source it was
/// parsed from (first token through last token). Spans feed
/// evaluation-time diagnostics and are ignored by the AST's
/// structural equality.
#[derive(Debug, Clone)]
pub enum Stmt {
    /// `if cond { ... }` or `if cond { ... } else { ... }`.
    If {
        cond: Expr,
        then: Box<Stmt>,
        els: Option<Box<Stmt>>,
        span: Span,
    },
    /// `case expr { pat => stmt; ... default => stmt; }`.
    Case {
        scrutinee: Expr,
        arms: Vec<CaseArm>,
        span: Span,
    },
    /// `let name = expr;` - introduce a new variable in scope.
    Let {
        name: String,
        value: Expr,
        span: Span,
    },
    /// `name = expr;` - reassign a variable introduced by `let`.
    Assign {
        name: String,
        value: Expr,
        span: Span,
    },
    /// `route.attr = expr;` - write a settable route attribute.
    AssignRouteField {
        field: RouteField,
        value: Expr,
        span: Span,
    },
    /// `route.attr += expr;` - append to a settable list-like
    /// attribute (currently only `bgp.communities`).
    AppendRouteField {
        field: RouteField,
        value: Expr,
        span: Span,
    },
    /// `expr;` - evaluate the expression for side effects (e.g. a
    /// method call like `bgp.as_path.prepend(65001)`).
    Expr(Expr, Span),
    /// A nested block `{ ... }` - introduces a new scope.
    Block(Vec<Stmt>, Span),
    /// `return expr;` / `return;` - exit the enclosing user-defined
    /// function with the value (bare `return;` and falling off the
    /// end of a body yield `false`). At filter top level `return`
    /// terminates the filter without a verdict (Fallthrough).
    Return(Option<Expr>, Span),
    /// `accept;` - terminate the filter with `Accept`.
    Accept(Span),
    /// `reject;` or `reject "reason";` - terminate with `Reject(reason)`.
    Reject(Option<Expr>, Span),
}

impl Stmt {
    /// The source span of this statement.
    pub fn span(&self) -> Span {
        match self {
            Stmt::If { span, .. }
            | Stmt::Case { span, .. }
            | Stmt::Let { span, .. }
            | Stmt::Assign { span, .. }
            | Stmt::AssignRouteField { span, .. }
            | Stmt::AppendRouteField { span, .. }
            | Stmt::Expr(_, span)
            | Stmt::Block(_, span)
            | Stmt::Return(_, span)
            | Stmt::Accept(span)
            | Stmt::Reject(_, span) => *span,
        }
    }
}

/// One arm of a `case` statement: the pattern(s) and the body.
#[derive(Debug, Clone)]
pub struct CaseArm {
    /// Pattern values; `None` means the `default` arm. Multiple
    /// patterns separated by `,` share one body.
    pub patterns: Vec<Expr>,
    pub body: Vec<Stmt>,
}

/// An expression - the functional side of the DSL.
///
/// Every variant carries the byte [`Span`] of the source it was
/// parsed from. Spans feed evaluation-time diagnostics; the
/// hand-written `PartialEq`/`Eq` impls ignore them so structural
/// equality (proptests, peephole goldens) stays span-blind.
#[derive(Debug, Clone)]
pub enum Expr {
    /// A literal value: integer, string, IP, prefix, boolean, ASN.
    Lit(Value, Span),
    /// A variable reference - looked up in the current scope.
    Var(String, Span),
    /// A route field access: `net`, `bgp.local_pref`, `proto`, etc.
    RouteField(RouteField, Span),
    /// A function call: `name(arg, arg, ...)`.
    Call {
        name: String,
        args: Vec<Expr>,
        span: Span,
    },
    /// `defined(expr)` / `exists(expr)` - true when the inner route
    /// attribute is present on the route or the variable exists in
    /// scope. Unlike a plain read, `defined` never collapses an
    /// absent attribute to its default (0 / false / empty): BIRD
    /// policies need to distinguish "unset" from "set to zero".
    Defined(Box<Expr>, Span),
    /// A method call: `obj.method(arg, arg, ...)`. Used for
    /// `bgp.as_path.prepend(...)`, `bgp.communities.add(...)`.
    Method {
        receiver: Box<Expr>,
        method: String,
        args: Vec<Expr>,
        span: Span,
    },
    /// Binary operator application: `a + b`, `a == b`, `a && b`, etc.
    Binary {
        op: BinaryOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
        span: Span,
    },
    /// Unary operator application: `!x`, `-x`.
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
        span: Span,
    },
    /// A set literal: `[ 10.0.0.0/8, 192.0.2.0/24 ]`. Used with
    /// `~` for prefix / AS-path / community membership.
    Set(Vec<Expr>, Span),
    /// A prefix with optional range: `10.0.0.0/8{16,24}`. The
    /// range is `[ge, le]` - BIRD's `{minlen, maxlen}` syntax. A
    /// missing bound opens the range: no `ge` starts at the prefix's
    /// own length, no `le` runs to the family maximum, so a bare
    /// item (`10.0.0.0/8`) covers the prefix and every
    /// more-specific - the opposite of BIRD's own plain item, which
    /// is an exact-length match (see `docs/filter_dsl_grammar.md`
    /// section 3.4 and the BIRD translator's prefix-set pass, which pins a
    /// translated plain BIRD item to `{len,len}` for exactly that
    /// reason).
    PrefixSet {
        prefix: Prefix,
        ge: Option<u8>,
        le: Option<u8>,
        span: Span,
    },
}

impl Expr {
    /// The source span of this expression.
    pub fn span(&self) -> Span {
        match self {
            Expr::Lit(_, span)
            | Expr::Var(_, span)
            | Expr::RouteField(_, span)
            | Expr::Defined(_, span)
            | Expr::Set(_, span) => *span,
            Expr::Call { span, .. }
            | Expr::Method { span, .. }
            | Expr::Binary { span, .. }
            | Expr::Unary { span, .. }
            | Expr::PrefixSet { span, .. } => *span,
        }
    }
}

/// Structural equality for [`Expr`]: spans are position metadata,
/// not semantics, so two expressions are equal iff their content
/// (kinds, literals, children) matches. This keeps the peephole
/// golden tables and the proptest oracles span-blind.
impl PartialEq for Expr {
    fn eq(&self, other: &Self) -> bool {
        use Expr as E;
        match (self, other) {
            (E::Lit(a, _), E::Lit(b, _)) => a == b,
            (E::Var(a, _), E::Var(b, _)) => a == b,
            (E::RouteField(a, _), E::RouteField(b, _)) => a == b,
            (
                E::Call {
                    name: na, args: aa, ..
                },
                E::Call {
                    name: nb, args: ab, ..
                },
            ) => na == nb && aa == ab,
            (E::Defined(a, _), E::Defined(b, _)) => a == b,
            (
                E::Method {
                    receiver: ra,
                    method: ma,
                    args: aa,
                    ..
                },
                E::Method {
                    receiver: rb,
                    method: mb,
                    args: ab,
                    ..
                },
            ) => ra == rb && ma == mb && aa == ab,
            (
                E::Binary {
                    op: oa,
                    lhs: la,
                    rhs: ra,
                    ..
                },
                E::Binary {
                    op: ob,
                    lhs: lb,
                    rhs: rb,
                    ..
                },
            ) => oa == ob && la == lb && ra == rb,
            (
                E::Unary {
                    op: oa, expr: ea, ..
                },
                E::Unary {
                    op: ob, expr: eb, ..
                },
            ) => oa == ob && ea == eb,
            (E::Set(a, _), E::Set(b, _)) => a == b,
            (
                E::PrefixSet {
                    prefix: pa,
                    ge: ga,
                    le: la,
                    ..
                },
                E::PrefixSet {
                    prefix: pb,
                    ge: gb,
                    le: lb,
                    ..
                },
            ) => pa == pb && ga == gb && la == lb,
            _ => false,
        }
    }
}

impl Eq for Expr {}

/// A literal value - what every expression reduces to at evaluation
/// time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// 64-bit signed integer - covers BGP local-pref, MED, prefix
    /// lengths, AS numbers (the DSL treats AS as integers; the
    /// evaluator narrows to u32 when calling into `lr-bgp`).
    Int(i64),
    /// Boolean - `true` / `false`.
    Bool(bool),
    /// String literal - e.g. a reject reason or a protocol name.
    Str(String),
    /// An IP address - `bgp.next_hop`, `bgp.local_address`, etc.
    Ip(IpAddr),
    /// A prefix - `net`, `prefix.set`, etc.
    Prefix(Prefix),
    /// A prefix-set *pattern* element - `10.0.0.0/8{16,24}` with its
    /// range constraint, so the `{ge,le}` bounds survive the trip
    /// through a variable (`let s = [ 10.0.0.0/8{16,24} ]; net ~ s`).
    /// Evaluating to a bare [`Value::Prefix`] dropped the range, and
    /// the membership test then covered every more-specific prefix -
    /// the pattern's spelled bounds must gate the scrutinee's length.
    PrefixSet {
        prefix: Prefix,
        ge: Option<u8>,
        le: Option<u8>,
    },
    /// An ASN - `bgp.as_path.first`, `bgp.origin`, etc.
    Asn(Asn),
    /// An AS_PATH - a flat sequence of AS numbers (sets flattened).
    AsPath(Vec<Asn>),
    /// A community set - list of `(asn, value)` pairs.
    Communities(Vec<(Asn, u16)>),
    /// One community *pattern* element from a set literal used by
    /// `delete` / `filter`: `65000:*`, `*:100` or `*:*`. `None`
    /// component = wildcard (BIRD `filter/config.Y` `f_pair` patterns).
    CommPattern { asn: Option<u32>, val: Option<u16> },
    /// A large-community set (RFC 8092) - `(global, data1, data2)`
    /// triples, e.g. `bgp.large_communities += [ 64512:100:200 ]`.
    LargeCommunities(Vec<(u32, u32, u32)>),
    /// An extended-community set (RFC 4360) - typed records, e.g.
    /// `bgp.ext_communities += [ (rt, 64512, 100) ]`. The tuple
    /// spelling in the source selects the wire form (two-octet AS,
    /// IPv4 or four-octet AS, as BIRD's `f_new_ec_item` does), and
    /// matching is wire-exact on the whole 8-byte record.
    ExtCommunities(Vec<ExtendedCommunity>),
    /// A generic set - used for prefix sets and AS-path sets in
    /// membership tests (`net ~ [ 10.0.0.0/8, 192.0.2.0/24 ]`).
    /// Each element retains its original type (Prefix, Asn, Int).
    Set(Vec<Value>),
    /// A protocol kind - `proto == "bgp"`.
    Protocol(Protocol),
    /// A ROA state - `roa.state`.
    RoaState(RoaStateLit),
}

impl Value {
    /// Type name used in error messages.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Int(_) => "int",
            Value::Bool(_) => "bool",
            Value::Str(_) => "string",
            Value::Ip(_) => "ip",
            Value::Prefix(_) => "prefix",
            Value::PrefixSet { .. } => "prefix-set",
            Value::Asn(_) => "asn",
            Value::AsPath(_) => "as-path",
            Value::Communities(_) => "community-set",
            Value::CommPattern { .. } => "community-pattern",
            Value::LargeCommunities(_) => "large-community-set",
            Value::ExtCommunities(_) => "ext-community-set",
            Value::Set(_) => "set",
            Value::Protocol(_) => "protocol",
            Value::RoaState(_) => "roa-state",
        }
    }

    /// Truthiness for `if` conditions and `&&` / `||`. `int != 0`,
    /// `bool`, non-empty `string`/`as-path`/`community-set`/`set`,
    /// any `ip`/`prefix`/`asn`/`protocol`/`roa-state` are truthy.
    pub fn truthy(&self) -> bool {
        match self {
            Value::Int(i) => *i != 0,
            Value::Bool(b) => *b,
            Value::Str(s) => !s.is_empty(),
            Value::Ip(_)
            | Value::Prefix(_)
            | Value::PrefixSet { .. }
            | Value::Asn(_)
            | Value::Protocol(_) => true,
            Value::RoaState(_) => true,
            Value::AsPath(v) => !v.is_empty(),
            Value::Communities(v) => !v.is_empty(),
            Value::CommPattern { .. } => true,
            Value::LargeCommunities(v) => !v.is_empty(),
            Value::ExtCommunities(v) => !v.is_empty(),
            Value::Set(v) => !v.is_empty(),
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Int(i) => write!(f, "{i}"),
            Value::Bool(b) => write!(f, "{b}"),
            Value::Str(s) => write!(f, "\"{s}\""),
            Value::Ip(ip) => write!(f, "{ip}"),
            Value::Prefix(p) => write!(f, "{p}"),
            Value::PrefixSet { prefix, ge, le } => {
                write!(f, "{prefix}")?;
                if ge.is_some() || le.is_some() {
                    write!(f, "{{")?;
                    match (ge, le) {
                        (Some(g), Some(l)) => write!(f, "{g},{l}"),
                        (Some(g), None) => write!(f, "{g},"),
                        (None, Some(l)) => write!(f, ",{l}"),
                        (None, None) => Ok(()),
                    }?;
                    write!(f, "}}")?;
                }
                Ok(())
            }
            Value::Asn(a) => write!(f, "AS{}", a.0),
            Value::AsPath(v) => {
                write!(f, "[")?;
                for (i, a) in v.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "AS{}", a.0)?;
                }
                write!(f, "]")
            }
            Value::Communities(v) => {
                write!(f, "[")?;
                for (i, (asn, val)) in v.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "{}:{}", asn.0, val)?;
                }
                write!(f, "]")
            }
            Value::CommPattern { asn, val } => {
                let show = |o: Option<u64>| match o {
                    Some(n) => n.to_string(),
                    None => "*".to_string(),
                };
                write!(
                    f,
                    "{}:{}",
                    show(asn.map(|a| a as u64)),
                    show(val.map(|v| v as u64))
                )
            }
            Value::LargeCommunities(v) => {
                write!(f, "[")?;
                for (i, (g, d1, d2)) in v.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "{g}:{d1}:{d2}")?;
                }
                write!(f, "]")
            }
            Value::ExtCommunities(v) => {
                write!(f, "[")?;
                for (i, c) in v.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "{c}")?;
                }
                write!(f, "]")
            }
            Value::Set(v) => {
                write!(f, "[")?;
                for (i, x) in v.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "{x}")?;
                }
                write!(f, "]")
            }
            Value::Protocol(p) => write!(f, "{:?}", p),
            Value::RoaState(s) => write!(f, "{}", s.as_str()),
        }
    }
}

/// A binary operator. Precedence follows the BIRD filter grammar:
/// `||` < `&&` < `==`/`!=` < `<`/`<=`/`>`/`>=`/`~` < `|` < `^` < `&`
/// < `<<`/`>>` < `+`/`-` < `*`/`/`/`%`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    /// `==` - equality.
    Eq,
    /// `!=` - inequality.
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    /// `&&` - logical AND (short-circuit).
    And,
    /// `||` - logical OR (short-circuit).
    Or,
    /// `&` - bitwise AND on integers.
    BitAnd,
    /// `|` - bitwise OR on integers.
    BitOr,
    /// `^` - bitwise XOR on integers.
    BitXor,
    /// `<<` - left shift.
    Shl,
    /// `>>` - arithmetic right shift.
    Shr,
    /// `~` - set membership / regex match.
    Match,
    /// `!~` - negation of `~`.
    NotMatch,
}

impl BinaryOp {
    /// Precedence level - higher binds tighter. Matches BIRD's
    /// `filter/config.Y` rule layering.
    pub fn precedence(self) -> u8 {
        match self {
            BinaryOp::Or => 1,
            BinaryOp::And => 2,
            BinaryOp::Eq | BinaryOp::Ne => 3,
            BinaryOp::Lt
            | BinaryOp::Le
            | BinaryOp::Gt
            | BinaryOp::Ge
            | BinaryOp::Match
            | BinaryOp::NotMatch => 4,
            BinaryOp::BitOr => 5,
            BinaryOp::BitXor => 6,
            BinaryOp::BitAnd => 7,
            BinaryOp::Shl | BinaryOp::Shr => 8,
            BinaryOp::Add | BinaryOp::Sub => 9,
            BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => 10,
        }
    }

    /// Right-associative operators (currently none - the DSL has no
    /// `**` exponent). Left-associativity is the default in
    /// [`crate::filter::parser::Parser::parse_binary`].
    pub fn right_associative(self) -> bool {
        false
    }
}

/// Unary operators: `!` (logical not) and `-` (numeric negation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Not,
    Neg,
}

/// A route field reference - what `bgp.local_pref`, `net`,
/// `bgp.as_path`, etc. compile down to. The evaluator matches on
/// this enum to dispatch to the typed accessor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteField {
    pub kind: RouteFieldKind,
}

impl RouteField {
    pub const fn new(kind: RouteFieldKind) -> Self {
        Self { kind }
    }
}

/// The kind of a route field. The other variants directly name the
/// field; assignment is restricted by the parser to the settable
/// subset (see [`RouteFieldKind::is_settable`]).
///
/// `#[non_exhaustive]` allows new fields (e.g. `BgpPmsiTunnel`,
/// `LrxpVerified`, `LrxpPartialTransit`, `LrxpHintRank`,
/// `LrxpHintDampFom`, `UnknownOspfField`, `UnknownBabelField`) to
/// land on `main` between releases without forcing every
/// `match RouteFieldKind { ... }` site to grow a new arm at every
/// minor. The `Other` catch-all remains for forward-compat with
/// user-defined filter DSL extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RouteFieldKind {
    /// `net` - the route's prefix. Read-only.
    Net,
    /// `proto` - the route's protocol kind (BGP, OSPF, Babel, ...).
    /// Read-only.
    Proto,
    /// `source` - the route's source. Read-only.
    Source,
    /// `bgp.local_pref` - the BGP LOCAL_PREF path attribute.
    /// Settable via `bgp.local_pref = N;`.
    BgpLocalPref,
    /// `bgp.med` - the BGP MULTI_EXIT_DISC path attribute.
    /// Settable.
    BgpMed,
    /// `bgp.next_hop` - the BGP NEXT_HOP. Settable.
    BgpNextHop,
    /// `bgp.as_path` - the BGP AS_PATH (read-only as a sequence;
    /// use `bgp.as_path.prepend(asn)` to mutate).
    BgpAsPath,
    /// `bgp.communities` - the BGP community set. Appendable via
    /// `bgp.communities += [ asn:value ];`.
    BgpCommunities,
    /// `bgp.ext_communities` - the RFC 4360 extended-community set.
    BgpExtCommunities,
    /// `bgp.large_communities` - the RFC 8092 large-community set.
    BgpLargeCommunities,
    /// `bgp.origin` - the BGP ORIGIN attribute.
    BgpOrigin,
    /// `bgp.atomic_aggregate` - RFC 4271 section 5.1.6, a length-zero
    /// marker; `true` when present, `false` when absent. Read-only.
    BgpAtomicAggregate,
    /// `bgp.originator_id` - RFC 4456 section 8, the 4-byte BGP Identifier
    /// of the originator of a route-reflected route, surfaced as an
    /// `IpAddr::V4`. Read-only; `Bool(false)` when absent (mirrors
    /// `bgp.next_hop`'s absent representation so `defined()` is the
    /// presence probe).
    BgpOriginatorId,
    /// `bgp.cluster_list` - RFC 4456 section 8, the reflection-path
    /// sequence of 4-byte CLUSTER_IDs surfaced as a `Set` of
    /// `IpAddr::V4` values (the form BIRD's `clist` membership test
    /// `~` consumes). Read-only; an absent attribute reads as an
    /// empty `Set`.
    BgpClusterList,
    /// `bgp.otc` - RFC 9234 section 3.1, the 4-byte "Only To Customer"
    /// attribute carrying the AS number that last tagged the route
    /// for customer-only propagation. Read-only; surfaces as an
    /// `Int` (`0` when absent or set to zero). The
    /// `defined(bgp.otc)` predicate distinguishes "absent" from
    /// "set to zero" via `has_otc`.
    BgpOtc,
    /// `bgp.aigp` - RFC 7311, the Accumulated IGP Metric attribute
    /// (path attribute type 26, optional non-transitive). The value
    /// field is a TLV stream whose type-1 TLV carries an 8-byte
    /// accumulated metric; the field surfaces that metric as an
    /// `Int` (`0` when absent or set to zero, saturating to
    /// `i64::MAX` if the u64 wire value exceeds the signed DSL
    /// width). Read-only; the `defined(bgp.aigp)` predicate
    /// distinguishes "absent" from "set to zero" via `has_aigp`.
    BgpAigp,
    /// `bgp.aggregator.asn` - RFC 4271 section 5.1.7, the AS number of the
    /// BGP speaker that performed route aggregation. The attribute
    /// is optional transitive; the stored form is the canonical
    /// 4-byte-AS encoding (ingress reconciles AS4_AGGREGATOR, type
    /// 18, into the type-7 tag). Surfaces as an `Int` (`0` when
    /// absent or set to zero). Read-only; the
    /// `defined(bgp.aggregator.asn)` predicate distinguishes "absent"
    /// from "set to zero" via `has_aggregator`. Both `asn` and
    /// `speaker` are present together or absent together, so the
    /// presence probe is faithful on either field.
    BgpAggregatorAsn,
    /// `bgp.aggregator.speaker` - RFC 4271 section 5.1.7, the IPv4 address
    /// of the BGP speaker that performed route aggregation. Surfaces
    /// as an `IpAddr::V4` (`Bool(false)` sentinel when absent,
    /// mirroring `bgp.next_hop` / `bgp.originator_id` so a direct
    /// `==` comparison does not crash). Read-only; callers that need
    /// the presence distinction gate with `defined(bgp.aggregator.asn)`
    /// (the `speaker` field's own `defined()` reports the same
    /// presence, but `asn` is the canonical probe).
    BgpAggregatorSpeaker,
    /// `bgp.pmsi_tunnel` - RFC 6514 section 5, the P-Multicast Service
    /// Interface Tunnel attribute (path attribute type 22,
    /// optional transitive). The attribute carries the
    /// provider-tunnel binding a BGP UPDATE advertises for an
    /// MVPN auto-discovery route (Intra-AS I-PMSI, Inter-AS
    /// I-PMSI, S-PMSI, Leaf A-D). Read-only; surfaces as a
    /// `Bool` (`false` when absent, `true` when present,
    /// mirroring BIRD's `EAF_TYPE_OPAQUE` + `T_ENUM_EMPTY`
    /// exposure so the canonical idiom
    /// `if defined(bgp.pmsi_tunnel) then reject;` translates
    /// faithfully). The `defined(bgp.pmsi_tunnel)` predicate
    /// distinguishes "absent" from "present but malformed" via
    /// `has_pmsi_tunnel`.
    BgpPmsiTunnel,
    /// `ospf.metric1` - RFC 2328 section 16 / RFC 5340 section 4.1, the primary
    /// OSPF metric (the SPF cost for intra-area and inter-area
    /// routes; the cost-plus-external-metric for type-1 external
    /// routes; the cost alone for type-2 external routes - the
    /// field the OSPF decision process ranks against). Read-only;
    /// surfaces as an `Int` (`0` when the route is not OSPF, so a
    /// BIRD-style `if ospf_metric1 > 100 then reject;` no-ops on
    /// non-OSPF routes the same way it does in BIRD). The
    /// `defined(ospf.metric1)` predicate distinguishes "non-OSPF
    /// route" from "OSPF route with metric 0" via `has_metric1`.
    /// BIRD spells it `ospf_metric1`; the BIRD translator renames
    /// it to `ospf.metric1`.
    OspfMetric1,
    /// `ospf.metric2` - RFC 2328 section 16.4 / RFC 5340 section 4.8.5, the
    /// type-2 external OSPF metric (the E-bit-set LSA metric the
    /// section 16.4 (6) type-2 preference ranks against - alone; the
    /// cost to the ASBR breaks the tie, and that cost lives in
    /// `ospf.metric1` for type-2 externals in lr's
    /// `preference.metric` model). Read-only; surfaces as an
    /// `Int` (`0` when the route is not a type-2 external - i.e.
    /// a non-OSPF route, an OSPF intra-area / inter-area route,
    /// or an OSPF type-1 external route - mirroring BIRD's eattr
    /// default for an unattached `ospf_metric2` reference). The
    /// `defined(ospf.metric2)` predicate distinguishes "not a
    /// type-2 external" from "type-2 external with metric 0"
    /// via `has_metric2`. BIRD spells it `ospf_metric2`; the
    /// BIRD translator renames it to `ospf.metric2`.
    OspfMetric2,
    /// `ospf.tag` - RFC 2328 section A.4.5 bullet h / RFC 3101 section 2.3 /
    /// RFC 5340 section A.4.7 T bit / RFC 8362 section 3.6 External-Prefix
    /// sub-TLV 3, the 32-bit external route tag carried in
    /// type-5 / type-7 AS-external-LSA bodies. Read-only;
    /// surfaces as an `Int` (`0` when the route carries no tag -
    /// a non-OSPF route, an OSPF intra-area / inter-area route,
    /// or a v3 external without the T bit set - mirroring
    /// BIRD's eattr default for an unattached `ospf_tag`
    /// reference). The `defined(ospf.tag)` predicate
    /// distinguishes "no tag" from "tag of zero" via `has_tag`.
    /// The v2 LSA body always carries a 4-byte tag field (zero
    /// is well-formed per RFC 2328 section A.4.5), so a v2 external
    /// always surfaces `Some(t)` and `defined(ospf.tag)` is
    /// true even when the tag is zero; the v3 form's T bit
    /// distinguishes "no tag" from "tag of zero" - a v3
    /// external without the T bit set reads as `0` / not
    /// defined. BIRD spells it `ospf_tag`; the BIRD translator
    /// renames it to `ospf.tag`.
    OspfTag,
    /// `ospf.router_id` - RFC 2328 section A.4 `Advertising Router`
    /// field / RFC 5340 section A.4 the same field on every v3 LSA, the
    /// 32-bit OSPF Router-ID of the router that originated the
    /// LSA the route was computed from (the Router-LSA's
    /// advertising router for intra-area stub routes; the
    /// Network-LSA's advertising router - the DR - for
    /// intra-area transit routes; the summary-LSA's advertising
    /// router - the ABR - for inter-area routes; the
    /// AS-external-LSA's advertising router - the ASBR - for
    /// external routes). Read-only; surfaces as an `Int` (`0`
    /// when the route carries no OSPF router-id attribute - a
    /// non-OSPF route, or an OSPF route whose computation could
    /// not identify the originating LSA's advertising router -
    /// mirroring BIRD's eattr default for an unattached
    /// `ospf_router_id` reference). The `defined(ospf.router_id)`
    /// predicate distinguishes "no attribute" from "attribute
    /// present but zero" via `has_router_id`. RFC 2328 section 3.1.b
    /// recommends a non-zero Router-ID but does not forbid
    /// 0.0.0.0, so an OSPF route with Router-ID 0.0.0.0 reads
    /// as `0` for `ospf.router_id == 0` and
    /// `defined(ospf.router_id)` is true. BIRD spells it
    /// `ospf_router_id`; the BIRD translator renames it to
    /// `ospf.router_id`.
    OspfRouterId,
    /// `babel.metric` - RFC 8966 section 3.2 + section 3.4.3, the route's
    /// primary Babel metric (the value the Update TLV advertised, folded into
    /// `route.preference.metric` by the Babel route computation after applying
    /// the receiver-side link cost - the field the decision process ranks
    /// against, lowest- metric feasible route wins per RFC 8966 section 3.5.1).
    /// Read-only; surfaces as an `Int` (`0` when the route is not Babel, so the
    /// canonical idiom `if babel.metric > 100 then reject;` no-ops on non-Babel
    /// routes the same way it does in BIRD). The `defined(babel.metric)`
    /// predicate distinguishes "non-Babel route" from "Babel route with metric
    /// 0" via `has_metric`. BIRD spells it `babel_metric`; the BIRD translator
    /// renames it to `babel.metric`. The same shape `ospf.metric1` exposes for
    /// OSPF (both read a struct field, no BTreeMap lookup, no allocation); the
    /// peephole pass's `BranchFieldIntCmp` fast path fuses `babel.metric == N`
    /// / `> N` / etc. comparisons the same way it fuses `ospf.metric1` /
    /// `bgp.local_pref` / `bgp.med` / `bgp.otc`.
    BabelMetric,
    /// `babel.seqno` - RFC 8966 section 3.2 + section 4.6.9, the route's 16-bit
    /// unsigned Babel sequence number (the source's sequence
    /// number the feasibility machinery ranks against per RFC
    /// 8966 section 3.4.2). Read-only; surfaces as an `Int` (`0` when
    /// the route is not Babel, mirroring BIRD's eattr default
    /// for an unattached `babel_seqno` reference). The
    /// `defined(babel.seqno)` predicate distinguishes "non-Babel
    /// route" from "Babel route with seqno 0" via `has_seqno`
    /// (RFC 8966 section 3.1 treats 0 as a valid sequence number - the
    /// wrapping arithmetic `(seqno as i16).wrapping_sub(...)`
    /// ranks against it the same as any other value). BIRD
    /// spells it `babel_seqno`; the BIRD translator renames it
    /// to `babel.seqno`. The same shape `ospf.metric2` exposes
    /// for the OSPF type-2 external metric (both read a private
    /// path-attribute tag via one BTreeMap lookup plus one
    /// fixed-width read, no allocation); the peephole pass's
    /// `BranchFieldIntCmp` fast path fuses `babel.seqno == N` /
    /// `> N` / etc. comparisons the same way it fuses
    /// `ospf.metric2` / `ospf.tag` / `ospf.router_id`.
    BabelSeqno,
    /// `babel.router_id` - RFC 8966 section 3.2 + section 4.6.8, the route's
    /// 64-bit Babel Router-ID (the EUI-64-style value the
    /// route's source claims; carried in every Update TLV's
    /// Router-Id TLV so the receiver pairs the route with its
    /// source). Read-only; surfaces as an `Int` (`0` when the
    /// route is not Babel, mirroring BIRD's eattr default for
    /// an unattached `babel_router_id` reference - though BIRD
    /// stores the value as an opaque 8-byte bytestring under
    /// `EAF_TYPE_OPAQUE`, lr's DSL exposes it as a 64-bit
    /// `Int` for the canonical `defined(babel.router_id)`
    /// idiom and for direct equality against the route's
    /// i64-form literal; a value with the high bit set (>=
    /// `0x8000_0000_0000_0000`) reads as a negative i64 but
    /// round-trips losslessly for the comparison operator since
    /// the lexer parses i64 literals). The
    /// `defined(babel.router_id)` predicate distinguishes "no
    /// attribute" from "attribute present but zero" via
    /// `has_router_id`. BIRD spells it `babel_router_id`; the
    /// BIRD translator renames it to `babel.router_id`. The
    /// same shape `ospf.router_id` exposes for the OSPF
    /// advertising-router ID (both read a private
    /// path-attribute tag via one BTreeMap lookup plus one
    /// fixed-width read, no allocation; the Babel form's
    /// 8-byte width is wider than the OSPF form's 4-byte
    /// width but the read shape is identical); the peephole
    /// pass's `BranchFieldIntCmp` fast path fuses
    /// `babel.router_id == N` / `> N` / etc. comparisons the
    /// same way it fuses `ospf.router_id` / `ospf.metric2` /
    /// `ospf.tag`.
    BabelRouterId,
    /// `bgp.lrxp.verified` - issue #81, true when the route carries a
    /// verified LRXP record set (tag-checked at ingress). Read-only;
    /// `false` when the route carries no LRXP attribute (the non-LRXP
    /// peer fallback), partial-transit forwarding material, or a
    /// malformed store. The single bool an operator gates on when a
    /// policy should apply only to LRXP-carrying routes.
    LrxpVerified,
    /// `bgp.lrxp.partial_transit` - issue #81, true when the route
    /// carries partial-transit LRXP forwarding material (the
    /// attribute crossed a non-lr hop, design section 7). Read-only.
    LrxpPartialTransit,
    /// `bgp.lrxp.hint.rank` - issue #81 / design section 5.1, the sender's
    /// best-path rank for this path among its alternates (1 = the
    /// path the sender itself uses). Read-only; `0` when the route
    /// carries no verified hint record (the non-LRXP peer fallback).
    LrxpHintRank,
    /// `bgp.lrxp.hint.damp_fom` - issue #81 / design section 5.1, the
    /// sender's route-flap figure of merit (0 when damping is off).
    /// Read-only; `0` when absent.
    LrxpHintDampFom,
    /// `bgp.lrxp.hint.igp_cost` - issue #81 / design section 5.1, the
    /// sender's IGP cost to this path's next hop. Read-only; `0` when
    /// absent.
    LrxpHintIgpCost,
    /// `bgp.lrxp.policy.role` - issue #81 / design section 5.2, the sender's
    /// RFC 9234 role claim for this session (advisory). Read-only;
    /// `255` (unspecified) when absent.
    LrxpPolicyRole,
    /// `bgp.lrxp.policy.import_digest` - issue #81 / design section 5.2, the
    /// sender's SipHash-2-4 import-filter digest as a lowercase hex
    /// string. Read-only; empty string when absent.
    LrxpPolicyImportDigest,
    /// `bgp.lrxp.policy.export_digest` - issue #81 / design section 5.2, the
    /// sender's SipHash-2-4 export-filter digest as a lowercase hex
    /// string. Read-only; empty string when absent.
    LrxpPolicyExportDigest,
    /// `bgp.lrxp.origin.origin_as` - issue #81 / design section 5.3, the
    /// origin AS the attestation authorises. Read-only; `0` when
    /// absent.
    LrxpOriginAs,
    /// `bgp.lrxp.origin.max_valid_len` - issue #81 / design section 5.3, the
    /// maximum prefix length the origin authorises. Read-only; `0`
    /// when absent.
    LrxpOriginMaxValidLen,
    /// `bgp.lrxp.origin.expiry` - issue #81 / design section 5.3, the
    /// absolute timestamp after which the record expires. Read-only;
    /// `0` when absent.
    LrxpOriginExpiry,
    /// `roa.state` - the RFC 6811 validation outcome for the
    /// route's prefix + origin AS. Read-only.
    RoaState,
}

impl RouteFieldKind {
    /// True when the field is writable from the DSL.
    pub fn is_settable(self) -> bool {
        matches!(
            self,
            RouteFieldKind::BgpLocalPref
                | RouteFieldKind::BgpMed
                | RouteFieldKind::BgpNextHop
                | RouteFieldKind::BgpCommunities
                | RouteFieldKind::BgpExtCommunities
                | RouteFieldKind::BgpLargeCommunities
        )
    }
}

impl fmt::Display for RouteFieldKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            RouteFieldKind::Net => "net",
            RouteFieldKind::Proto => "proto",
            RouteFieldKind::Source => "source",
            RouteFieldKind::BgpLocalPref => "bgp.local_pref",
            RouteFieldKind::BgpMed => "bgp.med",
            RouteFieldKind::BgpNextHop => "bgp.next_hop",
            RouteFieldKind::BgpAsPath => "bgp.as_path",
            RouteFieldKind::BgpCommunities => "bgp.communities",
            RouteFieldKind::BgpExtCommunities => "bgp.ext_communities",
            RouteFieldKind::BgpLargeCommunities => "bgp.large_communities",
            RouteFieldKind::BgpOrigin => "bgp.origin",
            RouteFieldKind::BgpAtomicAggregate => "bgp.atomic_aggregate",
            RouteFieldKind::BgpOriginatorId => "bgp.originator_id",
            RouteFieldKind::BgpClusterList => "bgp.cluster_list",
            RouteFieldKind::BgpOtc => "bgp.otc",
            RouteFieldKind::BgpAigp => "bgp.aigp",
            RouteFieldKind::BgpAggregatorAsn => "bgp.aggregator.asn",
            RouteFieldKind::BgpAggregatorSpeaker => "bgp.aggregator.speaker",
            RouteFieldKind::BgpPmsiTunnel => "bgp.pmsi_tunnel",
            RouteFieldKind::OspfMetric1 => "ospf.metric1",
            RouteFieldKind::OspfMetric2 => "ospf.metric2",
            RouteFieldKind::OspfTag => "ospf.tag",
            RouteFieldKind::OspfRouterId => "ospf.router_id",
            RouteFieldKind::BabelMetric => "babel.metric",
            RouteFieldKind::BabelSeqno => "babel.seqno",
            RouteFieldKind::BabelRouterId => "babel.router_id",
            RouteFieldKind::LrxpVerified => "bgp.lrxp.verified",
            RouteFieldKind::LrxpPartialTransit => "bgp.lrxp.partial_transit",
            RouteFieldKind::LrxpHintRank => "bgp.lrxp.hint.rank",
            RouteFieldKind::LrxpHintDampFom => "bgp.lrxp.hint.damp_fom",
            RouteFieldKind::LrxpHintIgpCost => "bgp.lrxp.hint.igp_cost",
            RouteFieldKind::LrxpPolicyRole => "bgp.lrxp.policy.role",
            RouteFieldKind::LrxpPolicyImportDigest => "bgp.lrxp.policy.import_digest",
            RouteFieldKind::LrxpPolicyExportDigest => "bgp.lrxp.policy.export_digest",
            RouteFieldKind::LrxpOriginAs => "bgp.lrxp.origin.origin_as",
            RouteFieldKind::LrxpOriginMaxValidLen => "bgp.lrxp.origin.max_valid_len",
            RouteFieldKind::LrxpOriginExpiry => "bgp.lrxp.origin.expiry",
            RouteFieldKind::RoaState => "roa.state",
        };
        f.write_str(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_type_names() {
        assert_eq!(Value::Int(0).type_name(), "int");
        assert_eq!(Value::Bool(false).type_name(), "bool");
        assert_eq!(Value::Str("x".into()).type_name(), "string");
    }

    #[test]
    fn value_truthiness() {
        assert!(Value::Int(1).truthy());
        assert!(!Value::Int(0).truthy());
        assert!(Value::Bool(true).truthy());
        assert!(!Value::Bool(false).truthy());
        assert!(Value::Str("nonempty".into()).truthy());
        assert!(!Value::Str("".into()).truthy());
        assert!(!Value::AsPath(vec![]).truthy());
        assert!(Value::AsPath(vec![Asn(65000)]).truthy());
    }

    #[test]
    fn binary_op_precedence_increases_through_arithmetic() {
        assert!(BinaryOp::Mul.precedence() > BinaryOp::Add.precedence());
        assert!(BinaryOp::Add.precedence() > BinaryOp::Eq.precedence());
        assert!(BinaryOp::Eq.precedence() > BinaryOp::And.precedence());
        assert!(BinaryOp::And.precedence() > BinaryOp::Or.precedence());
    }

    #[test]
    fn settable_fields_are_a_subset() {
        assert!(RouteFieldKind::BgpLocalPref.is_settable());
        assert!(RouteFieldKind::BgpMed.is_settable());
        assert!(RouteFieldKind::BgpNextHop.is_settable());
        assert!(RouteFieldKind::BgpCommunities.is_settable());
        assert!(!RouteFieldKind::Net.is_settable());
        assert!(!RouteFieldKind::Proto.is_settable());
        assert!(!RouteFieldKind::BgpAsPath.is_settable());
        assert!(!RouteFieldKind::RoaState.is_settable());
    }

    #[test]
    fn route_field_kind_display_matches_dsl_syntax() {
        assert_eq!(RouteFieldKind::Net.to_string(), "net");
        assert_eq!(RouteFieldKind::BgpLocalPref.to_string(), "bgp.local_pref");
        assert_eq!(RouteFieldKind::RoaState.to_string(), "roa.state");
    }
}
