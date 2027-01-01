# Filter DSL - formal grammar

This document is the canonical reference for the librouting filter DSL: the
expression language written inside a `filter NAME { ... }` block of the native
`.lr` daemon configuration (see
[`config_dsl_grammar.md`](config_dsl_grammar.md)) and, on the legacy TOML
path, inside a `[[filter]]` table's `body` string.

The implementation is `crates/lr-policy/src/filter/`: a hand-rolled lexer, a
Pratt parser, a tree-walking evaluator and a bytecode VM that share the
matching helpers. The DSL's consumers are the daemon's `filter` blocks, the
FFI `lr_filter_compile` entry point, the BIRD compat translator
(`crates/lr-cli/src/translate_bird_filter.rs`) and the tutorial snippets
pinned by `crates/lr-tests/tests/tutorial_snippets.rs`.

The grammar below is derived directly from the source. When the prose and the
source disagree, the source wins; please open a PR that fixes whichever is
wrong. The companion test `crates/lr-policy/tests/grammar_corpus.rs` pins every
example in this file through `lr_policy::filter::compile`, so a doc/source
drift fails CI rather than shipping.

The DSL targets a subset of BIRD 2's `filter` language expressive enough for
production import/export policy. See
[`docs/examples/filter_dsl_roa.md`](examples/filter_dsl_roa.md) for an
end-to-end recipe and [`docs/COMPAT.md`](COMPAT.md) for the BIRD/FRR
translation surface.

---

## 1. Lexical structure

### 1.1 Character set

The lexer operates on `&[u8]` and is byte-oriented. Source files are UTF-8.
Identifiers use ASCII. String literals preserve UTF-8 text, including in
rejection reasons. Diagnostic columns count bytes.

### 1.2 Whitespace and comments

```ebnf
whitespace := ? ASCII space (U+0020) ? | ? ASCII tab (U+0009) ?
           | ? ASCII CR (U+000D) ? | ? ASCII LF (U+000A) ? ;
comment    := '#' { ? any byte except ASCII LF ? } ? ASCII LF ? ;
```

Whitespace and `#` line comments are dropped at lex time. There is no block
comment form.

### 1.3 Identifiers and keywords

```ebnf
ident          := ident_start { ident_continue } ;
ident_start    := "A" | "B" | ... | "Z" | "a" | "b" | ... | "z" | "_" ;
ident_continue := ident_start | "0" | "1" | ... | "9" ;
```

The reserved words below are recognised in identifier position and never lex as
`Ident`:

| Keyword   | Role                           |
| --------- | ------------------------------ |
| `if`      | conditional statement          |
| `then`    | conditional separator          |
| `else`    | conditional alternative        |
| `let`     | variable declaration (mutable) |
| `var`     | alias of `let`                 |
| `accept`  | terminal statement             |
| `reject`  | terminal statement             |
| `with`    | `reject with EXPR` form        |
| `case`    | switch statement               |
| `default` | catch-all arm in `case`        |
| `true`    | boolean literal                |
| `false`   | boolean literal                |
| `net`     | route field                    |
| `proto`   | route field                    |
| `source`  | route field                    |
| `bgp`     | route field prefix             |
| `roa`     | route field prefix             |

A lone `_` lexes as the `Underscore` token (BIRD's AS-path wildcard); the bare
`?` byte is accepted as its synonym and is otherwise unused.

`function` is recognised contextually at the top of a filter body as a function
declaration - it is not a reserved word and may still be used as a variable
name inside expressions. The same applies to `return` (a contextual keyword
recognised only at statement position, never inside an expression).

### 1.4 Literals

```ebnf
integer    := ["-"] dec_digit { dec_digit } ;
dec_digit  := "0" | "1" | ... | "9" ;
string     := '"' { char_escape | unescaped } '"' ;
unescaped  := ? any byte except '"' (U+0022) and '\\' (U+005C) ? ;
char_escape := "\\\""
             | "\\\\"
             | "\\n"
             | "\\t"
             | "\\r"
             | "\\0" ;
ip         := ipv4 | ipv6 ;   (* RFC 4001 text form *)
prefix     := ip "/" dec_digit { dec_digit } ;   (* family length: 0..=32, 0..=128 *)
```

Notes:

- Negative integers are lexed as `Minus` followed by `Int`; the parser folds
  them via `UnaryOp::Neg`. The lexer itself never produces a negative `Int`
  token.
- The lexer is greedy on numeric input: it collects the whole run of digits,
  `.`, `:`, hex digits and `/` and then disambiguates the result as `Prefix`
  (when `from_str` succeeds), bare `Ip`, or `Int`. A run that parses as none of
  the three is a fatal `InvalidNumber` lexer error. The lexer prefers the
  structured parses (`Prefix`, then `Ip`) over the community-pattern split, so
  an IPv6 address whose hextets are all decimal (`2001:1::1`, `1:2:3:4:5:6:7:8`,
  `::1`) lexes as one `Ip` token. Community patterns `asn:value` are detected
  contextually - see section 2.3 - and the lexer stops the run at the `:` only
  when the run does not parse as a single `Ip` or `Prefix`, so a pattern stays
  two tokens (`64512:100` -> `Int Colon Int`). `::`-prefixed IPv6 literals are
  also recognised when `:` starts a token.
- The same structured-parse priority runs when a token starts with a
  letter: an IPv6 literal whose first hextet begins with a hex letter
  (`fd00:1234:56ab::/48`, `dead:beef::/48`) is recognized as one `Prefix`
  or `Ip` token before the identifier path runs. The identifier path is
  unchanged for anything that does not parse - `dead`, `bgp`,
  `local_pref` still lex as identifiers (and keywords), because the
  parses of those runs fail on hextet count or missing `/`.
- A raw newline is allowed inside a string literal (only `"` and `\` end it).
- String literals do not accept `\xHH` hex escapes. Unknown escapes are fatal
  `UnknownEscape` lexer errors, and an unterminated string is a fatal
  `UnterminatedString`.
- AS numbers are not first-class literals: they are plain integers whose value
  the evaluator narrows to `Asn` (a `u32` wrapper) at the call site. An integer
  literal outside `0..=u32::MAX` used in ASN context is a runtime
  `TypeMismatch`, not a parse error.

### 1.5 Operators and punctuation

```ebnf
operator := "+"  | "-"  | "*"  | "/"  | "%"
          | "!"  | "~"  | "&"  | "|"  | "^"
          | "<"  | ">"  | "="  | "_"
          | "==" | "!=" | "<=" | ">="
          | "&&" | "||" | "<<" | ">>"
          | "+=" | "=>" | "!~" ;
punct    := "("  | ")"  | "{"  | "}"  | "["  | "]"
          | ","  | ";"  | ":"  | "." ;
```

The lexer prefers the longest match: `==` beats `=`, `=>` beats `=`, `!=` beats
`!`, `!~` beats `!`, `<=` beats `<`, `<<` beats `<`, etc. Every other byte is a
fatal `UnexpectedChar` lexer error.

### 1.6 Token summary

The lexer produces a flat `Vec<Token>` terminated by `Eof`. Every token carries
its 1-indexed line and column for diagnostics. The full enum lives at
[`crates/lr-policy/src/filter/lexer.rs`](../crates/lr-policy/src/filter/lexer.rs)
(`TokenKind`).

---

## 2. Grammar

The grammar below uses ISO/IEC 14977 EBNF. Concatenation is implicit, `|` is
alternation, `[ ... ]` is optionality, `{ ... }` is repetition (zero or more),
`( ... )` is grouping, `"..."` is a terminal string.

A _filter_ is the top-level production. The lexer is invoked once on the whole
body; the parser consumes the resulting token stream through
[`Parser::parse_filter`](../crates/lr-policy/src/filter/parser.rs).

```ebnf
filter        := { function_decl } filter_body ;
function_decl := "function" ident "(" [ param_list ] ")" [ "=>" ident ] block ;
param_list    := ident { "," ident } ;
filter_body   := block | stmt_list ;
stmt_list     := stmt { stmt } ;
block         := "{" [ stmt_list ] "}" ;
```

### 2.1 Statements

```ebnf
stmt     := "if" expr "then" stmt [ "else" stmt ]
          | "case" expr "{" { case_arm } "}"
          | "let" ident "=" expr ";"
          | "var" ident "=" expr ";"
          | "return" [ expr ] ";"
          | "accept" ";"
          | "reject" [ "with" expr | string ] ";"
          | lvalue "=" expr ";"
          | lvalue "+=" expr ";"
          | expr ";"
          | block ;
case_arm := ( expr { "," expr } | "default" ) "=>" stmt [ ";" ] ;
lvalue   := route_field | ident ;
```

Notes:

- `if`/`else` is a statement, not an expression - the DSL has no ternary. The
  `else` arm parses another `stmt`, so `else if` chains work via right-nesting.
- `case` arms accept a comma-separated list of patterns sharing one body. A bare
  `default` arm carries no pattern. The body of an arm is a single statement and
  is required: a brace-delimited block is the usual form, parsed as
  `Stmt::Block`. An optional trailing `;` is allowed after the arm body. Every
  arm body runs in its own scope: a `let` inside an arm binds only inside the
  arm and never shadows an outer binding past it.
- A `case` arm's pattern matches under its own type's rule: a prefix pattern
  matches the scrutinee the way the identical `~` test would - covering for a
  bare pattern (`10.0.0.0/8` accepts every more-specific prefix), the `{ge,le}`
  bounds gating the scrutinee's length for a ranged one - and any other
  pattern matches by equality. (BIRD's `switch_item` grammar admits only
  scalar atoms, so lr's prefix-pattern arms are an extension of the BIRD form;
  the `~` reading keeps the pattern's meaning uniform across both spellings.)
- `accept` and `reject` terminate the filter immediately. A bare `reject;`
  carries no reason; `reject "bad";` and `reject with EXPR;` are equivalent and
  produce a reason string at evaluation time.
- `return;` and `return EXPR;` exit the enclosing _user-defined function_. At
  filter top level `return` terminates the filter without a verdict
  (Fallthrough). A function body that falls off the end yields `false` (BIRD
  parity).
- `let`/`var` introduce a new variable in the current scope. A bare
  `name = expr;` _reassigns_ an existing variable - using `=` on an undeclared
  name is a runtime `AssignToUndefined` error (BIRD semantics: every variable
  must be declared first).
- `lvalue = expr;` and `lvalue += expr;` cover route-field mutation (see section
  2.4) and variable reassignment. The `+=` form is only valid on the three
  community-set fields; assigning a scalar with `+=` fails at parse time as
  `ReadOnlyField`.

### 2.2 Expressions

Expressions use a Pratt parser driven by the precedence table in section 4. All
binary operators are left-associative; there are no right-associative operators
in the language (no `**` exponent).

```ebnf
expr        := or_expr ;
or_expr     := and_expr { "||" and_expr } ;
and_expr    := eq_expr { "&&" eq_expr } ;
eq_expr     := cmp_expr { ( "==" | "!=" ) cmp_expr } ;
cmp_expr    := bitor_expr { ( "<" | "<=" | ">" | ">=" | "~" | "!~" ) bitor_expr } ;
bitor_expr  := bitxor_expr { "|" bitxor_expr } ;
bitxor_expr := bitand_expr { "^" bitand_expr } ;
bitand_expr := shift_expr { "&" shift_expr } ;
shift_expr  := add_expr { ( "<<" | ">>" ) add_expr } ;
add_expr    := mul_expr { ( "+" | "-" ) mul_expr } ;
mul_expr    := unary { ( "*" | "/" | "%" ) unary } ;
unary       := ( "!" | "-" ) unary | postfix ;
postfix     := primary { "." ident [ "(" [ arg_list ] ")" ] } ;
primary     := literal
             | ident [ "(" [ arg_list ] ")" ]
             | route_field
             | "[" [ set_item { "," set_item } ] "]"
             | "(" expr ")"
             | "_" ;
arg_list    := expr { "," expr } ;
literal     := integer | string | "true" | "false" | ip | prefix_set ;
prefix_set  := prefix [ "{" range "}" ] ;
range       := integer [ "," [ integer ] ]
            | "," integer ;
```

Notes:

- `defined(EXPR)` and `exists(EXPR)` are parsed as ordinary calls and then
  reified as the structural `Expr::Defined` node - the argument is left
  unevaluated so the evaluator can probe presence without triggering
  `UndefinedVar`. Both take exactly one argument; passing any other count fails
  at parse time as `BadArgCount`.
- `prefix_set` is `Expr::PrefixSet` in the AST: a prefix with BIRD's optional
  range, e.g. `10.0.0.0/8{16,24}`. The single-integer form `{N}` is sugar for
  `{N,N}` (exact match at length `N`); either bound may be omitted (`{16,}`
  leaves the upper bound open, `{,24}` the lower). `{}` and `{,}` are rejected
  (a range must carry at least one bound), a bound that is not an integer
  fails as `InvalidPrefixRange`, and any bound above 255 fails the same way. A
  prefix without a range is equally a `prefix_set`, so the form is accepted
  both inside set literals and as a bare expression.
- `_` is BIRD's AS-path separator wildcard, lifted to `Var("_")`. The matcher
  gives it no meaning: `~` on an AS-path is flat set membership (see section
  3.4).
- Set literals accept the heterogeneous element forms enumerated in section 2.3.
  A set literal may be empty (`[]`).
- Method calls are pure syntactic sugar for
  `Expr::Method { receiver, method, args }`. They are dispatched on the _route
  field_ of the receiver at evaluation time; calling a method on a
  non-route-field expression is a runtime `UnknownMethod` error with
  `field = "<expr>"`.

### 2.3 Set items

A set literal element is one of:

```ebnf
set_item     := prefix_set      (* a prefix, optionally ranged    *)
              | integer         (* a bare AS number, port, ...      *)
              | comm_pattern    (* "asn:value" and its wildcards  *)
              | large_comm      (* "g:d1:d2" RFC 8092 triple      *)
              | ext_comm        (* "(rt, asn|ip, local)"          *)
              | expr ;          (* anything else, e.g. a variable *)
comm_pattern := ( integer | "*" ) ":" ( integer | "*" ) ;
large_comm   := integer ":" integer ":" integer ;
ext_comm     := "(" ext_kind "," ext_global "," integer ")" ;
ext_kind     := "rt" | "target" | "ro" | "soo" | "origin" ;
ext_global   := integer | ipv4 ;   (* 4-octet AS or IPv4 administrator *)
```

The parser dispatches on the leading tokens, in this order:

- A leading `Int` followed by `:` `Int` `:` `Int` is a large-community triple
  (RFC 8092). Every component must fit `u32`.
- A leading `Int` or `*` followed by `:` is a community pattern (`asn:value`,
  `asn:*`, `*:value`, `*:*`), producing one `Value::CommPattern` node. The ASN
  component must fit the two octets an RFC 1997 community carries and the
  value component `u16`; an ASN past 65535 is a parse error - no well-known
  community can hold it, so the pattern could never match and an assignment
  of it could never land. Wildcards apply only
  to community patterns; large-community triples and extended-community tuples
  require concrete integers in every field.
- A leading `(` followed by `rt`/`target`/`ro`/`soo`/`origin` and a comma is an
  extended-community tuple. The global administrator is an AS number (`u32`)
  or an IPv4 address, and the literal's shape picks the RFC 4360 wire form the
  same way BIRD's `f_new_ec_item` does: an IPv4 literal takes the
  IPv4-address-specific form, an AS number that fits two octets takes the
  two-octet-AS form (whose local part spans four bytes), and a larger AS
  number takes the four-octet-AS form (whose local part must fit `u16`). The
  local part is a plain integer with no `*` wildcard. IPv6 administrators are
  rejected: extended communities have no IPv6 form (use RFC 9256 large
  communities for that).
- Anything else falls through to `parse_expr`, so `[ 1, 2 ]`, `[ "x" ]` and
  `[ ( 42 ) ]` are all allowed. Elements are comma-separated: a bare `_` is a
  primary expression, so `[ _ ]` parses as a one-element set, but
  `[ 64500 _ 64502 ]` is a parse error (`expected ']'`).

### 2.4 Route fields

```ebnf
route_field := "net"
             | "proto"
             | "source"
             | "bgp" "." bgp_field
             | "ospf" "." ospf_field
             | "roa" "." "state" ;
bgp_field   := "local_pref" | "med" | "next_hop"
             | "as_path" | "communities"
             | "ext_communities" | "large_communities"
             | "origin" ;
ospf_field  := "metric1" | "metric2" | "tag" ;
```

The settable subset (allowed on the left-hand side of `=`) is: `bgp.local_pref`,
`bgp.med`, `bgp.next_hop`, `bgp.communities`, `bgp.ext_communities`,
`bgp.large_communities`. Every `ospf.*` field is read-only - the
OSPF metric is the SPF computation's output and a filter must not
overwrite it.

The `+=` form is restricted further: only the three community-set fields
(`bgp.communities`, `bgp.ext_communities`, `bgp.large_communities`) accept `+=`.
Assigning with `+=` to a scalar field (e.g. `bgp.local_pref += 1;`) fails at
parse time as `ReadOnlyField`.

The complete field reference lives in section 5.

---

## 3. Semantics

### 3.1 Filter structure

A filter is the optional function declarations followed by a body. The body is
either a brace-delimited block (`{ ... }`) or a bare statement list terminated
by end-of-input. An empty body is a parse error (`EmptyFilterBody`) - every
filter must do at least one thing. A body is also required after the function
declarations.

If the body falls off the end without hitting `accept` or `reject`, the filter
returns `Fallthrough`. The daemon maps every `EvalResult` through
`daemon_policy::map_verdict`, which turns `Accept` into `HookVerdict::Keep` and
both `Reject` and `Fallthrough` into `HookVerdict::Drop`; a `Fallthrough` in
either direction therefore drops the route rather than keeping it. This is
BIRD's implicit verdict - a BIRD filter that ends without a terminal statement
rejects the route - so a filter ported from BIRD keeps the behaviour it had
there, and the two policy surfaces of the daemon agree (an FRR route-map entry
that matches nothing is an implicit deny too). A filter that wants to keep
unmatched routes states it: end the body with `accept;`.

A runtime error - undefined variable, type mismatch, division by zero,
arithmetic overflow, a user-function call depth past `MAX_CALL_DEPTH` (section
6) - evaluates to `Reject` with the error text as the reason string (BIRD: "If
there is a runtime error in filter, the route is rejected"). A filter that fails
on a taken branch is therefore fail-closed in both directions: the route is
dropped, never silently kept.

### 3.2 Built-in functions

The parser accepts any `ident "(" args ")"` as a call. At compile time the call
validator (`validate_calls` in `parser.rs`) rejects calls that name neither a
built-in nor a declared user function. The built-in set is:

| Name     | Arity | Argument types                        | Returns  |
| -------- | ----- | ------------------------------------- | -------- |
| `len`    | 1     | `as-path`, `community-set`, `string`  | `int`    |
| `delete` | 2     | set-like, pattern-set                 | the first argument's type |
| `filter` | 2     | set-like, pattern-set                 | the first argument's type |
| `empty`  | 1     | set-like, `string`                    | `bool`   |
| `count`  | 1     | set-like                              | `int`    |
| `first`  | 1     | `as-path`                             | `asn`, or `false` when the path is empty |
| `last`   | 1     | `as-path`                             | `asn`, or `false` when the path is empty |

"set-like" means `as-path`, `community-set`, `large-community-set`,
`ext-community-set` or a generic `set`; in the `len` row `community-set`
covers the large- and extended-community sets too. Arity and argument types
are checked when the call runs (`EvalError::BadArgCount` / `TypeMismatch`);
only `defined`/`exists` are arity-checked at parse time. `len` does
not accept a generic `set`, and `count` does not accept a `string`.

`delete(set, patterns)` returns a copy of `set` with every element matching any
pattern in `patterns` removed. `filter(set, patterns)` is the dual: only
matching elements survive. When the result is empty, writing it back drops the
attribute entirely (`lr_policy::bgp::set_communities` and its siblings remove
it), so assigning an empty set to `bgp.communities` leaves a route with no
community attribute, not one with an empty list.

### 3.3 Route-field methods

Method dispatch is keyed on `(RouteFieldKind, method_name)`. Two kinds exist:
mutating methods, and read-only accessors.

The mutating methods:

| Receiver                | Method                      | Args  | Effect                                       |
| ----------------------- | --------------------------- | ----- | -------------------------------------------- |
| `bgp.as_path`           | `prepend`                   | `int` | Prepends the AS to the route's AS_PATH       |
| `bgp.as_path`           | `delete`                    | set   | Removes matching ASes from the AS_PATH       |
| `bgp.as_path`           | `filter`                    | set   | Keeps only matching ASes in the AS_PATH      |
| `bgp.communities`       | `add`                       | set   | Adds the communities                         |
| `bgp.communities`       | `delete`                    | set   | Removes matching communities                 |
| `bgp.communities`       | `filter`                    | set   | Keeps only matching communities              |
| `bgp.large_communities` | `add` / `delete` / `filter` | set   | Same shape as `bgp.communities`              |
| `bgp.ext_communities`   | `add` / `delete` / `filter` | set   | Same shape as `bgp.communities`              |

Every mutating method writes the route's attribute in place and also returns the
new value, so the statement form is enough: `bgp.as_path.prepend(65001);` and
`bgp.communities.delete([ 64512:* ]);` both write through. That is the
difference from the `delete` / `filter` _built-ins_ of section 3.2, which are
pure and return a new value that a `=` assignment has to store back:

```text
bgp.communities = delete(bgp.communities, [ 64512:* ]);
```

The read-only accessors (no parentheses needed - BIRD's `bgp.path.first`
spelling; they are the section 3.2 built-ins reading the receiver field
directly):

| Receiver                | Method                    | Returns |
| ----------------------- | ------------------------- | ------- |
| `bgp.as_path`           | `first`, `last`           | `asn`, or `false` when the path is empty |
| `bgp.as_path`           | `len`, `count`            | `int`   |
| `bgp.as_path`           | `empty`                   | `bool`  |
| `bgp.communities`       | `len`, `count`, `empty`   | `int` / `bool` |
| `bgp.large_communities` | `len`, `count`, `empty`   | `int` / `bool` |
| `bgp.ext_communities`   | `len`, `count`, `empty`   | `int` / `bool` |

Any other `(field, method)` pair - including any method on a non-route-field
receiver - is a runtime `UnknownMethod` error.

### 3.4 The `~` and `!~` operators

The match operator `~` is overloaded on the type of its left-hand side:

| LHS type              | RHS                                   | Semantics                                     |
| --------------------- | ------------------------------------- | --------------------------------------------- |
| `prefix`              | `prefix-set`                          | Sub-prefix match, with the `{ge,le}` range when the RHS carries one |
| `as-path`             | `int` / `asn` / a set of them         | Any AS in the path is in the set              |
| `community-set`       | `community-set` / community pattern    | Any pattern matches any community             |
| `large-community-set` | `large-community-set`                 | Exact triple membership                       |
| `ext-community-set`   | `ext-community-set`                   | Exact record membership                       |
| `int` / `asn`         | the same scalar type, or a set of them | Equality / membership; an `asn` and an `int` of the same value match |
| `string`              | `string`                              | Equality                                      |
| `ip`                  | `ip` / a set of `ip` / `prefix-set`  | Equality / membership; containment |
| `roa-state`           | `string`                              | Equality with `"valid"` / `"invalid"` / `"not-found"` |
| any                   | `set`                                 | The match succeeds when any element matches   |

A `set` RHS is walked element by element, so the type of each element decides
which row applies. An `int` and an `asn` of the same numeric value are equal
(AS numbers have no literal form, so `first(bgp.as_path) ~ [ 64500 ]` matches
through the integer element). A `prefix` on the left only matches `prefix`
elements; an element of another type in the same set is simply skipped.

The `ip` row includes the prefix patterns: an address matches a prefix
element when the prefix contains the address - `bgp.next_hop ~
10.0.0.0/8` and `bgp.next_hop ~ [ 10.0.0.0/8, 192.0.2.0/24 ]` test the
next hop's containment, the reading BIRD gives a `T_IP` scrutinee against
a `T_NET` pattern (`val_in_range`). The `{ge,le}` range qualifies a
`prefix` scrutinee - it bounds the matched prefix's length - and does not
apply to an address, which carries no length. The range travels with the
pattern: a set or a bare pattern stored in a variable (`let s = [
10.0.0.0/8{16,24} ]; if net ~ s ...`) matches with the same bounds as the
identical inline spelling.

The AS-path row is a flat membership test, not BIRD's AS-path regex: there is no
`_` separator pattern, no `*` any-AS and no `..` range. Write
`bgp.as_path ~ [ 64500, 64502 ]` to mean "any AS in the path is one of these".

`!~` is the negation of `~` for every overload. Both share precedence level 4
(see section 4).

The `prefix` row is where lr's own semantics depart from BIRD's - a divergence
to know before porting a filter by hand:

- A bare item covers the prefix and every more-specific: `net ~ [ 10.0.0.0/8 ]`
  matches any prefix inside 10/8, down to the /32. BIRD's plain item is an
  exact-length match (`filter/config.Y`, `fprefix`: `lo = hi = pxlen`); BIRD
  spells the covering form `10.0.0.0/8+`.
- Pin the length for an exact match: `net ~ [ 10.0.0.0/8{8,8} ]` accepts only
  the /8 itself, and `{16,24}` bounds the length range the way BIRD's
  `10.0.0.0/8{16,24}` does.
- A bare prefix on the RHS (no set literal) is a plain net-in-net test in both
  languages: `net ~ 10.0.0.0/8` covers the more-specifics in BIRD
  (`net_in_netX`) and in lr.
- A `{ge,le}` range only applies where the grammar spells it inline - inside a
  set literal (`net ~ [ 10.0.0.0/8{16,24} ]`) or as a bare pattern
  (`net ~ 10.0.0.0/8{16,24}`). A set bound to a variable first
  (`let s = [ 10.0.0.0/8{16,24} ]; ... net ~ s`) matches its elements as plain
  prefixes: the range is dropped. BIRD's `val_in_range` keeps the range through
  a variable.

The BIRD translator (`crates/lr-cli/src/translate_bird_filter.rs`) pins a
translated plain BIRD item to `{len,len}` and drops the `+` from a covering
item, so a converted filter keeps the behaviour it had on BIRD. BIRD's
super-prefix form `P/L-` has no lr equivalent; the translator reports it as
unfaithful.

### 3.5 Truthiness

`if` and `&&`/`||` apply the following truthiness rules:

| Type                                                 | Truthy when                |
| ---------------------------------------------------- | -------------------------- |
| `bool`                                               | the value is `true`        |
| `int`                                                | non-zero                   |
| `string`                                             | non-empty                  |
| `ip`, `prefix`, `asn`, `roa-state`, community pattern | always (presence is truth) |
| `as-path`, `community-set`, `large-community-set`, `ext-community-set`, `set` | non-empty |

The "presence is truth" rule for `ip`/`prefix`/`asn`/`roa-state` is what makes
`if bgp.next_hop then ...` work without an explicit `defined()` check. A read of
`bgp.next_hop` on a route without one yields `false`, which is falsy.

---

## 4. Operator precedence and associativity

Precedence is encoded in
[`BinaryOp::precedence`](../crates/lr-policy/src/filter/ast.rs). Higher binds
tighter. All operators are left-associative.

| Level | Operators                      | Category         |
| ----- | ------------------------------ | ---------------- |
| 10    | `*` `/` `%`                    | multiplicative   |
| 9     | `+` `-`                        | additive         |
| 8     | `<<` `>>`                      | shift            |
| 7     | `&`                            | bitwise AND      |
| 6     | `^`                            | bitwise XOR      |
| 5     | `\|`                           | bitwise OR       |
| 4     | `<` `<=` `>` `>=` `~` `!~`     | comparison/match |
| 3     | `==` `!=`                      | equality         |
| 2     | `&&`                           | logical AND      |
| 1     | `\|\|`                         | logical OR       |

Unary `!` and `-` bind tighter than every binary operator (they apply before any
binary). The parser's `parse_unary` is the only funnel that descends past
`parse_binary`, so `!a && b` parses as `(!a) && b` and `-a * b` parses as
`(-a) * b`.

The Pratt loop is in
[`Parser::parse_binary`](../crates/lr-policy/src/filter/parser.rs). The
right-associative table is empty (`BinaryOp::right_associative` always returns
`false`); adding `**` would flip one row.

---

## 5. Route field reference

The complete list of route fields. _Settable_ fields accept `=`; the `+=` column
lists fields accepting the append form.

| Field                   | Type                  | Settable | `+=` | Notes                                                  |
| ----------------------- | --------------------- | :------: | :--: | ------------------------------------------------------ |
| `net`                   | `prefix`              |    no    |  no  | The route's prefix. Read-only.                         |
| `proto`                 | `string`              |    no    |  no  | The protocol name, e.g. `"bgp"`.                       |
| `source`                | `int`                 |    no    |  no  | Protocol-source id (kernel-dependent).                 |
| `bgp.local_pref`        | `int`                 |   yes    |  no  | BGP LOCAL_PREF (RFC 4271 section 5.1.5).                      |
| `bgp.med`               | `int`                 |   yes    |  no  | BGP MULTI_EXIT_DISC.                                   |
| `bgp.next_hop`          | `ip`                  |   yes    |  no  | BGP NEXT_HOP; `false` when the route carries none.     |
| `bgp.as_path`           | `as-path`             |    no    |  no  | BGP AS_PATH. Mutate via `.prepend(int)`.               |
| `bgp.communities`       | `community-set`       |   yes    | yes  | RFC 1997 32-bit communities.                           |
| `bgp.ext_communities`   | `ext-community-set`   |   yes    | yes  | RFC 4360 transitive 8-byte communities.                |
| `bgp.large_communities` | `large-community-set` |   yes    | yes  | RFC 8092 12-byte communities.                          |
| `bgp.origin`            | `int`                 |    no    |  no  | BGP ORIGIN (0=IGP, 1=EGP, 2=INCOMPLETE).               |
| `bgp.atomic_aggregate`  | `bool`                |    no    |  no  | RFC 4271 section 5.1.6; `true` when the marker is present.    |
| `bgp.originator_id`     | `ip`                  |    no    |  no  | RFC 4456 section 8; `false` when the route carries none.      |
| `bgp.cluster_list`      | `set` of `ip`         |    no    |  no  | RFC 4456 section 8 reflection path; empty when absent. `~` membership test. |
| `bgp.otc`               | `int`                 |    no    |  no  | RFC 9234 section 3.1; `0` when absent or set to zero. `defined(bgp.otc)` distinguishes the two. |
| `bgp.aigp`              | `int`                 |    no    |  no  | RFC 7311; accumulated IGP metric (`0` when absent or set to zero, saturating to `i64::MAX` if the u64 wire value exceeds the signed DSL width). `defined(bgp.aigp)` distinguishes the two. |
| `bgp.aggregator.asn`    | `int`                 |    no    |  no  | RFC 4271 section 5.1.7; aggregator AS (`0` when absent or set to zero). `defined(bgp.aggregator.asn)` distinguishes the two. |
| `bgp.aggregator.speaker`| `ip`                 |    no    |  no  | RFC 4271 section 5.1.7; aggregator speaker IP (`false` when absent). |
| `bgp.pmsi_tunnel`       | `bool`                |    no    |  no  | RFC 6514 section 5; `true` when the attribute is present, `false` when absent. `defined(bgp.pmsi_tunnel)` distinguishes "absent" from "present but malformed". |
| `ospf.metric1`          | `int`                 |    no    |  no  | RFC 2328 section 16 / RFC 5340 section 4.1; primary OSPF metric (`0` when the route is not OSPF). `defined(ospf.metric1)` distinguishes "non-OSPF route" from "OSPF route with metric 0". |
| `ospf.metric2`          | `int`                 |    no    |  no  | RFC 2328 section 16.4 / RFC 5340 section 4.8.5; type-2 external OSPF metric (`0` when the route is not a type-2 external - non-OSPF, intra-area, inter-area or type-1 external). `defined(ospf.metric2)` distinguishes "not a type-2 external" from "type-2 external with metric 0". |
| `ospf.tag`              | `int`                 |    no    |  no  | RFC 2328 section A.4.5 bullet h / RFC 3101 section 2.3 / RFC 5340 section A.4.7 T bit / RFC 8362 section 3.6 External-Prefix sub-TLV 3; 32-bit external route tag (`0` when the route carries no tag - a non-OSPF route, an intra-area / inter-area OSPF route, or a v3 external without the T bit set). `defined(ospf.tag)` distinguishes "no tag" from "tag of zero" (the v2 LSA body always carries a 4-byte tag, zero being well-formed, so a v2 external surfaces `Some(t)` even when the tag is zero; the v3 form's T bit distinguishes "no tag" from "tag of zero"). |
| `ospf.router_id`        | `int`                 |    no    |  no  | RFC 2328 section A.4 `Advertising Router` field / RFC 5340 section A.4 the same field on every v3 LSA; 32-bit OSPF Router-ID of the LSA's originator (`0` when the route carries no OSPF router-id attribute - a non-OSPF route, or an OSPF route whose computation could not identify the originating LSA's advertising router). `defined(ospf.router_id)` distinguishes "no attribute" from "attribute present but zero" (RFC 2328 section 3.1.b recommends a non-zero Router-ID but does not forbid 0.0.0.0, so an OSPF route with Router-ID 0.0.0.0 surfaces `Some(0)` and `defined(ospf.router_id)` is true). |
| `babel.metric`          | `int`                 |    no    |  no  | RFC 8966 section 3.2 + section 3.4.3; primary Babel metric (the value the Update TLV advertised, folded into `route.preference.metric` after applying the receiver-side link cost - `0` when the route is not Babel). `defined(babel.metric)` distinguishes "non-Babel route" from "Babel route with metric 0". |
| `babel.seqno`           | `int`                 |    no    |  no  | RFC 8966 section 3.2 + section 4.6.9; 16-bit unsigned Babel sequence number (the source's sequence number the feasibility machinery ranks against - `0` when the route is not Babel). `defined(babel.seqno)` distinguishes "non-Babel route" from "Babel route with seqno 0" (RFC 8966 section 3.1 treats 0 as a valid sequence number). |
| `babel.router_id`       | `int`                 |    no    |  no  | RFC 8966 section 3.2 + section 4.6.8; 64-bit Babel Router-ID (the EUI-64-style value the route's source claims, carried in every Update TLV's Router-Id TLV - `0` when the route is not Babel). `defined(babel.router_id)` distinguishes "no attribute" from "attribute present but zero" (RFC 8966 section 3.1 does not forbid Router-ID 0; the EUI-64 form discourages it but the protocol accepts any 64-bit value). BIRD stores the value as an opaque 8-byte bytestring under `EAF_TYPE_OPAQUE`; lr's DSL exposes it as a 64-bit `Int` for the canonical `defined(babel.router_id)` idiom and for direct equality against the route's i64-form literal - the lexer parses i64 literals, so values with the high bit set (>= `0x8000_0000_0000_0000`) read as a negative i64 but round-trip losslessly for the comparison operator. |
| `bgp.lrxp.verified`     | `bool`                |    no    |  no  | `true` when the route carries a verified LRXP record set. Feature `exchange-plane`. |
| `bgp.lrxp.partial_transit` | `bool`             |    no    |  no  | `true` when the LRXP store is partial-transit forwarding material. Feature `exchange-plane`. |
| `bgp.lrxp.hint.rank`    | `int`                 |    no    |  no  | LRXP section 5.1; sender's best-path rank (1 = sender's best). `0` when absent. Feature `exchange-plane`. |
| `bgp.lrxp.hint.damp_fom` | `int`                |    no    |  no  | LRXP section 5.1; sender's route-flap figure of merit. `0` when absent. Feature `exchange-plane`. |
| `bgp.lrxp.hint.igp_cost` | `int`                |    no    |  no  | LRXP section 5.1; sender's IGP cost to next hop. `0` when absent. Feature `exchange-plane`. |
| `bgp.lrxp.policy.role`  | `int`                 |    no    |  no  | LRXP section 5.2; sender's RFC 9234 role claim. `255` when absent. Feature `exchange-plane`. |
| `bgp.lrxp.policy.import_digest` | `string`       |    no    |  no  | LRXP section 5.2; import-filter digest (hex). Empty when absent. Feature `exchange-plane`. |
| `bgp.lrxp.policy.export_digest` | `string`       |    no    |  no  | LRXP section 5.2; export-filter digest (hex). Empty when absent. Feature `exchange-plane`. |
| `bgp.lrxp.origin.origin_as` | `int`              |    no    |  no  | LRXP section 5.3; origin AS the attestation authorises. `0` when absent. Feature `exchange-plane`. |
| `bgp.lrxp.origin.max_valid_len` | `int`          |    no    |  no  | LRXP section 5.3; max prefix length the origin authorises. `0` when absent. Feature `exchange-plane`. |
| `bgp.lrxp.origin.expiry` | `int`                |    no    |  no  | LRXP section 5.3; absolute expiry timestamp. `0` when absent. Feature `exchange-plane`. |
| `roa.state`             | `roa-state`           |    no    |  no  | RFC 6811 outcome: `valid` / `invalid` / `not-found`.   |

`proto` reads a string, not a protocol object: compare it with
`proto == "bgp"` (the spelling the BIRD translator also produces). The value
comes from `Protocol::bird_name` - `"bgp"`, `"ospf"`, `"ospf3"`, `"babel"`,
`"static"`, `"direct"`, or `"unknown"`.

`roa.state` is read-only because the validation outcome is computed from the
route's prefix and origin AS at read time. The value reflects the cache state at
evaluation time - if the RTR client has applied a delta since the filter was
compiled, the new state is observed (the `FilterContext` reads the live
snapshot, not a captured one).

`bgp.atomic_aggregate`, `bgp.originator_id` and `bgp.cluster_list` are the
route-reflector loop-detection attributes (RFC 4271 section 5.1.6, RFC 4456
section 8). `bgp.atomic_aggregate` is a boolean - `true` when the length-zero
marker is present, `false` when absent. `bgp.originator_id` reads as an `ip`
(the originator's BGP Identifier) or `false` when absent, mirroring
`bgp.next_hop`'s absent representation; gate with `defined(bgp.originator_id)`
before reading. `bgp.cluster_list` reads as a `set` of `ip` values in reflection
order (most-recently-prepended first); `defined(bgp.cluster_list)` distinguishes
"no attribute" from "present but empty", and `local_cluster ~ bgp.cluster_list`
runs the canonical RR loop check directly. The BIRD translator renames
`bgp_atomic_aggregate`, `bgp_originator_id` and `bgp_cluster_list` to these lr
spellings.

`bgp.otc` is the RFC 9234 section 3.1 "Only To Customer" attribute - a 4-byte AS
number that tags a route as customer-only so it must not transit to a provider
or peer (RFC 9234 section 5 egress rule 2). It reads as an `int` (`0` when
absent or set to zero), so the canonical leak-detection idiom spells the same
way it does in BIRD: `if bgp.otc != 0 then reject;`. The `defined(bgp.otc)`
predicate distinguishes "absent" from "set to zero" - a present value of `0`
(rare but legal) reports `true` on `defined` and `0` on read, exactly as BIRD's
`bgp_otc` does. The BIRD translator renames `bgp_otc` to `bgp.otc`. The
attribute is read-only: the daemon's RFC 9234 role logic (`lr-bgp::role::otc`)
sets OTC on ingress and gates it on egress, so a filter that mutates it would
fight the role FSM.

`bgp.aigp` is the RFC 7311 "Accumulated IGP Metric" attribute - the 8-byte
accumulated metric a single administrative domain carries across contiguous BGP
ASes so BGP can select paths by IGP distance end-to-end. The attribute's value
field is a TLV stream whose type-1 TLV carries the metric; the field surfaces
the value of the first type-1 TLV (RFC 7311 section 3: later AIGP TLVs are
passed along but not used) as an `int` (`0` when absent or set to zero). The
wire value is `u64`; the DSL's `int` is `i64`, so a value exceeding `i64::MAX`
saturates - practical IGP metrics are far below `i64::MAX`. The canonical
metric-comparison idiom spells the same way it does in BIRD:
`if bgp.aigp < 100 then accept;` (prefer lower-metric paths). The
`defined(bgp.aigp)` predicate distinguishes "absent" from "set to zero" - a
present value of `0` (or an empty value field) reports `true` on `defined` and
`0` on read. The BIRD translator renames `bgp_aigp` to `bgp.aigp`. The attribute
is read-only: the daemon's best-path decision process (RFC 7311 section 4, a
future follow-up) will own the metric, so a filter that mutates it would fight
the decision process. Unlike `bgp.local_pref` / `bgp.med` / `bgp.otc`,
`bgp.aigp` is deliberately not fused by the peephole pass's `BranchFieldIntCmp`
fast path - its read parses the AIGP TLV stream (not a single `get_u32_be`), so
fusing would not save the allocation the fast path exists to avoid; both
comparison forms run the unfused `read_route_field` path.

`bgp.aggregator.asn` and `bgp.aggregator.speaker` are the RFC 4271 section 5.1.7
AGGREGATOR attribute - the `(AS, IP)` pair a BGP speaker stamps onto a route
when it summarises a less-specific across several more-specifics. BIRD spells
the attribute `bgp_aggregator` (a structured `egroup` value); lr's DSL
decomposes the pair into two fields so a policy can match either component
independently. `bgp.aggregator.asn` reads as an `int` (`0` when absent or set
to zero); `bgp.aggregator.speaker` reads as an `ip` (the speaker's IPv4
address, `false` when absent - mirroring `bgp.next_hop` / `bgp.originator_id`'s
absent representation, so gate with `defined(bgp.aggregator.asn)` before
reading the speaker). Both components are present together or absent together,
so `defined(bgp.aggregator.asn)` and `defined(bgp.aggregator.speaker)` report
the same presence - `asn` is the canonical probe. The canonical
aggregation-aware idiom spells the same way it does in BIRD:
`if defined(bgp.aggregator.asn) && bgp.aggregator.asn == 64512 then accept;`
(accept routes aggregated by a known AS). The `defined()` predicate
distinguishes "absent" from "set to zero" - a present value of AS 0 (rare but
legal) reports `true` on `defined` and `0` on read. The BIRD translator
renames `bgp_aggregator` to `bgp.aggregator.asn` (the canonical probe). The
attribute is read-only: the daemon's aggregation logic stamps it on egress, so
a filter that mutates it would fight the aggregation pipeline. Like `bgp.aigp`,
`bgp.aggregator.asn` is deliberately not fused by the peephole pass's
`BranchFieldIntCmp` fast path - its read decodes the `Aggregator` struct (a
length check + two fixed-size copies, not a single `get_u32_be`), so fusing
would not save the allocation the fast path exists to avoid.

`bgp.pmsi_tunnel` is the RFC 6514 section 5 P-Multicast Service Interface Tunnel
attribute - the provider-tunnel binding a BGP UPDATE advertises for an MVPN
auto-discovery route (Intra-AS I-PMSI, Inter-As I-PMSI, S-PMSI, Leaf A-D).
BIRD exposes the attribute in its filter language as `bgp_pmsi_tunnel` (an
opaque bytestring - `EAF_TYPE_OPAQUE` + `T_ENUM_EMPTY` - where the only
meaningful operation is `defined(bgp_pmsi_tunnel)` ("does the route carry a
PMSI Tunnel binding?")); lr's DSL mirrors that surface as a read-only `bool`
-- `true` when the attribute is present, `false` when absent. The canonical
presence-probe idiom spells the same way it does in BIRD:

```
if defined(bgp.pmsi_tunnel) then reject;   # drop MVPN A-D routes
                                           # on a non-MVPN edge
```

The `defined(bgp.pmsi_tunnel)` predicate consults `has_pmsi_tunnel` (the
attribute is on the route), not `pmsi_tunnel().is_some()` (which collapses
"absent" and "malformed" together); the "present but malformed" case (a
partial-bit UPDATE from a non-MVPN peer, a truncated header, a Tunnel Type
0 with a non-empty Tunnel Identifier, a Tunnel Type 6 with an endpoint width
other than 4 or 16 bytes) stays defined so a partial-bit UPDATE does not get
a false read. The BIRD translator renames `bgp_pmsi_tunnel` to
`bgp.pmsi_tunnel`. The attribute is read-only: it carries the
provider-tunnel binding the MVPN data plane needs, so a filter that mutates
it would corrupt multicast forwarding. The field surfaces as a `Bool`, so
the int-comparison `BranchFieldIntCmp` fast path the peephole pass fuses
`bgp.local_pref` / `bgp.med` / `bgp.otc` into does not arise; every
`bgp.pmsi_tunnel` read runs the unfused `read_route_field` path.

`ospf.metric1` is the RFC 2328 section 16 / RFC 5340 section 4.1 primary OSPF
metric - the SPF cost for intra-area and inter-area routes, the
cost-plus-external metric for type-1 external routes, and the cost alone for
type-2 external routes. BIRD exposes the value as `ospf_metric1` (an `int` eattr
the OSPF protocol attaches); lr's DSL spells it `ospf.metric1` (read-only
`int`). The mapping is one `match` on `route.protocol` plus one field read off
`route.preference.metric` - no BTreeMap lookup, no allocation, no codec; cheaper
than any `bgp.*` accessor that decodes a path attribute. A non-OSPF route reads
as `0` (the eattr default for an unattached `ospf_metric1` reference), so the
canonical idiom

```
if defined(ospf.metric1) && ospf.metric1 > 100 then reject;  # drop
                                                              # high-cost
                                                              # OSPF routes
```

short-circuits on the `defined()` arm for a non-OSPF route the same way it does
in BIRD. The `defined(ospf.metric1)` predicate consults `has_metric1` (the route
is an OSPFv2 / OSPFv3 route), not `metric1().is_some()` - the latter would
collapse "non-OSPF route" and "OSPF route with metric 0" together via the `0`
read; the former keeps an OSPF route with cost 0 defined so a cost-0 OSPF route
does not get a false "absent" read. The BIRD translator renames `ospf_metric1`
to `ospf.metric1`; with `ospf_metric2`, `ospf_tag` and `ospf_router_id` renamed
alongside the `ospf.metric2` / `ospf.tag` / `ospf.router_id` increments, every
OSPF per-route attribute BIRD's filter grammar declares has a faithful lr-DSL
spelling; the remaining unmappable per-route attributes are the Babel triplet
`babel_metric` / `babel_router_id` / `babel_seqno`, gated by the `babel_` prefix
in `UNMAPPABLE_PREFIXES`. The field surfaces as an `Int` and the read is one
`match` plus one field read (no allocation), so the peephole pass's
`BranchFieldIntCmp` fast path fires on `ospf.metric1 == N` / `ospf.metric1 > N`
/ etc. - the same fast path `bgp.local_pref` / `bgp.med` / `bgp.otc` use,
avoiding the `Value::Int` allocation + push the unfused sequence pays.

`ospf.metric2` is the RFC 2328 section 16.4 / RFC 5340 section 4.8.5 type-2
external OSPF metric - the E-bit-set LSA metric the section 16.4 (6)
type-2 preference ranks against (alone; the cost to the ASBR breaks
the tie, and that cost lives in `ospf.metric1` for type-2 externals
in lr's `preference.metric` model). BIRD exposes the value as
`ospf_metric2` (an `int` eattr the OSPF protocol attaches to
type-2 external routes); lr's DSL spells it `ospf.metric2`
(read-only `int`). The mapping is one protocol-kind `match` plus one
BTreeMap lookup plus one 4-byte read on `route.attributes` - the
type-2 external metric rides the private `LrOspfMetric2` path-
attribute tag (code point 253 - stripped at BGP encode, the same
shape `LrMplsLabelStack` at 255 and `LrExchangePlaneRecords` at 254
use) that `lr-router::instance::ospf_ops::ospf_recompute` attaches
for type-2 externals. The protocol-kind `match` is a cheap fast-path
rejection for non-OSPF routes that avoids the BTreeMap lookup
entirely; the OSPF route computation never attaches the tag to a
non-OSPF route, but a hand-crafted route that violates the invariant
still reads as `0` (defensive). A non-type-2-external route -
non-OSPF, intra-area, inter-area or type-1 external - reads as `0`
(the eattr default for an unattached `ospf_metric2` reference), so
the canonical idiom

```
if defined(ospf.metric2) && ospf.metric2 > 100 then reject;  # drop
                                                              # high-cost
                                                              # type-2
                                                              # externals
```

short-circuits on the `defined()` arm for a non-type-2-external route
the same way it does in BIRD. The `defined(ospf.metric2)` predicate
consults `has_metric2` (the route is an OSPFv2 / OSPFv3 type-2
external route - the `LrOspfMetric2` attribute is present), not
`metric2().is_some()` - the latter would collapse "absent" and
"malformed" together via the `None` read; the former keeps a
type-2 external with metric 0 defined so a metric-0 type-2 external
does not get a false "absent" read. The BIRD translator renames
`ospf_metric2` to `ospf.metric2`.
The field surfaces as an `Int` and the read is one lookup plus one
fixed-width read (no allocation), so the peephole pass's
`BranchFieldIntCmp` fast path fires on `ospf.metric2 == N` /
`ospf.metric2 > N` / etc. - the same fast path `ospf.metric1` /
`bgp.local_pref` / `bgp.med` / `bgp.otc` use, avoiding the
`Value::Int` allocation + push the unfused sequence pays. The C ABI
does not expose a setter for the `LrOspfMetric2` tag - embedders read
the field but never inject it; the OSPF daemon is the only producer.

`ospf.tag` is the RFC 2328 section A.4.5 bullet h / RFC 3101 section 2.3 /
RFC 5340 section A.4.7 T bit / RFC 8362 section 3.6 External-Prefix sub-TLV 3
external route tag - the 32-bit tag carried in type-5 / type-7
AS-external-LSA bodies. BIRD exposes the value as `ospf_tag` (an
`int` eattr the OSPF protocol attaches to external routes); lr's
DSL spells it `ospf.tag` (read-only `int`). The mapping is one
protocol-kind `match` plus one `Option<u32>` field read off
`route.tag` - the route tag rides the existing `Route::tag` field
(also written by the `SetTag` policy action for the operator-side
override) that `lr-router::instance::ospf_ops::ospf_recompute`
populates from the LSA's tag for external routes. The protocol-kind
`match` is a cheap fast-path rejection for non-OSPF routes that
avoids the field read entirely; the OSPF route computation never
attaches the tag to a non-OSPF route, but a `SetTag`-overridden
BGP route (the legitimate case where `Route::tag` carries an
operator-assigned tag for OSPF redistribution) still reads as `0`
on `ospf.tag` because the protocol-kind fast path rejects
non-OSPF routes (defensive, mirrors `ospf.metric1`'s protocol-kind
check). A route without a tag - a non-OSPF route, an intra-area /
inter-area OSPF route, or a v3 external without the T bit set -
reads as `0` (the eattr default for an unattached `ospf_tag`
reference), so the canonical idiom

```
if defined(ospf.tag) && ospf.tag == 3735928559 then accept;  # admit
                                                            # routes tagged
                                                            # 0xdead_beef on
                                                            # the upstream
                                                            # side
```

short-circuits on the `defined()` arm for a route without a tag the
same way it does in BIRD. The `defined(ospf.tag)` predicate consults
`has_tag` (the route is an OSPFv2 / OSPFv3 external route with a
non-`None` `Route::tag`), not `tag().is_some()` - the two agree, but
`has_tag` spells the contract: the v2 LSA body always carries a
4-byte tag field (zero being well-formed per RFC 2328 section A.4.5), so a
v2 external surfaces `Some(t)` and `defined(ospf.tag)` is true even
when the tag is zero; the v3 form's T bit (RFC 5340 section A.4.7) and the
Extended-LSA External-Prefix sub-TLV 3 (RFC 8362 section 3.6) distinguish
"no tag" (T bit clear, no sub-TLV) from "tag of zero" (T bit set,
value 0). The BIRD translator renames `ospf_tag` to `ospf.tag`.
The field surfaces as
an `Int` and the read is one `match` plus one `Option<u32>` field
read (no allocation, no BTreeMap lookup), so the peephole pass's
`BranchFieldIntCmp` fast path fires on `ospf.tag == N` /
`ospf.tag != N` / etc. - the same fast path `ospf.metric1` /
`ospf.metric2` / `bgp.local_pref` / `bgp.med` / `bgp.otc` use,
avoiding the `Value::Int` allocation + push the unfused sequence
pays. Unlike `ospf.metric2` (whose `LrOspfMetric2` attribute has
no C ABI setter), the C ABI exposes the existing `lr_route_set_tag`
setter, so embedders can construct a route carrying a tag - the
binding tests exercise both the "absent" and "present" paths.

`ospf.router_id` is the RFC 2328 section A.4 `Advertising Router` field
/ RFC 5340 section A.4 the same field on every v3 LSA - the 32-bit OSPF
Router-ID of the router that originated the LSA the route was
computed from. For intra-area stub routes this is the Router-LSA's
advertising router (the router that owns the stub network); for
intra-area transit routes it is the Network-LSA's advertising
router (the DR); for inter-area routes it is the summary-LSA's
advertising router (the ABR); for external routes it is the
AS-external-LSA's advertising router (the ASBR). BIRD exposes the
value as `ospf_router_id` (an `int` eattr the OSPF protocol
attaches to every route); lr's DSL spells it `ospf.router_id`
(read-only `int`). The OSPF Router-ID rides the private
`LrOspfRouterId` path-attribute tag (code point 252 - stripped at
BGP encode, the same shape `LrOspfMetric2` at 253,
`LrExchangePlaneRecords` at 254 and `LrMplsLabelStack` at 255
use); the OSPF route computation
(`lr-router::instance::ospf_ops::ospf_recompute`) attaches the
attribute for every OSPFv2 / OSPFv3 route with a known originating
LSA. The codec half adds the `router_id: Option<u32>` field to
`lr-ospf::spf::SpfRoute` (populated for both v2 and v3 intra-area
stub / transit routes, v2 / v3 inter-area summary routes and the
v3 Intra-Area-Prefix-LSA walk). The mapping is one protocol-kind
`match` plus one BTreeMap lookup plus one 4-byte read on
`route.attributes` (no allocation, no codec - the value layout is a
fixed 4-byte `u32`, read in place via `Attributes::get_u32_be`).
The same shape as `ospf.metric2` (which reads a different private
tag), more expensive than `ospf.metric1` / `ospf.tag` (which read
struct fields, no lookup). A route without the attribute - a
non-OSPF route, or an OSPF route whose computation could not
identify the originating LSA's advertising router (a defensive
fallback; the LSA header always carries the field per RFC 2328
section A.4, so the OSPF route computation populates it for every
received OSPF route) - reads as `0` (the eattr default for an
unattached `ospf_router_id` reference), so the canonical idiom

```
if defined(ospf.router_id) && ospf.router_id == 3221225985 then accept;  # admit
                                                                          # routes
                                                                          # sourced
                                                                          # by
                                                                          # 192.0.2.1
                                                                          # (0xc000_0201)
```

short-circuits on the `defined()` arm for a route without the
attribute the same way it does in BIRD. The `defined(ospf.router_id)`
predicate consults `has_router_id` (the route is an OSPFv2 / OSPFv3
route with the `LrOspfRouterId` attribute physically present),
not `router_id().is_some()` - the two agree on the
present-with-non-zero case (both true), but the distinction
matters when a router carries Router-ID 0.0.0.0 (RFC 2328 section 3.1.b
recommends a non-zero Router-ID but does not forbid it):
`has_router_id` keeps "OSPF route with Router-ID 0" defined so the
canonical idiom `if defined(ospf.router_id) && ospf.router_id == 0
then accept;` does not drop such a route. The BIRD translator
renames `ospf_router_id` to `ospf.router_id` (and removes it from
`UNMAPPABLE_WORDS` - with this release every OSPF per-route
attribute BIRD's filter grammar declares has a faithful lr-DSL
spelling). The field surfaces as an `Int` and the read is one
protocol-kind `match` plus one BTreeMap lookup plus one 4-byte
read (no allocation), so the peephole pass's `BranchFieldIntCmp`
fast path fires on `ospf.router_id == N` / `ospf.router_id != N` /
etc. - the same fast path `ospf.metric1` / `ospf.metric2` /
`ospf.tag` / `bgp.local_pref` / `bgp.med` / `bgp.otc` use, avoiding
the `Value::Int` allocation + push the unfused sequence pays. Like
`ospf.metric2` (whose `LrOspfMetric2` attribute has no C ABI
setter), the `LrOspfRouterId` attribute has no C ABI setter -
embedders read the field but never inject it; the OSPF daemon is
the only producer, so the binding tests exercise only the "absent"
path (the "present" path is exercised by the `lr-policy::ospf`
unit tests that synthesize the attribute directly and the
`lr-router::instance::tests` integration test that populates it
via the OSPF route computation).

The `bgp.lrxp.*` fields expose the LRXP exchange-plane records a route carries
(design `docs/research/EXCHANGE-PLANE.md`). They are feature-gated
behind `exchange-plane` and only parse when the feature is on; a feature-less
build rejects `bgp.lrxp.*` at parse time with `UnknownBgpField`. The surface
has three shapes:

- `bgp.lrxp.verified` (bool) and `bgp.lrxp.partial_transit` (bool) - the two
  bare predicates. `verified` is `true` when the route carries a tag-checked
  record set the ingress hook accepted; `partial_transit` is `true` when the
  store is forwarding material that crossed a non-lr hop (design section 7).
  Both read as `false` when the route carries no LRXP attribute - the non-LRXP
  peer fallback.
- `bgp.lrxp.hint.{rank,damp_fom,igp_cost}` (int) - the scope-1 feasibility hint
  (design section 5.1). `rank` is the sender's best-path rank (1 = the path the
  sender itself uses); `damp_fom` is the sender's route-flap figure of merit;
  `igp_cost` is the sender's IGP cost to the next hop. All read as `0` when the
  route carries no verified hint record.
- `bgp.lrxp.policy.{role,import_digest,export_digest}` (int / string / string)
  -- the scope-1 policy intent (design section 5.2). `role` is the sender's RFC
  9234 role claim (advisory; `255` = unspecified when absent). The digests are
  lowercase hex strings so two sessions can compare filter fingerprints with
  `==`. `role` reads as `255`, the digests as empty strings when absent.
- `bgp.lrxp.origin.{origin_as,max_valid_len,expiry}` (int) - the provenance
  origin attestation (design section 5.3). `origin_as` is the AS the attestation
  authorises; `max_valid_len` is the ROA maxLength idea without the PKI;
  `expiry` is the absolute timestamp after which the record expires. All read
  as `0` when absent.

The canonical LRXP idiom is adjusting `local-pref` based on the sender's
hint rank - a route whose sender reports it as rank > 1 is a poor repair
candidate (design section 5.1) and can be deprioritised:

```filter
if bgp.lrxp.hint.rank > 1 then { bgp.local_pref = 50; accept; }
accept;
```

The fallback is built into the accessors: a route from a non-LRXP peer (no
`LrExchangePlaneRecords` attribute) reads `rank` as `0`, the `rank > 1` test is
false, the local-pref write does not fire - the filter no-ops on peers that do
not run the plane, exactly as the exchange plane requires. `defined(bgp.lrxp.*)`
distinguishes "absent" from "set to the default value" the same way
`defined(bgp.otc)` does: the bare predicates are defined iff the route carries
an LRXP store of any kind; the per-record fields are defined iff the route
carries a verified store AND the corresponding record class is present in it.
The fields are read-only: the daemon's ingress hook owns the store; a filter
that mutates them would fight the ingress path.

---

## 6. Limits

Two compile-time limits bound the parser and evaluator:

| Limit            | Value | Where defined                           | Effect when exceeded                 |
| ---------------- | ----- | --------------------------------------- | ------------------------------------ |
| `MAX_EXPR_DEPTH` | 108   | `crates/lr-policy/src/filter/parser.rs` | Parse error `RecursionLimitExceeded` |
| `MAX_CALL_DEPTH` | 64    | `crates/lr-policy/src/filter/eval.rs`   | Runtime error `CallDepthExceeded`    |

`MAX_EXPR_DEPTH` bounds every statement descent (`parse_stmt`) and every
expression descent (`parse_unary`) of the recursive-descent parser. It exists
because a deeply nested input (thousands of unclosed `[`, or a long `!!!!`
chain) would otherwise overflow the thread stack - the nightly `filter_parser`
fuzz target found a 3 911-byte input of nested `[` that did. Bounding the parse
also bounds the built AST's height, so the evaluator's recursive walk over that
AST is bounded by the same limit. The bound is checked as `depth > 108`, so a
depth of exactly 108 is accepted.

`MAX_CALL_DEPTH` bounds the nesting of user-defined function calls (64 frames);
it is unrelated to expression depth.

---

## 7. Worked examples

Every example below is pinned by `crates/lr-policy/tests/grammar_corpus.rs` -
the test compiles the body through `lr_policy::filter::compile` and asserts `Ok`
(or `Err` where noted). If the grammar changes, the test breaks first. Between
them the examples cover prefix-set ranges (section 7.2), `reject` with a reason
(section 7.4), `case` (section 7.5), user-defined functions (section 7.6) and
the set operations (section 7.7).

### 7.1 Accept-on-prefix, reject-otherwise

```text
if net ~ 10.0.0.0/8 then accept;
reject;
```

### 7.2 Prefix-set range membership (BIRD `{ge,le}` syntax)

```text
if net ~ [ 10.0.0.0/8{16,24} ] then accept;
reject;
```

### 7.3 LOCAL_PREF policy with arithmetic and short-circuit AND

```text
let pref_floor = 100;
let pref_cap = pref_floor * 2;
if bgp.local_pref < pref_cap && net ~ 10.0.0.0/8 then {
    bgp.local_pref = pref_cap;
    bgp.communities += [ 64512:100 ];
    accept;
}
reject;
```

### 7.4 ROA-gated import

```text
if roa.state == "invalid" then reject with "roa-invalid";
if roa.state == "valid" then {
    bgp.local_pref = 200;
    accept;
}
reject;
```

### 7.5 `case` over BGP ORIGIN

```text
case bgp.origin {
    0 => accept;
    1 => { bgp.local_pref = 50; accept; }
    default => reject;
}
```

### 7.6 User-defined function

```text
function is_internal(asn) => bool {
    return asn == 64500;
}
if is_internal(bgp.as_path.first) then {
    bgp.local_pref = 200;
    accept;
}
reject;
```

The `=> bool` after the parameter list is a _documentation-only_ return-type
annotation - the DSL is dynamically typed, so the annotation is parsed but never
enforced. The `=>` token is the same one used by `case` arms; there is no `->`
form in the DSL.

### 7.7 Community-set mutation via `delete` and `filter`

```text
bgp.communities = delete(bgp.communities, [ 64512:* ]);
bgp.communities = filter(bgp.communities, [ 65000:100 ]);
if empty(bgp.communities) then reject;
accept;
```

### 7.8 AS-path membership

```text
if bgp.as_path ~ [ 64500, 64502 ] then accept;
reject;
```

The `~` operator on an AS-path is a flat set-membership test: the route matches
if any AS in its AS_PATH is one of the listed values. BIRD-style AS-path regex
is not implemented in the matcher - see section 3.4. A bare `_` inside a set
literal is a parse error; the elements are comma-separated.

### 7.9 Extended-community tuple

```text
bgp.ext_communities += [ (rt, 64512, 100) ];
if bgp.ext_communities ~ [ (rt, 64512, 100) ] then accept;
reject;
```

The local part of an extended community is always a concrete integer; there is
no `*` wildcard form for the local part. Matching is exact record membership -
the whole 8-byte wire record must match, so a two-octet-AS route target and a
four-octet-AS route target with the same numbers never compare equal, exactly
as BIRD's `ec_set_contains` compares the full u64.

The tuple encodes a transitive community. The administrator literal picks the
wire form, as BIRD's `f_new_ec_item` does: an AS number that fits two octets
takes type `0x00` (RFC 4360 section 3.1, with a four-byte local administrator),
a larger AS number takes type `0x02` (RFC 5668 section 2), and an IPv4 literal
takes type `0x01` (RFC 4360 section 3.2) - each with subtype `0x02` (Route
Target) or `0x03` (Route Origin / SoO). The non-transitive variants (`0x42`,
`0x41`) are not produced by the tuple syntax.

### 7.10 Large-community triple

```text
bgp.large_communities += [ 64512:100:200 ];
if bgp.large_communities ~ [ 64512:100:200 ] then accept;
reject;
```

### 7.11 Reject parse error: empty body

```text
{}
```

Parses as `Err(ParseError { kind: EmptyFilterBody, ... })`.

### 7.12 Reject parse error: undeclared function call

```text
if typo_function(net) then accept;
reject;
```

Parses as `Err(ParseError { kind: UnknownFunctionCall, ... })` because
`typo_function` is neither a built-in nor a declared user function.

### 7.13 Reject parse error: `+=` on a scalar field

```text
bgp.local_pref += 1;
```

Parses as `Err(ParseError { kind: ReadOnlyField("bgp.local_pref"), ... })`.

### 7.14 Reject parse error: recursion-depth exceeded

A literal of 200 unclosed `[` characters parses as `Err(ParseError { kind:
RecursionLimitExceeded, ... })` because the nesting exceeds `MAX_EXPR_DEPTH =
108`. (The exact 3 911-byte crasher from the nightly fuzzer is pinned by
`crates/lr-policy/tests/filter_corpus.rs::nightly_nested_set_crasher_is_now_rejected_not_fatal`.)

Note: the parser also collapses any lexer error into `EmptyFilterBody` because
`Lexer::tokenize` returns `Err` as a single failure and `Parser::new`
substitutes a one-element `[Eof]` token stream - a typo in a string escape
therefore surfaces as "filter body is empty" rather than "lexer error at line N
col M". The companion corpus test pins this behaviour.

---

## 8. Relationship to BIRD

The DSL is intentionally a _subset_ of BIRD 2's `filter` grammar. The material
divergences are:

| Construct                | BIRD 2                          | librouting                        |
| ------------------------ | ------------------------------- | --------------------------------- |
| Boolean operators        | `&&`, `\|\|`, `!`               | identical                         |
| Equality / assignment    | one `=` - grammar position decides (`term '=' term` is equality; `dynamic_attr '=' term ';'`, `static_attr '=' term ';'`, `symbol_known '=' term ';'` are assignments; BIRD 2 has no `:=` token) | `==` / `=`                        |
| Match / non-match        | `~` / `!~`                      | identical                         |
| Attribute names          | `bgp_path`, `bgp_local_pref`, ..., `ospf_metric1`, `ospf_metric2`, `ospf_tag`, ... | `bgp.as_path`, `bgp.local_pref`, ..., `ospf.metric1`, `ospf.metric2`, `ospf.tag`, ... |
| Variables                | typed (`int x = 5;`)            | untyped (`let x = 5;`)            |
| `case` arm separator     | `:`                             | `=>`                              |
| `case` else arm          | `else:`                         | `default =>`                      |
| `case` range arm `a..b:` | supported                       | not supported (fail-closed)       |
| `define NAME = value;`   | constant, substituted textually | no equivalent; the translator substitutes the text |
| Function declaration     | `function name(int a, ...) { ... }` | `function name(a, ...) { ... }`; the optional `=> type` annotation is documentation |
| `roa_check(table)`       | `ROA_VALID` / `ROA_UNKNOWN` / `ROA_INVALID` | `roa.state == "valid"` / `"not-found"` / `"invalid"` |

BIRD spells the operators symbolically too - there are no `and` / `or` / `not`
keywords in BIRD 2 - and it keeps `~` / `!~` / `!=` / `<=` / `>=` shared with
this DSL.

The BIRD -> lr translator is
[`crates/lr-cli/src/translate_bird_filter.rs`](../crates/lr-cli/src/translate_bird_filter.rs).
It rewrites `case` arms, passes `!~` through, strips the parameter and return
types of functions, and refuses to emit any filter whose body contains a
construct it cannot map faithfully. The single `=` is rewritten positionally: a
statement-position `=` stays an assignment (lr's assignment spelling is the same
character), every term-position `=` becomes `==`, and a `where` clause - one
term in BIRD's grammar - treats every `=` as the equality. A `:=` that BIRD 2
would reject is tolerated as an assignment spelling for configs written against
lr's older translation notes. `crates/lr-cli/src/compat.rs` owns dialect
detection and the load path that routes a BIRD file through the translator.

---

## 9. References

- Source of truth:
  [`crates/lr-policy/src/filter/`](../crates/lr-policy/src/filter/) -
  `lexer.rs`, `parser.rs`, `ast.rs`, `eval.rs`, `bytecode.rs`,
  `peephole.rs`, `span.rs`.
- Operator precedence: `BinaryOp::precedence` in
  [`crates/lr-policy/src/filter/ast.rs`](../crates/lr-policy/src/filter/ast.rs).
- Limits: `MAX_EXPR_DEPTH` in `parser.rs`, `MAX_CALL_DEPTH` in `eval.rs`.
- Companion test:
  [`crates/lr-policy/tests/grammar_corpus.rs`](../crates/lr-policy/tests/grammar_corpus.rs).
- End-to-end recipe:
  [`docs/examples/filter_dsl_roa.md`](examples/filter_dsl_roa.md).
- BIRD compat translator:
  [`crates/lr-cli/src/translate_bird_filter.rs`](../crates/lr-cli/src/translate_bird_filter.rs).
- BIRD 2 grammar (reference):
  [`filter/config.Y`](https://gitlab.nic.cz/labs/bird/-/blob/master/filter/config.Y)
  and
  [`conf/cf-lex.l`](https://gitlab.nic.cz/labs/bird/-/blob/master/conf/cf-lex.l)
  in the BIRD source tree.
