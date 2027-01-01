# The librouting native configuration DSL (`.lr`)

The `.lr` DSL is the configuration dialect `lr-daemon` reads when it is
selected with `--config-dialect lr` or recognised from the file content.
This document specifies that grammar, the block vocabulary and the
`lr-daemon config check` / `lr-daemon config to-dsl` commands. Read it
before writing a daemon configuration by hand, or before extending
`crates/lr-cli/src/config_dsl/`.

The commented reference file is
[`templates/daemon.lr`](../templates/daemon.lr); the grammar below is
derived from `crates/lr-cli/src/config_dsl/` (`lexer.rs`, `parser.rs`,
`emit.rs`). When the two disagree, the code wins.

The TOML dialect is the legacy input. It no longer loads - every load
path refuses it with a one-line error - and `lr-daemon config to-dsl`
is the one-way converter that reads it. A `.toml`-named file whose
content no dialect recognises (an empty or comment-only file) resolves
to the legacy dialect too, so the refusal still names the migration.
`toml` in a `--dialect` list selects the legacy dialect (the
converter reads it; the load paths refuse it).

Design ground rules:

- **One language for structure and policy.** Filter bodies are written
  directly between braces - no TOML string escaping, no `body = "..."`
  quoting games. The filter language itself
  ([`filter_dsl_grammar.md`](filter_dsl_grammar.md)) is embedded
  verbatim; its grammar does not change here.
- **Independent, not a BIRD replica.** BIRD's one-language model and
  brace/semicolon style are the inspiration; the block names, the key
  vocabulary and the semantics are lr's own. Keys keep their exact TOML
  spelling, so both frontends share one dispatch and cannot drift.
- **Declarative and non-Turing-complete.** Sections, typed key-value
  options (with duration/scale unit suffixes), named-object blocks and
  `include`. Deliberately absent: loops, arbitrary expressions,
  variables, side effects.
- **Fail closed where it matters.** Unknown keys inside the protocol
  and policy sections (`ospf`, `babel`, `ldp`, `damping`, `bgp.rpki`,
  `kernel`, `roa`, `filter`, `redistribute`, `aggregate`,
  `static.route`, `peer-template` and the policy bank) are hard
  errors (typo
  protection). Unknown keys under `bgp`, inside a `peer` block and at
  top level stay tolerated-with-warning for forward compatibility - the
  exact posture of the TOML frontend, because it is the same code.
  Unknown block names are always errors.

## Lexical structure

```ebnf
file         = { statement } ;
statement    = block | key_stmt | include_stmt ;

block        = block_name [ identity ] "{" { statement } "}" ;
key_stmt     = key_name value ";" ;
include_stmt = "include" string ";" ;

block_name   = ident ;
key_name     = ident ;
identity     = string | ident | number ;

value        = string | word | list ;
list         = "[" [ list_item { "," list_item } [ "," ] ] "]" ;
list_item    = string | word ;

word         = "true" | "false"          (* bool    *)
             | number unit               (* suffixed *)
             | number                    (* number  *)
             | ident ;                   (* bare word *)
ident        = word_char { word_char } ;
word_char    = alpha | digit | "_" | "-" | "." | ":" | "/" ;

number       = digit { digit } [ "." digit { digit } ] ;
unit         = "ms" | "us" | "s" | "m" | "h" | "k" | "M" ;

string       = '"' { string_char | escape } '"' ;
escape       = "\\" ? any character ? ;
comment      = "#" { ? any character except newline ? } ;
```

- Blank space (space, tab, CR, LF) and `#` comments are insignificant.
- A bare word is a maximal run of `word_char`; it is classified by
  shape, in this order: `true`/`false`, a number followed by a unit
  suffix, a number, otherwise an identifier. So `10.0.0.1`,
  `192.0.2.2:179`, `203.0.113.0/24` and `-4` are all bare words whose
  text is handed to the shared key dispatch unchanged. A block name or
  key name must classify as an identifier; `90s` is a suffixed number
  and cannot name a key.
- Unit suffixes are case-sensitive: `M` is mega, `m` is minutes, `H` is
  not a suffix at all. The suffix is *not* expanded by the lexer.
- Strings are double-quoted. `\"`, `\\`, `\n`, `\t` and `\r` are
  translated; any other escape is kept verbatim (backslash included),
  matching `daemon_config::unescape_string` so the escape channel
  round-trips. A newline inside a string is kept. An unterminated
  string, or a backslash at the end of the file, is an error.
- A list element is a string or a bare word only: booleans and
  suffixed numbers are rejected, and lists do not nest.
- Any other character (for example `=`, `~`) is a token the grammar
  rejects outside a filter body - only filter syntax contains them.
  Inside a filter body the raw source is sliced, so anything goes.

## Blocks and sections

One DSL block corresponds to one TOML section or array-of-tables entry.
The block name, its optional identity argument and the TOML section it
lowers to:

| DSL block                       | identity lowers to | TOML section              |
| ------------------------------- | ------------------ | ------------------------- |
| `bgp { }`                       | -                  | `[bgp]`                   |
| `bgp { rpki { } }`              | -                  | `[bgp.rpki]`              |
| `bgp { peer-health { } }`       | -                  | `[bgp.peer_health]`       |
| `logging { }`                   | -                  | `[logging]`               |
| `safety { }`                    | -                  | `[safety]`                |
| `shutdown { }`                  | -                  | `[shutdown]`              |
| `ospf { }`                      | -                  | `[ospf]`                  |
| `ospf_auth { }`                 | -                  | `[ospf.auth]`             |
| `ospf { area ID { } }`          | `id`               | `[[ospf.area]]`           |
| `ospf { interface NAME { } }`   | `name`             | `[[ospf.interface]]`      |
| `ospf { prefix-sid P { } }`     | `prefix`           | `[[ospf.prefix_sid]]`     |
| `ospf { mapping-server P { } }` | `prefix`           | `[[ospf.mapping_server]]` |
| `ospf { srv6-locator P { } }`   | `prefix`           | `[[ospf.srv6_locator]]`   |
| `babel { }`                     | -                  | `[babel]`                 |
| `babel { key { } }`             | -                  | `[[babel.key]]`           |
| `babel { interface NAME { } }`  | `name`             | `[[babel.interface]]`     |
| `static { }`                    | -                  | none (container only)     |
| `static { route P { } }`        | `prefix`           | `[[static.route]]`        |
| `ldp { }`                       | -                  | `[ldp]`                   |
| `ldp { interface NAME { } }`    | `name`             | `[[ldp.interface]]`       |
| `ldp { targeted ADDR { } }`     | `address`          | `[[ldp.targeted]]`        |
| `ldp { bind P { } }`            | `prefix`           | `[[ldp.bind]]`            |
| `damping { }`                   | -                  | `[damping]`               |
| `kernel { }`                    | -                  | `[kernel]`                |
| `bgp-ls { }`                    | -                  | `[bgp_ls]`                |
| `peer NAME { }`                 | `name`             | `[[peer]]`                |
| `peer-template NAME { }`        | template name      | `[peer-template.NAME]`    |
| `prefix-list NAME { }`          | `name`             | `[[prefix-list]]`         |
| `as-path-list NAME { }`         | `name`             | `[[as-path-list]]`        |
| `community-list NAME { }`       | `name`             | `[[community-list]]`      |
| `route-map NAME { }`            | `name`             | `[[route-map]]`           |
| `filter NAME { }`               | `name`             | `[[filter]]`              |
| `filter-function NAME { }`      | `name`             | `[[filter_function]]`     |
| `roa { }`                       | -                  | `[[roa]]`                 |
| `bgp.roa_source { }`            | -                  | `[[bgp.roa_source]]`      |
| `bgp.network_route_map { }`     | -                  | `[[bgp.network_route_map]]` |
| `redistribute { }`              | -                  | `[[redistribute]]`        |
| `aggregate { }`                 | -                  | `[[aggregate]]`           |

- The identity argument is sugar for the identity key: `peer "core-1"`
  behaves exactly as if `name "core-1";` were the first statement of the
  block. An explicit inner key of the same name overrides it.
- The dotted section vocabulary of TOML (`ospf.prefix_sid`) becomes
  nesting or kebab-case block names; the _keys_ inside keep their exact
  TOML spelling (`hello_interval_ms`, `origin_as`, `match_prefix`, ...).
  This is what makes one shared dispatch possible.
- Every block may appear more than once. A single-section block
  merges its keys in file order, exactly like repeated TOML tables;
  an array block appends a new entry each time, so two
  `route-map "x"` blocks are two entries of one map. Same-named
  `prefix-list` / `as-path-list` / `community-list` blocks are entries
  of one list, in file order - FRR applies same-named
  `ip prefix-list` / access-list lines as one sequence, and the
  converter emits one block per FRR line. A key set twice - in one
  block or across a repeated single-section block - warns with both
  line numbers (`key 'hold_time' is set again (first set on line 1) -
  the later value wins`); the merge itself is unchanged. Array-block
  entries are separate key spaces, and a key an `include`d snippet
  re-sets in its own file does not warn - that is the
  parameterization idiom, not a duplicate.
- Sub-blocks (`area`, `interface`, `key`, `rpki`, `route`, ...) are only
  valid inside their parent block; at top level they are errors.
- `static` is a container for its `route` blocks: it has no TOML section
  and no keys of its own, so a key directly inside it is warned about
  and ignored.
- `peer-template` needs a non-empty name without a `.`; `filter` needs a
  name (`DaemonConfig::finalize` rejects an unnamed filter);
  `babel { key { } }` takes no identity. An identity argument on a
  block that does not accept one (`babel { key "x" { } }`, `roa "x"
  { }`, `bgp "x" { }`) is a parse error rather than silently dropped.
- A block statement is recognised by lookahead: `name {` or
  `name STRING|IDENT|NUMBER {`. Anything else is a `key value;`
  statement.

## Keys and values

Every key of the TOML schema is accepted verbatim:

```lr
bgp {
    local_as 64512;
    peer_as 64513;
    router_id 10.0.0.1;
    hold_time 90s;                      # unit suffix: 90 seconds
    mrai_ms 30s;                        # RFC 4271 section 9.2.1.1 pacing (ms; unset = 0 = off, FRR's default posture)
    mp_families [ipv4-unicast, ipv6-unicast];
    install_kernel true;
    networks [203.0.113.0/24, 198.51.100.0/24];
    # 2.x capability block (issue #101):
    extended_message true;              # RFC 8654
    bgp_role "provider strict";         # RFC 9234 (role + optional strict)
    hostname "border-r1";               # draft-walton-bgp-hostname-capability-02
    domain_name "example.net";
    bfd_strict_mode true;               # requires bfd true (draft-ietf-idr-bgp-bfd-strict-mode-19)
    software_version "lr/2.0";          # draft-abraitis-bgp-version-capability-18
    software_version_encoding "latest"; # "latest" (default) | "draft-11"
    paths_limit "1:1:16,2:1:32";        # draft-ietf-idr-addpath-paths-limit-00
    paths_limit_action "teardown";      # "discard" (default) | "teardown" (section 4)
    paths_limit_cease_subcode 64;       # section 4 subcode wire value (IANA still TBD, section 7.2)
    link_local_next_hop true;           # draft-ietf-idr-linklocal-capability-06
    orf "1:1:64:both,2:1:64:receive";   # RFC 5291 capability modes
    orf_entries "1:1 10 permit 10.0.0.0/16 0 24";  # entries to send (afi:safi seq permit|deny prefix minlen maxlen)
    next_hop_self false;                 # FRR `neighbor X next-hop-self`
    next_hop_self_force false;           # force: also rewrite iBGP-learned routes
    next_hop_preserve false;             # BIRD `next hop keep`
}
```

The three `next_hop_*` keys resolve into one egress policy: the
role-based default rewrites the NEXT_HOP toward an external peer and
preserves it toward an internal one; `next_hop_self` widens the
rewrite (FRR's plain form keeps iBGP-learned routes toward an internal
peer intact, `next_hop_self_force` covers those too), and
`next_hop_preserve` disables every rewrite. Setting `next_hop_preserve`
together with `next_hop_self`, or the force bit without self, is a
load error. Per-peer overrides live inside the `peer` blocks with the
same key names.

Value lowering to the shared dispatch:

| DSL value           | string handed to the dispatch         |
| ------------------- | ------------------------------------- |
| `string`            | unescaped content                     |
| `123` / `-4`        | decimal text                          |
| `1.5`               | decimal text (float keys)             |
| `true` / `false`    | `true` / `false`                      |
| bare ident          | the token text                        |
| `[a, b]`            | `["a","b"]` (TOML array text form)    |
| `90s` / `5m` / `2h` | expanded seconds (duration keys only) |
| `100ms`             | expanded milliseconds (duration keys) |
| `50us`              | expanded microseconds (RTT keys only) |
| `100k` / `2M`       | expanded count (scale keys only)      |

Top-level keys select the protocol set: `protocol bgp;` (one name) or
`protocol "bgp,ospf";` (quoted list) or `protocols [bgp, ospf];` (list
form). Omitting them lets the daemon infer the set from the engine
content the file wires - BGP peers, a listen address, originated
networks, a spelled peer AS or labelled networks activate `bgp`;
OSPF area/interface
blocks activate `ospf`; Babel interface blocks activate `babel`; LDP
bind tables activate `ldp`; a file with no engine content keeps BGP.
`lr-daemon.md` ("Running several protocols in one process") documents
the inference and its marker list.

Every value fails closed on a typo, in both dialects and on the
command line:

- A boolean key accepts `true`, `false`, `1`, `0`, `yes`, `no`, `on`
  and `off`. Any other spelling is a parse error naming the key, so
  `graceful_shutdown flase;` fails the load instead of silently
  disabling graceful shutdown.
- A numeric key rejects anything that does not parse as an integer for
  the key's type, instead of falling back to the default. The error
  names the key and the value.
- `max_prefixes` also rejects `0` - the limit must be at least one
  route; omit the key to run without a limit.
- `max_prefix_threshold` is a percentage: `0..=100`, where `0` disables
  the early warning. Anything above 100 is a parse error naming the
  key.
- `gtsm` accepts a boolean spelling or a multihop hop count of
  `1..=254`. `0` and `255` are errors (single-hop is the bare boolean
  form).

### Unit suffixes

The whitelist lives in the parser, keyed by _(section, key)_ - the same
key name may carry different units in different sections
(`hello_interval` is seconds under `ospf`, but an alias of
`hello_interval_ms` inside a `babel interface` block):

- **Seconds** (`s` x1, `m` x60, `h` x3600): `hold_time`,
  `graceful_restart_time`, `llgr_stale_time`, `llgr_max_stale_time`,
  `grace_period`, `helper_grace_cap`, `dead_interval`, `hello_interval`
  (OSPF - hello/dead intervals are seconds per RFC 2328; OSPFv3 caps
  `dead_interval` at 65535, the 16-bit Hello field of RFC 5340
  section A.3.2), `keepalive_time`, `link_hold_time`, `targeted_hold_time`,
  `decay_interval_s`, `rxmt_interval` (the `retransmit_interval`
  alias takes the same suffixes).
- **Milliseconds** (`ms` x1, `s` x1000): `bfd_min_rx_ms`, `bfd_min_tx_ms`
  (both capped at `4294967` - RFC 5880 encodes the intervals as a
  u32-microsecond field), `gr_reconnect_ms`, `gr_recovery_ms`,
  `hello_interval_ms`, `update_interval_ms`, `mrai_ms` (RFC 4271
  section 9.2.1.1 pacing, capped at 600000 - FRR caps its
  `advertisement-interval` at 600 seconds), and the `hello_interval` /
  `update_interval` aliases inside `babel interface` blocks.
- **Microseconds** (`us` x1, `ms` x1000): `rtt_min`, `rtt_max` (Babel RTT,
  RFC 8966 section 3.4.2).
- **Scale** (`k` x1000, `M` x1_000_000): `max_prefixes`,
  `add_path_max_paths`, `label_max`, `label_min`.

A suffixed literal on a key outside the whitelist is a hard parse error
naming the key - the DSL never guesses a unit.

## Filter blocks

`filter NAME { ... }` embeds the filter DSL (a BIRD-syntax subset, see
[`filter_dsl_grammar.md`](filter_dsl_grammar.md)) natively:

```lr
filter customer-in {
    if roa.state == "not-found" then reject with "roa-unknown";
    if net ~ [ 203.0.113.0/24 ] then accept;
    reject;
}
```

The body is captured **verbatim** - the exact source text between the
braces is what `FilterSpec::body` stores, and what `config to-dsl`
re-emits. Brace matching rides the token stream, so a `}` inside `"..."`
or after `#` does not close the block and filter syntax needs no
escaping. Filter syntax is not validated at config-parse time: the body
reaches the filter compiler at daemon startup, exactly where a TOML
`body = "..."` string would, keeping both frontends byte-for-byte
comparable. `finalize` requires the name and a non-empty body.

## Includes

```lr
include "peers/lab.lr";
```

- The path must be a quoted string; `include` takes no other form.
- A relative path resolves against the directory of the _including_
  file; an absolute path is used as-is.
- An include is spliced where it appears, not expanded up front: an
  `include` inside `bgp { }` contributes its statements to that block,
  and the parser keeps a per-file display name and line so diagnostics
  name the real file and line.
- A path containing `*`, `?` or `[` is a glob: the parent directory is
  enumerated, and every matching file is spliced in lexicographic
  order. Subdirectories are skipped. A glob that matches nothing in an
  existing directory records a warning
  (`include 'peers/*.lr' matched 0 files`) and parsing continues; a
  directory that cannot be read is an error.
- Cycle detection (via canonical paths) and an include nesting depth
  capped at 16 include statements fail closed - a glob with many
  matches is one statement, not one per file.

## Name resolution

`DaemonConfig::finalize` is the shared post-parse pass that startup,
reload and `config check` all run. It synthesises the legacy single peer
from `peer_addr`/`listen_addr`, resolves every `extends` chain against
`peer-template` blocks (unknown names and cycles are errors) and checks
each section's invariants (duplicate filter and ROA names, OSPF areas,
Babel RTT bounds and key scopes, static routes, redistribution pipes,
aggregates).

The references between policy objects are resolved later, when the
daemon builds its policy set: `DaemonConfig::finalize_policy_references`
resolves every peer's `import` / `export` route-map and
`import_filter` / `export_filter` names against the declared policy
bank, `daemon_policy::build_policy_set` resolves route-map ->
prefix-list / as-path-list / community-list, and
`daemon_policy::build_filters` compiles every filter body. All of
them fail closed. `config check` does not run these steps (see
below).

## The `config` subcommands

### `lr-daemon config check [--dialect lr|toml|bird|frr] <file>`

Loads the file through `daemon_config::load_config_file` - the same
entry point startup and reload use - and then runs
`DaemonConfig::finalize`. It validates:

- the dialect (from `--dialect`/`--config-dialect`, else recognised from
  the content);
- the whole block and key schema, including unknown block names, unit
  suffixes and `include` resolution;
- everything `finalize` checks (peer-template inheritance, duplicate
  names, per-section invariants);
- the parse-warning list, which it reports rather than rejects.

It then prints the resolved IR: the dialect, the protocol set, the peer
and template counts, originated and labelled networks, the policy
counts, the per-protocol counts and every warning.

It resolves every cross-section name reference - route-map entries
against the declared lists, peers against the declared route-maps and
filters, the Babel and kernel filter surfaces against the declared
filters - so a typo'd name fails the check with the same sentence the
daemon reports. It then compiles the policy plane through the same
pair of builders the daemon's boot and the reload pre-check run
(`daemon_policy::build_policy_set` for the list and route-map bodies,
`daemon_policy::build_filters` for every `[[filter]]` and
`[[filter_function]]` body), so a body that does not compile fails
the check with the same positioned diagnostic the daemon prints - a
config that passes `config check` never fails at startup for a
policy surface (name or body).

Exit codes:

| Code | Meaning                                     |
| ---- | ------------------------------------------- |
| 0    | Loads, finalizes and compiles; warnings are printed |
| 1    | Read, parse, `finalize` or policy-compilation failure |
| 2    | Usage error (bad arguments or `--dialect`)  |

Content detection keys on block headers only the DSL opens (`bgp {`,
`peer "x" {`, ...), on `.lr` include lines, and on the protocol-set
top-level keys (`protocol bgp;`, `protocol "bgp,ospf";`,
`protocols [bgp, ospf];`) - those spellings carry no `{ ... }` body, so a
BIRD protocol stanza (which always opens one) never collides with them.
A file whose top-level statements are only `filter` blocks is ambiguous
with a BIRD file and needs `--dialect lr`.

### `lr-daemon config to-dsl [--dialect lr|toml|bird|frr] <file>`

Loads the file the same way, but deliberately does **not** finalize: the
converter works on the pre-finalize IR, because finalization merges peer
templates and would destroy source-level structure. It prints the
equivalent `.lr` program on stdout.

- **Deterministic**: one fixed block order (top-level keys, `bgp` with
  its nested `rpki` and `peer-health`, `peer`s in IR order,
  `peer-template`s sorted by name, the policy bank, `filter`s,
  `filter-function`s sorted by name, `roa`, `redistribute`, `aggregate`,
  `bgp.network_route_map`, `bgp.roa_source`, `static`, `ospf`,
  `ospf_auth`, `babel`, `ldp`, `damping`, `logging`, `safety`,
  `kernel`, `bgp-ls`, `shutdown`); keys inside a block in schema
  order; unset fields omitted. Rendering the same IR twice is
  byte-identical.
- **Never silent**: it refuses with exit code 1 and writes nothing to
  stdout when the IR cannot be represented faithfully. Refusals are:
  any parse warning (the emitted file would mean less than the input); a
  filter with a `description`; a filter without a body; and a list
  element that cannot round-trip through the array channel (empty, or
  containing a comma, a quote, a backslash or surrounding whitespace).
- **Round-trip property**: `parse(TOML) -> to-dsl -> parse(.lr)` produces
  an IR equal (`PartialEq`) to the original, for every file the
  converter accepts. `config_path`, `config_dialect` and `warnings` are
  load bookkeeping and are never emitted.

Exit codes are the same three as `config check`: 0 on success, 1 when
the load or the conversion fails, 2 for a usage error. `to-dsl` is
the one TOML reader left; it writes the program to stdout only, so
redirection (`> file.lr`) is safe, and failure diagnostics go to
stderr.

## Example

The active statements of [`templates/daemon.lr`](../templates/daemon.lr),
which produce the same IR as
[`templates/daemon.toml`](../templates/daemon.toml):

```lr
bgp {
    local_as 64512;
    peer_as 64513;
    router_id "10.0.0.1";
    peer_addr "192.0.2.2:179";
    local_address "192.0.2.1";
    hold_time 90s;
    graceful_restart_time 120s;
    networks ["203.0.113.0/24"];
}

prefix-list "customer-space" {
    prefix "203.0.113.0/24";
}

route-map "to-customer" {
    entry 10;
    match_prefix "customer-space";
    permit true;
}

route-map "to-customer" {
    entry 20;      # everything else stays internal
    permit false;
}
```
