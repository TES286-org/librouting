# The `lr` inspection CLI and the `lrctl` operational CLI

`lr-cli` builds three binaries from `crates/lr-cli`. This page covers
two of them: `lr`, which decodes wire messages and MRT dumps with no
daemon running, and `lrctl`, which drives a running `lr-daemon` over its
runtime API socket. The daemon itself - flags, config keys, lifecycle -
is in [lr-daemon.md](lr-daemon.md), with the exhaustive lists in
[lr-daemon-reference.md](lr-daemon-reference.md). The module layout
behind these binaries is in [lr-cli-internals.md](lr-cli-internals.md).

```sh
cargo build --release -p lr-cli
# target/release/lr, lr-daemon, lrctl
```

## Usage banners

Every binary's `--help` output - and the one-line `usage:` hints its
error paths print - comes from one renderer,
`crates/lr-cli/src/usage.rs`. A banner is declared as data: a title,
usage synopsis lines, prose paragraphs and `label => help` entries. The
renderer computes the column alignment and the word wrapping, so an
entry can be reworded without re-counting spaces; a label longer than
the label column cap moves its help to the next line.

A banner printed to a terminal carries colour: bold title and section
headings, grey labels. The colour turns on when the destination is a
terminal, `TERM` names a real terminal type (not `dumb`) and `NO_COLOR`
is unset or empty - the <https://no-color.org> convention. A pipe or a
redirect always receives plain bytes. The banner also wraps at the
terminal's own width on a terminal, and at 80 columns otherwise.

The runtime API's replies - the daemon's `help` command among them -
always render plain: their bytes are protocol.

## `lr` - the inspection CLI

The subcommands are `version`, `decode <kind> <hex>`, `routes
<list|add|del>`, `mrt <parse|rib|diff|diff-frr|to-bird>`, `parity-replay`,
and `bench <replay|diff|fetch>`. Run `lr help` to print the banner.

The command uses these exit codes.

| Code | When |
| --- | --- |
| 0 | Success, or `help` |
| 1 | Runtime failure: decode error, file I/O, kernel error, odd hex |
| 2 | Usage error: unknown command, wrong argument count, unknown `kind` |

`lr` with **no argument at all** prints the banner and exits **1**; an
unrecognised command prints `error: unknown command '<name>'` before
the banner and exits 2.

### `lr version`

Prints the library version from `Cargo.toml`, then the crate list:

```text
librouting <version>
crates: <comma-separated crate names>
```

The version is `[workspace.package] version` in `Cargo.toml`. The crate
list is the workspace's `members` array from the same file: `build.rs`
reads it at build time, so a new member shows up without a code change.

### `lr decode <kind> <hex>`

Decodes one message and pretty-prints it with `{:#?}`. `<hex>` includes
the framing: BGP's 16-octet marker plus the 2-byte length and 1-byte
type, BFD's fixed header. A `0x` prefix is accepted; an odd-length
string is an error and exits 1.

| `<kind>` | Codec | Wire shape |
| --- | --- | --- |
| `bgp-open` | `lr_bgp::BgpCodec` | marker + length + type 1 |
| `bgp-keepalive` | `lr_bgp::BgpCodec` | marker + length + type 4 |
| `bfd` | `lr_bfd::BfdCodec` | 24-byte header, optional auth section |

A BFD control packet is 24 bytes. When the A flag is set an
authentication section follows. The shortest legal section is 3 bytes:
`Simple Password` is 3 + password length, while the keyed digests are
24 (MD5) and 28 (SHA1) bytes. RFC 5880 section 6.8.6 sets the minimum Length
field of an A-flagged packet at 26, which is the threshold
`crates/lr-bfd/src/packet.rs` enforces.

```sh
# KEEPALIVE: marker + length 19 + type 4.
$ lr decode bgp-keepalive \
    ffffffffffffffffffffffffffffffff001304
BgpMessage::Keepalive(...)
```

### `lr routes list|add|del`

Kernel routing-table access through `lr-osroute`, using the platform
backend (Linux `rtnetlink`, BSD/macOS `route(4)`, Windows `IP Helper`).
`routes list` prints a fixed-width table of `prefix`, `next_hop`, `if`,
`metric` and `proto`. `routes add <prefix> <gw> <if_index>` prints
`added: <prefix> via <gw> dev <if_index>`; `routes del <prefix>` (alias
`delete`) prints `deleted: <prefix>`. Both mutating forms need
privilege - `CAP_NET_ADMIN` on Linux, Administrator on Windows - and
where only the `stub` backend exists the connect fails and the command
exits 1.

### `lr mrt parse|rib|diff|diff-frr|to-bird`

MRT (RFC 6396) tooling on top of `lr-mrt`.

- `mrt parse <file>` - one summary line per record (peer index tables,
  RIB sequence and prefix, BGP4MP state changes and messages), then
  `<n> record(s)`.
- `mrt rib <file>` - the peer index table and one line per (prefix,
  entry) with AS path, next hop, peer and the RFC 7911 Add-Path
  `PATH-ID`, then `<n> rib record(s)`. A dump with no RIB record exits
  1 with `no RIB records found in dump`.
- `mrt diff <a> <b>` - content-diff two RIB dumps. Per prefix it
  compares AS path, next hop, MED and communities, each as a set. It
  prints `IDENTICAL (<n> prefixes)` and exits 0, or `DIFFER (<a> vs
  <b>):` with one line per difference and exits 1.
- `mrt diff --prefixes <a> <b>` - set-diff the two dumps' prefixes,
  ignoring the per-entry fingerprints. The reverse benchmark leg
  compares a reference implementation's own table against what lr
  received this way: a locally-originated route on the source side
  carries no AS path while the receiving side stamps one, so the
  content diff would report every route mismatched. The same output
  and exit codes as `mrt diff`, with `mismatched` always empty.
- `mrt to-bird <file.mrt> [--cap N]` - write a BIRD 2 static-route
  fragment that originates the dump's prefixes, one `protocol
  static` per address family (`feed_v4`/`feed_v6`) with one `route
  <prefix> blackhole;` line per prefix. A reference implementation
  cannot replay an MRT dump, so the reverse leg materializes the
  table as configuration instead; embed the fragment in a config with
  the router id and the BGP export protocol of your own. `--cap N`
  keeps at most N prefixes per family (`0`, the default, keeps
  every). The count summary goes to stderr.
- `mrt diff-frr <frr.json> <reference.mrt>...` compares FRR's overall
  best IPv4 unicast path for each prefix with each MRT reference. Get
  the snapshot with `show bgp ipv4 unicast detail json`. The command
  exits 1 on an invalid snapshot, missing prefix, or attribute
  difference. See the [real-data benchmark](examples/real_data_benchmark.md)
  for the capture and report paths.

`mrt diff` and `mrt diff-frr` omit LOCAL_PREF.
`RouteFingerprint` in `crates/lr-cli/src/parity.rs` leaves it out:
LOCAL_PREF is iBGP-only on the wire (RFC 4271 section 4.3), so a dump shows
the viewer's own default rather than anything the sender advertised.

### `lr parity-replay`

Replays a captured BGP message stream into an offline `lr-router`
pipeline and writes the resulting Loc-RIB as an MRT `TABLE_DUMP_V2`
file, ready to diff against the reference implementation's own dump.

| Flag | Meaning |
| --- | --- |
| `--capture FILE` | Capture file to read (required) |
| `--direction up\|down` | Stream to replay; default `down` |
| `--local-as N` | Local AS for the replay session |
| `--peer-as N` | Peer AS for the replay session |
| `--router-id A.B.C.D` | Local BGP identifier (required) |
| `--output FILE.mrt` | Loc-RIB dump destination (required) |

`up` is client-to-upstream (lr to the reference), `down` is
upstream-to-client. The default replays `down`, the stream the reference
sent. The capture is line-oriented JSON, one message per line, as
`{"dir":"down","hex":"..."}` with the whole message hex-encoded; blank
lines and `#` comments are skipped. The interop proxy
[`tests/parity/capture_proxy.py`](../tests/parity/capture_proxy.py)
writes that format off the wire.

On success it prints `parity-replay: <n> message(s) replayed, <n> RIB
record(s) -> <path>` and exits 0. An unknown option, a bad `--local-as`
or a missing required flag exits 2; a replay whose session never
reaches Established exits 1. There is no `--help` - an unknown option
prints the usage line and exits 2. `lr-cli` declares no library target,
so there is no in-process capture writer to call from another crate;
outside the crate's own tests the wire proxy is the only writer.

### `lr bench replay|diff|fetch`

`lr bench replay --mrt <file>` loads an MRT dump into the Loc-RIB and
reports timing, memory, and path checks. `lr bench diff` compares two
dumps. `lr bench fetch --to <dir>` downloads a public MRT dump and
prints the saved path on success. A download failure exits 1.
See the [real-data benchmark guide](examples/real_data_benchmark.md)
for the BGP replay and reference-router comparison.

## `lrctl` - the operational CLI

`lrctl` sends commands to a running daemon's runtime API and prints the
reply. `filter compile` runs client-side through `lr-policy`.

Use `--socket PATH`, `-s PATH` or `--socket=PATH` to select the runtime
API endpoint. The flag can appear anywhere in the command.

The command itself may arrive as one argument or one argument per
word: `lrctl "routes count"`, `lrctl routes count` and
`lrctl "show route" all` are the same command. The command argument
splits on its spaces - the shape `birdc` accepts, so a script
migrating from BIRD needs no quoting changes. The arguments after the
command stay verbatim; `lrctl` refuses a token that carries
whitespace before it reaches the wire.

Without `--socket`, the endpoint resolves in this order:

1. `LRCTL_SOCKET` - a one-shot override for scripts and sidecars.
2. The top-level `api_socket` key of the first readable config in
   `./daemon.lr`, then `/etc/lr-daemon/daemon.lr` (Windows keeps the
   local file only). The daemon opens its management socket exactly
   where its config says, so a config-driven install needs no flag on
   either end.
3. `/run/lr-daemon.api` (Windows: the same path mapped to the named
   pipe), matching `templates/daemon.lr`. Explicit pipe names are
   accepted as `--socket` values on Windows.

### Session targets

Every command that names a session - `show session`, `session
<target> <op>`, `neighbor <target>` - accepts the configured peer name
(the `name` key, else `remote`, else the expected inbound `address`) or
the numeric session handle. The name is the stable identifier: it
survives reconnects and reloads, while the handle changes on every
re-registration. A name matching two neighbours refuses and names the
candidates; an unknown target reports the resolver error.

The `sessions` rows are one per neighbour. A peer that both dials out
and accepts inbound connections carries two sessions for as long as
RFC 4271 section 6.8 takes to resolve the collision - and the losing direction
stays registered afterwards, permanently `Idle` / `Active`. The
default row merges the two directions into the live one's state and
tags it `direction=in|out`; `sessions directions` /
`show sessions directions` split every pair for the deep-dive case.
The `pretty` table groups the split rows under the neighbour name.

### Output format

`--format plain|pretty|json|json:pretty` selects the output shape. The
default is `pretty` when stdout is a TTY (a human at a terminal gets
the readable view) and `plain` otherwise (a shell pipeline gets the
scriptable wire form). `--json` and `--json=pretty` stay as aliases for
`--format=json` and `--format=json:pretty`.

`--color auto|always|never` controls colour emission (the `pretty` path
only). `auto` is the default: colour when stdout is a TTY. `always`
forces colour on (useful with `less -R`); `never` forces it off. The
`plain` and `json` paths never carry colour.

The three formats:

- `plain` - the daemon's line-oriented `key value` / `key=value` wire
  shape, verbatim. The shape scripts parse. Default for pipes.
- `pretty` - section headings, aligned tables, colour-coded session
  state, human-friendly uptime (`1h 2m 3s`) and memory (`12.3 MiB`).
  Default for TTYs.
- `json` - a JSON value per the shapes in
  [bindings/lrctl-json.md](bindings/lrctl-json.md). `json:pretty`
  pretty-prints with a 2-space indent.

### Character escaping on the wire

Reply values the daemon did not spell itself - a configured peer
name, a peer-advertised hostname or software version, a filesystem
path, an interface name - can carry characters that would break the
line-oriented shape: a newline forges a whole reply line (one
starting with `error:` flips `lrctl`'s exit code), a tab splits a
field, an ESC opens a terminal escape sequence, and a non-ASCII glyph
renders differently on every terminal. The daemon escapes every such
character before writing the value (`lr-cli`'s `display_escape`
module): printable ASCII passes through, a backslash doubles (`\\`),
and every other character - the C0/C1 controls, DEL, and all
non-ASCII - renders as a `\u{...}` spelling (`\u{1b}` for ESC). The
spelling is the same form Rust's `char::escape_debug` uses.

Each format treats the spellings its own way:

- `plain` prints them as-is, so the reply stays one printable-ASCII
  line per record whatever the source carried.
- `pretty` keeps them visible and, in colour, paints each spelling in
  reverse video so an odd character in a peer name stands out.
- `json` decodes the spellings back before serialising, so a JSON
  consumer receives the raw string and the JSON encoder applies
  JSON's own escaping (see
  [bindings/lrctl-json.md](bindings/lrctl-json.md)).

| Command | Daemon command | Effect |
| --- | --- | --- |
| `lrctl status` | `status` | Daemon summary |
| `lrctl sessions [list]` | `sessions` | One line per neighbour (a bidirectional peer's directions merge) |
| `lrctl sessions directions` | `sessions directions` | One line per session direction |
| `lrctl session <name> <sub>` | `session <name> <sub>` | Per-session control: `soft-in`, `refresh-in`, etc.; the target is the configured peer name or the numeric handle |
| `lrctl routes show [prefix]` | `routes [prefix]` | Loc-RIB dump; a prefix narrows it to the one prefix (point read) |
| `lrctl routes count` | `show routes count` | Loc-RIB size grouped by protocol (reads the shards' running counts - constant in table size) |
| `lrctl routes dump <path>` | `mrt <path>` | Write the Loc-RIB as MRT |
| `lrctl reload` | `reload` | Re-apply the configuration |
| `lrctl show status` | `show status` | Extended daemon summary (per-protocol session counts, memory) |
| `lrctl show sessions [directions] [detail]` | `show sessions ...` | Per-neighbour stats: name, direction, transitions, uptime, last error |
| `lrctl show memory` | `show memory` | Uptime, RSS and virtual size |
| `lrctl show route [prefix] [all] [protocol <name>]` | `show route ...` | Loc-RIB in BIRD's `show route` shape |
| `lrctl show protocols [name]` | `show protocols ...` | One line per BGP neighbour and per OSPF/Babel engine |
| `lrctl show ospf [name]` | `show ospf ...` | OSPF summary, neighbours, interfaces, topology, state, LSDB |
| `lrctl show babel [name]` | `show babel ...` | Babel summary, interfaces, neighbours, entries, routes |
| `lrctl show routes [prefix]` | `routes [prefix]` | Alias for `routes show [prefix]` |
| `lrctl show routes count` | `show routes count` | Alias for `routes count` |
| `lrctl show roa` / `lrctl show roa count` | `show roa [count]` | ROA table dump or count |
| `lrctl show peer-health` | `show peer-health` | Per-session peer-health state |
| `lrctl roa list` / `lrctl roa count` | `show roa [count]` | Alias of `show roa` |
| `lrctl neighbor [name]` | `sessions` / `show session <name>` | BIRD-style alias - no argument lists neighbours, a target gives the deep dive |
| `lrctl memory` | `show memory` | Alias of `show memory` |
| `lrctl ping` | `help` | Round-trip the API socket (`help` is the cheapest always-succeeding reply) |
| `lrctl shutdown` | `shutdown` | Graceful shutdown |
| `lrctl shutdown now` | `shutdown` | The immediate form (the same command the bare `shutdown` sends) |
| `lrctl shutdown drain` | `shutdown drain` | Drain mode (stop accepting new routes, withdraw what we originated) |
| `lrctl shutdown status` | `shutdown status` | Drain status |
| `lrctl shutdown abort` | `shutdown abort` | Abort an in-progress drain |
| `lrctl metrics [--metrics-addr ADDR]` | (none) | Scrape the daemon's HTTP `/metrics` endpoint to stdout; `ADDR` defaults to `127.0.0.1:9119` |
| `lrctl filter compile <body>` | (none) | Validate a filter body |
| `lrctl version`, `lrctl help` | (none) | Version or banner |

`routes show` and `show routes` support all output formats. When you
supply a prefix, the daemon answers the point read - only the named
prefix's paths cross the socket, whatever the table size. An empty
result exits 0. The `pretty` format prints `(no routes)`, and JSON
prints `[]`. The `plain` format leaves stdout empty and prints
`no route for <prefix>` to stderr for a prefix lookup. A prefix that
does not parse is a usage error (exit 2), not an empty lookup.

### `lrctl show route`, `show protocols`, `show ospf`, `show babel`

These commands follow BIRD's operational grammar. The daemon renders
one line per object with `key=value` fields, so the `plain` output is
stable for scripts and the `json` output is an array of objects
(see [bindings/lrctl-json.md](bindings/lrctl-json.md)).

`show route` prints the best path per prefix. `all` adds the full
ranked path set and marks the winner with `best=true`; a bare prefix
selects that exact prefix, and `protocol <name>` accepts both
spellings the daemon itself prints: the BIRD protocol name (`bgp`,
`ospf`, `ospf3`, `babel`, `static`, `direct`) and the `proto=` value
the `routes` line carries (`Bgp`, `Ospfv2`, ...) - a token read off a
`routes` dump can be pasted straight into the selector. `show route
count` is the same view as `show routes count`.

`show protocols` lists every configured BGP session (with its peer
label) plus one line per running OSPF or Babel engine. The optional
name selects one row.

`show ospf` prints the router ID, area table and interface/neighbour
counts. The subcommands are:

- `neighbors [iface]` - one line per adjacency, with interface,
  Router-ID, FSM state, priority, DR/BDR and dead-time countdown.
- `interface [iface]` - per-interface state, timers, election result
  and the neighbours heard in Hellos.
- `topology [name]` - the SPF tree (vertex, distance, next hop).
- `state [name]` - SPF nodes plus the computed prefix routes.
- `lsadb [name]` - one line per LSA header.

`show babel` prints the interface, neighbour and route counts. The
subcommands are `interfaces`, `neighbors`, `entries` (the
per-neighbour route cache) and `routes` (the best route per
destination). Both protocol commands report `error: ... is not
running` when the daemon was started without that protocol.

`filter compile <body>` compiles the body through
`lr_policy::filter::compile`, the same path the daemon runs at startup.
Arguments after `compile` are joined with spaces, so extra shell quoting
is optional. Success prints `ok (<n> statement(s))` - with
`, <n> function(s)` appended when the body defines functions - and
exits 0. A parse error prints a caret snippet ending in
`parse error at <line>:<col>: <kind>` on stderr and exits 1.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Success, including `routes show <prefix>` with no match |
| 1 | Transport failure, or a reply containing an `error:` line |
| 2 | Argument error: unknown command or subcommand, missing argument |

`lrctl` exits 1 when any line of the reply starts with `error:`, but it
still prints the reply first. The daemon's reply strings are in
[RUNBOOK.md](RUNBOOK.md).
