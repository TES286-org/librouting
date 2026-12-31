# `lrctl` JSON output shape

`lrctl --json` (or `lrctl --format=json`) produces machine-readable
JSON for the supported commands. This document is the canonical shape
contract for consumer scripts.

## Global flags

```text
--json                   Compact JSON (alias for --format=json).
--json=compact           Compact JSON (explicit).
--json=pretty            Pretty-printed JSON (2-space indent).
-j                       Alias for --json.
--format=json            Compact JSON.
--format=json:pretty     Pretty-printed JSON (2-space indent).
--format=plain           The daemon's line-oriented wire shape.
--format=pretty          Human-readable pretty view (default on a TTY).
--color=auto             Colour when stdout is a TTY (default).
--color=always           Force colour on (pretty path only).
--color=never            Force colour off.
```

The `--format` flag takes precedence over `--json` when both are given
-- `--format=plain --json` is plain. See
[lr-cli.md](../lr-cli.md) for the format-selection rules and the
default behaviour under a TTY vs a pipe.

The flag may appear anywhere in the arguments. It applies to the
commands listed below.

## Success replies

Each command's JSON shape mirrors its line-oriented form. Keys
are normalised to `snake_case` (the daemon's `local-as` becomes
`local_as`) so a JSON consumer never has to deal with hyphens as
key characters. Numeric values render as JSON numbers; `true` /
`false` render as JSON booleans; the sentinel `unknown` (BIRD
parity for "no value available") becomes a JSON `null`.

String values are the raw string, not the wire spelling: the
daemon escapes non-printable and non-ASCII characters in free-form
values as `\u{...}` spellings to keep its line-oriented reply intact
(see [../lr-cli.md](../lr-cli.md) section Character escaping on the wire),
and `lrctl --json` decodes the spellings back before serialising.
A peer name with an embedded newline therefore arrives as a JSON
string containing that newline, JSON-escaped by the encoder - never
as a forged second record and never as the literal text `\u{a}`.

### `lrctl --json status`

The `version` field carries the workspace version from
`[workspace.package] version` in `Cargo.toml` - shown here as
`<version>` so the example does not go stale on the next release.

```json
{
  "version": "<version>",
  "local_as": 64512,
  "peer_as": 64513,
  "router_id": "10.0.0.1",
  "config": "(none)",
  "uptime_secs": 42,
  "sessions": 1,
  "rib_entries": 1
}
```

### `lrctl --json sessions`

One object per neighbour: the daemon merges a bidirectional peer's two
directions into the live one's row, so the object carries the live
session's `handle` (the target the write-side commands act on), the
configured `name` and the live side's `direction`. `lrctl --json
sessions directions` returns one object per session direction instead
-- same shape, one object per direction.

```json
[
  {
    "handle": "1",
    "name": "transit-a",
    "direction": "in",
    "kind": "bgp",
    "local_as": 64512,
    "peer_as": 64513,
    "state": "Idle",
    "established": false,
    "peer_id": "-",
    "hold_time": 0,
    "adj_rib_in": 0,
    "updates_rx": 0,
    "updates_tx": 0
  }
]
```

`name` is the configured peer name - explicit `name`, else `remote`,
else the expected inbound `address` - and `direction` is `"out"` or
`"in"` (the RFC 4271 section 6.8 side whose state the row reports). Sessions
the daemon did not pair (OSPF, Babel) carry a `kind<handle>` fallback
name and no `direction` field.

### `lrctl --json show status`

The same shape as `status` plus a `by_protocol` array (one entry
per protocol kind present in the daemon's session table) and a
`memory` object:

```json
{
  "version": "<version>",
  "local_as": 64512,
  "peer_as": 64513,
  "router_id": "10.0.0.1",
  "config": "(none)",
  "uptime_secs": 42,
  "sessions": 1,
  "established": 0,
  "rib_entries": 1,
  "by_protocol": [
    {
      "kind": "bgp",
      "total": 1,
      "established": 0
    }
  ],
  "memory": {
    "rss_bytes": 9932800,
    "vsize_bytes": 225419264
  }
}
```

### `lrctl --json show routes count`

```json
{
  "total": 1,
  "by_protocol": [
    {
      "protocol": "bgp",
      "routes": 1
    }
  ]
}
```

### `lrctl --json routes show [prefix]`

`routes show` and `show routes` return an array with one object per
path. With a prefix argument, the daemon answers the exact-prefix
point read - the array holds the paths of that one prefix. An empty
result returns `[]` with exit code 0.

`protocol` uses the daemon's spelling. `metric` and `path_id` are
numbers. `next_hop` is `null` when the route has no next hop. `label`
holds the numeric top MPLS label when present and `null` otherwise.
A BGP row that carries the well-known path attributes appends one
field per attribute - `as_path` (the comma-joined AS list, a set
braced), `origin` (`igp`, `egp` or `incomplete`), `local_pref`, `med`,
`communities` and `large_communities` (comma-joined lists, the
well-known names spelled `no-export` and friends) - each a string or
number and absent when the route does not carry the attribute; rows
from OSPF, Babel and static carry none of them.

```json
[
  {
    "prefix": "203.0.113.0/24",
    "next_hop": "192.0.2.1",
    "protocol": "Bgp",
    "metric": 0,
    "path_id": 0,
    "label": null,
    "as_path": "64512,65001,{65002,65003}",
    "origin": "igp",
    "local_pref": 100,
    "med": 10,
    "communities": "65000:1,no-export",
    "large_communities": "65000:1:2"
  }
]
```

### `lrctl --json show memory`

```json
{
  "uptime_secs": 42,
  "rss_bytes": 9932800,
  "vsize_bytes": 225419264
}
```

### `lrctl --json show route`, `show protocols`, `show ospf`, `show babel`

These BIRD-style views are line-oriented on the wire; the JSON form is
an array with one object per line. Every `key=value` token becomes a
field with `snake_case` keys and typed values. A leading token without
`=` (the prefix on a `show route` line) becomes the `prefix` field.

```json
[
  {
    "prefix": "203.0.113.0/24",
    "family": "1/1",
    "proto": "bgp",
    "pref": 20,
    "metric": 0,
    "via": "192.0.2.1",
    "age_ms": 0,
    "path_id": 0
  }
]
```

`show route all` adds `best` (`true` for the winning path). The
protocol views use the same encoding: for example a `show protocols`
row carries `name`, `proto`, `state` and `info`, and an OSPF
neighbour row carries `area`, `router_id`, `state`, `interface`
and the remaining fields the daemon printed. An empty protocol view
(for example `show ospf lsadb` against an empty LSDB) is `[]`.

### `lrctl --json ping`

```json
{
  "ok": true,
  "round_trip_ms": 1
}
```

On failure, the `ok` field is `false` and a `detail` string
carries the transport error:

```json
{
  "ok": false,
  "round_trip_ms": 0,
  "detail": "connect /run/lr-daemon.api: No such file or directory"
}
```

## Error replies

Commands with JSON support return this object for daemon and transport
errors. The `error` field carries the reason. `ping` uses the error
shape documented above.

```json
{
  "ok": false,
  "error": "connect /run/lr-daemon.api: No such file or directory"
}
```

## Stability contract

The shapes above are part of the `lrctl` operator surface. A
backwards-incompatible change (renaming a key, removing a field,
changing a value's type from number to string) is a major
version bump. Additive changes (new keys) are allowed in minor
releases.

The per-command parsers in `crates/lr-cli/src/lrctl.rs` convert the
daemon's line-oriented replies to these JSON shapes. The daemon
reference describes the runtime API. [Daemon reference](../lr-daemon.md)
