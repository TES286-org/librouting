# Running BIRD and FRR configurations natively

`lr-daemon` loads a **BIRD 2** or **FRR (bgpd)** configuration file
directly and runs it: no conversion step, no lr configuration to write.
Read this page when you are migrating from one of those daemons and want
to know what carries over, what lr adds, and what it refuses.

```sh
lr-daemon --config bird.conf          # BIRD 2 config, runs directly
lr-daemon --config frr.conf           # FRR config, runs directly
lr-daemon --config daemon.lr          # the native lr DSL
```

The dialect is recognised from the file's content.
`--config-dialect lr|toml|bird|frr` forces one when a file mixes shapes,
for example a BIRD file whose `# lr:` directives contain TOML-looking
text. An unrecognised file fails closed instead of guessing.

This is the *compatible form* of the daemon: the source
implementation's semantics apply, so a configuration that ran on BIRD or
FRR behaves the same way under lr. Everything `lr-daemon translate
bird|frr <file>` converts is covered, because compat mode and the
converter share one parse and render pipeline - the rendered `.lr`
DSL goes through the daemon's regular loader, so the two surfaces
cannot drift apart. Run `lr-daemon translate bird bird.conf` when you
want to read the DSL the daemon will run, review it, and edit from
there.

## What is covered

The compat surface covers the **BGP control plane**, and translates the
BIRD and FRR OSPFv2, OSPFv3, Babel and BFD stanzas listed below into lr's
own protocol blocks. A directive outside that set never changes how lr
routes.

| Source shape | lr behaviour |
| --- | --- |
| `router id` (BIRD) / `bgp router-id` (FRR) | `bgp.router_id` |
| `local as` (BIRD) / `router bgp <as>` (FRR) | `bgp.local_as` |
| `include "...";` (BIRD) | the referenced files splice at the directive's line - resolved against the including file's directory, globs (`peers/*.conf`) expand in alphabetic order, nesting up to 8 levels; an unreadable include refuses the load |
| `protocol bgp <name> { ... }` (BIRD) | one `peer` block per stanza |
| `template bgp <name> { ... }` + `protocol bgp <name> from <template> { ... }` (BIRD) | a `peer-template` block plus the peer's `extends` key - the daemon's finalize performs the same most-specific-wins merge BIRD's instantiation does; templates may extend other templates, a `from` that is not a mapped template is noted |
| FRR `neighbor <pg> peer-group` + `neighbor <addr> peer-group <pg>` | the same two surfaces: the group renders as a `peer-template` block and the member's membership line becomes its `extends` key. Group-scoped settings (`remote-as`, `password`, `update-source`, `address-family activate`, route-maps, ...) apply to every member through the merge, a member's own line wins, and a group may join another group (nested peer-groups). A membership naming a group the file never declared, and a group chain that reaches itself, drop their edge with a note - the rendered DSL must stay loadable |
| `neighbor ... as` (BIRD) / `neighbor ... remote-as` (FRR) | a `peer` block with `remote` and `peer_as` |
| `neighbor ... port N` (both) | the connect port, merged into `remote` |
| `password` / `neighbor ... password 0` | `md5_key`; FRR type-7 passwords are noted, not mapped |
| `local address` / `update-source` | `local_address`, the next-hop-self source |
| FRR `neighbor X next-hop-self [force]`, BIRD `next hop self` | per-peer `next_hop_self` (+ `next_hop_self_force` for the `force` qualifier); the `no` forms turn it back off |
| FRR `neighbor X attribute-unchanged next-hop`, BIRD `next hop keep` / `next hop preserve` | per-peer `next_hop_preserve`; the attribute-unchanged form freezes only when the next-hop qualifier is the sole one, otherwise noted |
| `hold time` (BIRD) | per-peer `hold_time` |
| `bfd on` / `off` (BIRD), `neighbor ... bfd` (FRR) | per-peer `bfd` |
| `import none` / `export none` | a generated deny-all route-map |
| `import all` / `export all` | the accept-all eBGP policy |
| Prefix lists, as-path access lists, community lists, route-maps | the matching lr policy tables |
| `network PREFIX` (FRR), BIRD static `route` | `networks`, locally originated |
| FRR `ip route` / `ipv6 route` | a `static { route ... }` block per line - an address gateway onto `next_hop`, `blackhole`/`Null0` onto the missing `next_hop`, `tag N` onto `tag`, the dotted-quad mask form folded into one CIDR destination, and the administrative distance onto `metric` with a note (FRR ranks it against every protocol, lr within the static protocol). Interface-form gateways, `reject`, the per-nexthop qualifiers and a second gateway for a converted prefix are noted, and `no ip route` lines stay visible |
| `network PREFIX route-map NAME` (FRR) | `networks` (prefix kept; route-map noted) |
| BIRD `ipv4`/`ipv6` channels, FRR `address-family` plus `activate` | `mp_families` |
| BIRD `protocol ospf v3` / FRR `router ospfv3` | `ospf_version = "v3"` - the converted config runs the OSPFv3 wire format directly; lr runs one OSPF engine per process, so a config carrying both versions is noted and keeps the first |
| FRR `aggregate-address A.B.C.D/M [summary-only] [as-set] [route-map NAME]` | an `aggregate` block (`summary-only` / `as-set` carry through to `summary_only` / `as_set`; `route-map NAME` noted) |
| FRR `redistribute <proto> [metric M] [route-map NAME]` (inside `router bgp`/`router ospf`/`router ospfv3`) | a `redistribute` block (`bgp`/`ospf`/`ospf3`/`babel`/`static`/`connected` sources map; `kernel`/`rip`/`isis` noted; `route-map NAME` lands on the pipe's `allow` list when it is a pure prefix-list allow, otherwise noted) |
| FRR `[no] bgp enforce-first-as` (router level) | `bgp.enforce_first_as`; the `no` form wins over the stanza default (on) |
| FRR `frr defaults datacenter` | `ebgp_policy "accept-all"` (the profile runs without the requires-policy gate) |
| FRR `[no] bgp ebgp-requires-policy` | `ebgp_policy "accept-all"` for the `no` form; the on-form re-arms the default-deny. Neither appears as a note - the rendered config carries the intent |
| FRR `no bgp default ipv4-unicast` | per-peer `default_ipv4_unicast = false` (an explicit `neighbor ... activate` inside `address-family ipv4 unicast` re-arms the per-peer default; a group-level activate reaches the member through the group the same way) |
| FRR `ospf router-id A.B.C.D`, plus the hidden bare `router-id` form | `bgp.router_id` |
| FRR `no bgp network import-check` | consumed silently - unconditional origination is lr's own behaviour |
| FRR `neighbor X shutdown` / `no neighbor X shutdown`, BIRD `disabled (yes\|no\|"reason")` | per-peer `shutdown` (RFC 4486 section 3 + RFC 8203 section 2: `true` keeps the connector passive and refuses inbound SYNs; the RFC 8203 message is silently stripped) |

Anything the source file contains that has no lr equivalent is never
dropped silently. It becomes a `config warning: unmapped: ...` line at
startup, or a `# UNMAPPED:` comment when you run the converter.

A non-BGP routing protocol in the file - BIRD `protocol ospf ...`, FRR
`router ospf ...`, BIRD `protocol babel ...`, FRR `router babel ...`, and so on
-- is converted to lr's own protocol stanzas (BGP, OSPFv2,
OSPFv3, Babel and BFD are translated; everything else still falls back to
the `config warning: <stanza>: ignored - no lr equivalent` path).
BIRD's `protocol device` is housekeeping with no routing meaning and is
skipped without a note.

Combining BGP and OSPF (or any other supported pair of protocols) *from
one BIRD or FRR file* is supported: the compat surface loads
every translated stanza into one lr config, and the daemon's
`--protocol bgp,ospf` (or the equivalent `protocol "bgp,ospf"` key)
runs them side by side in a single process. Protocols lr does not yet
translate are still reported as `ignored`.

## Filter translation

A BIRD filter body crosses the translator before it becomes an lr
`filter` block. One semantic difference is closed by the translator
itself, so a ported filter keeps the behaviour it had on BIRD: BIRD's
plain prefix-set item is an exact-length match (`net ~ [ 10.0.0.0/8 ]`
accepts one /8), while lr's own plain item covers every more-specific.
The translator pins a plain item to its length (`10.0.0.0/8{8,8}`) and
maps BIRD's covering `10.0.0.0/8+` to lr's plain item. BIRD's
super-prefix form `10.0.0.0/8-` has no lr equivalent; the translator
reports the filter as untranslatable instead of approximating it. See
[`filter_dsl_grammar.md`](filter_dsl_grammar.md) section 3.4 for the item
semantics on both sides.

The implicit end-of-body verdict needs no closing: BIRD rejects a
filter that ends without `accept` or `reject`, and the lr daemon takes
the same verdict (see [`filter_dsl_grammar.md`](filter_dsl_grammar.md)
section 3.1), so a translated body is faithful verbatim - the `where`-clause
form keeps the explicit `reject;` the translator already emits.

## Dialect defaults

BIRD and FRR differ from lr's own defaults in ways that would change a
configuration's behaviour if they were not applied. The compat surface
restores the source implementation's semantics:

| Knob | BIRD file | FRR file | lr default |
| --- | --- | --- | --- |
| eBGP route policy (RFC 8212) | accept-all | rfc8212 - the traditional profile (FRR's compiled-in default) keeps `bgp ebgp-requires-policy` on; `frr defaults datacenter` or `no bgp ebgp-requires-policy` switches the conversion to accept-all | rfc8212, deny by default |
| `bgp enforce-first-as` | off, no such check | on, FRR's default (`no bgp enforce-first-as` turns it back off) | off |
| IPv4 unicast activation | implicit, channels refine | implicit on (`no bgp default ipv4-unicast` disables it per peer) | implicit on |

BIRD has no RFC 8212 gate: a peer without filters admits and exports every
route, so a BIRD conversion carries `accept-all` or it would silently drop
routes the source accepted. An FRR conversion follows the source's own
profile instead - FRR 7.4 and later under the traditional profile (what a
config without a `frr defaults` line runs) requires an import and an export
policy per external peer, each direction independently, which is exactly
lr's `rfc8212` default - so the rendered config stays silent on the knob and
a policy-less external peer exchanges nothing, as on the source box. An
`lr:` directive overrides either dialect.

The startup lines `bird dialect defaults applied: accept-all eBGP
policy` and `frr dialect defaults applied: enforce-first-as on,
rfc8212 (default deny) eBGP policy` (or `... accept-all eBGP policy`
when the source opted out) state which set was applied.
[`PARITY.md`](PARITY.md) section 1 explains the knob each dialect brings.

## lr-specific extensions: `lr:` comment directives

The dialects have no syntax for the parts of lr that the reference
implementations do not have. Extensions ride in as **comment
directives**, which keeps them invisible to real BIRD and FRR: the same
file still loads there.

```
# lr: <key> [value...]            (BIRD: anywhere; FRR: '#' or '!' comment)
! lr: <key> [value...]            (FRR: '!' comment form)
# lr: neighbor ADDR <key> [value] (FRR per-peer form)
```

In BIRD the scope follows the stanza: a directive inside
`protocol bgp <name> { ... }` applies to that peer, a directive at the top
of the file is global. In FRR everything is line-based, so the
`neighbor ADDR` form scopes to a peer and the plain form is global.

Keys are matched with `-` and `_` treated as equal (`install-kernel` is
`install_kernel`), and both `key value` and `key = value` are accepted.
An unknown key or a malformed value becomes a warning; neither is
applied silently.

### Global directives

| Directive | Maps to | Example |
| --- | --- | --- |
| `listen ADDR:PORT` | `[bgp] listen_addr` | `# lr: listen 0.0.0.0:1179` |
| `install-kernel [true/false]` | `install_kernel` | `# lr: install-kernel` |
| `api-socket PATH` | `api_socket` | `! lr: api-socket /run/lr/api.sock` |
| `user NAME` / `group NAME` | privilege drop | `# lr: user lr-daemon` |
| `bmp-target ADDR:PORT` | BMP mirroring | `# lr: bmp-target 10.0.0.9:5000` |
| `graceful-restart SEC` | `[bgp] graceful_restart_time` | `# lr: graceful-restart 300` |
| `llgr SEC` / `llgr-max-stale SEC` | RFC 9494 stale timers | `# lr: llgr 3600` |
| `add-path [true/false]` / `add-path-max N` | RFC 7911 | `# lr: add-path` |
| `max-prefixes N` | per-peer prefix limit | `# lr: max-prefixes 1000` |
| `max-prefix-action A` | `warn` / `teardown` / `restart` | `# lr: max-prefix-action teardown` |
| `max-prefix-threshold P` | early-warning percentage | `# lr: max-prefix-threshold 80` |
| `gtsm [N]` | RFC 5082 | `# lr: gtsm 2` |
| `ebgp-policy rfc8212\|accept-all` | overrides the dialect default | `# lr: ebgp-policy rfc8212` |
| `soft-reconfig-inbound [true/false]` | pre-policy retention | `# lr: soft-reconfig-inbound` |

### Per-peer directives

`add-path`, `add-path-max`, `max-prefixes`, `max-prefix-action`,
`max-prefix-threshold`, `gtsm`, `mp-family` (repeatable:
`ipv4-unicast` / `ipv6-unicast`), `tcp-ao-key` (repeatable
`ID:SECRET`, RFC 5925), `extended-next-hop` (RFC 5549),
`allow-local-as [N|any]`, `local-address`, `soft-reconfig-inbound`.

BIRD example:

```
protocol bgp upstream {
    local as 64512;
    neighbor 192.0.2.9 as 64513;
    ipv4 { import filter in; export filter out; };
    # lr: gtsm 2
    # lr: max-prefixes 5000
    # lr: mp-family ipv6-unicast
}
```

FRR example, using the per-peer form:

```
router bgp 64512
 neighbor 192.0.2.9 remote-as 64513
 !
 # lr: neighbor 192.0.2.9 add-path
 # lr: neighbor 192.0.2.9 tcp-ao-key 1:s3cret
 # lr: api-socket /run/lr/api.sock
```

## Reload, signals and the runtime API

A compat-loaded configuration remembers its dialect, so `SIGHUP` and the
runtime API `reload` command re-parse the file through the same dialect
path. The networks diff applies live; peer, auth and router-id changes
still need a restart, exactly as with the native configuration. The
`status` command and every other runtime API command work unchanged. See
[`RUNBOOK.md`](RUNBOOK.md) for the lifecycle and the command reference.

## Testing

- Unit tests: dialect detection, directive resolution and the dialect
  defaults live next to the code, in `crates/lr-cli/src/compat.rs` and
  `crates/lr-cli/src/translate.rs`.
- End to end: `crates/lr-cli/tests/daemon_compat.rs` spawns the real
  binary from BIRD and FRR configurations and asserts session
  establishment, bidirectional route flow and the directive side effects.
- Interop: `tests/interop/compat_bird.sh` and `tests/interop/compat_frr.sh`
  run a compat-mode daemon against real BIRD 2 and FRR bgpd; see
  [`INTEROP.md`](INTEROP.md).

## Limitations

- BGP, OSPFv2, OSPFv3, Babel and BFD stanzas translate to lr's own
  stanzas; other protocols (RIP, IS-IS, PIM, etc.) are
  reported as `ignored`. BFD *settings on a BGP peer* also map.
- A BIRD `include` expands in the compat loader the same way the
  native `.lr` dialect resolves its own - spliced at the directive's
  line, globs in alphabetic order, depth capped at 8 - so the
  table's row above is the whole story. FRR carries no include
  directive in the dialects this loader reads, so nothing needs
  expanding there.
- FRR type-7 encrypted passwords and VRFs have no lr equivalent and are
  noted rather than mapped. VRFs are tracked as post-2.0 work in
  [`ROADMAP.md`](ROADMAP.md) under multiple RIBs / VRF instances.
- One dialect per file. An FRR file containing BIRD stanzas, or the
  reverse, fails to parse; split it.
- The TOML subset has no `include` equivalent either; its converter
  reads one file, so convert each split file on its own.
