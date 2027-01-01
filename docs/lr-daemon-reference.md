# `lr-daemon` flag and configuration reference

This is the reference for the `lr-daemon` command line and its
configuration file. `--help` and the `match` arms in
`daemon_config::parse_args_from` are authoritative for the full flag set;
`daemon_config::apply_config_key` and the per-section appliers it
dispatches to are authoritative for the keys. Read this page when you
need a default, the exact spelling of a key, or the name of the config
equivalent of a flag.

The narrative guide is [lr-daemon.md](lr-daemon.md); the `.lr` grammar
is [config_dsl_grammar.md](config_dsl_grammar.md); the commented
reference config is [`templates/daemon.lr`](../templates/daemon.lr).

## Invocation

```text
lr-daemon [flags]
lr-daemon translate <bird|frr> <config-file>
lr-daemon yang render <config-file> [--model babel|keychain|all]
lr-daemon config check   [--dialect lr|toml|bird|frr] <config-file>
lr-daemon config to-dsl  [--dialect lr|toml|bird|frr] <config-file>
```

There is no `-c`; the short form does not exist. Config files are loaded
with `--config PATH`.

Exit codes differ per subcommand, which matters in scripts:

| Invocation | 0 | 1 | 2 |
| --- | --- | --- | --- |
| daemon | Graceful stop, `--help` | Config load failed, engine or session setup failed, signal handler install failed | Usage error, bad flag value, failed `finalize`, missing `--local-as` / `--router-id`, unknown `--protocol`, BFD prerequisite validation (`--bfd` without a resolvable peer address) |
| `config check` | File is valid (even with warnings) | Load or `finalize` failed | Usage, unknown option, missing file argument |
| `config to-dsl` | `.lr` program on stdout | Load failed, or conversion refused | Usage, unknown option, missing file argument |
| `yang render` | XML on stdout, or `nothing to render` | - | Every failure: usage, unreadable file, parse error, render error |
| `translate` | Converted config on stdout | File could not be read | Usage, missing argument, unknown dialect |

`yang render` is the odd one out: unlike `config check` and
`config to-dsl` it uses exit 2 for a config it cannot render, and it
takes no `--dialect` flag - the dialect is auto-detected (`.lr`,
BIRD, FRR, or TOML through the converter's reader) through the
shared loader.

A daemon that stops because a sibling engine died in a protocol
combination returns that engine's exit code; an engine aborted *by* a
sibling returns 0 so the supervisor's code wins.

## Configuration dialects

`--config PATH` loads one file. The native `.lr` DSL is the only
authoring dialect that loads; BIRD and FRR files are adoption inputs
(a one-way translation into the typed IR). The dialect is recognised
from the content; `--config-dialect` forces one and accepts `bird`,
`frr` and `lr`. The resolved dialect is stamped into the config and
reused by `SIGHUP` and the API `reload`, so a compat-mode daemon keeps
re-parsing the same way. See [COMPAT.md](COMPAT.md) for the BIRD/FRR
mapping surface.

The TOML subset does not load. Startup, `SIGHUP` / API `reload` and
`config check` all answer with the same one-line error:

```text
error: the TOML configuration dialect is no longer loadable -
convert the file once with `lr-daemon config to-dsl <file> > <file>.lr`
and load the .lr file (see docs/config_dsl_grammar.md)
```

The `config to-dsl` converter (and `yang render`, which shares its
reader) still reads TOML - that is the one-way migration path the
error names. Detection still recognises TOML so the error can name
the dialect instead of a generic parse failure.

## Flags

### General

| Flag | Config equivalent | Notes |
| --- | --- | --- |
| `--config PATH` | - | The file to load |
| `--config-dialect D` | - | `bird`, `frr`, `lr` (forcing `toml` answers with the removal error) |
| `--protocol PROTO` | `protocol`, `protocols` | Repeatable, comma-separated |
| `--install-kernel-routes` | `[bgp] install_kernel` | Install best routes into the FIB |
| `--user NAME` | `user` | Name or uid; drop after binding |
| `--group NAME` | `group` | Name or gid |
| `--api-socket PATH` | `api_socket` | Unix socket, chmod 0600 |
| `--metrics-addr ADDR` | `metrics_addr` | TCP address for `/metrics` |
| `-h`, `--help` | - | Usage banner, exit 0 |

### Logging, metrics and BGP-LS

| Flag | Config equivalent | Default | Notes |
| --- | --- | --- | --- |
| `--log-level LEVEL` | `[logging] level` | `info` | `error`, `warn`, `info`, `debug`, `trace` |
| `--log-target SPEC` | `[logging] target` | - | Repeatable `component=level` |
| `--log-format F` | `[logging] format` | `plain` | `plain` or `json` |
| `--log-color M` | `[logging] color` | `auto` | `auto`, `on`, `off` |
| `--log-file PATH` | `[logging] file` | - | Mirror records to a file |
| `--bgp-ls` | `[bgp_ls] enabled` | off | Advertise AFI 16388 / SAFI 71 |
| `--bgp-ls-as AS` | `[bgp_ls] as_number` | 0 = local AS | Speaker AS sub-TLV |
| `--bgp-ls-id ID` | `[bgp_ls] bgp_ls_id` | 0 | Speaker BGP-LS ID |
| `--bgp-ls-area ID` | `[bgp_ls] areas` | every area | Repeatable |
| `--bgp-ls-instance-id ID` | `[bgp_ls] instance_id` | 0 | RFC 9552 section 3.2 |

At the default `info` level the log carries session-level events:
state changes, policy denials, End-of-RIB, listener and API sockets.
Per-route records - `route installed <prefix>` / `route withdrawn
<prefix>` (`rib` component) and the kernel mirror's per-route lines
(`osroute` component) - sit at `debug` severity: a full-table peer
sync pushes one event per route, and a per-route Info record would
bury every session-level line under a hundred-thousand-line table
dump. `--log-target rib=debug` (or the `[logging] target` config
equivalent) lifts the per-route records back; FRR and BIRD keep the
same split (`debug bgp updates`, the protocol's `debug all`).

Admission-gate rejections (the safety net with `allowas-in`,
`enforce-first-as`) log the first rejection with its full detail, one
line per decade crossing with the running total, and the session
teardown logs the final total - bounded at one line per power of ten
whatever the table size.

### BGP identity and peers

| Flag | Config equivalent | Default | Notes |
| --- | --- | --- | --- |
| `--local-as AS` | `[bgp] local_as` | - | Required for BGP |
| `--peer-as AS` | `[bgp] peer_as` | - | Shared by every `--peer` |
| `--router-id A.B.C.D` | `[bgp] router_id` | - | Required except in Babel-only mode |
| `--peer ADDR:PORT` | `[[peer]] remote` | - | Repeatable; outbound only |
| `--listen ADDR:PORT` | `[bgp] listen_addr` | - | Repeatable; each occurrence is one inbound listener. Required for inbound peers |
| `--local-address ADDR` | `[bgp] local_address` | - | Source for next-hop-self |
| `--local-address-v6 ADDR` | `[bgp] local_address_v6` | - | IPv6 source for v6/ENH egress |
| `--network PREFIX` | `[bgp] networks` | - | Repeatable |
| `--labeled-network SPEC` | `[bgp] labeled_networks` | - | `"prefix label[,label]"` |
| `--mrt-feed PATH` | `mrt_feed` | - | Startup MRT feed (see Top level) |
| `--mrt-feed-cap N` | `mrt_feed_cap` | `0` | Per-family prefix cap for the feed |
| `--mp-family NAME` | `[bgp] mp_families` | - | Repeatable; five family names |

The recognised `--mp-family` names are `ipv4-unicast`, `ipv6-unicast`,
`ipv4-labeled-unicast`, `ipv6-labeled-unicast` and `bgp-ls` (RFC 7752,
AFI 16388 / SAFI 71). An unknown name fails the load: startup, reload
and `config check` answer `mp_families: unknown family '<x>'
(recognised: ...)` naming the five values.

### BGP timers, auth and hardening

| Flag | Config equivalent | Default | Notes |
| --- | --- | --- | --- |
| `--hold-time SEC` | `[bgp] hold_time` | 90 | 0 disables keepalives |
| `--mrai-ms MS` | `[bgp] mrai_ms` | 0 (off) | RFC 4271 section 9.2.1.1; FRR's default posture, BIRD has no MRAI; 0..=600000 |
| `--graceful-restart SEC` | `[bgp] graceful_restart_time` | 0 | Off unless set |
| `--graceful-restart-state` | `[bgp] graceful_restart_state` | off | RFC 4724 section 4.1: pass on the recovery run (the FIB survived the restart); needs a nonzero restart time |
| `--llgr SEC` | `[bgp] llgr_stale_time` | 0 | RFC 9494; needs GR |
| `--llgr-max-stale SEC` | `[bgp] llgr_max_stale_time` | 0 | Cap on the peer's value |
| `--md5-key SECRET` | `[bgp] md5_key` | - | RFC 2385 |
| `--tcp-ao-key ID:SECRET` | `[bgp] tcp_ao_keys` | - | Repeatable; RFC 5925 |
| `--tcp-ao-alg ALG` | `[bgp] tcp_ao_algorithm` | `hmac-sha1` | Or `cmac-aes` |
| `--tcp-ao-maclen N` | `[bgp] tcp_ao_maclen` | 0 | 0 = algorithm default |
| `--gtsm [N]` | `[bgp] gtsm` | off | Bare = 1 hop; RFC 5082 |
| `--add-path` | `[bgp] add_path` | off | RFC 7911 |
| `--add-path-max N` | `[bgp] add_path_max_paths` | 6 | Paths per prefix |
| `--extended-next-hop` | `[bgp] extended_next_hop` | off | RFC 5549 |
| `--bmp-target ADDR:PORT` | `[bgp] bmp_target` | - | RFC 7854 station; the sender opens each connection with the Initiation message (section 4.3) and closes it with the Termination (section 4.5) |

The graceful-restart field default is 0, so the daemon advertises no
restart time unless `--graceful-restart` or `graceful_restart_time` sets
one - the shipped `templates/daemon.lr` sets 120. An unparseable
argument exits with status 2; there is no fallback value.

### BGP policy and limits

| Flag | Config equivalent | Default | Notes |
| --- | --- | --- | --- |
| `--ebgp-policy MODE` | `[bgp] ebgp_policy` | `rfc8212` | Or `accept-all` |
| `--enforce-first-as` | `[bgp] enforce_first_as` | off | FRR parity |
| `--no-enforce-first-as` | `[bgp] enforce_first_as` | off | |
| `--bestpath-compare-routerid` | `[bgp] bestpath_compare_routerid` | on | RFC 5004 |
| `--no-bestpath-compare-routerid` | `[bgp] bestpath_compare_routerid` | | Oldest-route-wins |
| `--always-compare-med` | `[bgp] always_compare_med` | off | FRR `bgp always-compare-med` |
| `--no-always-compare-med` | `[bgp] always_compare_med` | off | |
| `--missing-med-as-infinity` | `[bgp] missing_med_as_infinity` | off | FRR `bgp bestpath med missing-as-worst` |
| `--no-missing-med-as-infinity` | `[bgp] missing_med_as_infinity` | off | |
| `--count-confed-in-path-len` | `[bgp] count_confed_in_path_len` | off | FRR `bgp bestpath as-path confed` |
| `--no-count-confed-in-path-len` | `[bgp] count_confed_in_path_len` | off | RFC 5065 section 5.3(3) |
| `--prefer-externals` | `[bgp] prefer_externals` | on | RFC 4271 section 9.1.2.2 (e) |
| `--no-prefer-externals` | `[bgp] prefer_externals` | on | No FRR/BIRD switch |
| `--compare-igp-metric` | `[bgp] compare_igp_metric` | on | RFC 4271 section 9.1.2.2 (f) |
| `--no-compare-igp-metric` | `[bgp] compare_igp_metric` | on | For IGP-less setups |
| `--prefer-next-hop-self` | `[bgp] prefer_next_hop_self` | on | lr tiebreak; see `PARITY.md` |
| `--no-prefer-next-hop-self` | `[bgp] prefer_next_hop_self` | on | Reproduces an FRR tie |
| `--default-ipv4-unicast` | `[bgp] default_ipv4_unicast` | on | FRR parity |
| `--no-default-ipv4-unicast` | `[bgp] default_ipv4_unicast` | | Explicit activation |
| `--allow-local-as [N]` | `[bgp] allow_local_as` | 0 | Bare = N=1 |
| `--allowas-any` | `[bgp] allow_local_as` | 0 | Sets `u32::MAX` |
| `--soft-reconfig-inbound` | `[bgp] soft_reconfig_inbound` | off | Retains pre-policy Adj-RIB-In |
| `--no-soft-reconfig-inbound` | `[bgp] soft_reconfig_inbound` | off | |
| `--max-prefixes N` | `[bgp] max_prefixes` | none | 0 rejected: >= 1; omit for no limit |
| `--max-prefix-action A` | `[bgp] max_prefix_action` | `warn` | `warn`, `teardown`, `restart` |
| `--max-prefix-threshold P` | `[bgp] max_prefix_threshold` | 75 | Percent |
| `--max-prefix-restart-time S` | `[bgp] max_prefix_restart_time` / `[[peer]] max_prefix_restart_time` | 0 | Cooldown (seconds) before re-establishing after a `restart` action. When 0, `restart` behaves as an alias for `teardown` (no cooldown). |

`warn` only logs; a session is torn down only with `--max-prefix-action
teardown` or `restart`. The action string is validated at parse time -
config load, `config check` and the CLI flag reject any other spelling
(an unknown word would otherwise silently strip the protection the
operator asked for).
`restart` carries its own cooldown via `--max-prefix-restart-time`
(or `max_prefix_restart_time` per-peer); when the cooldown is 0, `restart`
behaves as an alias for `teardown`.

### BFD

| Flag | Config equivalent | Default | Notes |
| --- | --- | --- | --- |
| `--bfd` | `[bgp] bfd` | off | RFC 5880/5881 |
| `--bfd-multihop` | `[bgp] bfd_multihop` | off | RFC 5883, UDP 4784 |
| `--bfd-min-tx-ms MS` | `[bgp] bfd_min_tx_ms` | 100 | |
| `--bfd-min-rx-ms MS` | `[bgp] bfd_min_rx_ms` | 100 | |
| `--bfd-multiplier N` | `[bgp] bfd_multiplier` | 3 | |

### Babel

| Flag | Config equivalent | Default | Notes |
| --- | --- | --- | --- |
| `--babel-group ADDR` | `[babel] group` | family default | `ff02::1:6`, `224.0.0.111` |
| `--babel-port PORT` | `[babel] port` | 6696 | |
| `--babel-key SECRET` | `[[babel.key]] secret` | - | Repeatable; RFC 8967 |
| `--babel-accept-unauthenticated` | `[babel] accept_unauthenticated` | off | RFC 8967 section 5 |
| `--babel-no-pc-split` | `[babel] split_unicast_multicast` | on | Clears it |
| `--babel-pc-window N` | `[babel] pc_window` | 0 | RFC 9467 section 3.2 |

### OSPF

| Flag | Config equivalent | Default | Notes |
| --- | --- | --- | --- |
| `--ospf-version V` | `[ospf] version` | `v2` | `v2`/`2`, `v3`/`3` |
| `--ospf-interface NAME` | `[[ospf.interface]] name` | - | Repeatable |
| `--ospf-area ID` | `[[ospf.area]] id` / `[[ospf.interface]] area` | 0 | Integer or dotted quad |
| `--ospf-hello-interval S` | `[ospf] hello_interval` | 10 | |
| `--ospf-dead-interval S` | `[ospf] dead_interval` | 40 | |
| `--ospf-rxmt-interval S` | `[ospf] rxmt_interval` (alias `retransmit_interval`) | 5 | RFC 2328 Appendix B `RxmtInterval`; BIRD `rxmtint`, FRR `retransmit-interval` |
| `--ospf-spf-delay-ms N` | `[ospf] spf_delay_ms` | 0 | SPF-run pacing, delay leg (FRR `timers throttle spf`); 0..=600000 |
| `--ospf-spf-hold-ms N` | `[ospf] spf_hold_ms` | 50 | Hold leg; doubles per consecutive deferred run; `0` disables pacing |
| `--ospf-spf-max-hold-ms N` | `[ospf] spf_max_hold_ms` | 5000 | Cap on the doubled hold leg; 0..=600000 |
| `--ospf-auth-type T` | `[ospf.auth] type` | `null` | `null` / `simple` / `crypto` (alias `md5`, `message-digest`) |
| `--ospf-auth-password P` | `[ospf.auth] password` | - | Required for `simple`; RFC 2328 section D.2 truncates to 8 bytes. Ignored for `crypto` (use `key` instead). |
| `--ospf-auth-key K` | `[ospf.auth] key` | - | Required for `crypto`; the HMAC secret (RFC 2328 section D.3 / RFC 5709 section 3.3). |
| `--ospf-auth-key-id N` | `[ospf.auth] key_id` | - | Required for `crypto`; 0..=255 (RFC 2328 section D.3.1). |
| `--ospf-auth-algorithm A` | `[ospf.auth] algorithm` | `hmac-sha256` | `hmac-sha256` (RFC 5709 section 2.2) / `hmac-sha1` (section 2.1) |

`--ospf-area` sets the default area for interfaces that do not name one. The
configuration-file counterpart is the `[ospf] area` key (a plain 32-bit integer
spelling). The `[[ospf.area]]` block declares non-backbone areas and their type
(`normal` / `stub` / `nssa`, optional `no_summary`, optional `stub_metric`). The
backbone area (0) is always implicit and always `normal`, so a config using only
area 0 needs no `[[ospf.area]]` block - but interfaces that attach to a
non-backbone area must reference an `id` declared by an `[[ospf.area]]` block.
Area types apply to both `version = "v2"` and `version = "v3"`: Hellos and
Database Description packets carry the area-derived E/N option bits (RFC 2328
section 10.5/section 10.8, RFC 3101 section 2.1), a received Hello whose bits
disagree with the area is dropped, and a v3 NSSA carries redistributed routes as
type-7 LSAs with the section 2.4 P-bit rule.

### OSPFv2 authentication (`[ospf.auth]`)

RFC 2328 section D authentication is wired into the OSPFv2 daemon for all three
strategies. A `[ospf.auth]` block (or `--ospf-auth-type` /
`--ospf-auth-password` / `--ospf-auth-key` / `--ospf-auth-key-id` /
`--ospf-auth-algorithm` on the CLI) selects the strategy the daemon
applies to every outgoing packet and verifies on every received
packet - a mismatched credential drops the packet before the LSDB
sees it (RFC 2328 section D.1).

| Strategy | `type` value | AuType | Notes |
| --- | --- | --- | --- |
| NullAuth (default) | `null` | 0 | No authentication; the auth_data field is zero on outgoing packets and ignored on received packets. |
| SimplePassword | `simple` | 1 | 8-byte password (zero-padded when shorter, truncated when longer). RFC 2328 section D.2 warns the password crosses the network in cleartext; use on trusted segments only. |
| CryptoAuth | `crypto` (alias `md5`, `message-digest`) | 2 | HMAC-SHA-1 / HMAC-SHA-256 (RFC 5709) - see below |

CryptoAuth's header auth_data field carries the RFC 2328 section D.3
Figure 18 layout (`0(2) \| Key ID \| Auth Data Len \| Crypto Seq(4)`),
and the RFC 5709 section 3.3 (4) trailer appended after the body is the bare
digest. The verify step checks the digest and the section D.5.3 anti-replay
crypto_seq (not less than the last-seen value) on every received packet.
The default is HMAC-SHA-256 (RFC 5709 section 2.2); `algorithm = "hmac-sha1"`
selects SHA-1 (section 2.1) for legacy interop.

A startup log line surfaces the resolved strategy (`ospf auth: null`,
`ospf auth: simple-password (AuType 1, 8-byte credential)` or
`ospf auth: crypto (AuType 2, RFC 2328 section D.3 + RFC 5709) - key_id=...,
algorithm=..., crypto_seq=...`); an all-zero password (the wire-valid but
weak `password = ""` case for SimplePassword) logs a warning.

#### Example

```lr
ospf_auth {
    type "simple";
    password "secret12";
}
```

The CLI equivalent is `--ospf-auth-type simple --ospf-auth-password secret12`.

A crypto-auth example:

```lr
ospf_auth {
    type "crypto";
    key_id 1;
    key "shared-secret";
    algorithm "hmac-sha256";
}
```

The CLI equivalent is `--ospf-auth-type crypto --ospf-auth-key-id 1
--ospf-auth-key shared-secret --ospf-auth-algorithm hmac-sha256`
(`--ospf-auth-algorithm` defaults to `hmac-sha256` if omitted).

#### OSPFv3 note (RFC 7166)

OSPFv3 (RFC 5340) removed the `auth_data` field from the header
(section A.3.1 replaced it with the Instance ID), so the only cryptographic
strategy on v3 is the RFC 7166 Authentication Trailer - appended to
every packet after the body and after the optional LLS data block,
and NOT covered by the OSPF checksum. The same `[ospf.auth] type =
"crypto"` block (with `key`, `key_id`, `algorithm`) drives the v3
trailer; the `key_id` (0..=255) widens to the v3 16-bit SA ID, and
the algorithm defaults to HMAC-SHA-256 (RFC 5709 section 2.2 - RFC 7166
section 4.5 inherits the same algorithm set).

`[ospf.auth] type = "simple"` is rejected at finalize time under
`[ospf] version = "v3"` (RFC 5340 section A.3.1 removed the auth_data field
the SimplePassword strategy writes into); the error message names
RFC 7166 as the v3 alternative.

The send path (`pump_outbound`, `send_grace_lsas`, `pump_hellos`) appends the
trailer on every outgoing packet with the interface's link-local as the IPv6
source embedded in Apad (RFC 7166 section 2.3/section 4.5); the receive path
(`pump_inbound`) verifies the trailer with the received packet's source IPv6
(the peer's link-local) before any further processing - Hello tracking or router
`feed_input` - drops a packet whose trailer is missing, malformed, fails the MAC
check or fails the anti-replay check (RFC 7166 section 4.6).

### OSPF graceful restart

| Flag | Config equivalent | Default | Notes |
| --- | --- | --- | --- |
| `--ospf-graceful-restart` | `[ospf] graceful_restart` | off | RFC 3623, RFC 5187 |
| `--ospf-no-graceful-restart` | `[ospf] graceful_restart` | off | |
| `--ospf-grace-period S` | `[ospf] grace_period` | 120 | 1..=1800 |
| `--ospf-no-gr-helper` | `[ospf] graceful_restart_helper` | on | Clears it |
| `--ospf-helper-grace-cap S` | `[ospf] helper_grace_cap` | 120 | 1..=1800 |
| `--ospf-gr-state-file PATH` | `[ospf] gr_state_file` | `<api-socket>.gr` | |

### OSPF Segment Routing and SRv6

| Flag | Config equivalent | Notes |
| --- | --- | --- |
| `--ospf-srv6-locator PREFIX` | `[[ospf.srv6_locator]] prefix` | Repeatable; v3 only |
| `--ospf-srv6-receive` | `[ospf] srv6_receive` | RFC 9513 section 5 |
| `--ospf-srv6-o-flag` | `[ospf] srv6_o_flag` | RFC 9259 O-flag |
| `--ospf-extended-lsas` | `[ospf] extended_lsas` | RFC 8362, v3 only |

There are no flags for the SR-MPLS or MSD knobs. `srgb_base`,
`srgb_range`, `sr_receive`, `adj_sid`, `prefix_sid`,
`mapping_server`, `srv6_max_sl`, `srv6_max_end_pop`,
`srv6_max_h_encaps` and `srv6_max_end_d` are configuration keys only.

### RPKI

| Flag | Config equivalent | Default | Notes |
| --- | --- | --- | --- |
| `--rpki-cache ADDR:PORT` | `[bgp.rpki] cache` | off | RFC 8210, TCP 8282 |
| `--rpki-refresh SEC` | `[bgp.rpki] refresh_interval` | 3600 | Non-zero |
| `--rpki-retry SEC` | `[bgp.rpki] retry_interval` | 600 | Non-zero |
| `--rpki-expire SEC` | `[bgp.rpki] expire_interval` | 7200 | Non-zero |

### LDP

| Flag | Config equivalent | Default | Notes |
| --- | --- | --- | --- |
| `--ldp-transport ADDR` | `[ldp] transport` | first interface | Advertised in Hellos |
| `--ldp-transport-v6 ADDR` | `[ldp] transport_v6` | first global v6 | RFC 7552 section 6.1 |
| `--ldp-md5-key KEY` | `[ldp] md5_key` | off | RFC 5036 section 2.9.2 / RFC 2385 session auth |
| `--ldp-prefer-ipv4` | `[ldp] prefer_ipv6` | v6 preferred | Clears it |
| `--ldp-port PORT` | `[ldp] port` | 646 | |
| `--ldp-keepalive SEC` | `[ldp] keepalive_time` | 15 | |
| `--ldp-link-hold SEC` | `[ldp] link_hold_time` | 15 | |
| `--ldp-targeted-hold SEC` | `[ldp] targeted_hold_time` | 45 | |
| `--ldp-interface NAME` | `[[ldp.interface]] name` | - | Repeatable |
| `--ldp-targeted ADDR` | `[[ldp.targeted]] address` | - | Repeatable |
| `--ldp-bind PFX[=LABEL]` | `[[ldp.bind]] prefix`/`label` | - | Repeatable |
| `--ldp-install-kernel` | `[ldp] install_kernel` | off | Linux `AF_MPLS` |
| `--ldp-label-min N` | `[ldp] label_min` | 16 | |
| `--ldp-label-max N` | `[ldp] label_max` | 1048575 | |
| `--ldp-no-transit` | `[ldp] transit_allocation` | on | Clears it |
| `--ldp-graceful-restart` | `[ldp] graceful_restart` | off | RFC 3478 |
| `--ldp-loop-detection` | `[ldp] loop_detection` | off | RFC 5036 section 2.8 |
| `--ldp-loop-hc-limit N` | `[ldp] loop_hop_count_limit` | 32 | |
| `--ldp-loop-pv-limit N` | `[ldp] loop_path_vector_limit` | 32 | |

`--ldp-bind` without `=LABEL` stores label 0, which the `[[ldp.bind]]`
schema reads as "allocate one": the daemon hands out the first free
value in `[ldp] label_min..=label_max`, 16 upwards by default.

`--ldp-graceful-restart` has no `gr_reconnect_ms` / `gr_recovery_ms`
flags; those two are configuration keys only.

### Exchange plane

| Flag | Config equivalent | Notes |
| --- | --- | --- |
| `--exchange-plane` | `[bgp] exchange_plane` | Needs the `exchange-plane` feature |
| `--no-exchange-plane` | `[bgp] exchange_plane` | |
| `--exchange-plane-key ID:SECRET` | `[bgp] exchange_plane_keys` | Repeatable |
| `--exchange-plane-policy-role R` | `[bgp] exchange_plane_policy_role` | RFC 9234 section 3.1 role: `provider` \| `customer` \| `rs` \| `rs-client` \| `peer` \| `unset` (default) |

Requesting the exchange plane on a binary built without the feature is a
startup error, exit 2. The `policy_role` value rides in the policy-intent
record (design section 5.2) so a peer can drive its own import policy from it; a
per-peer override lives at `[[peer]] exchange_plane_policy_role`. An
unknown value fails closed at parse / finalize time so a typo'd role
never reaches the wire. See
[research/EXCHANGE-PLANE.md](research/EXCHANGE-PLANE.md).

### Shutdown

| Flag | Config equivalent | Notes |
| --- | --- | --- |
| `--shutdown-mode MODE` | `[shutdown] mode` | `immediate` (default) \| `drain` |
| `--shutdown-drain-rate N` | `[shutdown] drain_rate_per_sec` | Withdrawals per second in drain mode (default 50) |
| `--shutdown-drain-max-wait S` | `[shutdown] drain_max_wait_secs` | Drain hard ceiling in seconds (default 600) |

The block is a startup-only install: the drain controller and its
import gate are built once at boot, so a SIGHUP that spells a
different block reports a restart-required receipt naming each moved
key instead of applying nothing in silence. Every daemon mode that
installs the controller (BGP, Babel, OSPF, OSPFv3, LDP and the
multi-protocol supervisor) reports the same receipt.

The `drain` mode minimises the network-wide update rate during a
maintenance exit: stop accepting new routes (a `DrainModeImportHook`
at the front of the import chain drops every inbound UPDATE while
the drain is in progress), walk the Loc-RIB's locally-originated
routes (statics + BGP-originated + aggregates) at the configured
rate, then exit when the queue is empty or the deadline elapses.
The existing RFC 8326 community-based graceful-shutdown hooks are
orthogonal: they govern one peer's per-session maintenance posture,
the drain governs the whole daemon's exit posture.

A drain is triggered on a live daemon through `lrctl shutdown drain`
(or the runtime API `shutdown drain` line command); `lrctl shutdown
status` polls the lifecycle (`running | draining | drained`);
`lrctl shutdown abort` cancels a drain in progress (best-effort -
the worker notices on its next iteration, mirroring the POSIX signal
contract; the state flips back to `running`, the gate clears, the
daemon stays alive). Immediate mode (the default) refuses `shutdown
drain` and `shutdown abort` with a clear "drain not configured"
diagnostic so the operator cannot accidentally trigger a no-op.
`finalize` rejects a zero drain rate or zero max-wait in drain mode
(a drain that cannot make progress would never terminate, and an
unbounded drain would hang the daemon on a wedged peer).

The drain is wired into every daemon mode: BGP standalone, the
multi-protocol supervisor, and the standalone OSPF / OSPFv3 / LDP
engines. The runtime API dispatch is identical on Unix and Windows (named pipes
mirror the Unix domain socket path verbatim), so the same
`shutdown drain|status|abort` commands work on both. `lrctl` carries
the same commands over the Windows named pipe, so it drives a daemon
on either platform.

## Configuration keys

A key with no table above it is top-level. Array tables (`[[name]]`)
accumulate one entry each; single tables (`[name]`) set globals.

Sections are named below with the historical TOML spelling; the `.lr`
DSL is the authoring dialect (see
[config_dsl_grammar.md](config_dsl_grammar.md) and
[`templates/daemon.lr`](../templates/daemon.lr)). The TOML spellings
stay documented because `config to-dsl` reads them when converting a
pre-migration file. The `.lr` DSL carries
the same key set but spells the
blocks itself, and a few names differ:
`ospf { area ... }`, `ospf { interface ... }`, `ospf { prefix-sid ... }`,
`ospf { mapping-server ... }`, `ospf { srv6-locator ... }`,
`static { route "..." { ... } }`, `babel { key { ... } }`,
`babel { interface ... }`, `ldp { interface|targeted|bind ... }`,
`bgp { rpki { ... } }`, `peer "name" { ... }`, `peer-template "name" { ... }`
and `filter name { ... }`. See
[config_dsl_grammar.md](config_dsl_grammar.md).

### Top level

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `protocol` | string | `bgp` | `"bgp,ospf"` form |
| `protocols` | array | `bgp` | `["bgp", "ospf"]` form |
| `user` | string | - | Name or uid |
| `group` | string | - | Name or gid |
| `api_socket` | string | - | Unix socket path |
| `metrics_addr` | string | - | Prometheus TCP address |
| `mrt_feed` | string | - | Startup MRT feed: a TABLE_DUMP_V2 RIB dump installed into the Loc-RIB at boot. Startup-only - a reload that changes the pair reports a restart-required receipt |
| `mrt_feed_cap` | number | `0` | Prefix cap per address family for the feed (`0` = no cap); requires `mrt_feed` |
| `networks` | array | - | Also accepted as `bgp.networks` |
| `labeled_networks` | array | - | Also `bgp.labeled_networks` |
| `roa_validate` | bool | false | Also `bgp.roa_validate` |
| `roa_invalid_action` | enum | `reject` | Also `bgp.roa_invalid_action` |

These keys carry no section prefix. `local_as`, `peer_as` and
`router_id` written without `[bgp]` are unknown keys and produce a
warning, not a value.

### `[bgp]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `local_as` | int | - | Required |
| `peer_as` | int | - | Legacy single-peer |
| `router_id` | string | - | Dotted quad |
| `peer_addr` | string | - | Legacy single-peer remote |
| `listen_addr` | string | - | Inbound listener. Repeatable in the DSL and on the CLI |
| `local_address` | string | - | next-hop-self source; also the preferred source the kernel mirror stamps on FIB rows (`RTA_PREFSRC`, BIRD `krt_prefsrc`) |
| `local_address_v6` | string | - | Same for IPv6 rows (see `[kernel]` below) |
| `networks` | array | - | Each prefix is originated in its own address family; a family no `mp_families` surface (router-wide or per-peer) carries earns a load-time warning - the route cannot be advertised |
| `labeled_networks` | array | - | RFC 8277 `"prefix label[,label]"`; needs the matching labeled-unicast family in some `mp_families` surface or no session advertises it (warned at load; the kernel LSP tail still installs) |
| `install_kernel` | bool | false | |
| `hold_time` | int | 90 | Seconds |
| `mrai_ms` | int | - | RFC 4271 section 9.2.1.1 pacing, milliseconds; unset keeps 0 (off - FRR's default posture, BIRD has no MRAI), capped at 600000; a reload applies it in place |
| `graceful_restart_time` | int | 0 | Seconds |
| `graceful_restart_state` | bool | false | RFC 4724 section 4.1 recovery-run posture: the daemon resumed with the FIB intact, so the OPEN carries the R bit until each family's End-of-RIB re-advertisement finished. Requires a nonzero `graceful_restart_time`; set for the recovery run only |
| `llgr_stale_time` | int | 0 | Seconds |
| `llgr_max_stale_time` | int | 0 | Seconds |
| `md5_key` | string | - | |
| `tcp_ao_keys` | array | - | `"id:secret"` |
| `tcp_ao_algorithm` | string | `hmac-sha1` | |
| `tcp_ao_maclen` | int | 0 | Bytes |
| `bmp_target` | string | - | `host:port`; Peer Up carries the connection endpoints and both OPEN PDUs (RFC 7854 section 4.10), Peer Down the section 4.9 reason ladder |
| `ebgp_policy` | enum | `rfc8212` | Or `accept-all` |
| `enforce_first_as` | bool | false | |
| `bestpath_compare_routerid` | bool | true | |
| `always_compare_med` | bool | false | FRR `bgp always-compare-med` |
| `missing_med_as_infinity` | bool | false | FRR `bgp bestpath med missing-as-worst` |
| `count_confed_in_path_len` | bool | false | FRR `bgp bestpath as-path confed` |
| `prefer_externals` | bool | true | RFC 4271 section 9.1.2.2 (e) |
| `compare_igp_metric` | bool | true | RFC 4271 section 9.1.2.2 (f) |
| `prefer_next_hop_self` | bool | true | lr tiebreak; see `PARITY.md` |
| `next_hop_self` | bool | false | FRR `next-hop-self` / BIRD `next hop self`; the per-session egress policy layers over the role default |
| `next_hop_self_force` | bool | false | FRR `next-hop-self force` - also rewrites iBGP next hops; no effect without `next_hop_self` |
| `next_hop_preserve` | bool | false | BIRD `next hop keep`; contradicts `next_hop_self` - the load rejects both set |
| `route_reflector_cluster_id` | string | router id | RFC 4456 section 10 - dotted quad, validated at parse |
| `graceful_shutdown` | bool | true | RFC 8326 |
| `default_ipv4_unicast` | bool | true | |
| `allow_local_as` | int/word | 0 | `N`, `any`, `true`, `false` |
| `soft_reconfig_inbound` | bool | false | |
| `exchange_plane` | bool | false | Feature-gated |
| `exchange_plane_keys` | array | - | `"id:secret"`. The key block
rides the OPEN: a SIGHUP that rotates the set re-establishes every
opted-in session (the peers classify as a restart) |
| `exchange_plane_policy_role` | enum | `unset` | RFC 9234 section 3.1: `provider` \| `customer` \| `rs` \| `rs-client` \| `peer` \| `unset` |
| `add_path` | bool | false | |
| `add_path_max_paths` | int | 6 | |
| `mp_families` | array | - | Five family names |
| `extended_next_hop` | bool | false | |
| `gtsm` | int/bool | off | `true`/`1`/`yes` = one hop |
| `max_prefixes` | int | none | 0 rejected: >= 1; omit for no limit |
| `max_prefix_action` | enum | `warn` | |
| `max_prefix_threshold` | int | 75 | Percent |
| `max_prefix_restart_time` | int | 0 | Seconds before reconnecting after a max-prefix teardown (`restart` action); 0 = the hold-time default |
| `bfd` | bool | false | |
| `bfd_multihop` | bool | false | |
| `bfd_min_tx_ms` | int | 100 | |
| `bfd_min_rx_ms` | int | 100 | |
| `bfd_multiplier` | int | 3 | |
| `extended_message` | bool | false | RFC 8654 |
| `bgp_role` | string | - | RFC 9234: `provider`, `customer`, `rs`, `rs-client`, `peer`; append ` strict` for the strict bit |
| `hostname` | string | - | draft-walton-bgp-hostname-capability-02; pairs with `domain_name` |
| `domain_name` | string | - | Pairs with `hostname` |
| `bfd_strict_mode` | bool | false | Requires `bfd`; draft-ietf-idr-bgp-bfd-strict-mode-19 |
| `software_version` | string | - | draft-abraitis-bgp-version-capability-18 |
| `software_version_encoding` | enum | `latest` | Or `draft-11` (length-prefixed) |
| `paths_limit` | string | - | draft-ietf-idr-addpath-paths-limit-00 `afi:safi:limit` list |
| `paths_limit_action` | enum | `discard` | Or `teardown` (the section 4 Cease teardown) |
| `paths_limit_cease_subcode` | int | - | Wire value for the section 4 subcode; the IANA registration is still TBD (section 7.2), so a `teardown` peer with a live limit must set it |
| `link_local_next_hop` | bool | false | draft-ietf-idr-linklocal-capability-06 |
| `orf` | string | - | RFC 5291 `afi:safi:type:mode` list |
| `orf_entries` | string | - | RFC 5291 section 6 address-prefix entries to send |
| `roa_validate` | bool | false | |
| `roa_invalid_action` | enum | `reject` | `warn` logs one line per Invalid route and accepts; `accept` is silent |

### `[kernel]`

The FIB export policy of the kernel mirror (BIRD
`protocol kernel { export filter ...; }`). Consulted only with
`[bgp] install_kernel` (or the equivalent `--install-kernel-routes`);
the route stays in the Loc-RIB for BGP/Babel export either way.

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `export_filter` | string | - | `[[filter]]` name; an explicit reject skips the FIB install |

The `.lr` form is `kernel { export_filter "name"; }`. Connected
prefixes are never offered to the filter - the kernel owns those rows
and the mirror skips them before evaluation. The mirror compiles the
referenced filter once, at spawn: a reload that changes the name *or
the referenced body* reports a restart-required receipt - the
running mirror keeps the definition it compiled.

The mirror also stamps the preferred source of every installed FIB row
it creates: the configured `[bgp] local_address` (IPv4 rows, including
the RFC 5549 IPv4-over-IPv6-next-hop shape) and `local_address_v6`
(IPv6 rows). This is the Linux `RTA_PREFSRC` attribute - BIRD's
`protocol kernel` sets `krt_prefsrc = MAIN_V4` / `MAIN_V6` on every
FIB-exported route through its export filter. The address must be
one of the router's own and same-family as the row; when nothing is
configured the kernel picks a source for the row.

### `[[peer]]` and `[peer-template.<name>]`

Both tables share one schema through `apply_peer_key`, with one
difference: an unknown key inside `[[peer]]` is a warning, inside a
template it is a hard error. A peer with `remote` dials out; one with
`address` accepts inbound connections from that source IP.

Every listener matches accepted connections to peers by source
address: a connection whose source matches no configured peer is
refused. A peer with `remote` and no `address` is matched by the
remote's host part, so the same peer claims both directions. The only
accept-any listener is the legacy bare `--listen` form configured with
no peer address at all - a listener the operator asked for without
naming who may connect. A legacy single `--peer <hostname>` cannot be
source-matched without resolving the name, so it keeps the accept-any
posture there as well (the session's OPEN checks still apply).

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | remote/address | Log and metrics label |
| `remote` | string | - | `host:port` to dial (see below) |
| `address` | string | - | Expected inbound source IP |
| `peer_as` | int | global | 0 = inherit |
| `extends` | string | - | Peer template name |
| `import` | string | - | Route-map name |
| `export` | string | - | Route-map name |
| `import_filter` | string | - | `[[filter]]` name |
| `export_filter` | string | - | `[[filter]]` name |
| `hold_time` | int | global | Seconds |
| `mrai_ms` | int | global | RFC 4271 section 9.2.1.1 pacing, milliseconds; a reload applies it in place |
| `graceful_restart_time` | int | global | Seconds |
| `llgr_stale_time` | int | global | Seconds |
| `llgr_max_stale_time` | int | global | Seconds |
| `local_address` | string | global | |
| `local_address_v6` | string | global | |
| `md5_key` | string | global | |
| `tcp_ao_keys` | array | global | |
| `tcp_ao_algorithm` | string | global | |
| `tcp_ao_maclen` | int | global | |
| `add_path` | bool | global | |
| `add_path_max_paths` | int | global | |
| `mp_families` | array | global | |
| `default_ipv4_unicast` | bool | global | |
| `allow_local_as` | int/word | global | |
| `soft_reconfig_inbound` | bool | global | |
| `exchange_plane` | bool | global | |
| `exchange_plane_policy_role` | enum | global | RFC 9234 section 3.1: `provider` \| `customer` \| `rs` \| `rs-client` \| `peer` \| `unset`. Per-peer override of the `[bgp]` global. |
| `graceful_shutdown` | bool | global | `false` exempts the peer |
| `extended_next_hop` | bool | global | |
| `gtsm` | int | global | |
| `max_prefixes` | int | global | |
| `max_prefix_action` | enum | global | |
| `max_prefix_threshold` | int | global | |
| `max_prefix_restart_time` | int | global | Cooldown seconds after a `restart` teardown; 0 = no cooldown |
| `bfd` | bool | global | |
| `bfd_multihop` | bool | global | |
| `extended_message` | bool | global | RFC 8654 |
| `bgp_role` | string | global | RFC 9234 |
| `fqdn` | string | global | `"hostname,domain"` pair |
| `hostname` | string | global | Half of `fqdn`; both spellings set the same state |
| `domain_name` | string | global | The domain half of `fqdn` (keeps any hostname already set) |
| `bfd_strict_mode` | bool | global | draft-ietf-idr-bgp-bfd-strict-mode-19 |
| `software_version` | string | global | draft-abraitis-bgp-version-capability-18 |
| `software_version_encoding` | enum | global | `latest` or `draft-11` |
| `paths_limit` | string | global | draft-ietf-idr-addpath-paths-limit-00 |
| `paths_limit_action` | enum | global | `discard` or `teardown` |
| `paths_limit_cease_subcode` | int | global | The section 4 subcode wire value |
| `link_local_next_hop` | bool | global | draft-ietf-idr-linklocal-capability-06 |
| `orf` | string | global | RFC 5291 |
| `orf_entries` | string | global | RFC 5291 section 6 |
| `route_reflector_client` | bool | global | `true` marks an RFC 4456 RR client |
| `next_hop_self` | bool | global | FRR `next-hop-self` / BIRD `next hop self` |
| `next_hop_self_force` | bool | global | FRR `next-hop-self force` |
| `next_hop_preserve` | bool | global | BIRD `next hop keep` |
| `shutdown` | bool | `false` | `true` keeps the connector passive and refuses inbound SYNs (FRR `neighbor X shutdown` / BIRD `disabled`; RFC 4486 section 3 + RFC 8203 section 2). `false` is the explicit un-shutdown (FRR `no neighbor X shutdown` / BIRD `disabled no`). |

Every field left unset inherits the `[bgp]` global of the same name, so
a peer can be as short as `remote "192.0.2.2:179"`. `extends` chains are
resolved least-specific first; a cycle or an unknown template name fails
`finalize`.

#### The `remote` address forms

The connector resolves `remote` at every dial attempt, so a hostname
tracks DNS and a `%zone` tracks the interface table. Accepted forms:

- `host:port`, `[v6]:port` - the usual spellings, plus hostnames.
- `[fe80::1%3]:179` - a numeric zone; the number is the interface
  index. Portable across reboots only when the index is stable.
- `[fe80::1%eth0]:179` or `fe80::1%eth0` - a named zone, resolved
  through `if_nametoindex` at dial time. A zone that names no
  interface behaves like any unresolvable remote: the connector logs
  the failure and retries on its backoff ladder. The port is optional
  in the bracketless literal form and defaults to 179.

#### Address canonical form

Address-valued keys (`remote`, `address`, `local_address`,
`local_address_v6`, `listen_addr`, the LDP transport and targeted-peer
addresses, static-route `next_hop`) store one canonical spelling: an
IPv4-mapped IPv6 address (`::ffff:a.b.c.d`, RFC 4291 section 2.5.5.2) becomes
the plain IPv4 address `a.b.c.d`. Every other spelling passes through
verbatim - hex case, long forms, `%zone` suffixes and hostnames are
untouched, and the deprecated IPv4-compatible form (`::a.b.c.d`) is
not rewritten. `local_address` and `local_address_v6` are the
exception: they must be address literals, and a hostname fails the
load (the source-address key has no consumer that can resolve it).

The canonical form is what peer matching compares against, on both
sides: a peer configured as `192.0.2.7` accepts a connection that
arrives through a dual-stack `[::]` listener, where the kernel reports
the IPv4 source as `::ffff:192.0.2.7`. Switching a peer between the
two spellings is therefore not a configuration change - a reload
applies neither a session restart nor a listener replacement for it.

### `[ospf]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `version` | enum | `v2` | `v2`/`2`, `v3`/`3`; selects the OSPF engine at startup (change requires a restart) |
| `area` | int | 0 | Default area for interfaces that name none; the `[ospf] area` spelling takes the plain 32-bit integer (`--ospf-area` and the `[[ospf.area]] id` / `[[ospf.interface]] area` keys also take the dotted quad) |
| `hello_interval` | int | 10 | Seconds |
| `dead_interval` | int | 40 | Seconds |
| `rxmt_interval` | int | 5 | Seconds; alias `retransmit_interval`. RFC 2328 Appendix B `RxmtInterval` (BIRD `rxmtint`, FRR `retransmit-interval`); the gap at which an unacknowledged Database Description, LS-Request or LSA-Update is retransmitted. A 0 s value is rejected. |
| `graceful_restart` | bool | false | RFC 3623 / RFC 5187 |
| `grace_period` | int | 120 | 1..=1800 |
| `graceful_restart_helper` | bool | true | |
| `helper_grace_cap` | int | 120 | 1..=1800 |
| `spf_delay_ms` | int | 0 | SPF-run pacing, delay leg: the gap from an LSDB change outside every hold window to the SPF run (FRR `timers throttle spf`, RFC 2328 Appendix B's hold timer). 0..=600000 |
| `spf_hold_ms` | int | 50 | Hold leg: the interval that doubles per consecutive deferred run, capped at `spf_max_hold_ms`. `0` disables pacing - every LSDB change recomputes inline (the library default) |
| `spf_max_hold_ms` | int | 5000 | Cap on the doubled hold interval. 0..=600000 |
| `gr_state_file` | string | - | Grace deadline file |
| `srgb_base` | int | 16000 | 16..=1048575 with `srgb_range` |
| `srgb_range` | int | 8000 | Non-zero; paired with `srgb_base` |
| `sr_receive` | bool | false | RFC 8665 reception. Startup-armed against
the full LSDB: a SIGHUP that flips it reports a restart-required
receipt |
| `srv6_receive` | bool | false | RFC 9513 section 5, v3 only. Same
startup-armed receipt as `sr_receive` |
| `srv6_o_flag` | bool | false | v3 only. Folded into the RFC 9513
origination at startup: a SIGHUP that flips it reports a
restart-required receipt |
| `extended_lsas` | bool | false | RFC 8362, v3 only |
| `srv6_max_sl` | int | - | Node MSD, v3 only. Same startup-only
receipt as `srv6_o_flag` |
| `srv6_max_end_pop` | int | - | MSD type 42. Same receipt |
| `srv6_max_h_encaps` | int | - | MSD type 44. Same receipt |
| `srv6_max_end_d` | int | - | MSD type 45. Same receipt |

The SRGB defaults (16000/8000, FRR's) are applied at `finalize` when a
`[[ospf.prefix_sid]]` or `[[ospf.mapping_server]]` exists without an
explicit block. Under `version = "v3"` the SR-MPLS keys and `adj_sid`
are rejected, and under `v2` every `srv6_*` key, `extended_lsas` and
the interface End.X SIDs are rejected.

`hello_interval` / `dead_interval` are segment-wide agreements, not
local knobs: RFC 2328 section 10.5 drops a received Hello whose intervals
differ from the receiving interface's (and the network mask on a
broadcast segment, and the E-bit / N-bit pair the area type implies),
so a mismatched peer never forms an adjacency - each dropped Hello
logs `ospf hello: dropping packet from ...` naming the offending field.
OSPFv3 enforces the same interval agreement (RFC 5340 Appendix C.3).
Match the timers on both sides of a segment.

### `[[ospf.area]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `id` | int/quad | - | Required; `0.0.0.1` or `1` |
| `type` | enum | `normal` | `stub`, `nssa` |
| `no_summary` | bool | false | Totally stubby / totally NSSA |
| `stub_metric` | int | 10 | Default route metric |

Area 0 is always normal and needs no declaration; a non-backbone area an
interface references must be declared. Each id may appear once.

### `[[ospf.interface]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | - | Required kernel interface |
| `area` | int/quad | 0 | Must be declared |
| `cost` | int | 10 | Router-LSA link cost |
| `hello_interval` | int | global | Seconds |
| `dead_interval` | int | global | Seconds |
| `rxmt_interval` | int | global | Seconds; alias `retransmit_interval`. RFC 2328 Appendix B `RxmtInterval` per-interface override - see `[ospf] rxmt_interval` above. |
| `priority` | int | 1 | DR election |
| `network_type` | enum | `p2p` | Or `broadcast` |
| `adj_sid` | int | - | RFC 8665 section 6, v2; 16..=1048575 |
| `srv6_end_x` | string | - | RFC 9513 section 9.1, v3 |
| `srv6_end_x_lan` | string | - | section 9.2, broadcast, <= /96 |
| `instance_id` | int | 0 | RFC 5340 section A.3.1, v3-only; 0..=255 |

`broadcast` runs the RFC 2328 section 9.4 DR/BDR election. `srv6_end_x` must
fall inside one of the router's `[[ospf.srv6_locator]]` prefixes, and
`srv6_end_x_lan` needs `network_type = "broadcast"` - both are checked
at `finalize`. `instance_id` sets the community tag the interface's v3
packets carry in header byte 14 (FRR `ipv6 ospf6 instance-id`, BIRD
`instance id`); the interface drops packets whose Instance ID does not
match (RFC 5340 section 4.2.2), and under `v2` the key is rejected - the same
header slot is the authentication AuType (RFC 2328 Appendix D).

### `[[ospf.prefix_sid]]`

| Key | Type | Notes |
| --- | --- | --- |
| `prefix` | string | Required IPv4 CIDR |
| `sid` | int | Required index into the SRGB |
| `node` | bool | RFC 7684 section 2.1 N-flag |
| `no_php` | bool | RFC 8665 section 5 NP flag |

### `[[ospf.mapping_server]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `prefix` | string | - | Required range base |
| `sid` | int | - | Required first SID |
| `range_size` | int | 1 | Consecutive prefixes |
| `no_php` | bool | false | NP flag for the range |

`sid + range_size` must fit the SRGB and the prefix's address space, and
the prefix must be IPv4.

### `[[ospf.srv6_locator]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `prefix` | string | - | Required IPv6 CIDR |
| `algorithm` | int | 0 | IGP algorithm |
| `metric` | int | 0 | Locator metric |
| `anycast` | bool | false | RFC 9513 section 6 AC-bit |
| `sid` | string | prefix/0 | End SID address |
| `behavior` | int | 1 | End SID sub-TLV behavior |
| `block_len` | int | - | section 10, all four or none |
| `node_len` | int | - | section 10 |
| `function_len` | int | - | section 10 |
| `argument_len` | int | - | section 10 |

The four section 10 lengths are all-or-none and must sum to at most 128. A
behavior that is not valid inside an End SID sub-TLV is a `finalize`
error. Duplicate locator prefixes are rejected.

### `[babel]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `group` | string | family default | `ff02::1:6`, `224.0.0.111` |
| `port` | int | 6696 | |
| `accept_unauthenticated` | bool | false | RFC 8967 section 5. On the manual
single-socket path the auth state is built once, at startup: a SIGHUP
edit reports that a restart is required |
| `split_unicast_multicast` | bool | true | RFC 9467 section 3.1. Same
manual-path receipt |
| `pc_window` | int | 0 | RFC 9467 section 3.2; 0 = off. Same manual-path
receipt |
| `import_filter` | string | - | `[[filter]]` name. The engine compiles
it once, at startup: a SIGHUP that changes the name or the referenced
body reports that a restart is required |
| `export_filter` | string | - | `[[filter]]` name. Same receipt |
| `import_kernel_routes` | bool | false | Babel engines only; see the note below |

A Babel engine distributes every non-Babel Loc-RIB route (RFC 8966
section 3.7 announcements). The system's connected routes are in the Loc-RIB
only when `import_kernel_routes` is set - the BIRD `protocol direct`
parity other daemon modes keep by default. Other daemon modes (BGP,
OSPF, OSPFv3) import the connected routes by default and do not read
this key. Startup-only, like `install_kernel`; a SIGHUP edit reports
that a restart is required.

### `[[babel.key]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `secret` | string | - | Required; RFC 8967 secret |
| `algorithm` | enum | `hmac-sha256` | Or `blake2s` |
| `interface` | string | all | Glob pattern |

An `interface` pattern must overlap at least one
`[[babel.interface]]` block, and declaring one with no interface blocks
at all is a `finalize` error - a typo there would silently disable
authentication on the intended interface.

### `[[babel.interface]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | - | Required; glob allowed |
| `type`, `kind` | enum | `wired` | `wireless`, `tunnel` |
| `hello_interval_ms`, `hello_interval` | int | 1000 | Milliseconds; must be > 0 |
| `update_interval_ms`, `update_interval` | int | 3 x hello | Milliseconds; must be > 0 |
| `rxcost` | int | 96 | The interface's nominal receive cost (RFC 8966 section A.2.1): the value the interface's IHUs advertise toward its peers (section 3.4.2) and the rxcost its own neighbours report while their Hello history passes the k-out-of-j selection. 96 wired, 256 wireless |
| `rtt_cost` | int | 0 / 96 | 96 on a `tunnel` interface |
| `rtt_send` | bool | per `[babel]` | Send-side RTT exchange (RFC 8966 section A.2.4) |
| `rtt_min_us`, `rtt_min` | int | 10000 | Microseconds |
| `rtt_max_us`, `rtt_max` | int | 120000 | Microseconds |
| `next_hop_ipv4`, `next_hop_v4` | string | interface | |
| `next_hop_ipv6`, `next_hop_v6` | string | link-local | |
| `extended_next_hop` | bool | false | RFC 5549 |
| `check_link` | bool | true | BIRD `check link` |
| `port` | int | `[babel] port` | Per-interface override |
| `group` | string | `[babel] group` | Per-interface override |

The first matching pattern in file order wins, mirroring BIRD's
`interface` directive. `rtt_min_us` must be below `rtt_max_us` when both
are set, and the Hello and Update intervals must be greater than zero
(RFC 8966 section A.2 schedules both by the interval; the daemon's ticker
divides by it). The daemon resolves one Babel session per matched
interface (see `docs/examples/babel_multi_nic.md` for the multi-NIC
walkthrough); the matched parameters apply per-session, not to a single
shared session.

### `[ldp]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `transport` | string | first interface | Hello transport address |
| `transport_v6` | string | first global v6 | RFC 7552 section 6.1 |
| `md5_key` | string | - | RFC 5036 section 2.9.2 / RFC 2385 session auth; 1..=80 bytes |
| `prefer_ipv6` | bool | true | RFC 7552 section 6.1.1 |
| `install_kernel` | bool | false | Linux `AF_MPLS` mirror |
| `label_min` | int | 16 | Auto-allocation range |
| `label_max` | int | 1048575 | |
| `transit_allocation` | bool | true | RFC 5036 section 3.5.7.1.1 |
| `graceful_restart` | bool | false | RFC 3478 |
| `gr_reconnect_ms` | int | 15000 | FT Reconnect Timeout |
| `gr_recovery_ms` | int | 0 | Recovery Time |
| `port` | int | 646 | UDP and TCP |
| `keepalive_time` | int | 15 | Seconds |
| `link_hold_time` | int | 15 | Seconds |
| `targeted_hold_time` | int | 45 | Seconds |
| `loop_detection` | bool | false | RFC 5036 section 2.8 |
| `loop_hop_count_limit` | int | 32 | section 2.8.1 |
| `loop_path_vector_limit` | int | 32 | section 2.8.2 |

`finalize` requires at least one discovery source - an interface or a
targeted peer - when the LDP mode runs.

### `[[ldp.interface]]`

| Key | Type | Notes |
| --- | --- | --- |
| `name` | string | Required; basic discovery |

### `[[ldp.targeted]]`

| Key | Type | Notes |
| --- | --- | --- |
| `address` | string | Required; `ADDR` or `[v6]:PORT` |

### `[[ldp.bind]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `prefix` | string | - | Required FEC; unique |
| `label` | int | 0 | 0 = auto-allocate; else 16..=1048575 |

A targeted peer's address must not be link-local (RFC 7552 section 5.2), and
`keepalive_time` and both hold times must be non-zero.

### `[damping]`

Route flap damping (RFC 2439) is off by default. The thresholds and the
factor are dimensionless figure-of-merit values, not seconds; only
`decay_interval_s` is a time. The defaults follow the FRR `bgp dampening`
scale; the decay factor is keyed on reachability (RFC 2439 section 4.2) - a
route that stays announced decays at `decay_factor_active` whether or
not it is suppressed. Suppressed routes whose figure of merit decays
below `reuse_threshold` are re-imported automatically (RFC 2439
section 4.8.7): the daemon holds the newest announcement while the prefix is
suppressed and re-runs the import pipeline at reuse.

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | bool | false | Installs the hook and the decay ticker |
| `additive_incr` | int | 1000 | Penalty per flap |
| `suppress_threshold` | int | 2000 | FoM that suppresses |
| `reuse_threshold` | int | 750 | FoM that reactivates |
| `upper_limit` | int | 12000 | FoM ceiling (reuse x 2^(max-suppress/half-life)) |
| `decay_interval_s` | int | 30 | Seconds between decays |
| `decay_factor_active` | float | 0.977160 | Per interval, reachable route (15-minute half-life) |
| `decay_factor_withdrawn` | float | 0.977160 | Per interval, withdrawn route |

### `[logging]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `level` | string | `info` | `error`, `warn`, `info`, `debug`, `trace` |
| `format` | string | `plain` | `plain` or `json` |
| `color` | string | `auto` | `auto`, `on`, `off` |
| `file` | string | - | Mirror every record to this file; `SIGHUP` replays the block and re-opens it |
| `target`, `targets` | string / array | - | Per-component override, e.g. `bgp=debug` or `["bgp=debug", "ospf=warn"]` |

The `.lr` spelling is `logging { level "info"; target "bgp=debug"; }`.
Unknown keys are a hard error.

### `[safety]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | bool | true | Global kill switch |
| `reject_as_loop` | bool | true | RFC 4271 section 9.1.2 local-AS loop check |
| `reject_invalid_next_hop` | bool | true | Next-hop sanity |
| `reject_empty_as_path_ebgp` | bool | false | Reject an empty AS_PATH from an eBGP peer |
| `reject_invalid_origin` | bool | true | ORIGIN must be 0, 1 or 2 |
| `reject_excessive_as_loop`, `max_as_path_loops` | bool, int | true, 3 | Repeated local-AS ceiling |
| `reject_oversized_as_path`, `max_as_path_length` | bool, int | true, 64 | AS_PATH length ceiling |
| `reject_martian_prefix` | bool | true | Martian prefix check |
| `reject_martian_v4`, `reject_martian_v6` | bool | true | Per-AFI martian toggle |
| `reject_oversized_local_pref`, `max_local_pref` | bool, int | false, u32::MAX | LOCAL_PREF ceiling |
| `as_loop_exception`, `as_loop_exceptions` | string / array | - | ASNs exempt from the loop check |
| `martian_exception`, `martian_exceptions` | string / array | - | Prefixes exempt from the martian check |

The `.lr` spelling is `safety { enabled true; max_as_path_loops 3; }`.
A typo'd key, AS number or CIDR is a hard error.

### `[bgp.peer_health]`

Per-peer BGP flap suppression. A softer alternative to
`[damping]`: instead of suppressing unstable prefixes, it temporarily
lowers a peer's path preference at session + AFI/SAFI granularity.
The session stays up, the prefixes stay reachable, and the blast
radius is one peer. Off by default.

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `rollout` | string | `off` | `off`, `observe`, `shadow`, `shadow-best-path`, `limited`, `full` |
| `short_window_s` | int | 5 | Short detection window |
| `mid_window_s` | int | 30 | Mid detection window |
| `long_window_s` | int | 120 | Long detection window |
| `baseline_window_s` | int | 480 | Baseline rate window (>= `long_window_s`) |
| `min_transition_interval_s` | int | 10 | Min seconds between tier transitions |
| `min_recovery_interval_s` | int | 60 | Recovery cooldown |
| `max_stale_age_s` | int | 300 | Max age before a stale prefix is swept |
| `tick_interval_s` | int | 5 | Peer-health ticker period |
| `soft_degraded` | int | 10 | Rate-limit recovery to one transition per tick at/above this many degraded sessions |
| `hard_degraded` | int | 20 | Force every healthy session to >= L1 at this many (no stale marking) |

Rollout modes gate how far the mechanism reaches:

- `off` - no accounting.
- `observe` - accounting only; counters and baselines recorded.
- `shadow` - full state machine runs; tiers computed but not stamped
  on routes. The speaker's standard `BestPath::rank` selects the best
  path; routing is unaffected.
- `shadow-best-path` - like `shadow`, plus
  a `PeerHealthShadowSelectionHook` records the divergence between the
  standard and tiered orderings. The hook always returns `None` so the
  default comparator runs unchanged - routing is unaffected. The
  divergence counter is surfaced by `lrctl show peer-health`.
- `limited` - tiers effective (capped at L1) and stale markings applied
  on escalation. The router's `reselect` uses the dynamic
  `PeerHealthLookup` to restrict candidates to the lowest non-empty
  health tier and exclude stale paths from ECMP / add-path.
- `full` - every tier L0..=L3 and stale markings apply.

**Dynamic tiering.** The router holds an `Option<Arc<dyn
PeerHealthLookup>>` (set by the daemon when `rollout` is not `off`).
During `reselect`, when the lookup is present, the router queries the
**current** per-`(peer, AFI/SAFI)` tier for each BGP candidate and
restricts the candidate set to the lowest non-empty health tier before
the standard decision process. This is a
**dynamic** lookup - the tier reflects the state machine's current
view, not a stamp frozen at import time, so a route imported while the
peer was healthy is correctly deprefed when the peer later escalates.
When no lookup is installed (peer-health off), the router falls back
to the stamp-based `BestPath::rank_tiered` for routes that carry the
private tier attribute.

Stale semantics: when a peer escalates into a degraded tier, every
prefix the peer has advertised is marked stale so ECMP excludes it.
The router's `reselect` queries `PeerHealthLookup::is_stale()` and
drops stale paths from the ECMP / add-path tail - the best path is
always kept (even if stale) so the prefix stays reachable in the
all-degraded fallback. A fresh UPDATE for a prefix re-admits it
(clears the stale marker) - the hook does **not** re-mark stale on a
fresh advertisement. Stale markers expire after `max_stale_age_s` via
a rate-limited sweep in the ticker thread.

The EWMA baseline is updated only while
the peer is at L0; it is frozen on escalation so a flap cannot inflate
its own baseline.

**SIGHUP reload.** A SIGHUP that changes `[bgp.peer_health] rollout`
flips the live mode via `PeerHealthTable::set_rollout_mode` - session
state (baselines, counters, tiers, stale sets) is preserved across the
transition. Window lengths, budgets, and other tuning parameters are
NOT changed on reload (online parameters stay
stable during comparison windows); a reload that re-tunes reports one
receipt line naming the restart required to apply it.
If peer-health was off at startup and the fresh config enables it, the
reload reports that a restart is required (the import hook and lookup
are installed once at startup).

`lrctl show peer-health` surfaces per-session state: rollout mode,
degraded count, peak tier, and one line per `(peer, AFI/SAFI)` with
tier, baseline, window counts, stale count, and escalations/recoveries.

### `[bgp.rpki]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `cache` | string | off | `host:port`; unbracketed IPv6 rejected |
| `refresh_interval` | int | 3600 | Seconds, non-zero |
| `retry_interval` | int | 600 | Seconds, non-zero |
| `expire_interval` | int | 7200 | Seconds, non-zero |

The intervals are the initial RFC 8210 section 6 timers; a v1+ cache overrides
them from every End-of-Data PDU.

### `[bgp_ls]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | bool | false | Advertise AFI 16388 / SAFI 71 and run the projection driver |
| `as_number` | int | 0 | BGP-LS speaker AS; `0` inherits `[bgp] local_as` |
| `bgp_ls_id` | int | 0 | BGP-LS speaker identity |
| `instance_id` | int | 0 | RFC 9552 section 3.2 IGP-domain identifier |
| `area`, `areas` | int / array | every area | Areas projected into BGP-LS |

The `.lr` spelling is `bgp-ls { enabled true; as_number 64512; }`.
The daemon registers the BGP-LS topology NLRIs as it learns them; see
[`lr-daemon.md`](lr-daemon.md) and `crates/lr-router/src/instance/epe.rs`.

### `[[roa]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `prefix` | string | - | Required CIDR |
| `max_length`, `max_len` | int | prefix length | Must be >= the length |
| `asn`, `origin_as` | int | - | Required; RFC 6482 section 3.2 |

A `(prefix, asn)` pair may appear once. `asn = 0` marks a blackhole ROA.

### `[[bgp.roa_source]]`

Advanced ROA loading: one loader thread per source,
merging file / URL entries with the inline `[[roa]]` tables under the
live `RoaStore`. The feature is internal to `lr-daemon` - there is no
C ABI entry point; embedders feed ROAs by writing a config block, or by
pointing a `[[bgp.roa_source]]` block at the file or URL.

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `path`, `file` | string | - | Local file path (mutually exclusive with `url`) |
| `url` | string | - | HTTP(S) URL (mutually exclusive with `path`) |
| `format` | enum | inferred | `native`, `bird`, `jq`, `awk` |
| `program` | string | - | Required for `jq` / `awk`; inline transform-program text. The program must emit BIRD-format lines on stdout |
| `program_file` | string | - | Alternative to `program`: path to a file holding the program. The daemon reads the file at every load attempt (URL fetch or file mtime change) so the operator can update the program without a daemon restart; the file's own mtime is **not** watched, so a program-file-only change does not trigger a reload - SIGHUP forces one |
| `interval` | int | 3600 | URL fetch interval (s); minimum 60; ignored for files |
| `user_agent` | string | `lr-daemon/<version>` | URL fetch UA |

Exactly one of `program` / `program_file` must be set when `format`
is `jq` or `awk`; both are ignored and must be absent for `native`
and `bird`.

Formats:

* `native` - the inline `[[roa]]` shape. `prefix` is required
  (RFC 6482 section 3.1); a `[[roa]]` block
  that omits `prefix` is rejected at parse time rather than
  defaulting to `0.0.0.0/0` (which would silently authorise the
  entire IPv4 unicast space for the configured ASN).
* `bird` - BIRD 2 `roa table` body (`roa PREFIX max N as N;` per line).
* `jq` - the daemon pipes the fetched bytes into
  `jq -r -- '<program>'` (where `<program>` is the value of
  `program`, or the contents of `program_file` read at load
  time). The program must emit BIRD-format lines
  (`roa PREFIX max N as N;`) on stdout; the daemon parses them
  with the `bird` parser. `jq` must be on the daemon's `PATH`
  (the container image ships it).
* `awk` - the daemon pipes the fetched bytes into
  `awk -- '<program>'` (where `<program>` is the value of
  `program`, or the contents of `program_file` read at load
  time). The program's stdout must be BIRD-format lines (same
  shape as `jq`). `awk` must be on the daemon's `PATH` (Debian's
  `gawk` is the baseline; `mawk` and onetrueawk work too).

BIRD format is the canonical intermediate that both `jq` and `awk`
programs are expected to emit: it is line-oriented and trivial to
produce with jq's string interpolation
(`"roa \(.prefix) max \(.maxLength) as \(.asn);"`). The `jq` and `awk`
formats let the operator own the conversion step instead of the daemon
shipping a fixed-format parser.

File sources are watched via mtime polling (1 s cadence). URL sources
are fetched periodically; a fetch failure keeps the previous snapshot
(a truncated fetch must never weaken origin validation). Failed URL
fetches are retried with an exponential backoff ladder: starting at
the one-minute minimum poll interval, doubling per consecutive
failure, and capped at the larger of the configured interval and one
hour. A numeric `Retry-After` response header is honoured as a lower
bound (capped at one day), and a successful fetch or a SIGHUP repoint
resets the ladder. SIGHUP re-points each live loader with its fresh
spec; removing a block tears its thread down; adding a new block
requires a daemon restart.

The URL fetcher caps the response body at 256 MiB, which covers a full
RPKI dump with headroom. The fetch timeout is 30 s.

The `jq` / `awk` transform subprocess runs in its own process group
with a 60 s wall-clock deadline. A hung program is killed (along
with any helper processes it spawned via `awk`'s `system()` or
`getline "cmd"`) and the previous ROA snapshot is preserved - the
same contract a fetch failure upholds. The transform's stdin /
stdout / stderr are drained concurrently so a large transform output
cannot deadlock on a full pipe buffer.

### `[[filter_function]]`

| Key | Type | Notes |
| --- | --- | --- |
| `name` | string | Required, unique |
| `param`, `params` | string / array | Argument names |
| `return_type` | string | Optional return type |
| `body` | string | Required function body |

The function is prepended to every filter body before compilation, so
any filter can call it by name (BIRD's top-level `function`). The `.lr`
spelling is `filter-function "name" { ... }`.

### `[[filter]]`

| Key | Type | Notes |
| --- | --- | --- |
| `name` | string | Required, unique, referenced by `import_filter` |
| `body` | string | Required filter DSL source |
| `description`, `desc` | string | Operator note; blocks `config to-dsl` |

### `[[prefix-list]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | - | Referenced by a route-map |
| `prefix` | string | - | CIDR |
| `ge` | int | prefix length | Minimum matching prefix length |
| `le` | int | prefix length | Exact match unless `ge` is set, in which case 32/128 |
| `permit` | bool | true | |

FRR semantics: without `ge`/`le` the entry matches the prefix length
exactly; `ge` alone widens the window to the family maximum; `le` alone
lowers it. An impossible window (`ge` or `le` below the prefix length,
`le` above 32/128, `ge > le`) is a startup error.

### `[[as-path-list]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | - | |
| `pattern` | string | - | AS-path pattern (the dialect below) |
| `permit` | bool | true | |

The pattern dialect is the FRR/Cisco access-list subset: the anchors
`^` and `$`, the separator `_` (start, the space between two ASes,
end), a literal space, and decimal AS numbers - `_65001$` matches a
route learned from 65001, `65001 65002` matches adjacent members. A
pattern carrying any other character (an FRR regex like `_6500[0-9]_`)
is a startup error naming the list and the pattern; the matcher is in
`lr_policy::as_path_filter`.

### `[[community-list]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | - | |
| `communities` | array | - | `asn:value`, decimal, or a name |
| `permit` | bool | true | |

Each entry is `asn:value`, a plain decimal `u32`, or one of the
well-known names `no-export`, `no-advertise`, `no-peer`, `llgr-stale`
and `no-llgr`.

### `[[route-map]]`

One table per entry. Entries of one map apply in ascending `entry`, ties
in file order, matching FRR `route-map NAME permit N` instances. A
missing `permit` continues to the next entry. A `permit false` entry
decides its verdict before its `set` keys run, so a denied route leaves
the map unmodified - the FRR order, and the one an Adj-RIB-In snapshot
or a BMP export depends on.

| Key | Type | Notes |
| --- | --- | --- |
| `name` | string | Referenced by a peer's `import`/`export` |
| `entry` | int | Ordering key |
| `match_prefix` | string | Prefix-list name |
| `match_as_path` | string | AS-path-list name |
| `match_community` | string | Community-list name |
| `set_local_pref` | int | |
| `set_med` | int | |
| `set_metric` | int | |
| `set_next_hop` | string | |
| `set_tag` | int | Route tag (FRR `set tag`); lands on the route's tag, read by the OSPF external-LSA origination path |
| `prepend` | string | Space-separated AS numbers |
| `add_community` | string | One or more `asn:value` |
| `permit` | bool | Verdict; absent = continue |

### `[[static.route]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `prefix` | string | - | Required; v4 or v6 |
| `next_hop`, `via`, `gateway` | string | blackhole | Or `blackhole`/`Null0` |
| `metric` | int | 0 | Within the static protocol |
| `tag` | int | - | Propagated by redistribution |

A prefix/next-hop family mismatch is a `finalize` error.

### `[[redistribute]]`

| Key | Type | Notes |
| --- | --- | --- |
| `source` | string | Required: `bgp`, `ospf`, `ospf3`, `babel`, `static`, `connected` (`direct` is the FRR alias for `connected`) |
| `target` | string | Required: `bgp`, `ospf`, `ospf3` |
| `metric` | int | Fixed override; absent = inherit |
| `tag` | int | OSPF external route tag |
| `allow` | array | CIDR allow-list; empty = all |

`static` (the operator's `[[static.route]]` table - BIRD `protocol
static`, FRR `ip route`) and `connected` (kernel interface network
prefixes the daemon enumerates via `getifaddrs` - BIRD `protocol direct`,
FRR `redistribute connected`) are installed into the Loc-RIB by the
daemon at startup (and on configuration reload for static; on interface
address changes for connected); the install path pushes them through
any matching pipe. `kernel` (the kernel RIB - routes installed by
another daemon or by `ip route add`) is a distinct concept that the
daemon has no injection surface for; an operator who needs that shape
should add `[[static.route]]` entries for the routes they would have
had the kernel feed in. The pipe's target engine must match the
configured protocol set and the OSPF version, and a `(source, target)`
pair may appear once.

### `[[aggregate]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `prefix` | string | - | Required CIDR; once per config |
| `summary_only` | bool | `false` | RFC 4271 section 9.2.2.2 c - suppress every more-specific route that falls inside the aggregate from the Adj-RIB-Out toward every BGP peer; only the aggregate is advertised. The Loc-RIB is unchanged. Mirrors FRR `aggregate-address ... summary-only`. |
| `as_set` | bool | `false` | RFC 4271 section 9.2.2.2 d - build an `AS_SET` segment in the aggregate's AS_PATH enumerating every AS that contributed a more-specific route; `ATOMIC_AGGREGATE` is omitted in this mode. The aggregate is re-originated when the contributing-AS set changes. Mirrors FRR `aggregate-address ... as-set`. |

### `[[bgp.network_route_map]]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `prefix` | string | - | Required CIDR; MUST also appear in `[bgp] networks`. The route-map is a per-network *qualifier*, not a way to originate a network the operator did not list. |
| `route_map` | string | - | Required; MUST name a `[[route-map]]` table the daemon already parsed. A typo fails closed at finalize time so it surfaces at startup instead of silently dropping the route-map at first UPDATE. |

`[[bgp.network_route_map]]` carries FRR's `network PREFIX route-map
NAME` qualifier (RFC 4271 section 9.1.2.1 - "Originate routes from the local
routing table into BGP"). The daemon applies the named route-map
**at origination**: the route-map's `set` actions rewrite the
locally originated route before it enters the Loc-RIB (and from
there every Adj-RIB-Out) - `set_local_pref` / `set_med` / `prepend` /
`add_community` / `set_next_hop` / `set_metric` / `set_tag` all take
effect - and the route-map's `deny` verdict suppresses origination
entirely. A route-map with no matching entry suppresses origination
too: FRR route-maps end in an implicit deny, so `bgp_static_update`
withdraws the route when `route_map_apply` returns `RMAP_DENYMATCH` -
which is also what a no-match evaluation returns. Only a matching
`permit` entry originates the route. The per-session export policy is
unchanged: the per-network
route-map is the origin-wide attribute hook, not a per-peer filter
(use `[[peer]] import = "..."` / `export = "..."` for per-peer policy).

A `(prefix, route_map)` pair may appear once per config; a duplicate
fails closed at finalize time. The `.lr` DSL spells these as a flat
top-level block:

```lr
bgp.network_route_map {
    prefix "203.0.113.0/24";
    route_map "set-lp";
}
```

### `[shutdown]`

| Key | Type | Default | Notes |
| --- | --- | --- | --- |
| `mode` | `"immediate"` \| `"drain"` | `"immediate"` | The `drain` mode stops accepting new routes, walks the Loc-RIB at `drain_rate_per_sec`, then exits when empty or after `drain_max_wait_secs` |
| `drain_rate_per_sec` | u32 | `50` | Must be `> 0` in drain mode |
| `drain_max_wait_secs` | u32 | `600` | Must be `> 0` in drain mode |

`[shutdown]` keys live in their own table; the dotted form
(`shutdown.mode = "drain"` at the top level) also parses. The block
is fail-closed - a typo'd value or an unsupported `mode` string
stops the daemon at config load with a clear error message. See
the [Shutdown](#shutdown) flag table for the
CLI equivalents and the operational semantics.

## Unknown keys: warnings versus errors

The parser is fail-closed on structure and, mostly, on keys. The
tolerance is narrow:

| Where | Unknown key |
| --- | --- |
| root, `[bgp]`, `[shutdown]` | `config warning: line N: unknown key '...' (ignored)` |
| `[[peer]]` | `config warning: line N: unknown peer key '...' (ignored)` |
| `[peer-template.<name>]` | Hard error |
| `[ospf]`, `[[ospf.*]]` | Hard error |
| `[babel]`, `[[babel.*]]` | Hard error |
| `[ldp]`, `[[ldp.*]]` | Hard error |
| `[damping]`, `[bgp.peer_health]`, `[bgp.rpki]`, `[kernel]`, `[logging]`, `[safety]`, `[bgp_ls]`, `[ospf.auth]` | Hard error |
| `[[roa]]`, `[[filter]]`, `[[prefix-list]]`, `[[as-path-list]]`, `[[community-list]]`, `[[route-map]]`, `[[static.route]]`, `[[redistribute]]`, `[[aggregate]]` | Hard error |
| An unknown `[[table]]` or `[section]` name | `config warning: line N: unknown table/section ... (ignored)` |

So a typo in the root or `[bgp]` schema is a warning, while a typo in a
protocol or policy table stops the daemon. Warnings are collected in
`DaemonConfig::warnings` and printed at startup, on `config check`, and
on every reload as `reload: config warning: ...`.

An unknown-key warning in the root, `[bgp]` or `[[peer]]` schema names
the closest accepted key when one is close enough to guess -
`unknown key 'bgp.maximum_paths' (ignored) - did you mean
'bgp.max_prefixes'?` - so an FRR spelling or a one-letter typo points
at the knob instead of a round trip to this reference.

The `.lr` DSL adds one more warning: a key set twice. Repeated
single-table blocks merge (`bgp { hold_time 60s; }` followed by
`bgp { hold_time 90s; }` keeps 90), and a same-block repeat overrides
just as silently, so both warn with both line numbers -
`line 2: key 'hold_time' is set again (first set on line 1) - the
later value wins` - while the merge semantics stay. Array-table
entries are separate key spaces (two peers setting the same key are
ordinary statements), and a snippet overriding its includer through
`include` stays silent: that is a parameterization idiom, not a
mistake.

## Migrating a TOML config to `.lr`

```sh
lr-daemon config to-dsl daemon.toml > daemon.lr
lr-daemon config check daemon.lr
```

`config to-dsl` is deterministic: blocks and keys come out in schema
order, `peer-template` blocks in name order, unset fields omitted. It
works on the pre-`finalize` IR, so peer templates survive as templates
instead of being flattened into peers. It is the one TOML reader
left; it writes the program to stdout only and failure diagnostics to
stderr.

It refuses rather than emitting a file that means less than its input,
and exits 1:

- Any config that produced parse warnings -

  `refusing to convert: the config produced <n> parse warning(s) that
  the DSL cannot represent faithfully (first: <warning>)`

  Since unknown keys in the root and `[bgp]` schema are warnings, a file
  relying on that tolerance cannot be converted until the keys are
  fixed or removed.

- A `[[filter]]` with a `description` -

  `refusing to convert: filter '<name>' carries a description, which the
  DSL cannot represent yet (drop it or keep that filter's TOML file)`

- A `[[filter]]` with no `body` -

  `refusing to convert: filter '<name>' has no body - the DSL has no
  spelling for a body-less filter`

- A list element with commas, quotes, backslashes or leading/trailing
  whitespace -

  `refusing to convert: list element <item> cannot round-trip through
  the config's array channel (commas, quotes, backslashes and
  leading/trailing whitespace are not representable)`

A load failure exits 1 with `config to-dsl: <path>: <error>`. Bad usage
exits 2. The contract is round-trip equality:
`parse(TOML)` -> `to-dsl` -> `parse(lr)` produces an equal `DaemonConfig`,
so a successful conversion can be verified with `config check` on the
result.
