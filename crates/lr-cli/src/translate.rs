//! `lr translate bird|frr <config>` - best-effort conversion of BIRD 2
//! and FRR BGP configurations into the native `.lr` DSL (the
//! W5.1 compatibility-layer slice).
//!
//! The converter is deliberately *line-based and shallow*: it maps the
//! shapes operators actually deploy - peers (AS, transport, auth,
//! timers), the router-id/local AS, and the common policy idioms
//! (prefix lists, route-map sequences, import/export none|all).
//! Everything it cannot map faithfully is preserved as an explicit
//! `# UNMAPPED:` comment instead of being silently dropped, and the
//! generated DSL is always loadable by `lr-daemon --config` (verified
//! by a round-trip test through the real parser).
//!
//! The mapping target is the typed [`DaemonConfig`] IR
//! ([`to_daemon_config`]), rendered through the one shared DSL
//! emitter (`config_dsl::to_dsl` - the same code
//! `lr-daemon config to-dsl` runs), so the converter's output and the
//! migration tool can never drift apart. The TOML subset is no
//! longer involved: the converter stopped rendering into the
//! deprecated dialect as its intermediate representation (issue
//! #101 - the 2.0 TOML-removal prerequisite), and the daemon's
//! compat mode feeds the rendered DSL through the regular `.lr`
//! loader (`crate::compat`).
//!
//! Mappings (BIRD 2 / FRR -> lr, in the dotted IR key spelling both
//! config frontends share):
//! - `router id` / `bgp router-id` -> `bgp.router_id`
//! - `local as` / `router bgp <as>` -> `bgp.local_as`
//! - `protocol bgp` / `neighbor ... remote-as` -> one `peer` block each
//! - `neighbor ... as` (BIRD) -> `remote` + `peer_as`
//! - `password` / `neighbor ... password` -> `md5_key`
//! - `local address` / `update-source` -> `local_address`
//! - `neighbor ... port N` / `local port N` -> `remote` ADDR:PORT /
//!   UNMAPPED note (lr has no per-peer listen port)
//! - `hold time` -> `hold_time`
//! - `bfd on|off` / `neighbor ... bfd` -> `bfd`
//! - `import|export none` -> a generated deny-all `route-map` block
//! - `import|export all` -> nothing: `ebgp_policy "accept-all"`
//!   already has exactly that meaning (see Policy semantics below)
//! - `route-map NAME permit|deny SEQ` + `match`/`set` clauses ->
//!   `route-map` blocks (prefix-list, as-path, community matches;
//!   next-hop, local-pref, MED, prepend, add-community actions)
//! - `bgp as-path access-list` -> `as-path-list` blocks,
//!   `bgp community-list standard` -> `community-list` blocks
//! - `network PREFIX` (FRR) / `route PREFIX` inside `protocol static`
//!   (BIRD) -> `networks`
//! - FRR `ip route PREFIX GATEWAY [tag N] [(1-255)]` / `ipv6 route
//!   PREFIX GATEWAY [qualifiers]` -> `static.route` rows (address
//!   gateway -> `next_hop`, `blackhole`/`Null0` -> the missing
//!   `next_hop`, `tag` -> `tag`, the administrative distance ->
//!   `metric` with a note); interface-form gateways, `reject` and the
//!   per-nexthop qualifiers carry unmapped notes
//! - `ip prefix-list ... seq ... permit|deny` -> `prefix-list` blocks
//! - BIRD `filter NAME { ... }` / `function NAME(...) { ... }` -> `filter`
//!   bodies in the lr filter DSL (fail-closed: a
//!   filter with any unfaithfully-translatable construct is not
//!   emitted and the offending constructs are reported; see
//!   `translate_bird_filter.rs` for the verified operator/attribute
//!   mapping)
//! - BIRD `import|export filter NAME` / `import where EXPR` ->
//!   `import_filter` / `export_filter` peer wiring (`where` becomes a
//!   generated `bird-<dir>-<peer>` filter)
//! - BIRD `roa table NAME { roa ...; }` -> `roa` blocks; the
//!   single-table `roa_check(t) = ROA_*` idiom -> `roa.state` string
//!   comparisons
//! - BIRD `ipv4 { ... }` / `ipv6 { ... }` channels -> `mp_families` (+
//!   `default_ipv4_unicast = false` for an ipv6-only peer)
//! - FRR `address-family ipv6 unicast` + `neighbor ... activate` ->
//!   `mp_families += ipv6-unicast`
//! - BIRD `rr client;` (RFC 4456 section 3) -> per-peer
//!   `route_reflector_client = true`. BIRD `route reflector cluster_id
//!   A.B.C.D;` (RFC 4456 section 10) -> `bgp.route_reflector_cluster_id`
//!   (router-wide, last write wins; `cluster_id 0.0.0.0` silently
//!   dropped as it is lr's default fall-through to the local BGP
//!   identifier).
//! - FRR `bgp cluster-id A.B.C.D` (RFC 4456 section 10) ->
//!   `bgp.route_reflector_cluster_id`; FRR
//!   `neighbor ... route-reflector-client` (inside `address-family`) ->
//!   per-peer `route_reflector_client = true`.
//! - FRR `aggregate-address A.B.C.D/M [summary-only] [as-set]
//!   [route-map NAME]` -> `[[aggregate]]` rows (RFC 4271 section 9.2.2.2);
//!   `summary-only` (suppress the specifics from the Adj-RIB-Out)
//!   and `as-set` (build an `AS_SET` segment in the aggregate's
//!   AS_PATH) carry through to the `summary_only` / `as_set` keys;
//!   `route-map NAME` (per-aggregate attribute hook) carries an
//!   unmapped note - lr's `[[aggregate]]` has no per-aggregate
//!   route-map surface today.
//! - FRR `redistribute <proto> [metric M] [route-map NAME]` (inside
//!   `router bgp`/`router ospf`/`router ospfv3`) -> `[[redistribute]]`
//!   rows. Sources `bgp`/`ospf`/`ospf3`/`babel`/`static`/`connected`
//!   map (the daemon's injection surface - `static`/`connected` ride
//!   `install_static`/`install_connected`, BIRD `redistribute static`
//!   / `redistribute direct` and FRR `redistribute static` /
//!   `redistribute connected` parity); `kernel`/`rip`/`isis` carry
//!   unmapped notes (the daemon has no injection surface for the
//!   kernel RIB or for protocols it does not run). `route-map NAME` is
//!   translated onto the pipe's `allow` list when the route-map is a
//!   pure prefix-list allow (every entry is `permit` with only
//!   `match ip address prefix-list NAME`, the referenced prefix-list
//!   is all-`permit` and every row carries `le 32` (v4) / `le 128`
//!   (v6) so its semantics is "any prefix inside this network"); any
//!   shape richer than that (deny entries, as-path/community matches,
//!   set clauses, `ge` qualifiers, exact-match prefix-list rows)
//!   carries an unmapped note describing what was lost. The pipe's
//!   `allow` field is the bit-level containment check executed by
//!   `RedistributionPipe::matches` (see `lr-router::redistribution`).
//!   A pipe whose source engine is not `bgp` triggers a top-level
//!   `protocol "bgp,<engine>,..."` key so the generated
//!   config is loadable as-is (the daemon's `finalize` rejects a
//!   `[[redistribute]]` whose source engine it does not run).
//! - FRR `frr defaults datacenter` switches the eBGP policy default
//!   to `ebgp_policy = "accept-all"` (the profile runs without
//!   `bgp ebgp-requires-policy`); the traditional profile - FRR's
//!   compiled-in default and the shape every config without a
//!   `frr defaults` line runs - keeps lr's own `rfc8212` default
//!   (FRR 7.4+ defaults `bgp ebgp-requires-policy` on; the gate maps
//!   1:1 onto lr's per-direction RFC 8212 check).
//! - FRR `no bgp ebgp-requires-policy` -> `ebgp_policy "accept-all"`
//!   (the explicit opt-out of the default-deny gate).
//! - FRR `bgp ebgp-requires-policy` - the explicit opt-in - is
//!   consumed silently; under the traditional profile it re-arms
//!   nothing lr does not already deny, and after `frr defaults
//!   datacenter` it restores the default-deny (last line wins,
//!   as in FRR).
//! - FRR `[no] bgp enforce-first-as` (router level) -> the lr
//!   `enforce_first_as` global key. FRR's default is on, so a
//!   `router bgp` stanza arms the check and only an explicit `no
//!   bgp enforce-first-as` turns it back off.
//! - FRR `no bgp default ipv4-unicast` -> the per-peer
//!   `default_ipv4_unicast = false` (IPv4 unicast is not
//!   auto-activated; an explicit `neighbor ... activate` inside
//!   `address-family ipv4 unicast` re-arms the per-peer default).
//! - FRR `ospf router-id A.B.C.D` inside `router ospf` ->
//!   `bgp.router_id` (the router-wide identity; the bare `router-id`
//!   spelling FRR marks DEFUN_HIDDEN lands on the same key).
//! - FRR `network PREFIX route-map NAME` -> the prefix joins
//!   `networks` AND one `[[bgp.network_route_map]]` row is emitted
//!   so the daemon applies the route-map at origination (RFC 4271
//!   section 9.1.2.1 - `set` actions rewrite the route before it enters
//!   the Loc-RIB; `deny` verdict suppresses origination). The
//!   route-map name is resolved by the daemon's finalize step
//!   (fail-closed on typos); see issue #92 (defects.txt L75).
//!
//! Policy semantics: BIRD admits every route a peer sends unless a
//! filter says otherwise (its BGP has no RFC 8212 gate), so a BIRD
//! conversion always carries `ebgp_policy "accept-all"` - the RFC
//! 8212 insecure deviation. An FRR conversion instead follows the
//! source's profile: FRR 7.4+ under the traditional profile (the
//! default) runs `bgp ebgp-requires-policy` on, which is exactly
//! lr's own `rfc8212` default-deny - a peer without an explicit
//! import/export policy exchanges nothing in FRR and the same in
//! lr, per direction - so the converter emits no override at all;
//! `frr defaults datacenter`, `no bgp ebgp-requires-policy` or an
//! `lr: ebgp-policy` directive switches the conversion to
//! `accept-all`. Explicit maps, including the generated deny-alls
//! for `import none`, apply in either mode, exactly as they do
//! under the source implementation. Dialect defaults are applied
//! so the output runs with the source implementation's semantics:
//! an FRR config keeps FRR's `bgp enforce-first-as` default (on),
//! BIRD keeps it off.
//!
//! lr-specific extensions: `lr:` comment directives ride along in both
//! dialects (`# lr: ...` in BIRD and FRR, `! lr: ...` also accepted in
//! FRR) and map onto the daemon's key schema - see `LrDirective`.
//! Inside a BIRD `protocol bgp` block a directive scopes to that
//! peer; in FRR the `# lr: neighbor ADDR ...` form scopes to a peer.
//! Directives are invisible to the reference implementations, so a
//! config carrying them still loads in real BIRD / FRR.
//!
//! Not mapped (no lr equivalent): BIRD `multihop`, FRR
//! `ebgp-multihop`, VRFs, and anything inside non-BGP
//! protocol stanzas. Non-BGP routing protocols (`protocol ospf ...`,
//! `router ospf`, ...) are reported as ignored - the converter covers
//! the BGP control plane. Lines inside a BGP stanza that have no
//! mapping are kept as `# UNMAPPED:` comments, and so is any line
//! inside an FRR `router ...` stanza; FRR top-level housekeeping
//! (`hostname`, `log ...`, `line vty`, `service ...`, `frr version`,
//! `end`, `!`) and non-OSPF interface-block lines (`description`,
//! `ip address`, ...) are consumed silently - they configure the box
//! lr does not model, not routing behaviour. FRR peers whose
//! `remote-as` never appears are dropped with a note instead of
//! emitting a peer that cannot start. FRR `neighbor X shutdown` /
//! `no neighbor X shutdown` and BIRD `disabled (yes|no|...);` map
//! onto the per-peer `shutdown` key (RFC 4486 section 3 + RFC 8203 section 2).

use std::process::ExitCode;

use crate::usage::{usage_line, Stream};

use crate::daemon_config::{
    self, AggregateSpec, BabelInterfaceSpec, DaemonConfig, FilterSpec, NetworkRouteMapSpec,
    OspfAreaSpec, OspfIfSpec, PeerSpec, RedistributeSpec, RoaSpec, StaticRouteSpec,
};
use crate::daemon_policy::{AsPathListSpec, CommunityListSpec, PrefixListSpec, RouteMapSpec};
use crate::translate_bird_filter::{self, BirdFilterSource, FilterRow, RoaRow};

/// One lr-specific `lr:` comment directive: `key` (normalised to
/// snake_case) plus its optional value (the whitespace-joined
/// remainder, quotes stripped). Resolved against the daemon's key
/// schema at IR-build time by [`directive_resolve`] and applied
/// through the shared dispatch by [`directive_apply`]; unknown keys
/// or bad values surface as visible notes instead of being applied.
#[derive(Debug, Clone)]
struct LrDirective {
    key: String,
    value: Option<String>,
}

/// One peer extracted from the source config.
#[derive(Debug, Default, Clone)]
struct PeerOut {
    name: Option<String>,
    remote: Option<String>,
    /// FRR `neighbor ... port N` - the port to CONNECT to, merged into
    /// `remote` at render time (ADDR:PORT).
    remote_port: Option<String>,
    peer_as: Option<u32>,
    local_address: Option<String>,
    md5_key: Option<String>,
    hold_time: Option<u32>,
    bfd: Option<bool>,
    default_ipv4_unicast: Option<bool>,
    /// Policy attachment: `import = "name"` (route-map).
    import: Option<String>,
    export: Option<String>,
    /// Filter DSL attachments (BIRD `import filter NAME`):
    /// `import_filter = "name"`.
    import_filter: Option<String>,
    export_filter: Option<String>,
    /// MP-BGP families beyond the daemon's implicit ipv4-unicast
    /// (BIRD channels / FRR `address-family ... activate`). Rendered as
    /// the peer's `mp_families` list when non-empty.
    families: Vec<String>,
    /// BIRD channel presence (`ipv4 { ... }` / `ipv6 { ... }`), the input
    /// to the family mapping above. Always false for FRR peers.
    channel_v4: bool,
    channel_v6: bool,
    /// lr TCP-AO keys attached via `lr: tcp-ao-key ID:SECRET`
    /// directives (the dialects have no TCP-AO syntax).
    tcp_ao_keys: Vec<String>,
    /// `lr:` directives scoped to this peer (inside the BIRD BGP
    /// stanza / FRR `neighbor ADDR` form).
    ext: Vec<LrDirective>,
    /// BIRD `rr client;` / FRR `neighbor ADDR route-reflector-client`
    /// -> `route_reflector_client = true`. Per RFC 4456 section 3 the flag
    /// marks this peer as a route-reflector client; the local
    /// speaker's route-reflector enablement (the cluster id half of
    /// the RFC 4456 section 10 contract) is the global
    /// [`ConfigOut::route_reflector_cluster_id`] (FRR `bgp cluster-id`).
    /// `None` means neither source dialect set the flag for this peer.
    route_reflector_client: Option<bool>,
    /// FRR `neighbor X shutdown` / BIRD `disabled`: administratively
    /// down the peer. `None` (the default) means neither source
    /// dialect set the flag for this peer. `Some(true)` becomes
    /// `shutdown = true` in the rendered DSL; `Some(false)`
    /// becomes `shutdown = false` (FRR `no neighbor X shutdown`,
    /// BIRD `disabled no` - explicit un-shutdown).
    shutdown: Option<bool>,
    /// FRR `neighbor X next-hop-self` / BIRD `next hop self`:
    /// `Some(true)` becomes `next_hop_self = true`. FRR's `force`
    /// form sets both this and
    /// [`next_hop_self_force`](Self::next_hop_self_force) (the daemon
    /// fails closed on force without self).
    next_hop_self: Option<bool>,
    /// FRR `neighbor X next-hop-self force`: `Some(true)` becomes
    /// `next_hop_self_force = true`.
    next_hop_self_force: Option<bool>,
    /// BIRD `next hop keep` / FRR `neighbor X attribute-unchanged
    /// next-hop`: `Some(true)` becomes `next_hop_preserve = true`.
    next_hop_preserve: Option<bool>,
    /// BIRD `protocol bgp NAME from TEMPLATE` / `template bgp NAME
    /// from PARENT` (nest/proto/config.Y: `proto_name: ... FROM
    /// CF_SYM_KNOWN`) - the template the stanza inherits its options
    /// from. Rendered as the peer's `extends` key: lr resolves the
    /// inheritance at finalize with the same most-specific-wins merge
    /// BIRD's `proto_copy_config` performs at instantiation.
    extends: Option<String>,
    /// Source lines with no lr equivalent.
    unmapped: Vec<String>,
}

/// One `[[prefix-list]]` table: (name, seq, permit, prefix, ge, le).
type PrefixListRow = (String, u32, bool, String, Option<u8>, Option<u8>);

/// A pending BIRD `import|export filter NAME` / `... where EXPR`
/// attachment, resolved after the whole file is scanned (BIRD lets
/// filters be defined after the protocol that uses them).
struct PendingFilter {
    peer: String,
    dir: &'static str,
    target: PendingTarget,
}

enum PendingTarget {
    /// `filter NAME` - a named top-level filter.
    Named(String),
    /// `where EXPR` - an inline expression.
    Where(String),
}

/// One `[[route-map]]` entry: FRR's `route-map` block plus its
/// `match`/`set` clauses (lr's schema mirrors the FRR shapes closely
/// enough to map them directly). Clauses without an lr equivalent
/// surface in `unmapped` instead of being dropped silently.
#[derive(Debug)]
struct RouteMapRow {
    name: String,
    entry: u32,
    permit: bool,
    match_prefix: Option<String>,
    match_as_path: Option<String>,
    match_community: Option<String>,
    set_local_pref: Option<u32>,
    set_med: Option<u32>,
    set_next_hop: Option<String>,
    set_tag: Option<u32>,
    prepend: Option<String>,
    add_community: Option<String>,
    unmapped: Vec<String>,
}

impl RouteMapRow {
    fn new(name: &str, entry: u32, permit: bool) -> Self {
        Self {
            name: name.to_string(),
            entry,
            permit,
            match_prefix: None,
            match_as_path: None,
            match_community: None,
            set_local_pref: None,
            set_med: None,
            set_next_hop: None,
            set_tag: None,
            prepend: None,
            add_community: None,
            unmapped: Vec::new(),
        }
    }
}

/// One `[[as-path-list]]` row: FRR `bgp as-path access-list`.
#[derive(Debug)]
struct AsPathListRow {
    name: String,
    pattern: String,
    permit: bool,
}

/// One `[[community-list]]` row: FRR `bgp community-list standard`.
#[derive(Debug)]
struct CommunityListRow {
    name: String,
    communities: Vec<String>,
    permit: bool,
}

/// The converted configuration before rendering. Visible to `compat`
/// so the native-run surface can reuse the parse/render pipeline.
#[derive(Debug, Default)]
pub(super) struct ConfigOut {
    local_as: Option<u32>,
    router_id: Option<String>,
    /// Locally originated prefixes (FRR `network`, BIRD static
    /// `route` inside a static protocol).
    networks: Vec<String>,
    /// FRR `network PREFIX route-map NAME` qualifiers (issue #92 -
    /// defects.txt L75). Each entry names one prefix in `networks`
    /// and one `route_map` already pushed to `route_maps`. The
    /// render pass emits one `[[bgp.network_route_map]]` table per
    /// entry; the daemon applies the route-map at origination (RFC
    /// 4271 section 9.1.2.1 - `set` actions rewrite the route before it
    /// enters the Loc-RIB; `deny` verdict suppresses origination).
    network_route_maps: Vec<NetworkRouteMapSpec>,
    peers: Vec<PeerOut>,
    prefix_lists: Vec<PrefixListRow>,
    as_path_lists: Vec<AsPathListRow>,
    community_lists: Vec<CommunityListRow>,
    route_maps: Vec<RouteMapRow>,
    /// BIRD filters translated into lr filter DSL bodies (D14.1).
    filters: Vec<FilterRow>,
    /// ROA entries captured from BIRD `roa table` blocks.
    roas: Vec<RoaRow>,
    /// BIRD filters that could not be translated faithfully:
    /// `(bird name, notes)` - rendered as UNMAPPED.
    failed_filters: Vec<(String, Vec<String>)>,
    /// BIRD `protocol babel` interface blocks (D14.2): the spec plus
    /// the per-interface unmapped notes.
    babel_ifaces: Vec<(BabelInterfaceSpec, Vec<String>)>,
    /// OSPF areas and interfaces captured from BIRD `protocol ospf` or
    /// FRR `router ospf` / `interface IFNAME` blocks. Each pair carries
    /// the spec plus the per-block unmapped notes - surfaced as
    /// `# UNMAPPED:` comments at render so a gap is visible instead of
    /// silent.
    ospf_areas: Vec<(OspfAreaSpec, Vec<String>)>,
    ospf_ifaces: Vec<(OspfIfSpec, Vec<String>)>,
    /// BIRD `template bgp NAME { ... }` stanzas, in definition order.
    /// A template is a peer whose keys the inheriting peer pulls in
    /// through `extends` at finalize (most specific key wins - the
    /// same merge BIRD's `proto_copy_config` performs at
    /// instantiation); rendering emits each one as a
    /// `peer-template` block. Templates of protocols other than BGP
    /// carry an ignored note instead (BIRD itself has no template
    /// inheritance for OSPF - nest/proto/config.Y's `proto_name`).
    peer_templates: Vec<(String, PeerOut)>,
    /// OSPF wire version the source config requests: `None` - the
    /// source has no OSPF stanza (or only an unmarked v2 one);
    /// `Some(false)` - BIRD `protocol ospf v2` / FRR `router ospf`;
    /// `Some(true)` - BIRD `protocol ospf v3` / FRR `router ospfv3`.
    /// The daemon runs one OSPF engine per process
    /// (`ospf_version`), so a config carrying both versions notes
    /// the conflict and keeps the first.
    ospf_v3: Option<bool>,
    /// FRR `aggregate-address A.B.C.D/M [summary-only] [as-set]
    /// [route-map NAME]` (RFC 4271 section 9.2.2.2) -> `[[aggregate]]` rows.
    /// `summary-only` and `as-set` carry through to the row's
    /// `summary_only` / `as_set` keys; `route-map NAME` carries an
    /// unmapped note - lr's `[[aggregate]]` has no per-aggregate
    /// route-map surface today.
    aggregates: Vec<AggregateSpec>,
    /// FRR `ip route` / `ipv6 route` (staticd, `staticd/static_vty.c`
    /// `ip_route_cmd` / `ipv6_route_cmd`) -> the daemon's own
    /// `[[static.route]]` rows: address gateways map onto `next_hop`,
    /// `blackhole` and the `Null0` interface onto the missing
    /// `next_hop` (the daemon's own doc names both spellings), `tag N`
    /// onto `tag`, and FRR's administrative `distance` onto lr's
    /// `metric` (the right half of `Preference`, the knob that ranks
    /// within the static protocol) with a note - FRR's distance ranks
    /// the route against *every* protocol, so a floating static's
    /// cross-protocol precedence cannot carry over unchanged. An
    /// interface-form gateway, `reject` (ICMP unreachable - lr
    /// blackholes silently) and the per-nexthop qualifiers
    /// (`vrf`/`table`/`label`/`nexthop-vrf`/`weight`/`color`/`bfd`/
    /// `segments`/`metric`) carry unmapped notes; a second gateway
    /// line for a prefix already converted keeps the first and notes
    /// the rest (FRR models the repeats as one multipath route, lr's
    /// static holds one next hop).
    static_routes: Vec<StaticRouteSpec>,
    /// FRR `redistribute <proto> [metric M] [route-map NAME]` (inside
    /// `router bgp` + `address-family ...`) -> `[[redistribute]]` rows.
    /// Sources `bgp`, `ospf`, `ospf3`, `babel`, `static`, `connected`
    /// map (the daemon's injection surface - `static`/`connected`
    /// ride `install_static`/`install_connected`); `kernel`, `rip`,
    /// `isis` carry unmapped notes instead (the daemon has no
    /// injection surface for the kernel RIB or for protocols it
    /// does not run). `route-map NAME` is
    /// resolved against the parsed `route_maps` and `prefix_lists` by
    /// `resolve_redistribute_route_maps` after the file is scanned
    /// (FRR allows forward references) and either lands on the
    /// `RedistributeSpec.allow` field (when the route-map is a pure
    /// prefix-list allow) or carries an unmapped note describing what
    /// was lost.
    redistributes: Vec<RedistributeSpec>,
    /// Engine names a translated `[[redistribute]]` needs beyond
    /// `bgp` (e.g. `["ospf"]` for `redistribute ospf` inside
    /// `router bgp`). Drives the top-level `protocol = "bgp,ospf"`
    /// emission at render so the generated config is loadable as-is.
    redistribute_engines: Vec<String>,
    /// `(redistribute index, route-map name, original line)` triples
    /// captured by `apply_frr_redistribute` for the post-pass that
    /// resolves `route-map NAME` against the already-parsed
    /// `route_maps` and `prefix_lists`. FRR allows the route-map and
    /// prefix-list definitions to appear *after* the `redistribute`
    /// line, so the resolution cannot run inline; this side-channel
    /// keeps the order so multiple `redistribute ... route-map ...`
    /// lines each get their own resolution. Drained by
    /// `resolve_redistribute_route_maps`.
    pending_redistribute_route_maps: Vec<(usize, String, String)>,
    /// Whole-peer notes rendered near the header (peers dropped
    /// because they can never start, e.g. FRR stubs without a
    /// `remote-as`).
    unmapped_global: Vec<String>,
    /// `lr:` directives at global scope (outside any BGP stanza).
    ext_global: Vec<LrDirective>,
    /// Non-BGP routing protocols seen in the source config - reported
    /// as ignored (the converter covers the BGP control plane).
    /// Read by `compat` to surface them as operator warnings.
    pub(super) ignored_protocols: Vec<String>,
    /// Dialect-specific default that differs from lr's: FRR runs with
    /// `bgp enforce-first-as` on, so an FRR config keeps that.
    enforce_first_as: Option<bool>,
    /// Whether the conversion carries lr's `ebgp_policy "accept-all"`
    /// (the RFC 8212 insecure deviation). BIRD sets this - its BGP
    /// imports every route unless a filter says otherwise. An FRR
    /// conversion starts from the traditional profile's default-deny
    /// (`rfc8212`) and flips to `true` only when the source config
    /// says so (`frr defaults datacenter` or
    /// `no bgp ebgp-requires-policy`). Read by `compat` so the
    /// dialect-defaults startup line states which policy was applied.
    pub(super) ebgp_policy_accept_all: bool,
    /// FRR `no bgp default ipv4-unicast` - FRR turns the implicit
    /// IPv4-unicast activation off for every peer without an explicit
    /// `neighbor ... activate`; the post-pass at the end of the parse
    /// applies the per-peer `default_ipv4_unicast = false` (the
    /// converter's IR cannot express the global key - the shared
    /// emitter diffs against the zero-default base).
    default_ipv4_unicast: Option<bool>,
    /// FRR `bgp cluster-id A.B.C.D` / BIRD `route reflector cluster_id
    /// A.B.C.D;` -> `[bgp] route_reflector_cluster_id`. Per RFC 4456
    /// section 10 the local speaker's cluster id; absent in the source
    /// config falls back to the local BGP identifier (the RFC's
    /// default), and the daemon-side wiring turns the global flag
    /// into `SessionConfig::route_reflector.enabled = true` on every
    /// BGP session - even without the per-peer
    /// [`PeerOut::route_reflector_client`] flag set (the local speaker
    /// is still a reflector for the configured cluster id; the
    /// per-peer flag only decides who is a client).
    route_reflector_cluster_id: Option<String>,
}

/// Entry point: `lr translate <bird|frr> <file>`.
pub(super) fn translate(args: &[String]) -> ExitCode {
    if args.len() < 2 {
        eprintln!(
            "{}",
            usage_line!("lr-daemon", "translate", "<bird|frr>", "<config-file>")
                .render_for(Stream::Stderr)
        );
        return ExitCode::from(2);
    }
    let dialect = args[0].as_str();
    let text = match std::fs::read_to_string(&args[1]) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("translate: cannot read {}: {}", args[1], e);
            return ExitCode::from(1);
        }
    };
    // BIRD resolves `include` directives before parsing, against the
    // including file's directory - a converter that skipped them
    // would print a config missing every included peer table. An
    // unreadable include is fatal, the same failure BIRD itself
    // answers with.
    let text = match dialect {
        "bird" => {
            let dir = std::path::Path::new(&args[1])
                .parent()
                .map(std::path::Path::to_path_buf)
                .unwrap_or_else(|| std::path::PathBuf::from("."));
            match expand_bird_includes_source(&text, &dir) {
                Ok(expanded) => expanded,
                Err(e) => {
                    eprintln!("translate: {}", e);
                    return ExitCode::from(1);
                }
            }
        }
        _ => text,
    };
    let out = match dialect {
        "bird" => translate_bird(&text),
        "frr" => translate_frr(&text),
        other => {
            eprintln!("translate: unknown dialect '{other}' (expected bird or frr)");
            return ExitCode::from(2);
        }
    };
    // Non-BGP protocols are reported even in the standalone converter -
    // a silent omission here would look like lost routing config.
    for proto in &out.ignored_protocols {
        eprintln!(
            "translate: note: `{proto}` ignored - the compat surface runs the BGP control plane only"
        );
    }
    match render_dsl(&out) {
        Ok(dsl) => {
            print!("{dsl}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("translate: cannot render the conversion: {e}");
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------------------
// Native-run surface (compat mode) - used by crate::compat
// ---------------------------------------------------------------------------

/// Parse a BIRD 2 config into the intermediate form. `pub(super)` so
/// `compat` can run the same parse the converter uses, then feed the
/// rendered `.lr` DSL straight into the daemon's loader.
pub(super) fn parse_bird_config(text: &str) -> ConfigOut {
    translate_bird(text)
}

/// Parse an FRR config into the intermediate form (see
/// [`parse_bird_config`]).
pub(super) fn parse_frr_config(text: &str) -> ConfigOut {
    translate_frr(text)
}

/// Render the intermediate form as the native `.lr` DSL (see
/// [`parse_bird_config`]). The output is byte-identical to what
/// `lr translate <dialect>` prints - compat mode and the converter
/// share this one renderer.
pub(super) fn render_config(out: &ConfigOut) -> Result<String, String> {
    render_dsl(out)
}

// ---------------------------------------------------------------------------
// BIRD 2 parser
// ---------------------------------------------------------------------------

/// Parse a BIRD 2 config: `router id` plus `protocol bgp <name> { ... }`
/// stanzas (one peer each). Stanza boundaries come from whole-line
/// brace counting - BIRD closes channel blocks with `};` and may put
/// the opening brace inline (`ipv4 { ... };`) or on its own line, so
/// per-keyword brace arms would leak depth; counting every `{`/`}`
/// on the (comment-stripped) line keeps any nesting shape balanced.
///
/// The caller expands the config's `include` directives first when it
/// knows where the text came from ([`expand_bird_includes_source`]);
/// one that was not expanded keeps its include lines, and the include
/// arm below notes each of them instead of dropping it silently.
fn translate_bird(text: &str) -> ConfigOut {
    // BIRD's BGP admits every route a peer sends unless an explicit
    // filter says otherwise - there is no RFC 8212 default-deny gate.
    // The conversion keeps that semantics: lr's `ebgp_policy
    // "accept-all"` mode (the RFC 8212 Appendix A insecure deviation).
    let mut out = ConfigOut {
        ebgp_policy_accept_all: true,
        ..ConfigOut::default()
    };
    let mut current: Option<PeerOut> = None;
    let mut depth_in_peer = 0usize;
    // Discriminates whether the open `current` stanza is a
    // `protocol bgp` (lands in `peers`) or a `template bgp` (lands in
    // `peer_templates`) - the body mapping is shared.
    let mut current_is_template = false;
    // `protocol static <name> { route PREFIX ...; }` - the prefixes the
    // operator seeds for origination. lr's `networks` list has the
    // same role in the converted config, so they carry over.
    let mut in_static = false;
    let mut static_depth = 0usize;
    // D14.1 captures: BIRD top-level `filter` / `function` /
    // `roa table` blocks and `define` constants. Filter attachment is
    // deferred - BIRD lets a filter be defined after the protocol
    // that uses it.
    let mut capture: Option<BirdCapture> = None;
    let mut defines: Vec<(String, String)> = Vec::new();
    let mut functions: Vec<(String, String)> = Vec::new();
    let mut filters: Vec<(String, Vec<String>)> = Vec::new();
    let mut roa_tables: Vec<Vec<RoaRow>> = Vec::new();
    let mut pending: Vec<PendingFilter> = Vec::new();
    // Counter for the generated names of unnamed `protocol bgp`
    // stanzas - BIRD's own `bgp%d` default-name template
    // (conf/cf-lex.l `cf_default_name`, with BGP's `.template =
    // "bgp%d"`): bgp1, bgp2, ..., skipping names the config already
    // defined.
    let mut unnamed_bgp_seq: u32 = 0;

    for raw in text.lines() {
        let line = strip_comments(raw);
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let opens = line.matches('{').count();
        let closes = line.matches('}').count();

        // An active capture swallows its body lines whole - they
        // belong to the filter text, not to the peer scan below.
        if let Some(cap) = capture.as_mut() {
            if cap.feed(line, opens, closes) {
                let cap = capture.take().expect("checked above");
                match cap.kind {
                    BirdCaptureKind::Filter(name) => {
                        filters.push((name, extract_block_body(&cap.text)));
                    }
                    BirdCaptureKind::Function(name) => functions.push((name, cap.text)),
                    BirdCaptureKind::RoaTable => roa_tables.push(cap.rows),
                    BirdCaptureKind::Babel(mut proto) => {
                        let proto = &mut *proto;
                        finish_babel_iface(proto);
                        // Protocol-level `next hop` statements may
                        // appear after the interface blocks - backfill
                        // every interface still lacking one.
                        for (spec, _) in &mut proto.ifaces {
                            if spec.next_hop_ipv4.is_none() {
                                spec.next_hop_ipv4 = proto.next_hop_v4.clone();
                            }
                            if spec.next_hop_ipv6.is_none() {
                                spec.next_hop_ipv6 = proto.next_hop_v6.clone();
                            }
                        }
                        // The interface parameters carry over and a
                        // daemon loading the converted config infers
                        // the protocol set from its content - the
                        // babel interfaces activate the babel engine
                        // (alongside any BGP peers, which the
                        // multi-protocol supervisor runs in the same
                        // instance). The per-interface notes follow.
                        out.unmapped_global.push(
                            "protocol babel: the interface parameters carry over; a daemon \
                             loading this config infers the protocol set from its content \
                             (babel interfaces activate the babel engine)"
                                .to_string(),
                        );
                        for note in proto.iface_notes.drain(..) {
                            out.unmapped_global.push(format!("protocol babel: {note}"));
                        }
                        out.babel_ifaces.append(&mut proto.ifaces);
                    }
                    BirdCaptureKind::Ospf(mut proto) => {
                        let proto = &mut *proto;
                        // Close any still-open interface/area so the
                        // tail of the stanza is not lost when the
                        // protocol-level `}` and the area-level `}`
                        // arrive on the same line.
                        finish_ospf_iface(proto);
                        finish_ospf_area(proto);
                        // BIRD's protocol-level `instance id N` is the
                        // default for every interface of the stanza
                        // (the per-interface suffix overrides it).
                        if let Some(default) = proto.default_instance {
                            for (spec, _) in proto.ifaces.iter_mut() {
                                if spec.instance_id.is_none() {
                                    spec.instance_id = Some(default);
                                }
                            }
                        }
                        // The area/interface blocks carry over and a
                        // daemon loading the converted config infers
                        // the protocol set from its content - the OSPF
                        // tables activate the ospf engine (alongside
                        // any BGP peers). The per-block notes follow.
                        out.unmapped_global.push(
                            "protocol ospf: the area/interface blocks carry over; a daemon \
                             loading this config infers the protocol set from its content \
                             (ospf areas/interfaces activate the ospf engine)"
                                .to_string(),
                        );
                        for note in proto.proto_notes.drain(..) {
                            out.unmapped_global.push(format!("protocol ospf: {note}"));
                        }
                        out.ospf_areas.append(&mut proto.areas);
                        out.ospf_ifaces.append(&mut proto.ifaces);
                    }
                }
            }
            continue;
        }

        // `lr:` directives live in comments that strip_comments would
        // eat - scan the raw line first, but never inside captured
        // bodies (a directive there is BIRD filter text, not lr
        // config). Inside `protocol bgp` a directive scopes to that
        // peer, outside it is global.
        if let Some(d) = extract_lr_directive(raw, "#") {
            match current.as_mut() {
                Some(peer) => attach_peer_directive(peer, d),
                None => out.ext_global.push(d),
            }
        }
        if tokens.is_empty() {
            continue;
        }
        // Capture starts (top level only - BIRD has no filters inside
        // protocol stanzas).
        if current.is_none() {
            match tokens[0] {
                "filter" if tokens.len() >= 2 && line.contains('{') => {
                    let name = tokens[1].trim_end_matches('{').to_string();
                    capture = Some(BirdCapture::new(
                        BirdCaptureKind::Filter(name),
                        line,
                        opens,
                        closes,
                    ));
                    continue;
                }
                "function" if tokens.len() >= 2 => {
                    let name = tokens[1].split('(').next().unwrap_or("").to_string();
                    capture = Some(BirdCapture::new(
                        BirdCaptureKind::Function(name),
                        line,
                        opens,
                        closes,
                    ));
                    continue;
                }
                "roa" if tokens.len() >= 3 && tokens[1] == "table" => {
                    if line.contains('{') {
                        capture = Some(BirdCapture::new(
                            BirdCaptureKind::RoaTable,
                            line,
                            opens,
                            closes,
                        ));
                    } else {
                        // `roa table t4;` - an empty table (populated
                        // via RTR in BIRD; lr's [[roa]] stays empty and
                        // the roa_check mapping still knows it exists).
                        roa_tables.push(Vec::new());
                    }
                    continue;
                }
                "define" if tokens.len() >= 4 && tokens[2] == "=" => {
                    // `define NAME = value;` - parsed from the line so
                    // quoted values keep their inner spaces.
                    if let Some((name, value)) = parse_bird_define(line) {
                        defines.push((name, value));
                    }
                    continue;
                }
                "protocol" if tokens.len() >= 3 && tokens[1] == "babel" => {
                    // D14.2: `protocol babel NAME { interface ...; }` -
                    // per-interface parameter capture (RFC 8966 section A.2).
                    capture = Some(BirdCapture::new(
                        BirdCaptureKind::Babel(Box::default()),
                        line,
                        opens,
                        closes,
                    ));
                    continue;
                }
                "protocol" if tokens.len() >= 3 && tokens[1] == "ospf" => {
                    // RFC 2328 section C / RFC 5340 section A.4 - area and
                    // interface blocks nested inside
                    // `protocol ospf NAME { ... }`. The `ospf_variant` grammar
                    // (proto/ospf/config.Y) also carries an explicit `v2`/`v3`
                    // marker - the version switches the daemon's
                    // one-per-process engine (`ospf_version`), recorded here so
                    // the rendered config runs the right wire format instead of
                    // the operator reading a note and setting the key by hand.
                    let version = tokens.get(2).map(|t| t.trim_end_matches('{'));
                    match version {
                        Some("v2") => note_ospf_version(&mut out, false, "protocol ospf v2"),
                        Some("v3") => note_ospf_version(&mut out, true, "protocol ospf v3"),
                        _ => {}
                    }
                    capture = Some(BirdCapture::new(
                        BirdCaptureKind::Ospf(Box::new(OspfProtoCapture {
                            is_v3: version == Some("v3"),
                            ..Default::default()
                        })),
                        line,
                        opens,
                        closes,
                    ));
                    continue;
                }
                _ => {}
            }
        }
        if tokens.len() >= 2 && tokens[0] == "protocol" && tokens[1] == "static" {
            in_static = true;
            static_depth = 0;
        }
        match tokens[0] {
            // `route PREFIX [blackhole|via ...];` inside a static
            // protocol - the announce intent maps to `networks`.
            "route" if in_static && tokens.len() >= 2 && tokens[1].contains('/') => {
                out.networks.push(clean(tokens[1]).to_string());
            }
            "router" if tokens.len() >= 3 && tokens[1] == "id" => {
                out.router_id = Some(clean(tokens[2]).to_string());
            }
            "protocol" if tokens.len() >= 3 && tokens[1] == "bgp" => {
                if let Some(finished) = current.take() {
                    out.peers.push(finished);
                }
                let (name, from) = parse_bird_proto_header(&tokens[2..]);
                let name = match name {
                    Some(n) => Some(n.to_string()),
                    None => {
                        // BIRD accepts an unnamed `protocol bgp { ... }`
                        // (and `protocol bgp from TEMPLATE { ... }`) and
                        // gives it a generated `bgpN` name. The name is
                        // referenceable - a filter attachment finds the
                        // protocol through it - so the conversion must
                        // generate one too: without it the deferred
                        // `import|export filter` attachments resolved no
                        // peer and dropped the filter silently, leaving
                        // the peer accept-all where BIRD filtered.
                        let taken = |candidate: &str| {
                            out.peers
                                .iter()
                                .any(|p| p.name.as_deref() == Some(candidate))
                                || out.peer_templates.iter().any(|(n, _)| n == candidate)
                                || current
                                    .as_ref()
                                    .and_then(|p| p.name.clone())
                                    .is_some_and(|n| n == candidate)
                        };
                        loop {
                            unnamed_bgp_seq += 1;
                            let candidate = format!("bgp{unnamed_bgp_seq}");
                            if !taken(&candidate) {
                                break Some(candidate);
                            }
                        }
                    }
                };
                current = Some(PeerOut {
                    name,
                    extends: from.map(str::to_string),
                    ..PeerOut::default()
                });
                current_is_template = false;
            }
            // BIRD `template bgp NAME [from PARENT] { ... }` - the
            // stanza body parses with the same per-line mapping a
            // `protocol bgp` body uses (a template holds the same
            // options); the finished PeerOut lands in the template
            // table and the inheriting peers pull it in through
            // `extends`. A template BIRD cannot name is useless (the
            // auto-generated `bgpN` names are not referenceable), so
            // it carries an ignored note; templates of other
            // protocols are noted too (lr maps no template surface
            // for them, and BIRD itself has none for OSPF).
            "template" if tokens.len() >= 3 && tokens[1] == "bgp" => {
                if let Some(finished) = current.take() {
                    out.peers.push(finished);
                }
                let (name, from) = parse_bird_proto_header(&tokens[2..]);
                match name {
                    Some(name) => {
                        current = Some(PeerOut {
                            name: Some(name.to_string()),
                            extends: from.map(str::to_string),
                            ..PeerOut::default()
                        });
                        current_is_template = true;
                    }
                    None => {
                        let from = from.map(|f| format!(" from {f}")).unwrap_or_default();
                        out.ignored_protocols.push(format!(
                            "template bgp{from} (unnamed - the generated BIRD \
                             name cannot be referenced)"
                        ));
                    }
                }
            }
            "template" if tokens.len() >= 3 => {
                // `template <other protocol>` - nothing lr maps (and
                // BIRD itself has no template inheritance for OSPF).
                out.ignored_protocols.push(format!(
                    "template {} {}",
                    tokens[1],
                    tokens.get(2).map(|n| n.trim_end_matches('{')).unwrap_or("")
                ));
            }
            // Non-BGP routing protocols are reported as ignored instead
            // of vanishing silently - the converter covers the BGP
            // control plane (Babel's interface parameters and OSPF's
            // area/interface blocks are the exceptions, handled by
            // their own captures above). `protocol device` is BIRD
            // housekeeping with no routing meaning: skipped without a
            // note.
            "protocol"
                if tokens.len() >= 3
                    && tokens[1] != "static"
                    && tokens[1] != "babel"
                    && tokens[1] != "ospf" =>
            {
                if tokens[1] != "device" {
                    out.ignored_protocols.push(format!(
                        "protocol {} {}",
                        tokens[1],
                        tokens
                            .get(2)
                            .map(|n| n.trim_end_matches(['{', ';']))
                            .unwrap_or("")
                    ));
                }
            }
            // Full `local` clause: `local [address A] [port P] [as ASN]`
            // in any order (the interop configs use `local port P as N`).
            // `port` has no per-peer lr equivalent (the daemon listens
            // on its own global listener) - noted, the AS still maps.
            "local" if current.is_some() && tokens.len() >= 3 => {
                // Walk the clause list first, apply afterwards - keeps
                // the peer borrow out of the local_as update path.
                let mut addr: Option<String> = None;
                let mut port: Option<String> = None;
                let mut asn: Option<String> = None;
                let mut i = 1;
                while i < tokens.len() {
                    match tokens[i] {
                        "as" => {
                            asn = tokens.get(i + 1).map(|v| clean(v).to_string());
                            i += 1;
                        }
                        "address" => {
                            addr = tokens.get(i + 1).map(|v| clean(v).to_string());
                            i += 1;
                        }
                        "port" => {
                            port = tokens.get(i + 1).map(|v| clean(v).to_string());
                            i += 1;
                        }
                        // `local 10.0.0.1 as N` - a bare address first.
                        addr_like if addr.is_none() => addr = Some(clean(addr_like).to_string()),
                        _ => {}
                    }
                    i += 1;
                }
                let peer = current.as_mut().unwrap();
                if let Some(a) = addr {
                    peer.local_address = Some(a);
                }
                if let Some(p) = port {
                    peer.unmapped.push(format!(
                        "local port {p} (lr listens on the daemon's global listener)"
                    ));
                }
                if let Some(a) = asn {
                    apply_bird_local_as(&mut out, peer, &a);
                }
            }
            // `neighbor ADDR [port N] as ASN` - the `as` clause may be
            // preceded by a non-default `port`; lr's `remote` accepts
            // ADDR:PORT. Dynamic-BGP ranges (`neighbor 192.168.0.0/24 ...`)
            // have no lr equivalent and are noted instead.
            "neighbor" if current.is_some() && tokens.len() >= 4 && tokens[1..].contains(&"as") => {
                let peer = current.as_mut().unwrap();
                if tokens[1].contains('/') {
                    peer.unmapped.push(line.trim().to_string());
                } else {
                    peer.remote = Some(tokens[1].to_string());
                    let mut port: Option<&str> = None;
                    for i in 2..tokens.len() {
                        match tokens[i] {
                            "port" => port = tokens.get(i + 1).copied(),
                            "as" => {
                                peer.peer_as = tokens
                                    .get(i + 1)
                                    .and_then(|v| v.trim_end_matches(';').parse().ok());
                            }
                            _ => {}
                        }
                    }
                    if let Some(p) = port {
                        peer.remote = Some(format!("{}:{}", tokens[1], p));
                    }
                }
            }
            "password" if tokens.len() >= 2 => {
                if let Some(peer) = current.as_mut() {
                    peer.md5_key = Some(unquote(clean(tokens[1])));
                }
            }
            "multihop" if current.is_some() => {
                if let Some(peer) = current.as_mut() {
                    peer.unmapped.push(line.trim().to_string());
                }
            }
            // Channel openings: `ipv4 { ... }` / `ipv6 { ... }`. A peer's
            // channel set decides its MP-BGP families (mapped after
            // the loop). Inline bodies (`ipv4 { import all; };`) split
            // on `;` and run the same statement mapping; the shapes
            // that still do not map stay visible per statement.
            "ipv4" | "ipv6" if current.is_some() => {
                let peer = current.as_mut().unwrap();
                if tokens[0] == "ipv4" {
                    peer.channel_v4 = true;
                } else {
                    peer.channel_v6 = true;
                }
                let has_content = tokens[1..]
                    .iter()
                    .any(|t| !t.trim_matches(|c| c == '{' || c == '}').is_empty());
                if has_content {
                    let start = line.find('{').map(|i| i + 1).unwrap_or(0);
                    let end = line.rfind('}').unwrap_or(line.len());
                    let peer_name = peer.name.clone().unwrap_or_else(|| "peer".to_string());
                    for stmt in line[start..end].split(';') {
                        let stmt = stmt.trim();
                        if stmt.is_empty() {
                            continue;
                        }
                        if stmt.starts_with("import") || stmt.starts_with("export") {
                            let dir: &'static str = if stmt.starts_with("import") {
                                "import"
                            } else {
                                "export"
                            };
                            let value = stmt
                                .split_whitespace()
                                .skip(1)
                                .map(clean)
                                .collect::<Vec<_>>()
                                .join(" ");
                            apply_bird_import_export(&peer_name, peer, dir, &value, &mut pending);
                        } else {
                            peer.unmapped.push(stmt.to_string());
                        }
                    }
                }
            }
            "hold" if tokens.len() >= 3 && tokens[1] == "time" => {
                if let Some(peer) = current.as_mut() {
                    peer.hold_time = tokens[2].trim_end_matches(';').parse().ok();
                }
            }
            "bfd" if current.is_some() => {
                // BIRD's tokenizer leaves the trailing `;` on the last
                // token (`bfd off;` tokenizes as `off;`) - trim it
                // before comparing, the same way `hold time` above
                // does, or the comparison never matches.
                if let Some(peer) = current.as_mut() {
                    peer.bfd = Some(
                        tokens
                            .get(1)
                            .map(|t| t.trim_end_matches(';') != "off")
                            .unwrap_or(true),
                    );
                }
            }
            "import" | "export" if current.is_some() => {
                let dir: &'static str = if tokens[0] == "import" {
                    "import"
                } else {
                    "export"
                };
                // Keep the whole filter expression visible in notes
                // (`export filter export_to_lr`, `import where ...`).
                let value = tokens[1..]
                    .iter()
                    .map(|t| clean(t))
                    .collect::<Vec<_>>()
                    .join(" ");
                let peer_name = current
                    .as_ref()
                    .expect("arm guard")
                    .name
                    .clone()
                    .unwrap_or_else(|| "peer".to_string());
                apply_bird_import_export(
                    &peer_name,
                    current.as_mut().unwrap(),
                    dir,
                    &value,
                    &mut pending,
                );
            }
            // BIRD `next hop self;` / `next hop self off;` /
            // `next hop keep;` / `next hop preserve;` (BIRD's later
            // spelling of keep): the NEXT_HOP egress policy. One BIRD
            // BGP protocol block is one lr peer, so the directive
            // scopes to the peer under construction. The `self off`
            // form is the explicit un-set; `keep`/`preserve` are the
            // preserve policy.
            "next" if current.is_some() && tokens.len() >= 3 && tokens[1] == "hop" => {
                let value = tokens[2].trim_end_matches(';');
                let off = tokens.len() >= 4 && tokens[3].trim_end_matches(';') == "off";
                if let Some(peer) = current.as_mut() {
                    match (value, off) {
                        ("self", false) => peer.next_hop_self = Some(true),
                        ("self", true) => peer.next_hop_self = Some(false),
                        ("keep" | "preserve", false) => peer.next_hop_preserve = Some(true),
                        ("keep" | "preserve", true) => peer.next_hop_preserve = Some(false),
                        _ => {
                            peer.unmapped
                                .push(format!("next hop {}", tokens[2..].join(" ")));
                        }
                    }
                }
            }
            // BIRD `rr client;` (RFC 4456 section 3): mark the peer as an
            // RR client. The cluster id half of the route-reflector
            // contract is router-wide - BIRD lets the operator set
            // it per-peer with `route reflector cluster_id X.X.X.X;`,
            // but lr keys it off `[bgp] route_reflector_cluster_id`,
            // so the per-peer form lands as an UNMAPPED note (the
            // router-wide `cluster_id` directive below already maps
            // to the global key). Without `rr client` the peer is a
            // non-client; the local speaker's reflector enablement
            // comes from the global `route_reflector_cluster_id`
            // (FRR `bgp cluster-id`) and the daemon's
            // `build_session_config` wires the per-peer flag through
            // `SessionConfig::with_route_reflector_client`.
            "rr" if tokens.len() >= 2 && tokens[1].trim_end_matches(';') == "client" => {
                if let Some(peer) = current.as_mut() {
                    peer.route_reflector_client = Some(true);
                }
            }
            // BIRD `disabled;` / `disabled yes;` / `disabled no;` /
            // `disabled "reason";` (BIRD User's Guide section 3.1: the
            // protocol-level disable/enable knob - a BIRD BGP
            // protocol block represents one peer, so the directive
            // is per-peer in lr's shape). The bare form is `yes`; the
            // `disabled "reason"` form (RFC 8203 shutdown
            // communication) is accepted but the message is not
            // modelled. Maps to `peer.shutdown = Some(true|false)` -
            // the daemon's connector stays passive and the listener
            // refuses inbound SYNs when true. The `disabled no;`
            // form is the explicit un-shutdown (lr's default).
            //
            // Two arm spellings because BIRD's tokenizer leaves the
            // trailing `;` on the last token: `disabled;` (one token,
            // `disabled;`) and `disabled yes;` / `disabled no;` /
            // `disabled "reason";` (first token `disabled`, no `;`).
            "disabled" | "disabled;" if current.is_some() => {
                if let Some(peer) = current.as_mut() {
                    // BIRD's default for `disabled` (no value) is `yes`;
                    // `disabled yes;` is the explicit form; `disabled
                    // no;` is the explicit un-shutdown. Anything else
                    // (a quoted reason string) is treated as `yes` -
                    // BIRD's own grammar accepts a free-form string
                    // here and treats it as truthy.
                    let value = tokens.get(1).map(|t| t.trim_end_matches(';'));
                    let yes = match value {
                        // The bare `disabled;` form: tokens is
                        // `["disabled;"]`, so `tokens.get(1)` is None.
                        None => true,
                        Some("no") => false,
                        Some("yes") | Some(_) => true,
                    };
                    peer.shutdown = Some(yes);
                }
            }
            // BIRD `route reflector cluster_id A.B.C.D;` (RFC 4456 section 10):
            // the local speaker's cluster id. BIRD lets this directive
            // appear inside a `protocol bgp` stanza, but lr keys it off
            // `[bgp] route_reflector_cluster_id` (router-wide). When the
            // source has multiple RR-client peers each carrying its own
            // `cluster_id` line, the last one wins - the operator
            // almost always pins one cluster id per reflector, and a
            // mismatched pair would silently reflect with two ids, so
            // the resulting UNMAPPED note from the second peer's value
            // keeps the conflict visible. `cluster_id 0.0.0.0` is BIRD's
            // spelling for "use the local router id", which is lr's
            // default too - silently ignored to keep the generated
            // config clean.
            "route"
                if current.is_some()
                    && tokens.len() >= 4
                    && tokens[1] == "reflector"
                    && tokens[2] == "cluster_id" =>
            {
                let value = tokens[3].trim_end_matches(';');
                if value != "0.0.0.0" {
                    out.route_reflector_cluster_id = Some(value.to_string());
                }
            }
            // An unexpanded `include "...";` - the caller had no
            // filesystem anchor to resolve it against (inline text).
            // BIRD splices the referenced files at this line; the
            // referenced content is absent from this conversion, and
            // the note says so instead of the line vanishing silently
            // (a `peers/*.conf` include silently missing is how a
            // daemon starts without half its peers).
            "include" if current.is_some() || tokens.len() >= 2 => {
                let arg = tokens.get(1).map(|t| t.trim_end_matches(';')).unwrap_or("");
                let note = format!(
                    "include {arg} - not expanded (no source path to resolve \
                     it against); the referenced content is absent from \
                     this conversion"
                );
                match current.as_mut() {
                    Some(peer) => peer.unmapped.push(note),
                    None => out.unmapped_global.push(note),
                }
            }
            // Anything else inside the BGP stanza has no lr mapping -
            // keep it visible instead of dropping it silently. Lines
            // outside `protocol bgp { ... }` (top-level filters, device
            // protocols) are out of scope by design, and bare block
            // punctuation is counted below, not noted.
            _ if current.is_some() && !is_brace_noise(line.trim()) => {
                let peer = current.as_mut().unwrap();
                peer.unmapped.push(line.trim().to_string());
            }
            _ => {}
        }
        // Stanza boundary: the whole-line brace count decides when
        // the opened `protocol bgp { ... }` (or `template bgp { ... }`)
        // block closes again. Pushing only on a line that closed a
        // brace keeps a brace-less `protocol bgp <name>` opener from
        // ending the stanza early.
        if current.is_some() {
            depth_in_peer += opens;
            if closes > 0 {
                depth_in_peer = depth_in_peer.saturating_sub(closes);
                if depth_in_peer == 0 {
                    if let Some(finished) = current.take() {
                        finish_bird_stanza(&mut out, finished, current_is_template);
                    }
                    current_is_template = false;
                }
            }
        }
        // The static protocol's block lifetime, same counting scheme.
        if in_static {
            static_depth += opens;
            if closes > 0 {
                static_depth = static_depth.saturating_sub(closes);
                if static_depth == 0 {
                    in_static = false;
                }
            }
        }
    }
    if let Some(finished) = current.take() {
        finish_bird_stanza(&mut out, finished, current_is_template);
    }
    // Drop peers that can never start: the daemon refuses a `[[peer]]`
    // without a usable remote/AS, so emitting one would break the
    // "generated DSL is always loadable" guarantee. Degenerate input
    // (e.g. a whole stanza on one line) surfaces here as a note.
    let mut dropped: Vec<String> = Vec::new();
    out.peers.retain(|p| match (&p.remote, p.peer_as) {
        (Some(_), Some(_)) => true,
        _ => {
            dropped.push(format!(
                "protocol bgp {}: incomplete stanza, peer dropped",
                p.name.as_deref().unwrap_or("<unnamed>")
            ));
            false
        }
    });
    out.unmapped_global.extend(dropped);
    // Channels -> MP-BGP families. The daemon implicitly activates
    // ipv4-unicast (FRR parity) unless the peer opts out, so:
    // - ipv4-only channel: the default already matches - nothing to do;
    // - ipv4 + ipv6: keep the implicit v4 and list both families;
    // - ipv6 only: opt out of the implicit v4 activation and list v6
    //   (BIRD would never exchange IPv4 NLRI with this peer).
    //
    // Templates take the same pass - a template carrying a channel
    // definition is the default its inheriting peers start from (BIRD
    // inherits channel definitions, and an inheriting peer's own
    // channel lines re-map on top through `extends`).
    for peer in out
        .peers
        .iter_mut()
        .chain(out.peer_templates.iter_mut().map(|(_, p)| p))
    {
        match (peer.channel_v4, peer.channel_v6) {
            (true, true) => {
                peer.families = vec!["ipv4-unicast".into(), "ipv6-unicast".into()];
            }
            (false, true) => {
                peer.default_ipv4_unicast = Some(false);
                peer.families = vec!["ipv6-unicast".into()];
            }
            _ => {}
        }
    }
    // `from TEMPLATE` resolution: lr's `extends` may only name a
    // `peer-template`, so a from-reference that is not a captured
    // template (a name BIRD resolved against a non-template protocol,
    // or a template of an untranslated protocol) drops its extends
    // with an unmapped note - the generated DSL must stay loadable
    // (finalize fails closed on unknown template names).
    let template_names: Vec<String> = out
        .peer_templates
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    for peer in out
        .peers
        .iter_mut()
        .chain(out.peer_templates.iter_mut().map(|(_, p)| p))
    {
        if let Some(target) = peer.extends.clone() {
            if !template_names.iter().any(|n| n == &target) {
                peer.unmapped
                    .push(format!("from {target} (not a mapped template)"));
                peer.extends = None;
            }
        }
    }
    // D14.1: translate the captured filter set, then resolve the
    // deferred `import|export filter NAME` / `where EXPR` attachments.
    let src = BirdFilterSource {
        defines,
        functions,
        filters,
        roa_tables,
    };
    let (translated, roa_rows) = translate_bird_filter::translate(&src);
    out.filters = translated.ok;
    out.failed_filters = translated.failed;
    out.roas = roa_rows;
    for p in pending {
        let peer = match out
            .peers
            .iter_mut()
            .find(|peer| peer.name.as_deref() == Some(&p.peer))
        {
            Some(peer) => peer,
            None => continue,
        };
        let filter_slot = if p.dir == "import" {
            &mut peer.import_filter
        } else {
            &mut peer.export_filter
        };
        match &p.target {
            PendingTarget::Named(name) => {
                if out.filters.iter().any(|f| &f.name == name) {
                    *filter_slot = Some(name.clone());
                } else {
                    let notes = out
                        .failed_filters
                        .iter()
                        .filter(|(n, _)| n == name)
                        .flat_map(|(_, notes)| notes.iter())
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("; ");
                    let reason = if notes.is_empty() {
                        "filter is not defined in the source config".to_string()
                    } else {
                        notes
                    };
                    peer.unmapped.push(format!(
                        "{} filter {name}: filter NOT attached - {reason}",
                        p.dir
                    ));
                }
            }
            PendingTarget::Where(expr) => {
                match translate_bird_filter::translate_where(expr, &src) {
                    Ok(body) => {
                        let name = format!("bird-{}-{}", p.dir, p.peer);
                        let name = unique_filter_name(&out.filters, &name);
                        out.filters.push(FilterRow {
                            name: name.clone(),
                            body,
                        });
                        *filter_slot = Some(name);
                    }
                    Err(notes) => {
                        peer.unmapped.push(format!(
                            "{} where {expr}: filter NOT attached - {}",
                            p.dir,
                            notes.join("; ")
                        ));
                    }
                }
            }
        }
    }
    out
}

/// Ensure generated `where` filter names stay unique across peers.
fn unique_filter_name(existing: &[FilterRow], base: &str) -> String {
    let mut candidate = base.to_string();
    let mut n = 1;
    while existing.iter().any(|f| f.name == candidate) {
        n += 1;
        candidate = format!("{base}-{n}");
    }
    candidate
}

/// One top-level BIRD block capture (`filter`, `function`,
/// `roa table`): brace-counted text accumulation.
struct BirdCapture {
    kind: BirdCaptureKind,
    text: String,
    depth: isize,
    seen_brace: bool,
    rows: Vec<RoaRow>,
}

enum BirdCaptureKind {
    Filter(String),
    Function(String),
    RoaTable,
    /// `protocol babel NAME` - interface-block parsing state plus
    /// protocol-level next hops. Boxed: by far the largest variant.
    Babel(Box<BabelProtoCapture>),
    /// `protocol ospf NAME` - area-block and interface-block parsing state (RFC
    /// 2328 section C / RFC 5340 section A.4). Boxed so adding the variant does
    /// not grow the common small arms.
    Ospf(Box<OspfProtoCapture>),
}

/// State accumulated while scanning a `protocol babel` stanza.
#[derive(Default)]
struct BabelProtoCapture {
    /// Name of the `interface "..." { ... }` block being captured
    /// (`None` while at protocol level).
    iface: Option<BabelInterfaceSpec>,
    iface_notes: Vec<String>,
    /// Protocol-level `next hop ipv4|ipv6` defaults applied to every
    /// interface at close time.
    next_hop_v4: Option<String>,
    next_hop_v6: Option<String>,
    /// Per-interface rows finished so far.
    ifaces: Vec<(BabelInterfaceSpec, Vec<String>)>,
}

/// State accumulated while scanning a BIRD `protocol ospf NAME { ... }` stanza
/// (RFC 2328 section C for v2; the v3 shape from RFC 5340 section A.4 carries
/// the same area/interface nesting). The BIRD dialect nests interfaces inside
/// `area N { ... }` blocks, so the capture tracks three layers: protocol-level
/// statements, the currently-open area block, and the currently-open interface
/// block inside it. Closing braces close the innermost open layer; the protocol
/// block itself closes when the outer brace count returns to zero (handled by
/// the caller).
#[derive(Default)]
struct OspfProtoCapture {
    /// Finished areas with their per-area unmapped notes.
    areas: Vec<(OspfAreaSpec, Vec<String>)>,
    /// Finished interfaces with their per-interface unmapped notes.
    ifaces: Vec<(OspfIfSpec, Vec<String>)>,
    /// Currently-open area (id set on the `area N {` line).
    area: Option<OspfAreaSpec>,
    area_notes: Vec<String>,
    /// Currently-open interface (name set on `interface "..." {` line).
    /// The `area` field on the spec is filled from `area.id` when the
    /// interface is finished, so a `None` area still produces interfaces
    /// -- they fall back to the daemon's `ospf_area` default at finalize.
    iface: Option<OspfIfSpec>,
    iface_notes: Vec<String>,
    /// Protocol-level unmapped notes (carried to render).
    proto_notes: Vec<String>,
    /// The stanza header's `v3` marker (`protocol ospf v3 ... {`). The
    /// BIRD `instance` keys mean the RFC 5340 section A.3.1 Instance ID only
    /// on the v3 plane; on v2 they are the RFC 6549 multi-instance
    /// reading, which is out of scope and noted instead.
    is_v3: bool,
    /// The protocol-level `instance id N` (BIRD: "the default instance
    /// ID for all interfaces", overridable per interface) - applied to
    /// every finished interface without its own instance at render.
    default_instance: Option<u8>,
}

impl BirdCapture {
    /// Start a capture from the header line (its braces count too -
    /// a single-line stanza closes immediately).
    fn new(kind: BirdCaptureKind, header: &str, opens: usize, closes: usize) -> Self {
        let mut cap = Self {
            kind,
            text: String::new(),
            depth: 0,
            seen_brace: false,
            rows: Vec::new(),
        };
        cap.absorb(header, opens, closes);
        cap
    }

    fn absorb(&mut self, line: &str, opens: usize, closes: usize) {
        self.text.push_str(line);
        self.text.push('\n');
        self.depth += opens as isize - closes as isize;
        if self.text.contains('{') {
            self.seen_brace = true;
        }
        match &mut self.kind {
            BirdCaptureKind::RoaTable => {
                if let Some(row) = parse_roa_line(line) {
                    self.rows.push(row);
                }
            }
            BirdCaptureKind::Babel(proto) => absorb_babel_line(proto, line),
            BirdCaptureKind::Ospf(proto) => absorb_ospf_line(proto, line),
            _ => {}
        }
    }

    /// Absorb one body line; true when the block just closed.
    fn feed(&mut self, line: &str, opens: usize, closes: usize) -> bool {
        self.absorb(line, opens, closes);
        self.seen_brace && self.depth <= 0
    }
}

/// One line inside a `protocol babel` stanza: interface-block
/// bookkeeping plus the parameter statements that map onto
/// [`BabelInterfaceSpec`] (D14.2, RFC 8966 section A.2).
fn absorb_babel_line(proto: &mut BabelProtoCapture, line: &str) {
    let trimmed = line.trim();
    let mut tokens = trimmed.split_whitespace();
    let t0 = tokens.next().unwrap_or("");
    // Interface block lifecycle: `interface "eth0" {` opens a block
    // (closed by the matching `};` line), a bare `interface "wg*";`
    // is complete immediately, and the stanza-level `}` that closes
    // the protocol itself arrives at depth 0 (handled by the caller).
    if t0 == "interface" && !trimmed.starts_with('}') {
        // Close any open interface block first.
        finish_babel_iface(proto);
        let raw_name = trimmed.split('"').nth(1).unwrap_or_default().to_string();
        let spec = BabelInterfaceSpec {
            name: Some(raw_name),
            ..BabelInterfaceSpec::default()
        };
        if trimmed.ends_with(';') {
            // Bare form: no parameter block, complete as-is.
            let mut spec = spec;
            if spec.next_hop_ipv4.is_none() {
                spec.next_hop_ipv4 = proto.next_hop_v4.clone();
            }
            if spec.next_hop_ipv6.is_none() {
                spec.next_hop_ipv6 = proto.next_hop_v6.clone();
            }
            proto.ifaces.push((spec, Vec::new()));
            return;
        }
        proto.iface = Some(spec);
        proto.iface_notes = Vec::new();
        return;
    }
    // A pure close line ends the open interface block.
    if proto.iface.is_some() && is_brace_noise(trimmed) {
        finish_babel_iface(proto);
        return;
    }
    if proto.iface.is_none() {
        // Protocol-level statements.
        match t0 {
            "next" if trimmed.contains("hop ipv4 ") => {
                proto.next_hop_v4 = Some(
                    trimmed
                        .split("hop ipv4 ")
                        .nth(1)
                        .unwrap_or("")
                        .trim_end_matches(';')
                        .trim()
                        .to_string(),
                );
            }
            "next" if trimmed.contains("hop ipv6 ") => {
                proto.next_hop_v6 = Some(
                    trimmed
                        .split("hop ipv6 ")
                        .nth(1)
                        .unwrap_or("")
                        .trim_end_matches(';')
                        .trim()
                        .to_string(),
                );
            }
            // Protocol-level keys/other statements: keep visible.
            t if !t.is_empty() && !is_brace_noise(trimmed) => {
                proto.iface_notes.push(format!(
                    "protocol-level babel statement `{t}` - lr carries it per babel interface block"
                ));
            }
            _ => {}
        }
        return;
    }
    // Inside an interface block: map the parameter statements.
    let Some(spec) = proto.iface.as_mut() else {
        return;
    };
    let mut words = trimmed.split_whitespace();
    let t0 = words.next().unwrap_or("");
    match t0 {
        "type" => {
            let kind = words.next().unwrap_or("").trim_end_matches(';');
            spec.kind = Some(kind.to_string());
        }
        "rxcost" => {
            spec.rxcost = words
                .next()
                .and_then(|v| v.trim_end_matches(';').parse().ok());
        }
        "rtt" => match words.next() {
            Some("cost") => {
                spec.rtt_cost = words
                    .next()
                    .and_then(|v| v.trim_end_matches(';').parse().ok());
            }
            // `rtt min 10 ms;` / `rtt max 120 ms;` - value and unit
            // are separate words (bare numbers are seconds in BIRD).
            Some("min") => {
                let v = words.next().unwrap_or("");
                let unit = words.next().unwrap_or("s");
                spec.rtt_min_us = parse_time_ms(&format!("{v} {}", unit.trim_end_matches(';')))
                    .map(|ms| ms * 1000);
            }
            Some("max") => {
                let v = words.next().unwrap_or("");
                let unit = words.next().unwrap_or("s");
                spec.rtt_max_us = parse_time_ms(&format!("{v} {}", unit.trim_end_matches(';')))
                    .map(|ms| ms * 1000);
            }
            _ => {}
        },
        "hello" if trimmed.contains("interval") => {
            // `hello interval 4 s;` / `hello interval 4000 ms;`
            let after = trimmed.split("interval").nth(1).unwrap_or("");
            let mut it = after.split_whitespace();
            let value = it.next().unwrap_or("");
            let unit = it.next().unwrap_or("s");
            spec.hello_interval_ms =
                parse_time_ms(&format!("{value} {}", unit.trim_end_matches(';')));
        }
        "update" if trimmed.contains("interval") => {
            let after = trimmed.split("interval").nth(1).unwrap_or("");
            let mut it = after.split_whitespace();
            let value = it.next().unwrap_or("");
            let unit = it.next().unwrap_or("s");
            spec.update_interval_ms =
                parse_time_ms(&format!("{value} {}", unit.trim_end_matches(';')));
        }
        "check" if trimmed.contains("link") => {
            spec.check_link = Some(trimmed.contains("yes"));
        }
        "extended" if trimmed.contains("next hop") => {
            spec.extended_next_hop = Some(trimmed.contains("yes"));
        }
        "port" => {
            spec.port = words
                .next()
                .and_then(|v| v.trim_end_matches(';').parse().ok());
        }
        t if !t.is_empty() && !is_brace_noise(trimmed) => {
            proto.iface_notes.push(format!(
                "babel interface parameter `{t}` - no lr equivalent"
            ));
        }
        _ => {}
    }
}

/// Close the open interface block (if any), applying the protocol
/// level next-hop defaults.
fn finish_babel_iface(proto: &mut BabelProtoCapture) {
    if let Some(mut spec) = proto.iface.take() {
        let notes = std::mem::take(&mut proto.iface_notes);
        if spec.next_hop_ipv4.is_none() {
            spec.next_hop_ipv4 = proto.next_hop_v4.clone();
        }
        if spec.next_hop_ipv6.is_none() {
            spec.next_hop_ipv6 = proto.next_hop_v6.clone();
        }
        proto.ifaces.push((spec, notes));
    }
}

/// One line inside a `protocol ospf NAME { ... }` stanza: track the
/// three-layer nesting (protocol / area / interface) and map the
/// parameters onto [`OspfAreaSpec`] / [`OspfIfSpec`]. Brace noise
/// (`{`, `}`, `};`) closes the innermost open layer - a single `}`
/// inside an interface block closes the interface (and stays in the
/// area), a `}` inside an area but outside an interface closes the
/// area. The protocol-level `}` closes the whole stanza and is
/// detected by the caller's depth check.
///
/// RFC 2328 section C spells out the v2 parameters; RFC 5340 section A.4
/// carries the v3 counterparts. BIRD 2 unifies the two under `protocol ospf`
/// with a `v2`/`v3` selector on the channel - lr's daemon runs one version per
/// process (the `ospf_version` config key), so the converter does not switch
/// the protocol key automatically and emits a note telling the operator to pick
/// `protocol = "ospf"`.
fn absorb_ospf_line(proto: &mut OspfProtoCapture, line: &str) {
    let trimmed = line.trim();
    // A pure close line ends the innermost open block.
    if is_brace_noise(trimmed) {
        if proto.iface.is_some() {
            finish_ospf_iface(proto);
        } else if proto.area.is_some() {
            finish_ospf_area(proto);
        }
        return;
    }
    let mut tokens = trimmed.split_whitespace();
    let t0 = tokens.next().unwrap_or("");
    // `area N {` opens an area block. `N` is a dotted quad (`0.0.0.0`)
    // or a plain integer (`0`). Closing any open interface/area first
    // keeps the layering single-branch.
    if t0 == "area" {
        finish_ospf_iface(proto);
        finish_ospf_area(proto);
        let id_text = trimmed
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .trim_end_matches('{');
        let id = parse_area_id_text(id_text);
        proto.area = Some(OspfAreaSpec {
            id,
            ..OspfAreaSpec::default()
        });
        proto.area_notes = Vec::new();
        return;
    }
    // `interface "eth0" [instance N] {` opens an interface block
    // inside the current area (or at protocol level if no area is
    // open - BIRD tolerates that and lr's daemon falls back to the
    // configured default area). The optional `instance N` suffix is
    // BIRD's per-interface RFC 5340 section A.3.1 Instance ID override (the
    // protocol-level `instance id N` default the suffix overrides).
    if t0 == "interface" {
        finish_ospf_iface(proto);
        let raw_name = trimmed.split('"').nth(1).unwrap_or_default().to_string();
        let mut instance = None;
        let mut open_notes: Vec<String> = Vec::new();
        let suffix = trimmed.split('"').nth(2).unwrap_or("");
        let mut suffix_tokens = suffix.split_whitespace();
        if let (Some("instance"), Some(num)) = (suffix_tokens.next(), suffix_tokens.next()) {
            match num.trim_end_matches('{').parse::<u8>() {
                Ok(id) => instance = Some(id),
                Err(_) => open_notes.push(format!(
                    "interface {raw_name} instance {num} - not a value in 0..=255; instance_id not set"
                )),
            }
        }
        if instance.is_some() && !proto.is_v3 {
            open_notes.push(
                "interface instance N - RFC 6549 OSPFv2 multi-instance is out of scope".to_string(),
            );
            instance = None;
        }
        proto.iface = Some(OspfIfSpec {
            name: Some(raw_name),
            instance_id: instance,
            ..OspfIfSpec::default()
        });
        proto.iface_notes = open_notes;
        return;
    }
    // Inside an interface block: map the parameter statements.
    if proto.iface.is_some() {
        absorb_ospf_iface_line(proto, trimmed, t0);
        return;
    }
    // Inside an area block (but not an interface): map area-level
    // statements.
    if proto.area.is_some() {
        absorb_ospf_area_line(proto, trimmed, t0, tokens);
        return;
    }
    // Protocol-level statements: BIRD 2 OSPF has `rfc1583 yes;`,
    // `stub router yes;`, `ecmp yes;`, `tick N;`, `instance id N;`,
    // `area ...` (handled above) and a few others. `instance id N` maps
    // onto every interface of the stanza on the v3 plane (the
    // per-interface suffix overrides it); the rest have no per-instance
    // lr equivalent - noted instead of silently dropped. The stanza
    // header itself (`protocol ospf [v3] [NAME] {`) reaches this
    // function too (the capture absorbs its opening line); it is not
    // a statement, so it is skipped without a note.
    if t0 == "instance" && trimmed.split_whitespace().nth(1) == Some("id") {
        let num = trimmed.split_whitespace().nth(2).unwrap_or("");
        if !proto.is_v3 {
            proto
                .proto_notes
                .push("instance id N - RFC 6549 OSPFv2 multi-instance is out of scope".to_string());
        } else {
            match num.trim_end_matches(';').parse::<u8>() {
                Ok(id) => proto.default_instance = Some(id),
                Err(_) => proto.proto_notes.push(format!(
                    "instance id {num} - not a value in 0..=255; instance_id not set"
                )),
            }
        }
        return;
    }
    if !t0.is_empty() && t0 != "protocol" {
        proto.proto_notes.push(format!(
            "protocol-level ospf statement `{t0}` - no lr equivalent"
        ));
    }
}

/// One line inside an `area N { ... }` block (BIRD 2 OSPF): `stub yes`,
/// `nssa yes`, `summary no`, `default cost N`, `default nssa yes`,
/// `interface "..." { ... }` (handled by the caller), `ranges { ... }`,
/// `hosts { ... }`. The first four map onto [`OspfAreaSpec`]; the rest
/// are noted.
fn absorb_ospf_area_line(
    proto: &mut OspfProtoCapture,
    trimmed: &str,
    t0: &str,
    mut tokens: std::str::SplitWhitespace<'_>,
) {
    let area = proto
        .area
        .as_mut()
        .expect("absorb_ospf_area_line called without an open area");
    match t0 {
        "stub" => {
            // `stub yes;` / `stub no;` - only the `yes` form flips the
            // kind; BIRD's default is non-stub, so `stub no;` is a
            // no-op (and stays silent rather than emitting a note).
            if trimmed.contains("yes") {
                area.kind = Some("stub".to_string());
            }
        }
        "nssa" => {
            if trimmed.contains("yes") {
                area.kind = Some("nssa".to_string());
            }
        }
        "summary" => {
            // `summary no;` - totally stubby / totally NSSA: suppress
            // type-3 summary LSAs. `summary yes;` is the default and
            // stays silent.
            if trimmed.contains("no") {
                area.no_summary = Some(true);
            }
        }
        "default" => {
            // `default cost N;` - metric of the default route injected
            // into stub/NSSA areas. `default nssa yes;` controls
            // NSSA default injection (lr has no separate knob; the
            // stub_metric applies to both).
            match tokens.next() {
                Some("cost") => {
                    if let Some(v) = tokens
                        .next()
                        .and_then(|v| v.trim_end_matches(';').parse().ok())
                    {
                        area.stub_metric = Some(v);
                    }
                }
                Some("nssa") => {
                    if !trimmed.contains("yes") {
                        proto.area_notes.push(
                            "default nssa no - lr has no separate NSSA-default knob".to_string(),
                        );
                    }
                }
                _ => {
                    proto
                        .area_notes
                        .push(format!("default ... (unrecognised form): {trimmed}"));
                }
            }
        }
        _ => {
            proto
                .area_notes
                .push(format!("ospf area statement `{t0}` - no lr equivalent"));
        }
    }
}

/// One line inside an `interface "..." { ... }` block (BIRD 2 OSPF): the
/// interface parameters from RFC 2328 section C.1 - `cost`, `hello`,
/// `retransmit` (RFC 2328 Appendix B `RxmtInterval`), `transmit delay`,
/// `dead count`, `dead interval`, `wait`, `type
/// broadcast|pointopoint|nbma|ptmp`, `priority`, `authentication ...`,
/// `password "..."`, `neighbors { ... }`, `stub yes`. The ones lr carries
/// map directly onto [`OspfIfSpec`]; the rest are noted so a gap is
/// visible instead of silent.
fn absorb_ospf_iface_line(proto: &mut OspfProtoCapture, trimmed: &str, t0: &str) {
    let mut tokens = trimmed.split_whitespace();
    let _ = tokens.next(); // already consumed as `t0` by the caller
    let iface = proto
        .iface
        .as_mut()
        .expect("absorb_ospf_iface_line called without an open interface");
    match t0 {
        "cost" => {
            iface.cost = tokens
                .next()
                .and_then(|v| v.trim_end_matches(';').parse().ok());
        }
        "hello" => {
            // BIRD `hello N;` is in seconds; lr's `hello_interval` is
            // the same field with the same unit.
            iface.hello_interval = tokens
                .next()
                .and_then(|v| v.trim_end_matches(';').parse().ok());
        }
        "dead" => {
            // `dead interval N;` (seconds) - the explicit form BIRD 2
            // added alongside the legacy `dead count N`. lr carries
            // the explicit interval.
            if tokens.next() == Some("interval") {
                iface.dead_interval = tokens
                    .next()
                    .and_then(|v| v.trim_end_matches(';').parse().ok());
            } else {
                proto
                    .iface_notes
                    .push("dead count ... - lr uses dead_interval (seconds)".to_string());
            }
        }
        "priority" => {
            iface.priority = tokens
                .next()
                .and_then(|v| v.trim_end_matches(';').parse().ok());
        }
        "type" => {
            // BIRD `type broadcast|pointopoint|nbma|ptmp`. lr supports
            // broadcast and point-to-point; nbma/ptmp are noted.
            let kind = tokens.next().unwrap_or("").trim_end_matches(';');
            match kind {
                "broadcast" => iface.network_type = Some("broadcast".to_string()),
                "pointopoint" => iface.network_type = Some("p2p".to_string()),
                other => proto
                    .iface_notes
                    .push(format!("type {other} - lr supports broadcast and p2p only")),
            }
        }
        // BIRD `retransmit N;` (RFC 2328 Appendix B `RxmtInterval`):
        // seconds, mirroring lr's `[[ospf.interface]] rxmt_interval`
        // (whole seconds). A non-numeric value carries an unmapped
        // note so a typo stays visible instead of silently becoming 0 s.
        "retransmit" => {
            let raw = tokens.next().unwrap_or("").trim_end_matches(';');
            match raw.parse::<u32>() {
                Ok(secs) if secs > 0 => {
                    iface.rxmt_interval = Some(secs);
                }
                Ok(_) => {
                    proto
                        .iface_notes
                        .push("retransmit 0 - lr rejects 0 s; use a positive value".to_string());
                }
                Err(_) => {
                    proto.iface_notes.push(format!(
                        "retransmit {raw} - not a whole-seconds value; rxmt_interval not set"
                    ));
                }
            }
        }
        // BIRD OSPF parameters with no direct lr equivalent - noted.
        "wait" => {
            proto
                .iface_notes
                .push(format!("{t0} ... - no lr equivalent (BIRD OSPF timer)"));
        }
        "transmit" => {
            proto
                .iface_notes
                .push("transmit delay ... - no lr equivalent (BIRD OSPF timer)".to_string());
        }
        "authentication" => {
            proto.iface_notes.push(
                "authentication ... - lr OSPF auth is configured via [ospf] keys, not per-interface"
                    .to_string(),
            );
        }
        "password" => {
            proto.iface_notes.push(
                "password ... - lr OSPF auth is configured via [ospf] keys, not per-interface"
                    .to_string(),
            );
        }
        "neighbors" | "can" | "real" | "stub" => {
            proto.iface_notes.push(format!(
                "{t0} ... - no lr equivalent (BIRD OSPF interface option)"
            ));
        }
        _ if !t0.is_empty() => {
            proto.iface_notes.push(format!(
                "ospf interface parameter `{t0}` - no lr equivalent"
            ));
        }
        _ => {}
    }
}

/// Close the open interface block (if any), filling the `area` field
/// from the currently-open area's id so the rendered `[[ospf.interface]]`
/// carries the right area assignment.
fn finish_ospf_iface(proto: &mut OspfProtoCapture) {
    if let Some(mut spec) = proto.iface.take() {
        let notes = std::mem::take(&mut proto.iface_notes);
        if spec.area.is_none() {
            if let Some(area) = &proto.area {
                spec.area = area.id;
            }
        }
        proto.ifaces.push((spec, notes));
    }
}

/// Close the open area block (if any).
fn finish_ospf_area(proto: &mut OspfProtoCapture) {
    if let Some(spec) = proto.area.take() {
        let notes = std::mem::take(&mut proto.area_notes);
        proto.areas.push((spec, notes));
    }
}

/// Parse a BIRD area id (`0`, `0.0.0.0`, `1`) into a `u32`. BIRD
/// accepts both the dotted-quad and the integer form; lr's
/// `parse_area_id` does the same and is reused here.
fn parse_area_id_text(text: &str) -> Option<u32> {
    let text = text.trim().trim_end_matches(';');
    if let Ok(n) = text.parse::<u32>() {
        return Some(n);
    }
    // Dotted quad - `0.0.0.0` to `255.255.255.255`.
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() == 4 {
        let mut acc: u32 = 0;
        for p in parts {
            let octet: u32 = p.parse().ok()?;
            if octet > 255 {
                return None;
            }
            acc = (acc << 8) | octet;
        }
        return Some(acc);
    }
    None
}

/// Parse a BIRD babel time value (`4`, `4 s`, `4000 ms`) into
/// milliseconds. Bare numbers are seconds (BIRD's babel time default).
fn parse_time_ms(text: &str) -> Option<u32> {
    let text = text.trim().trim_end_matches(';');
    if let Some(ms) = text.strip_suffix("ms") {
        return ms.trim().parse().ok();
    }
    let secs: f64 = text.trim_end_matches('s').trim().parse().ok()?;
    Some((secs * 1000.0).round() as u32)
}

/// The text between the first `{` and the matching final `}` - the
/// filter body the translator works on, trimmed per line.
fn extract_block_body(text: &str) -> Vec<String> {
    let start = text.find('{').map(|i| i + 1).unwrap_or(0);
    let end = text.rfind('}').unwrap_or(text.len());
    text[start..end]
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

/// `define NAME = value;` - name plus the verbatim value text
/// (quotes preserved, trailing `;` stripped).
fn parse_bird_define(line: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix("define")?.trim_start();
    let eq = rest.find('=')?;
    let name = rest[..eq].trim();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let value = rest[eq + 1..].trim();
    let value = value.strip_suffix(';').unwrap_or(value).trim();
    Some((name.to_string(), value.to_string()))
}

/// One `roa <prefix> [max <n>] as <asn>;` entry inside a
/// `roa table { ... }` block.
fn parse_roa_line(line: &str) -> Option<RoaRow> {
    let rest = line.trim().strip_prefix("roa")?.trim_start();
    if rest.starts_with("table") {
        return None;
    }
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    let prefix = tokens[0].to_string();
    let mut max_length = None;
    let mut asn = None;
    let mut i = 1;
    while i < tokens.len() {
        match tokens[i] {
            "max" => {
                max_length = tokens.get(i + 1).and_then(|v| v.parse().ok());
                i += 2;
            }
            "as" => {
                asn = tokens
                    .get(i + 1)
                    .and_then(|v| v.trim_end_matches(';').parse().ok());
                i += 2;
            }
            _ => i += 1,
        }
    }
    asn.map(|asn| RoaRow {
        prefix,
        max_length,
        asn,
    })
}

/// A line made purely of block punctuation (`{`, `};`, `}};`, ...) -
/// structural noise the brace counter owns, not an unmapped feature.
fn is_brace_noise(line: &str) -> bool {
    !line.is_empty() && line.chars().all(|c| matches!(c, '{' | '}' | ';'))
}

/// File a finished `protocol bgp` / `template bgp` stanza: a protocol
/// becomes a peer candidate (the incomplete-stanza drop applies to
/// it after the scan), a template lands in the template table under
/// its name.
fn finish_bird_stanza(out: &mut ConfigOut, finished: PeerOut, is_template: bool) {
    if is_template {
        if let Some(name) = finished.name.clone() {
            out.peer_templates.push((name, finished));
        }
    } else {
        out.peers.push(finished);
    }
}

/// Parse the header tail of a `protocol bgp ...` / `template bgp ...`
/// stanza - the four shapes of BIRD's `proto_name` grammar
/// (nest/proto/config.Y): bare, named, unnamed-with-from and
/// named-with-from. An inline `{` may ride on the last token.
/// Returns `(name, from)`; `from` names the inherited template.
fn parse_bird_proto_header<'a>(tail: &[&'a str]) -> (Option<&'a str>, Option<&'a str>) {
    let words: Vec<&str> = tail
        .iter()
        .map(|t| t.trim_end_matches('{'))
        .filter(|t| !t.is_empty())
        .collect();
    match words.as_slice() {
        [] => (None, None),
        ["from", target] => (None, Some(target)),
        [name] => (Some(name), None),
        [name, "from", target] => (Some(name), Some(target)),
        _ => {
            // More words than the grammar allows (a typo, or a
            // construct BIRD itself would reject). The first word
            // still names the stanza so its unmapped lines surface
            // under a label; nothing is inherited blindly.
            (Some(words[0]), None)
        }
    }
}

/// Record an OSPF wire-version request (`v3` - false means v2) from
/// a source stanza. The daemon runs one OSPF engine per process
/// (`ospf_version`), so the first stanza's version wins and is
/// carried into the rendered config; a later stanza of the other
/// version is noted so the operator knows to split the daemon
/// instead of trusting the merged areas/interfaces.
fn note_ospf_version(out: &mut ConfigOut, v3: bool, label: &str) {
    match out.ospf_v3 {
        None => out.ospf_v3 = Some(v3),
        Some(seen) if seen != v3 => {
            out.unmapped_global.push(format!(
                "{label}: this config runs both OSPF wire versions; lr runs one \
                 OSPF engine per process, so every area and interface lands on the \
                 v{} engine - split the daemon to run the other version",
                if seen { 3 } else { 2 },
            ));
        }
        _ => {}
    }
}

/// A BIRD `local ... as ASN` clause. lr carries one global `local_as`;
/// a per-peer divergence cannot map and is noted on the peer.
fn apply_bird_local_as(out: &mut ConfigOut, peer: &mut PeerOut, asn_text: &str) {
    match asn_text.parse::<u32>() {
        Ok(asn) => {
            if out.local_as.is_some() && out.local_as != Some(asn) {
                peer.unmapped
                    .push(format!("local as {asn} (differs from the first peer)"));
            }
            out.local_as.get_or_insert(asn);
        }
        Err(_) => peer.unmapped.push(format!("local as {asn_text}")),
    }
}

/// One BIRD `import|export VALUE` statement - from a channel block
/// line or an inline channel body. `all` / `none` map immediately
/// (see [`apply_bird_policy`]); `filter NAME` / `where EXPR` defer to
/// the post-scan resolution (BIRD lets filters be defined after the
/// protocol that uses them).
fn apply_bird_import_export(
    peer_name: &str,
    peer: &mut PeerOut,
    dir: &'static str,
    value: &str,
    pending: &mut Vec<PendingFilter>,
) {
    if let Some(rest) = value.strip_prefix("filter ") {
        if rest.trim().starts_with('{') {
            peer.unmapped.push(format!(
                "{dir} filter {{ ... }} (inline filter block) - use a named top-level filter"
            ));
        } else {
            pending.push(PendingFilter {
                peer: peer_name.to_string(),
                dir,
                target: PendingTarget::Named(rest.trim().to_string()),
            });
        }
        return;
    }
    if let Some(rest) = value.strip_prefix("where ") {
        pending.push(PendingFilter {
            peer: peer_name.to_string(),
            dir,
            target: PendingTarget::Where(rest.trim().to_string()),
        });
        return;
    }
    apply_bird_policy(peer, dir, value);
}

/// One BIRD `import|export <value>` line. `none` gets a deny-all
/// route-map (the one policy the source had that must be preserved
/// explicitly); `all` is exactly what `ebgp_policy = "accept-all"`
/// already means, so it attaches nothing; BIRD filter expressions
/// have no lr equivalent - recorded as unmapped.
fn apply_bird_policy(peer: &mut PeerOut, dir: &str, value: &str) {
    // The caller passes only the first argument token: `none`, `all`,
    // or `filter NAME` / `where EXPR` (the unmapped shapes).
    if value == "all" {
        return;
    }
    if value != "none" {
        peer.unmapped.push(format!("{dir} {value}"));
        return;
    }
    let name = format!("translate-{dir}-deny");
    if dir == "import" {
        peer.import = Some(name);
    } else {
        peer.export = Some(name);
    }
}

// ---------------------------------------------------------------------------
// FRR parser
// ---------------------------------------------------------------------------

/// Parse an FRR bgpd config: `router bgp <as>` context plus
/// `neighbor` lines and the policy tables. `address-family` blocks
/// are tracked shallowly (one nesting level, vtysh output shape) so
/// `neighbor ... activate` lines land in the right family.
fn translate_frr(text: &str) -> ConfigOut {
    let mut out = ConfigOut::default();
    // `Some("ipv4-unicast")` / `Some("ipv6-unicast")` inside the
    // matching `address-family ...` block, `None` in router context.
    let mut af_ctx: Option<String> = None;
    // FRR stanzas are flat: `router bgp N`, `router ospf [N]`,
    // `interface IFNAME`, `address-family ...` each open a section that
    // a bare `!` line closes. The OSPF capture needs both an
    // interface-section context (for `ip ospf ...` directives) and a
    // router-ospf context (for `area N ...`, `router-id`, `network ...
    // area ...`). The two are mutually exclusive - only one is set at a
    // time, and a new `router`/`interface` line replaces whichever was
    // active.
    let mut iface_ctx: Option<String> = None;
    let mut in_router_ospf: bool = false;
    // `true` when the open `router ospfv3 [N]` block sets OSPFv3
    // (`router ospf` clears it). Read only when `in_router_ospf` is
    // true; routes the `ospfv3 ...` router-level directives to the
    // OSPFv3-specific arms.
    let mut router_ospf_v3: bool = false;
    // `true` while inside a `router bgp <as>` stanza (closed by a
    // bare `!`, an `exit`, or any other `router`/`interface` line).
    // Distinguishes `redistribute`/`aggregate-address` inside the BGP
    // router context (target = bgp) from the same keyword inside
    // `router ospf` (target = ospf) so the translated
    // `[[redistribute]]` lands on the right target engine.
    let mut in_router_bgp: bool = false;
    for raw in text.lines() {
        // FRR directive scan: `# lr: KEY [VALUE]` / `! lr: ...` are
        // global; `# lr: neighbor ADDR KEY [VALUE]` scopes to that
        // peer (FRR has no stanza braces to inherit scope from).
        if let Some(body) = lr_marker_body(raw, "#!") {
            let tokens: Vec<&str> = body.split_whitespace().collect();
            if tokens.len() >= 2 && tokens[0].trim_end_matches(';') == "neighbor" {
                let addr = tokens[1];
                let d = parse_lr_body(&tokens[2..].join(" "));
                if d.key.is_empty() {
                    out.unmapped_global
                        .push(format!("lr: neighbor {addr} - no directive given"));
                } else if let Some(peer) = peer_for_or_create(&mut out, addr) {
                    attach_peer_directive(peer, d);
                }
            } else {
                out.ext_global.push(parse_lr_body(&body));
            }
        }
        let line = strip_comments(raw);
        let line = line.trim();
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        // `!` alone on a line is FRR's section terminator - closes the
        // open interface/router-ospf/address-family context. A trailing
        // `!` after content (`ip ospf cost 10 !`) is rare and tolerated
        // by the per-line handlers below.
        //
        // FRR's vtysh output also uses `!` as a *visual separator*
        // inside `router bgp` (between the peer lines and the
        // `address-family` block, between AF blocks, etc.) - those `!`
        // lines do NOT close the BGP stanza. Only `interface` blocks
        // (and the OSPF `router ospf` stanza in older vtysh output)
        // are actually closed by `!`. We therefore clear `iface_ctx`
        // and the OSPF context on `!` (matching the vtysh convention
        // for OSPF) but keep `in_router_bgp` set so a later
        // `aggregate-address`/`redistribute` inside an AF block still
        // resolves to the BGP target engine.
        if tokens == ["!"] {
            if iface_ctx.is_some() {
                finish_frr_ospf_iface(&mut out, &iface_ctx);
                iface_ctx = None;
            }
            in_router_ospf = false;
            router_ospf_v3 = false;
            af_ctx = None;
            continue;
        }
        match tokens[0] {
            "router" if tokens.len() >= 3 && tokens[1] == "bgp" => {
                // A new router stanza closes any open section.
                if iface_ctx.is_some() {
                    finish_frr_ospf_iface(&mut out, &iface_ctx);
                    iface_ctx = None;
                }
                in_router_ospf = false;
                router_ospf_v3 = false;
                af_ctx = None;
                in_router_bgp = true;
                out.local_as = tokens[2].parse().ok();
                // FRR's documented default: `bgp enforce-first-as` is
                // ON. The native run keeps the source implementation's
                // semantics, so the rendered config turns it on too -
                // unless an explicit `no bgp enforce-first-as` later in
                // the stanza overrides the arm.
                out.enforce_first_as = Some(true);
            }
                "router" if tokens.len() >= 2 && (tokens[1] == "ospf" || tokens[1] == "ospfv3") => {
                // `router ospf [N]` / `router ospfv3 [N]`. The instance
                // ID has no lr equivalent (lr runs one OSPF process per
                // daemon); `ospfv3` maps onto the daemon's
                // `ospf_version = "v3"` key so the converted config
                // runs the right wire format without a manual edit.
                if iface_ctx.is_some() {
                    finish_frr_ospf_iface(&mut out, &iface_ctx);
                    iface_ctx = None;
                }
                af_ctx = None;
                in_router_ospf = true;
                in_router_bgp = false;
                router_ospf_v3 = tokens[1] == "ospfv3";
                note_ospf_version(
                    &mut out,
                    router_ospf_v3,
                    if router_ospf_v3 {
                        "router ospfv3"
                    } else {
                        "router ospf"
                    },
                );
                out.unmapped_global.push(format!(
                    "router {}: a daemon loading this config infers the protocol set \
                     from its content (ospf areas/interfaces activate the ospf engine)",
                    tokens[1]
                ));
            }
            // Non-BGP routing protocols other than OSPF (`router isis`,
            // `router rip`, ...) are reported as ignored instead of
            // vanishing silently - the converter covers the BGP and
            // OSPF control planes.
            "router" if tokens.len() >= 2 => {
                if iface_ctx.is_some() {
                    finish_frr_ospf_iface(&mut out, &iface_ctx);
                    iface_ctx = None;
                }
                in_router_ospf = false;
                in_router_bgp = false;
                router_ospf_v3 = false;
                af_ctx = None;
                out.ignored_protocols.push(format!("router {}", tokens[1]));
            }
            // `interface IFNAME` opens a top-level interface block.
            // Used for `ip ospf ...`, `ip address ...`, `ipv6 ...`,
            // `bfd ...` directives. Only the OSPF subset is captured;
            // the rest are ignored (lr has no per-interface BGP/BFD
            // config - those are peer-scoped).
            "interface" if tokens.len() >= 2 => {
                if iface_ctx.is_some() {
                    finish_frr_ospf_iface(&mut out, &iface_ctx);
                }
                in_router_ospf = false;
                in_router_bgp = false;
                router_ospf_v3 = false;
                af_ctx = None;
                iface_ctx = Some(tokens[1].to_string());
            }
            // `frr defaults traditional|datacenter` - the profile that
            // sets FRR's behaviour defaults (bgpd/bgp_vty.c
            // `FRR_CFG_DEFAULT_BOOL(BGP_EBGP_REQUIRES_POLICY, ...)`):
            // `datacenter` runs without `bgp ebgp-requires-policy`
            // (lr's `ebgp_policy "accept-all"`), while `traditional` -
            // FRR's compiled-in default and what a config without the
            // statement runs - keeps the gate on (lr's own `rfc8212`
            // default-deny, so no override is emitted). An explicit
            // `no bgp ebgp-requires-policy` still wins over either
            // profile, as in FRR.
            "frr" if tokens.len() >= 3 && tokens[1] == "defaults" => {
                match tokens[2] {
                    "datacenter" => out.ebgp_policy_accept_all = true,
                    "traditional" => {}
                    other => out.unmapped_global.push(format!(
                        "frr defaults {other} - unknown FRR defaults profile (expected traditional or datacenter)"
                    )),
                }
            }
            "bgp" if tokens.len() >= 3 && tokens[1] == "router-id" => {
                out.router_id = Some(tokens[2].to_string());
            }
            // `bgp enforce-first-as` (router level) - FRR's default is
            // on, so the explicit on-form only re-arms what the `router
            // bgp` arm already set; consuming it silently keeps a
            // last-line-wins `no bgp enforce-first-as` from being
            // noted as unmapped.
            "bgp" if in_router_bgp && tokens.len() >= 2 && tokens[1] == "enforce-first-as" => {
                out.enforce_first_as = Some(true);
            }
            // `bgp ebgp-requires-policy` (router level) - the explicit
            // opt-in. FRR 7.4+ under the traditional profile (the
            // compiled-in default) runs the gate on, which is lr's own
            // `rfc8212` default; the arm still re-arms the flag so an
            // explicit on-form after `frr defaults datacenter` (or
            // after a stray `no` form earlier in the file) restores
            // the default-deny, exactly as FRR's last-line-wins CLI
            // does.
            "bgp" if in_router_bgp && tokens.len() >= 2 && tokens[1] == "ebgp-requires-policy" => {
                out.ebgp_policy_accept_all = false;
            }
            // `bgp default ipv4-unicast` - the explicit re-enable of
            // the IPv4-unicast default activation (lr's own default),
            // kept for symmetry with the `no` form below.
            "bgp"
                if in_router_bgp
                    && tokens.len() >= 3
                    && tokens[1] == "default"
                    && tokens[2] == "ipv4-unicast" =>
            {
                out.default_ipv4_unicast = Some(true);
            }
            // FRR `bgp cluster-id A.B.C.D` (RFC 4456 section 10): the local
            // speaker's cluster id. Maps onto lr's router-wide
            // `[bgp] route_reflector_cluster_id`. FRR also accepts the
            // integer form (`bgp cluster-id 16843009`) - lr keeps the
            // IPv4-dotted-quad spelling, so the integer form lands as
            // UNMAPPED with the original line preserved so the
            // operator can convert it manually.
            "bgp" if tokens.len() >= 3 && tokens[1] == "cluster-id" => {
                let v = tokens[2];
                if v.matches('.').count() == 3 && v.parse::<lr_bgp::role::ClusterId>().is_ok() {
                    out.route_reflector_cluster_id = Some(v.to_string());
                } else {
                    out.unmapped_global.push(format!(
                        "{line} - integer cluster-id form not mapped (use A.B.C.D)"
                    ));
                }
            }
            // `bgp as-path access-list NAME permit|deny PATTERN` -
            // lr's [[as-path-list]] rows. The pattern must fit lr's
            // dialect (anchors, separators, decimal AS numbers); an
            // FRR regex (`_6500[0-9]_`) cannot be mapped, so the row
            // carries an UNMAPPED note instead of installing a
            // filter that would silently never match.
            "bgp" if tokens.len() >= 6 && tokens[1] == "as-path" && tokens[2] == "access-list" => {
                // The regex may contain spaces (`_65001 _65002_`)
                // - keep the tail verbatim.
                let pattern = tokens[5..].join(" ");
                if lr_policy::as_path_filter::validate_pattern(&pattern).is_err() {
                    out.unmapped_global.push(format!(
                        "{line} (as-path pattern '{pattern}' uses FRR regex operators \
                         the lr dialect does not support)"
                    ));
                } else {
                    out.as_path_lists.push(AsPathListRow {
                        name: tokens[3].to_string(),
                        permit: tokens[4] == "permit",
                        pattern,
                    });
                }
            }
            // `bgp community-list standard NAME permit|deny C1 [C2 ...]`.
            // `expanded` lists are regexes - no lr equivalent.
            "bgp" if tokens.len() >= 6 && tokens[1] == "community-list" => {
                if tokens[2] == "standard" {
                    if let Some(action_pos) = tokens[4..]
                        .iter()
                        .position(|t| *t == "permit" || *t == "deny")
                    {
                        let action_pos = action_pos + 4;
                        out.community_lists.push(CommunityListRow {
                            name: tokens[3].to_string(),
                            permit: tokens[action_pos] == "permit",
                            communities: tokens[action_pos + 1..]
                                .iter()
                                .map(|t| t.to_string())
                                .collect(),
                        });
                    }
                } else {
                    out.unmapped_global
                        .push(format!("{line} (expanded community lists unsupported)"));
                }
            }
            "ip" if tokens.len() >= 4 && tokens[1] == "route" => {
                parse_frr_static_route(&mut out, &tokens[2..], line);
            }
            "ip" if tokens.len() >= 4 && tokens[1] == "prefix-list" => {
                parse_frr_prefix_list(&mut out, line);
            }
            // FRR's `ipv6 prefix-list NAME [seq N] permit|deny PREFIX
            // [ge G] [le L]` is the IPv6 equivalent of `ip prefix-list`
            // - same name slot, same shape, v6 prefix. Both share the
            // same `out.prefix_lists` table (FRR allows the same name
            // for v4 and v6 lists; the redistribute route-map's
            // `match ip address prefix-list NAME` only matches v4 and
            // `match ipv6 address prefix-list NAME` only matches v6, so
            // the families never collide on a single route).
            "ipv6" if tokens.len() >= 4 && tokens[1] == "prefix-list" => {
                parse_frr_prefix_list(&mut out, line);
            }
            // `ipv6 route X:X::X:X/M <gateway|INTERFACE|Null0>
            // [qualifiers]` - the v6 twin of `ip route` above; the one
            // parse helper covers both (the `from X:X::X:X/M`
            // source-specific form is a qualifier it notes).
            "ipv6" if tokens.len() >= 4 && tokens[1] == "route" => {
                parse_frr_static_route(&mut out, &tokens[2..], line);
            }
            "ip" if iface_ctx.is_some() && tokens.len() >= 3 && tokens[1] == "ospf" => {
                // `ip ospf cost|hello-interval|dead-interval|priority|
                // network|area ...` inside an `interface IFNAME` block
                // (RFC 2328 section C.1, the FRR spelling of the BIRD
                // interface parameters).
                apply_frr_ospf_iface(
                    "ip ospf",
                    iface_ctx.as_deref().unwrap(),
                    &tokens[2..],
                    &mut out,
                );
            }
            "ospfv3" if iface_ctx.is_some() && tokens.len() >= 2 => {
                // OSPFv3 interface-level directives (`ospfv3 cost`,
                // `ospfv3 hello-interval`, `ospfv3 dead-interval`,
                // `ospfv3 priority`, `ospfv3 network ...`, `ospfv3 area
                // N`, ...) inside an `interface IFNAME` block - the
                // OSPFv3 counterparts of the v2 `ip ospf ...` directives
                // (RFC 5340 section A.4, FRR `ospf6d`). The parameter shape is
                // identical to v2, so the same helper maps both; only
                // the directive stem (`ospfv3` here vs `ip ospf` for
                // v2) is passed so the unmapped-note text is accurate.
                // FRR does not require the `interface` block to be
                // nested inside a `router ospfv3` stanza for these
                // directives to take effect, so we route them whether
                // or not `in_router_ospf` is set - same as the v2 `ip
                // ospf` arm.
                apply_frr_ospf_iface(
                    "ospfv3",
                    iface_ctx.as_deref().unwrap(),
                    &tokens[1..],
                    &mut out,
                );
            }
            // `ospf router-id A.B.C.D` inside `router ospf` - the
            // OSPFv2 router identifier (RFC 2328 section C.1). This is the
            // spelling current FRR writes (`ospfd/ospf_vty.c`
            // `ospf_router_id_cmd`); the bare `router-id` form is
            // FRR's DEFUN_HIDDEN legacy alias, kept for configs that
            // still carry it. Maps onto the same `router_id` field the
            // BGP and v3 arms fill (first writer wins - lr has one
            // router-wide identity, FRR has one per daemon).
            "ospf"
                if in_router_ospf
                    && !router_ospf_v3
                    && tokens.len() >= 3
                    && tokens[1] == "router-id" =>
            {
                if out.router_id.is_none() {
                    out.router_id = Some(tokens[2].to_string());
                }
            }
            // `ospfv3 router-id A.B.C.D` inside `router ospfv3` - the
            // OSPFv3 router identifier (RFC 5340 section C.1 / FRR `ospf6d`'s
            // v3 spelling of the v2 `ospf router-id`). Maps onto the
            // same `router_id` field the v2 arm fills.
            "ospfv3"
                if in_router_ospf
                    && router_ospf_v3
                    && tokens.len() >= 3
                    && tokens[1] == "router-id" =>
            {
                if out.router_id.is_none() {
                    out.router_id = Some(tokens[2].to_string());
                }
            }
            // `ospfv3 area N stub|nssa|default-cost M|range PREFIX`
            // inside `router ospfv3` - the v3 spelling of the area
            // policy. The shape is identical to the bare `area N ...`
            // form; route through the same helper.
            "ospfv3"
                if in_router_ospf && router_ospf_v3 && tokens.len() >= 3 && tokens[1] == "area" =>
            {
                apply_frr_ospf_area(&tokens[2..], &mut out);
            }
            // `ospfv3 network PREFIX area N` inside `router ospfv3` -
            // FRR's v3 interface-to-area mapping by prefix. lr keys
            // interfaces by name, not prefix (same gap as v2); noted
            // with a hint instead of silently dropping.
            "ospfv3"
                if in_router_ospf
                    && router_ospf_v3
                    && tokens.len() >= 5
                    && tokens[1] == "network"
                    && tokens[3] == "area" =>
            {
                out.unmapped_global.push(format!(
                    "ospfv3 network {} area {} - lr keys its ospf interface blocks by interface name; map the matching interface manually",
                    tokens[2], tokens[4]
                ));
            }
            // Other `ospfv3 ...` router-level directives inside
            // `router ospfv3` - `ospfv3 abr-type ...`,
            // `ospfv3 log-adjacency-changes`, `ospfv3 write-multiplier
            // N`, `ospfv3 rfc1583compatibility`, etc. None of them
            // have a per-instance lr equivalent; noted so the gap is
            // visible instead of silent. (A bare `ospfv3` line with no
            // argument is a syntax error in FRR; treated as unmapped
            // too.)
            "ospfv3" if in_router_ospf && router_ospf_v3 => {
                out.unmapped_global.push(format!(
                    "{line} - no lr equivalent (FRR OSPFv3 router-level directive)"
                ));
            }
            // `router-id A.B.C.D` inside `router ospf` - the
            // DEFUN_HIDDEN legacy spelling of `ospf router-id` (the
            // v3 arm's comment above covers `ospfv3 router-id`; the BGP
            // arm earlier covers `bgp router-id`). First writer wins
            // the shared identity, as with the `ospf router-id` arm.
            "router-id" if tokens.len() >= 2 && in_router_ospf => {
                if out.router_id.is_none() {
                    out.router_id = Some(tokens[1].to_string());
                }
            }
            // `area N stub|nssa|default-cost M|range PREFIX` inside
            // `router ospf` - area-level policy (RFC 2328 section C.2).
            "area" if tokens.len() >= 3 && in_router_ospf => {
                apply_frr_ospf_area(&tokens[1..], &mut out);
            }
            // `network PREFIX area N` inside `router ospf` - FRR's
            // interface-to-area mapping by prefix. lr's
            // `[[ospf.interface]]` is keyed by interface name, not
            // prefix, so the conversion is not mechanical; noted with
            // a hint instead of silently dropping.
            "network" if tokens.len() >= 4 && tokens[2] == "area" && in_router_ospf => {
                out.unmapped_global.push(format!(
                    "network {} area {} - lr keys its ospf interface blocks by interface name; map the matching interface manually",
                    tokens[1], tokens[3]
                ));
            }
            "route-map" if tokens.len() >= 4 => {
                // route-map NAME permit|deny SEQ
                let name = tokens[1];
                let permit = tokens[2] == "permit";
                let entry = tokens.get(3).and_then(|s| s.parse().ok()).unwrap_or(10);
                out.route_maps.push(RouteMapRow::new(name, entry, permit));
            }
            // Route-map clause bodies attach to the entry declared
            // just above (FRR lists the header first).
            "match" if tokens.len() >= 3 => {
                if let Some(last) = out.route_maps.last_mut() {
                    match (tokens[1], tokens.get(2).copied()) {
                        ("ip", Some("address"))
                            if tokens.len() >= 5 && tokens[3] == "prefix-list" =>
                        {
                            last.match_prefix = Some(tokens[4].to_string());
                        }
                        ("as-path", Some(name)) => {
                            last.match_as_path = Some(name.to_string());
                        }
                        ("community", Some(name)) => {
                            last.match_community = Some(name.to_string());
                        }
                        _ => last.unmapped.push(line.to_string()),
                    }
                }
            }
            "set" if tokens.len() >= 3 => {
                if let Some(last) = out.route_maps.last_mut() {
                    match (tokens[1], tokens.get(2).copied()) {
                        ("ip", Some("next-hop")) if tokens.len() >= 4 => {
                            last.set_next_hop = Some(tokens[3].to_string());
                        }
                        ("local-preference", Some(v)) => {
                            last.set_local_pref = v.parse().ok();
                            if last.set_local_pref.is_none() {
                                last.unmapped.push(line.to_string());
                            }
                        }
                        ("metric" | "med", Some(v)) => {
                            last.set_med = v.parse().ok();
                            if last.set_med.is_none() {
                                last.unmapped.push(line.to_string());
                            }
                        }
                        ("tag", Some(v)) => {
                            last.set_tag = v.parse().ok();
                            if last.set_tag.is_none() {
                                last.unmapped.push(line.to_string());
                            }
                        }
                        ("as-path", Some("prepend")) if tokens.len() >= 4 => {
                            last.prepend = Some(tokens[3..].join(" "));
                        }
                        ("community", Some(_)) if tokens.len() >= 4 => {
                            if tokens.last() == Some(&"additive") {
                                last.add_community = Some(tokens[2..tokens.len() - 1].join(" "));
                            } else {
                                // FRR replaces the whole community set
                                // without `additive`; lr only adds.
                                last.unmapped.push(format!("{line} (non-additive)"));
                            }
                        }
                        _ => last.unmapped.push(line.to_string()),
                    }
                }
            }
            "address-family" if tokens.len() >= 3 => {
                // `address-family ipv4|ipv6 unicast` (others - vpnv4,
                // l2vpn - carry no lr mapping; their neighbors still
                // resolve through the generic attribute path).
                af_ctx = Some(format!(
                    "{}-{}",
                    tokens[1],
                    tokens.get(2).copied().unwrap_or("")
                ));
            }
            "exit-address-family" => af_ctx = None,
            "exit" if in_router_ospf || in_router_bgp || iface_ctx.is_some() => {
                // FRR `exit` closes the current section (an alternative
                // to the bare `!` line some configs use). A bare
                // `exit` inside `router bgp` closes the BGP stanza;
                // `exit-address-family` (handled above) closes only
                // the AF nesting.
                if iface_ctx.is_some() {
                    finish_frr_ospf_iface(&mut out, &iface_ctx);
                    iface_ctx = None;
                }
                in_router_ospf = false;
                in_router_bgp = false;
                router_ospf_v3 = false;
                af_ctx = None;
            }
            "network" if tokens.len() >= 2 && tokens[1].contains('/') => {
                // `network PREFIX` (router or address-family context)
                // - locally originated, same as lr's `networks`. The
                // optional `route-map NAME` qualifier (FRR's per-route
                // attribute hook on origination, RFC 4271 section 9.1.2.1)
                // maps onto `[[bgp.network_route_map]]` (issue #92 -
                // defects.txt L75); the daemon applies the route-map
                // at origination (set actions rewrite the route
                // before it enters the Loc-RIB; deny verdict
                // suppresses origination). When no route-map is named,
                // the plain prefix joins `networks` (the historical
                // shape).
                out.networks.push(tokens[1].to_string());
                if let Some(idx) = tokens.iter().position(|t| *t == "route-map") {
                    if let Some(name) = tokens.get(idx + 1) {
                        out.network_route_maps.push(NetworkRouteMapSpec {
                            prefix: Some(tokens[1].to_string()),
                            route_map: Some(name.to_string()),
                        });
                    } else {
                        out.unmapped_global
                            .push(format!("network {} route-map - missing name", tokens[1]));
                    }
                }
            }
            // `aggregate-address A.B.C.D/M [summary-only] [as-set]
            // [route-map NAME]` (RFC 4271 section 9.2.2.2, FRR `router bgp`
            // + `address-family ...`). lr's `[[aggregate]]` carries the
            // `summary_only` and `as_set` knobs (mirrors of the FRR
            // qualifiers); the aggregate is originated while any more-
            // specific route is present, suppressed from the Adj-RIB-Out
            // toward every peer when `summary_only` is set, and the
            // AS_PATH carries an `AS_SET` of contributing ASes when
            // `as_set` is set. `route-map NAME` (per-aggregate attribute
            // hook) carries an unmapped note - the lr schema has no
            // per-aggregate route-map surface today.
            "aggregate-address" if tokens.len() >= 2 && in_router_bgp => {
                let prefix = tokens[1].to_string();
                let mut summary_only = false;
                let mut as_set = false;
                let mut i = 2;
                while i < tokens.len() {
                    match tokens[i] {
                        "summary-only" => {
                            summary_only = true;
                            i += 1;
                        }
                        "as-set" => {
                            as_set = true;
                            i += 1;
                        }
                        "route-map" => {
                            if let Some(name) = tokens.get(i + 1) {
                                out.unmapped_global.push(format!(
                                    "aggregate-address {prefix} route-map {name} - lr's aggregate block has no per-aggregate attribute hook; route-map dropped"
                                ));
                                i += 2;
                            } else {
                                out.unmapped_global.push(format!(
                                    "aggregate-address {prefix} route-map - missing name"
                                ));
                                i += 1;
                            }
                        }
                        _ => i += 1,
                    }
                }
                out.aggregates.push(AggregateSpec {
                    prefix: Some(prefix),
                    summary_only,
                    as_set,
                });
            }
            // `redistribute <proto> [metric M] [route-map NAME]` -
            // FRR's inter-protocol pipe into the active router
            // context. Inside `router bgp` (with or without an
            // `address-family` block) the target is bgp; inside
            // `router ospf`/`ospfv3` the target is ospf/ospf3.
            // bgp/ospf/ospf3/babel/static/connected sources map (the
            // daemon's injection surface - `static`/`connected` ride
            // `install_static`/`install_connected`); `kernel`, `rip`,
            // `isis` carry unmapped notes (the daemon has no
            // injection surface for the kernel RIB or for protocols
            // it does not run).
            "redistribute" if tokens.len() >= 2 => {
                apply_frr_redistribute(
                    &mut out,
                    &tokens[1..],
                    in_router_bgp,
                    in_router_ospf,
                    router_ospf_v3,
                    line,
                );
            }
            // `no redistribute <proto> ...` - FRR's removal form. lr
            // starts from an empty `[[redistribute]]` set, so the
            // removal is a no-op; consume silently instead of noting.
            "no" if tokens.len() >= 2 && tokens[1] == "redistribute" => {}
            // `no ip route ...` / `no ipv6 route ...` - staticd's removal
            // form (the `[no]` prefix in `ip_route_cmd`). Unlike `no
            // redistribute` (lr starts from an empty set, so the
            // removal is a no-op) a static-route removal may cancel a
            // route this very file added earlier, and the rendered
            // config builds its `static.route` set from the additions
            // alone - the operator has to review which rows survive,
            // so the line stays visible as a note.
            "no" if tokens.len() >= 4
                && (tokens[1] == "ip" || tokens[1] == "ipv6")
                && tokens[2] == "route" =>
            {
                out.unmapped_global.push(format!(
                    "{line} - a static-route removal cannot carry into the \
                     generated config; review the static route rows it names"
                ));
            }
            // `no bgp ebgp-requires-policy` - FRR 7.4+ defaults to
            // `ebgp-requires-policy` on (traditional profile); turning
            // it off is lr's `ebgp_policy "accept-all"` mode (the RFC
            // 8212 Appendix A insecure deviation). Consume silently -
            // emitting a note would be noise since the rendered config
            // carries exactly the source's intent.
            "no" if tokens.len() >= 3
                && tokens[1] == "bgp"
                && tokens[2] == "ebgp-requires-policy" =>
            {
                out.ebgp_policy_accept_all = true;
            }
            // `no bgp enforce-first-as` - the explicit opt-out of the
            // leftmost-AS check. FRR's default is on, so without this
            // arm an operator who turned the check off would get the
            // dialect default back: the opposite of what the source
            // config says (last line wins, as in FRR).
            "no" if tokens.len() >= 3
                && tokens[1] == "bgp"
                && tokens[2] == "enforce-first-as" =>
            {
                out.enforce_first_as = Some(false);
            }
            // `no bgp default ipv4-unicast` - FRR turns the implicit IPv4-unicast
            // activation off for every peer that has no explicit
            // `neighbor ... activate` of its own. lr's per-peer
            // `default_ipv4_unicast = false` is the same knob, so the
            // line maps onto a per-peer value in the post-pass at the
            // end of the parse (the converter's IR cannot express the
            // global key - the shared emitter diffs against the
            // zero-default base).
            "no" if tokens.len() >= 4
                && tokens[1] == "bgp"
                && tokens[2] == "default"
                && tokens[3] == "ipv4-unicast" =>
            {
                out.default_ipv4_unicast = Some(false);
            }
            // `no bgp network import-check` - FRR originates a
            // `network` prefix without requiring a matching route in
            // the RIB. That is lr's own origination behaviour (the
            // daemon injects every `networks` entry unconditionally),
            // so the statement is consumed silently: the rendered
            // config already matches the source's intent.
            "no" if tokens.len() >= 4
                && tokens[1] == "bgp"
                && tokens[2] == "network"
                && tokens[3] == "import-check" => {}
            "neighbor" if tokens.len() >= 3 => {
                apply_frr_neighbor(&mut out, &tokens[2..], tokens[1], false, af_ctx.as_deref());
            }
            "no" if tokens.len() >= 4 && tokens[1] == "neighbor" => {
                apply_frr_neighbor(&mut out, &tokens[3..], tokens[2], true, af_ctx.as_deref());
            }
            // A statement inside a `router ...` stanza that no arm
            // above mapped (`timers bgp ...`, `maximum-paths ...`,
            // `distance bgp ...`, ...) changes routing behaviour in the
            // source implementation, so it stays visible as an
            // UNMAPPED note - the converter's documented never-silent
            // contract. Top-level housekeeping (`hostname`,
            // `log ...`, `line vty`, `service ...`, `frr version`,
            // `end`, ...) and interface-block lines outside the OSPF
            // subset fall through silently: they configure the box,
            // not the routing, and lr models neither.
            _ => {
                if in_router_bgp || in_router_ospf {
                    let stanza = if in_router_bgp { "bgp" } else { "ospf" };
                    out.unmapped_global.push(format!(
                        "{line} - no lr equivalent (FRR router {stanza} directive)"
                    ));
                }
            }
        }
    }
    // A config without a trailing `!` on the last section leaves the
    // interface context open - flush it so the tail is not lost.
    if iface_ctx.is_some() {
        finish_frr_ospf_iface(&mut out, &iface_ctx);
    }
    // Peer-group resolution: membership edges are complete only now
    // (a member line may precede the group's declaration, and a
    // group may join a group). Dangling edges and cycles drop with
    // a note - the rendered DSL must stay loadable.
    resolve_frr_peer_groups(&mut out);
    // Peers whose `remote-as` never arrived on their own line nor
    // through their peer-group chain: lr would refuse to start them
    // (no usable AS), so drop with a note instead of emitting a
    // broken `[[peer]]`. The keep decision is computed in a first
    // pass because the chain walk reads the template table the
    // `retain` below cannot alias.
    let dropped: Vec<String> = out
        .peers
        .iter()
        .filter(|p| chain_peer_as(&out.peer_templates, p).is_none())
        .map(|p| {
            format!(
                "neighbor {}: no `remote-as` line found (own or peer-group), peer dropped",
                p.remote.as_deref().unwrap_or("<unknown>")
            )
        })
        .collect();
    out.peers
        .retain(|p| chain_peer_as(&out.peer_templates, p).is_some());
    out.unmapped_global.extend(dropped);
    // Every policy reference must resolve - the daemon's policy
    // compiler treats unknown names as startup errors (fail closed),
    // so a dangling `match` would make the converted config refuse to
    // boot. Clear unmatched references with a note instead.
    for row in &mut out.route_maps {
        if let Some(name) = row.match_prefix.clone() {
            if !out.prefix_lists.iter().any(|(n, ..)| *n == name) {
                row.unmapped.push(format!(
                    "match ip address prefix-list {name} (no such prefix-list; match dropped)"
                ));
                row.match_prefix = None;
            }
        }
        if let Some(name) = row.match_as_path.clone() {
            if !out.as_path_lists.iter().any(|l| l.name == name) {
                row.unmapped.push(format!(
                    "match as-path {name} (no such as-path access-list; match dropped)"
                ));
                row.match_as_path = None;
            }
        }
        if let Some(name) = row.match_community.clone() {
            if !out.community_lists.iter().any(|l| l.name == name) {
                row.unmapped.push(format!(
                    "match community {name} (no such community-list; match dropped)"
                ));
                row.match_community = None;
            }
        }
    }
    // Resolve `redistribute ... route-map NAME` references now that the
    // route_map and prefix_list tables are complete and the dangling
    // `match_*` references above have been cleared. The resolver
    // either copies the prefix-list entries onto the pipe's `allow`
    // list (when the route-map is a pure prefix-list allow) or pushes
    // an unmapped note describing what was lost.
    resolve_redistribute_route_maps(&mut out);
    // `no bgp default ipv4-unicast` - the per-peer post-pass. FRR's
    // form turns the implicit IPv4-unicast activation off for every
    // peer without an explicit `neighbor ... activate` of its own;
    // lr's per-peer `default_ipv4_unicast = false` is the same knob.
    // Applied after the dropped-stub retain so it reaches only peers
    // that actually convert, and after the parse loop so the
    // directive's position in the file (before or after the
    // neighbor lines) cannot matter - FRR applies it per peer at
    // commit time the same way.
    if out.default_ipv4_unicast == Some(false) {
        // The group decision is read through an owned snapshot (the
        // pass mutates peers while the templates are only read).
        let templates: Vec<(String, PeerOut)> = out.peer_templates.clone();
        for peer in &mut out.peers {
            // A member whose group already decided the family (an
            // explicit `neighbor PG activate` or its `no` form inside
            // the address-family block) inherits that value through
            // `extends` - inserting the implicit off here would shadow
            // it, because the per-peer key always wins over the
            // template's.
            if peer.default_ipv4_unicast.is_none() && !chain_sets_ipv4(&templates, peer) {
                peer.default_ipv4_unicast = Some(false);
            }
        }
        if out.peers.is_empty() {
            out.unmapped_global.push(
                "no bgp default ipv4-unicast - no peer survived the conversion; \
                 set `default_ipv4_unicast = false` on each peer manually"
                    .to_string(),
            );
        }
    }
    out
}

/// `ip prefix-list NAME [seq N] permit|deny PREFIX [ge G] [le L]` and
/// the IPv6 equivalent `ipv6 prefix-list NAME ...` - both share the
/// same shape (name at index 2).
fn parse_frr_prefix_list(out: &mut ConfigOut, line: &str) {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    // `ip prefix-list NAME ...` and `ipv6 prefix-list NAME ...` share
    // the same shape - the name is at index 2 in both forms.
    let name = tokens[2].to_string();
    let mut idx = 3;
    let mut seq = 10u32;
    if tokens.get(idx) == Some(&"seq") {
        seq = tokens
            .get(idx + 1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(10);
        idx += 2;
    }
    let Some(action) = tokens.get(idx) else {
        return;
    };
    if action != &"permit" && action != &"deny" {
        return;
    }
    let permit = action == &"permit";
    let Some(prefix) = tokens.get(idx + 1) else {
        return;
    };
    let (mut ge, mut le) = (None, None);
    for (i, t) in tokens.iter().enumerate().skip(idx + 2) {
        match *t {
            "ge" => ge = tokens.get(i + 1).and_then(|s| s.parse().ok()),
            "le" => le = tokens.get(i + 1).and_then(|s| s.parse().ok()),
            _ => {}
        }
    }
    out.prefix_lists
        .push((name, seq, permit, prefix.to_string(), ge, le));
}

/// One FRR static-route line - `ip route ...` / `ipv6 route ...` after the
/// `route` keyword, i.e. `tokens[0]` is the destination prefix. The
/// grammar (`staticd/static_vty.c`, `ip_route_cmd` / `ipv6_route_cmd`):
///
/// ```text
/// ip route  <A.B.C.D/M | A.B.C.D A.B.C.D> <GATEWAY | INTERFACE | Null0 | reject | blackhole>
///           [{ tag N | (1-255) | metric N | vrf NAME | label WORD | table N
///            | nexthop-vrf NAME | weight N | color N | bfd ... | segments ... }]
/// ipv6 route X:X::X:X/M [from X:X::X:X/M] <GATEWAY | INTERFACE | Null0>
///           [{ ... the same qualifier set ... }]
/// ```
///
/// A gateway that parses as an address maps onto `next_hop`;
/// `blackhole` and `Null0` map onto the missing `next_hop` (the
/// daemon's `apply_static_route_key` names both spellings); `reject`
/// blackholes too but carries a note (FRR answers with an ICMP
/// unreachable, lr drops silently). The dotted-quad mask form folds
/// into one CIDR prefix. The qualifiers lr has no surface for carry
/// notes; the administrative distance (a bare 1-255 number) maps onto
/// `metric` with a note - FRR's distance ranks the route against every
/// protocol, lr's `metric` ranks within the static protocol only, so a
/// floating static's precedence cannot carry over unchanged.
fn parse_frr_static_route(out: &mut ConfigOut, toks: &[&str], line: &str) {
    // The dotted-quad mask form (`A.B.C.D A.B.C.D`) folds into one CIDR
    // prefix; the helper returns None when the destination is neither
    // a CIDR nor the mask pair.
    let (prefix, gateway_idx) = match static_prefix_with_mask(toks) {
        Some((p, next)) => (p, next),
        None => {
            out.unmapped_global.push(format!(
                "{line} - a static route needs a CIDR destination \
                 (A.B.C.D/M or X:X::X:X/M; the dotted-mask form folds in)"
            ));
            return;
        }
    };
    let mut rest = &toks[gateway_idx..];
    // `from X:X::X:X/M` - the source-specific prefix FRR's
    // `ipv6_route_cmd` accepts between the destination and the
    // gateway. lr has no source-specific routing surface, so it
    // becomes a note and the gateway scan shifts past it.
    if rest.first() == Some(&"from") {
        out.unmapped_global.push(format!(
            "{line} - the source-specific 'from' prefix has no lr \
             equivalent; the destination route alone converts"
        ));
        rest = rest.get(2..).unwrap_or(&[]);
    }
    let Some(gate_tok) = rest.first().copied() else {
        return;
    };
    let mut row = StaticRouteSpec {
        prefix: Some(prefix),
        ..StaticRouteSpec::default()
    };
    let gate = gate_tok.trim_end_matches(';');
    match gate {
        "blackhole" | "Null0" => {
            // The daemon treats a missing next_hop as the blackhole
            // (FRR `Null0` is the same discard, `apply_static_route_key`
            // spells out the parity).
        }
        "reject" => {
            out.unmapped_global.push(format!(
                "{line} - 'reject' blackholes in lr without the ICMP \
                 unreachable FRR sends"
            ));
        }
        _ => {
            if gate.parse::<std::net::IpAddr>().is_ok() {
                row.next_hop = Some(gate.to_string());
            } else {
                // An interface-form gateway (`eth0`, a vlan subinterface,
                // ...) is a reachable direct route in FRR; mapping it onto
                // the missing next_hop would install a blackhole
                // instead. lr's `next_hop` takes an address, so the row
                // is left out and named.
                out.unmapped_global.push(format!(
                    "{line} - the interface-form gateway '{gate}' has no \
                     lr static-route surface (next_hop takes an address); \
                     the route is not converted"
                ));
                return;
            }
        }
    }
    // Qualifier scan. `tag N` maps onto the row's tag; a bare 1-255
    // number is FRR's administrative distance; every other qualifier
    // names a field lr does not model.
    let mut notes: Vec<String> = Vec::new();
    let mut i = 1;
    while i < rest.len() {
        let t = rest[i];
        match t {
            "tag" => match rest.get(i + 1).and_then(|s| s.parse::<u32>().ok()) {
                Some(v) => {
                    row.tag = Some(v);
                    i += 2;
                }
                None => {
                    notes.push(format!("'{t}' without its value"));
                    i += 1;
                }
            },
            "metric" => {
                notes.push(format!(
                    "'metric {}' has no separate lr surface (the static \
                     row's metric ranks within the protocol)",
                    rest.get(i + 1).copied().unwrap_or("?")
                ));
                i += 2;
            }
            "vrf" | "table" | "label" | "nexthop-vrf" | "color" | "profile" => {
                notes.push(format!(
                    "'{t} {}' has no lr static-route surface",
                    rest.get(i + 1).copied().unwrap_or("?")
                ));
                i += 2;
            }
            "weight" => {
                notes.push(format!(
                    "per-nexthop 'weight {}' has no lr surface (one \
                     next hop per row)",
                    rest.get(i + 1).copied().unwrap_or("?")
                ));
                i += 2;
            }
            "bfd" => {
                // `bfd [{multi-hop|source ADDR|profile NAME}]` -
                // liveness-protected gateways cannot carry; consume
                // the keyword arguments so they are not misread as
                // bare distances.
                notes.push("'bfd' protection has no lr static-route surface".into());
                i += 1;
                while matches!(rest.get(i), Some(&"multi-hop" | &"source" | &"profile")) {
                    i += if rest[i] == "source" || rest[i] == "profile" {
                        2
                    } else {
                        1
                    };
                }
            }
            "segments" => {
                notes.push("SRv6 'segments' steering has no lr static-route surface".into());
                i += 2;
            }
            "onlink" => {
                notes.push(
                    "'onlink' (gateway forced onto the interface) \
                            carries no meaning once the interface form itself \
                            does not convert"
                        .into(),
                );
                i += 1;
            }
            other => match other.parse::<u8>() {
                Ok(d) if (1..=255).contains(&d) => {
                    // FRR's administrative distance. lr's `metric` is
                    // the within-protocol ranking half of Preference -
                    // the closest surface, but the cross-protocol
                    // precedence a floating static encodes cannot
                    // carry, so the value maps and the approximation is
                    // named.
                    row.metric = Some(u32::from(d));
                    notes.push(format!(
                        "distance {d} maps onto metric {d} - lr ranks it \
                         within the static protocol, FRR ranks the route \
                         against every protocol"
                    ));
                    i += 1;
                }
                _ => {
                    notes.push(format!("unrecognised qualifier '{other}'"));
                    i += 1;
                }
            },
        }
    }
    // FRR accumulates repeated `ip route PREFIX gw` lines as the
    // nexthops of one multipath route; lr's static row holds one next
    // hop keyed by the prefix, so the first line converts and every
    // further line stays visible as the note it is.
    if out
        .static_routes
        .iter()
        .any(|r| r.prefix.as_deref() == row.prefix.as_deref())
    {
        out.unmapped_global.push(format!(
            "{line} - a second next hop for {} (FRR models the repeats \
             as one multipath route; lr's static row holds one)",
            row.prefix.as_deref().unwrap_or("<unset>")
        ));
        return;
    }
    for n in notes {
        out.unmapped_global
            .push(format!("{line} - {n} (static route still converts)"));
    }
    out.static_routes.push(row);
}

/// Fold the dotted-quad mask form of an FRR static route into one CIDR
/// prefix. `toks` starts at the destination. Returns the folded prefix
/// text and the index of the token *after* the destination - or `None`
/// when the destination is neither a CIDR nor the `A.B.C.D A.B.C.D`
/// mask pair.
fn static_prefix_with_mask(toks: &[&str]) -> Option<(String, usize)> {
    let dest = toks.first()?.trim_end_matches(';');
    if dest.contains('/') {
        return Some((dest.to_string(), 1));
    }
    // `A.B.C.D A.B.C.D` - the second quad is the mask. The route FRR
    // installs covers the destination AND-masked by the mask, with the
    // mask's leading-one count as the length; a mask whose set bits are
    // not one contiguous top run cannot fold into a CIDR length, so
    // such a line is for the caller to note.
    let a: std::net::Ipv4Addr = dest.parse().ok()?;
    let mask_tok = toks.get(1)?;
    let m: std::net::Ipv4Addr = mask_tok.parse().ok()?;
    let mask = u32::from(m);
    let ones = mask.count_ones();
    if mask.trailing_zeros() != 32 - ones {
        return None;
    }
    let net = u32::from(a) & mask;
    let net = std::net::Ipv4Addr::from(net);
    Some((format!("{net}/{ones}"), 2))
}

/// One `ip ospf ...` or `ospfv3 ...` directive inside an FRR `interface IFNAME`
/// block (RFC 2328 section C.1 for v2, RFC 5340 section A.4 / FRR `ospf6d` for
/// v3). `prefix` is the directive stem as it appears in the source (`"ip ospf"`
/// for v2, `"ospfv3"` for v3); `tokens` starts at the keyword after the stem
/// (`cost`, `hello-interval`, ...). The interface row is created on first
/// reference and looked up by name on subsequent lines, so the directives may
/// appear in any order - same shape as FRR's `neighbor` attribute handling
/// above. Per-interface unmapped notes land directly on the row's notes vector
/// and carry the `prefix` so the operator sees whether the gap is on a v2 or v3
/// line.
fn apply_frr_ospf_iface(prefix: &str, iface_name: &str, tokens: &[&str], out: &mut ConfigOut) {
    let Some(keyword) = tokens.first() else {
        return;
    };
    // Find or create the [[ospf.interface]] row for this interface.
    // A `name` match is sufficient - FRR declares each interface once.
    let idx = out
        .ospf_ifaces
        .iter()
        .position(|(spec, _)| spec.name.as_deref() == Some(iface_name));
    let idx = idx.unwrap_or_else(|| {
        out.ospf_ifaces.push((
            OspfIfSpec {
                name: Some(iface_name.to_string()),
                ..OspfIfSpec::default()
            },
            Vec::new(),
        ));
        out.ospf_ifaces.len() - 1
    });
    let (spec, spec_notes) = &mut out.ospf_ifaces[idx];
    match *keyword {
        "cost" => {
            if let Some(v) = tokens.get(1).and_then(|v| v.parse().ok()) {
                spec.cost = Some(v);
            }
        }
        "hello-interval" => {
            if let Some(v) = tokens.get(1).and_then(|v| v.parse().ok()) {
                spec.hello_interval = Some(v);
            }
        }
        "dead-interval" => {
            if let Some(v) = tokens.get(1).and_then(|v| v.parse().ok()) {
                spec.dead_interval = Some(v);
            }
        }
        // FRR `ip ospf retransmit-interval N` /
        // `ipv6 ospf retransmit-interval N` (RFC 2328 Appendix B
        // `RxmtInterval`): whole seconds, mirroring lr's
        // `[[ospf.interface]] rxmt_interval`. A 0 s value carries an
        // unmapped note (lr rejects it as a typo at parse time);
        // a non-numeric value also carries a note so a typo stays
        // visible.
        "retransmit-interval" => match tokens.get(1).and_then(|v| v.parse::<u32>().ok()) {
            Some(secs) if secs > 0 => {
                spec.rxmt_interval = Some(secs);
            }
            Some(_) => {
                spec_notes.push(format!(
                    "{prefix} retransmit-interval 0 - lr rejects 0 s; use a positive value"
                ));
            }
            None => {
                spec_notes.push(format!(
                        "{prefix} retransmit-interval ... - not a whole-seconds value; rxmt_interval not set"
                    ));
            }
        },
        "priority" => {
            if let Some(v) = tokens.get(1).and_then(|v| v.parse().ok()) {
                spec.priority = Some(v);
            }
        }
        "network" => {
            // `ip ospf network broadcast|point-to-point|nbma|...`.
            match tokens.get(1).copied() {
                Some("broadcast") => spec.network_type = Some("broadcast".to_string()),
                Some("point-to-point") => spec.network_type = Some("p2p".to_string()),
                Some(other) => spec_notes.push(format!(
                    "ip ospf network {other} - lr supports broadcast and p2p only"
                )),
                None => {}
            }
        }
        "area" => {
            // `ip ospf area N` - the per-interface area assignment FRR
            // supports as an alternative to `network ... area`. Maps
            // directly onto the [[ospf.interface]] `area` field.
            if let Some(v) = tokens.get(1).and_then(|v| parse_area_id_text(v)) {
                spec.area = Some(v);
            }
        }
        // RFC 5340 section A.3.1: `ospfv3 instance-id N` maps onto the
        // per-interface `instance_id` (the header byte 14 every v3
        // packet of this community carries). Under v2
        // (`ip ospf instance-id`, RFC 6549 multi-instance) lr has no
        // equivalent - the note stays.
        "instance-id" => {
            if prefix == "ospfv3" {
                match tokens.get(1).and_then(|v| v.parse::<u8>().ok()) {
                    Some(id) => spec.instance_id = Some(id),
                    None => spec_notes.push(format!(
                        "{prefix} instance-id ... - not a value in 0..=255; instance_id not set"
                    )),
                }
            } else {
                spec_notes.push(format!(
                    "{prefix} instance-id ... - no lr equivalent (RFC 6549 OSPFv2 multi-instance is out of scope)"
                ));
            }
        }
        // FRR OSPF interface directives with no direct lr equivalent
        // - noted so the operator sees the gap.
        "authentication" | "authentication-key" | "message-digest-key" | "transmit-delay" => {
            spec_notes.push(format!(
                "{prefix} {keyword} ... - no lr equivalent (FRR OSPF interface option)"
            ));
        }
        _ => {
            spec_notes.push(format!("{prefix} {keyword} ... - no lr equivalent"));
        }
    }
}

/// One `area N ...` directive inside an FRR `router ospf` block (RFC
/// 2328 section C.2). `tokens` starts at the area id (the keyword after
/// `area`). FRR spells the area-level stub/NSSA knobs differently
/// from BIRD: `area N stub`, `area N nssa`, `area N default-cost M`,
/// `area N range PREFIX`, `area N export-list ...`. The first three map
/// onto [`OspfAreaSpec`]; the rest are noted.
fn apply_frr_ospf_area(tokens: &[&str], out: &mut ConfigOut) {
    let Some(id_text) = tokens.first() else {
        return;
    };
    let Some(id) = parse_area_id_text(id_text) else {
        return;
    };
    let kind_or_sub = tokens.get(1).copied().unwrap_or("");
    // `area N stub` / `area N nssa` / `area N stub no-summary` /
    // `area N nssa no-summary` - find or create the area row, then
    // flip the kind. A repeat declaration updates the same row.
    let idx = out
        .ospf_areas
        .iter()
        .position(|(spec, _)| spec.id == Some(id));
    let idx = idx.unwrap_or_else(|| {
        out.ospf_areas.push((
            OspfAreaSpec {
                id: Some(id),
                ..OspfAreaSpec::default()
            },
            Vec::new(),
        ));
        out.ospf_areas.len() - 1
    });
    let (spec, notes) = &mut out.ospf_areas[idx];
    match kind_or_sub {
        "stub" => {
            spec.kind = Some("stub".to_string());
            // `area N stub no-summary` - totally stubby.
            if tokens.get(2).copied() == Some("no-summary") {
                spec.no_summary = Some(true);
            }
        }
        "nssa" => {
            spec.kind = Some("nssa".to_string());
            if tokens.get(2).copied() == Some("no-summary") {
                spec.no_summary = Some(true);
            }
        }
        "default-cost" => {
            if let Some(v) = tokens.get(2).and_then(|v| v.parse().ok()) {
                spec.stub_metric = Some(v);
            }
        }
        "range" => {
            notes.push(format!(
                "area {id} range {} - lr has no area-range knob (filter summaries manually)",
                tokens.get(2).copied().unwrap_or("?")
            ));
        }
        "export-list" | "import-list" | "filter-list" => {
            notes.push(format!(
                "area {id} {kind_or_sub} ... - lr has no area-list knob (use a filter block instead)"
            ));
        }
        "" => {
            // `area N` alone - declares the area without policy. The
            // row already exists from the lookup above; nothing to do.
        }
        other => {
            notes.push(format!("area {id} {other} ... - no lr equivalent"));
        }
    }
}

/// Close the open FRR interface block: drop the row if the interface
/// had no OSPF directives at all (a plain `interface IFNAME` block
/// with only `ip address ...` lines is the common case and should not
/// produce an empty `[[ospf.interface]]` table). Rows with only
/// notes (no mapped parameters) are kept - the notes are the
/// operator-facing report.
fn finish_frr_ospf_iface(out: &mut ConfigOut, iface_ctx: &Option<String>) {
    let Some(name) = iface_ctx.as_ref() else {
        return;
    };
    out.ospf_ifaces.retain(|(spec, notes)| {
        spec.name.as_deref() != Some(name.as_str())
            || spec.cost.is_some()
            || spec.hello_interval.is_some()
            || spec.dead_interval.is_some()
            || spec.rxmt_interval.is_some()
            || spec.priority.is_some()
            || spec.network_type.is_some()
            || spec.area.is_some()
            || !notes.is_empty()
    });
}

/// One `neighbor ADDR ...` line in the FRR dialect. `tokens` starts at
/// the attribute (`remote-as`, ...); `negated` marks a `no neighbor`
/// line; `af` is the enclosing `address-family` context, if any.
///
/// Attribute lines may precede `remote-as` (vtysh accepts any order),
/// so every attribute arm materialises the peer on first reference;
/// stubs without a later `remote-as` are dropped with a note by the
/// caller.
fn apply_frr_neighbor(
    out: &mut ConfigOut,
    tokens: &[&str],
    addr: &str,
    negated: bool,
    af: Option<&str>,
) {
    let addr = addr.to_string();
    let rest: Vec<&str> = tokens.to_vec();
    // `remote-as` may ride anywhere on the line - FRR's own output
    // gives it a dedicated line, but hand-written configs combine it
    // with the other attributes (`neighbor A port P remote-as N`).
    // Extract it first so the per-attribute dispatch below only owns
    // the rest; the leading-token arm stays for the common shape.
    // The target is the group's template when the line scopes to a
    // declared peer-group (see `neighbor_target`).
    for (i, t) in rest.iter().enumerate().skip(1) {
        if *t == "remote-as" {
            if let Some(peer) = neighbor_target(out, &addr) {
                peer.peer_as = rest.get(i + 1).and_then(|s| s.parse().ok());
            }
        }
    }
    if negated {
        match rest[0] {
            // `no neighbor X peer-group [PG]` - membership removal:
            // the peer (or nested group) stops inheriting. FRR's own
            // refusal of an unattached member is matched by keeping
            // the (never-set) extends clear.
            "peer-group" => {
                if let Some(target) = neighbor_target(out, &addr) {
                    target.extends = None;
                }
            }
            // `no neighbor ADDR activate` inside `address-family ipv4
            // unicast` is the FRR way of turning implicit IPv4
            // unicast off - lr has the same knob per peer.
            "activate" if af != Some("ipv6-unicast") => {
                if let Some(peer) = neighbor_target(out, &addr) {
                    peer.default_ipv4_unicast = Some(false);
                }
            }
            // The v6 twin cannot map onto the same knob (lr keys
            // families off `mp_families`, which only adds) - visible
            // note instead of a silent no-op.
            "activate" => {
                if let Some(peer) = neighbor_target(out, &addr) {
                    peer.unmapped
                        .push(format!("no neighbor {addr} activate (ipv6-unicast)"));
                }
            }
            // `no neighbor ADDR shutdown` re-enables a peer (FRR's
            // explicit un-shutdown form). lr's default is also "up",
            // but emitting `shutdown = false` preserves the operator's
            // explicit statement so a reload or `config check` shows
            // the source carried the `no` form, and a future reload
            // that flips the source to `shutdown` (without the `no`)
            // lands as `true` rather than `None`.
            "shutdown" => {
                if let Some(peer) = neighbor_target(out, &addr) {
                    peer.shutdown = Some(false);
                }
            }
            // `no neighbor ADDR next-hop-self [force]` - the explicit
            // un-set of the NEXT_HOP policy. `next_hop_self = false`
            // turns an inherited (translated) value back off.
            "next-hop-self" => {
                if let Some(peer) = neighbor_target(out, &addr) {
                    peer.next_hop_self = Some(false);
                    peer.next_hop_self_force = Some(false);
                }
            }
            _ => {
                if let Some(peer) = neighbor_target(out, &addr) {
                    peer.unmapped
                        .push(format!("no neighbor {addr} {}", rest.join(" ")));
                }
            }
        }
        return;
    }
    match rest[0] {
        // `neighbor X peer-group PG` - membership: X inherits PG's
        // settings. lr's `extends` is the same inheritance (the
        // daemon's finalize resolves it most-specific-wins), and a
        // group may join another group (FRR nested peer-groups) the
        // same way. The declaration form - `neighbor PG peer-group`
        // with no trailing word - is the next arm.
        "peer-group" if rest.len() >= 2 => {
            if let Some(target) = neighbor_target(out, &addr) {
                target.extends = Some(rest[1].trim_end_matches(';').to_string());
            }
        }
        // `neighbor PG peer-group` - the declaration. The group's
        // settings live in a `peer-template` block; members reference
        // it through `extends`. A name that earlier lines already
        // materialised as a peer (settings written before the
        // declaration) converts: every key the operator wrote rides
        // along, nothing is lost to the ordering.
        "peer-group" => {
            if let Some(pos) = out
                .peers
                .iter()
                .position(|p| p.remote.as_deref() == Some(addr.as_str()))
            {
                let mut p = out.peers.remove(pos);
                p.name = Some(format!("peer-group-{addr}"));
                out.peer_templates.push((addr.clone(), p));
            } else if !out.peer_templates.iter().any(|(n, _)| *n == addr) {
                out.peer_templates.push((
                    addr.clone(),
                    PeerOut {
                        name: Some(format!("peer-group-{addr}")),
                        ..PeerOut::default()
                    },
                ));
            }
        }
        "remote-as" => {
            if let Some(peer) = neighbor_target(out, &addr) {
                peer.peer_as = rest.get(1).and_then(|s| s.parse().ok());
            }
        }
        "password" => {
            if let Some(peer) = neighbor_target(out, &addr) {
                // `password 0 SECRET` (cleartext) maps; type 7 is
                // encrypted and cannot be converted.
                match rest.get(1) {
                    Some(&"0") if rest.len() >= 3 => {
                        peer.md5_key = Some(rest[2..].join(" "));
                    }
                    Some(&"7") => peer
                        .unmapped
                        .push(format!("neighbor {addr} password 7 (encrypted)")),
                    Some(secret) => peer.md5_key = Some(secret.to_string()),
                    None => {}
                }
            }
        }
        "update-source" => {
            if let Some(peer) = neighbor_target(out, &addr) {
                peer.local_address = rest.get(1).map(|s| s.to_string());
            }
        }
        // `neighbor ADDR port N` - the TCP port for the active
        // connection; lr keeps it in `remote` as ADDR:PORT. A
        // non-numeric port would produce an unloadable `remote`, so
        // it is noted instead of emitted.
        "port" => {
            if let Some(peer) = neighbor_target(out, &addr) {
                match rest.get(1) {
                    Some(p) if p.parse::<u16>().is_ok() => {
                        peer.remote_port = Some(p.to_string());
                    }
                    Some(p) => peer
                        .unmapped
                        .push(format!("neighbor {addr} port {p} (invalid port)")),
                    None => {}
                }
            }
        }
        "ebgp-multihop" => {
            if let Some(peer) = neighbor_target(out, &addr) {
                peer.unmapped
                    .push(format!("neighbor {addr} {}", rest.join(" ")));
            }
        }
        "shutdown" => {
            // FRR `neighbor ADDR shutdown` - the peer is administratively down.
            // RFC 4486 section 3 / RFC 8203 section 2 say a session that was
            // already Established would be torn down with a Cease NOTIFICATION
            // carrying subcode 2 "Administrative Shutdown"; lr's daemon
            // additionally keeps the connector passive and refuses inbound SYNs
            // (see `crates/lr-cli/tests/daemon_peer_shutdown.rs`).
            // `neighbor ADDR shutdown message MSG...` (RFC 8203) and the
            // `rtt`/`count` qualifiers are accepted but not modelled - the
            // converter strips them.
            if let Some(peer) = neighbor_target(out, &addr) {
                peer.shutdown = Some(true);
            }
        }
        "bfd" => {
            if let Some(peer) = neighbor_target(out, &addr) {
                peer.bfd = Some(true);
            }
        }
        // FRR `neighbor ADDR next-hop-self [force]` - the per-neighbor
        // NEXT_HOP policy. The plain form rewrites the advertised
        // NEXT_HOP to the local address except for iBGP-learned routes
        // toward an internal peer; `force` covers those too. The `no`
        // form (handled with the negated lines below) turns it back
        // off. Both flags are set for `force` - the daemon's finalize
        // fails closed on force without self.
        "next-hop-self" => {
            if let Some(peer) = neighbor_target(out, &addr) {
                let force = rest
                    .get(1)
                    .map(|t| t.trim_end_matches(';') == "force")
                    .unwrap_or(false);
                peer.next_hop_self = Some(true);
                // Only the `force` qualifier carries the bit - the
                // plain form leaves it unset instead of an explicit
                // `false` the rendered DSL would carry around.
                if force {
                    peer.next_hop_self_force = Some(true);
                }
            }
        }
        // FRR `neighbor ADDR attribute-unchanged [as-path] [med]
        // [next-hop]`: only the next-hop qualifier has an lr knob
        // (`next_hop_preserve`). A line that also freezes as-path or
        // med has no single-key equivalent - noted instead of being
        // silently narrowed to the next-hop half.
        "attribute-unchanged" => {
            let quals: Vec<&str> = rest
                .iter()
                .skip(1)
                .map(|t| t.trim_end_matches(';'))
                .collect();
            let next_hop_only =
                quals.len() == 1 && (quals[0] == "next-hop" || quals[0] == "nexthop");
            if let Some(peer) = neighbor_target(out, &addr) {
                if next_hop_only {
                    peer.next_hop_preserve = Some(true);
                } else {
                    peer.unmapped.push(format!(
                        "neighbor {addr} attribute-unchanged {} (only the next-hop \
                         qualifier maps; as-path/med stay unchanged only on FRR)",
                        quals.join(" ")
                    ));
                }
            }
        }
        "route-map" => {
            if let Some(peer) = neighbor_target(out, &addr) {
                let (name, dir) = (rest.get(1).copied(), rest.get(2).copied());
                match (name, dir) {
                    (Some(n), Some("in")) => peer.import = Some(n.to_string()),
                    (Some(n), Some("out")) => peer.export = Some(n.to_string()),
                    _ => {}
                }
            }
        }
        "activate" => {
            // IPv4 unicast is active by default in lr (FRR parity).
            // `neighbor ADDR activate` inside `address-family ipv6
            // unicast` adds the v6 family; inside `address-family ipv4
            // unicast` it is the explicit re-activation under `no bgp
            // default ipv4-unicast` (lr's per-peer
            // `default_ipv4_unicast` knob); a bare activate (router
            // context) changes nothing.
            if af == Some("ipv6-unicast") {
                if let Some(peer) = neighbor_target(out, &addr) {
                    if !peer.families.iter().any(|f| f == "ipv6-unicast") {
                        peer.families.push("ipv6-unicast".to_string());
                    }
                }
            } else if af == Some("ipv4-unicast") {
                if let Some(peer) = neighbor_target(out, &addr) {
                    peer.default_ipv4_unicast = Some(true);
                }
            }
        }
        // FRR `neighbor ADDR route-reflector-client` (RFC 4456 section 3):
        // mark the peer as an RR client. FRR only allows this inside
        // an `address-family` block; lr scopes it per-peer (the
        // family-agnostic form), so the directive maps regardless of
        // the active AF context - a v6-only RR client carries the
        // same per-peer flag. The local speaker's reflector
        // enablement comes from `bgp cluster-id` (mapped above) or
        // falls back to the local BGP identifier (RFC 4456 section 10).
        "route-reflector-client" => {
            if let Some(peer) = neighbor_target(out, &addr) {
                peer.route_reflector_client = Some(true);
            }
        }
        _ => {
            if let Some(peer) = neighbor_target(out, &addr) {
                peer.unmapped
                    .push(format!("neighbor {addr} {}", rest.join(" ")));
            }
        }
    }
}

/// Find the peer for `addr`, materialising a stub on first reference
/// (FRR lets attribute lines precede `remote-as`; the stub is dropped
/// with a note by the caller when `remote-as` never arrives).
fn peer_for_or_create<'a>(out: &'a mut ConfigOut, addr: &str) -> Option<&'a mut PeerOut> {
    if out.peers.iter().all(|p| p.remote.as_deref() != Some(addr)) {
        out.peers.push(PeerOut {
            remote: Some(addr.to_string()),
            name: Some(format!("neighbor-{addr}")),
            ..PeerOut::default()
        });
    }
    out.peers
        .iter_mut()
        .find(|p| p.remote.as_deref() == Some(addr))
}

/// The target a `neighbor <word> ...` line writes to: the declared
/// peer-group's template when `<word>` names one (FRR: a group-scoped
/// setting applies to every member - the members pull it in through
/// `extends`, which the daemon's finalize resolves with the same
/// most-specific-wins merge BIRD's `from` inheritance performs), the
/// peer itself otherwise. A name that no `neighbor WORD peer-group`
/// line declared is a plain peer, exactly FRR's own split.
fn neighbor_target<'a>(out: &'a mut ConfigOut, addr: &str) -> Option<&'a mut PeerOut> {
    if out.peer_templates.iter().any(|(n, _)| n == addr) {
        return out
            .peer_templates
            .iter_mut()
            .find(|(n, _)| n == addr)
            .map(|(_, p)| p);
    }
    peer_for_or_create(out, addr)
}

/// Resolve the peer-group `extends` edges after the whole file is
/// scanned (a membership line may name a group declared later, and a
/// group may join a group - FRR nested peer-groups). Two edges cannot
/// be rendered: a membership naming a group the file never declared
/// (the daemon's finalize fails closed on unknown peer-templates), and
/// a chain that reaches itself (finalize rejects extends cycles). Each
/// drops its edge with a note - the converter's never-silent contract,
/// the same resolution the BIRD side runs over `from TEMPLATE`.
fn resolve_frr_peer_groups(out: &mut ConfigOut) {
    let names: Vec<String> = out.peer_templates.iter().map(|(n, _)| n.clone()).collect();
    for peer in out
        .peers
        .iter_mut()
        .chain(out.peer_templates.iter_mut().map(|(_, p)| p))
    {
        if let Some(target) = peer.extends.clone() {
            if !names.iter().any(|n| n == &target) {
                peer.unmapped.push(format!(
                    "peer-group {target} (referenced but never declared; membership dropped)"
                ));
                peer.extends = None;
            }
        }
    }
    // Cycle break: walk each template's chain; the template whose own
    // chain revisits a name drops the edge that closes the loop. One
    // dropped edge breaks every walk through it (peers walk into the
    // templates only after this pass, so their chains cannot cycle).
    for idx in 0..out.peer_templates.len() {
        let mut visited: Vec<String> = Vec::new();
        let mut name = out.peer_templates[idx].1.extends.clone();
        let mut cycle = false;
        while let Some(current) = name {
            if visited.iter().any(|v| v == &current) {
                cycle = true;
                break;
            }
            visited.push(current.clone());
            name = match out.peer_templates.iter().find(|(n, _)| *n == current) {
                Some((_, t)) => t.extends.clone(),
                None => break,
            };
        }
        if cycle {
            if let Some(dropped) = out.peer_templates[idx].1.extends.take() {
                out.peer_templates[idx].1.unmapped.push(format!(
                    "peer-group {dropped} (the extends chain reaches itself; membership dropped)"
                ));
            }
        }
    }
}

/// The remote-as a peer starts sessions with: its own `remote-as`
/// line, or the first one its peer-group chain carries (FRR: members
/// inherit the group's AS; a member with its own line keeps it - the
/// per-peer key wins over the template, exactly what the daemon's
/// merge does at load time).
fn chain_peer_as(templates: &[(String, PeerOut)], peer: &PeerOut) -> Option<u32> {
    if let Some(asn) = peer.peer_as {
        return Some(asn);
    }
    let mut name = peer.extends.as_deref();
    let mut hops = 0;
    while let Some(current) = name {
        let (_, template) = templates.iter().find(|(n, _)| n == current)?;
        if let Some(asn) = template.peer_as {
            return Some(asn);
        }
        name = template.extends.as_deref();
        hops += 1;
        if hops > templates.len() {
            return None;
        }
    }
    None
}

/// True when the peer's peer-group chain already decided the IPv4
/// unicast family (`neighbor PG activate` / `no neighbor PG activate`
/// inside the address-family block): the per-peer implicit-off the
/// `no bgp default ipv4-unicast` post-pass inserts would shadow the
/// group's explicit value, because a per-peer key always wins over the
/// template's.
fn chain_sets_ipv4(templates: &[(String, PeerOut)], peer: &PeerOut) -> bool {
    let mut name = peer.extends.as_deref();
    let mut hops = 0;
    while let Some(current) = name {
        let Some((_, template)) = templates.iter().find(|(n, _)| n == current) else {
            return false;
        };
        if template.default_ipv4_unicast.is_some() {
            return true;
        }
        name = template.extends.as_deref();
        hops += 1;
        if hops > templates.len() {
            return false;
        }
    }
    false
}

/// `redistribute <proto> [metric M] [route-map NAME]` - FRR's
/// inter-protocol pipe. The target engine depends on the active
/// router context: `bgp` inside `router bgp`, `ospf`/`ospf3` inside
/// `router ospf`/`ospfv3`. Sources `bgp`/`ospf`/`ospf3`/`babel`/
/// `static`/`connected` map onto lr's `[[redistribute]]` (the
/// daemon's injection surface - `static`/`connected` ride
/// `install_static`/`install_connected`, BIRD `redistribute static` /
/// `redistribute direct` and FRR `redistribute static` /
/// `redistribute connected` parity); `kernel`/`rip`/`isis` carry
/// unmapped notes (the daemon has no injection surface for the
/// kernel RIB or for protocols it does not run). `metric M` carries
/// through; `route-map NAME` is
/// recorded into `out.pending_redistribute_route_maps` for the
/// post-pass that runs after the whole file is scanned (FRR allows
/// forward references) - see `resolve_redistribute_route_maps` for the
/// shapes it can map onto the pipe's `allow` list and the unmapped
/// notes it emits when it cannot.
///
/// `tokens` is the slice after the `redistribute` keyword (`PROTO
/// [metric M] [route-map NAME]`); `line` is the original (trimmed)
/// line for the unmapped note. The `in_router_*` flags describe the
/// active stanza - exactly one is true at any call site (the caller's
/// `if tokens.len() >= 2` guard ensures we never see a bare
/// `redistribute` with no protocol).
fn apply_frr_redistribute(
    out: &mut ConfigOut,
    tokens: &[&str],
    in_router_bgp: bool,
    in_router_ospf: bool,
    router_ospf_v3: bool,
    line: &str,
) {
    let proto = tokens[0];
    // Resolve the target engine from the active router context. FRR
    // lets `redistribute` appear at the router-bgp level (defaulting
    // to IPv4 unicast) or inside an `address-family ...` block; both
    // map to the same target (`bgp`). Inside `router ospf` the target
    // is `ospf`; inside `router ospfv3` it is `ospf3` (the daemon's
    // spelling - the engine name stays `ospf` either way).
    let target = if in_router_bgp {
        Some("bgp")
    } else if in_router_ospf {
        if router_ospf_v3 {
            Some("ospf3")
        } else {
            Some("ospf")
        }
    } else {
        // `redistribute` outside a router stanza - likely a config
        // error or a context the converter does not track (e.g. a
        // vendor extension). Note and bail.
        out.unmapped_global.push(format!(
            "{line} - outside a router bgp/ospf context; not mapped"
        ));
        return;
    };
    // Map the source protocol onto lr's daemon naming. `connected`
    // (interface network prefixes the daemon enumerates from
    // `getifaddrs`) and `static` (operator `[[static.route]]` table)
    // both map onto lr's `[[redistribute]] source` columns since the
    // daemon's `install_connected` / `install_static` push the routes
    // through any matching pipe (BIRD `redistribute direct` /
    // `redistribute static` and FRR `redistribute connected` /
    // `redistribute static` parity). `kernel` (the kernel RIB - i.e.
    // routes installed by another daemon or by `ip route add`) is a
    // distinct concept that lr does not have an injection surface for;
    // `rip`, `isis` are protocols the daemon does not run. Each lands
    // an unmapped note so the operator sees the gap.
    let source = match proto {
        "bgp" => Some("bgp"),
        "ospf" | "ospfv2" => Some("ospf"),
        "ospf3" | "ospfv3" => Some("ospf3"),
        "babel" => Some("babel"),
        "connected" | "direct" => Some("connected"),
        "static" => Some("static"),
        _ => {
            out.unmapped_global.push(format!(
                "{line} - lr has no daemon injection surface for source '{proto}' \
                 (kernel RIB or unsupported protocol); not mapped"
            ));
            return;
        }
    };
    let Some(source) = source else { return };
    let Some(target) = target else { return };
    // Walk the optional qualifiers: `metric M` and `route-map NAME`.
    // FRR accepts at most one `route-map NAME` per `redistribute`
    // (the route-map name is what the post-pass resolves against
    // `out.route_maps` and `out.prefix_lists`); a missing name after
    // the keyword is a config error in FRR and we record nothing.
    let mut metric: Option<u32> = None;
    let mut route_map: Option<String> = None;
    let mut i = 1;
    while i < tokens.len() {
        match tokens[i] {
            "metric" => {
                if let Some(v) = tokens.get(i + 1) {
                    metric = v.parse().ok();
                    if metric.is_none() {
                        out.unmapped_global.push(format!(
                            "{line} - bad metric '{v}' (expected u32); metric dropped"
                        ));
                    }
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "route-map" => {
                if let Some(name) = tokens.get(i + 1) {
                    // Defer to `resolve_redistribute_route_maps` so the
                    // route-map and prefix-list definitions can appear
                    // later in the file than this `redistribute` line
                    // (FRR allows forward references). Only the last
                    // `route-map NAME` on this line survives - matching
                    // FRR's own "last write wins" for repeated
                    // qualifiers on one line.
                    route_map = Some(name.to_string());
                    i += 2;
                } else {
                    i += 1;
                }
            }
            // FRR also accepts `metric-type (1|2|external|type-1|...)`
            // for OSPF targets and a few other knobs - none map onto
            // lr's [[redistribute]] today. Skip the value token if
            // the next token does not look like another keyword.
            _ => i += 1,
        }
    }
    // Track the extra engine the daemon needs to run so render can
    // emit `protocol = "bgp,ospf"` (or `bgp,babel`). `bgp` is the
    // converter's baseline; OSPF (any version) is one engine name;
    // babel is another. The source engine is always the "extra" one
    // relative to the target (a bgp->bgp pipe needs nothing extra).
    let source_engine = match source {
        "bgp" => None,
        "ospf" | "ospf3" => Some("ospf"),
        "babel" => Some("babel"),
        _ => None,
    };
    let target_engine = match target {
        "bgp" => None,
        "ospf" | "ospf3" => Some("ospf"),
        _ => None,
    };
    for eng in [source_engine, target_engine].into_iter().flatten() {
        if !out.redistribute_engines.iter().any(|e| e == eng) {
            out.redistribute_engines.push(eng.to_string());
        }
    }
    out.redistributes.push(RedistributeSpec {
        source: Some(source.to_string()),
        target: Some(target.to_string()),
        metric,
        tag: None,
        allow: Vec::new(),
    });
    // Hand the route-map reference to the post-pass along with the
    // index of the spec we just pushed; the post-pass runs after the
    // whole file is scanned so the route-map and prefix-list tables
    // are complete (FRR allows forward references).
    if let Some(name) = route_map {
        let idx = out.redistributes.len() - 1;
        out.pending_redistribute_route_maps
            .push((idx, name, line.to_string()));
    }
}

/// Resolve every `redistribute ... route-map NAME` recorded by
/// `apply_frr_redistribute` against the parsed `route_maps` and
/// `prefix_lists` tables. FRR allows the route-map and prefix-list
/// definitions to appear after the `redistribute` line, so this pass
/// runs once the whole file has been scanned (and after the existing
/// route-map reference-validation pass that clears dangling
/// `match_prefix` / `match_as_path` / `match_community` references).
///
/// A route-map lands on the pipe's `allow` list when every entry is
/// `permit`, has only `match ip address prefix-list NAME` (no
/// as-path / community match, no set clause, no unmapped tail), and
/// every referenced prefix-list contains only `permit` rows whose
/// `le` equals the family's max prefix length (32 for v4, 128 for v6)
/// and whose `ge` is unset - that is the only shape whose FRR
/// semantics ("any prefix inside one of these networks") matches
/// `RedistributionPipe::matches`'s bit-level containment check
/// against `allow`. Any richer shape (deny entries, `ge` ranges,
/// exact-match rows, set clauses, as-path / community matches) would
/// silently change behaviour if flattened into `allow`, so it
/// carries an unmapped note describing what was lost instead.
fn resolve_redistribute_route_maps(out: &mut ConfigOut) {
    // Take ownership so we can borrow `out.redistributes` mutably in
    // the loop without a second mutable borrow of the side-channel.
    let pending = std::mem::take(&mut out.pending_redistribute_route_maps);
    for (idx, rm_name, line) in pending {
        // `apply_frr_redistribute` always pushes the spec before the
        // side-channel triple, so the index is in range by
        // construction. Guard anyway in case future edits reorder
        // the pushes.
        let Some(spec) = out.redistributes.get_mut(idx) else {
            continue;
        };
        let entries: Vec<&RouteMapRow> = out
            .route_maps
            .iter()
            .filter(|r| r.name == rm_name)
            .collect();
        if entries.is_empty() {
            out.unmapped_global.push(format!(
                "{line} - route-map {rm_name} not defined; route-map dropped"
            ));
            continue;
        }
        // Reject any route-map shape whose semantics is richer than
        // `allow`. Each check collects one human-readable reason; the
        // note lists every reason so the operator sees the full gap.
        let mut reasons: Vec<&'static str> = Vec::new();
        if entries.iter().any(|e| !e.permit) {
            reasons.push("route-map has deny entries");
        }
        if entries.iter().any(|e| e.match_prefix.is_none()) {
            reasons.push("route-map entries without `match ip address prefix-list`");
        }
        if entries
            .iter()
            .any(|e| e.match_as_path.is_some() || e.match_community.is_some())
        {
            reasons.push("route-map has as-path/community matches");
        }
        if entries.iter().any(|e| {
            e.set_local_pref.is_some()
                || e.set_med.is_some()
                || e.set_tag.is_some()
                || e.set_next_hop.is_some()
                || e.prepend.is_some()
                || e.add_community.is_some()
        }) {
            reasons.push("route-map has set clauses");
        }
        if entries.iter().any(|e| !e.unmapped.is_empty()) {
            reasons.push("route-map has unmapped clauses");
        }
        if !reasons.is_empty() {
            out.unmapped_global.push(format!(
                "{line} - route-map {rm_name} cannot be translated to the redistribute \
                 allow list ({}); route-map dropped",
                reasons.join(", ")
            ));
            continue;
        }
        // Collect the prefix-list names this route-map references
        // (every entry has `match_prefix = Some(...)` after the
        // checks above, but the validation pass earlier may have
        // cleared a dangling `match_prefix` to `None` and pushed an
        // `unmapped` note - that surfaced as "route-map has unmapped
        // clauses" above, so we never reach this branch with a
        // cleared match).
        let pl_names: Vec<&str> = entries
            .iter()
            .filter_map(|e| e.match_prefix.as_deref())
            .collect();
        let mut allow_prefixes: Vec<String> = Vec::new();
        let mut pl_reasons: Vec<String> = Vec::new();
        for pl_name in pl_names {
            let pl_entries: Vec<&PrefixListRow> = out
                .prefix_lists
                .iter()
                .filter(|(n, _, _, _, _, _)| *n == pl_name)
                .collect();
            if pl_entries.is_empty() {
                pl_reasons.push(format!("prefix-list {pl_name} not defined"));
                continue;
            }
            for (_, _, permit, prefix, ge, le) in &pl_entries {
                if !permit {
                    pl_reasons.push(format!("prefix-list {pl_name} has deny entries"));
                    continue;
                }
                // `RedistributionPipe::matches` is bit-level
                // containment, which is FRR's `permit PREFIX le MAX`
                // semantics (any prefix inside the network). FRR's
                // bare `permit PREFIX` (no `le`) is *exact-match*
                // and would change behaviour if flattened into
                // `allow`; `ge` ranges are also stricter than
                // containment. Only the all-`le MAX` / no-`ge` shape
                // is a faithful translation.
                let is_v4 = !prefix.contains(':');
                let max_plen: u8 = if is_v4 { 32 } else { 128 };
                if ge.is_some() || *le != Some(max_plen) {
                    pl_reasons.push(format!(
                        "prefix-list {pl_name} has ge/le qualifier (only `le {max_plen}` is supported)"
                    ));
                    continue;
                }
                allow_prefixes.push(prefix.clone());
            }
        }
        if !pl_reasons.is_empty() {
            out.unmapped_global.push(format!(
                "{line} - route-map {rm_name} references prefix-lists that cannot be \
                 translated ({}); route-map dropped",
                pl_reasons.join(", ")
            ));
            continue;
        }
        // Success: deduplicate (a route-map may legitimately list the
        // same prefix-list twice, and a prefix-list may carry the
        // same prefix in two rows - FRR evaluates both, but `allow`
        // is a set membership check) and write into the spec.
        if !allow_prefixes.is_empty() {
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            for p in allow_prefixes {
                if seen.insert(p.clone()) {
                    spec.allow.push(p);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// IR construction and DSL rendering
// ---------------------------------------------------------------------------

/// A peer's reviewable label: the stanza name when BIRD/FRR gave it
/// one, else the remote address - enough context to find the peer an
/// unmapped note belongs to.
fn peer_label(peer: &PeerOut) -> String {
    peer.name
        .clone()
        .or_else(|| peer.remote.clone())
        .unwrap_or_else(|| "<unnamed>".to_string())
}

/// Build the daemon IR from a converted config: every mapped source
/// field lands in one [`DaemonConfig`]. The IR is built on
/// [`DaemonConfig::with_defaults`] - the same defaults the daemon
/// seeds its own parse with and the same base `config_dsl::to_dsl`
/// diffs against - so the rendered DSL carries exactly the mapping:
/// a source knob the converter leaves unset renders to nothing (the
/// daemon's shipped default stands, as it did before), while an
/// explicit off/zero posture the source carries renders as the key
/// that says so, instead of falling back to the shipped default.
///
/// Returns the IR plus every unmapped note (source lines with no lr
/// equivalent, failed filter translations, `lr:` directives that do
/// not resolve). Callers surface the notes instead of applying them:
/// [`render_dsl`] writes them as `# UNMAPPED:` comments, compat mode
/// turns them into startup warnings. A note is never a silent drop.
///
/// `Err` is the fail-loud path: a source value the daemon's schema
/// cannot honour (a hold time past the RFC 4271 section 4.2 65535-second
/// ceiling, say) aborts the conversion - the same load failure the
/// rendered config would have produced under the daemon's loader,
/// instead of silently running with a substituted default.
fn to_daemon_config(out: &ConfigOut) -> Result<(DaemonConfig, Vec<String>), String> {
    let mut cfg = DaemonConfig::with_defaults();
    let mut notes: Vec<String> = Vec::new();

    // Static bgp globals first; `lr:` directives apply after them so a
    // directive wins the last-write race, exactly as the emitted keys
    // ordered them before.
    if let Some(asn) = out.local_as {
        cfg.local_as = asn;
    }
    if let Some(rid) = &out.router_id {
        cfg.router_id = rid.clone();
    }
    if !out.networks.is_empty() {
        cfg.networks = out.networks.clone();
    }
    // BIRD has no RFC 8212 gate - its BGP imports every route a peer
    // sends unless a filter says otherwise, so a BIRD conversion runs
    // lr's `accept-all` mode (the RFC 8212 Appendix A insecure
    // deviation) or the converted config would silently drop routes
    // the source accepted. An FRR conversion follows the source's
    // profile instead: the traditional profile (FRR's default, and
    // what a config without `frr defaults` runs) keeps the
    // `bgp ebgp-requires-policy` gate on - exactly lr's own
    // `rfc8212` default, so no override is emitted - and
    // `frr defaults datacenter` / `no bgp ebgp-requires-policy`
    // flips it to `accept-all`. Per-peer maps, explicit or generated,
    // still apply in either mode, so `import none` conversions keep
    // their deny-all behaviour and a peer with a route-map in one
    // direction keeps the other direction's gate, as FRR does (the
    // import and export policy requirements are enforced
    // independently, bgpd/bgp_route.c).
    if out.ebgp_policy_accept_all {
        cfg.ebgp_policy = "accept-all".to_string();
    }
    if out.enforce_first_as == Some(true) {
        // Dialect default: FRR runs `bgp enforce-first-as` on, BIRD
        // has no such check. Set only when the source dialect differs
        // from the lr default (off).
        cfg.enforce_first_as = true;
    }
    if let Some(cidr) = &out.route_reflector_cluster_id {
        // FRR `bgp cluster-id` / BIRD `route reflector cluster_id` -
        // already validated to parse as an IPv4 dotted-quad at the
        // parse site.
        cfg.route_reflector_cluster_id = Some(cidr.clone());
    }
    // A translated redistribute whose source engine is not bgp needs
    // the daemon to run that engine too - otherwise `finalize`
    // rejects the pipe with "the daemon does not run the <engine>
    // engine". Set `protocol` so the generated config is loadable
    // as-is. The list is de-duplicated and keeps `bgp` first so a
    // BGP-only config stays at the converter's default. The emitted
    // DSL carries the `protocol` statement, so a load of the
    // generated text spells the set the same way this IR assignment
    // does.
    if !out.redistribute_engines.is_empty() {
        let mut engines: Vec<&str> = vec!["bgp"];
        for eng in &out.redistribute_engines {
            if eng != "bgp" && !engines.contains(&eng.as_str()) {
                engines.push(eng.as_str());
            }
        }
        cfg.protocol = engines.join(",");
        cfg.protocol_explicit = true;
    }
    // Global `lr:` directives resolve against the shared key dispatch
    // (top-level keys vs the bgp section, see [`directive_resolve`]);
    // unknown keys or bad values stay visible as notes.
    for d in &out.ext_global {
        if let Err(note) = directive_apply(&mut cfg, d, DirScope::Global) {
            notes.push(note);
        }
    }
    notes.extend(out.unmapped_global.iter().cloned());

    // lr prefix-lists evaluate in document order - build them sorted
    // by their source sequence number.
    let mut prefix_lists = out.prefix_lists.clone();
    prefix_lists.sort_by_key(|(_, seq, _, _, _, _)| *seq);
    for (name, _seq, permit, prefix, ge, le) in &prefix_lists {
        cfg.prefix_lists.push(PrefixListSpec {
            name: name.clone(),
            prefix: prefix.clone(),
            permit: Some(*permit),
            ge: *ge,
            le: *le,
        });
    }
    for list in &out.as_path_lists {
        cfg.as_path_lists.push(AsPathListSpec {
            name: list.name.clone(),
            pattern: list.pattern.clone(),
            permit: Some(list.permit),
        });
    }
    for list in &out.community_lists {
        cfg.community_lists.push(CommunityListSpec {
            name: list.name.clone(),
            communities: list.communities.clone(),
            permit: Some(list.permit),
        });
    }
    for row in &out.route_maps {
        cfg.route_maps.push(RouteMapSpec {
            name: row.name.clone(),
            entry: row.entry,
            permit: Some(row.permit),
            match_prefix: row.match_prefix.clone(),
            match_as_path: row.match_as_path.clone(),
            match_community: row.match_community.clone(),
            set_local_pref: row.set_local_pref,
            set_med: row.set_med,
            set_next_hop: row.set_next_hop.clone(),
            set_tag: row.set_tag,
            prepend: row.prepend.clone(),
            add_community: row.add_community.clone(),
            ..Default::default()
        });
        for note in &row.unmapped {
            notes.push(format!(
                "route-map '{}' entry {}: {note}",
                row.name, row.entry
            ));
        }
    }
    // Generated policies: the deny-all route-maps the BIRD
    // `import|export none` mappings reference.
    let generated: Vec<&str> = ["translate-import-deny", "translate-export-deny"]
        .into_iter()
        .filter(|tag| {
            out.peers
                .iter()
                .any(|p| p.import.as_deref() == Some(*tag) || p.export.as_deref() == Some(*tag))
        })
        .collect();
    for tag in generated {
        cfg.route_maps.push(RouteMapSpec {
            name: tag.to_string(),
            entry: 10,
            permit: Some(tag.ends_with("permit")),
            ..Default::default()
        });
    }
    // BIRD `roa table` entries carry over as `roa` blocks - the
    // translated filters' `roa.state` checks and the daemon's
    // `roa_validate` both read the same store.
    for row in &out.roas {
        cfg.roas.push(RoaSpec {
            prefix: Some(row.prefix.clone()),
            max_length: row.max_length,
            asn: Some(row.asn),
        });
    }
    // BIRD `protocol babel` interface parameters (D14.2).
    for (spec, spec_notes) in &out.babel_ifaces {
        cfg.babel_interfaces.push(spec.clone());
        for n in spec_notes {
            notes.push(format!(
                "babel interface {}: {n}",
                spec.name.as_deref().unwrap_or("<unnamed>")
            ));
        }
    }
    // OSPF areas and interfaces captured from BIRD `protocol ospf` or
    // FRR `router ospf` / `interface IFNAME` blocks (RFC 2328 section C /
    // RFC 5340 section A.4).
    for (spec, spec_notes) in &out.ospf_areas {
        cfg.ospf_areas.push(spec.clone());
        for n in spec_notes {
            notes.push(format!(
                "ospf area {}: {n}",
                spec.id
                    .map(|i| i.to_string())
                    .unwrap_or_else(|| "<unset>".into())
            ));
        }
    }
    for (spec, spec_notes) in &out.ospf_ifaces {
        cfg.ospf_interfaces.push(spec.clone());
        for n in spec_notes {
            notes.push(format!(
                "ospf interface {}: {n}",
                spec.name.as_deref().unwrap_or("<unnamed>")
            ));
        }
    }
    // Translated BIRD filters - the body rides the IR verbatim (the
    // DSL emitter writes it between braces byte-exact). Filters that
    // could not be translated faithfully stay visible: silently
    // re-filtering a route policy is worse than a gap.
    for f in &out.filters {
        cfg.filters.push(FilterSpec {
            name: Some(f.name.clone()),
            body: Some(f.body.clone()),
            description: None,
        });
    }
    for (name, filter_notes) in &out.failed_filters {
        notes.push(format!(
            "filter {name} not translated - {}",
            filter_notes.join("; ")
        ));
    }
    // FRR `aggregate-address ... [summary-only] [as-set]` (RFC 4271
    // section 9.2.2.2) and `network PREFIX route-map NAME` (RFC 4271
    // section 9.1.2.1 - issue #92, defects.txt L75): the parse side already
    // built the daemon's own spec shapes - clone them across. The
    // route-map name is resolved by the daemon's finalize step
    // (fail-closed on typos).
    for agg in &out.aggregates {
        cfg.aggregates.push(agg.clone());
    }
    for nr in &out.network_route_maps {
        cfg.network_route_maps.push(nr.clone());
    }
    // FRR `ip route` / `ipv6 route` - the parse side built the
    // daemon's own `static.route` rows (prefix, next_hop, metric,
    // tag); the daemon's finalize validates each row (bad prefix,
    // family mismatch) exactly as a hand-written one.
    for route in &out.static_routes {
        cfg.static_routes.push(route.clone());
    }
    // FRR `redistribute <proto> [metric M] [route-map NAME]` (inside
    // `router bgp` / `router ospf`/`ospfv3`): the daemon's
    // redistribute schema, `allow` already resolved by
    // `resolve_redistribute_route_maps`.
    for rd in &out.redistributes {
        cfg.redistributes.push(rd.clone());
    }

    for peer in &out.peers {
        let spec = peer_out_to_spec(peer)?;
        cfg.peers.push(spec);
        // Peer-scoped `lr:` directives resolve against the peer key
        // schema through the shared dispatch (which targets the last
        // pushed peer); unknown keys or bad values stay visible as
        // notes.
        collect_peer_notes(&mut cfg, &mut notes, peer);
    }
    // BIRD `template bgp` stanzas render as `peer-template` blocks -
    // peers reference them through `extends`, which the daemon's
    // finalize resolves with the same most-specific-wins merge the
    // BIRD-side `from` inheritance performs. The templates take the
    // same unmapped-note surface as peers so a gap inside a template
    // is as visible as one inside a peer.
    for (name, peer) in &out.peer_templates {
        let mut spec = peer_out_to_spec(peer)?;
        // The template's own name key is the block identity, not a
        // per-peer field.
        spec.name = None;
        let section = format!("peer-template.{name}");
        cfg.peer_templates.insert(name.clone(), spec);
        collect_template_notes(&mut cfg, &mut notes, &section, peer);
    }
    if !out.peers.is_empty() {
        cfg.explicit_peers = true;
    }
    // The source config's OSPF wire version (`protocol ospf v3` /
    // `router ospfv3`) - the daemon runs one OSPF engine per process,
    // and the first recorded version decides which one.
    if out.ospf_v3 == Some(true) {
        cfg.ospf_version = "v3".to_string();
    }
    Ok((cfg, notes))
}

/// Build the IR [`PeerSpec`] from one parsed peer-or-template stanza
/// -- shared by the peer loop and the `peer-template` loop so the two
/// surfaces cannot drift apart.
fn peer_out_to_spec(peer: &PeerOut) -> Result<PeerSpec, String> {
    let mut spec = PeerSpec {
        name: peer.name.clone(),
        peer_as: peer.peer_as.unwrap_or(0),
        local_address: peer.local_address.clone(),
        md5_key: peer.md5_key.clone(),
        bfd: peer.bfd,
        default_ipv4_unicast: peer.default_ipv4_unicast,
        import: peer.import.clone(),
        export: peer.export.clone(),
        import_filter: peer.import_filter.clone(),
        export_filter: peer.export_filter.clone(),
        // BIRD `rr client;` / FRR `neighbor ADDR
        // route-reflector-client` - already validated at the parse
        // site.
        route_reflector_client: peer.route_reflector_client,
        // FRR `neighbor X shutdown` / BIRD `disabled` (RFC 4486
        // section 3): `Some(false)` is the explicit un-shutdown and
        // carries through.
        shutdown: peer.shutdown,
        // FRR `neighbor X next-hop-self [force]` / BIRD
        // `next hop self` / `next hop keep` - the NEXT_HOP egress
        // policy keys. `Some(false)` carries the explicit un-set.
        next_hop_self: peer.next_hop_self,
        next_hop_self_force: peer.next_hop_self_force,
        next_hop_preserve: peer.next_hop_preserve,
        // BIRD `protocol bgp NAME from TEMPLATE` - the inheritance
        // resolves at the daemon's finalize (`merge_spec`: the
        // per-peer key wins, unset keys fill from the template).
        extends: peer.extends.clone(),
        ..Default::default()
    };
    if let Some(r) = &peer.remote {
        // FRR `neighbor ... port N` appends the connect port.
        spec.remote = Some(match &peer.remote_port {
            Some(p) => format!("{r}:{p}"),
            None => r.clone(),
        });
    }
    if let Some(h) = peer.hold_time {
        // The IR stores seconds in a u16 (RFC 4271 section 4.2 caps the
        // Hold Time at 65535). A value past the ceiling fails the
        // conversion loudly - the daemon's loader would reject it
        // the same way, and substituting the default timer would
        // silently change session semantics.
        spec.hold_time = Some(u16::try_from(h).map_err(|_| {
            format!(
                "peer {}: hold time {h} exceeds the 65535-second ceiling",
                peer_label(peer)
            )
        })?);
    }
    if !peer.families.is_empty() {
        spec.mp_families = Some(peer.families.clone());
    }
    if !peer.tcp_ao_keys.is_empty() {
        spec.tcp_ao_keys = Some(peer.tcp_ao_keys.clone());
    }
    Ok(spec)
}

/// Surface one peer stanza's `lr:` directives and unmapped lines as
/// config keys and render notes. The peer must already sit at the
/// end of `cfg.peers` - the dispatch resolves peer-scoped keys
/// against the last pushed peer.
fn collect_peer_notes(cfg: &mut DaemonConfig, notes: &mut Vec<String>, peer: &PeerOut) {
    for d in &peer.ext {
        if let Err(note) = directive_apply(cfg, d, DirScope::Peer) {
            notes.push(note);
        }
    }
    for u in &peer.unmapped {
        notes.push(format!("peer {}: {u}", peer_label(peer)));
    }
}

/// The `peer-template` twin of [`collect_peer_notes`]: the `lr:`
/// directives resolve against the same per-peer key schema, routed
/// at the named template's section, and the unmapped lines surface
/// under the template's label.
fn collect_template_notes(
    cfg: &mut DaemonConfig,
    notes: &mut Vec<String>,
    section: &str,
    peer: &PeerOut,
) {
    for d in &peer.ext {
        let applied = directive_resolve(d, DirScope::Peer).and_then(|(_, key, value)| {
            daemon_config::apply_config_key(cfg, section, &key, &value, 0)
                .map_err(|e| format!("lr: {e}"))
        });
        if let Err(note) = applied {
            notes.push(note);
        }
    }
    for u in &peer.unmapped {
        notes.push(format!("peer {}: {u}", peer_label(peer)));
    }
}

/// Render a converted config as the native `.lr` DSL: the review
/// banner, one `# UNMAPPED:` comment per unmapped note, then the
/// deterministic program body from the one shared emitter
/// (`config_dsl::to_dsl`). The output is exactly what
/// `lr-daemon translate` prints and what compat mode feeds through
/// the regular `.lr` loader - one mapping, one renderer.
fn render_dsl(out: &ConfigOut) -> Result<String, String> {
    let (cfg, notes) = to_daemon_config(out)?;
    let mut s = String::new();
    s.push_str("# Generated by `lr translate` - best-effort conversion.\n");
    s.push_str("# Lines the converter could not map are kept as UNMAPPED comments.\n");
    s.push_str("# Review the result before pointing lr-daemon at it.\n");
    for note in &notes {
        s.push_str(&format!("# UNMAPPED: {note}\n"));
    }
    for proto in &out.ignored_protocols {
        s.push_str(&format!(
            "# UNMAPPED: {proto} - the lr compat surface runs the BGP control plane only\n"
        ));
    }
    s.push('\n');
    s.push_str(&crate::config_dsl::to_dsl(&cfg)?);
    Ok(s)
}

/// Drop a trailing `;`, `{` and trailing whitespace.
fn clean(token: &str) -> &str {
    token.trim_end_matches(';').trim_end_matches('{').trim()
}

/// Strip BIRD `#` comments (not inside quotes - configs in the wild
/// do not put `#` in passwords, and the converter is best-effort).
fn strip_comments(line: &str) -> &str {
    match line.find('#') {
        Some(i) => &line[..i],
        None => line,
    }
}

/// Remove surrounding double quotes.
fn unquote(s: &str) -> String {
    s.trim_matches('"').to_string()
}

// ---------------------------------------------------------------------------
// BIRD `include` expansion
// ---------------------------------------------------------------------------

/// BIRD's include depth ceiling (`conf/cf-lex.l`: a deeper include is
/// a configuration error, which also bounds include cycles).
const BIRD_MAX_INCLUDE_DEPTH: usize = 8;

/// Expand a BIRD config's `include "pattern";` directives against the
/// directory the text was read from - the entry the `translate` CLI
/// and the daemon's compat mode call before parsing. Every error is
/// fatal for the caller (BIRD answers an unreadable include with a
/// configuration error, and a daemon that started with a silent hole
/// where a peer table should be would be worse than a failed start).
pub(super) fn expand_bird_includes_source(
    text: &str,
    dir: &std::path::Path,
) -> Result<String, String> {
    let mut out = String::new();
    expand_bird_includes(text, dir, 0, &mut out)?;
    Ok(out)
}

/// Expand the `include "pattern";` directives of a BIRD config into
/// the referenced files' content, spliced at the directive's line.
///
/// The reference implementation resolves includes lexically
/// (`conf/cf-lex.l`): the directive must open its line, a relative
/// pattern is joined with the *including* file's directory, a pattern
/// containing a wildcard (`*`, `?` or `[`) expands to the matching
/// files in alphabetic order, the nesting depth is capped at 8, and a
/// plain (non-glob) include that cannot be read is a configuration
/// error. A glob that matches nothing stays silent, matching BIRD.
fn expand_bird_includes(
    text: &str,
    dir: &std::path::Path,
    depth: usize,
    out: &mut String,
) -> Result<(), String> {
    if depth > BIRD_MAX_INCLUDE_DEPTH {
        return Err(format!(
            "include depth exceeds {} levels - an include cycle?",
            BIRD_MAX_INCLUDE_DEPTH
        ));
    }
    for raw in text.lines() {
        let line = strip_comments(raw).trim();
        match parse_bird_include_line(line) {
            Some(pattern) => {
                for path in glob_expand_bird(dir, pattern)? {
                    let included = std::fs::read_to_string(&path)
                        .map_err(|e| format!("include {pattern:?}: {e}"))?;
                    let parent = path
                        .parent()
                        .map(std::path::Path::to_path_buf)
                        .unwrap_or_else(|| dir.to_path_buf());
                    expand_bird_includes(&included, &parent, depth + 1, out)?;
                }
            }
            None => {
                out.push_str(raw);
                out.push('\n');
            }
        }
    }
    Ok(())
}

/// Recognise a BIRD include directive on its own line: `include
/// "pattern";` - leading whitespace only, the quoted pattern, then
/// the mandatory semicolon (the lexer rule ends in `;`). `None` for
/// every other line.
fn parse_bird_include_line(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("include")?;
    let rest = rest.trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    let close = rest[1..].find('"')? + 1;
    let pattern = &rest[1..close];
    if pattern.is_empty() {
        // BIRD rejects the empty include argument outright.
        return None;
    }
    let tail = rest[close + 1..].trim();
    (tail == ";").then_some(pattern)
}

/// Expand one glob path pattern against the filesystem. Returns the
/// matched paths in alphabetic order - the order BIRD's `glob(3)` call
/// (no `GLOB_NOSORT`) includes files in. Walks the pattern one path
/// component at a time: wildcard-free components are joined as-is,
/// components with wildcards are matched against the directory
/// entries. A read error on a directory being scanned is an error,
/// the `GLOB_ERR` posture.
fn glob_expand_bird(
    dir: &std::path::Path,
    pattern: &str,
) -> Result<Vec<std::path::PathBuf>, String> {
    let parts: Vec<&str> = pattern.split('/').filter(|p| !p.is_empty()).collect();
    let mut paths = vec![dir.to_path_buf()];
    for part in parts {
        let mut next = Vec::new();
        for base in &paths {
            if !part.contains(['*', '?', '[']) {
                next.push(base.join(part));
                continue;
            }
            let entries = std::fs::read_dir(base);
            let entries = match entries {
                Ok(e) => e,
                // A pattern component that names no directory simply
                // matches nothing - glob(3) answers GLOB_NOMATCH, not
                // an error, for a path whose directory is absent.
                // Only a real read failure (permissions, I/O) is the
                // GLOB_ERR abort.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    continue;
                }
                Err(e) => {
                    return Err(format!("include {pattern:?}: read_dir {base:?}: {e}"));
                }
            };
            for entry in entries {
                let entry =
                    entry.map_err(|e| format!("include {pattern:?}: read_dir {base:?}: {e}"))?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if glob_match_bird(part, &name) {
                    next.push(base.join(entry.file_name()));
                }
            }
        }
        next.sort();
        paths = next;
        if paths.is_empty() {
            // A glob that matches nothing stays silent in BIRD;
            // nothing more to join deeper components onto anyway.
            return Ok(paths);
        }
    }
    Ok(paths)
}

/// Match one path component against a glob(3)-style pattern:
/// `*` (any run), `?` (one char), `[...]` (class, ranges, `!`/`^`
/// negation). No escapes - BIRD globs with `GLOB_NOESCAPE`, so a
/// backslash is a literal. A leading `.` in the name matches only
/// when the pattern starts with a literal `.` (the glob(3) default;
/// `*` never sees dot-files).
fn glob_match_bird(pattern: &str, name: &str) -> bool {
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    fn go(p: &[u8], n: &[u8]) -> bool {
        if p.is_empty() {
            return n.is_empty();
        }
        match p[0] {
            b'*' => {
                // Collapsed stars: `**` behaves as `*` - glob(3)
                // has no recursive-descent special case.
                let mut rest = p;
                while rest.first() == Some(&b'*') {
                    rest = &rest[1..];
                }
                let mut i = 0;
                loop {
                    if go(rest, &n[i..]) {
                        return true;
                    }
                    if i == n.len() {
                        return false;
                    }
                    i += 1;
                }
            }
            b'?' => !n.is_empty() && go(&p[1..], &n[1..]),
            b'[' => {
                let Some(close) = p.iter().position(|&c| c == b']') else {
                    // An unterminated class is a literal '['.
                    return !n.is_empty() && n[0] == b'[' && go(&p[1..], &n[1..]);
                };
                let (class, rest) = p.split_at(close + 1);
                let (class, _) = class.split_at(class.len() - 1); // drop ']'
                let class = &class[1..]; // drop '['
                let (class, negated) = match class.first() {
                    Some(b'!') | Some(b'^') => (&class[1..], true),
                    _ => (class, false),
                };
                let Some(&c) = n.first() else {
                    return false;
                };
                let mut hit = false;
                let mut i = 0;
                while i < class.len() {
                    if i + 2 < class.len() && class[i + 1] == b'-' {
                        hit |= class[i] <= c && c <= class[i + 2];
                        i += 3;
                    } else {
                        hit |= class[i] == c;
                        i += 1;
                    }
                }
                hit != negated && go(rest, &n[1..])
            }
            c => !n.is_empty() && n[0] == c && go(&p[1..], &n[1..]),
        }
    }
    go(pattern.as_bytes(), name.as_bytes())
}

// ---------------------------------------------------------------------------
// lr: comment directives (the lr-specific extension channel)
// ---------------------------------------------------------------------------

/// Return the directive body after the `lr:` marker, if the raw line
/// carries one. `comment_chars` is the dialect's comment introducers:
/// `#` for BIRD, `#` and `!` for FRR. A directive may ride on its own
/// comment line or trail real code (`ipv4 { # lr: add-path`); the
/// caller keeps parsing the code part. Trailing `;` is tolerated so
/// BIRD-styled `# lr: gtsm 2;` reads naturally.
fn lr_marker_body(raw: &str, comment_chars: &str) -> Option<String> {
    let start = raw.find(|c| comment_chars.contains(c))?;
    let comment = raw[start + 1..].trim_start();
    let rest = comment.strip_prefix("lr:")?;
    let body = rest.trim();
    if body.is_empty() {
        None
    } else {
        Some(body.to_string())
    }
}

/// Split a directive body into its normalised key (snake_case) and
/// optional value (whitespace-joined remainder, quotes stripped).
/// Both `key value` and `key = value` spellings are accepted - the
/// latter is what operators coming from a `key = value` habit write
/// naturally. A bare `=` separator is stripped, `key=` with no value
/// keeps the empty value (surfaced as "needs a value" at render).
fn parse_lr_body(body: &str) -> LrDirective {
    let body = body.trim();
    let (key_part, value_part) = match body.find('=') {
        Some(i) if i > 0 => (body[..i].trim(), Some(body[i + 1..].trim())),
        _ => (body, None),
    };
    let key = key_part
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches(';')
        .to_lowercase()
        .replace('-', "_");
    let value_raw = match value_part {
        Some(v) => v.to_string(),
        None => key_part
            .split_whitespace()
            .skip(1)
            .collect::<Vec<_>>()
            .join(" "),
    };
    let value = if value_raw.is_empty() {
        None
    } else {
        Some(unquote(value_raw.trim_end_matches(';').trim()))
    };
    LrDirective { key, value }
}

/// BIRD-side extraction: stanza scope decides global vs peer.
fn extract_lr_directive(raw: &str, comment_chars: &str) -> Option<LrDirective> {
    lr_marker_body(raw, comment_chars).map(|body| parse_lr_body(&body))
}

/// Attach a peer-scoped directive: list-shaped ones (`mp-family`,
/// `tcp-ao-key`) fold into the peer's arrays immediately; scalar ones
/// resolve against the peer key schema at IR-build time. Unknown keys
/// surface as UNMAPPED notes at render - never silently dropped.
fn attach_peer_directive(peer: &mut PeerOut, d: LrDirective) {
    match fold_peer_list_directive(peer, &d) {
        Ok(()) => {}
        Err(_) => peer.ext.push(d),
    }
}

/// Where a directive was found - decides the key schema it resolves
/// against (the top-level/bgp globals vs the per-peer keys).
#[derive(Clone, Copy, PartialEq)]
enum DirScope {
    Global,
    Peer,
}

/// Resolve one directive to a `(section, key, raw value)` triple for
/// the shared key dispatch ([`daemon_config::apply_config_key`] - the
/// same entry both config frontends drive, so the directive
/// vocabulary and the key schemas cannot drift). List-shaped
/// directives (`mp-family`, `tcp-ao-key`) are NOT handled here - the
/// parser folds them into the peer's existing arrays. `Err` carries a
/// human-readable note that the callers render as an UNMAPPED comment
/// instead of applying the directive.
fn directive_resolve(
    d: &LrDirective,
    scope: DirScope,
) -> Result<(&'static str, String, String), String> {
    use DirScope::*;
    let val = d.value.as_deref();
    // Bool-shaped: bare directive means true; "true"/"false" accepted.
    let bool_val = |v: Option<&str>| -> Result<String, String> {
        match v {
            None => Ok("true".into()),
            Some("true") => Ok("true".into()),
            Some("false") => Ok("false".into()),
            Some(other) => Err(format!("lr: bad bool value '{other}' for {}", d.key)),
        }
    };
    // Number-shaped: parse + range check, so a typo never lands in
    // the IR as an unloadable or silently-wrong value.
    let num_val = |v: Option<&str>, min: i64, max: i64| -> Result<String, String> {
        match v.and_then(|s| s.parse::<i64>().ok()) {
            Some(n) if (min..=max).contains(&n) => Ok(n.to_string()),
            _ => Err(format!(
                "lr: bad value '{}' for {} (expected integer {}..={})",
                val.unwrap_or(""),
                d.key,
                min,
                max
            )),
        }
    };
    let str_val = |v: Option<&str>| -> Result<String, String> {
        v.map(|s| s.to_string())
            .ok_or_else(|| format!("lr: {} needs a value", d.key))
    };
    // Global keys that live at the top level (not inside `bgp`).
    let top = |key: &'static str,
               v: Result<String, String>|
     -> Result<(&'static str, String, String), String> {
        Ok(("", key.to_string(), v?))
    };
    // Global keys that live in the `bgp` section.
    let bgp = |key: &'static str,
               v: Result<String, String>|
     -> Result<(&'static str, String, String), String> {
        Ok(("bgp", key.to_string(), v?))
    };
    // Peer keys (the dispatch applies them to the peer under
    // construction).
    let peer = |key: &'static str,
                v: Result<String, String>|
     -> Result<(&'static str, String, String), String> {
        Ok(("peer", key.to_string(), v?))
    };
    match (scope, d.key.as_str()) {
        // ---- globals: top-level keys ----
        (Global, "api_socket") => top("api_socket", str_val(val)),
        (Global, "user") => top("user", str_val(val)),
        (Global, "group") => top("group", str_val(val)),
        // ---- globals: bgp-section keys ----
        (Global, "install_kernel") => bgp("install_kernel", bool_val(val)),
        (Global, "listen") => bgp("listen_addr", str_val(val)),
        (Global, "bmp_target") => bgp("bmp_target", str_val(val)),
        (Global, "graceful_restart") => bgp("graceful_restart_time", num_val(val, 0, 4095)),
        (Global, "llgr") => bgp("llgr_stale_time", num_val(val, 0, 65535)),
        (Global, "llgr_max_stale") => bgp("llgr_max_stale_time", num_val(val, 0, 65535)),
        (Global, "add_path") => bgp("add_path", bool_val(val)),
        (Global, "add_path_max") => bgp("add_path_max_paths", num_val(val, 1, 255)),
        (Global, "max_prefixes") => bgp("max_prefixes", num_val(val, 1, u32::MAX as i64)),
        (Global, "max_prefix_threshold") => bgp("max_prefix_threshold", num_val(val, 0, 100)),
        (Global, "max_prefix_action") => {
            let s = val.ok_or_else(|| format!("lr: {} needs a value", d.key))?;
            if !matches!(s, "warn" | "teardown" | "restart") {
                return Err(format!(
                    "lr: bad max_prefix_action '{s}' (warn|teardown|restart)"
                ));
            }
            bgp("max_prefix_action", Ok(s.to_string()))
        }
        (Global, "gtsm") => match val {
            None => bgp("gtsm", Ok("true".into())),
            Some(n) => bgp("gtsm", num_val(Some(n), 1, 255)),
        },
        (Global, "ebgp_policy") => {
            let s = val.ok_or_else(|| format!("lr: {} needs a value", d.key))?;
            if s != "rfc8212" && s != "accept-all" {
                return Err(format!("lr: bad ebgp_policy '{s}' (rfc8212|accept-all)"));
            }
            bgp("ebgp_policy", Ok(s.to_string()))
        }
        (Global, "soft_reconfig_inbound") => bgp("soft_reconfig_inbound", bool_val(val)),
        // ---- per-peer ----
        (Peer, "add_path") => peer("add_path", bool_val(val)),
        (Peer, "add_path_max") => peer("add_path_max_paths", num_val(val, 1, 255)),
        (Peer, "max_prefixes") => peer("max_prefixes", num_val(val, 1, u32::MAX as i64)),
        (Peer, "max_prefix_action") => {
            let s = val.ok_or_else(|| format!("lr: {} needs a value", d.key))?;
            if !matches!(s, "warn" | "teardown" | "restart") {
                return Err(format!(
                    "lr: bad max_prefix_action '{s}' (warn|teardown|restart)"
                ));
            }
            peer("max_prefix_action", Ok(s.to_string()))
        }
        (Peer, "max_prefix_threshold") => peer("max_prefix_threshold", num_val(val, 0, 100)),
        (Peer, "gtsm") => match val {
            None => peer("gtsm", Ok("true".into())),
            Some(n) => peer("gtsm", num_val(Some(n), 1, 255)),
        },
        (Peer, "extended_next_hop") => peer("extended_next_hop", bool_val(val)),
        (Peer, "allow_local_as") => match val {
            None => peer("allow_local_as", Ok("1".into())),
            Some("any") => peer("allow_local_as", Ok("any".into())),
            Some(n) => peer("allow_local_as", num_val(Some(n), 0, u32::MAX as i64)),
        },
        (Peer, "local_address") => peer("local_address", str_val(val)),
        (Peer, "soft_reconfig_inbound") => peer("soft_reconfig_inbound", bool_val(val)),
        _ => Err(format!(
            "lr: unknown {} directive '{}' (see docs/COMPAT.md for the vocabulary)",
            match scope {
                Global => "global",
                Peer => "peer",
            },
            d.key
        )),
    }
}

/// Resolve and apply one `lr:` directive to the IR through the shared
/// key dispatch. `Err` is the reviewable failure (unknown key, bad
/// value): the caller surfaces it as an UNMAPPED note, never a
/// silent drop.
fn directive_apply(cfg: &mut DaemonConfig, d: &LrDirective, scope: DirScope) -> Result<(), String> {
    let (section, key, value) = directive_resolve(d, scope)?;
    daemon_config::apply_config_key(cfg, section, &key, &value, 0).map_err(|e| format!("lr: {e}"))
}

/// Apply the list-shaped peer directives that fold into existing
/// `PeerOut` arrays (`mp-family` -> `families`, `tcp-ao-key` ->
/// `tcp_ao_keys`). Returns an error note when the directive is not
/// list-shaped here or the value is not a known family.
fn fold_peer_list_directive(peer: &mut PeerOut, d: &LrDirective) -> Result<(), String> {
    match d.key.as_str() {
        "mp_family" => {
            let f = d
                .value
                .as_deref()
                .ok_or_else(|| "lr: mp-family needs a family name".to_string())?;
            if f != "ipv4-unicast" && f != "ipv6-unicast" {
                return Err(format!(
                    "lr: unknown mp-family '{f}' (ipv4-unicast|ipv6-unicast)"
                ));
            }
            if !peer.families.iter().any(|x| x == f) {
                peer.families.push(f.to_string());
            }
            Ok(())
        }
        "tcp_ao_key" => {
            let k = d
                .value
                .as_deref()
                .ok_or_else(|| "lr: tcp-ao-key needs ID:SECRET".to_string())?;
            // Fail obviously-broken keys (no id prefix) early. The
            // value may carry a bare secret, so the error never
            // echoes it.
            if !k.contains(':') {
                return Err("lr: tcp-ao-key is not ID:SECRET".to_string());
            }
            peer.tcp_ao_keys.push(k.to_string());
            Ok(())
        }
        _ => Err(format!("lr: directive '{}' not list-shaped", d.key)),
    }
}

#[cfg(test)]
#[path = "translate_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "corpus_tests.rs"]
mod corpus_tests;
