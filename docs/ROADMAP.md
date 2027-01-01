# Roadmap

This page is the open-work list for librouting. It names the work that
has not landed and what "done" means for each item. Read it if you are
picking up a block of work or deciding whether a gap matters for a
deployment.

Work that has landed is not recorded here.
[`../CHANGELOG.md`](../CHANGELOG.md) and `git log` are the record, and
[`STATUS.md`](STATUS.md) and [`RFC_MAP.md`](RFC_MAP.md) describe what
the code does. Open issues are the canonical task list and live
on the project's issue tracker. Each item names the crate, module or
RFC that defines it; the code wins over any sentence here.

## Protocol coverage

**BGP SR Policy (RFC 9256) with the SRv6 binding (RFC 9430).** Not
started. Nothing consumes SR policy. The work is the SR Policy address
family and the tunnel-encapsulations attribute: parse the candidate
and dynamic policies, resolve each segment list against `lr-srv6` and
the SR databases, and steer the matching Loc-RIB entries into `seg6`
encap routes through the kernel mirror
(`lr-osroute::seg6_route`). A policy that will not resolve installs
nothing. Done when a controller's policy steers traffic through an lr
daemon, and withdrawal removes both the route and the kernel entry.

**OSPF flexible algorithms (RFC 9350).** Not started. The SRv6
locator intake installs algorithm-0 locators only
(`DefaultRouter::ospf_srv6_algorithm_supported`; RFC 9513 section 5 says a
receiver skips a locator whose algorithm it does not support, so the
behaviour is correct). The work is the Flexible Algorithm Definition
LSA, the per-algorithm SPF and algorithm-scoped prefix SIDs. Done
when a router in a Flex-Algo topology computes and installs
algorithm-scoped routes and advertises its participation.

**Egress Peer Engineering (RFC 9086), controller mode.** The codec and
the daemon-side projection (`lr-router::instance::epe`,
`DefaultRouter::bgpls_republish_epe`) are implemented. What remains is
the receiver-side follow-up: a controller-mode daemon receives EPE NLRIs
from its BGP-LS peers and surfaces them through its Loc-RIB. That
touches the daemon's Loc-RIB model (`RouteKey { prefix, family }` does
not fit a BGP-LS NLRI) and is independent of the projection. Done when
a controller learns those segments from lr, the data plane can push
traffic onto them, and a controller-mode lr daemon can ingest the same
NLRIs another daemon advertises.

**Egress Peer Engineering SID configuration (RFC 9086 section 5).** The
projection emits PeerNode-SID as `Index(session handle)` - a stable
per-session placeholder the code comments call out, with no operator
key to replace it. A controller resolving that index against the
local SRGB gets a label that was never allocated, so steering onto
the advertised EPE segment blackholes. The work is the configuration
surface (`[[bgp.epe]]` peer blocks or a per-peer `peer_node_sid` key
carrying an absolute label or an SRGB index the operator allocated
from their SRGB plan) and the same surface for the optional PeerAdj /
PeerSet SIDs the projection omits. Done when a configured
SID round-trips into the BGP-LS NLRI a controller receives and
resolves to a label the SRGB holds.

## Daemon and kernel

**Per-peer listener authentication.** Every inbound peer on a shared
`:179` listener carries the same MD5/TCP-AO key set and the same GTSM
hop count: the listener socket is armed once, and the configuration
table fails closed when two peers disagree (`listener_auth`). FRR
arms each accepted socket per neighbour, so a mixed-key listener
table is expressible there but refused here. The work is per-session
keying on the accepted socket, or one listener per key set. Done when
two inbound peers on one listener authenticate with different keys.

**LDP and BMP in the shared-router supervisor.** `--protocol`
combinations accept bgp, ospf and babel; bmp and ldp fail closed
outside a single-protocol process, so a classic MPLS edge (BGP and
LDP in one process) needs two daemons. The work is moving
`daemon_ldp` and `bmp_collector` onto the `daemon_multi` supervisor's
shared `DefaultRouter`. Done when `--protocol bgp,ldp` runs both
engines against one RIB in one process.

**Kernel-protocol route filtering.** The export half exists: the
`kernel` block's `export_filter` names a `[[filter]]` that
`KernelMirror::apply` consults before every plain, blackhole and LSP
install, so a prefix stays in the Loc-RIB for BGP/Babel export while
the FIB keeps its connected route or no row at all (the operator's
static blackhole anchors no longer cover a peer's transport address).
BIRD and FRR also let the kernel protocol *learn* routes under an
import filter; lr still learns only the connected prefixes it needs for
`redistribute connected`. The remaining work is that import direction
plus a status view of the routes the filter dropped. Done when an
operator can deny a prefix from the FIB while the Loc-RIB keeps it and
`lrctl` reports which filter dropped it.

**Multipath (ECMP) installation from the daemon.** The library half
exists: `BestPath::multipath` / `multipath_tiered` in `lr-bgp`
extract the equal-cost set the `multipath` / `multipath_relax`
knobs describe, and the RFC 7911 ranked set already installs the
top-N paths per prefix into the Loc-RIB. What is missing is the
daemon surface around it: the `[bgp] maximum_paths` key (FRR
`maximum-paths`, BIRD `merge paths`) and the kernel half - the
Linux netlink writer in `lr-osroute` installs one gateway per
route and has no `RTA_MULTIPATH` encoding, the Windows/BSD
backends install one next hop, and `RouterEvent::RouteInstalled`
carries a single path, so the kernel mirror would need a
multi-next-hop event shape (or a set event) to carry the equal-cost
members. The Loc-RIB side then widens the installed set from the
add-path cap to the equal-cost set when `maximum_paths` exceeds
one, keeping `multipath_relax` as the neighboring-AS gate. Done
when `[bgp] maximum_paths 4` installs a four-way ECMP route into a
Linux FIB and `lrctl` shows every member path.

**Multiple RIBs / VRF instances.** lr holds one Loc-RIB per address
family and no VRF concept - `RouteKey { prefix, family }` has no table
dimension - while both references treat it as core surface: BIRD's
`table` (arbitrary named tables with pipes between them) and FRR's
`vrf` (a routing instance per VRF with its own RIB and peer set,
default/management VRF semantics included). A single-table process
covers the current interop labs, but multi-tenant operation is not
expressible at all, and the gap was previously undocumented - the
"no silent gaps" discipline the 1.0 gate enforced deserves an
explicit entry either way. The work is a table dimension through
`RouteKey` and the RIB crates, a `[[table]]` / `[[vrf]]` config
surface naming it, per-table sessions and redistribution pipes, and
the kernel half (`RTA_VRF` / the VRF netlink family on Linux). Done
when two VRFs in one daemon hold disjoint tables over one shared
`DefaultRouter` and `lrctl` reports both. Post-2.0 scope: the ABI
footprint (the `RouteKey` type family in the C ABI) belongs to the
2.0 cut's follow-up window, not the 2.0 release itself.

**Filter DSL syntax sugar.** The filter grammar spells every clause as
`if <expr> then <action>;`. BIRD and route-map configurations offer
shorthand that operators expect to type - set literals, membership
operators and block actions among them. The work is parser-level
desugaring into the existing AST, so the bytecode VM and the safety net
keep their semantics. Done when the grammar reference lists each
shorthand and a differential test compiles the shorthand and its
expanded form to identical bytecode.

## Compatibility

**RISC-V targeted compatibility improvements.** The CI matrix covers
the RISC-V architecture in two ways: the
`cross` matrix job cross-builds `riscv64gc-unknown-linux-gnu` on
every push, and a native `riscv-native` job runs `cargo nextest`,
doctests and per-arch clippy on real RISC-V hardware via the RISE
Project's `ubuntu-24.04-riscv` runner. The workspace is target-OS-
aware rather than target-arch-aware, so the Linux rtnetlink backend,
the GTSM/TCP-AO socket constants and every protocol codec compile and
run on riscv64 unchanged. What remains is to act on what the CI
surfaces: if a kernel-gated test regresses on riscv64 (a `setsockopt`
constant that does vary by arch, a struct layout quirk), file the
finding against this entry and fix the per-arch path. Done when the
`riscv-native` job has been green on `main` for a release window
without an arch-specific patch landing.

**IBM Power (ppc64le) and IBM Z (s390x) targeted compatibility
improvements.** The CI matrix covers the IBM Power and IBM Z
architectures in two ways: the `cross` matrix job cross-builds
`powerpc64le-unknown-linux-gnu` and `s390x-unknown-linux-gnu` on
every push, and the nightly `ibm-pz-native` job runs `cargo nextest`,
doctests and per-arch clippy on the IBM Power-Z GitHub App runners
(<https://github.com/marketplace/power-z-gha-runner>, labels
`ubuntu-26.04-s390x` and `ubuntu-26.04-ppc64le-p10` - the images the
service approved for this repository) - one daily pass covering the
day's commits, per the Power-Z service's capacity arrangement. The
follow-up is tracked on the issue tracker.

The workspace is target-OS-aware rather than target-arch-aware, so
the Linux rtnetlink backend, the GTSM/TCP-AO socket constants and
every protocol codec compile and run on ppc64le and s390x unchanged.
s390x is the only big-endian target in the matrix, so the wire-codec
byte-order discipline (`to_be_bytes` / `from_be_bytes` everywhere,
never native endianness) is mechanically verified on the nightly
s390x run. What remains is to act on what the CI surfaces: if a
kernel-gated test
regresses on ppc64le or s390x (a `setsockopt` constant that varies by
arch, a struct layout quirk, a byte-order slip on a wire path), file
the finding against this entry and fix the per-arch path. Done when
the nightly `ibm-pz-native` matrix has been green for a release
window without an arch-specific patch landing.

**ARM64 (aarch64) targeted compatibility improvements.** The CI
matrix covers the ARM64 architecture in two ways: the `cross` matrix
job cross-builds `aarch64-unknown-linux-gnu` on every push, and the
`arm-native` and `windows-arm-native` jobs run `cargo nextest`,
doctests and per-arch clippy natively on GitHub's first-party
`ubuntu-24.04-arm` and `windows-11-arm` runners (no third-party App -
unlike the RISE and Power-Z runners, both labels are always
available, so the jobs are merge gates). The release workflow builds
the `librouting-linux-aarch64` and `librouting-windows-aarch64`
archives from the same targets. The workspace is target-OS-aware
rather than target-arch-aware, so the Linux rtnetlink backend, the
Windows IP-Helper backend and every protocol codec compile and run on
aarch64 unchanged. What remains is to act on what the CI surfaces: if
a kernel-gated test regresses on aarch64, file the finding against
this entry and fix the per-arch path, and promote the
`bgp_kernel_install.sh` lab and the `windows_route_table` suite to
the ARM64 Windows job once `windows-arm-native` has been green on
`main` for a release window. Done when both native jobs have been
green for a release window without an arch-specific patch landing.

## Tooling and supply chain

**IDE integration.** The `.lr` configuration DSL and the filter DSL
have grammar references
([`config_dsl_grammar.md`](config_dsl_grammar.md),
[`filter_dsl_grammar.md`](filter_dsl_grammar.md)) but no editor
support. The work is a tree-sitter grammar covering both, plus a
language server that serves diagnostics from the same parser the
daemon runs at startup, completion for keys and built-ins, and
go-to-definition for policy objects and list references. Done when an
editor shows the daemon's own diagnostic for a broken file before the
daemon starts, and the grammar parses `templates/daemon.lr`.

## Deployment

**A Helm chart.** Deliberately kept out of this repository. A chart
versions independently of the image and of the crate releases, so it
lives in its own repository and references the published container
image. Nothing here blocks on it; this entry exists so its absence is
a decision, not an oversight.

## Non-goals

BGPsec, NBMA and point-to-multipoint OSPF interface types, and OSPFv3
virtual links stay out of scope. They are recorded in
[`RELEASE-PLAN.md`](RELEASE-PLAN.md) section 4.4. Reopening one needs a
concrete deployment scenario first.
