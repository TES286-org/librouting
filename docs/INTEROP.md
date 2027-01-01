# Interop testing against BIRD, FRR and a second daemon

This page is the lab inventory: one row per script under
`tests/interop/`, saying who it talks to and what it proves. Read it when
you want to know whether a behaviour is verified against a reference
implementation, or when you are adding a lab. Running instructions live
in [`RUNBOOK.md`](RUNBOOK.md) and the kernel-gated VM harness in
[`../tests/vm/README.md`](../tests/vm/README.md).

`tests/lint_interop_doc.sh` fails the build when a script under
`tests/interop/` has no row here, or when a row names a script that no
longer exists. The CI `lint` job runs it.

## Where the labs run

Per-push CI jobs and the nightly legs (macOS, IBM Power-Z) run lab
scripts directly:

| Job | Where | Runner | Labs |
| --- | --- | --- | --- |
| `interop` | CI | Ubuntu, BIRD and FRR installed | every reference-daemon lab that runs on Linux |
| `interop-auth` | CI | Ubuntu | `md5.sh`, `tcp_ao.sh`, `ldp_md5.sh` |
| `windows-interop` | CI | Windows | `two_daemon.sh`, `labeled_unicast.sh`, `bgp_kernel_install.sh` |
| `macos-interop` | Nightly | macOS | `two_daemon.sh`, `labeled_unicast.sh`, `bgp_kernel_install.sh` |
| `windows-bird-interop` | CI | Windows | `bird_wsl.sh` |
| `riscv-native` | CI | Ubuntu 24.04 on RISC-V (`ubuntu-24.04-riscv`, RISE Project) | `two_daemon.sh`, `labeled_unicast.sh` |
| `arm-native` | CI | Ubuntu 24.04 on ARM64 (`ubuntu-24.04-arm`, GitHub-hosted) | `two_daemon.sh`, `labeled_unicast.sh` |
| `windows-arm-native` | CI | Windows 11 on ARM64 (`windows-11-arm`, GitHub-hosted) | `two_daemon.sh`, `labeled_unicast.sh` |
| `ibm-pz-native` | Nightly | IBM Power-Z App (`ubuntu-26.04-s390x`, `ubuntu-26.04-ppc64le-p10`) | `two_daemon.sh`, `labeled_unicast.sh` |

The `riscv-native`, `arm-native` and `windows-arm-native` jobs and
the nightly `ibm-pz-native` matrix run the same two lr-vs-lr loopback
labs as the Windows interop job and the nightly `macos-interop` job
-- a deliberately small subset. The two
labs verify the daemon binary exchanges BGP routes end-to-end on the
target architecture, not only that it compiles; the shared RISC-V and
Power-Z hardware (roughly 3-5x slower than x86_64)
could not carry the full suite, and the first-party ARM64 runners are
better spent on the native test pass than on repeating what the
x86_64 `interop` job already runs. The heavier labs (BIRD, FRR,
kernel-route install, network namespaces) stay on the `interop` job.

The IBM Power-Z architectures and macOS run in the nightly workflows
rather than on every push: the Power-Z service provides its runner
capacity for one daily pass covering the day's commits, and the macOS
legs make the same trade - the per-push `cross` matrix entry
(cross-build, no test) is the always-available safety net for the
Power-Z architectures, and the release workflow builds both macOS
architectures on every tag. The
s390x leg is the only matrix entry that exercises a big-endian target
(`s390x`); the same wire-format discipline the codecs already follow
(`to_be_bytes` / `from_be_bytes` everywhere, never native endianness) is
mechanically verified on real hardware every night. When no runner with
the label is available, GitHub marks the matrix entry "no runner found"
after the timeout - the nightly run is not a merge gate, same shape as
`riscv-native`.

The nightly `vm-kernel-gated` job boots
[`tests/vm/run_vm.sh`](../tests/vm/run_vm.sh) - a minimal initramfs QEMU
VM, no disk image and no system installation. The tests whose dataplane
phases need kernel features or root therefore run: `tcp_ao.sh`,
`mpls_lsp.sh`, `ldp.sh`, `ospf.sh`, `bgp_kernel_install.sh` and
`bgp_transit.sh`. The VM boots the kernel under test, so the host's
kernel does not need the features in question.

The `windows-interop` job's `bgp_kernel_install.sh` step is the one that
exercises the `lr-osroute` Windows IP-Helper backend for the route
install. The separate `windows-fib-probe` workflow is
`workflow_dispatch`-only, runs the `lr-osroute` Windows FIB integration
tests rather than a lab, and exists as an on-demand evidence machine.

Every lab auto-detects its reference daemon and prints `SKIP: ...` with
exit status 0 when it is absent, so the suite degrades on a restricted
runner.

On Ubuntu 26.04 the `apparmor` package ships enforcing profiles for
`/usr/lib/frr/*` that permit only FRR's packaged `/run/frr` and
`/var/tmp/frr` paths. The labs start the daemons unprivileged with pid
and log files under `/tmp`, which those profiles deny, so bgpd exits
before its vty answers. The `interop` and `interop-auth` jobs run
[`_unconfine_frr.sh`](../tests/interop/_unconfine_frr.sh) first; on such
an image run it yourself with `sudo` before a lab.

## Baseline labs (librouting against itself)

These need no reference daemon and no root, which is why they are the
portable ones.

| Script | Peers | What it proves |
| --- | --- | --- |
| `two_daemon.sh` | two lr-daemons over TCP | the session FSM and codec work in both roles: route propagation and session-loss withdrawal |
| `bgp_capabilities_smoke.sh` | two lr-daemons over TCP | the 2.x capability block (RFC 5291 ORF, RFC 8654 Extended Message, RFC 9234 BGP Role, FQDN, BFD Strict-Mode, Software Version, PATHS-LIMIT, Link-Local Next Hop) is advertised on a real OPEN and the session establishes |
| `labeled_unicast.sh` | two lr-daemons over TCP | RFC 8277 BGP-LU: an AFI=1/SAFI=4 UPDATE carries label 100 and the stack arrives at the peer |
| `addpath.sh` | two lr-daemons over TCP | RFC 7911 Add-Path: the capability negotiates and the NLRI carries the transmitter's path identifier |
| `bmp.sh` | lr-daemon `--bmp-target` to an lr-daemon collector | RFC 7854: station connect, Initiation first (section 4.3), Peer Up ordering with the transport endpoints (section 4.10), Route Monitoring carrying the full UPDATE, Termination on the sender's graceful exit (section 4.5) |
| `bgp_kernel_install.sh` | two lr-daemons on one host, `--install-kernel-routes` | learn, install, decide, forward, teardown against the real OS FIB: `ip route show` and `ip route get` on Linux, `netstat -rn` and `route -n get` on macOS, `route.exe print` and `Find-NetRoute` on Windows |
| `bgp_link_local_nexthop.sh` | two lr-daemons in netns, a session veth plus a decoy link-local interface, `--install-kernel-routes` | a BGP session over a link-local IPv6 address installs its learned routes on the session's own link: the decoy (an interface with a smaller ifindex and its own connected `fe80::/64`) is what the kernel's scope-less lookup would have picked - the lab proves the FIB row, the forwarding decision and real delivery all egress the session link (Linux only; scope-id semantics) |
| `bgp_transit.sh` | three lr-daemons, one network namespace each | a route learned on one edge survives re-advertisement by the middle router and stays forwardable on the far edge |
| `mpls_lsp.sh` | two lr-daemons, kernel MPLS enabled | BGP-LU reaches the dataplane: each daemon mirrors its half of the LSP (tail pop, head encap) and a ping crosses it |
| `multi_protocol.sh` | one lr-daemon running BGP and OSPF against one BIRD | the multi-protocol supervisor serves both protocols from one process |
| `multi_protocol_reload.sh` | one lr-daemon running BGP and OSPF, single namespace | a multi-protocol daemon's `SIGHUP` applies the BGP engine's daemon-level surfaces (`[damping]` re-tune, the inline `[[roa]]` layer), reports a moved `[metrics]` endpoint as restart-required, and a steady-state reload over an unedited file stays quiet |
| `exchange_plane.sh` | lr-daemon `--exchange-plane` against plain BIRD | the experimental capability stays inert against a peer that does not advertise it (RFC 5492 section 3) |
| `parity.sh` | lr-daemon to BIRD through a recording proxy | replaying the captured UPDATE stream reproduces BIRD's own view of the learned routes (`lr parity-replay`, `lr mrt diff`) |

## BGP against BIRD and FRR

| Script | Peers | What it proves |
| --- | --- | --- |
| `bird.sh` | lr-daemon and BIRD 2, eBGP multihop | OPEN and capability negotiation, UPDATE encoding, route exchange in both directions |
| `frr.sh` | lr-daemon and FRR bgpd, eBGP multihop | the same against bgpd, including its stricter next-hop validation |
| `bird_ipv6.sh` | lr-daemon and BIRD over `[::1]` | IPv6 transport and IPv6 NLRI in both directions |
| `bird_enh.sh` | lr-daemon and BIRD over `[::1]` | RFC 5549 Extended Next-Hop: IPv4 NLRI rides an IPv6 next hop, and the capability tuple is the 6-byte `AFI:2, SAFI:2, NH-AFI:2` form both stacks encode |
| `bird_gtsm.sh` | lr-daemon and BIRD with `ttl security` | RFC 5082 GTSM: TTL 255 in both directions |
| `otc_bird.sh` | lr-daemon (role provider) and BIRD 2 (role customer) | RFC 9234 section 5 both directions: the role pair establishes, egress rule 1 stamps `otc 64512` on the customer-visible route, and the customer's own export installs clean (no rule-1 leak) |
| `bird_llgr.sh` | lr-daemon and BIRD 2 | RFC 9494 in both helper roles: negotiation, retention, `LLGR_STALE` marking, stale-time purge |
| `bird_wsl.sh` | lr-daemon on Windows and BIRD inside WSL2 | cross-OS BGP: the Windows TCP stack reaches BIRD's Linux stack through the WSL2 vEthernet gateway, on a listener port the lab probes free and opens in the Windows firewall for its own run |
| `aggregate_bird.sh` | lr-daemon `[[aggregate]]` and BIRD | RFC 4271 section 9.2.2.2: BIRD ships the specifics, lr originates the aggregate with zeroed AS_PATH and ATOMIC_AGGREGATE, and withdraws it when the specifics vanish |
| `redistribute_bird.sh` | multi-protocol lr-daemon and BIRD on both sides | `[[redistribute]]` pipes: BGP routes re-originate as OSPF AS-externals and back |
| `mrt.sh` | BIRD `protocol mrt` to `lr mrt rib`, and lr-daemon to `lr mrt rib` | RFC 6396: BIRD's dump decodes (peer table plus prefixes), and the daemon's Loc-RIB export round-trips AS path and next hop |

## Session hygiene, policy and kernel interaction

| Script | Peers | What it proves |
| --- | --- | --- |
| `bgp_collision_backoff.sh` | lr-daemon against a fake speaker answering RFC 4486 subcode 7 | section 6.8 collision loss is a backoff signal: the connector waits out the peer's hold window instead of redialing on every TCP connect |
| `bgp_collision_zombie.sh` | restarted lr-daemon against a peer holding a live session to the dead instance | section 6.8 zombie resolution: fresh dials bounce off the peer's Established-protection rule and the daemon backs off |
| `bgp_shutdown_cleanup.sh` | lr-daemon under SIGINT | Cease is sent and every installed route withdrawn, leaving the host FIB as it was found |
| `bgp_blackhole_own_ip.sh` | lr-daemon with a static blackhole for its own listener IP, BIRD as peer | the kernel-mirror skip: the blackhole never shadows local delivery, so the session establishes |
| `rfc8212_bird.sh` | lr-daemon and BIRD 2 | RFC 8212 section 3 default deny-in/deny-out for a policy-less eBGP peer, and the explicit-policy escape hatch |
| `rfc8212_frr.sh` | lr-daemon and FRR bgpd | the same against FRR |
| `md5.sh` | lr to lr, lr to BIRD 2, lr to FRR | RFC 2385: the right key establishes with all three stacks and a wrong key does not |
| `tcp_ao.sh` | two lr-daemons | RFC 5925 TCP-AO: a matching key chain establishes, and the same KeyID with a different secret fails closed |
| `bfd_bird.sh` | lr-daemon and BIRD over a veth pair, one netns each | RFC 5880: both sessions reach Up, BGP rides `bfd on`, and a frozen peer (SIGSTOP, TCP still open) is torn down by BFD rather than by the 60 s hold timer |

## Babel

| Script | Peers | What it proves |
| --- | --- | --- |
| `babel_auth.sh` | two lr babel speakers in one netns | RFC 8967 MAC and PC transport auth: the same key establishes, a restart re-keys with a fresh Index, a wrong key is rejected |
| `babel_dualstack_bird.sh` | lr and BIRD across two user namespaces | the production dual-stack shape: v4 and v6 routes over one link with BIRD as peer |
| `babel_multihop.sh` | three speakers in three namespaces | multi-session transit: routes transit the middle speaker, the dead segment's routes withdraw end to end (section 3.5.5 retraction plus check link), the link returning reconverges |
| `babel_manual_check_link.sh` | two manual-path lr speakers in two namespaces | the manual single-socket path polls its own interface carrier (BIRD `check link` parity) - a carrier loss withdraws the learned route within 3 s, not the 30 s section 3.2.5 hold floor; reconvergence on carrier return |
| `babel_infeasible_no_displace.sh` | lr speakers over a tunnel shape | checks that an infeasible update never displaces a feasible route |
| `babel_reinstall_churn.sh` | two lr speakers | checks that a byte-identical re-install does not re-emit `RouteInstalled` or re-touch the kernel mirror |
| `babel_withdraw_reason.sh` | lr and BIRD | a wildcard retraction (section 4.6.9) logs its real reason instead of the best-path-displacement fallback |
| `babel_multi_nic.sh` | lr with `[[babel.interface]]` globs on a veth pair | interface enumeration and glob matching resolve each block to the right socket |
| `babel_multi_packet_announce.sh` | lr and BIRD across two user namespaces | checks the 1496-octet body cap: an announcement that overflows one datagram splits across multiple, no `babel [|babel]` truncations, BIRD learns every route |
| `babel_router_id_e2e.sh` | two lr speakers with configured `--router-id` | the configured router id rides the wire as the 8-byte Router-Id TLV |
| `babel_v6only_extended.sh` | lr over a v6-only tunnel | RFC 9229 extended next hop: v4 routes ride the v6 transport, inferred and explicit, and v4 blackhole statics survive |
| `babel_ack_answer.sh` | lr and a crafted neighbour on the loopback | RFC 8966 section 3.3: an Acknowledgment Request is answered with an unicast Acknowledgment TLV echoing the opaque value |
| `babel_seqno_forward.sh` | lr with a crafted upstream and a crafted requester | RFC 8966 section 3.8.1.2: an unsatisfiable Seqno Request is forwarded unicast to the route's neighbour with the hop count decremented |
| `babel_seqno_request.sh` | lr and a crafted neighbour on the loopback | RFC 8966 section 3.8.2.2: an infeasible update from the incumbent neighbour generates a unicast Seqno Request asking the origin for the feasibility distance's seqno + 1 |
| `babel_ae_boundary.sh` | lr and a crafted neighbour on the loopback | RFC 8966 section 4.5.2: an Update of an AE the receiver skips (AE 3, an unknown AE) seeds no compression state, so a compressed AE 2 Update that follows installs nothing; a genuine AE 2 Update (the control) installs |

## OSPFv2 (RFC 2328) and Segment Routing (RFC 8665)

| Script | Peers | What it proves |
| --- | --- | --- |
| `ospf.sh` | two lr-daemons over raw sockets | daemon mode end to end: Hello exchange, DBD and LSR loading to Full, Router-LSA origination and flooding, stub-net routes in both directions, dead-timer teardown |
| `ospf_auth.sh` | two lr-daemons, `[ospf.auth] type = "crypto"` (HMAC-SHA-256) | RFC 2328 section D.3 / RFC 5709 end to end: authenticated exchange to Full with routes both ways, the adjacency sustained across further authenticated packets, and a re-keyed restart failing closed (auth drops, dead-timer teardown, kernel route withdrawn) |
| `ospf_bird.sh` | lr-daemon and BIRD 2, ptp over a veth pair | wire compatibility with BIRD's OSPF: master/slave negotiation, LSR loading to Full on both sides, stub nets propagated both ways |
| `ospf_frr.sh` | lr-daemon and FRR ospfd, ptp over a veth pair | the same against ospfd, with dead-timer teardown observed there |
| `ospf_broadcast.sh` | two lr-daemons, `network_type = "broadcast"` | section 9.4 election (higher router id wins DR), section 10.4 DR-to-BDR adjacency, the Network-LSA and the network-referenced intra-area prefix set |
| `ospf_hello_mismatch.sh` | two lr-daemons with mismatched Hello timers, then matched | RFC 2328 section 10.5 receive-time agreement: mismatched HelloInterval/RouterDeadInterval drops name the offending field and no adjacency forms; matched timers converge on the same wire |
| `ospf_gr.sh` | two lr-daemons, one restarting gracefully | RFC 3623 planned restart: Grace-LSA flood, helper retention across the dead interval, re-sync, Grace-LSA flush, and the grace-timeout teardown |
| `ospf_gr_bird.sh` | restarting lr-daemon and a BIRD 2 helper | lr's Grace-LSA engages BIRD's helper mode and BIRD retains the route through the whole restart window |
| `ospf_sr.sh` | two lr-daemons, both `sr_receive` | RFC 8665 reception: Router Information and Extended Prefix opaque LSAs populate the per-node SRDB, and the Loc-RIB resolves the peer's prefix-SID to a label |
| `ospf_sr_adj.sh` | two lr-daemons with `adj_sid` and a mapping server | Extended Link opaque LSAs populate the SRDB with the peer's adjacency segment, and the mapping-server range resolves |
| `ospf_sr_frr.sh` | lr-daemon and FRR ospfd with `capability opaque` | origination to FRR (its LSDB holds lr's Router Information and Extended Prefix LSAs), FRR-originated prefix-SIDs mapped back into lr's Loc-RIB, and lr's Extended Link LSA decoded by FRR |

## OSPFv3 (RFC 5340)

| Script | Peers | What it proves |
| --- | --- | --- |
| `ospf6.sh` | two lr-daemons over raw IPv6 multicast | v3 daemon mode: Hello, DBD and LSR exchange to Full, Router, Link and Intra-Area-Prefix LSAs, IPv6 routes both ways with link-local next hops |
| `ospf6_frr.sh` | lr-daemon and FRR ospf6d, ptp | FRR parses lr's v3 wire shapes (16-byte header, 16-bit dead interval, interface-ID semantics) to Full, and lr learns FRR's prefix over a link-local |
| `ospf6_broadcast.sh` | two lr-daemons, v3 broadcast | section 4.1.2 with the section 9.4 election on router-id identity: the DR originates the Network-LSA and the network-referenced prefix LSA, and transit links replace p2p descriptions |
| `ospf6_frr_broadcast.sh` | lr-daemon and FRR ospf6d on its default broadcast type | both run the election independently, agree on the elected pair, then exchange the broadcast LSA set |
| `ospf6_e_lsa.sh` | two lr-daemons with `extended_lsas = true` | RFC 8362: both daemons originate only the E-Router, E-Link and E-Intra-Area-Prefix forms, so convergence proves the E-LSA exchange and extended-mode SPF |
| `ospf6_e_lsa_endx.sh` | lr-daemon with a locator and `srv6_end_x`, and a plain legacy peer | RFC 9513 section 9.1: the sparse-mode companion E-Router-LSA breaks nothing and the peer projects the End.X SID through its srv6db |
| `ospf6_e_lsa_endx_lan.sh` | three lr-daemons on one bridge broadcast segment | RFC 9513 section 9.2: the election lands DR, BDR and DR-Other, all adjacencies reach Full, and the LAN End.X SID set projects |
| `ospf6_gr.sh` | two lr-daemons, one restarting gracefully | RFC 5187 planned restart: Grace-LSA flood, helper entry, dead-interval retention, and section 2.2 adjacency re-establishment |
| `ospf6_gr_frr.sh` | restarting lr-daemon and an FRR ospf6d helper | ospf6d enters helper mode on lr's Grace-LSAs, retains the adjacency and route across the dead interval, and exits on lr's flush |
| `ospf6_frr_srv6.sh` | lr originator, FRR ospf6d relay, lr receiver | RFC 9513 through a daemon with no SRv6 of its own: ospf6d stores and re-floods lr's Router Information and Locator LSAs, and the far end projects the SIDs |
| `ospf6_checksum_drop.sh` | lr-daemon and a raw-socket packet injector | RFC 5340 section A.4.3.3 receive-side checksum gate: a Hello whose checksum does not verify is dropped at the boundary with the operator-visible warning and no neighbor session, while the byte-identical parameter-matched Hello with a correct checksum forms the neighbor |

## BGP-LS (RFC 7752)

| Script | Peers | What it proves |
| --- | --- | --- |
| `bgpls_bird.sh` | lr-daemon `--protocol bgp,ospf --bgp-ls` against BIRD 2.17+ | RFC 7752 export: the daemon advertises the BGP-LS family (AFI=16388, SAFI=71) on its BGP session and runs the OSPF LSDB -> BGP-LS projection's incremental republish on LSDB changes; BIRD builds the same IGP graph from our session (Node NLRI for the local router-id) that the lr-daemon holds in its OSPF LSDB. Requires BIRD 2.17+ for the `bgp_ls` channel; older BIRD SKIPs cleanly. |

## Compatibility surface and route policy

| Script | Peers | What it proves |
| --- | --- | --- |
| `compat_bird.sh` | lr-daemon loaded from a native `bird.conf`, and BIRD itself | the BIRD compat layer: lr consumes BIRD's configuration directly and peers with BIRD |
| `compat_frr.sh` | lr-daemon loaded from a native `frr.conf`, and FRR bgpd | the FRR compat layer, same shape; see [`COMPAT.md`](COMPAT.md) |
| `filter_dsl_bird.sh` | lr-daemon with `[[filter]]` tables and BIRD | BIRD-shaped filter bodies (prefix-set membership, arithmetic, attribute assignment, if/then/else) evaluate against real BIRD-advertised routes |
| `damping_frr.sh` | lr `[damping]` and FRR bgpd as the flap generator | RFC 2439: FRR-driven flaps suppress at the threshold, decay reactivates, and a post-reuse flap re-installs (BIRD ships no RFD, so FRR is the reference) |
| `translate_corpus.sh` | the `lr-daemon translate` CLI and the `tests/corpus/` golden files | the conversion corpus: every representative BIRD/FRR config converts to its committed `.expected.lr` byte-for-byte through the real CLI binary, so a converter regression surfaces as a diff before it reaches a compat-mode deployment |

## LDP, RPKI-RTR and YANG

| Script | Peers | What it proves |
| --- | --- | --- |
| `ldp.sh` | two lr LSRs in namespaces, multicast discovery | LDP end to end: Hello discovery, TCP 646 session, label bindings, and the kernel dataplane phase |
| `ldp_frr.sh` | lr-daemon and FRR zebra plus ldpd | RFC 5036 wire compatibility with ldpd over a veth pair |
| `ldp_frr_v6.sh` | lr-daemon and FRR zebra plus ldpd, both address families | RFC 7552: the session runs over the IPv6 transport, IPv4 bindings exchange both ways, and the IPv6 FEC is learned from FRR's address family |
| `ldp_v6_gtsm.sh` | lr-daemon LDPoIPv6 in a rootless namespace | RFC 7552 section 9 receive-side enforcement: a low-hop-limit (64) IPv6 SYN is dropped by the listener's `IPV6_MINHOPCOUNT = 255` filter, while a high-hop-limit (255) SYN from a GTSM-enforcing peer is admitted |
| `ldp_md5.sh` | two lr LSRs, then FRR ldpd with `neighbor <lsr-id> password` | RFC 5036 section 2.9.2 / RFC 2385: the same `md5_key` establishes the session and exchanges bindings (over the dual-stack listener's v4-mapped path), a wrong key on the dialing side leaves the adjacency up but the session down with failing dials, and FRR's per-neighbour password interoperates with lr's global key |
| `rtr_bird.sh` | BIRD's RPKI client and lr's mock RTR cache | RFC 8210 codec interop: BIRD's Reset and Serial Query decode through `lr_bgp::rtr` and BIRD installs the served ROAs |
| `rtr_lr.sh` | lr-daemon `[bgp.rpki]` client and lr's mock RTR cache | the daemon client end to end: sync, delta application, expiry withdrawal while disconnected, and `SIGHUP` re-point |
| `yang.sh` | `lr-daemon yang render` and yanglint | the shipped `yang/` modules parse with imports resolved and the RFC 9647 instance data validates as config |

## Shared helpers

`_lib.sh` (rootless namespace and veth topology harness, plus
`lr_pick_port` - the listener-port picker the labs call before their
first daemon binds), `_pick_port.sh` (the probe behind it: a
randomised walk over 16384..32767 that only accepts a port nothing
answers on the listen address), `_lr_daemon.sh` (daemon build, spawn
and log capture) and `_unconfine_frr.sh` (unloads the Ubuntu 26.04
AppArmor profiles for the FRR daemons) are infrastructure the labs
source or the CI jobs run; they are not labs and have no row. The
Python helpers (`babel_decode.py`, `babel_send.py`,
`pcap_icmp_check.py`, `pcap_sniff.py`) build and inspect packets for
the labs that use them. A new shared helper must be added to this
note, because the guard checks that every `.sh` file in
`tests/interop/` is mentioned somewhere on this page.

## Extension notes from running the labs

Each of these was pinned down by a lab; they are the reason the code
has the shape it has.

- **MP-BGP is mandatory in practice.** BIRD refuses a session that does
  not announce Multiprotocol Extensions for a matching family, so the
  daemon advertises IPv4 unicast by default.
- **The ENH capability value is 6 bytes per tuple.** RFC 5549 section 4 and
  RFC 8950 section 4 define repeated `<AFI:2, SAFI:2, NH-AFI:2>`; BIRD and FRR
  both reject a value whose length is not a multiple of six, so the
  5-byte form is not an option.
- **A wildcard Babel retraction must set the withdraw reason.** Without
  it the log falls back to a best-path displacement that never happened.
- **BFD has two state-machine fast paths with ordering constraints.**
  RFC 5880 section 6.8.6 maps Down-plus-Init and Init-plus-Init straight to Up;
  mapping either to Init deadlocks two Active peers in Init. The
  detection time is the peer's multiplier times the negotiated interval,
  and the single-hop TTL filter (RFC 5881 section 5) accepts exactly 255.
- **A next hop equal to the peer address is not always exported.** BIRD
  will not export one, and FRR treats a loopback next hop as martian, so
  the labs advertise RFC 5737 documentation addresses.
- **FRR's vty port range is contended.** Every FRR daemon owns a
  well-known port near 2600 and a packaged install starts some of them,
  so a squatted vty port silently makes bgpd skip its own listener. The
  labs therefore take a port outside that range and verify the prompt
  belongs to the instance they started.

## Extending the suite

Add a reference daemon by following the existing pattern:

1. Write a generator for its config: a unique AS number, high ports, a
   static export prefix.
2. Start it with output redirected under `/tmp/lr_<name>_interop/`.
3. Poll its own table (CLI socket, vty, HTTP API - whatever it exposes)
   for `203.0.113.0/24`, and the daemon's log for `198.51.100.0/24`.
4. Print both logs and explicit `PASS`/`FAIL` lines; exit non-zero on
   failure and zero on skip.
5. Add the row to the matching table above.
6. Add the step to the `interop` job in
   [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) (a lab
   that needs another runner joins the matching job).
   [`tests/lint_ci_wiring.sh`](../tests/lint_ci_wiring.sh) fails the
   build while a lab has no workflow step, so a documented lab cannot
   stay unexecuted.

Lab headers and inline comments follow [`STYLE.md`](STYLE.md): name
what the script proves, its topology or stimulus, the success criteria,
required tools and skip behaviour; state the current requirement or
failure the check guards against instead of a `Root cause`, `History`,
`before the fix`, `pre-fix` or old-bug story. Keep issue and PR numbers
and task codes out of comments, log strings and assertion text. Rewrap
touched header and comment blocks, and word the table row in the
present tense: what the lab checks, not the bug's biography.
