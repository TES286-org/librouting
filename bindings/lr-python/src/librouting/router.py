"""High-level router handle."""

from __future__ import annotations

from ._ffi import ffi, get_lib, alloc_bytes, free_bytes, copy_bytes

# Wire protocol identifiers (mirrors LrProtocol in lr_ffi.h).
PROTO_BGP = 0
PROTO_OSPF = 1
PROTO_OSPF3 = 2
PROTO_BABEL = 3
PROTO_STATIC = 4
PROTO_CONNECTED = 5

# Metric transformation for redistribution pipes.
METRIC_INHERIT = 0
METRIC_FIXED = 1
METRIC_ADD = 2

# NEXT_HOP egress policy ids for `Router.set_next_hop_policy`
# (mirrors the LR_NEXT_HOP_POLICY_* defines in lr_ffi.h).
NEXT_HOP_POLICY_ROLE = 0
NEXT_HOP_POLICY_SELF = 1
NEXT_HOP_POLICY_FORCE = 2
NEXT_HOP_POLICY_PRESERVE = 3


class LrError(Exception):
    pass


class Router:
    """A librouting router instance."""

    def __init__(self):
        lib = get_lib()
        ptr = lib.lr_router_new()
        if ptr == ffi.NULL:
            raise LrError("lr_router_new returned NULL")
        self._ptr = ptr

    def __del__(self):
        if getattr(self, "_ptr", None) is not None:
            get_lib().lr_router_destroy(self._ptr)
            self._ptr = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.__del__()

    def add_bgp_session(self, local_as: int, peer_as: int, local_bgp_id: int,
                        hold_time: int = 90, keepalive: int = 0, asn4: bool = True,
                        graceful_restart: bool = True, gr_restart_time: int = 120,
                        long_lived_gr: bool = False, llgr_stale_time: int = 0,
                        llgr_max_stale_time: int = 0) -> int:
        """Add a BGP session and return its handle.

        ``gr_restart_time`` is the RFC 4724 restart time in seconds.
        ``llgr_stale_time`` is the RFC 9494 long-lived stale time in
        seconds; LLGR requires GR (RFC 9494 section 4.1), so it is only
        advertised when ``graceful_restart`` is set.
        ``llgr_max_stale_time`` optionally caps the stale time received
        from the peer (0 = honour the peer's value).
        """
        h = ffi.new("uint64_t*")
        rc = get_lib().lr_router_add_bgp_session_ext(
            self._ptr,
            int(local_as), int(peer_as), int(local_bgp_id),
            int(hold_time), int(keepalive), 1 if asn4 else 0,
            1 if graceful_restart else 0, int(gr_restart_time),
            1 if long_lived_gr else 0, int(llgr_stale_time),
            int(llgr_max_stale_time),
            h,
        )
        if rc != 0:
            raise LrError(f"lr_router_add_bgp_session failed (rc={rc}): {last_error()}")
        return int(h[0])

    # OSPF area kinds (LR_AREA_*).
    AREA_NORMAL = 0
    AREA_STUB = 1
    AREA_STUB_NO_SUMMARY = 2
    AREA_NSSA = 3
    AREA_NSSA_NO_SUMMARY = 4

    # OSPF interface network types (LR_NET_*).
    NET_PTP = 0
    NET_BROADCAST = 1

    # OSPF protocol versions (LR_OSPF_*).
    OSPF_V2 = 2
    OSPF_V3 = 3

    def add_ospf_session(self, router_id: int, area_id: int) -> int:
        """Add an OSPFv2 session with the library defaults (MTU 1500,
        point-to-point network, Normal area) and return its handle."""
        h = ffi.new("uint64_t*")
        rc = get_lib().lr_router_add_ospf_session(self._ptr, int(router_id), int(area_id), h)
        if rc != 0:
            raise LrError(f"lr_router_add_ospf_session failed (rc={rc}): {last_error()}")
        return int(h[0])

    def add_ospfv3_session(self, router_id: int, area_id: int) -> int:
        """Add an OSPFv3 session (RFC 5340) with the library defaults and
        return its handle. Router IDs stay 32-bit and are shared with
        OSPFv2 within one router; areas are version-exclusive."""
        h = ffi.new("uint64_t*")
        rc = get_lib().lr_router_add_ospfv3_session(self._ptr, int(router_id), int(area_id), h)
        if rc != 0:
            raise LrError(f"lr_router_add_ospfv3_session failed (rc={rc}): {last_error()}")
        return int(h[0])

    def add_ospf_session_ext(self, version: int, router_id: int, area_id: int,
                             area_kind: int = 0, default_metric: int = 0,
                             mtu: int = 1500, network_type: int = 0,
                             interface_ip: int | None = None,
                             neighbor_ip: int | None = None,
                             instance_id: int = 0) -> int:
        """Add an OSPF session with the full knob set and return its handle.

        ``version`` is ``OSPF_V2`` or ``OSPF_V3``; ``area_kind`` one of the
        ``AREA_*`` constants (the stub/NSSA kinds inject a default route
        with ``default_metric``); ``network_type`` is ``NET_PTP`` or
        ``NET_BROADCAST`` (RFC 2328 section 9.1). ``interface_ip`` /
        ``neighbor_ip`` are the section 10.4 segment identities as 32-bit IPv4
        integers (the v2 interface address / the v3 Router ID); ``None``
        leaves them unset. ``instance_id`` is the RFC 5340 section A.3.1
        Instance
        ID the v3 session's packets carry in header byte 14 (FRR
        ``ipv6 ospf6 instance-id``, BIRD ``instance id``); the v2 path
        ignores it and 0 keeps the default.
        """
        h = ffi.new("uint64_t*")
        rc = get_lib().lr_router_add_ospf_session_ext(
            self._ptr,
            int(version), int(router_id), int(area_id),
            int(area_kind), int(default_metric), int(mtu), int(network_type),
            0 if interface_ip is None else 1, int(interface_ip or 0),
            0 if neighbor_ip is None else 1, int(neighbor_ip or 0),
            int(instance_id),
            h,
        )
        if rc != 0:
            raise LrError(f"lr_router_add_ospf_session_ext failed (rc={rc}): {last_error()}")
        return int(h[0])

    def add_babel_session(self, addr: bytes) -> int:
        """Add one Babel interface session (RFC 8966 section 4.2.1) and return
        its handle. ``addr`` is the 4-byte IPv4 or 16-byte IPv6 local
        address announced in Hellos."""
        if len(addr) not in (4, 16):
            raise LrError("add_babel_session: bad address length (want 4 or 16)")
        h = ffi.new("uint64_t*")
        rc = get_lib().lr_router_add_babel_session(
            self._ptr, addr, 1 if len(addr) == 16 else 0, h,
        )
        if rc != 0:
            raise LrError(f"lr_router_add_babel_session failed (rc={rc}): {last_error()}")
        return int(h[0])

    def feed_input(self, session: int, data: bytes) -> None:
        if not data:
            return
        rc = get_lib().lr_router_feed_input(self._ptr, int(session), data, len(data))
        if rc != 0:
            raise LrError(f"lr_router_feed_input failed (rc={rc}): {last_error()}")

    def drain_output(self, session: int) -> bytes:
        b = alloc_bytes()
        rc = get_lib().lr_router_drain_output(self._ptr, int(session), b)
        if rc != 0:
            raise LrError(f"lr_router_drain_output failed (rc={rc}): {last_error()}")
        try:
            return copy_bytes(b)
        finally:
            free_bytes(b)

    def tick(self, now_ms: int) -> None:
        rc = get_lib().lr_router_tick(self._ptr, int(now_ms))
        if rc != 0:
            raise LrError(f"lr_router_tick failed (rc={rc}): {last_error()}")

    def start_session(self, session: int) -> None:
        """Begin protocol operation (BGP: ManualStart + TransportOpen)."""
        rc = get_lib().lr_router_start_session(self._ptr, int(session))
        if rc != 0:
            raise LrError(f"lr_router_start_session failed (rc={rc}): {last_error()}")

    def set_mrai(self, session: int, interval_ms: int) -> None:
        """Set the per-prefix RFC 4271 UPDATE batching interval in milliseconds.

        Set ``interval_ms`` to zero to disable batching and flush pending updates.
        """
        rc = get_lib().lr_router_set_mrai(self._ptr, int(session), int(interval_ms))
        if rc != 0:
            raise LrError(f"lr_router_set_mrai failed (rc={rc}): {last_error()}")

    def set_add_path(self, session: int, enabled: bool) -> None:
        """Enable or disable RFC 7911 Add-Path on one BGP session.

        Call after ``add_bgp_session`` and before ``start_session`` - the
        capability is negotiated in OPEN. The peer must also offer
        Add-Path; see :meth:`set_add_path_max_paths`.
        """
        rc = get_lib().lr_router_set_add_path(
            self._ptr, int(session), 1 if enabled else 0
        )
        if rc != 0:
            raise LrError(f"lr_router_set_add_path failed (rc={rc}): {last_error()}")

    def set_add_path_max_paths(self, max_paths: int) -> None:
        """Cap how many paths per prefix the RFC 7911 decision process keeps.

        Router-wide; values below 1 are clamped to 1 (single-path).
        """
        rc = get_lib().lr_router_set_add_path_max_paths(self._ptr, int(max_paths))
        if rc != 0:
            raise LrError(
                f"lr_router_set_add_path_max_paths failed (rc={rc}): {last_error()}"
            )

    def set_ebgp_requires_policy(self, enabled: bool) -> None:
        """Enable or disable the RFC 8212 default eBGP route behaviors.

        When enabled, an external BGP session (eBGP or a confederation
        boundary) with no explicit import policy declared via
        :meth:`set_session_policy` discards received routes, and one with
        no export policy advertises nothing (RFC 8212 section 3).
        """
        rc = get_lib().lr_router_set_ebgp_requires_policy(
            self._ptr, 1 if enabled else 0
        )
        if rc != 0:
            raise LrError(
                f"lr_router_set_ebgp_requires_policy failed (rc={rc}): {last_error()}"
            )

    def set_enforce_first_as(self, enabled: bool) -> None:
        """Enable or disable FRR ``bgp enforce-first-as`` (W2.2).

        When enabled, an UPDATE received from an external BGP peer (eBGP
        or a confederation boundary) whose AS_PATH leftmost sequence
        segment's first AS is not the peer's negotiated AS is rejected
        before the Adj-RIB-In. When off (the default -
        ``no bgp enforce-first-as``), the route is admitted subject to the
        ordinary policy and safety checks. iBGP and confederation-internal
        sessions are exempt, mirroring FRR.
        """
        rc = get_lib().lr_router_set_enforce_first_as(
            self._ptr, 1 if enabled else 0
        )
        if rc != 0:
            raise LrError(
                f"lr_router_set_enforce_first_as failed (rc={rc}): {last_error()}"
            )

    def set_session_policy(self, session: int, import_: bool, export: bool) -> None:
        """Declare which directions of a BGP session carry explicit policy.

        RFC 8212 section 3: a direction left false is subject to the default
        deny when :meth:`set_ebgp_requires_policy` is active. The policy
        itself runs through the hook chain. Unknown session handles
        raise.
        """
        rc = get_lib().lr_router_set_session_policy(
            self._ptr,
            int(session),
            1 if import_ else 0,
            1 if export else 0,
        )
        if rc != 0:
            raise LrError(
                f"lr_router_set_session_policy failed (rc={rc}): {last_error()}"
            )

    def set_extended_next_hop(self, session: int,
                              tuples: list[tuple[int, int, int]] | None = None) -> None:
        """Configure RFC 5549 Extended Next-Hop on a BGP session.

        Each tuple is ``(nlri_afi, nlri_safi, nexthop_afi)`` - the
        canonical entry is ``(1, 1, 2)`` (IPv4 unicast over an IPv6
        next-hop). Pass ``None`` or an empty list to clear.

        Must be called after :meth:`add_bgp_session` and before
        :meth:`start_session` - the capability is negotiated in OPEN.
        """
        if not tuples:
            rc = get_lib().lr_router_set_extended_next_hop(
                self._ptr, int(session), ffi.NULL, 0
            )
        else:
            buf = bytearray()
            for nlri_afi, nlri_safi, nh_afi in tuples:
                buf += int(nlri_afi).to_bytes(2, "big")
                buf += bytes([int(nlri_safi) & 0xFF])
                buf += int(nh_afi).to_bytes(2, "big")
            rc = get_lib().lr_router_set_extended_next_hop(
                self._ptr, int(session), bytes(buf), len(tuples)
            )
        if rc != 0:
            raise LrError(
                f"lr_router_set_extended_next_hop failed (rc={rc}): {last_error()}"
            )

    def set_mp_families(self, session: int,
                        families: list[tuple[int, int]] | None = None) -> None:
        """Override the MP-BGP address families advertised in OPEN.

        Each entry is ``(afi, safi)`` - e.g. ``(1, 1)`` for IPv4 unicast
        and ``(2, 1)`` for IPv6 unicast. Pass ``None`` or empty to clear
        (the session then advertises no MP-BGP families).
        """
        if not families:
            rc = get_lib().lr_router_set_mp_families(
                self._ptr, int(session), ffi.NULL, 0
            )
        else:
            buf = bytearray()
            for afi, safi in families:
                buf += int(afi).to_bytes(2, "big")
                buf += bytes([0])  # reserved
                buf += bytes([int(safi) & 0xFF])
            rc = get_lib().lr_router_set_mp_families(
                self._ptr, int(session), bytes(buf), len(families)
            )
        if rc != 0:
            raise LrError(
                f"lr_router_set_mp_families failed (rc={rc}): {last_error()}"
            )

    def set_local_address(self, session: int, addr: str) -> None:
        """Set the local source address for next-hop-self egress.

        Accepts an IPv4 or IPv6 literal. For RFC 5549 ENH egress over
        IPv6 pass an IPv6 literal. Must be called before
        :meth:`start_session`.
        """
        import ipaddress
        ip = ipaddress.ip_address(addr)
        family = 1 if ip.version == 4 else 2
        packed = ip.packed
        rc = get_lib().lr_router_set_local_address(
            self._ptr, int(session), int(family), packed, len(packed)
        )
        if rc != 0:
            raise LrError(
                f"lr_router_set_local_address failed (rc={rc}): {last_error()}"
            )

    def set_next_hop_policy(self, session: int, mode: int) -> None:
        """Set the per-session NEXT_HOP egress policy.

        ``mode`` is one of ``NEXT_HOP_POLICY_ROLE`` (0, the RFC 4271
        role-based default), ``NEXT_HOP_POLICY_SELF`` (1, FRR
        ``neighbor X next-hop-self`` / BIRD ``next hop self``),
        ``NEXT_HOP_POLICY_FORCE`` (2, FRR ``next-hop-self force`` -
        rewrite iBGP-learned routes too) or
        ``NEXT_HOP_POLICY_PRESERVE`` (3, FRR ``attribute-unchanged
        next-hop`` / BIRD ``next hop keep``). Any other value raises
        :class:`LrError` (fail closed on a typo). Must be called
        before :meth:`start_session`; unknown handles or
        already-established sessions raise :class:`LrError`.
        """
        rc = get_lib().lr_router_set_next_hop_policy(
            self._ptr, int(session), int(mode)
        )
        if rc != 0:
            raise LrError(
                f"lr_router_set_next_hop_policy failed (rc={rc}): {last_error()}"
            )

    def set_default_ipv4_unicast(self, session: int, enabled: bool) -> None:
        """Configure FRR ``bgp default ipv4-unicast`` (W2.1) for one session.

        When ``enabled`` is ``True`` (the default), IPv4 unicast is
        implicitly active even when :meth:`set_mp_families` did not list
        it. When ``False``, IPv4 unicast must be added explicitly via
        :meth:`set_mp_families` to be active - the FRR
        ``no bgp default ipv4-unicast`` posture. Must be called before
        :meth:`start_session`; unknown handles or already-established
        sessions raise :class:`LrError`.
        """
        rc = get_lib().lr_router_set_default_ipv4_unicast(
            self._ptr, int(session), 1 if enabled else 0
        )
        if rc != 0:
            raise LrError(
                f"lr_router_set_default_ipv4_unicast failed (rc={rc}): {last_error()}"
            )

    def set_local_as_tolerance(self, session: int, tolerance: int) -> None:
        """Configure FRR ``neighbor X allowas-in N`` / BIRD ``allow local as`` (W2.3).

        ``tolerance = 0`` (the default) rejects any occurrence of the
        local AS in a received AS_PATH (RFC 4271 section 9.1.2.15). ``N > 0``
        admits a route whose AS_PATH contains the local AS up to N
        times (FRR ``allowas-in N``, default N=1).
        ``tolerance = 0xFFFFFFFF`` (``math.inf``-equivalent for the
        unsigned 32-bit field) admits any number (FRR ``allowas-any``).
        iBGP is exempt. Must be called before :meth:`start_session`;
        unknown handles or already-established sessions raise
        :class:`LrError`.
        """
        if tolerance < 0 or tolerance > 0xFFFFFFFF:
            raise LrError(
                f"tolerance out of range [0, 0xFFFFFFFF]: {tolerance}"
            )
        rc = get_lib().lr_router_set_local_as_tolerance(
            self._ptr, int(session), int(tolerance)
        )
        if rc != 0:
            raise LrError(
                f"lr_router_set_local_as_tolerance failed (rc={rc}): {last_error()}"
            )

    def set_soft_reconfig_inbound(self, session: int, enabled: bool) -> None:
        """Configure FRR ``neighbor X soft-reconfiguration inbound`` (W2.4).

        When ``enabled`` is ``True``, the router retains the
        pre-policy Adj-RIB-In for this session - the raw received
        routes before the import hook chain runs - so
        :meth:`soft_reconfig_inbound` can re-evaluate the policy
        without re-fetching from the peer (``clear ip bgp * soft
        in``). Off by default (FRR's default; the cost is duplicate
        RIB memory per peer). Must be called before
        :meth:`start_session`; unknown handles or already-established
        sessions raise :class:`LrError`.
        """
        rc = get_lib().lr_router_set_soft_reconfig_inbound(
            self._ptr, int(session), 1 if enabled else 0
        )
        if rc != 0:
            raise LrError(
                f"lr_router_set_soft_reconfig_inbound failed (rc={rc}): {last_error()}"
            )

    def soft_reconfig_inbound(self, session: int) -> int:
        """FRR ``clear ip bgp * soft in`` (W2.4).

        Re-evaluate the import policy against the pre-policy
        Adj-RIB-In for this session, replacing the session's entries
        in the post-policy RIB with the re-imported routes. Returns
        the number of routes re-evaluated. No-ops (returns 0) when
        the session did not have :meth:`set_soft_reconfig_inbound`
        enabled - the pre-policy RIB was not retained. Unknown
        handles raise :class:`LrError`.
        """
        rc = get_lib().lr_router_soft_reconfig_inbound(self._ptr, int(session))
        if rc < 0:
            raise LrError(
                f"lr_router_soft_reconfig_inbound failed (rc={rc}): {last_error()}"
            )
        return int(rc)

    def request_route_refresh(self, session: int, afi: int = 1, safi: int = 1) -> bool:
        """Ask an established BGP peer to resend an RFC 2918 address family.

        Returns ``False`` if the peer did not negotiate route refresh.
        """
        rc = get_lib().lr_router_request_route_refresh(
            self._ptr, int(session), int(afi), int(safi)
        )
        if rc < 0:
            raise LrError(
                f"lr_router_request_route_refresh failed (rc={rc}): {last_error()}"
            )
        return bool(rc)

    def originate_v4(self, prefix: str, next_hop: str | None = None) -> None:
        """Originate a local IPv4 route, e.g. originate_v4("203.0.113.0/24", "192.0.2.1")."""
        addr_str, _, plen_str = prefix.partition("/")
        plen = int(plen_str) if plen_str else 32
        parts = addr_str.split(".")
        if len(parts) != 4:
            raise LrError(f"invalid IPv4 prefix: {prefix}")
        try:
            addr = bytes(int(p) for p in parts)
        except ValueError as e:
            raise LrError(f"invalid IPv4 prefix: {prefix}") from e
        if next_hop is not None:
            nh_parts = next_hop.split(".")
            if len(nh_parts) != 4:
                raise LrError(f"invalid next-hop: {next_hop}")
            try:
                nh = bytes(int(p) for p in nh_parts)
            except ValueError as e:
                raise LrError(f"invalid next-hop: {next_hop}") from e
            nh_buf = ffi.new("uint8_t[]", nh)
            rc = get_lib().lr_router_originate_v4(self._ptr, addr, plen, nh_buf)
        else:
            rc = get_lib().lr_router_originate_v4(self._ptr, addr, plen, ffi.NULL)
        if rc != 0:
            raise LrError(f"lr_router_originate_v4 failed (rc={rc}): {last_error()}")

    def originate_v6(self, prefix: str, next_hop: str | None = None) -> None:
        """Originate a local IPv6 unicast route, e.g. originate_v6("2001:db8::/32").

        The route is advertised to established MP-BGP peers via
        MP_REACH_NLRI.
        """
        addr, plen = _parse_v6_prefix(prefix)
        nh_buf = _parse_v6_next_hop(next_hop)
        rc = get_lib().lr_router_originate_v6(self._ptr, addr, plen, nh_buf)
        if rc != 0:
            raise LrError(f"lr_router_originate_v6 failed (rc={rc}): {last_error()}")

    def withdraw_v4(self, prefix: str) -> bool:
        """Withdraw a locally originated IPv4 route (FRR ``no network``).

        Returns ``True`` when a route was withdrawn; ``False`` when the
        prefix was not locally originated (an idempotent no-op, matching
        FRR/BIRD ``no network`` on an absent statement).
        """
        addr, plen = _parse_v4_prefix(prefix)
        rc = get_lib().lr_router_withdraw_v4(self._ptr, addr, plen)
        if rc < 0:
            raise LrError(f"lr_router_withdraw_v4 failed (rc={rc}): {last_error()}")
        return rc == 0

    def withdraw_v6(self, prefix: str) -> bool:
        """Withdraw a locally originated IPv6 unicast route.

        See ``withdraw_v4`` for the semantics and the return value.
        """
        addr, plen = _parse_v6_prefix(prefix)
        rc = get_lib().lr_router_withdraw_v6(self._ptr, addr, plen)
        if rc < 0:
            raise LrError(f"lr_router_withdraw_v6 failed (rc={rc}): {last_error()}")
        return rc == 0

    def install_static_v4(self, prefix: str, next_hop: str | None = None,
                          metric: int = 0, tag: int = 0) -> None:
        """Install a static IPv4 route into the Loc-RIB (BIRD ``protocol
        static``, FRR ``ip route``).

        The route's protocol is ``Static`` and its admin distance is 1,
        so it wins over every dynamic protocol except Connected. Pass
        ``next_hop=None`` to install a blackhole route (FRR ``Null0``,
        BIRD ``blackhole``). ``metric`` is the per-route metric within
        the static protocol (lower wins); ``tag`` is an optional 32-bit
        route tag carried through redistribution pipes (0 means no tag).
        """
        addr, plen = _parse_v4_prefix(prefix)
        nh_buf = _parse_v4_next_hop(next_hop)
        rc = get_lib().lr_router_install_static_v4(
            self._ptr, addr, plen, nh_buf, int(metric), int(tag)
        )
        if rc != 0:
            raise LrError(
                f"lr_router_install_static_v4 failed (rc={rc}): {last_error()}"
            )

    def install_static_v6(self, prefix: str, next_hop: str | None = None,
                          metric: int = 0, tag: int = 0) -> None:
        """Install a static IPv6 route into the Loc-RIB.

        See ``install_static_v4`` for the semantics.
        """
        addr, plen = _parse_v6_prefix(prefix)
        nh_buf = _parse_v6_next_hop(next_hop)
        rc = get_lib().lr_router_install_static_v6(
            self._ptr, addr, plen, nh_buf, int(metric), int(tag)
        )
        if rc != 0:
            raise LrError(
                f"lr_router_install_static_v6 failed (rc={rc}): {last_error()}"
            )

    def uninstall_static_v4(self, prefix: str) -> bool:
        """Remove a previously-installed static IPv4 route.

        Returns ``True`` when a route was removed; ``False`` when the
        prefix was not a static route (an idempotent no-op, matching
        ``withdraw_v4``'s contract).
        """
        addr, plen = _parse_v4_prefix(prefix)
        rc = get_lib().lr_router_uninstall_static_v4(self._ptr, addr, plen)
        if rc < 0:
            raise LrError(
                f"lr_router_uninstall_static_v4 failed (rc={rc}): {last_error()}"
            )
        return rc == 0

    def uninstall_static_v6(self, prefix: str) -> bool:
        """Remove a previously-installed static IPv6 route.

        See ``uninstall_static_v4`` for the semantics and the return value.
        """
        addr, plen = _parse_v6_prefix(prefix)
        rc = get_lib().lr_router_uninstall_static_v6(self._ptr, addr, plen)
        if rc < 0:
            raise LrError(
                f"lr_router_uninstall_static_v6 failed (rc={rc}): {last_error()}"
            )
        return rc == 0

    def install_connected_v4(self, prefix: str, next_hop: str | None = None,
                             metric: int = 0, if_id: int = 0) -> None:
        """Install an interface-connected IPv4 route into the Loc-RIB
        (BIRD ``protocol direct``, FRR ``redistribute connected``).

        The route's protocol is ``Connected`` and its admin distance is
        0, so it wins over a static route of the same prefix (admin
        distance 1) and competes with the dynamic protocols' lower
        preferences by admin distance. Pass ``next_hop=None`` to install
        a blackhole route (a kernel p2p /32 the daemon has no gateway
        for). ``metric`` is the per-route metric within the connected
        protocol (lower wins); ``if_id`` is a small opaque stable id the
        daemon allocates per interface - it is carried in the route's
        ``origin.peer`` field so a status renderer can attribute the
        route back to the interface it came from. Pass 0 when the
        caller does not allocate per-interface ids.
        """
        addr, plen = _parse_v4_prefix(prefix)
        nh_buf = _parse_v4_next_hop(next_hop)
        rc = get_lib().lr_router_install_connected_v4(
            self._ptr, addr, plen, nh_buf, int(metric), int(if_id)
        )
        if rc != 0:
            raise LrError(
                f"lr_router_install_connected_v4 failed (rc={rc}): {last_error()}"
            )

    def install_connected_v6(self, prefix: str, next_hop: str | None = None,
                             metric: int = 0, if_id: int = 0) -> None:
        """Install an interface-connected IPv6 route into the Loc-RIB.

        See ``install_connected_v4`` for the semantics.
        """
        addr, plen = _parse_v6_prefix(prefix)
        nh_buf = _parse_v6_next_hop(next_hop)
        rc = get_lib().lr_router_install_connected_v6(
            self._ptr, addr, plen, nh_buf, int(metric), int(if_id)
        )
        if rc != 0:
            raise LrError(
                f"lr_router_install_connected_v6 failed (rc={rc}): {last_error()}"
            )

    def uninstall_connected_v4(self, prefix: str) -> bool:
        """Remove a previously-installed connected IPv4 route.

        Returns ``True`` when a route was removed; ``False`` when the
        prefix was not a connected route (an idempotent no-op, matching
        ``uninstall_static_v4``'s contract).
        """
        addr, plen = _parse_v4_prefix(prefix)
        rc = get_lib().lr_router_uninstall_connected_v4(self._ptr, addr, plen)
        if rc < 0:
            raise LrError(
                f"lr_router_uninstall_connected_v4 failed (rc={rc}): {last_error()}"
            )
        return rc == 0

    def uninstall_connected_v6(self, prefix: str) -> bool:
        """Remove a previously-installed connected IPv6 route.

        See ``uninstall_connected_v4`` for the semantics and the return value.
        """
        addr, plen = _parse_v6_prefix(prefix)
        rc = get_lib().lr_router_uninstall_connected_v6(self._ptr, addr, plen)
        if rc < 0:
            raise LrError(
                f"lr_router_uninstall_connected_v6 failed (rc={rc}): {last_error()}"
            )
        return rc == 0

    def originate_labeled_v4(self, prefix: str, labels: list[int],
                              next_hop: str | None = None) -> None:
        """Originate an RFC 8277 labelled IPv4 BGP route (AFI=1, SAFI=4).

        ``labels`` is a list of 20-bit MPLS label values (top of stack
        first); the bottom-of-stack bit is set automatically.
        """
        addr, plen = _parse_v4_prefix(prefix)
        labels_arr = ffi.new("uint32_t[]", [int(v) & 0xfffff for v in labels])
        nh_buf = _parse_v4_next_hop(next_hop)
        rc = get_lib().lr_router_originate_labeled_v4(
            self._ptr, addr, plen, labels_arr, len(labels), nh_buf
        )
        if rc != 0:
            raise LrError(
                f"lr_router_originate_labeled_v4 failed (rc={rc}): {last_error()}"
            )

    def originate_labeled_v6(self, prefix: str, labels: list[int],
                              next_hop: str | None = None) -> None:
        """Originate an RFC 8277 labelled IPv6 BGP route (AFI=2, SAFI=4).

        See ``originate_labeled_v4`` for the label-stack semantics.
        """
        addr, plen = _parse_v6_prefix(prefix)
        labels_arr = ffi.new("uint32_t[]", [int(v) & 0xfffff for v in labels])
        nh_buf = _parse_v6_next_hop(next_hop)
        rc = get_lib().lr_router_originate_labeled_v6(
            self._ptr, addr, plen, labels_arr, len(labels), nh_buf
        )
        if rc != 0:
            raise LrError(
                f"lr_router_originate_labeled_v6 failed (rc={rc}): {last_error()}"
            )

    def poll_events(self, capacity: int = 32) -> list[dict]:
        """Poll up to ``capacity`` pending router events (ROADMAP-v3 D5.5).

        Returns a list of dicts with the fields ``kind`` (int),
        ``session``, ``prefix`` (bytes), ``prefix_len``, ``is_ipv6``,
        ``path_id``, ``count``, ``limit``, ``pct``, ``action`` and
        ``text``. Events beyond the buffer are requeued, so polling
        with a small buffer loses nothing. Transport-plane events
        (outgoing bytes, timers) never surface here.
        """
        if capacity <= 0:
            raise LrError(f"poll_events: capacity must be positive, got {capacity}")
        arr = ffi.new("lr_event_t[]", capacity)
        n = get_lib().lr_router_poll_events(self._ptr, arr, capacity)
        if n < 0:
            raise LrError(f"lr_router_poll_events failed (rc={n}): {last_error()}")
        out = []
        for i in range(n):
            e = arr[i]
            text_end = 0
            while text_end < len(e.text) and e.text[text_end] != 0:
                text_end += 1
            out.append({
                "kind": e.kind,
                "session": e.session,
                "prefix": bytes(e.prefix),
                "prefix_len": e.prefix_len,
                "is_ipv6": e.is_ipv6 != 0,
                "path_id": e.path_id,
                "count": e.count,
                "limit": e.limit,
                "pct": e.pct,
                "action": e.action,
                "text": ffi.unpack(e.text, text_end).decode("utf-8", "replace"),
            })
        return out

    def rib_len(self) -> int:
        n = get_lib().lr_router_rib_len(self._ptr)
        if n < 0:
            raise LrError(f"lr_router_rib_len failed (rc={n})")
        return int(n)

    def rib_dump(self) -> str:
        """Dump the Loc-RIB as a text table (one route per line)."""
        b = alloc_bytes()
        rc = get_lib().lr_router_rib_dump(self._ptr, b)
        if rc != 0:
            raise LrError(f"lr_router_rib_dump failed (rc={rc}): {last_error()}")
        try:
            return copy_bytes(b).decode("utf-8", errors="replace")
        finally:
            free_bytes(b)

    def sessions_dump(self) -> str:
        """Dump every session's operational summary (one line per session)."""
        b = alloc_bytes()
        rc = get_lib().lr_router_sessions_dump(self._ptr, b)
        if rc != 0:
            raise LrError(f"lr_router_sessions_dump failed (rc={rc}): {last_error()}")
        try:
            return copy_bytes(b).decode("utf-8", errors="replace")
        finally:
            free_bytes(b)

    # ------------------------------------------------------------------
    # Structured inspection surface (issue #92).
    #
    # These methods mirror the Rust pub API of `DefaultRouter` - same
    # names, same return shape - so an embedder no longer has to
    # parse the JSON-form `sessions_dump` / `rib_dump` output.
    # ------------------------------------------------------------------

    def session_count(self) -> int:
        """Number of sessions currently registered on the router.

        Mirrors ``DefaultRouter::session_summaries().len()``.
        """
        return int(get_lib().lr_router_session_count(self._ptr))

    def session_summary_at(self, index: int) -> dict:
        """Read one session summary by index.

        Mirrors ``DefaultRouter::session_summaries()[index]``. The
        order is stable (insertion order, sorted by handle). Raises
        :class:`LrError` when ``index`` is out of range.
        """
        out = ffi.new("lr_session_summary_t*")
        rc = get_lib().lr_router_session_summary_at(self._ptr, index, out)
        if rc != 0:
            raise LrError(
                f"lr_router_session_summary_at failed (rc={rc}): {last_error()}"
            )
        return _decode_session_summary(out)

    def session_summaries(self) -> list[dict]:
        """Snapshot of every session's operational summary.

        Convenience wrapper around :meth:`session_count` +
        :meth:`session_summary_at`. Mirrors
        ``DefaultRouter::session_summaries()``.
        """
        n = self.session_count()
        return [self.session_summary_at(i) for i in range(n)]

    def ospf_area_count(self) -> int:
        """Number of OSPF areas the router currently holds.

        Mirrors ``DefaultRouter::ospf_area_ids().len()``.
        """
        return int(get_lib().lr_router_ospf_area_count(self._ptr))

    def ospf_area_id_at(self, index: int) -> int:
        """Read one OSPF area ID by index. Mirrors
        ``DefaultRouter::ospf_area_ids()[index]``. The order is
        ascending (BTreeMap iteration).
        """
        out = ffi.new("uint32_t*")
        rc = get_lib().lr_router_ospf_area_id_at(self._ptr, index, out)
        if rc != 0:
            raise LrError(
                f"lr_router_ospf_area_id_at failed (rc={rc}): {last_error()}"
            )
        return int(out[0])

    def ospf_area_ids(self) -> list[int]:
        """Snapshot of every OSPF area ID. Convenience wrapper around
        :meth:`ospf_area_count` + :meth:`ospf_area_id_at`.
        """
        n = self.ospf_area_count()
        return [self.ospf_area_id_at(i) for i in range(n)]

    def ospf_area_topology_version(self, area_id: int) -> int:
        """OSPF area topology version - a monotonic counter bumped on
        every *content* change of a topology LSA (types 1-5, 7).

        Mirrors ``DefaultRouter::ospf_area_topology_version``. Raises
        :class:`LrError` when the area is unknown.
        """
        out = ffi.new("uint64_t*")
        rc = get_lib().lr_router_ospf_area_topology_version(
            self._ptr, area_id, out
        )
        if rc != 0:
            raise LrError(
                f"lr_router_ospf_area_topology_version failed (rc={rc}): "
                f"{last_error()}"
            )
        return int(out[0])

    def ospf_area_lsa(
        self,
        area_id: int,
        ls_type: int,
        link_state_id: int,
        advertising_router: int,
    ) -> dict:
        """Read one LSA out of an area's LSDB by its exact key.

        Mirrors ``DefaultRouter::ospf_area_lsa``. Raises
        :class:`LrError` when the area or LSA is unknown. The returned
        dict carries the LSA header fields plus the LSA body as
        ``body`` (bytes).
        """
        out = ffi.new("lr_ospf_lsa_t*")
        rc = get_lib().lr_router_ospf_area_lsa(
            self._ptr,
            area_id,
            ls_type,
            link_state_id,
            advertising_router,
            out,
        )
        if rc != 0:
            raise LrError(
                f"lr_router_ospf_area_lsa failed (rc={rc}): {last_error()}"
            )
        result = _decode_ospf_lsa(out)
        # The body bytes are owned by the caller through lr_bytes_t -
        # free them once we have copied the bytes into Python.
        free_bytes(ffi.addressof(out.body))
        return result

    def bgp_session_identity_hash(self) -> int:
        """Stable, content-derived hash that changes when the set of
        BGP sessions changes structurally (session added/removed,
        peer address changed, ASN4 mode flipped).

        Mirrors ``DefaultRouter::bgp_session_identity_hash``.
        """
        return int(get_lib().lr_router_bgp_session_identity_hash(self._ptr))

    def drain_ospf_grace_events(self, capacity: int = 32) -> list[dict]:
        """Drain pending OSPF Graceful-Restart events (RFC 3623 section 3 /
        RFC 5187 section 2). Mirrors ``DefaultRouter::drain_ospf_grace_events``.
        Events past ``capacity`` stay queued for the next call.
        """
        if capacity <= 0:
            raise LrError(
                f"drain_ospf_grace_events: capacity must be positive, got {capacity}"
            )
        arr = ffi.new("lr_ospf_grace_event_t[]", capacity)
        n = get_lib().lr_router_drain_ospf_grace_events(
            self._ptr, arr, capacity
        )
        if n < 0:
            raise LrError(
                f"lr_router_drain_ospf_grace_events failed (rc={n}): "
                f"{last_error()}"
            )
        return [_decode_ospf_grace_event(arr[i]) for i in range(int(n))]

    # ------------------------------------------------------------------
    # OSPF runtime: virtual links + AS-external redistribution (issue
    # #92, mirrors crates/lr-ffi/src/router_ospf_runtime.rs). The
    # methods mirror the Rust DefaultRouter trait surface one-to-one.
    # ------------------------------------------------------------------

    def ospf_add_virtual_link(self, transit_area: int, endpoint: int) -> bool:
        """Configure a virtual link to the area border router
        ``endpoint``, riding through ``transit_area`` (RFC 2328 section 15).
        Returns ``True`` when the link was added; ``False`` when OSPF
        is not active, the transit area is not attached, runs OSPFv3
        or is a stub/NSSA area, the endpoint is this router itself, or
        the link already exists.
        """
        rc = get_lib().lr_router_ospf_add_virtual_link(
            self._ptr, int(transit_area), int(endpoint)
        )
        if rc < 0:
            raise LrError(
                f"lr_router_ospf_add_virtual_link failed (rc={rc}): "
                f"{last_error()}"
            )
        return rc == 1

    def ospf_remove_virtual_link(self, transit_area: int, endpoint: int) -> bool:
        """Remove a configured virtual link, tearing down its
        backbone adjacency (and the routes it justified) when it was
        up. Returns ``True`` when the link existed and was removed,
        ``False`` when no such link was configured.
        """
        rc = get_lib().lr_router_ospf_remove_virtual_link(
            self._ptr, int(transit_area), int(endpoint)
        )
        if rc < 0:
            raise LrError(
                f"lr_router_ospf_remove_virtual_link failed (rc={rc}): "
                f"{last_error()}"
            )
        return rc == 1

    def ospf_virtual_link_up(self, transit_area: int, endpoint: int) -> bool:
        """Whether the virtual link through ``transit_area`` to
        ``endpoint`` is currently up (RFC 2328 section 15)."""
        rc = get_lib().lr_router_ospf_virtual_link_up(
            self._ptr, int(transit_area), int(endpoint)
        )
        if rc < 0:
            raise LrError(
                f"lr_router_ospf_virtual_link_up failed (rc={rc}): "
                f"{last_error()}"
            )
        return rc == 1

    def ospf_virtual_link_session(
        self, transit_area: int, endpoint: int
    ) -> int | None:
        """The backbone session handle of an up virtual link (RFC
        2328 section 15). Returns ``None`` when the link is down - the
        embedder wires the transport: drain it via
        :meth:`drain_output` and deliver the bytes to the peer
        endpoint's virtual session (tunnelled through the transit
        area), feeding what returns the same way.
        """
        out = ffi.new("uint64_t*")
        rc = get_lib().lr_router_ospf_virtual_link_session(
            self._ptr, int(transit_area), int(endpoint), out
        )
        if rc < 0:
            raise LrError(
                f"lr_router_ospf_virtual_link_session failed (rc={rc}): "
                f"{last_error()}"
            )
        if rc == 1:
            return int(out[0])
        return None

    def ospf_redistribute(self, dest: "OspfExternalDest") -> bool:
        """Redistribute one external destination on the OSPFv2 plane
        (RFC 2328 section 12.4.3): originate a type-5 AS-external-LSA (and a
        type-7 NSSA-LSA in NSSA areas) into every attached OSPFv2
        area. The ``dest`` handle is borrowed (the caller still owns
        it). Returns ``True`` when the redistribution intent was
        recorded; ``False`` when the destination's prefix is not
        IPv4 - use :meth:`ospf_redistribute_v3` for IPv6.
        """
        from .ospf import OspfExternalDest
        if not isinstance(dest, OspfExternalDest):
            raise LrError("dest must be an OspfExternalDest")
        rc = get_lib().lr_router_ospf_redistribute(self._ptr, dest._ptr)
        if rc < 0:
            raise LrError(
                f"lr_router_ospf_redistribute failed (rc={rc}): "
                f"{last_error()}"
            )
        return rc == 1

    def ospf_unredistribute(self, prefix: str) -> bool:
        """Drop the redistribution intent covering ``prefix`` on the
        OSPFv2 plane (RFC 2328 section 12.4.3, RFC 3101 section 2.4):
        MaxAge-flush
        the self-originated type-5 / type-7 LSA from every area.
        Returns ``True`` when a matching redistribution existed and
        was flushed.

        ``prefix`` accepts an IPv4 or IPv6 literal with a prefix
        length (``"10.0.0.0/24"``, ``"2001:db8::/48"``). IPv6
        prefixes route to :meth:`ospf_unredistribute_v3`.
        """
        c_prefix = _prefix_to_core(prefix)
        rc = get_lib().lr_router_ospf_unredistribute(self._ptr, c_prefix)
        if rc < 0:
            raise LrError(
                f"lr_router_ospf_unredistribute failed (rc={rc}): "
                f"{last_error()}"
            )
        return rc == 1

    def ospf_redistribute_v3(self, dest: "OspfV3ExternalDest") -> bool:
        """Redistribute one external destination on the OSPFv3 plane
        (RFC 5340 section 4.4.3.6). The ``dest`` handle is borrowed. Returns
        ``True`` when the intent was recorded; ``False`` when the
        prefix is not IPv6 or the forwarding address is illegal.
        """
        from .ospf import OspfV3ExternalDest
        if not isinstance(dest, OspfV3ExternalDest):
            raise LrError("dest must be an OspfV3ExternalDest")
        rc = get_lib().lr_router_ospf_redistribute_v3(self._ptr, dest._ptr)
        if rc < 0:
            raise LrError(
                f"lr_router_ospf_redistribute_v3 failed (rc={rc}): "
                f"{last_error()}"
            )
        return rc == 1

    def ospf_unredistribute_v3(self, prefix: str) -> bool:
        """Drop the redistribution intent covering ``prefix`` on the
        OSPFv3 plane (RFC 5340 section A.4.7).
        """
        c_prefix = _prefix_to_core(prefix)
        rc = get_lib().lr_router_ospf_unredistribute_v3(self._ptr, c_prefix)
        if rc < 0:
            raise LrError(
                f"lr_router_ospf_unredistribute_v3 failed (rc={rc}): "
                f"{last_error()}"
            )
        return rc == 1

    def ospf_is_asbr(self) -> bool:
        """``True`` while at least one AS-external redistribution
        intent is recorded (the ``E``-bit condition of the
        router-LSA flags - lets the daemon notice the ASBR status
        flip and re-originate its Router-LSAs immediately). Mirrors
        ``DefaultRouter::ospf_is_asbr``.
        """
        rc = get_lib().lr_router_ospf_is_asbr(self._ptr)
        if rc < 0:
            raise LrError(
                f"lr_router_ospf_is_asbr failed (rc={rc}): "
                f"{last_error()}"
            )
        return rc == 1

    def ospf_set_area_type(self, area_id: int, t: "OspfAreaType") -> bool:
        """Set an attached OSPF area's type policy (RFC 2328 section 3.6 /
        RFC 3101) using the full struct-value (carries the
        border-router-injected default-route metric). The router
        refuses to convert the backbone (``area_id == 0``) to a
        stub / NSSA kind and refuses a no-op conversion; both
        return ``False``. ``True`` means the conversion landed.

        Mirrors ``DefaultRouter::ospf_set_area_type`` (via the
        C ABI's ``lr_router_ospf_set_area_type_ext`` entry point
        that takes the full ``lr_ospf_area_type_t`` struct).
        """
        from .ospf import OspfAreaType
        if not isinstance(t, OspfAreaType):
            raise LrError("t must be an OspfAreaType")
        rc = get_lib().lr_router_ospf_set_area_type_ext(
            self._ptr, int(area_id), t.c_handle())
        if rc < 0:
            raise LrError(
                f"lr_router_ospf_set_area_type_ext failed (rc={rc}): "
                f"{last_error()}"
            )
        return rc == 1

    def ospf_area_type(self, area_id: int) -> "OspfAreaType | None":
        """Read one attached OSPF area's type policy (RFC 2328 section 3.6 /
        RFC 3101). Returns ``None`` when the area is unknown (not
        yet attached or already torn down).

        Mirrors ``DefaultRouter::ospf_area_type``.
        """
        from .ospf import OspfAreaType
        out = ffi.new("struct lr_ospf_area_type_t*")
        rc = get_lib().lr_router_ospf_area_type(self._ptr, int(area_id), out)
        if rc < 0:
            raise LrError(
                f"lr_router_ospf_area_type failed (rc={rc}): "
                f"{last_error()}"
            )
        if rc == 1:
            return OspfAreaType._from_c_struct(out)
        return None

    # ------------------------------------------------------------------
    # OSPF DR/BDR election reporting + Router-LSA flags reader
    # (RFC 2328 section 9.4 step 7 / section A.4.2). Mirrors
    # ``DefaultRouter::set_ospf_dr_state`` and
    # ``DefaultRouter::ospf_router_lsa_flags`` one-to-one.
    # ------------------------------------------------------------------

    def set_ospf_dr_state(
        self, session: int, dr: int, bdr: int
    ) -> bool:
        """Push the current DR/BDR election result (RFC 2328 section 9.4) for
        the OSPF segment a session's interface attaches to. Mirrors
        ``DefaultRouter::set_ospf_dr_state``.

        ``session`` is the handle returned by ``add_ospf_session*`` /
        ``add_ospfv3_session``. ``dr`` / ``bdr`` are the elected
        routers' IP interface addresses (0 when none is elected -
        section 9.4 permits a no-DR / no-BDR outcome on a stub segment).

        Returns ``True`` when the DR/BDR pair changed (the section 10.4
        adjacency decision was re-run for the session's neighbor),
        ``False`` when it did not. Raises :class:`LrError` on an
        unknown session, a non-OSPF session, or a NULL router handle.
        """
        changed = ffi.new("uint8_t*")
        rc = get_lib().lr_router_set_ospf_dr_state(
            self._ptr, int(session), int(dr), int(bdr), changed
        )
        if rc < 0:
            raise LrError(
                f"lr_router_set_ospf_dr_state failed (rc={rc}): "
                f"{last_error()}"
            )
        return bool(changed[0])

    def ospf_router_lsa_flags(self, area_id: int) -> "OspfRouterLsaFlags | None":
        """Read the Router-LSA body flags (RFC 2328 section A.4.2 V/E/B bits)
        the router should advertise for ``area_id``, derived from the
        router's current state. Mirrors
        ``DefaultRouter::ospf_router_lsa_flags``.

        Returns an :class:`OspfRouterLsaFlags` when ``area_id`` is
        attached, ``None`` when the area is unknown (not attached).
        Raises :class:`LrError` on a NULL router handle or a NULL out
        pointer.
        """
        from .ospf import OspfRouterLsaFlags
        v = ffi.new("uint8_t*")
        e = ffi.new("uint8_t*")
        b = ffi.new("uint8_t*")
        rc = get_lib().lr_router_ospf_router_lsa_flags(
            self._ptr, int(area_id), v, e, b
        )
        if rc < 0:
            # -6 (LR_ERR_OTHER) on an unknown area: surface as None to
            # mirror ``ospf_area_type``'s contract.
            if rc == -6:
                return None
            raise LrError(
                f"lr_router_ospf_router_lsa_flags failed (rc={rc}): "
                f"{last_error()}"
            )
        return OspfRouterLsaFlags(
            virtual_link=bool(v[0]),
            asbr=bool(e[0]),
            border=bool(b[0]),
        )

    # ------------------------------------------------------------------
    # Simple router-wide readers (issue #92). Mirror
    # ``DefaultRouter::enforce_first_as`` / ``add_path_max_paths`` /
    # ``roa_validate_enabled`` - the reader side of the existing
    # setters. Each returns the router-wide configuration value; a
    # NULL router handle falls back to the documented default
    # (False / 1 / False) so a panic cannot be observed through these
    # readers.
    # ------------------------------------------------------------------

    def enforce_first_as(self) -> bool:
        """Whether the FRR ``bgp enforce-first-as`` check is on.
        Mirrors ``DefaultRouter::enforce_first_as``. Returns ``False``
        on a NULL router handle (the reader cannot observe a panic).
        """
        return bool(get_lib().lr_router_enforce_first_as(self._ptr))

    def add_path_max_paths(self) -> int:
        """The router-wide Add-Path cap (RFC 7911): how many paths per
        prefix the decision process keeps in Loc-RIB and advertises to
        Add-Path peers. Mirrors ``DefaultRouter::add_path_max_paths``.
        Defaults to 1 (single-path) for a freshly-constructed router.
        Returns 0 on a NULL router handle (the reader cannot observe a
        panic).
        """
        return int(get_lib().lr_router_add_path_max_paths(self._ptr))

    def roa_validate_enabled(self) -> bool:
        """Whether the RFC 6811 section 2 prefix-origin validation hook is
        installed at import time. Mirrors
        ``DefaultRouter::roa_validate_enabled``. Returns ``False`` on
        a NULL router handle (the reader cannot observe a panic).
        """
        return bool(get_lib().lr_router_roa_validate_enabled(self._ptr))

    # ------------------------------------------------------------------
    # RouterInstance session-state + Babel runtime (issue #92, mirrors
    # crates/lr-ffi/src/router_runtime.rs). The methods follow the
    # Rust trait hierarchy one-to-one so an embedder can read the Rust
    # docstring and translate the call site 1:1. The Python shape
    # adapts to idioms: ``Optional[T]`` returns ``Optional[T]`` (None
    # replaces the Rust ``Option::None``); ``Result<T, E>`` raises
    # ``LrError`` on the ``Err`` arm; the success/cooldown/no-sample
    # trichotomy returns a 2-tuple of (value, bool).
    # ------------------------------------------------------------------

    def session_peer_state(self, session: int) -> str | None:
        """Read the BGP FSM state name of a session by handle (one
        of ``"Idle"``, ``"Connect"``, ``"Active"``, ``"OpenSent"``,
        ``"OpenConfirm"``, ``"Established"``). Returns ``None`` for
        non-BGP / unknown sessions, or when the router handle is
        invalid.

        The returned string aliases a thread-local C buffer reused
        by every ``lr_*_name`` entry point; copy it before the next
        such call.
        """
        ptr = get_lib().lr_router_session_peer_state(self._ptr, int(session))
        if ptr == ffi.NULL:
            return None
        return ffi.string(ptr).decode("utf-8", errors="replace")

    def session_restart_cooldown_remaining(self, session: int) -> int | None:
        """Read the remaining milliseconds of the max-prefix ``Restart``
        cooldown (BIRD ``restart time``, FRR ``bgp maximum-prefix
        restart <secs>``). Returns the remaining milliseconds when a
        cooldown is in effect, ``None`` when no cooldown is in effect
        (the session never tripped Restart or the configured cooldown
        has elapsed). Raises :class:`LrError` on FFI errors.
        """
        out = ffi.new("uint64_t*")
        rc = get_lib().lr_router_session_restart_cooldown_remaining(
            self._ptr, int(session), out
        )
        if rc < 0:
            raise LrError(
                f"lr_router_session_restart_cooldown_remaining failed (rc={rc}): "
                f"{last_error()}"
            )
        if rc == 1:
            return int(out[0])
        return None

    def take_collision_lost(self, session: int) -> bool:
        """Consume the RFC 4271 section 6.8 collision-loss latch of a session.
        Returns ``True`` exactly once after the session lost a
        collision (its own resolver closed it, or a Cease /
        Connection Collision Resolution NOTIFICATION arrived) since
        the latch was last consumed. The latch is consumed on read.
        """
        rc = get_lib().lr_router_take_collision_lost(self._ptr, int(session))
        if rc < 0:
            raise LrError(
                f"lr_router_take_collision_lost failed (rc={rc}): {last_error()}"
            )
        return rc == 1

    def session_was_established(self, session: int) -> bool:
        """Whether the session's CURRENT transport incarnation ever
        reached Established. Embedders use it to reset reconnect
        backoff only after a genuinely working session - a handshake
        that died at OpenConfirm must keep the exponential backoff
        growing.
        """
        rc = get_lib().lr_router_session_was_established(
            self._ptr, int(session)
        )
        if rc < 0:
            raise LrError(
                f"lr_router_session_was_established failed (rc={rc}): "
                f"{last_error()}"
            )
        return rc == 1

    def rib_paths_count(self) -> int:
        """Number of paths in the Loc-RIB's Add-Path view (RFC 7911)
        - the full multiplicity when Add-Path is configured. The
        companion :meth:`rib_len` returns the best-path count.
        """
        n = get_lib().lr_router_rib_paths_count(self._ptr)
        if n < 0:
            raise LrError(f"lr_router_rib_paths_count failed (rc={n})")
        return int(n)

    def rib_path_at(self, idx: int) -> "Route":
        """Borrow one path from the Loc-RIB's Add-Path view at index
        ``idx`` (0-based). Returns an owned :class:`Route` the caller
        should release (a ``__del__`` finalizer also runs). Raises
        :class:`LrError` when the index is out of range. The returned
        :class:`Route` boxes a clone of the underlying route (the
        inner ``&Route`` cannot outlive the router lock that guards
        the Loc-RIB).
        """
        out = ffi.new("lr_route_t*")
        rc = get_lib().lr_router_rib_path_at(self._ptr, int(idx), out)
        if rc != 0:
            if rc == -6:
                raise LrError(
                    f"lr_router_rib_path_at: index {idx} out of range: "
                    f"{last_error()}"
                )
            raise LrError(
                f"lr_router_rib_path_at failed (rc={rc}): {last_error()}"
            )
        # Wrap the C handle in a Route - the Route's __del__ calls
        # lr_route_free, mirroring the NewRouteV4/V6 path.
        from .policy import Route
        r = Route.__new__(Route)
        r._ptr = out[0]
        return r

    def flush_rib_for_shutdown(self) -> None:
        """Flush every Loc-RIB route - the daemon shutdown hook RFC
        4271 leaves to the implementor. Queues one RouteWithdrawn
        event per Loc-RIB key (the event consumer / ticker's final
        drain hands them to the kernel mirror so the routes this
        daemon installed leave the kernel with it - BIRD's ``krt``
        parity). Idempotent: calling twice queues the withdrawals
        twice (the second call sees an empty Loc-RIB and queues
        nothing).
        """
        rc = get_lib().lr_router_flush_rib_for_shutdown(self._ptr)
        if rc != 0:
            raise LrError(
                f"lr_router_flush_rib_for_shutdown failed (rc={rc}): "
                f"{last_error()}"
            )

    def babel_flush_session(self, session: int) -> None:
        """Drop every route learned over the Babel session ``session``
        and apply the withdrawal delta to Loc-RIB - the ``check
        link`` response when an interface goes operationally down
        (BIRD ``check link yes``, RFC 8966 section A.2). The session stays
        alive for the link's return: routes re-learn from the peer's
        Updates when the interface comes back. A no-op for non-Babel
        sessions, matching the Rust trait's default.
        """
        rc = get_lib().lr_router_babel_flush_session(self._ptr, int(session))
        if rc != 0:
            raise LrError(
                f"lr_router_babel_flush_session failed (rc={rc}): {last_error()}"
            )

    def babel_gc(self, now_ms: int) -> None:
        """One Babel expiry sweep (RFC 8966 section 3.2.5): expire routes
        whose re-announcement hold time lapsed and retract everything
        a dead neighbour taught us, applying the Loc-RIB deltas. The
        transport should call this about once a second; ``now_ms``
        is the same wall-clock milliseconds :meth:`tick` advances.
        """
        rc = get_lib().lr_router_babel_gc(self._ptr, int(now_ms))
        if rc != 0:
            raise LrError(f"lr_router_babel_gc failed (rc={rc}): {last_error()}")

    def set_babel_own_router_id(self, session: int, router_id: bytes) -> None:
        """Pin the Babel router-id this node announces on session
        ``session`` (RFC 8966 section 3.3). ``router_id`` must be exactly 8
        bytes (the Babel router-id, RFC 8966 section 3.3.1 - the EUI-64 or
        any other unique 64-bit value). A no-op for non-Babel
        sessions.
        """
        if len(router_id) != 8:
            raise LrError(
                f"set_babel_own_router_id: router_id must be 8 bytes, got "
                f"{len(router_id)}"
            )
        rc = get_lib().lr_router_set_babel_own_router_id(
            self._ptr, int(session), router_id
        )
        if rc != 0:
            raise LrError(
                f"lr_router_set_babel_own_router_id failed (rc={rc}): "
                f"{last_error()}"
            )

    def set_babel_link_cost_params(
        self,
        session: int,
        rtt_min_us: int,
        rtt_max_us: int,
        rtt_cost: int,
        nominal_rxcost: int,
    ) -> None:
        """Configure the reception-side link-cost parameters of Babel
        session ``session``: the RTT penalty bounds and the maximum
        (RFC 8966 section A.2.4) applied on top of the txcost learned from
        the peer's IHU when an Update's advertised metric is folded
        into the local route metric, plus the interface's nominal
        receive cost C (RFC 8966 section A.2.1) - the rxcost the session's
        neighbours report while their Hello history passes the
        k-out-of-j selection. ``rtt_cost`` 0 (babeld's default) keeps
        the RTT feature off; ``nominal_rxcost`` 0 is refused (RFC
        8966 section 3.4.3: the cost is strictly positive), 96 is the wired
        default and 256 the wireless one. The RTT bounds are
        microseconds. A no-op for non-Babel sessions.
        """
        rc = get_lib().lr_router_set_babel_link_cost_params(
            self._ptr,
            int(session),
            int(rtt_min_us),
            int(rtt_max_us),
            int(rtt_cost),
            int(nominal_rxcost),
        )
        if rc != 0:
            raise LrError(
                f"lr_router_set_babel_link_cost_params failed (rc={rc}): "
                f"{last_error()}"
            )

    def babel_note_peer(self, session: int, addr: bytes) -> None:
        """Tell the Babel runtime the address the peer's datagrams
        come from (RFC 8966 section 3.5.3). ``addr`` must be 4 bytes (IPv4)
        or 16 bytes (IPv6). The runtime is constructed with the
        local bind address, so the transport MUST call this per
        datagram or v6 routes fall back to our own address as the
        next hop.
        """
        if len(addr) not in (4, 16):
            raise LrError(
                f"babel_note_peer: addr must be 4 or 16 bytes, got {len(addr)}"
            )
        rc = get_lib().lr_router_babel_note_peer(
            self._ptr, int(session), 1 if len(addr) == 16 else 0, addr
        )
        if rc != 0:
            raise LrError(
                f"lr_router_babel_note_peer failed (rc={rc}): {last_error()}"
            )

    def babel_rtt_us(self, session: int, now_ms: int) -> int | None:
        """The smoothed RTT measured toward the peer of Babel session
        ``session`` (BABEL-RTT, RFC 8966 section A.2.4). Returns the smoothed
        RTT in microseconds when a fresh sample is available, ``None``
        when no fresh sample exists or the session is not a Babel
        session.
        """
        out = ffi.new("uint32_t*")
        rc = get_lib().lr_router_babel_rtt_us(
            self._ptr, int(session), int(now_ms), out
        )
        if rc < 0:
            raise LrError(
                f"lr_router_babel_rtt_us failed (rc={rc}): {last_error()}"
            )
        if rc == 1:
            return int(out[0])
        return None

    def babel_rtt_echo_pair(
        self, session: int, now_ms: int
    ) -> tuple[int, int] | None:
        """The BABEL-RTT pair the next IHU toward the session's peer
        should echo - ``(peer Hello timestamp, our receive time)``,
        valid only while the Hello is fresh (RFC 8966 section A.2.4;
        babeld's 1 s echo window). Returns the (echo_ts, recv_us)
        tuple in microseconds when a fresh pair is available, ``None``
        otherwise.
        """
        echo = ffi.new("uint32_t*")
        recv = ffi.new("uint32_t*")
        rc = get_lib().lr_router_babel_rtt_echo(
            self._ptr, int(session), int(now_ms), echo, recv
        )
        if rc < 0:
            raise LrError(
                f"lr_router_babel_rtt_echo failed (rc={rc}): {last_error()}"
            )
        if rc == 1:
            return (int(echo[0]), int(recv[0]))
        return None

    def babel_egress_nexthops(
        self, session: int
    ) -> tuple[bytes | None, bytes | None] | None:
        """The current next-hop addresses the Babel peer of session
        ``session`` advertises in its Update streams -
        ``(v4, v6)`` as learned from the NextHop TLVs (RFC 8966
        section 4.6.4), plus the implicit peer-address fallbacks once a
        datagram has been seen.

        Returns a ``(v4, v6)`` tuple of bytes for a Babel session
        (each may be ``None`` individually when the peer has not
        advertised a next hop for that family yet), or ``None`` for a
        non-Babel session or an unknown session handle (the C ABI's
        "no info" return code).
        """
        v4p = ffi.new("uint8_t*")
        v6p = ffi.new("uint8_t*")
        v4buf = ffi.new("uint8_t[]", 4)
        v6buf = ffi.new("uint8_t[]", 16)
        rc = get_lib().lr_router_babel_egress_nexthops(
            self._ptr,
            int(session),
            v4p,
            v4buf,
            v6p,
            v6buf,
        )
        if rc < 0:
            raise LrError(
                f"lr_router_babel_egress_nexthops failed (rc={rc}): "
                f"{last_error()}"
            )
        if rc == 1:
            # Non-Babel session / unknown handle.
            return None
        v4 = bytes(ffi.buffer(v4buf, 4)) if v4p[0] != 0 else None
        v6 = bytes(ffi.buffer(v6buf, 16)) if v6p[0] != 0 else None
        return (v4, v6)

    def babel_take_route_request(self, session: int) -> bool:
        """Take the pending "a Route Request arrived" flag (RFC 8966
        section 3.2.6). Returns ``True`` exactly once after any Route
        Request TLV (wildcard or specific) was seen on the session;
        the transport answers by announcing immediately instead of
        waiting for the periodic tick.
        """
        rc = get_lib().lr_router_babel_take_route_request(
            self._ptr, int(session)
        )
        if rc < 0:
            raise LrError(
                f"lr_router_babel_take_route_request failed (rc={rc}): "
                f"{last_error()}"
            )
        return rc == 1

    def babel_take_own_seqno_request(self, session: int) -> int | None:
        """Take the pending "a Seqno Request for our own router-id
        arrived" event (RFC 8966 section 3.2.6.2). Returns the requested
        seqno exactly once after a peer asked us to re-announce with
        (at least) that seqno - the restart-recovery path when a
        peer remembers a higher seqno than our fresh boot value. The
        transport bumps its announcement seqno by exactly one
        (section 3.8.1.2: a node MUST NOT increase its sequence number by
        more than 1 in reaction to a single seqno request) and
        re-announces. ``None`` when no request is pending.
        """
        out = ffi.new("uint16_t*")
        rc = get_lib().lr_router_babel_take_own_seqno_request(
            self._ptr, int(session), out
        )
        if rc < 0:
            raise LrError(
                f"lr_router_babel_take_own_seqno_request failed (rc={rc}): "
                f"{last_error()}"
            )
        if rc == 1:
            return int(out[0])
        return None

    def babel_take_ack_requests(self, session: int) -> list[tuple[str, int]]:
        """Take the pending Acknowledgment Requests received on the
        session (RFC 8966 section 3.3: "every Babel speaker MUST be able to
        reply to such a request"): one ``(peer, opaque)`` pair per
        AckReq TLV, in arrival order. Answer each with an
        Acknowledgment TLV echoing the opaque value, sent unicast to
        the peer before the requested interval elapses (section 4.6.3).
        """
        import ipaddress

        out: list[tuple[str, int]] = []
        batch = 64
        while True:
            peers = ffi.new(f"lr_ip_addr_t[{batch}]")
            opaques = ffi.new(f"uint16_t[{batch}]")
            count = ffi.new("uintptr_t*")
            rc = get_lib().lr_router_babel_take_ack_requests(
                self._ptr, int(session), peers, opaques, batch, count
            )
            if rc < 0:
                raise LrError(
                    f"lr_router_babel_take_ack_requests failed (rc={rc}): "
                    f"{last_error()}"
                )
            n = int(count[0])
            for i in range(n):
                octets = bytes(peers[i].octets)
                if peers[i].is_ipv6:
                    peer = str(ipaddress.IPv6Address(octets))
                else:
                    peer = str(ipaddress.IPv4Address(octets[12:16]))
                out.append((peer, int(opaques[i])))
            # A short read means the queue is drained; a full read
            # leaves the remainder pending for the next iteration.
            if n < batch:
                return out

    def babel_take_seqno_forwards(self, session: int) -> list[dict]:
        """Take the pending Seqno Requests the router decided to
        forward (RFC 8966 section 3.8.1.2). Each entry is a dict with the
        unicast ``target`` (address string) and the request fields:
        ``ae``, ``prefix_len``, ``seqno``, ``hop_count`` (already
        decremented), ``src_prefix_len`` (RFC 9079; 0 = not
        source-specific), ``router_id`` (8 bytes) and the zero-padded
        ``prefix`` / ``src_prefix`` octets. Send each unicast to its
        target on the session's transport - a forwarded request MUST
        NOT go to a multicast address (section 4.6.11).
        """
        import ipaddress

        out: list[dict] = []
        batch = 64
        while True:
            entries = ffi.new(f"lr_babel_unicast_seqno_request_t[{batch}]")
            count = ffi.new("uintptr_t*")
            rc = get_lib().lr_router_babel_take_seqno_forwards(
                self._ptr, int(session), entries, batch, count
            )
            if rc < 0:
                raise LrError(
                    f"lr_router_babel_take_seqno_forwards failed (rc={rc}): "
                    f"{last_error()}"
                )
            n = int(count[0])
            for i in range(n):
                e = entries[i]
                octets = bytes(e.target.octets)
                if e.target.is_ipv6:
                    target = str(ipaddress.IPv6Address(octets))
                else:
                    target = str(ipaddress.IPv4Address(octets[12:16]))
                out.append(
                    {
                        "target": target,
                        "ae": int(e.ae),
                        "prefix_len": int(e.prefix_len),
                        "seqno": int(e.seqno),
                        "hop_count": int(e.hop_count),
                        "src_prefix_len": int(e.src_prefix_len),
                        "router_id": bytes(e.router_id),
                        "prefix": bytes(e.prefix),
                        "src_prefix": bytes(e.src_prefix),
                    }
                )
            if n < batch:
                return out

    def babel_take_generated_seqno_requests(self, session: int) -> list[dict]:
        """Take the pending Seqno Requests the router generated on an
        infeasible update (RFC 8966 section 3.8.2.2). Each entry is a dict
        with the unicast ``target`` (address string - the neighbour
        that delivered the infeasible update) and the request fields:
        ``ae``, ``prefix_len``, ``seqno`` (the feasibility distance's
        seqno + 1), ``hop_count`` (127 - a multihop request),
        ``src_prefix_len`` (RFC 9079; 0 = not source-specific),
        ``router_id`` (8 bytes) and the zero-padded ``prefix`` /
        ``src_prefix`` octets. Send each unicast to its target.
        """
        import ipaddress

        out: list[dict] = []
        batch = 64
        while True:
            entries = ffi.new(f"lr_babel_unicast_seqno_request_t[{batch}]")
            count = ffi.new("uintptr_t*")
            rc = get_lib().lr_router_babel_take_generated_seqno_requests(
                self._ptr, int(session), entries, batch, count
            )
            if rc < 0:
                raise LrError(
                    f"lr_router_babel_take_generated_seqno_requests failed (rc={rc}): "
                    f"{last_error()}"
                )
            n = int(count[0])
            for i in range(n):
                e = entries[i]
                octets = bytes(e.target.octets)
                if e.target.is_ipv6:
                    target = str(ipaddress.IPv6Address(octets))
                else:
                    target = str(ipaddress.IPv4Address(octets[12:16]))
                out.append(
                    {
                        "target": target,
                        "ae": int(e.ae),
                        "prefix_len": int(e.prefix_len),
                        "seqno": int(e.seqno),
                        "hop_count": int(e.hop_count),
                        "src_prefix_len": int(e.src_prefix_len),
                        "router_id": bytes(e.router_id),
                        "prefix": bytes(e.prefix),
                        "src_prefix": bytes(e.src_prefix),
                    }
                )
            if n < batch:
                return out

    def add_roa_entry(
        self,
        prefix: str,
        max_length: int = 0,
        asn: int = 0,
    ) -> None:
        """Add one Route Origin Authorization entry (RFC 6482 section 3 /
        RFC 6811 section 2) to the router's ROA table. ``prefix`` is a CIDR
        string (``"203.0.113.0/24"`` or ``"2001:db8::/32"``).
        ``max_length`` defaults to the prefix length (exact-prefix
        authorization). ``asn`` is the authorized origin AS.
        """
        import ipaddress
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError as e:
            raise LrError(f"invalid prefix {prefix!r}: {e}") from e
        if max_length == 0:
            max_length = net.prefixlen
        if net.version == 4:
            v4 = ffi.new("uint8_t[]", net.network_address.packed)
            v6 = ffi.NULL
        else:
            v4 = ffi.NULL
            v6 = ffi.new("uint8_t[]", net.network_address.packed)
        rc = get_lib().lr_router_add_roa_entry(
            self._ptr,
            v4,
            v6,
            int(net.prefixlen),
            int(max_length),
            int(asn),
        )
        if rc != 0:
            raise LrError(f"lr_router_add_roa_entry failed (rc={rc}): {last_error()}")

    def set_roa_validate(self, enable: bool) -> None:
        """Toggle RFC 6811 section 2 prefix-origin validation on/off."""
        rc = get_lib().lr_router_set_roa_validate(self._ptr, 1 if enable else 0)
        if rc != 0:
            raise LrError(f"lr_router_set_roa_validate failed (rc={rc}): {last_error()}")

    # ===== D4.4 - redistribution / aggregation / damping =====

    def add_redistribution_pipe(self, source: int, target: int,
                                metric_policy: int = METRIC_INHERIT,
                                metric: int = 0, tag: int | None = None,
                                allow: list[str] | None = None) -> None:
        """Install a redistribution pipe (BIRD ``pipe`` / FRR
        ``redistribute``). Routes from ``source`` are re-originated
        into ``target`` with the configured metric policy, optional
        ``tag`` and optional ``allow`` prefix-list; ``allow is None``
        redistributes everything."""
        allow_ptr = ffi.NULL
        allow_count = 0
        if allow:
            arr = ffi.new("lr_prefix_t[]", len(allow))
            for i, pfx in enumerate(allow):
                arr[i] = _make_prefix(pfx)[0]
            allow_ptr = arr
            allow_count = len(allow)
        rc = get_lib().lr_router_add_redistribution_pipe(
            self._ptr, int(source), int(target), int(metric_policy), int(metric),
            1 if tag is not None else 0, int(tag or 0), allow_ptr, allow_count)
        if rc != 0:
            raise LrError(f"lr_router_add_redistribution_pipe failed (rc={rc}): {last_error()}")

    def add_aggregate(self, prefix: str) -> None:
        """Register an RFC 4271 section 9.2.2.2 aggregate (originated
        while a more-specific exists, withdrawn when the last one
        disappears)."""
        p = _make_prefix(prefix)
        rc = get_lib().lr_router_add_aggregate(self._ptr, p)
        if rc != 0:
            raise LrError(f"lr_router_add_aggregate failed (rc={rc}): {last_error()}")

    def remove_aggregate(self, prefix: str) -> None:
        """Withdraw a previously registered aggregate (unknown
        prefixes are a no-op)."""
        p = _make_prefix(prefix)
        rc = get_lib().lr_router_remove_aggregate(self._ptr, p)
        if rc != 0:
            raise LrError(f"lr_router_remove_aggregate failed (rc={rc}): {last_error()}")

    def set_damping(self, additive_incr: int = 1000, suppress_threshold: int = 2000,
                    reuse_threshold: int = 750, upper_limit: int = 60000,
                    decay_interval_s: int = 30, decay_factor_active: float = 0.97,
                    decay_factor_withdrawn: float = 0.5) -> "Damping":
        """Install the RFC 2439 damping import hook and return a
        Damping handle the caller drives with decay()."""
        cfg = ffi.new("lr_damping_config_t*", {
            "additive_incr": additive_incr,
            "suppress_threshold": suppress_threshold,
            "reuse_threshold": reuse_threshold,
            "upper_limit": upper_limit,
            "decay_interval_s": decay_interval_s,
            "decay_factor_active": decay_factor_active,
            "decay_factor_withdrawn": decay_factor_withdrawn,
        })
        d = get_lib().lr_router_set_damping(self._ptr, cfg)
        if not d:
            raise LrError(f"lr_router_set_damping failed: {last_error()}")
        return Damping(d)


class Damping:
    """Owned handle to a shared RFC 2439 damping table. The router's
    import hook keeps its own reference; destroy() releases only the
    embedder's decay access."""

    def __init__(self, ptr):
        self._d = ptr

    def decay(self, now_s: int) -> int:
        """Drive one decay pass; returns the number of prefixes that
        re-emerged from suppression."""
        rc = get_lib().lr_damping_decay(self._d, int(now_s))
        if rc < 0:
            raise LrError(f"lr_damping_decay failed (rc={rc}): {last_error()}")
        return rc

    def destroy(self) -> None:
        if self._d:
            get_lib().lr_damping_destroy(self._d)
            self._d = None

    def __del__(self):
        try:
            self.destroy()
        except Exception:
            pass

def abi_version() -> int:
    return int(get_lib().lr_abi_version())


def _make_prefix(prefix: str):
    """Build an lr_prefix_t from an 'a.b.c.d/len' or 'v6::/len' string."""
    import ipaddress
    net = ipaddress.ip_network(prefix, strict=False)
    p = ffi.new("lr_prefix_t*")
    packed = net.network_address.packed
    for i, octet in enumerate(packed):
        p.addr[i] = octet
    p.is_ipv6 = 1 if net.version == 6 else 0
    p.prefix_len = net.prefixlen
    return p


def _prefix_to_core(prefix: str):
    """Build an lr_core_prefix_t (the structured layout
    `{lr_ip_addr_t addr; uint8_t prefix_len}`) from an
    'a.b.c.d/len' or 'v6::/len' string.

    Used by the OSPF runtime redistribute-v2 / unredistribute /
    redistribute-v3 / unredistribute_v3 entry points that take the
    `lr_core_prefix_t` structured type rather than the legacy
    `lr_prefix_t` layout.
    """
    import ipaddress
    net = ipaddress.ip_network(prefix, strict=False)
    p = ffi.new("lr_core_prefix_t*")
    packed = net.network_address.packed
    # lr_ip_addr_t carries `is_ipv6` first, then `octets[16]`. For v4,
    # the 4 address bytes occupy octets[12..16] (the last 4) and the
    # first 12 stay zero - matches the Rust `IpAddr::V4([u8;4])` to
    # `lr_ip_addr_t` conversion in `crates/lr-ffi/src/core.rs`. For v6
    # the 16 address bytes fill the whole array.
    p.addr.is_ipv6 = 1 if net.version == 6 else 0
    if net.version == 6:
        for i, octet in enumerate(packed):
            p.addr.octets[i] = octet
    else:
        for i, octet in enumerate(packed):
            p.addr.octets[12 + i] = octet
    p.prefix_len = net.prefixlen
    return p[0]


def last_error() -> str:
    cstr = get_lib().lr_last_error()
    if cstr == ffi.NULL:
        return ""
    return ffi.string(cstr).decode("utf-8", errors="replace")


def mpls_platform_labels() -> int:
    """Kernel MPLS platform-labels capability (Linux only).

    Returns 0 when MPLS routing is not enabled, 16 or 20 when it is.
    Non-Linux platforms always return 0.
    """
    return int(get_lib().lr_mpls_platform_labels())


def _parse_v4_prefix(prefix: str):
    """Return (uint8_t[4], prefix_len) for a "a.b.c.d/plen" string."""
    addr_str, _, plen_str = prefix.partition("/")
    plen = int(plen_str) if plen_str else 32
    parts = addr_str.split(".")
    if len(parts) != 4:
        raise LrError(f"invalid IPv4 prefix: {prefix}")
    try:
        addr = ffi.new("uint8_t[]", bytes(int(p) for p in parts))
    except ValueError as e:
        raise LrError(f"invalid IPv4 prefix: {prefix}") from e
    return addr, plen


def _parse_v4_next_hop(next_hop: str | None):
    if next_hop is None:
        return ffi.NULL
    parts = next_hop.split(".")
    if len(parts) != 4:
        raise LrError(f"invalid IPv4 next-hop: {next_hop}")
    try:
        return ffi.new("uint8_t[]", bytes(int(p) for p in parts))
    except ValueError as e:
        raise LrError(f"invalid IPv4 next-hop: {next_hop}") from e


def _parse_v6_prefix(prefix: str):
    import ipaddress
    net = ipaddress.ip_network(prefix, strict=False)
    if net.version != 6:
        raise LrError(f"not an IPv6 prefix: {prefix}")
    return ffi.new("uint8_t[]", net.network_address.packed), net.prefixlen


def _parse_v6_next_hop(next_hop: str | None):
    if next_hop is None:
        return ffi.NULL
    import ipaddress
    try:
        addr = ipaddress.ip_address(next_hop)
    except ValueError as e:
        raise LrError(f"invalid IPv6 next-hop: {next_hop}") from e
    if addr.version != 6:
        raise LrError(f"not an IPv6 next-hop: {next_hop}")
    return ffi.new("uint8_t[]", addr.packed)


# ----------------------------------------------------------------------
# Decoders for the structured inspection surface (issue #92).
#
# Each helper translates one fixed-layout C struct returned by the C
# ABI into a Python dict whose field names mirror the Rust pub API.
# ----------------------------------------------------------------------

# Wire protocol identifiers for the `kind` field on lr_session_summary_t.
SESSION_KIND_BGP = 1
SESSION_KIND_OSPF = 2
SESSION_KIND_OSPF3 = 3
SESSION_KIND_BABEL = 4

_SESSION_KIND_NAME = {
    SESSION_KIND_BGP: "bgp",
    SESSION_KIND_OSPF: "ospf",
    SESSION_KIND_OSPF3: "ospf3",
    SESSION_KIND_BABEL: "babel",
}


def _c_text_to_str(buf) -> str:
    """Decode a NUL-terminated fixed-size uint8 array as UTF-8."""
    end = 0
    while end < len(buf) and buf[end] != 0:
        end += 1
    return bytes(buf[0:end]).decode("utf-8", "replace")


def _decode_session_summary(out) -> dict:
    return {
        "handle": int(out.handle),
        "kind": int(out.kind),
        "kind_text": _c_text_to_str(out.kind_text),
        "local_as": int(out.local_as),
        "peer_as": int(out.peer_as),
        "state": _c_text_to_str(out.state_text),
        "established": bool(out.established),
        "peer_bgp_id_present": bool(out.peer_bgp_id_present),
        "peer_bgp_id": int(out.peer_bgp_id),
        "negotiated_hold_time": int(out.negotiated_hold_time),
        "adj_rib_in_len": int(out.adj_rib_in_len),
        "updates_received": int(out.updates_received),
        "updates_sent": int(out.updates_sent),
    }


def _decode_ospf_lsa(out) -> dict:
    body_len = int(out.body.len)
    if body_len == 0:
        body = b""
    else:
        body = bytes(ffi.buffer(out.body.ptr, body_len))
    return {
        "ls_age": int(out.ls_age),
        "options": int(out.options),
        "ls_type": int(out.ls_type),
        "link_state_id": int(out.link_state_id),
        "advertising_router": int(out.advertising_router),
        "ls_sequence_number": int(out.ls_sequence_number),
        "ls_checksum": int(out.ls_checksum),
        "length": int(out.length),
        "body": body,
    }


def _decode_ospf_grace_event(out) -> dict:
    return {
        "area": int(out.area),
        "advertising_router": int(out.advertising_router),
        "grace_period_secs": int(out.grace_period_secs),
        "reason": int(out.reason),
        "interface_addr_v4": (
            bytes(out.interface_addr_v4)
            if out.interface_addr_v4_present
            else None
        ),
        "interface_addr_v6": (
            bytes(out.interface_addr_v6)
            if out.interface_addr_v6_present
            else None
        ),
        "ls_age_secs": int(out.ls_age_secs),
        "purged": bool(out.purged),
    }
