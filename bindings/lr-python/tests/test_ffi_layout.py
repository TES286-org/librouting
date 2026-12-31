"""Layout and functional tests for the cffi struct transcriptions.

The Python binding carries a hand-maintained copy of every C ABI
struct inside the ``_ffi.py`` cdef, and cffi sizes every
``ffi.new`` buffer from that copy - the Go and C++ bindings compile
against the real header and cannot drift. These tests pin the three
structs whose transcription once dropped a trailing inline array, the
shape that made cffi allocate a buffer smaller than the C side writes:

* ``lr_ospf_spf_route_t`` - ``next_hops[LR_OSPF_MAX_NEXTHOPS]``
* ``lr_tcp_ao_key_t`` - ``key_buf[LR_TCP_AUTH_MAX_KEY_LEN]``
* ``lr_ldp_engine_event_t`` - ``text[LR_LDP_ENGINE_EVENT_TEXT_MAX]``

The layout assertions are relative (size minus offset), so they hold
on every platform; the functional round-trips prove the C side reads
back what it wrote through a cffi-allocated struct.
"""

from __future__ import annotations

import struct

import librouting
from librouting import OspfLsa, OspfLsaHeader, OspfLsdb
from librouting._ffi import ffi, get_lib

LR_OSPF_MAX_NEXTHOPS = 16
LR_TCP_AUTH_MAX_KEY_LEN = 80
LR_LDP_ENGINE_EVENT_TEXT_MAX = 128


def test_ospf_spf_route_cdef_carries_the_next_hop_array():
    """``next_hops`` must span the whole ECMP inline array plus the two
    trailing u32 fields, or ``lr_ospf_spf_route_at`` writes 256 bytes
    past the cffi allocation."""
    size = ffi.sizeof("lr_ospf_spf_route_t")
    hops = ffi.offsetof("lr_ospf_spf_route_t", "next_hops")
    assert hops > ffi.offsetof("lr_ospf_spf_route_t", "next_hop_count")
    # 16 next-hops of 17-byte lr_ip_addr_t, then border_router and
    # advertising_router.
    assert size - hops >= LR_OSPF_MAX_NEXTHOPS * ffi.sizeof("lr_ip_addr_t") + 8


def test_tcp_ao_key_cdef_carries_the_key_buffer():
    size = ffi.sizeof("lr_tcp_ao_key_t")
    buf = ffi.offsetof("lr_tcp_ao_key_t", "key_buf")
    assert buf > ffi.offsetof("lr_tcp_ao_key_t", "key_len")
    assert size - buf >= LR_TCP_AUTH_MAX_KEY_LEN


def test_ldp_engine_event_cdef_carries_the_text_field():
    size = ffi.sizeof("lr_ldp_engine_event_t")
    text = ffi.offsetof("lr_ldp_engine_event_t", "text")
    assert text > ffi.offsetof("lr_ldp_engine_event_t", "address_count")
    assert size - text >= LR_LDP_ENGINE_EVENT_TEXT_MAX


def test_tcp_ao_key_roundtrip_through_cffi_struct():
    """``lr_tcp_ao_key_new`` fills the whole struct through the cffi
    pointer; the readers must see the exact ids, key length and raw
    bytes."""
    lib = get_lib()
    secret = bytes((i * 7 + 3) & 0xFF for i in range(LR_TCP_AUTH_MAX_KEY_LEN))
    key_buf = ffi.new("uint8_t[]", secret)
    out = ffi.new("lr_tcp_ao_key_t *")
    rc = lib.lr_tcp_ao_key_new(7, 9, key_buf, LR_TCP_AUTH_MAX_KEY_LEN, out)
    assert rc == 0

    send_id = ffi.new("uint8_t *")
    recv_id = ffi.new("uint8_t *")
    key_len = ffi.new("uintptr_t *")
    rc = lib.lr_tcp_ao_key_read(out, send_id, recv_id, key_len)
    assert rc == 0
    assert send_id[0] == 7
    assert recv_id[0] == 9
    assert key_len[0] == LR_TCP_AUTH_MAX_KEY_LEN

    # The inline buffer rides the struct itself (fixed-size array -
    # no NUL terminator involved).
    assert bytes(ffi.buffer(out.key_buf)) == secret
    # The capped copy reports the full length and writes the prefix.
    partial = ffi.new("uint8_t[16]")
    got = lib.lr_tcp_ao_key_copy(out, partial, 16)
    assert got == LR_TCP_AUTH_MAX_KEY_LEN
    assert bytes(ffi.buffer(partial)) == secret[:16]


def _router_lsa_body(links):
    """Serialize a Router-LSA body: flags, link count, then one
    (link_id, link_data, type, tos_count, metric) record per link
    (RFC 2328 section A.4.2)."""
    body = bytearray()
    body += struct.pack(">H", 0)  # flags (no B/E bits)
    body += struct.pack(">H", len(links))
    for link_id, link_data, link_type, metric in links:
        body += struct.pack(">I", link_id)
        body += struct.pack(">I", link_data)
        body += struct.pack(">BBH", link_type, 0, metric)
    return bytes(body)


def _install_router_lsa(lsdb, router_id, links):
    body = _router_lsa_body(links)
    lsa = OspfLsa.new(
        OspfLsaHeader(
            ls_age=0,
            options=0,
            ls_type=1,
            link_state_id=router_id,
            advertising_router=router_id,
            ls_sequence_number=0x80000001,
            ls_checksum=0,
            length=20 + len(body),
        ),
        body,
    )
    assert lsdb.install(lsa) in (1, 2)  # 1 = New, 2 = Replaced


def test_ospf_spf_route_surfaces_the_ecmp_next_hop_set():
    """A two-way ECMP topology must surface both first hops through
    the inline ``next_hops`` array (mirrors the FFI test
    ``ffi_spf_route_carries_ecmp_next_hop_set`` in
    ``crates/lr-ffi/src/ospf_spf.rs``).

    Topology: the root (1.1.1.1) reaches R4 (4.4.4.4) at equal cost
    through R2 (2.2.2.2, first hop 10.0.0.1) and R3 (3.3.3.3, first
    hop 10.0.0.2); R4 announces stub 192.0.2.0/24, whose next-hop set
    is the ECMP pair.
    """
    lib = get_lib()
    lsdb = OspfLsdb.new()
    try:
        _install_router_lsa(
            lsdb,
            0x01010101,
            [(0x02020202, 0, 1, 10), (0x03030303, 0, 1, 10)],
        )
        _install_router_lsa(
            lsdb,
            0x02020202,
            [(0x01010101, 0x0A000001, 1, 10), (0x04040404, 0x0A000065, 1, 10)],
        )
        _install_router_lsa(
            lsdb,
            0x03030303,
            [(0x01010101, 0x0A000002, 1, 10), (0x04040404, 0x0A000066, 1, 10)],
        )
        _install_router_lsa(
            lsdb,
            0x04040404,
            [
                (0x02020202, 0x0A000065, 1, 10),
                (0x03030303, 0x0A000066, 1, 10),
                (0xC0000200, 0xFFFFFF00, 3, 1),
            ],
        )

        result = lib.lr_ospf_spf_run(lsdb._ptr, 0x01010101)
        assert result != ffi.NULL
        try:
            count = lib.lr_ospf_spf_route_count(result)
            assert count >= 1

            route = ffi.new("lr_ospf_spf_route_t *")
            found = False
            for i in range(count):
                assert lib.lr_ospf_spf_route_at(result, i, route) == 0
                v4 = bytes(ffi.buffer(route.prefix_addr, 4))
                if v4 == bytes([192, 0, 2, 0]) and route.prefix_len == 24:
                    found = True
                    assert route.metric == 21
                    assert route.next_hop_count == 2
                    hops = []
                    for slot in route.next_hops[0 : route.next_hop_count]:
                        assert slot.is_ipv6 == 0
                        # v4 rides the low 4 bytes of the 16-byte
                        # lr_ip_addr_t (IPv4-mapped form).
                        hops.append(bytes(ffi.buffer(slot.octets))[12:])
                    assert sorted(hops) == [
                        bytes([10, 0, 0, 1]),
                        bytes([10, 0, 0, 2]),
                    ]
                    # Slots past next_hop_count stay zeroed.
                    for slot in route.next_hops[route.next_hop_count : LR_OSPF_MAX_NEXTHOPS]:
                        assert slot.is_ipv6 == 0
                        assert bytes(ffi.buffer(slot.octets)) == bytes(16)
                    break
            assert found, "the 192.0.2.0/24 stub route must surface"
        finally:
            lib.lr_ospf_spf_result_free(result)
    finally:
        lsdb.close()
