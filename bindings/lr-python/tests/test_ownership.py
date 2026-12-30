"""Ownership tests for the generated layer's non-owning returns.

The generated Python classes wrap C ABI handles with an RAII
``__del__``. Three families of handles carry an ownership rule the
generator previously missed, so the wrapper either freed a handle it
did not own or never freed one it did:

- the ``lr_session_config_with_*`` chainers mutate the receiver and
  return the SAME handle ("Returns the same handle" in
  ``include/lr_ffi.h``). An owning ``__wrap__`` around the return
  freed the receiver's handle a second time once both wrappers were
  collected;
- ``lr_osroute_destroy`` is the free function for ``lr_osroute_t``
  (the ``_destroy`` spelling, not ``_free``), so the generated
  ``__del__`` was a no-op and every ``osroute_connect`` leaked the
  backend;
- ``lr_ospf_nssa_route_vec_t`` is a C typedef of
  ``lr_ospf_external_route_vec_t`` — the producer allocates the
  aliased type, so the class must free through the aliased type's
  destructor or every ``ospf_nssa_routes`` call leaks the whole vec.

``scripts/gen_python_test.py`` pins the generator-side rules; this
module pins the runtime behaviour an embedder sees. The constructors
are driven through the raw ``lib`` entry points because the generated
layer has no factory for them (the generator only renders
``<prefix>_new`` / ``<prefix>_try_new`` as factories), the same
pattern ``test_ffi_layout.py`` uses.
"""

from __future__ import annotations

import gc

import librouting
from librouting._ffi import ffi, get_lib
from librouting import generated as gen

lib = get_lib()


def test_session_config_with_chainers_share_the_receiver():
    p = lib.lr_session_config_bgp(64512, 64513, 0x0A000001)
    assert p != ffi.NULL
    cfg = gen.SessionConfig(p)

    a = cfg.with_add_path()
    # The chainer returns the receiver's own handle — the wrapper must
    # carry that same pointer and adopt nothing.
    assert a.ptr == cfg.ptr
    assert a._owns is False
    b = a.with_extended_next_hop()
    assert b.ptr == cfg.ptr

    # Collect the chained wrappers: an owning wrapper's __del__ would
    # have freed the receiver's handle here.
    del a, b
    gc.collect()
    gc.collect()

    # The graceful-restart-state chainer is the same class: it used
    # to be missing from the generator's borrowed-returns table, so
    # its wrapper adopted the receiver's handle.
    s = cfg.with_graceful_restart_state(True)
    assert s.ptr == cfg.ptr
    assert s._owns is False
    del s
    gc.collect()

    # The receiver survives and keeps working, then frees once.
    assert cfg.ptr == p
    cfg.with_route_reflector_client()
    cfg.free()
    assert cfg.ptr is None


def test_osroute_free_closes_the_backend():
    p = lib.lr_osroute_connect()
    if p == ffi.NULL:
        import pytest

        pytest.skip("osroute backend unavailable")
    o = gen.Osroute(p)
    # free() must run the real destructor (lr_osroute_destroy), not
    # the historical no-op __del__ that leaked every backend.
    o.free()
    assert o.ptr is None
    # A second free and a late __del__ are the documented no-ops.
    o.free()
    o.__del__()


def test_ospf_nssa_route_vec_frees_through_the_alias():
    """Drive ``lr_ospf_nssa_routes`` over a small LSDB and free the
    result through the generated class: the vec is an alias of the
    external-route vec, so ``free`` must call the aliased type's
    destructor or the allocation leaks."""
    lsdb = librouting.OspfLsdb.new()
    try:
        result = lib.lr_ospf_spf_run(lsdb._ptr, 0x01010101)
        assert result != ffi.NULL
        try:
            opts = ffi.new("lr_ospf_nssa_calc_opts_t *")
            p = lib.lr_ospf_nssa_routes(lsdb._ptr, result, opts[0])
            assert p != ffi.NULL
            vec = gen.OspfNssaRouteVec(p)
            # free() routes to lr_ospf_external_route_vec_free —
            # the aliased type's destructor.
            vec.free()
            assert vec.ptr is None
            vec.free()  # safe to call twice
        finally:
            lib.lr_ospf_spf_result_free(result)
    finally:
        lsdb.close()
