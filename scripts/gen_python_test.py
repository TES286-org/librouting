#!/usr/bin/env python3
"""Unit tests for scripts/gen_python.py.

The generated Python layer mirrors a C ABI whose ownership rules are
documented in include/lr_ffi.h. These tests pin the rules that are
easy to get wrong mechanically:

- a handle-returning entry point wraps its return with the owning
  `__wrap__` exactly when the C side hands over ownership;
- a borrowed return (the C side keeps ownership) wraps with
  `__wrap_borrowed__`, whose `__del__` does not free the handle -
  otherwise the RAII teardown would free a handle the owner still
  holds and free it a second time on the owner's own free;
- every generated class carries the `_owns` slot, the borrowing
  classmethod, and a `free()` that no-ops on a borrowed wrapper;
- every table entry (consumed params, borrowed returns) names a real
  symbol in scripts/abi.json, so the tables cannot drift from the ABI.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_python as m


def _reset_globals():
    """render_method consults module-level tables only; nothing else
    from main() is needed for the wrapper text."""
    pass


def _chain_method(table):
    """Render a `lr_foo_chain`-style method: receiver handle, borrowed
    handle return. `table` decides whether the entry point is in
    BORROWED_RETURNS."""
    saved = dict(m.BORROWED_RETURNS)
    m.BORROWED_RETURNS = dict(saved)
    if table:
        m.BORROWED_RETURNS["lr_foo_chain"] = "the foo"
    try:
        return m.render_method(
            {
                "name": "lr_foo_chain",
                "return_type": "lr_foo_chain_t",
                "params": [
                    {"name": "f", "type": "lr_foo_t", "is_ptr": False},
                ],
            },
            "lr_foo_t",
        )
    finally:
        m.BORROWED_RETURNS = saved


def test_owned_handle_return_adopts_the_handle():
    _reset_globals()
    text = _chain_method(table=False)
    assert "FooChain.__wrap__(p)" in text, text
    assert "__wrap_borrowed__" not in text, text


def test_borrowed_handle_return_does_not_adopt():
    _reset_globals()
    text = _chain_method(table=True)
    assert "FooChain.__wrap_borrowed__(p)" in text, text
    assert "__wrap__(p)" not in text, text
    assert "borrowed from the foo" in text, text
    assert "``__del__`` does not free it" in text, text


def test_borrowed_free_function_does_not_adopt():
    _reset_globals()
    saved = dict(m.BORROWED_RETURNS)
    m.BORROWED_RETURNS = dict(saved)
    m.BORROWED_RETURNS["lr_best_select"] = "the routes array"
    try:
        text = m.render_method(
            {
                "name": "lr_best_select",
                "return_type": "lr_bar_t",
                "params": [
                    {"name": "routes", "type": "lr_bar_t", "is_ptr": True},
                    {"name": "count", "type": "uintptr_t", "is_ptr": False},
                ],
            },
            None,
        )
    finally:
        m.BORROWED_RETURNS = saved
    assert "Bar.__wrap_borrowed__(p)" in text, text


def test_class_template_tracks_ownership():
    _reset_globals()
    handle = "lr_foo_t"
    methods = [
        {
            "name": "lr_foo_free",
            "return_type": "void",
            "params": [{"name": "f", "type": "lr_foo_t", "is_ptr": False}],
        },
    ]
    text = m.render_class(handle, {"c_struct": "OpaqueFoo"}, methods, set())
    assert "__slots__ = (\"_ptr\", \"_owns\")" in text, text
    assert "def __wrap_borrowed__(cls, ptr):" in text, text
    assert "return cls(ptr, owns=False)" in text, text
    # free() must be a no-op on a borrowed wrapper, or __del__ would
    # free a handle the owner still holds.
    assert "if not getattr(self, \"_owns\", True):" in text, text
    assert "A no-op on a" in text, text


def test_class_without_free_function_still_tracks_ownership():
    _reset_globals()
    text = m.render_class(
        "lr_foo_t", {"c_struct": "OpaqueFoo"}, [], set()
    )
    assert "__slots__ = (\"_ptr\", \"_owns\")" in text, text
    assert "def __wrap_borrowed__(cls, ptr):" in text, text


def test_consumed_set_matches_the_generated_abi():
    abi = json.loads(m.ABI.read_text(encoding="utf-8"))
    names = {f["name"] for f in abi["functions"]}
    for entry in m.CONSUMED_FIRST_HANDLE:
        assert entry in names, f"CONSUMED_FIRST_HANDLE names unknown symbol {entry}"
    for entry in m.CONSUMED_LATER_PARAMS:
        assert entry in names, f"CONSUMED_LATER_PARAMS names unknown symbol {entry}"


def test_borrowed_set_matches_the_generated_abi():
    abi = json.loads(m.ABI.read_text(encoding="utf-8"))
    names = {f["name"] for f in abi["functions"]}
    for entry in m.BORROWED_RETURNS:
        assert entry in names, f"BORROWED_RETURNS names unknown symbol {entry}"


def test_session_config_with_chainers_wrap_borrowed():
    """Every `lr_session_config_with_*` entry point returns the SAME
    handle it mutated (the header's "Returns the same handle"), so its
    wrapper must adopt nothing: an owning `__wrap__` freed the
    receiver's handle a second time once both wrappers were
    collected."""
    _reset_globals()
    abi = json.loads(m.ABI.read_text(encoding="utf-8"))
    chainers = sorted(
        name for name in m.BORROWED_RETURNS
        if name.startswith("lr_session_config_with_")
    )
    assert len(chainers) >= 12, f"expected the with_* family, got {chainers}"
    by_name = {f["name"]: f for f in abi["functions"]}
    for name in chainers:
        f = dict(by_name[name])
        f["params"] = [{"name": "c", "type": "lr_session_config_t", "is_ptr": False}]
        text = m.render_method(f, "lr_session_config_t")
        assert text, name
        assert "SessionConfig.__wrap_borrowed__(p)" in text, (
            f"{name} must wrap borrowed:\n{text}"
        )
        assert "__wrap__(p)" not in text.replace("__wrap_borrowed__(p)", ""), name


def test_class_free_resolves_the_destroy_spelling():
    """`lr_osroute_destroy` is the free function for `lr_osroute_t`.
    The resolver used to accept only `_free`, so the class's
    `__del__` was a no-op and every `osroute_connect` leaked the
    backend."""
    methods = [{
        "name": "lr_osroute_destroy",
        "return_type": "void",
        "params": [{"name": "t", "type": "lr_osroute_t", "is_ptr": False}],
    }]
    text = m.render_class(
        "lr_osroute_t", {"handle_name": "lr_osroute_t"}, methods, set()
    )
    assert "_lib.lr_osroute_destroy(self._ptr)" in text, text
    assert "def free(self)" in text, text
    # The verb method disappears - it IS the free function now, and a
    # second spelling would free twice.
    assert text.count("_lib.lr_osroute_destroy(self._ptr)") == 1, text


def test_class_free_resolves_the_alias_handle():
    """`lr_ospf_nssa_route_vec_t` is a C typedef of
    `lr_ospf_external_route_vec_t`: the producer allocates the aliased
    type, so the class frees through the aliased type's destructor.
    Without the alias fallback the `__del__` was a no-op and every
    `ospf_nssa_routes` call leaked the whole vec."""
    own_methods = [{
        "name": "lr_ospf_nssa_routes",
        "return_type": "lr_ospf_nssa_route_vec_t",
        "params": [
            {"name": "lsdb", "type": "lr_ospf_lsdb_t", "is_ptr": False},
            {"name": "spf", "type": "lr_ospf_spf_result_t", "is_ptr": False},
        ],
    }]
    alias_methods = [{
        "name": "lr_ospf_external_route_vec_free",
        "return_type": "void",
        "params": [
            {"name": "v", "type": "lr_ospf_external_route_vec_t", "is_ptr": False},
        ],
    }]
    text = m.render_class(
        "lr_ospf_nssa_route_vec_t",
        {"handle_name": "lr_ospf_nssa_route_vec_t",
         "alias_of": "lr_ospf_external_route_vec_t"},
        own_methods,
        set(),
        alias_methods,
    )
    assert "_lib.lr_ospf_external_route_vec_free(self._ptr)" in text, text
    # Without the alias methods the fallback stays a no-op.
    text = m.render_class(
        "lr_ospf_nssa_route_vec_t",
        {"handle_name": "lr_ospf_nssa_route_vec_t",
         "alias_of": "lr_ospf_external_route_vec_t"},
        own_methods,
        set(),
    )
    assert "_lib.lr_ospf_external_route_vec_free" not in text, text


def test_every_session_config_chainer_is_registered_borrowed():
    """Invariant stronger than the render check: EVERY
    `lr_session_config_with_*` entry point in the ABI is a
    same-handle chainer (the Rust implementation returns the receiver),
    so each one must be registered in BORROWED_RETURNS - an unregistered
    chainer wraps owning and double-frees the receiver's handle once
    both wrappers are collected."""
    _reset_globals()
    abi = json.loads(m.ABI.read_text(encoding="utf-8"))
    chainers = {
        f["name"]
        for f in abi["functions"]
        if f["name"].startswith("lr_session_config_with_")
    }
    missing = chainers - set(m.BORROWED_RETURNS)
    assert not missing, f"unregistered same-handle chainers: {sorted(missing)}"


def test_sentinel_floors_name_real_int32_symbols():
    abi = json.loads(m.ABI.read_text(encoding="utf-8"))
    by_name = {f["name"]: f for f in abi["functions"]}
    for entry, floor in m.INT32_SENTINEL_FLOORS.items():
        assert entry in by_name, (
            f"INT32_SENTINEL_FLOORS names unknown symbol {entry}")
        assert by_name[entry]["return_type"] == "int32_t", (
            f"{entry} must return int32_t for a floor to apply")


def test_two_route_operations_name_real_symbols():
    abi = json.loads(m.ABI.read_text(encoding="utf-8"))
    names = {f["name"] for f in abi["functions"]}
    for entry in m.TWO_ROUTE_OPERATIONS:
        assert entry in names, (
            f"TWO_ROUTE_OPERATIONS names unknown symbol {entry}")


def test_sentinel_floor_lands_in_the_rendered_guard():
    """The floor must reach the emitted body: the GR time wrapper
    returns the -1 sentinel instead of raising on it."""
    abi = json.loads(m.ABI.read_text(encoding="utf-8"))
    f = next(x for x in abi["functions"]
             if x["name"] == "lr_bgp_peer_negotiated_graceful_restart_time")
    body = m.render_method(f, None)
    assert "if rc < -1:" in body, body


def test_two_route_operations_render_as_module_functions():
    """A hand-written class's tabled methods render at module level,
    with the floor applied to the ordering comparators."""
    abi = json.loads(m.ABI.read_text(encoding="utf-8"))
    f = next(x for x in abi["functions"]
             if x["name"] == "lr_best_path_compare")
    body = m.render_method(f, None)
    assert body.startswith("def best_path_compare(")
    assert "if rc < -1:" in body, body
    f = next(x for x in abi["functions"]
             if x["name"] == "lr_best_path_compare_out")
    body = m.render_method(f, None)
    assert body.startswith("def best_path_compare_out(")
    assert "if rc < 0:" in body, body


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    failed = 0
    for t in tests:
        try:
            t()
            print(f"PASS: {t.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"FAIL: {t.__name__}: {e}")
            failed += 1
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)
