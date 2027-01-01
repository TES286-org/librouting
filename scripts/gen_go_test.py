#!/usr/bin/env python3
"""Unit tests for scripts/gen_go.py.

The generated Go layer mirrors a C ABI whose ownership rules are
documented in include/lr_ffi.h. These tests pin the three rules that
are easy to get wrong mechanically:

- a handle-returning entry point gets a runtime finalizer exactly
  when the C side hands over ownership;
- a borrowed return (the C side keeps ownership) renders WITHOUT a
  finalizer, with a doc comment that names the owner - GC freeing a
  borrowed handle would double-free once the owner is freed too;
- every table entry (consumed params, borrowed returns) names a real
  symbol in scripts/abi.json, so the tables cannot drift from the ABI.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_go as m


def _reset_globals():
    """render_param / render_call_arg consult the globals that main()
    populates; give the tests a minimal deterministic view."""
    m.HANDLE_SET = {"lr_foo_t", "lr_bar_t", "lr_foo_chain_t"}
    m.EXISTING_GO_TYPES = set()
    m.HANDWRITTEN_HANDLE_FIELD = set()
    m.HANDWRITTEN_VALUE_STRUCTS = {}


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


def test_bool_parameter_casts_through_cgo():
    """A `bool` parameter crosses through the CGO name - `C.bool(x)`
    is `_Ctype__Bool(x)`; Go's own `bool(x)` does not convert to it.
    The gap surfaced when a regeneration ran over an entry point
    whose committed wrapper had been hand-corrected.
    """
    _reset_globals()
    text = m.render_method(
        {
            "name": "lr_foo_set_flag",
            "return_type": "int32_t",
            "params": [
                {"name": "f", "type": "lr_foo_t", "is_ptr": False},
                {"name": "flag", "type": "bool", "is_ptr": False},
            ],
        },
        "lr_foo_t",
    )
    assert "C.lr_foo_set_flag(x.ptr, C.bool(flag))" in text, text
    assert " bool(flag)" not in text, text


def test_owned_handle_return_gets_a_finalizer():
    _reset_globals()
    text = _chain_method(table=False)
    assert "runtime.SetFinalizer(wrapped, (*FooChain).destroy)" in text, text


def test_borrowed_handle_return_has_no_finalizer():
    _reset_globals()
    text = _chain_method(table=True)
    assert "SetFinalizer" not in text, text
    assert "wrapped := &FooChain{ptr: p}" in text, text


def test_borrowed_doc_names_the_owner():
    _reset_globals()
    text = _chain_method(table=True)
    assert "// Chain returns a handle borrowed from the foo" in text, text
    assert "must not call Free" in text, text


def test_borrowed_free_function_has_no_finalizer():
    _reset_globals()
    saved = dict(m.BORROWED_RETURNS)
    m.BORROWED_RETURNS = dict(saved)
    m.BORROWED_RETURNS["lr_best_select"] = "the routes array"
    try:
        text = m.render_free_function(
            {
                "name": "lr_best_select",
                "return_type": "lr_bar_t",
                "params": [
                    {"name": "routes", "type": "lr_bar_t", "is_ptr": True},
                    {"name": "count", "type": "uintptr_t", "is_ptr": False},
                ],
            }
        )
    finally:
        m.BORROWED_RETURNS = saved
    assert "SetFinalizer" not in text, text
    assert "// BestSelect returns a handle borrowed from the routes array" in text, text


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


def test_session_config_with_chainers_render_borrowed():
    """Every `lr_session_config_with_*` entry point returns the SAME
    handle it mutated (the header's "Returns the same handle"), so its
    wrapper must carry no finalizer - the receiver's own finalizer is
    the only owner. A finalizer here freed the receiver's handle a
    second time once both wrappers were collected."""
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
        assert "SetFinalizer" not in text, f"{name} must not attach a finalizer:\n{text}"
        assert "borrowed from the receiver" in text, name


def test_free_fn_name_accepts_the_destroy_spelling():
    """`lr_osroute_destroy` is the free function for `lr_osroute_t`
    (single handle param, void return, `_destroy` suffix). The
    resolver used to accept only `_free`, so the struct's `destroy()`
    was a no-op and every `OsrouteConnect` leaked the backend."""
    methods = [{
        "name": "lr_osroute_destroy",
        "return_type": "void",
        "params": [{"name": "t", "type": "lr_osroute_t", "is_ptr": False}],
    }]
    assert m.to_free_fn_name("lr_osroute_t", methods) == "lr_osroute_destroy"
    # A `_destroy` with extra params is not a free function.
    methods[0]["params"].append({"name": "flag", "type": "int", "is_ptr": False})
    assert m.to_free_fn_name("lr_osroute_t", methods) is None


def test_alias_handle_frees_through_the_aliased_type():
    """`lr_ospf_nssa_route_vec_t` is a C typedef of
    `lr_ospf_external_route_vec_t`: the producer allocates the aliased
    type, so the alias frees through the aliased type's destructor.
    The alias's own method list carries no free - without the alias
    fallback the struct's `destroy()` was a no-op and every
    `OspfNssaRoutes` call leaked the whole vec."""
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
    text = m.render_struct_and_free(
        "lr_ospf_nssa_route_vec_t",
        {"handle_name": "lr_ospf_nssa_route_vec_t",
         "alias_of": "lr_ospf_external_route_vec_t"},
        own_methods,
        alias_methods,
    )
    assert "C.lr_ospf_external_route_vec_free(x.ptr)" in text, text
    # Without the alias methods the fallback stays a no-op - the
    # caller must supply them.
    text = m.render_struct_and_free(
        "lr_ospf_nssa_route_vec_t",
        {"handle_name": "lr_ospf_nssa_route_vec_t",
         "alias_of": "lr_ospf_external_route_vec_t"},
        own_methods,
    )
    assert "C.lr_ospf_external_route_vec_free" not in text, text


def test_every_session_config_chainer_is_registered_borrowed():
    """Invariant stronger than the render check: EVERY
    `lr_session_config_with_*` entry point in the ABI is a
    same-handle chainer (the Rust implementation returns the receiver),
    so each one must be registered in BORROWED_RETURNS - an unregistered
    chainer renders with a finalizer and double-frees the receiver's
    handle once both wrappers are collected."""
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


def test_compare_out_variants_keep_the_whole_negative_range_as_errors():
    # The status-only *_out pair reports LR_ERR_NULL(-1) on a NULL
    # handle or out pointer; a floor of -1 would return that error as
    # if it were the "a preferred" ordering.
    for name in ("lr_best_path_compare_out",
                 "lr_best_path_compare_multipath_out"):
        assert name not in m.INT32_SENTINEL_FLOORS, name
        assert name not in m.BORROWED_RETURNS, name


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
