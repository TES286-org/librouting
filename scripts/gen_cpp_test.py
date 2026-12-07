#!/usr/bin/env python3
"""Unit tests for scripts/gen_cpp.py.

The generated C++ layer mirrors a C ABI whose ownership rules are
documented in include/lr_ffi.h. These tests pin the two rules that are
easy to get wrong mechanically:

- an RAII handle is freed exactly once, by its deleter, never by a
  generated `free`/`destroy` method;
- a parameter the C side consumes is passed as `release()`, so the
  unique_ptr does not keep owning a freed object.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_cpp as m


def sample_abi():
    return {
        "opaque_types": {
            "lr_foo_t": {
                "c_struct": "OpaqueFoo",
                "handle_name": "lr_foo_t",
            },
            "lr_foo_alias_t": {
                "c_struct": "OpaqueFoo",
                "handle_name": "lr_foo_alias_t",
                "alias_of": "lr_foo_t",
            },
            "lr_bar_t": {
                "c_struct": "OpaqueBar",
                "handle_name": "lr_bar_t",
            },
        },
        "by_handle": {
            "lr_foo_t": [
                {
                    "name": "lr_foo_destroy",
                    "return_type": "void",
                    "params": [{"name": "f", "type": "lr_foo_t"}],
                },
                {
                    "name": "lr_foo_with_x",
                    "return_type": "lr_foo_t",
                    "params": [
                        {"name": "f", "type": "lr_foo_t"},
                        {"name": "x", "type": "uint8_t"},
                    ],
                },
                {
                    "name": "lr_foo_len",
                    "return_type": "uintptr_t",
                    "params": [{"name": "f", "type": "lr_foo_t"}],
                },
            ],
            "lr_bar_t": [
                {
                    "name": "lr_bar_destroy",
                    "return_type": "void",
                    "params": [{"name": "b", "type": "struct OpaqueBar *"}],
                }
            ],
        },
        "functions": [],
        "free_functions": [],
    }


def test_destroy_spelling_is_a_free_function():
    abi = sample_abi()
    assert m.free_fn_for(abi, "lr_foo_t") == "lr_foo_destroy"


def test_struct_opaque_pointer_normalizes_to_handle():
    abi = sample_abi()
    assert m.free_fn_for(abi, "lr_bar_t") == "lr_bar_destroy"


def test_alias_uses_the_target_free_function():
    abi = sample_abi()
    assert m.free_fn_for(abi, "lr_foo_alias_t") == "lr_foo_destroy"


def test_deleter_calls_the_destroy_function():
    abi = sample_abi()
    text = m.render_deleter_and_handle(
        "lr_foo_t", abi["opaque_types"]["lr_foo_t"], abi
    )
    assert "lr_foo_destroy(h)" in text, text
    assert "no free" not in text, text


def test_alias_deleter_uses_the_canonical_free():
    abi = sample_abi()
    text = m.render_deleter_and_handle(
        "lr_foo_alias_t", abi["opaque_types"]["lr_foo_alias_t"], abi
    )
    assert "lr_foo_destroy(h)" in text, text


def test_free_and_destroy_are_not_methods_on_the_raii_handle():
    abi = sample_abi()
    for f in abi["by_handle"]["lr_foo_t"]:
        if f["name"].endswith(("_free", "_destroy")):
            assert m.render_method(f, "lr_foo_t", abi) == "", f["name"]


def test_free_with_a_count_is_not_a_method():
    f = {
        "name": "lr_bar_array_free",
        "return_type": "void",
        "params": [
            {"name": "arr", "type": "lr_bar_t"},
            {"name": "count", "type": "uintptr_t"},
        ],
    }
    assert m.render_method(f, "lr_bar_t", sample_abi()) == ""


def test_consumed_handle_is_passed_by_release():
    abi = {
        "opaque_types": {
            "lr_mpls_label_t": {
                "c_struct": "OpaqueMplsLabel",
                "handle_name": "lr_mpls_label_t",
            }
        },
        "by_handle": {},
        "functions": [],
        "free_functions": [],
    }
    f = {
        "name": "lr_mpls_label_with_tc",
        "return_type": "lr_mpls_label_t",
        "params": [
            {"name": "label", "type": "lr_mpls_label_t"},
            {"name": "tc", "type": "uint8_t"},
        ],
    }
    text = m.render_method(f, "lr_mpls_label_t", abi)
    assert "MplsLabelHandle& h" in text, text
    assert "h.release()" in text, text
    assert "h.get()" not in text, text


def test_consumed_set_matches_the_generated_abi():
    # A typo or a rename in the C ABI must not silently drop a function
    # back to `get()`; keep the hand-maintained set honest.
    abi = json.loads(m.ABI.read_text(encoding="utf-8"))
    names = {f["name"] for fs in abi["by_handle"].values() for f in fs}
    assert m.CONSUMED_FIRST_HANDLE <= names, m.CONSUMED_FIRST_HANDLE - names


def test_borrowed_handle_is_passed_by_get():
    abi = sample_abi()
    f = {
        "name": "lr_foo_len",
        "return_type": "uintptr_t",
        "params": [{"name": "f", "type": "lr_foo_t"}],
    }
    text = m.render_method(f, "lr_foo_t", abi)
    assert "FooHandle const& h" in text, text
    assert "h.get()" in text, text


def test_router_deleter_destroys_the_router():
    abi = json.loads(m.ABI.read_text(encoding="utf-8"))
    info = abi["opaque_types"]["lr_router_t"]
    text = m.render_deleter_and_handle("lr_router_t", info, abi)
    assert "lr_router_destroy(h)" in text, text


def test_nssa_route_vec_alias_frees_through_the_external_vec():
    abi = json.loads(m.ABI.read_text(encoding="utf-8"))
    info = abi["opaque_types"]["lr_ospf_nssa_route_vec_t"]
    text = m.render_deleter_and_handle("lr_ospf_nssa_route_vec_t", info, abi)
    assert "lr_ospf_external_route_vec_free(h)" in text, text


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
