#!/usr/bin/env python3
"""Unit tests for scripts/gen_go.py.

The generated Go layer mirrors a C ABI whose ownership rules are
documented in include/lr_ffi.h. These tests pin the three rules that
are easy to get wrong mechanically:

- a handle-returning entry point gets a runtime finalizer exactly
  when the C side hands over ownership;
- a borrowed return (the C side keeps ownership) renders WITHOUT a
  finalizer, with a doc comment that names the owner — GC freeing a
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
