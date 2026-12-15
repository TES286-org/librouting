#!/usr/bin/env python3
"""Unit tests for scripts/gen_python.py.

The generated Python layer mirrors a C ABI whose ownership rules are
documented in include/lr_ffi.h. These tests pin the rules that are
easy to get wrong mechanically:

- a handle-returning entry point wraps its return with the owning
  `__wrap__` exactly when the C side hands over ownership;
- a borrowed return (the C side keeps ownership) wraps with
  `__wrap_borrowed__`, whose `__del__` does not free the handle —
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
