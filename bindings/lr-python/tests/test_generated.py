"""Pytest smoke suite for the auto-generated ``librouting.generated`` module.

The previous round of the FFI bindings parity work (issue #92) added a
mechanical auto-gen layer in ``bindings/lr-python/src/librouting/generated.py``
covering every ``lr_*`` C ABI entry point that did not already have a
hand-written Python wrapper. The auto-gen layer had no test coverage of
its own - this module closes that gap:

- ``test_generated_module_imports`` - the module loads cleanly.
- ``test_generated_module_does_not_shadow_last_error`` - the
  ``last_error`` symbol imported from ``_ffi`` is the string-decoding
  helper, NOT a thin pass-through to ``_lib.lr_last_error()`` that
  would return a raw ``char *`` cdata.
- ``test_every_class_has_raii_lifecycle`` - every generated class
  exposes ``__slots__``, ``__init__(ptr)``, ``__wrap__``, ``__del__``,
  and the ``ptr`` property.
- ``test_every_constructor_round_trips`` - every generated class
  that has a ``new`` classmethod can be constructed with sensible
  default-argument values; the returned object holds a non-NULL
  pointer; ``free`` clears the pointer; calling ``free`` a second
  time and ``__del__`` after ``free`` are safe no-ops. Constructors
  that reject the defaults (e.g. BabelMacKey with algorithm 0) must
  surface a real ``LrError`` carrying a Python ``str`` message, not
  a ``<cdata 'char *' 0x...>`` repr.
- ``test_lerror_carries_real_message`` - when a generated constructor
  fails (BabelMacKey with an unknown algorithm id 0), the resulting
  ``LrError`` carries the actual C-side error string.
- ``test_generated_classes_do_not_collide_with_hand_written`` - no
  class name appears in both the generated module and a hand-written
  module (the generator skips existing classes).

The defaults used by ``test_every_constructor_round_trips`` come from
the C ABI signatures in ``scripts/abi.json`` - every scalar defaults
to 0, every ``const uint8_t *`` / ``const char *`` defaults to ``b''``
(which CFFI maps to a zero-length buffer). The test skips constructors
whose first non-receiver parameter is an opaque handle (those need a
complex dependency and are exercised by the hand-written tests).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from librouting._ffi import ffi
from librouting._ffi import last_error as _ffi_last_error
from librouting import generated as gen
from librouting.router import LrError

_ROOT = Path(__file__).resolve().parent.parent.parent.parent
_ABI = json.loads((_ROOT / "scripts" / "abi.json").read_text(encoding="utf-8"))
_FUNCS_BY_NAME = {f["name"]: f for f in _ABI["functions"]}
_GEN_SRC = (_ROOT / "bindings" / "lr-python" / "src" / "librouting" / "generated.py").read_text(encoding="utf-8")

_CLASS_RE = re.compile(r"^class (\w+):", re.MULTILINE)
_CLASS_NAMES = [m.group(1) for m in _CLASS_RE.finditer(_GEN_SRC)]


def _camel_to_handle(cls_name: str) -> str:
    parts = re.findall(r"[A-Z][^A-Z]*", cls_name)
    snake = "_".join(p.lower() for p in parts)
    return f"lr_{snake}_t"


def _constructor_signature(cls_name: str) -> tuple[str, list[dict]] | None:
    """Return (c_fn_name, params) for the class's ``new`` constructor, or None."""
    handle = _camel_to_handle(cls_name)
    new_sym = f"lr_{handle[3:-2]}_new"
    if new_sym in _FUNCS_BY_NAME:
        return new_sym, _FUNCS_BY_NAME[new_sym]["params"]
    return None


def _default_arg(c_type: str) -> object:
    """Sensible default value for a C ABI parameter type."""
    if c_type.endswith("*"):
        # Pointer-typed param: pass empty bytes (CFFI maps to zero-length buffer).
        if c_type.startswith("const uint8_t") or c_type.startswith("const char"):
            return b""
        return ffi.NULL
    if c_type in (
        "uint8_t", "uint16_t", "uint32_t", "uint64_t",
        "int8_t", "int16_t", "int32_t", "int64_t",
        "uintptr_t", "size_t",
    ):
        return 0
    if c_type == "bool":
        return False
    return None  # unknown - caller should skip


def _is_handle_param(p: dict) -> bool:
    t = p.get("type", "")
    return t.startswith("lr_") and t.endswith("_t")


# ---------------------------------------------------------------------------
# Module-level invariants
# ---------------------------------------------------------------------------


def test_generated_module_imports():
    """The generated module loads cleanly and exposes at least 50 classes."""
    assert hasattr(gen, "_lib"), "generated module should expose _lib"
    assert hasattr(gen, "LrError"), "generated module imports LrError"
    assert len(_CLASS_NAMES) >= 50, (
        f"expected at least 50 generated classes, got {len(_CLASS_NAMES)}"
    )


def test_generated_module_does_not_shadow_last_error():
    """``last_error`` in the generated module must be the ``_ffi.last_error``
    helper that decodes the C string, not a thin pass-through that would
    return a raw ``char *`` cdata (which would wrap as a useless
    ``<cdata 'char *' 0x...>`` repr)."""
    assert gen.last_error is _ffi_last_error, (
        "gen.last_error must be the imported _ffi.last_error helper; "
        "if this fails, gen_python.py emitted a shadowing wrapper for "
        "lr_last_error (regression)."
    )


def test_lerror_carries_real_message():
    """An LrError raised from a generated constructor must carry a real
    Python string message, not a <cdata 'char *' 0x...> repr."""
    # BabelMacKey with algorithm 0 is rejected by the C ABI:
    # "unknown Babel MAC algorithm id 0".
    with pytest.raises(LrError) as excinfo:
        gen.BabelMacKey.new(0, b"\x01\x02\x03", 3)
    msg = excinfo.value.args[0]
    assert isinstance(msg, str), (
        f"LrError.args[0] must be str, got {type(msg).__name__}: {msg!r}"
    )
    assert "unknown Babel MAC algorithm" in msg, (
        f"LrError message must mention the rejected algorithm; got: {msg!r}"
    )


def test_generated_classes_do_not_collide_with_hand_written():
    """No class name appears in both the generated module and a hand-written
    module - the generator's existing_python_classes() filter excludes
    hand-written names, so a collision would indicate a generator bug."""
    hand_written = set()
    src_dir = _ROOT / "bindings" / "lr-python" / "src" / "librouting"
    for path in sorted(src_dir.glob("*.py")):
        if path.name == "generated.py":
            continue
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r"^class\s+(\w+)\b", text, re.MULTILINE):
            hand_written.add(m.group(1))
    overlap = hand_written & set(_CLASS_NAMES)
    assert not overlap, (
        f"Class names appear in both hand-written and generated modules: {overlap}"
    )


# ---------------------------------------------------------------------------
# Per-class invariants
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("cls_name", _CLASS_NAMES)
def test_every_class_has_raii_lifecycle(cls_name):
    """Every generated class has the RAII lifecycle methods/properties that
    the auto-gen template emits: __slots__, __init__, __wrap__, __del__,
    and the ptr property. Classes whose handle has a recognized free
    function also expose ``free``."""
    cls = getattr(gen, cls_name)
    assert hasattr(cls, "__slots__"), f"{cls_name} missing __slots__"
    assert "_ptr" in cls.__slots__, f"{cls_name} __slots__ missing _ptr"
    assert hasattr(cls, "__init__"), f"{cls_name} missing __init__"
    assert hasattr(cls, "__wrap__"), f"{cls_name} missing __wrap__"
    assert hasattr(cls, "__del__"), f"{cls_name} missing __del__"
    assert hasattr(cls, "ptr"), f"{cls_name} missing ptr property"
    # __wrap__ must return an instance without calling __init__
    inst = cls.__wrap__(ffi.NULL)
    assert isinstance(inst, cls), f"{cls_name}.__wrap__ returned {type(inst)}"
    # __del__ must be safe on a NULL handle (no-op)
    inst.__del__()


@pytest.mark.parametrize("cls_name", _CLASS_NAMES)
def test_every_constructor_round_trips(cls_name):
    """Every generated class with a ``new`` classmethod can be constructed
    with sensible defaults, holds a non-NULL pointer after construction,
    and the ``free`` method clears the pointer. Constructors that reject
    the defaults must surface a real LrError with a str message."""
    sig = _constructor_signature(cls_name)
    if sig is None:
        pytest.skip(f"{cls_name} has no constructor")
    new_sym, params = sig

    # Determine Python args from the C signature. Skip the test if any
    # parameter is an opaque handle (those need a complex dependency).
    args = []
    for p in params:
        if "raw" in p:
            continue
        if _is_handle_param(p):
            pytest.skip(f"{cls_name} constructor needs handle arg {p.get('name')}")
        v = _default_arg(p.get("type", ""))
        if v is None:
            pytest.skip(f"{cls_name} constructor has unknown arg type {p.get('type')}")
        args.append(v)

    cls = getattr(gen, cls_name)
    try:
        inst = cls.new(*args)
    except LrError as e:
        # The C ABI rejected the default args (e.g. BabelMacKey with
        # algorithm 0). That's fine - the wrapper correctly surfaced the
        # error. Just verify the error message is a real string.
        assert isinstance(e.args[0], str), (
            f"{cls_name}.new raised LrError with non-str args: {e.args!r}"
        )
        return

    # The constructor must have returned an instance with a non-NULL ptr.
    assert isinstance(inst, cls), f"{cls_name}.new returned {type(inst)}"
    assert inst.ptr != ffi.NULL, f"{cls_name}.new returned a NULL handle"

    # If the class exposes free(), calling it must clear the ptr.
    if hasattr(inst, "free"):
        inst.free()
        assert inst.ptr is None or inst.ptr == ffi.NULL, (
            f"{cls_name}.free() did not clear the ptr: {inst.ptr!r}"
        )
        # Calling free() a second time must be safe (no-op).
        inst.free()

    # __del__ after free() must be safe (no-op).
    inst.__del__()


def test_every_no_constructor_class_is_importable():
    """Sanity check for classes without a constructor: just verify
    they're importable and have the RAII lifecycle. Tests one
    representative (the first no-constructor class)."""
    no_ctor = []
    for cls_name in _CLASS_NAMES:
        if _constructor_signature(cls_name) is None:
            no_ctor.append(cls_name)
    if not no_ctor:
        pytest.skip("every generated class has a constructor")
    # Pick the first no-constructor class
    cls_name = no_ctor[0]
    cls = getattr(gen, cls_name)
    inst = cls.__wrap__(ffi.NULL)
    assert inst.ptr == ffi.NULL
    inst.__del__()  # safe on NULL




# ---- consumed-handle detachment ----
#
# lr_bfd_session_set_keyed_auth moves the BfdKeyedAuth box into the
# session (the wrapper passed as the argument must detach) and
# lr_safety_net_with_local_addr moves the SafetyNet into a fresh box
# (the receiver must detach). Without the detach, the RAII
# close()/__del__ path frees the C-side handle a second time.

def test_bfd_session_set_keyed_auth_detaches_the_auth_wrapper():
    import librouting
    from librouting._ffi import get_lib

    lib = get_lib()
    cfg_ptr = lib.lr_bfd_config_new(3, 1_000_000, 1_000_000, 0, 0)
    assert cfg_ptr
    try:
        sess_ptr = lib.lr_bfd_session_new(cfg_ptr, 42)
        assert sess_ptr
        session = gen.BfdSession.__wrap__(sess_ptr)
        try:
            # The natural usage: a hand-written BfdKeyedAuth wrapper
            # handed to the generated session method.
            auth = librouting.BfdKeyedAuth.new(
                librouting.AUTH_ALGO_KEYED_MD5, 7, b"0123456789abcdef"
            )
            rc = session.set_keyed_auth(auth)
            assert rc == 0
            assert session.keyed_auth_present() == 1
            assert auth._ptr == ffi.NULL, (
                "the wrapper must detach its pointer - the C ABI "
                "consumed the handle"
            )
            # The close()/__del__ path: a no-op on a detached handle.
            auth.close()
            auth.close()
            # A raw NULL pointer still clears the auth.
            rc = session.set_keyed_auth(ffi.NULL)
            assert rc == 0
            assert session.keyed_auth_present() == 0
        finally:
            session.free()
    finally:
        lib.lr_bfd_config_free(cfg_ptr)


def test_safety_net_with_local_addr_detaches_the_receiver():
    sn = gen.SafetyNet.new(64512)
    try:
        addr = ffi.new("uint8_t[]", bytes([192, 0, 2, 1]))
        fresh = sn.with_local_addr(addr, ffi.NULL)
        try:
            assert fresh.ptr != ffi.NULL
        finally:
            fresh.free()
        assert sn._ptr == ffi.NULL, (
            "the receiver must detach its pointer - the C ABI "
            "consumed the handle"
        )
        # The close()/__del__ path: a no-op on a detached handle.
        sn.free()
        sn.free()
    finally:
        sn.free()


# ---------------------------------------------------------------------------
# Borrowed returns
# ---------------------------------------------------------------------------
#
# `lr_policy_chain` and `lr_best_path_select` return handles the C
# side still owns - the ownership prose next to each entry point in
# include/lr_ffi.h says "NOT owned - do not free it" / "a pointer into
# `routes`, NOT a fresh allocation". The generated wrapper must wrap
# these returns WITHOUT taking ownership: the RAII `__del__` would
# otherwise free a handle the owner still holds, and the owner's own
# free would release it a second time once the GC ran between the two.

def test_policy_chain_returns_a_borrowed_wrapper():
    name = ffi.new("char[]", b"borrowed-chain-test")
    policy = gen.Policy.new(name)
    try:
        chain = policy.chain()
        assert chain is not None
        assert chain._owns is False, (
            "the chain handle is borrowed from the policy - the "
            "wrapper must not own it"
        )
        # free() is a no-op on a borrowed wrapper: the handle must
        # survive it (the policy still owns the chain).
        chain.free()
        assert chain.ptr is not None and chain.ptr != ffi.NULL, (
            "free() on a borrowed wrapper must not detach the handle"
        )
        assert chain.len() == 0
    finally:
        policy.free()


def test_borrowed_policy_chain_survives_gc():
    import gc

    name = ffi.new("char[]", b"borrowed-chain-gc")
    policy = gen.Policy.new(name)
    try:
        chain = policy.chain()
        assert chain._owns is False
        del chain
        # Two collections: the first marks the unreachable wrapper,
        # the second drains the finalizer queue it resurrects.
        gc.collect()
        gc.collect()
        # The owner must still be alive and re-borrowable.
        chain2 = policy.chain()
        assert chain2 is not None and chain2._owns is False
        assert chain2.len() == 0
        del chain2
    finally:
        policy.free()


def test_best_path_select_returns_the_callers_route():
    import gc

    from librouting import PROTO_BGP
    from librouting.policy import Route

    r1 = Route((bytes([192, 0, 2, 0]), 24), PROTO_BGP)
    r1.set_local_pref(200)
    r2 = Route((bytes([192, 0, 2, 0]), 24), PROTO_BGP)
    r2.set_local_pref(100)
    arr = ffi.new("lr_route_t[2]")
    arr[0] = r1._ptr
    arr[1] = r2._ptr
    # The C ABI takes the config by value; cffi passes the deref.
    cfg = ffi.new("lr_best_path_config_t*")

    best = gen.best_path_select(arr, 2, cfg[0])
    try:
        assert isinstance(best, Route), (
            f"best_path_select must wrap the handle in the "
            f"hand-written Route, got {type(best)}"
        )
        assert best._owns is False, (
            "the selected route is borrowed from the caller's array"
        )
        # The contract (include/lr_ffi.h): the return is a pointer
        # into `routes`, NOT a fresh allocation.
        assert best._ptr in (r1._ptr, r2._ptr)
        # RFC 4271 section 9.1.1: LOCAL_PREF 200 beats 100.
        assert best._ptr == r1._ptr
        assert best.local_pref() == 200
    finally:
        del best
    gc.collect()
    gc.collect()
    # The routes the caller still owns must stay readable.
    assert r1.local_pref() == 200
    assert r2.local_pref() == 100
    r1.__del__()
    r2.__del__()


def test_bgp_decode_message_returns_a_working_wrapper():
    import gc

    import librouting

    # A KEEPALIE-free OPEN: the generated wrapper hands back the
    # hand-written BgpMessage and the module must import it.
    wire = librouting.encode_open(65001, 180, "10.0.0.1")
    msg = gen.bgp_decode_message(wire, len(wire))
    assert isinstance(msg, librouting.BgpMessage)
    assert msg.kind() == librouting.BGP_MSG_OPEN
    assert msg.open_version() == 4
    assert msg.open_hold_time() == 180
    # The decoded message is a fresh allocation: the wrapper owns the
    # handle and __del__ frees it exactly once.
    msg.close()
    msg.close()


def test_babel_frame_array_at_returns_a_borrowed_frame():
    import gc

    from librouting import BabelCodec, BabelFrame, Tlv, tlv_type_from_u8
    from librouting._ffi import get_lib

    codec = BabelCodec.new()
    try:
        # An announcement-shaped frame (Router-Id + Update) so
        # pack_frames yields at least one packed frame; PAD-only
        # frames are dropped by the splitter.
        frame = BabelFrame.empty()
        rid_tlv = Tlv.new(tlv_type_from_u8(6), b"\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08")
        frame.push_tlv(rid_tlv)
        rid_tlv.close()
        upd_tlv = Tlv.new(
            tlv_type_from_u8(8),
            bytes([2, 0, 64, 0, 0x01, 0x2C, 0, 1, 0, 0xC0,
                   0x20, 0x01, 0x0D, 0xB8, 0, 1]),
        )
        frame.push_tlv(upd_tlv)
        upd_tlv.close()
        arr = ffi.new("lr_babel_frame_array_t*")
        rc = get_lib().lr_babel_codec_pack_frames(codec._c, frame._f, 1496, arr)
        assert rc == 0
        assert get_lib().lr_babel_frame_array_len(arr[0]) >= 1
        array = gen.BabelFrameArray.__wrap__(arr[0])
        try:
            first = array.at(0)
            # The frame element is borrowed from the array: the
            # hand-written BabelFrame marks itself not-owned, so its
            # close()/__del__ never frees the array's memory.
            assert first._freed is True, (
                "the element accessor returns a borrowed frame - the "
                "wrapper must not own the handle"
            )
            assert first.tlv_count >= 1
            # close() is a no-op on the borrowed wrapper: the handle
            # must survive it (the array still owns the frame).
            first.close()
            assert first._f is not None
            del first
            gc.collect()
            gc.collect()
            # The array must still be readable after the borrowed
            # wrapper was collected.
            again = array.at(0)
            assert again.tlv_count >= 1
            del again
        finally:
            array.free()
        frame.close()
    finally:
        codec.close()


def test_best_path_compare_orders_without_raising_on_the_preferred_result():
    """The ordering comparators return -1 for "first operand preferred"
    (0 tie, 1 second preferred); the wrapper must hand the -1 back,
    not raise on it (the sentinel floor). RFC 4271 section 9.1.1:
    LOCAL_PREF 200 beats 100."""
    from librouting import PROTO_BGP
    from librouting.policy import Route

    r1 = Route((bytes([192, 0, 2, 0]), 24), PROTO_BGP)
    r1.set_local_pref(200)
    r2 = Route((bytes([192, 0, 2, 0]), 24), PROTO_BGP)
    r2.set_local_pref(100)
    tie = Route((bytes([192, 0, 2, 0]), 24), PROTO_BGP)
    tie.set_local_pref(100)
    cfg = ffi.new("lr_best_path_config_t*")
    try:
        assert gen.best_path_compare(r1._ptr, r2._ptr, cfg[0]) == -1
        assert gen.best_path_compare(r2._ptr, r1._ptr, cfg[0]) == 1
        # r2 and tie carry the same LOCAL_PREF: every enabled
        # discriminator ties, so the comparison reports 0.
        assert gen.best_path_compare(r2._ptr, tie._ptr, cfg[0]) == 0
        # The multipath-equality rules (RFC 7911) keep the same shape.
        assert gen.best_path_compare_multipath(r1._ptr, r2._ptr, cfg[0]) == -1
        # The status-only *_out pair reports errors through the return
        # code; the ordering goes to the out parameter.
        out = ffi.new("int32_t*")
        assert gen.best_path_compare_out(r1._ptr, r2._ptr, cfg[0], out) == 0
        assert out[0] == -1
    finally:
        del r1, r2, tie


def test_route_selector_compare_orders_without_raising():
    from librouting import PROTO_BGP
    from librouting.policy import Route

    r1 = Route((bytes([192, 0, 2, 0]), 24), PROTO_BGP)
    r2 = Route((bytes([192, 0, 2, 0]), 24), PROTO_BGP)
    try:
        # Same prefix, same protocol, same preference: the generic
        # comparator ties them.
        assert gen.route_selector_compare(r1._ptr, r2._ptr) == 0
    finally:
        del r1, r2


def test_negotiated_graceful_restart_time_answers_the_sentinel():
    """A peer that did not advertise the GR capability answers -1
    (RFC 4724 section 4) - a state, not a failure: the wrapper returns
    it instead of raising. A NULL handle answers the same sentinel, so
    the floor is observable without a live session."""
    peer = gen.BgpPeer(ffi.NULL)
    assert peer.negotiated_graceful_restart_time() == -1
