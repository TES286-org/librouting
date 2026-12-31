#!/usr/bin/env python3
"""Generate Python binding additions for the missing C ABI surface.

Reads ``scripts/abi.json`` (produced by ``abi_parse.py``), inspects the
existing ``bindings/lr-python/src/librouting/_ffi.py`` cdef text, and emits:

* a single cdef block containing every missing opaque typedef, value
  struct, and function declaration - appended to ``_HEADER`` inside
  ``_ffi.py``;
* a new module ``bindings/lr-python/src/librouting/generated.py`` with
  thin low-level wrapper classes for every opaque handle that does not
  already have a hand-written Python class.

The generated layer is intentionally mechanical: each method is a
thin pass-through to ``get_lib().lr_<name>(...)``. Idiomatic Python
wrappers (``BgpPathAttrs``, ``Router``, ...) sit on top.

The script is idempotent: re-running it produces the same output.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ABI = ROOT / "scripts" / "abi.json"
FFI = ROOT / "bindings" / "lr-python" / "src" / "librouting" / "_ffi.py"
GENERATED = ROOT / "bindings" / "lr-python" / "src" / "librouting" / "generated.py"

GEN_BEGIN = "/* GENERATED ADDITIONS - do not edit by hand."
GEN_END = "   Re-run: python3 scripts/gen_python.py */"

# Functions whose first handle parameter is consumed (freed or moved)
# by the C call - the same table gen_cpp.py carries (see the ownership
# prose next to each declaration in include/lr_ffi.h). The generated
# wrapper must detach `self._ptr` right after the call: the RAII
# `close()` / `__del__` would otherwise free the C-side handle a
# second time.
CONSUMED_FIRST_HANDLE = frozenset({
    "lr_ldp_engine_new",
    "lr_mpls_label_stack_into_vec",
    "lr_mpls_label_with_tc",
    "lr_mpls_label_with_ttl",
    "lr_osroute_destroy",
    "lr_ospf_lsa_new",
    "lr_roa_table_builder_build",
    "lr_safety_net_with_local_addr",
})

# Functions whose NON-first handle parameter the C call consumes on
# success (the error paths leave the handle with the caller). The
# generated wrapper accepts either a wrapper object (its `_ptr` is
# used and detached on success) or a raw pointer.
CONSUMED_LATER_PARAMS: dict[str, set[str]] = {
    "lr_bfd_session_set_keyed_auth": {"auth"},
}

# Functions whose RETURN value is a borrowed pointer - the C side
# keeps ownership (see the ownership prose next to each declaration
# in include/lr_ffi.h). The value names the handle that outlives the
# return. The generated wrapper must wrap the return WITHOUT taking
# ownership (`__wrap_borrowed__`): the RAII `__del__` would otherwise
# free a handle the C side still owns, and the owner's own free
# would then free it a second time.
BORROWED_RETURNS: dict[str, str] = {
    "lr_babel_frame_array_at": "the frame array",
    "lr_babel_route_borrow_key": "the route",
    "lr_babel_route_table_get": "the route table",
    "lr_best_path_select": "the routes array",
    "lr_bgp_ls_tlv_vec_at": "the vec",
    "lr_ospf_external_route_vec_at": "the vec",
    "lr_ospf_external_route_v3_vec_at": "the vec",
    "lr_policy_chain": "the policy",
    # The `lr_session_config_with_*` chainers mutate the receiver in
    # place and return the SAME handle ("Returns the same handle" in
    # include/lr_ffi.h). An owning wrapper around the return would
    # free the receiver's handle a second time once the receiver is
    # collected - the receiver's own ``__del__`` stays the only owner.
    "lr_session_config_with_add_path": "the receiver",
    "lr_session_config_with_extended_next_hop": "the receiver",
    "lr_session_config_with_extended_next_hop_tuple": "the receiver",
    "lr_session_config_with_graceful_restart": "the receiver",
    "lr_session_config_with_graceful_restart_state": "the receiver",
    "lr_session_config_with_llgr_max_stale_time": "the receiver",
    "lr_session_config_with_long_lived_gr": "the receiver",
    "lr_session_config_with_mp_families": "the receiver",
    "lr_session_config_with_mrai_ms": "the receiver",
    "lr_session_config_with_maximum_prefix": "the receiver",
    "lr_session_config_with_maximum_prefix_restart_time": "the receiver",
    "lr_session_config_with_maximum_prefix_threshold": "the receiver",
    "lr_session_config_with_route_reflector_client": "the receiver",
}


# int32 entry points whose negative range carries a legitimate
# non-error result, mapped to the lowest legitimate value: the
# ordering comparators return -1 for "first operand preferred" (a NULL
# handle maps to LR_ERR_INVALID_HANDLE(-2), never LR_ERR_NULL), and
# lr_bgp_peer_negotiated_graceful_restart_time answers -1 when the
# peer did not advertise the GR capability (RFC 4724 section 4) - a
# state, not a failure. Every return at or above the floor passes
# through; below it the wrapper raises. The *_out compare variants are
# NOT here: they report the status alone (0 success, LR_ERR_NULL(-1)
# on a NULL handle or out pointer) with the ordering written to *out,
# so their whole negative range is errors.
INT32_SENTINEL_FLOORS: dict[str, int] = {
    "lr_best_path_compare": -1,
    "lr_best_path_compare_multipath": -1,
    "lr_bgp_peer_negotiated_graceful_restart_time": -1,
    "lr_ldp_compare_transport_addrs": -1,
    "lr_route_selector_compare": -1,
}

# C ABI entry points the by_handle owner heuristic files under
# lr_route_t (the first parameter is a route handle) but that are not
# methods of one route object - they relate two routes. The hand-written
# Route class does not carry them, so a generated module-level wrapper
# is the only Python surface they get; without this table they were
# silently dropped from the module entirely.
TWO_ROUTE_OPERATIONS = {
    "lr_best_path_compare",
    "lr_best_path_compare_multipath",
    "lr_best_path_compare_out",
    "lr_best_path_compare_multipath_out",
    "lr_route_selector_compare",
}


def existing_python_cdef() -> str:
    text = FFI.read_text(encoding="utf-8")
    m = re.search(r'_HEADER\s*=\s*r"""(.*?)"""', text, re.DOTALL)
    if not m:
        raise RuntimeError("cannot find _HEADER in _ffi.py")
    return m.group(1)


def existing_python_symbols(cdef: str) -> set[str]:
    out = set()
    for m in re.finditer(r"\b(lr_\w+)\s*\(", cdef):
        out.add(m.group(1))
    return out


def existing_python_opaques(cdef: str) -> set[str]:
    out = set()
    for m in re.finditer(r"typedef struct (Opaque\w+) \*(lr_\w+);", cdef):
        out.add(m.group(2))
    # Alias typedefs (`typedef <alias> lr_x_t;` / `typedef struct <alias>
    # lr_x_t;` - what `render_opaque` emits for an `alias_of` entry).
    # Without this arm the emitted form is never recognized on the
    # next run, the alias is re-added every time, and the file grows.
    out |= set(re.findall(r"^\s*typedef\s+(?:struct\s+)?\w+\s+(lr_\w+_t)\s*;", cdef, re.MULTILINE))
    return out


def existing_python_structs(cdef: str) -> set[str]:
    out = set()
    for m in re.finditer(r"typedef struct \w+ \{[^}]*\}\s*(lr_\w+_t);", cdef, re.DOTALL):
        out.add(m.group(1))
    for m in re.finditer(r"^\s*struct\s+(lr_\w+_t)\s*\{", cdef, re.MULTILINE):
        out.add(m.group(1))
    # Alias typedefs (`typedef struct <alias> lr_x_t;` - what
    # `render_struct` emits for an `alias_of` entry). Same rationale
    # as in `existing_python_opaques`.
    out |= set(re.findall(r"^\s*typedef\s+(?:struct\s+)?\w+\s+(lr_\w+_t)\s*;", cdef, re.MULTILINE))
    return out


def existing_python_classes() -> set[str]:
    """Return the set of class names defined by hand-written modules.

    Excludes ``generated.py`` itself so re-running the generator is
    idempotent: previously-emitted classes are regenerated rather than
    skipped as if they were hand-written.
    """
    out: set[str] = set()
    for path in (ROOT / "bindings" / "lr-python" / "src" / "librouting").glob("*.py"):
        if path.name == "generated.py":
            continue
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r"^class\s+(\w+)\b", text, re.MULTILINE):
            out.add(m.group(1))
    return out


def hand_written_class_modules() -> dict[str, str]:
    """Map every hand-written class name to its defining module.

    A generated wrapper whose return handle has a hand-written class
    (e.g. ``lr_route_t`` -> ``Route`` in ``policy.py``) references that
    class by name, so the generated module must import it - the name
    would otherwise be undefined at call time. No hand-written module
    imports ``generated.py``, so the added import cannot cycle.
    """
    out: dict[str, str] = {}
    for path in (ROOT / "bindings" / "lr-python" / "src" / "librouting").glob("*.py"):
        if path.name == "generated.py":
            continue
        text = path.read_text(encoding="utf-8")
        for m in re.finditer(r"^class\s+(\w+)\b", text, re.MULTILINE):
            out[m.group(1)] = path.stem
    return out


def render_opaque(handle: str, info: dict) -> str:
    if "alias_of" in info:
        return f"typedef {info['alias_of']} {handle};"
    return f"typedef struct {info['c_struct']} {info['c_struct']};\ntypedef struct {info['c_struct']} *{handle};"


def render_struct(handle: str, info: dict) -> str:
    if "alias_of" in info:
        return f"typedef struct {info['alias_of']} {handle};"
    lines = [f"typedef struct {info['c_struct']} {{"]
    for f in info["fields"]:
        if "raw" in f:
            # Function-pointer field: the verbatim declaration is the
            # only faithful rendering (`ret (*name)(params)`).
            lines.append(f"    {f['raw']};")
        elif f["array"] is not None:
            lines.append(f"    {f['type']} {f['name']}[{f['array']}];")
        else:
            lines.append(f"    {f['type']} {f['name']};")
    lines.append(f"}} {handle};")
    return "\n".join(lines)


def render_function(f: dict) -> str:
    ret = f["return_type"]
    name = f["name"]
    params = []
    for p in f["params"]:
        if "raw" in p:
            params.append(p["raw"])
            continue
        params.append(f"{p['type']} {p['name']}")
    if not params:
        return f"{ret} {name}(void);"
    if len(params) <= 2:
        return f"{ret} {name}({', '.join(params)});"
    return f"{ret} {name}(\n    " + ",\n    ".join(params) + "\n);"


def render_cdef(abi: dict, present_opaques: set[str], present_structs: set[str],
                present_syms: set[str]) -> str:
    out_lines: list[str] = []
    out_lines.append("/* GENERATED ADDITIONS - do not edit by hand.")
    out_lines.append("   Source: scripts/gen_python.py + scripts/abi.json")
    out_lines.append("   Re-run: python3 scripts/gen_python.py */")
    out_lines.append("")
    added_opaque = 0
    for h, info in sorted(abi["opaque_types"].items()):
        if h in present_opaques:
            continue
        out_lines.append(render_opaque(h, info))
        added_opaque += 1
    added_struct = 0
    for h, info in sorted(abi["value_structs"].items()):
        if h in present_structs:
            continue
        out_lines.append(render_struct(h, info))
        added_struct += 1
    added_func = 0
    for f in abi["functions"]:
        if f["name"] in present_syms:
            continue
        out_lines.append(render_function(f))
        added_func += 1
    print(f"  cdef additions: opaques={added_opaque}, structs={added_struct}, funcs={added_func}")
    return "\n".join(out_lines)


def to_camel(handle: str) -> str:
    base = handle
    if base.startswith("lr_"):
        base = base[3:]
    if base.endswith("_t"):
        base = base[:-2]
    elif base.endswith("_handle"):
        base = base[:-len("_handle")]
    parts = base.split("_")
    return "".join(p[:1].upper() + p[1:] for p in parts if p)


def render_method(f: dict, class_handle: str | None) -> str:
    name = f["name"]
    if class_handle:
        stem = class_handle[3:]
        for suffix in ("_t", "_handle"):
            if stem.endswith(suffix):
                stem = stem[: -len(suffix)]
                break
        prefix = "lr_" + stem + "_"
        if name.startswith(prefix):
            method_name = name[len(prefix):]
        else:
            method_name = name[3:]
    else:
        method_name = name[3:]
    py_keywords = {
        "import", "from", "class", "global", "lambda", "and", "or",
        "not", "is", "in", "as", "if", "else", "elif", "while", "for",
        "try", "except", "finally", "with", "return", "yield", "raise",
        "pass", "break", "continue", "del",
    }
    if method_name in py_keywords:
        method_name = method_name + "_"

    py_params: list[str] = []
    if class_handle:
        py_params.append("self")
    skip_first = bool(class_handle)
    call_args: list[str] = []
    consumed_later = CONSUMED_LATER_PARAMS.get(name, set())
    consumed_prelude: list[str] = []
    consumed_detach: list[str] = []
    consumed_doc = ""
    borrowed_doc = ""
    for i, p in enumerate(f["params"]):
        if "raw" in p:
            continue
        if skip_first and i == 0 and p["type"].endswith(class_handle):
            call_args.append("self._ptr")
            continue
        pname = p.get("name") or f"a{i}"
        if pname in py_keywords:
            pname = pname + "_"
        py_params.append(pname)
        if pname in consumed_later:
            # Consumed argument handle: pass the wrapper's pointer (a
            # raw pointer passes through) and detach the wrapper once
            # the call succeeds, so a later close()/__del__ cannot
            # free the C-side handle a second time.
            call_args.append(f"_{pname}_ptr")
            consumed_prelude.append(f"    _{pname}_ptr = getattr({pname}, \"_ptr\", {pname})")
            consumed_detach.append(f"    if hasattr({pname}, \"_ptr\"):")
            consumed_detach.append(f"        {pname}._ptr = ffi.NULL")
            consumed_doc = (f" The ``{pname}`` handle is consumed on success -"
                           f" a wrapper object passed here is detached, do not"
                           f" close or reuse it.")
        else:
            call_args.append(pname)

    body_lines: list[str] = []
    ret = f["return_type"]
    call_expr = f"_lib.{name}({', '.join(call_args)})"
    detach_self = name in CONSUMED_FIRST_HANDLE and class_handle is not None
    is_handle_ret = (
        ret.endswith("_t") and not ret.startswith("uint") and
        not ret.startswith("int") and not ret.startswith("char") and
        not ret.startswith("void") and not ret.startswith("bool") and
        not ret.startswith("struct") and not ret.startswith("uintptr") and
        not ret.startswith("size") and "*" not in ret
    )
    is_value_struct_ret = ret.startswith("struct ") and ret.endswith("_t")
    borrowed_ret = BORROWED_RETURNS.get(name)
    if borrowed_ret:
        borrowed_doc = (f" The returned handle is borrowed from"
                        f" {borrowed_ret} - ``__del__`` does not free it")
    if ret == "void":
        body_lines.append(f"    {call_expr}")
    elif is_handle_ret:
        cls = to_camel(ret)
        body_lines.append(f"    p = {call_expr}")
        if detach_self:
            body_lines.append(f"    self._ptr = ffi.NULL  # the C ABI consumed this handle")
        body_lines.append(f"    if not p:")
        body_lines.append(f"        raise LrError(last_error())")
        if borrowed_ret:
            body_lines.append(f"    return {cls}.__wrap_borrowed__(p)")
        else:
            body_lines.append(f"    return {cls}.__wrap__(p)")
    elif ret in {"int32_t", "int64_t", "int16_t", "int8_t", "uint8_t",
                  "uint16_t", "uint32_t", "uint64_t", "uintptr_t"}:
        if ret == "int32_t":
            floor = INT32_SENTINEL_FLOORS.get(name, 0)
            body_lines.append(f"    rc = {call_expr}")
            if detach_self:
                body_lines.append(f"    self._ptr = ffi.NULL  # the C ABI consumed this handle")
            body_lines.append(f"    if rc < {floor}:")
            body_lines.append(f"        raise LrError(last_error())")
            if consumed_detach:
                body_lines.extend(consumed_detach)
            body_lines.append(f"    return rc")
        else:
            body_lines.append(f"    return {call_expr}")
    elif ret == "bool":
        body_lines.append(f"    return bool({call_expr})")
    elif is_value_struct_ret:
        body_lines.append(f"    return {call_expr}")
    else:
        body_lines.append(f"    return {call_expr}")

    if class_handle:
        sig = f"    def {method_name}({', '.join(py_params)}):"
        body_indent = "        "
    else:
        sig = f"def {method_name}({', '.join(py_params)}):"
        body_indent = "    "

    if consumed_prelude:
        body_lines = consumed_prelude + body_lines
    body_lines = [body_indent + line[4:] if line.startswith("    ") else (body_indent + line if line.strip() else line)
                  for line in body_lines]
    doc = (f"{body_indent}\"\"\"Low-level wrapper for ``{name}``. See "
           f"``include/lr_ffi.h``.{consumed_doc}{borrowed_doc}\"\"\"")
    return sig + "\n" + doc + "\n" + "\n".join(body_lines)


def render_class(handle: str, info: dict, methods: list[dict],
                 existing_classes: set[str],
                 alias_methods: list[dict] | None = None) -> str:
    cls_name = to_camel(handle)
    if cls_name in existing_classes:
        return ""
    lines: list[str] = []
    lines.append("")
    lines.append(f"class {cls_name}:")
    lines.append(f"    \"\"\"Low-level RAII wrapper around ``{handle}``.")
    lines.append(f"")
    lines.append(f"    Generated; prefer the hand-written wrappers in the other modules when they exist.")
    lines.append(f"    \"\"\"")
    lines.append("")
    lines.append(f"    __slots__ = (\"_ptr\", \"_owns\")")
    lines.append("")
    lines.append(f"    def __init__(self, ptr, owns=True):")
    lines.append(f"        self._ptr = ptr")
    lines.append(f"        self._owns = owns")
    lines.append("")
    lines.append(f"    @classmethod")
    lines.append(f"    def __wrap__(cls, ptr):")
    lines.append(f"        \"\"\"Wrap an existing C handle without taking ownership of construction.")
    lines.append(f"        The handle is still freed by ``__del__``.\"\"\"")
    lines.append(f"        return cls(ptr)")
    lines.append("")
    lines.append(f"    @classmethod")
    lines.append(f"    def __wrap_borrowed__(cls, ptr):")
    lines.append(f"        \"\"\"Wrap a borrowed handle WITHOUT taking ownership:")
    lines.append(f"        ``__del__`` does not free it - the C side still owns the")
    lines.append(f"        handle (see the ownership prose next to the entry point in")
    lines.append(f"        ``include/lr_ffi.h``).\"\"\"")
    lines.append(f"        return cls(ptr, owns=False)")
    lines.append("")

    # Find free function
    free_sym = None
    for f in methods:
        if (f["return_type"] == "void"
                and len(f["params"]) == 1
                and f["params"][0].get("type", "") == handle
                and f["name"].endswith("_free")
                and not f["name"].endswith("_array_free")
                and not f["name"].endswith("_vec_free")):
            free_sym = f["name"]
            break
    # Fallback: vec/array free with single handle.
    if free_sym is None:
        for f in methods:
            if (f["return_type"] == "void"
                    and len(f["params"]) == 1
                    and f["params"][0].get("type", "") == handle
                    and f["name"].endswith("_free")):
                free_sym = f["name"]
                break
    # Fallback: a destructor spelled `_destroy` (the
    # `lr_osroute_destroy` shape) - same contract as `_free`.
    if free_sym is None:
        for f in methods:
            if (f["return_type"] == "void"
                    and len(f["params"]) == 1
                    and f["params"][0].get("type", "") == handle
                    and f["name"].endswith("_destroy")):
                free_sym = f["name"]
                break
    # Fallback: an alias handle (a C typedef of another handle type,
    # e.g. `lr_ospf_nssa_route_vec_t` is
    # `lr_ospf_external_route_vec_t`) frees through the aliased type's
    # destructor - the producer allocates the aliased type, so the
    # alias's own method list carries no free and the no-op fallback
    # would leak every allocation.
    if free_sym is None and info.get("alias_of") and alias_methods:
        for f in alias_methods:
            if (f["return_type"] == "void"
                    and len(f["params"]) == 1
                    and f["params"][0].get("type", "") == info["alias_of"]
                    and f["name"].endswith("_free")):
                free_sym = f["name"]
                break

    if free_sym is not None:
        lines.append("    def free(self) -> None:")
        lines.append(f"        \"\"\"Release the underlying ``{handle}`` handle. A no-op on a")
        lines.append(f"        borrowed wrapper - the owner frees the handle.\"\"\"")
        lines.append("        if not getattr(self, \"_owns\", True):")
        lines.append("            return")
        lines.append("        if getattr(self, \"_ptr\", None) is not None and self._ptr != ffi.NULL:")
        lines.append(f"            _lib.{free_sym}(self._ptr)")
        lines.append("            self._ptr = None")
        lines.append("")
        lines.append("    def __del__(self):")
        lines.append("        try:")
        lines.append("            self.free()")
        lines.append("        except Exception:")
        lines.append("            pass")
        lines.append("")
    else:
        lines.append("    def __del__(self):")
        lines.append("        pass")
        lines.append("")

    lines.append("    @property")
    lines.append("    def ptr(self):")
    lines.append("        \"\"\"Return the raw CFFI pointer for direct C ABI access.\"\"\"")
    lines.append("        return self._ptr")
    lines.append("")

    added = 0
    stem = handle[3:]
    for suffix in ("_t", "_handle"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    prefix = "lr_" + stem + "_"
    py_keywords = {
        "import", "from", "class", "global", "lambda", "and", "or",
        "not", "is", "in", "as", "if", "else", "elif", "while", "for",
        "try", "except", "finally", "with", "return", "yield", "raise",
        "pass", "break", "continue", "del",
    }
    # First, constructors: function name is `<prefix>new` or `<prefix>try_new`,
    # returns the handle, first param is NOT the handle.
    for f in methods:
        if not f["name"].startswith(prefix):
            continue
        rest = f["name"][len(prefix):]
        if rest not in ("new", "try_new"):
            continue
        if f["return_type"] != handle:
            continue
        ctor_params = ["cls"]
        call_args = []
        for i, p in enumerate(f["params"]):
            if "raw" in p:
                continue
            pname = p.get("name") or f"a{i}"
            if pname in py_keywords:
                pname = pname + "_"
            ctor_params.append(pname)
            call_args.append(pname)
        sig = f"    @classmethod\n    def new({', '.join(ctor_params)}):"
        doc = f"        \"\"\"Construct a new ``{handle}``. Throws ``LrError`` on failure.\"\"\""
        body = [f"        p = _lib.{f['name']}({', '.join(call_args)})",
                "        if not p:",
                "            raise LrError(last_error())",
                "        return cls(p)"]
        lines.append(sig)
        lines.append(doc)
        lines.extend(body)
        lines.append("")
        added += 1
    # Then, regular methods.
    for f in methods:
        if not f["params"]:
            continue
        if "raw" in f["params"][0]:
            continue
        first_type = f["params"][0].get("type", "")
        if first_type != handle:
            continue
        if free_sym is not None and f["name"] == free_sym:
            continue
        if not f["name"].startswith(prefix):
            continue
        rest = f["name"][len(prefix):]
        if rest in ("new", "try_new"):
            continue
        if rest in ("array_free", "vec_free"):
            continue
        lines.append(render_method(f, handle))
        lines.append("")
        added += 1
    return "\n".join(lines)


def render_generated_module(abi: dict, existing_classes: set[str]) -> str:
    lines: list[str] = []
    lines.append('"""Auto-generated low-level Python wrappers for the C ABI.')
    lines.append("")
    lines.append("Produced by ``scripts/gen_python.py`` from ``include/lr_ffi.h``.")
    lines.append("Each class is a thin RAII wrapper around an opaque C handle;")
    lines.append("methods are 1:1 pass-throughs to the corresponding ``lr_*`` entry points.")
    lines.append("Prefer the hand-written wrappers in the other modules when they exist.")
    lines.append('"""')
    lines.append("")
    lines.append("from __future__ import annotations")
    lines.append("")
    lines.append("from ._ffi import ffi, get_lib, last_error")
    lines.append("from .router import LrError")
    lines.append("")
    lines.append("_lib = get_lib()")
    lines.append("")
    n_classes = 0
    n_methods = 0
    n_free = 0
    # Skip C ABI functions that the generated module already imports by
    # a friendlier Python name. Emitting a thin `_lib.lr_X()` wrapper for
    # them would shadow the imported helper - `last_error` in particular
    # must remain the string-decoding helper from `_ffi.py`, otherwise
    # `LrError(last_error())` ends up wrapping a raw `char *` cdata and
    # the exception's `str()` is a useless `<cdata 'char *' 0x...>` repr.
    SKIP_FREE_FUNCS: set[str] = {
        "lr_last_error",   # imported as last_error() - decodes to str
        "lr_abi_version",  # exposed via librouting.__init__ as abi_version()
    }
    for handle, info in sorted(abi["opaque_types"].items()):
        methods = abi["by_handle"].get(handle, [])
        alias = info.get("alias_of")
        alias_methods = abi["by_handle"].get(alias, []) if alias else None
        rendered = render_class(handle, info, methods, existing_classes, alias_methods)
        if rendered:
            lines.append(rendered)
            n_classes += 1
        else:
            # A hand-written class: its by_handle methods are normally
            # provided by the hand-written module with friendlier
            # semantics, but the two-route operations have no such
            # wrapper - emit them at module level so the entry points
            # exist at all.
            for f in methods:
                if f["name"] in TWO_ROUTE_OPERATIONS:
                    lines.append(render_method(f, None))
                    lines.append("")
                    n_free += 1
            n_methods += sum(1 for f in methods
                             if f["params"] and f["params"][0].get("type") == handle
                             and f["name"] != f"lr_{handle[3:-2]}_free"
                             and not f["name"].endswith("_array_free")
                             and not f["name"].endswith("_vec_free"))
    for f in abi["free_functions"]:
        if f["params"] and "raw" in f["params"][0]:
            continue
        if f["name"] in SKIP_FREE_FUNCS:
            continue
        lines.append(render_method(f, None))
        lines.append("")
        n_free += 1
    # A generated wrapper that returns a handle whose class lives in a
    # hand-written module references that class by name; splice the
    # imports in behind the fixed header imports so the names resolve.
    by_module = hand_written_class_modules()
    referenced: dict[str, set[str]] = {}
    body = "\n".join(lines)
    for cls, module in sorted(by_module.items()):
        if re.search(rf"\b{cls}\.__wrap", body):
            referenced.setdefault(module, set()).add(cls)
    if referenced:
        import_block: list[str] = []
        for module in sorted(referenced):
            names = ", ".join(sorted(referenced[module]))
            import_block.append(f"from .{module} import {names}")
        anchor = lines.index("from .router import LrError")
        lines[anchor + 1:anchor + 1] = import_block
    print(f"  generated classes:    {n_classes}")
    print(f"  generated methods:     {n_methods}")
    print(f"  generated free funcs:  {n_free}")
    return "\n".join(lines)


def patch_ffi(abi: dict) -> None:
    text = FFI.read_text(encoding="utf-8")
    m = re.search(r'(_HEADER\s*=\s*r"""(.*?)""")', text, re.DOTALL)
    if not m:
        raise RuntimeError("cannot find _HEADER")
    cdef = m.group(2)
    # The generated block is always the tail of the cdef (it is
    # appended after the hand-written part below), so strip from the
    # marker to the end of the string. The previous pattern ended at
    # GEN_END - a line that occurs inside the marker header itself -
    # so it stripped only the 4 header lines and left the generated
    # declarations in `cdef_clean` as if they were hand-written: the
    # next run re-appended the marker after them and the file grew
    # on every regeneration (the opposite of idempotent).
    pat = re.compile(re.escape(GEN_BEGIN) + r".*\Z", re.DOTALL)
    cdef_clean = pat.sub("", cdef).rstrip()
    present_opaques = existing_python_opaques(cdef_clean)
    present_structs = existing_python_structs(cdef_clean)
    present_syms = existing_python_symbols(cdef_clean)
    print("Python present: opaques={}, structs={}, syms={}".format(
        len(present_opaques), len(present_structs), len(present_syms)))
    addition = render_cdef(abi, present_opaques, present_structs, present_syms)
    new_cdef = cdef_clean + "\n" + addition + "\n"
    new_text = text.replace(m.group(2), new_cdef, 1)
    if "def last_error()" not in new_text:
        helper = '''

def last_error() -> str:
    """Return the thread-local last-error message from the C ABI."""
    cstr = get_lib().lr_last_error()
    if cstr == ffi.NULL:
        return ""
    return ffi.string(cstr).decode("utf-8", errors="replace")
'''
        new_text = new_text + helper
    if new_text == text:
        print("  _ffi.py unchanged (already up to date)")
    else:
        FFI.write_text(new_text, encoding="utf-8")
        print(f"  patched {FFI}")


def main() -> int:
    abi = json.loads(ABI.read_text(encoding="utf-8"))
    print("Patching _ffi.py ...")
    patch_ffi(abi)
    print("Rendering generated.py ...")
    existing_classes = existing_python_classes()
    body = render_generated_module(abi, existing_classes)
    GENERATED.write_text(body, encoding="utf-8")
    print(f"  wrote {GENERATED} ({len(body)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
