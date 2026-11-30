#!/usr/bin/env python3
"""Cross-check the Python cffi cdef against the C header layouts.

The Go and C++ bindings compile against ``include/lr_ffi.h`` directly,
so their struct layouts cannot drift. The Python binding is the one
transcription layer: ``bindings/lr-python/src/librouting/_ffi.py``
carries a hand-maintained copy of every struct declaration inside the
``_HEADER`` cdef string, and cffi sizes every ``ffi.new`` buffer from
that copy. A struct whose transcription drops a trailing inline array
(the ``next_hops[LR_OSPF_MAX_NEXTHOPS]`` class of drift) makes cffi
allocate a buffer far smaller than the C side writes — silent heap
corruption, not a wrong value.

This script re-parses the header with :mod:`abi_parse` (so the check
cannot pass against a stale ``abi.json``) and compares, for every
value struct present on both sides, the ordered field list: field
name, resolved array dimension and function-pointer flag. It fails on:

* a field the header has and the cdef lacks (the truncation class);
* a field the cdef has and the header lacks (stale transcription);
* a field order difference;
* an array dimension mismatch, with named ``#define`` dimensions
  resolved through each side's own define table.

Structs the header declares but the cdef does not carry are not an
error — the cdef only needs the types its function declarations
reference, and cffi itself rejects an undeclared type.

Exit code 1 on any finding. Run from the repository root:
``python3 scripts/abi_cdef_check.py``
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import abi_parse  # noqa: E402

FFI_PY = ROOT / "bindings" / "lr-python" / "src" / "librouting" / "_ffi.py"

# `typedef struct <name> { ... } lr_x_t;` and `struct lr_x_t { ... };`
# — the two declaration forms the cdef uses for value structs. The
# typedef form names the handle after the closing brace (captured by
# the second group); the plain form names it in the tag.
CDEF_STRUCT = re.compile(
    r"(?:typedef\s+struct\s+\w*\s*\{|struct\s+(lr_\w+_t)\s*\{)"
    r"(?P<body>[^}]*)\}\s*(?:(?P<typedef_name>lr_\w+_t)\s*;)?",
    re.DOTALL,
)
CDEF_DEFINE = re.compile(r"^#define\s+(LR_\w+)\s+(\S+)", re.MULTILINE)


def _strip_cdef_comments(text: str) -> str:
    return re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)


def parse_cdef_structs(cdef: str) -> dict[str, list[tuple[str, int | None, bool]]]:
    """Return ``{handle: [(field, array_dim, is_fn_ptr), ...]}`` for
    every value struct declared in the cdef text."""
    defines: dict[str, int] = {}
    for m in CDEF_DEFINE.finditer(cdef):
        try:
            defines[m.group(1)] = int(m.group(2), 0)
        except ValueError:
            continue

    out: dict[str, list[tuple[str, int | None, bool]]] = {}
    for m in CDEF_STRUCT.finditer(cdef):
        if m.group("typedef_name"):
            handle = m.group("typedef_name")
        elif m.group(1):
            handle = m.group(1)
        else:
            # An anonymous `typedef struct {...}` whose handle does
            # not follow the brace (a cdef helper shape that carries
            # no layout contract of its own).
            continue
        body = _strip_cdef_comments(m.group("body"))
        fields: list[tuple[str, int | None, bool]] = []
        for line in body.split(";"):
            line = " ".join(line.split())
            if not line:
                continue
            fm = re.match(
                r"^(?:struct\s+)?[A-Za-z_][\w \*]*?\s*\**\s*(\w+)"
                r"(?:\[(\w+)\])?$",
                line,
            )
            if fm:
                dim = fm.group(2)
                if dim is None:
                    fields.append((fm.group(1), None, False))
                    continue
                try:
                    fields.append((fm.group(1), int(dim, 0), False))
                except ValueError:
                    if dim not in defines:
                        raise ValueError(
                            f"{handle}: cdef array dimension {dim!r} is "
                            "neither a literal nor a #define in the cdef"
                        ) from None
                    fields.append((fm.group(1), defines[dim], False))
                continue
            fn = abi_parse.FN_PTR_FIELD.match(line)
            if fn:
                fields.append((fn.group("name"), None, True))
                continue
            raise ValueError(f"{handle}: cannot parse cdef field {line!r}")
        out[handle] = fields
    return out


def parse_header_structs(header_text: str) -> dict[str, list[tuple[str, int | None, bool]]]:
    """Same shape as :func:`parse_cdef_structs`, from the header."""
    structs = abi_parse.collect_value_structs(header_text)
    out: dict[str, list[tuple[str, int | None, bool]]] = {}
    for handle, info in structs.items():
        out[handle] = [
            (f["name"], f["array"], bool(f.get("function_pointer")))
            for f in info["fields"]
        ]
    return out


def diff_structs(
    header: dict[str, list[tuple[str, int | None, bool]]],
    cdef: dict[str, list[tuple[str, int | None, bool]]],
) -> list[str]:
    """Every layout drift between the two struct tables, one finding
    per line. An empty list means the transcription is faithful."""
    findings: list[str] = []
    for handle in sorted(set(header) & set(cdef)):
        h, c = header[handle], cdef[handle]
        if h == c:
            continue
        h_names = [f[0] for f in h]
        c_names = [f[0] for f in c]
        if h_names != c_names:
            missing = [n for n in h_names if n not in c_names]
            extra = [n for n in c_names if n not in h_names]
            reordered = sorted(h_names) == sorted(c_names)
            if missing:
                findings.append(
                    f"{handle}: the cdef is missing field(s) {missing} — "
                    "cffi allocates a struct smaller than the C side writes")
            if extra:
                findings.append(
                    f"{handle}: the cdef carries field(s) {extra} the "
                    "header does not declare")
            if reordered and not missing and not extra:
                findings.append(
                    f"{handle}: field order differs — "
                    f"header {h_names} vs cdef {c_names}")
            if missing or extra or reordered:
                continue
        for (hn, hd, hf), (cn, cd, cf) in zip(h, c):
            if (hn, hd, hf) != (cn, cd, cf):
                findings.append(
                    f"{handle}.{hn}: header declares "
                    f"{_describe(hd, hf)} but the cdef has "
                    f"{_describe(cd, cf)}")
    return findings


def _describe(dim: int | None, fn_ptr: bool) -> str:
    if fn_ptr:
        return "a function pointer"
    return f"an array of {dim}" if dim is not None else "a scalar"


def main() -> int:
    header_text = abi_parse.HEADER.read_text(encoding="utf-8")
    m = re.search(r"_HEADER\s*=\s*r\"\"\"(.*?)\"\"\"",
                  FFI_PY.read_text(encoding="utf-8"), re.DOTALL)
    if not m:
        print("error: cannot find the _HEADER cdef in _ffi.py", file=sys.stderr)
        return 2
    try:
        header = parse_header_structs(header_text)
        cdef = parse_cdef_structs(m.group(1))
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    findings = diff_structs(header, cdef)
    shared = sorted(set(header) & set(cdef))
    print(f"value structs compared: {len(shared)} "
          f"(header {len(header)}, cdef {len(cdef)})")
    if not findings:
        print("OK: every shared struct matches the header layout")
        return 0
    for f in findings:
        print(f"MISMATCH: {f}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
