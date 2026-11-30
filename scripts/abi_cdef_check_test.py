#!/usr/bin/env python3
"""Unit tests for scripts/abi_cdef_check.py."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import abi_cdef_check as m


HEADER = """
#define LR_X_MAX 16
#define LR_KEY_MAX 80

typedef struct lr_probe_t {
  uint8_t addr[16];
  uint8_t len;
  uint64_t metric;
  uint32_t hops[LR_X_MAX];
  int32_t (*callback)(void *user_data, uint32_t *out);
} lr_probe_t;

typedef struct lr_plain_t {
  uint32_t value;
} lr_plain_t;
"""


CDEF = """
#define LR_X_MAX 16
#define LR_KEY_MAX 80

typedef struct lr_probe_t {
    uint8_t addr[16];
    uint8_t len;
    uint64_t metric;
    uint32_t hops[LR_X_MAX];
    int32_t (*callback)(void *user_data, uint32_t *out);
} lr_probe_t;

struct lr_plain_t {
    uint32_t value;
};
"""


def test_cdef_structs_parse_both_declaration_forms():
    structs = m.parse_cdef_structs(CDEF)
    assert set(structs) == {"lr_probe_t", "lr_plain_t"}, structs
    assert structs["lr_probe_t"] == [
        ("addr", 16, False),
        ("len", None, False),
        ("metric", None, False),
        ("hops", 16, False),
        ("callback", None, True),
    ]
    assert structs["lr_plain_t"] == [("value", None, False)]


def test_named_dimension_resolves_through_the_cdef_define():
    # A cdef that carries the dimension as a literal instead of the
    # named constant is layout-faithful; the check must accept it.
    cdef = CDEF.replace("uint32_t hops[LR_X_MAX];", "uint32_t hops[16];")
    structs = m.parse_cdef_structs(cdef)
    assert structs["lr_probe_t"][3] == ("hops", 16, False)


def test_header_and_cdef_in_agreement_report_no_findings():
    header = m.parse_header_structs(HEADER)
    cdef = m.parse_cdef_structs(CDEF)
    assert m.diff_structs(header, cdef) == []


def test_trailing_array_dropped_from_the_cdef_is_a_finding():
    # The drift class that shipped: a trailing inline array the
    # transcription drops, so cffi allocates a short buffer.
    header = m.parse_header_structs(HEADER)
    cdef = m.parse_cdef_structs(
        CDEF.replace("    uint32_t hops[LR_X_MAX];\n", ""))
    findings = m.diff_structs(header, cdef)
    assert len(findings) == 1
    assert "hops" in findings[0]
    assert "missing" in findings[0]


def test_function_pointer_field_dropped_from_the_cdef_is_a_finding():
    header = m.parse_header_structs(HEADER)
    cdef = m.parse_cdef_structs(
        CDEF.replace(
            "    int32_t (*callback)(void *user_data, uint32_t *out);\n", ""))
    findings = m.diff_structs(header, cdef)
    assert len(findings) == 1
    assert "callback" in findings[0]


def test_wrong_array_dimension_is_a_finding():
    header = m.parse_header_structs(HEADER)
    cdef = m.parse_cdef_structs(
        CDEF.replace("uint32_t hops[LR_X_MAX];", "uint32_t hops[8];"))
    findings = m.diff_structs(header, cdef)
    assert len(findings) == 1
    assert "hops" in findings[0]
    assert "8" in findings[0]


def test_extra_cdef_field_is_a_finding():
    header = m.parse_header_structs(HEADER)
    cdef = m.parse_cdef_structs(
        CDEF.replace("    uint32_t value;\n",
                     "    uint32_t value;\n    uint32_t stale;\n"))
    findings = m.diff_structs(header, cdef)
    assert len(findings) == 1
    assert "stale" in findings[0]


def test_field_order_difference_is_a_finding():
    header = m.parse_header_structs(HEADER)
    cdef = m.parse_cdef_structs(
        CDEF.replace("    uint8_t addr[16];\n    uint8_t len;\n",
                     "    uint8_t len;\n    uint8_t addr[16];\n"))
    findings = m.diff_structs(header, cdef)
    assert len(findings) == 1
    assert "order" in findings[0]


def test_struct_absent_from_the_cdef_is_not_a_finding():
    # The cdef only needs the types its function declarations
    # reference; absence alone is cffi's own parse error to catch.
    header = m.parse_header_structs(HEADER)
    cdef = m.parse_cdef_structs(
        CDEF.replace("""
struct lr_plain_t {
    uint32_t value;
};
""", ""))
    assert "lr_plain_t" not in cdef
    assert m.diff_structs(header, cdef) == []


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith('test_')]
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
