// Package librouting tests for the wrappers around the C ABI entry
// points whose RETURN value is a borrowed handle.
//
// include/lr_ffi.h marks `lr_policy_chain`, `lr_best_path_select`,
// `lr_babel_frame_array_at` and the BGP-LS / OSPF external-route vec
// element accessors as returning pointers the C side still owns ("NOT
// owned - do not free it" / "a pointer into `routes`, NOT a fresh
// allocation"). The generated wrappers must not attach the runtime
// finalizer to these returns the way they do for owning constructors:
// a finalizer would free a handle the owner still holds, and the
// owner's own free would release it a second time (a deterministic
// double-free once the GC ran between the two). scripts/gen_go_test.py
// pins the generator-side rule (no finalizer on a borrowed return, the
// doc comment names the owner); this file pins the runtime behaviour an
// embedder sees:
//
//   - the returned wrapper carries the caller's own handle, not a copy;
//   - reads go through the borrowed handle;
//   - collecting the wrapper leaves the owner's routes readable and
//     freeable.
//
// The file stays cgo-free (cgo is not supported in _test.go files, so
// the C-string-taking constructors and the raw-array forms are driven
// through the hand-written helpers instead).
//
// `lr_policy_chain`'s wrapper gets the same generated shape as the
// BestPathSelect free function had (the rendering tests cover both
// paths - method and free function); a Go behaviour test for it would
// need a cgo-built C string for NewPolicy, so its runtime behaviour is
// pinned from the Python binding, which builds the C string natively.

package librouting

import (
	"runtime"
	"testing"
)

func TestBestPathSelectReturnsTheCallersRoute(t *testing.T) {
	a, err := NewRouteV4([4]byte{192, 0, 2, 0}, 24, ProtocolBgp)
	if err != nil {
		t.Fatalf("NewRouteV4(a): %v", err)
	}
	defer a.Free()
	if err := a.SetLocalPref(200); err != nil {
		t.Fatalf("a.SetLocalPref: %v", err)
	}
	b, err := NewRouteV4([4]byte{192, 0, 2, 0}, 24, ProtocolBgp)
	if err != nil {
		t.Fatalf("NewRouteV4(b): %v", err)
	}
	defer b.Free()
	if err := b.SetLocalPref(100); err != nil {
		t.Fatalf("b.SetLocalPref: %v", err)
	}

	best, err := BestPathSelect([]*Route{a, b}, DefaultBestPathConfig())
	if err != nil {
		t.Fatalf("BestPathSelect: %v", err)
	}
	if best == nil {
		t.Fatal("BestPathSelect returned nil")
	}
	// The contract (include/lr_ffi.h): the return is a pointer into
	// the caller's routes, NOT a fresh allocation - the wrapper must
	// carry one of the caller's own handles.
	if best.ptr != a.ptr && best.ptr != b.ptr {
		t.Fatalf("BestPathSelect returned %p, which is none of the caller's routes (%p, %p)", best.ptr, a.ptr, b.ptr)
	}
	// RFC 4271 section 9.1.1: LOCAL_PREF 200 beats 100.
	if best.ptr != a.ptr {
		t.Fatalf("BestPathSelect returned the LOCAL_PREF 100 route; want the 200 one")
	}
	lp, ok, err := best.LocalPref()
	if err != nil || !ok || lp != 200 {
		t.Fatalf("best.LocalPref through the borrowed wrapper: got (%d, %v, %v), want (200, true, nil)", lp, ok, err)
	}

	// Drop the wrapper and force two GC cycles so a runtime finalizer
	// would run here: the borrowed handle belongs to the caller's
	// route, a finalizer would free it under the caller's feet.
	best = nil
	runtime.GC()
	runtime.GC()

	// The routes the caller still owns must stay readable and freeable
	// (the deferred Frees must not turn into a double free).
	lp2, ok, err := a.LocalPref()
	if err != nil || !ok || lp2 != 200 {
		t.Fatalf("a.LocalPref after GC: got (%d, %v, %v), want (200, true, nil)", lp2, ok, err)
	}
	if _, ok, err := b.LocalPref(); err != nil || !ok {
		t.Fatalf("b.LocalPref after GC: got (%v, %v)", ok, err)
	}
}

func TestBestPathSelectRejectsNilRoutes(t *testing.T) {
	a, err := NewRouteV4([4]byte{192, 0, 2, 0}, 24, ProtocolBgp)
	if err != nil {
		t.Fatalf("NewRouteV4(a): %v", err)
	}
	defer a.Free()

	if _, err := BestPathSelect(nil, DefaultBestPathConfig()); err == nil {
		t.Fatal("an empty route set must fail, not reach the C ABI")
	}
	if _, err := BestPathSelect([]*Route{a, nil}, DefaultBestPathConfig()); err == nil {
		t.Fatal("a nil route in the set must fail, not reach the C ABI")
	}
}
