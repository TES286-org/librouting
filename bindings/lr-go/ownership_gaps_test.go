// Package librouting tests for the ownership gaps the generated layer
// carried around handles the C ABI returns but does not freshly
// allocate, or frees through a spelling the generator did not
// recognise.
//
//   - The `lr_session_config_with_*` chainers mutate the receiver and
//     return the SAME handle ("Returns the same handle" in
//     include/lr_ffi.h). The generated wrappers used to attach the
//     runtime finalizer to the return like an owning constructor, so
//     the receiver and every chained wrapper each held a finalizer
//     over one C handle — a deterministic double-free once the GC ran
//     between the two. scripts/gen_go_test.py pins the generator-side
//     rule (a chainer renders borrowed, no finalizer); this file pins
//     the runtime behaviour an embedder sees: the chain carries the
//     receiver's own pointer, collecting the chained wrappers leaves
//     the receiver usable, and the receiver frees exactly once.
//
//   - `lr_osroute_destroy` is the free function for `lr_osroute_t`
//     (the `_destroy` spelling, not `_free`). The generated struct's
//     `destroy()` was a no-op, so every `OsrouteConnect` leaked the
//     backend; and the `Destroy()` method did not clear the pointer,
//     so an explicit `Destroy()` followed by GC would have destroyed
//     the backend a second time once `destroy()` learned the real
//     free. Both are pinned here: `Free()` and `Destroy()` each leave
//     the wrapper closed.

package librouting

import (
	"runtime"
	"testing"
)

func TestSessionConfigWithChainersShareTheReceiver(t *testing.T) {
	cfg, err := SessionConfigBgp(64512, 64513, 0x0a000001)
	if err != nil {
		t.Fatalf("SessionConfigBgp: %v", err)
	}
	defer cfg.Free()

	// Every chainer returns the receiver's own handle — the wrapper
	// must carry that same pointer, not a fresh one.
	a, err := cfg.WithAddPath()
	if err != nil {
		t.Fatalf("cfg.WithAddPath: %v", err)
	}
	if a.ptr != cfg.ptr {
		t.Fatalf("WithAddPath returned %p, want the receiver's handle %p", a.ptr, cfg.ptr)
	}
	// Chaining through the borrowed wrapper keeps the same handle too.
	b, err := a.WithExtendedNextHop()
	if err != nil {
		t.Fatalf("a.WithExtendedNextHop: %v", err)
	}
	if b.ptr != cfg.ptr {
		t.Fatalf("WithExtendedNextHop returned %p, want the receiver's handle %p", b.ptr, cfg.ptr)
	}
	if _, err := b.WithRouteReflectorClient(); err != nil {
		t.Fatalf("b.WithRouteReflectorClient: %v", err)
	}
	// The graceful-restart-state chainer is the same class: it used to
	// be missing from the generator's borrowed-returns table, so its
	// wrapper carried a finalizer over the receiver's handle.
	s, err := b.WithGracefulRestartState(true)
	if err != nil {
		t.Fatalf("b.WithGracefulRestartState: %v", err)
	}
	if s.ptr != cfg.ptr {
		t.Fatalf("WithGracefulRestartState returned %p, want the receiver's handle %p", s.ptr, cfg.ptr)
	}
	s = nil

	// Drop the chained wrappers and force two GC cycles: a finalizer
	// on either would have freed the receiver's handle here.
	a, b = nil, nil
	runtime.GC()
	runtime.GC()

	// The receiver survives and keeps working.
	if cfg.Closed() {
		t.Fatal("the receiver was freed by a chained wrapper's finalizer")
	}
	if _, err := cfg.WithMraiMs(30000); err != nil {
		t.Fatalf("cfg.WithMraiMs after GC: %v", err)
	}
}

func TestOsrouteFreeAndDestroyCloseTheBackend(t *testing.T) {
	o, err := OsrouteConnect()
	if err != nil {
		t.Skipf("osroute backend unavailable: %v", err)
	}
	o.Free()
	if !o.Closed() {
		t.Fatal("Free must close the wrapper — the osroute backend is freed, not leaked")
	}
	// A second Free is the documented no-op.
	o.Free()

	// The Destroy() spelling frees AND detaches: without the detach a
	// later GC would run destroy() over the same pointer again.
	o2, err := OsrouteConnect()
	if err != nil {
		t.Skipf("osroute backend unavailable: %v", err)
	}
	o2.Destroy()
	if !o2.Closed() {
		t.Fatal("Destroy must close the wrapper — the finalizer would otherwise destroy the backend twice")
	}

	// The backend can be connected again after a full free cycle.
	o3, err := OsrouteConnect()
	if err != nil {
		t.Fatalf("OsrouteConnect after Free/Destroy: %v", err)
	}
	o3.Free()
}
