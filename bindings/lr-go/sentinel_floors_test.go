// Behaviour pins for the int32 sentinel floors (scripts/gen_go.py,
// INT32_SENTINEL_FLOORS): the wrapper of an entry point whose negative
// range carries a legitimate non-error result must hand that result
// back, not raise on it.
//
// The file stays cgo-free (like borrowed_returns_test.go): the
// comparators whose parameters need a C.lr_best_path_config_t are
// pinned through the hand-written BestPathCompare (the same rc < -1
// guard the generated layer applies) and through the Python binding's
// generated wrappers; what Go can exercise directly here is the
// no-argument sentinel read.

package librouting

import "testing"

// A NULL BgpPeer handle answers -1 (include/lr_ffi.h: "Returns -1 on
// a NULL handle") - the same value the RFC 4724 section 4 read answers
// for a peer that did not advertise the GR capability. The generated
// wrapper must return it; before the floor it raised an error with an
// empty message for every GR-less peer.
func TestNegotiatedGracefulRestartTimeAnswersTheSentinel(t *testing.T) {
	peer := &BgpPeer{}
	got, err := peer.NegotiatedGracefulRestartTime()
	if err != nil {
		t.Fatalf("NegotiatedGracefulRestartTime: %v", err)
	}
	if got != -1 {
		t.Fatalf("NegotiatedGracefulRestartTime = %d, want -1", got)
	}
}

// The hand-written comparator shares the generated layer's rule: -1 is
// the "a preferred" ordering (RFC 4271 section 9.1.1: LOCAL_PREF 200
// beats 100), only values below -1 are error codes.
func TestBestPathCompareOrdersWithoutErrorOnThePreferredResult(t *testing.T) {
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

	got, err := BestPathCompare(a, b, DefaultBestPathConfig())
	if err != nil {
		t.Fatalf("BestPathCompare: %v", err)
	}
	if got != -1 {
		t.Fatalf("BestPathCompare = %d, want -1", got)
	}
	got, err = BestPathCompare(b, a, DefaultBestPathConfig())
	if err != nil {
		t.Fatalf("BestPathCompare(reverse): %v", err)
	}
	if got != 1 {
		t.Fatalf("BestPathCompare(reverse) = %d, want 1", got)
	}
}
