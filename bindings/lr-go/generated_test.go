// Package librouting tests for the auto-generated wrappers in generated.go.
//
// The previous round of the FFI bindings parity work (issue #92) added a
// mechanical auto-gen layer covering every `lr_*` C ABI entry point that
// did not already have a hand-written Go wrapper. The auto-gen layer had
// no test coverage of its own - this file closes that gap.
//
// Each test exercises a representative generated constructor + the
// `Free()` RAII lifecycle + a generated method that wraps a handle-attached
// reader. The test confirms:
//   - the generated factory returns a non-nil pointer;
//   - `Free()` clears the pointer (idempotent - safe to call twice);
//   - the generated readers round-trip the values set by the factory;
//
// The cases below use symbols that the Go generator actually emitted.
// Symbols whose hand-written counterparts (e.g. `MPLSLabelStack`,
// `MacKey`, `SRv6Sid`) already invoke the C ABI directly are NOT
// re-emitted by the generator (existing_go_symbols() detects the call
// and skips it), so those constructors live only in the hand-written
// files and are covered by the existing tests there.
package librouting

import (
	"testing"
)

func TestGeneratedBgpCommunityRoundTrip(t *testing.T) {
	c, err := NewBgpCommunity(64512, 100)
	if err != nil {
		t.Fatalf("NewBgpCommunity: %v", err)
	}
	if c == nil {
		t.Fatal("NewBgpCommunity returned nil")
	}
	defer c.Free()

	asn, err := c.Asn()
	if err != nil {
		t.Fatalf("BgpCommunity.Asn: %v", err)
	}
	if asn != 64512 {
		t.Errorf("BgpCommunity.Asn = %d, want 64512", asn)
	}

	val, err := c.Value()
	if err != nil {
		t.Fatalf("BgpCommunity.Value: %v", err)
	}
	if val != 100 {
		t.Errorf("BgpCommunity.Value = %d, want 100", val)
	}

	// Free should be idempotent.
	c.Free()
}

func TestGeneratedBgpCodecLifecycle(t *testing.T) {
	codec, err := NewBgpCodec()
	if err != nil {
		t.Fatalf("NewBgpCodec: %v", err)
	}
	if codec == nil {
		t.Fatal("NewBgpCodec returned nil")
	}
	if codec.Closed() {
		t.Fatal("BgpCodec closed before Free()")
	}
	codec.Free()
	if !codec.Closed() {
		t.Fatal("BgpCodec not closed after Free()")
	}
	// Free is idempotent.
	codec.Free()
}

func TestGeneratedLdpLabelRoundTrip(t *testing.T) {
	lbl, err := NewLdpLabel(100)
	if err != nil {
		t.Fatalf("NewLdpLabel: %v", err)
	}
	if lbl == nil {
		t.Fatal("NewLdpLabel returned nil")
	}
	defer lbl.Free()

	v, err := lbl.Value()
	if err != nil {
		t.Fatalf("LdpLabel.Value: %v", err)
	}
	if v != 100 {
		t.Errorf("LdpLabel.Value = %d, want 100", v)
	}
}

func TestGeneratedBgpCommunityAsU32(t *testing.T) {
	// ASN 64512 (0xFC00), value 100 (0x0064) -> 0xFC000064 = 4227859556
	c, err := NewBgpCommunity(64512, 100)
	if err != nil {
		t.Fatalf("NewBgpCommunity: %v", err)
	}
	defer c.Free()
	v, err := c.AsU32()
	if err != nil {
		t.Fatalf("BgpCommunity.AsU32: %v", err)
	}
	if v != 0xFC000064 {
		t.Errorf("BgpCommunity.AsU32 = 0x%X, want 0xFC000064", v)
	}
}

// TestGeneratedPolicyChainLifecycle covers a no-arg generated
// constructor + Free lifecycle on a non-protocol-specific type.
func TestGeneratedPolicyChainLifecycle(t *testing.T) {
	pc, err := NewPolicyChain()
	if err != nil {
		t.Fatalf("NewPolicyChain: %v", err)
	}
	if pc == nil {
		t.Fatal("NewPolicyChain returned nil")
	}
	if pc.Closed() {
		t.Fatal("PolicyChain closed before Free()")
	}
	pc.Free()
	if !pc.Closed() {
		t.Fatal("PolicyChain not closed after Free()")
	}
	pc.Free() // idempotent
}

// TestGeneratedRoaTableLifecycle covers the RoaTable no-arg
// constructor; RoaTable is exercised by the hand-written test suite
// for the actual RPKI validation surface, but the generated lifecycle
// (Free idempotency + Closed predicate) was not previously covered.
func TestGeneratedRoaTableLifecycle(t *testing.T) {
	rt, err := NewRoaTable()
	if err != nil {
		t.Fatalf("NewRoaTable: %v", err)
	}
	if rt == nil {
		t.Fatal("NewRoaTable returned nil")
	}
	if rt.Closed() {
		t.Fatal("RoaTable closed before Free()")
	}
	rt.Free()
	if !rt.Closed() {
		t.Fatal("RoaTable not closed after Free()")
	}
	rt.Free() // idempotent
}

// TestGeneratedRoaTableBuilderLifecycle covers the RoaTableBuilder
// no-arg constructor.
func TestGeneratedRoaTableBuilderLifecycle(t *testing.T) {
	b, err := NewRoaTableBuilder()
	if err != nil {
		t.Fatalf("NewRoaTableBuilder: %v", err)
	}
	if b == nil {
		t.Fatal("NewRoaTableBuilder returned nil")
	}
	b.Free()
	b.Free() // idempotent
}

// TestGeneratedBgpLsAttrLifecycle covers the BgpLsAttr no-arg
// constructor.
func TestGeneratedBgpLsAttrLifecycle(t *testing.T) {
	a, err := NewBgpLsAttr()
	if err != nil {
		t.Fatalf("NewBgpLsAttr: %v", err)
	}
	if a == nil {
		t.Fatal("NewBgpLsAttr returned nil")
	}
	a.Free()
	a.Free() // idempotent
}

// TestGeneratedSafetyNetLifecycle covers a constructor with a single
// scalar argument (uint32 local_as). The SafetyNet is the BGP safety
// net (RFC 9655 OTC) helper.
func TestGeneratedSafetyNetLifecycle(t *testing.T) {
	sn, err := NewSafetyNet(64512)
	if err != nil {
		t.Fatalf("NewSafetyNet: %v", err)
	}
	if sn == nil {
		t.Fatal("NewSafetyNet returned nil")
	}
	if sn.Closed() {
		t.Fatal("SafetyNet closed before Free()")
	}
	sn.Free()
	if !sn.Closed() {
		t.Fatal("SafetyNet not closed after Free()")
	}
	sn.Free() // idempotent
}

// TestGeneratedOspfNssaDefaultLifecycle covers a constructor with a
// single uint32 metric argument.
func TestGeneratedOspfNssaDefaultLifecycle(t *testing.T) {
	d, err := NewOspfNssaDefault(100)
	if err != nil {
		t.Fatalf("NewOspfNssaDefault: %v", err)
	}
	if d == nil {
		t.Fatal("NewOspfNssaDefault returned nil")
	}
	if d.Closed() {
		t.Fatal("OspfNssaDefault closed before Free()")
	}
	d.Free()
	if !d.Closed() {
		t.Fatal("OspfNssaDefault not closed after Free()")
	}
	d.Free() // idempotent
}

// TestGeneratedBgpOtcLifecycle covers the BgpOtc (RFC 9655 OTC)
// wrapper. The handle-attached readers (OnReceive, CanAdvertise) need
// a route context and are exercised by the hand-written tests; the
// generated lifecycle (Free idempotency + Closed predicate) is what
// this test covers.
func TestGeneratedBgpOtcLifecycle(t *testing.T) {
	o, err := NewBgpOtc(64512)
	if err != nil {
		t.Fatalf("NewBgpOtc: %v", err)
	}
	if o == nil {
		t.Fatal("NewBgpOtc returned nil")
	}
	if o.Closed() {
		t.Fatal("BgpOtc closed before Free()")
	}
	o.Free()
	if !o.Closed() {
		t.Fatal("BgpOtc not closed after Free()")
	}
	o.Free() // idempotent
}

// TestGeneratedBgpPeerTopologyCanAdvertiseUsesBothPeers pins that the
// generated wrapper passes its explicit `from` argument to
// lr_bgp_peer_topology_can_advertise instead of the receiver a second
// time. The receiver-twice form computed can_advertise(to, to, otc):
// the `from` peer was ignored, so an iBGP target appeared to refuse an
// eBGP-learned route (RFC 4271 section 10 valley rules never ran with the
// real second peer). The iBGP full-mesh arm (no reflection without an
// RR client on either side, RFC 4456 section 3) needs two internal peers;
// the eBGP arm needs from external - only a wrapper that forwards
// `from` can tell the two apart.
func TestGeneratedBgpPeerTopologyCanAdvertiseUsesBothPeers(t *testing.T) {
	to, err := NewBgpPeerTopology(PeerRoleIbgp, 0, 0, OtcRoleUnset)
	if err != nil {
		t.Fatalf("NewBgpPeerTopology(iBGP target): %v", err)
	}
	defer to.Free()
	fromIbgp, err := NewBgpPeerTopology(PeerRoleIbgp, 0, 0, OtcRoleUnset)
	if err != nil {
		t.Fatalf("NewBgpPeerTopology(iBGP source): %v", err)
	}
	defer fromIbgp.Free()
	fromEbgp, err := NewBgpPeerTopology(PeerRoleEbgp, 0, 0, OtcRoleUnset)
	if err != nil {
		t.Fatalf("NewBgpPeerTopology(eBGP source): %v", err)
	}
	defer fromEbgp.Free()
	// An OTC value of 0 is "not set" (RFC 9234 section 3), so the OTC gate
	// stays open and the iBGP reflection rule is the discriminator.
	otc, err := NewBgpOtc(0)
	if err != nil {
		t.Fatalf("NewBgpOtc(0): %v", err)
	}
	defer otc.Free()

	got, err := to.CanAdvertise(fromEbgp, otc, 0)
	if err != nil {
		t.Fatalf("CanAdvertise(eBGP source): %v", err)
	}
	if got != 1 {
		t.Fatalf("an iBGP target accepts an eBGP-learned route; got %d, want 1", got)
	}
	got, err = to.CanAdvertise(fromIbgp, otc, 0)
	if err != nil {
		t.Fatalf("CanAdvertise(iBGP source): %v", err)
	}
	if got != 0 {
		t.Fatalf("without an RR client on either side, an iBGP-learned route is not re-advertised (RFC 4456 section 3); got %d, want 0", got)
	}
	// RFC 4456 section 6: only a reflector reflects - the client label on
	// the target opens the gate when the local speaker reflects
	// (localIsReflector 1) and must stay shut otherwise.
	toClient, err := NewBgpPeerTopology(PeerRoleIbgp, 1, 0, OtcRoleUnset)
	if err != nil {
		t.Fatalf("NewBgpPeerTopology(iBGP client target): %v", err)
	}
	defer toClient.Free()
	got, err = toClient.CanAdvertise(fromIbgp, otc, 1)
	if err != nil {
		t.Fatalf("CanAdvertise(client target, reflector): %v", err)
	}
	if got != 1 {
		t.Fatalf("a reflector re-advertises an iBGP-learned route to its client; got %d, want 1", got)
	}
	got, err = toClient.CanAdvertise(fromIbgp, otc, 0)
	if err != nil {
		t.Fatalf("CanAdvertise(client target, non-reflector): %v", err)
	}
	if got != 0 {
		t.Fatalf("a non-reflector never reflects, however the target is labelled (RFC 4456 section 6); got %d, want 0", got)
	}
}

// TestGeneratedRouteBestPathCompareMultipathUsesBothRoutes pins that
// the generated wrapper forwards its explicit `b` argument to
// lr_best_path_compare_multipath. The receiver-twice form compared the
// route with itself and always answered "equal". LOCAL_PREF (RFC 4271
// section 9.1.1, higher wins) is a multipath discriminator, so
// a 200-vs-100 pair must answer "a preferred", never "equal".
func TestGeneratedRouteBestPathCompareMultipathUsesBothRoutes(t *testing.T) {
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

	cfg := bestPathConfigToC(DefaultBestPathConfig())
	got, err := a.BestPathCompareMultipath(b, cfg)
	if err != nil {
		t.Fatalf("BestPathCompareMultipath: %v", err)
	}
	if got != -1 {
		t.Fatalf("LOCAL_PREF 200 beats 100 under the multipath comparison; got %d, want -1", got)
	}
	// The same route against itself stays the equality baseline.
	same, err := a.BestPathCompareMultipath(a, cfg)
	if err != nil {
		t.Fatalf("BestPathCompareMultipath(a, a): %v", err)
	}
	if same != 0 {
		t.Fatalf("a route compares equal with itself; got %d, want 0", same)
	}
}
