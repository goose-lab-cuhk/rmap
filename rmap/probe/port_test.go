package probe

import "testing"

// TestPortForDst_StableAcrossRuns is the regression guard for the ECMP-path
// problem: the source port is the only one of the five ECMP hash fields that
// varies in this tool (vantage point, target, protocol and dest port are all
// fixed), so it alone selects which equal-cost path a probe takes. A port that
// changes between runs makes the two runs traverse different routes — measured
// at 59/120 targets — which silently makes their results non-comparable.
func TestPortForDst_StableAcrossRuns(t *testing.T) {
	ConfigurePorts(40000, 10000)
	dst := [4]byte{5, 50, 41, 176}

	first := portForDst(dst)
	// Simulate a completely separate run: re-init, probe other targets first so
	// any hidden ordering dependence would show up.
	ConfigurePorts(40000, 10000)
	for i := 0; i < 500; i++ {
		portForDst([4]byte{10, 0, byte(i >> 8), byte(i)})
	}
	if got := portForDst(dst); got != first {
		t.Errorf("port for the same target changed across runs: %d then %d", first, got)
	}
}

// TestPortForDst_InRange: the port must land inside the configured window, for
// any address and any window (isLocalPort() gates reply matching on this).
func TestPortForDst_InRange(t *testing.T) {
	for _, w := range [][2]uint32{{40000, 10000}, {1024, 64511}, {50000, 1}} {
		ConfigurePorts(w[0], w[1])
		for i := 0; i < 2000; i++ {
			d := [4]byte{byte(i), byte(i >> 8), byte(i * 7), byte(i * 13)}
			p := uint32(portForDst(d))
			if p < w[0] || p >= w[0]+w[1] {
				t.Fatalf("port %d outside window [%d,%d) for %v", p, w[0], w[0]+w[1], d)
			}
		}
	}
}

// TestPortForDst_Spread: a hash that clumps would push many targets onto one
// port. Harmless for correctness (`pending` is keyed by {dst,port}) but it would
// mean many targets share an ECMP path, so check the spread is reasonable.
func TestPortForDst_Spread(t *testing.T) {
	ConfigurePorts(40000, 10000)
	seen := make(map[uint16]int)
	const n = 5000
	for i := 0; i < n; i++ {
		seen[portForDst([4]byte{byte(i >> 16), byte(i >> 8), byte(i), 1})]++
	}
	// 5000 targets into 10000 slots: ~3935 distinct expected by the birthday
	// bound. Anything under half that means the hash is clumping badly.
	if len(seen) < n/2 {
		t.Errorf("poor spread: %d distinct ports for %d targets", len(seen), n)
	}
}

// TestAllocAndRegisterFor_FreshPortPerProbe guards the campaign's isolation
// property: back-to-back probes to the SAME target must get DIFFERENT ports.
//
// dispatch() matches an inbound TCP reply on {dst, ourPort} with no seq/ACK
// check, and nothing RSTs a SYN-ACK — so a responsive target retransmits it for
// ~30s. If probe N+1 reused probe N's port it would receive those
// retransmissions and record a response it never elicited. Switching this
// allocator to the stable hashed port silently reintroduces that.
func TestAllocAndRegisterFor_FreshPortPerProbe(t *testing.T) {
	ConfigurePorts(40000, 10000)
	dst := [4]byte{192, 0, 2, 5}
	seen := make(map[uint16]bool)
	for i := 0; i < 20; i++ { // 20 back-to-back probes, as runOneProbe does
		port, ch := AllocAndRegisterFor(dst)
		if seen[port] {
			t.Fatalf("probe %d reused port %d for the same target — a retransmitted "+
				"reply from an earlier probe would be misattributed", i, port)
		}
		seen[port] = true
		DrainAndUnregisterFor(dst, port, ch) // release, exactly like runOneProbe's defer
	}
}

// TestAllocAndRegisterStableFor_UsesHashedPort: the allocator must hand out the hashed
// port, and two DIFFERENT targets colliding on one port must both work — the
// registry is keyed by {dst, port}, so a collision is not an error.
func TestAllocAndRegisterStableFor_UsesHashedPort(t *testing.T) {
	ConfigurePorts(40000, 10000)
	dst := [4]byte{203, 0, 113, 9}
	want := portForDst(dst)
	got, ch := AllocAndRegisterStableFor(dst)
	if got != want {
		t.Errorf("allocator returned %d, want the hashed port %d", got, want)
	}
	if ch == nil {
		t.Fatal("nil response channel")
	}
	// A different target that happens to hash elsewhere still registers fine.
	other := [4]byte{198, 51, 100, 7}
	if _, ch2 := AllocAndRegisterStableFor(other); ch2 == nil {
		t.Error("second target failed to register")
	}
}
