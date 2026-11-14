package probe

import (
	"encoding/binary"
	"testing"
)

// TestEmitsShadowIPID_MatchesBuiltPackets is the guard that keeps the predicate
// honest against the builder.
//
// EmitsShadowIPID decides whether the caller reserves a SECOND IP-ID
// (id ^ ShadowIPIDXOR) for a probe. Getting it wrong is silent and harmful in
// both directions:
//
//	predicate says NO, builder emits one  -> the shadow is unreserved, a later
//	                                         send can draw it, two sends share
//	                                         an IP-ID (the bug that produced 324
//	                                         collisions in ttl_out_152)
//	predicate says YES, builder emits none -> a wasted reservation and a phantom
//	                                         ipid2 in the send log, which makes
//	                                         the splitter index an ID that another
//	                                         send legitimately owns
//
// So build EVERY probe in the corpus and compare what actually lands on the wire
// against what the predicate claims.
func TestEmitsShadowIPID_MatchesBuiltPackets(t *testing.T) {
	lib, err := LoadDir("../probes")
	if err != nil {
		t.Skipf("probe corpus not loadable from ../probes: %v", err)
	}

	const primary uint16 = 0x1234
	opts := BuildOptions{
		Src: [4]byte{169, 233, 63, 7}, Dst: [4]byte{5, 50, 41, 176},
		SrcPort: 40000, DstPort: 23000, Seq: 0x11223344, IPID: primary, TTL: 30,
	}

	var claimed, emitted, checked int
	for _, id := range lib.IDs() {
		p, _, ok := lib.Lookup(id)
		if !ok {
			continue
		}
		pkts, err := BuildPackets(p, opts)
		if err != nil || len(pkts) == 0 {
			continue // unbuildable here (needs runtime state) — not this test's business
		}
		checked++

		// What the wire actually shows: any packet whose IP-ID differs from the
		// primary. Every such ID must be the shadow — a third distinct value
		// would mean a derivation this predicate cannot model at all.
		sawShadow := false
		for _, pkt := range pkts {
			if len(pkt) < 6 {
				continue
			}
			got := binary.BigEndian.Uint16(pkt[4:6])
			switch got {
			case primary:
			case primary ^ ShadowIPIDXOR:
				sawShadow = true
			default:
				t.Errorf("%s: packet carries IP-ID %#04x — neither the primary %#04x "+
					"nor its shadow. A third derivation exists and EmitsShadowIPID "+
					"cannot describe it; the reservation scheme needs rethinking.",
					id, got, primary)
			}
		}

		if want := EmitsShadowIPID(p); want != sawShadow {
			t.Errorf("%s: EmitsShadowIPID=%v but the built packets %s a shadow IP-ID",
				id, want, map[bool]string{true: "DO contain", false: "do NOT contain"}[sawShadow])
		}
		if sawShadow {
			emitted++
		}
		if EmitsShadowIPID(p) {
			claimed++
		}
	}

	t.Logf("checked %d probes: %d emit a shadow IP-ID, %d claimed by the predicate",
		checked, emitted, claimed)
	if checked == 0 {
		t.Fatal("no probes were buildable — the test proved nothing")
	}
	// The budget arithmetic in ttl_sample_10k.sh assumes this stays tiny. If a
	// new family starts emitting shadows, the occupancy calc must be revisited.
	if emitted > 10 {
		t.Errorf("%d probes now emit a shadow IP-ID (was 2). Re-check the IP-ID "+
			"budget in ttl_sample_10k.sh — it assumes nearly all probes claim one ID.", emitted)
	}
}
