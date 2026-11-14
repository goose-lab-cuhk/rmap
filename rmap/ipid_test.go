package main

import (
	"testing"

	"proberunner/probe"
)

// TestUniqueIPID_ReservesShadow guards the IP-ID uniqueness invariant that the
// pcap split and the ICMP correlation both rely on: within ONE target, no IP-ID
// we put on the wire may belong to two different sends.
//
// Each send emits up to TWO IDs — the primary, and for F5.5.different_id / the
// F6.1 interleaved-flow geometry a shadow (primary ^ probe.ShadowIPIDXOR).
// Reserving only the primary left the shadow drawable by a later send: 324 such
// collisions in the 15-probe x 120-target run. Every emitted ID must be distinct.
func TestUniqueIPID_ReservesShadow(t *testing.T) {
	r := &ttlRunner{}
	const draws = 4000 // > the ~1392 sends the busiest target saw in a real run

	// withShadow=true is the worst case: each draw emits BOTH IDs, so both must
	// be unique. (Only 2 of 509 probes do this — see probe.EmitsShadowIPID.)
	owner := make(map[uint16]int, draws*2) // emitted ID -> the draw that owns it
	for i := 0; i < draws; i++ {
		id := r.uniqueIPID(true)
		for _, emitted := range []uint16{id, id ^ probe.ShadowIPIDXOR} {
			if prev, clash := owner[emitted]; clash {
				t.Fatalf("draw %d emits IP-ID %d already emitted by draw %d "+
					"(primary=%d shadow=%d)", i, emitted, prev, id, id^probe.ShadowIPIDXOR)
			}
			owner[emitted] = i
		}
	}
	if len(owner) != draws*2 {
		t.Errorf("expected %d distinct emitted IP-IDs, got %d", draws*2, len(owner))
	}
}

// TestUniqueIPID_PerTargetReset: the ledger is per-target (runTarget resets it),
// so IDs may repeat ACROSS targets — the split key is (dst, ipid), not ipid.
func TestUniqueIPID_PerTargetReset(t *testing.T) {
	r := &ttlRunner{}
	first := r.uniqueIPID(true)
	if !r.usedIPID[first] || !r.usedIPID[first^probe.ShadowIPIDXOR] {
		t.Fatal("withShadow=true must claim both the primary and its shadow")
	}
	// withShadow=false must claim ONLY the primary — claiming the pair for all
	// 509 probes is what pushed the budget from 75% to 149%.
	r2 := &ttlRunner{}
	only := r2.uniqueIPID(false)
	if !r2.usedIPID[only] {
		t.Error("the primary must always be claimed")
	}
	if r2.usedIPID[only^probe.ShadowIPIDXOR] {
		t.Error("withShadow=false must NOT reserve the shadow — it doubles consumption")
	}
	r.usedIPID = make(map[uint16]bool) // what runTarget does for the next target
	if r.usedIPID[first] {
		t.Error("ledger must be empty after a per-target reset")
	}
}

// TestShadowIPIDXOR_Involution: the reservation logic assumes XOR is its own
// inverse, so claiming the pair {id, id^X} also blocks any later id' whose
// shadow would land on id.
func TestShadowIPIDXOR_Involution(t *testing.T) {
	for _, id := range []uint16{1, 0x4242, 0x7cd9, 0xffff, 0xd812} {
		if got := (id ^ probe.ShadowIPIDXOR) ^ probe.ShadowIPIDXOR; got != id {
			t.Errorf("XOR not an involution for %d: got %d", id, got)
		}
	}
}
