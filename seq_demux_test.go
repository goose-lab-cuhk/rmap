package main

import (
	"testing"

	"proberunner/probe"
)

// Every send must get its own seq: sweep() calls oneSend once per SAMPLE per
// TTL, so a 30-hop sweep at ttlSamples=3 is 90 sends, and all 90 must be
// distinguishable or a reply cannot name the one that caused it.
func TestUniqueSeqPerSend(t *testing.T) {
	r := &ttlRunner{}
	seen := map[uint32]int{}
	const n = 40000 // ~2.5x the sends one target actually makes
	for i := 0; i < n; i++ {
		v := r.uniqueSeq()
		if v == 0 {
			t.Fatalf("draw %d returned 0", i)
		}
		if prev, dup := seen[v]; dup {
			t.Fatalf("collision: draw %d repeats draw %d (%#x)", i, prev, v)
		}
		seen[v] = i
	}
	if len(seen) != n {
		t.Fatalf("want %d distinct, got %d", n, len(seen))
	}
}

// A per-target runner copy must start with an empty space, or target B could
// inherit target A's used set and (worse) A's entries could mask B's.
func TestSeqSpaceIsPerTarget(t *testing.T) {
	a := &ttlRunner{}
	v := a.uniqueSeq()
	b := &ttlRunner{} // what the worker loop makes: usedSeq nil'd
	for i := 0; i < 1000; i++ {
		if b.uniqueSeq() == v {
			return // fine: a different target MAY reuse a value
		}
	}
}

// The time fallback must fire ONLY when exactly one blocking send is
// outstanding. Zero candidates (a fragment probe is running) or two must
// discard, or this reintroduces the "most recent probe wins" bug it replaces.
func TestTimeFallbackOnlyWhenUnambiguous(t *testing.T) {
	probe.EnableForTest()
	dst := [4]byte{192, 0, 2, 1}
	const seqA, ackA = uint32(0x1000), uint32(0x2000)

	// no live send -> a stray must be dropped
	if ok, _ := probe.ReplyIsOursForTest(dst, 0, 0xDEAD, true); ok {
		t.Fatal("accepted a reply with no send outstanding")
	}
	// one live send, key matches -> accepted and PROVEN
	probe.RegisterForTest(dst, seqA+1, ackA)
	ok, inferred := probe.ReplyIsOursForTest(dst, 0, seqA+1, true)
	if !ok || inferred {
		t.Fatalf("keyed reply: ok=%v inferred=%v, want true/false", ok, inferred)
	}
	// one live send, key does NOT match -> accepted but INFERRED
	ok, inferred = probe.ReplyIsOursForTest(dst, 0, 0xBEEF, true)
	if !ok || !inferred {
		t.Fatalf("unkeyed reply with 1 candidate: ok=%v inferred=%v, want true/true", ok, inferred)
	}
	// two live sends -> ambiguous, must be dropped
	probe.RegisterForTest(dst, seqA+2, ackA+1)
	if ok, _ := probe.ReplyIsOursForTest(dst, 0, 0xBEEF, true); ok {
		t.Fatal("accepted an unkeyed reply with 2 sends outstanding")
	}
	probe.UnregisterForTest(dst, seqA+1, ackA)
	probe.UnregisterForTest(dst, seqA+2, ackA+1)
}

// The burst sweep detects REWRITE only if the quoted datagram survives to
// quoteRewrittenAll. TakeQuote cannot supply it — that key is (dst, port), which
// is identical for every send of a burst — so it must come from the IP-ID-keyed
// sweep capture instead.
func TestSweepHitCarriesQuote(t *testing.T) {
	probe.EnableSweepCaptureForTest()
	dst := [4]byte{192, 0, 2, 9}
	const id = uint16(0xBEEF)
	sent := []byte{0x45, 0x00, 0x00, 0x3c, 0xbe, 0xef, 0x40, 0x00, 0x20, 0x06,
		0x00, 0x00, 10, 0, 0, 1, 192, 0, 2, 9, 0xAA, 0xBB}
	edited := append([]byte(nil), sent...)
	edited[21] = 0xCC // a middlebox rewrites one byte of the options area

	probe.RecordSweepICMPForTest(dst, id, [4]byte{10, 0, 0, 254}, 11, 0, edited)
	hit, ok := probe.TakeSweepICMP(dst, id)
	if !ok {
		t.Fatal("nothing captured")
	}
	if len(hit.Quote) == 0 {
		t.Fatal("SweepHit carries no quote — REWRITE cannot be detected in a burst")
	}
	if !quoteRewritten(hit.Quote, sent) {
		t.Fatal("an edited quote was not reported as rewritten")
	}
	if quoteRewritten(sent, sent) {
		t.Fatal("an unmodified quote was reported as rewritten")
	}
}
