package main

import (
	"encoding/binary"
	"strings"
	"testing"

	"proberunner/probe"
)

// The bug pattern in this file has repeated three times: a send registers a key
// and some path returns without releasing it. Each leak is silent — the run
// still produces rows — and shows up only as a slowly growing map and, once it
// is large enough, as replies matching the wrong send. So the invariant is
// asserted directly: after a target is done, the registry is empty.

var dst = [4]byte{192, 0, 2, 1}

func regEmpty(t *testing.T, when string) {
	t.Helper()
	live, def, hits := probe.TCPRegSizes()
	if live+def+hits != 0 {
		t.Fatalf("%s: registry not empty — live=%d deferred=%d hits=%d", when, live, def, hits)
	}
}

// Both halves of a pair must be released. Passing ack=0 (which the first cut of
// the burst straggler pass did) frees the expect key and leaks the ack key —
// which is the one that catches an ACK-clear RST, 4.65% of all replies.
func TestUnregisterFreesBothHalves(t *testing.T) {
	regEmpty(t, "start")
	probe.RegisterTCPFrag(dst, 300, 301)
	probe.UnregisterTCPFrag(dst, 300, 0) // the leaky call
	if _, def, _ := probe.TCPRegSizes(); def != 1 {
		t.Fatalf("deferred=%d after ack=0 release, want 1 (this documents the leak)", def)
	}
	probe.UnregisterTCPFrag(dst, 300, 301)
	regEmpty(t, "after full release")
}

// A deferred key must never be delivered to a live probe: dispatch routes on
// {dst, port} alone, so a fragment key that outlived its probe would hand the
// reply to whichever probe is reading next. That was the original defect.
func TestDeferredKeyIsCapturedNotDelivered(t *testing.T) {
	regEmpty(t, "start")
	probe.EnableTCPDemux(true)
	defer probe.EnableTCPDemux(false)

	probe.RegisterTCPFrag(dst, 400, 401)
	ok, inferred := probe.TCPReplyIsOurs(dst, 40000, 0, 400, true, "SYN-ACK:80")
	if ok {
		t.Fatal("a deferred key was delivered to a live probe")
	}
	if inferred {
		t.Fatal("a deferred match must be exact, not inferred")
	}
	// The REAL label, not a placeholder: a SYN-ACK means the port is OPEN and is
	// a different fingerprint from a RST-ACK. Storing "TCP" and hardcoding
	// "RST-ACK" downstream erased that distinction for every deferred reply.
	resp, hit := probe.TakeTCPFragHit(dst, 400)
	if !hit || resp != "SYN-ACK:80" {
		t.Fatalf("TakeTCPFragHit = (%q, %v), want (\"SYN-ACK:80\", true)", resp, hit)
	}
	if _, hit = probe.TakeTCPFragHit(dst, 400); hit {
		t.Fatal("a hit must be taken once")
	}
	probe.UnregisterTCPFrag(dst, 400, 401)
	regEmpty(t, "end")
}

// F5.4.len_5 cuts the TCP header after 5 bytes and sends the remainder ALSO at
// offset 0, so which seq the target reassembles is its overlap policy — the
// thing the probe measures. Registering one candidate would miss the other
// outcome, i.e. lose exactly the case the probe exists to find.
func TestWireCandidatesCoversBothOverlapOutcomes(t *testing.T) {
	mk := func(seq uint32, flags byte) []byte {
		p := make([]byte, 40) // 20 IP + 20 TCP, no payload
		p[0] = 0x45           // IHL 5 -> TCP starts at 20
		p[2], p[3] = 0, 40    // total length, or dataOfs looks like payload
		p[9] = 6              // proto TCP
		binary.BigEndian.PutUint32(p[24:28], seq)
		p[32] = 5 << 4 // data offset 5
		p[33] = flags
		return p
	}
	const syn = 0x02
	cands := wireCandidates([][]byte{mk(1000, syn), mk(2000, syn)})
	if len(cands) != 2 {
		t.Fatalf("got %d candidates, want 2 (one per possible reassembly)", len(cands))
	}
	got := map[uint32]bool{cands[0][0]: true, cands[1][0]: true}
	if !got[1001] || !got[2001] { // SYN consumes 1
		t.Fatalf("candidates %v, want the +1 of each fragment's seq", cands)
	}
	// Identical fragments (the F6.1 overlap probes, byte-identical first 8) must
	// collapse to one — otherwise every ordinary send registers duplicates.
	if c := wireCandidates([][]byte{mk(1000, syn), mk(1000, syn)}); len(c) != 1 {
		t.Fatalf("identical fragments gave %d candidates, want 1", len(c))
	}
}

// An ACK-CLEAR RST answering a fragment send must be CAPTURED, not dropped.
// The deferred check used to live only in the ack-set branch, so these matched
// neither sentAck nor a live send (liveSends is 0 during a non-blocking probe)
// and were discarded — 4.65% of all RSTs, lost to the resolver.
func TestAckClearReplyToFragmentIsCaptured(t *testing.T) {
	regEmpty(t, "start")
	probe.EnableTCPDemux(true)
	defer probe.EnableTCPDemux(false)

	const expect, ourAck = uint32(500), uint32(501)
	probe.RegisterTCPFrag(dst, expect, ourAck)

	// RFC 793: a RST answering an ACK-set segment takes its seq from that ack.
	ok, _ := probe.TCPReplyIsOurs(dst, 40000, ourAck, 0, false, "RST:80")
	if ok {
		t.Fatal("delivered to a live probe; nothing was waiting for it")
	}
	// Filed under the CANONICAL key, which is what the resolver looks up — the
	// resolver knows the send by `expect` and has never seen `ourAck`.
	resp, hit := probe.TakeTCPFragHit(dst, expect)
	if !hit || resp != "RST:80" {
		t.Fatalf("TakeTCPFragHit(expect) = (%q, %v), want (\"RST:80\", true)", resp, hit)
	}
	probe.UnregisterTCPFrag(dst, expect, ourAck)
	regEmpty(t, "end")
}

// Every candidate registered by a send must be released by it. F5.4.len_5
// registers two; releasing only the first left the other in the registry for
// the life of the run.
func TestAllCandidatesAreReleased(t *testing.T) {
	regEmpty(t, "start")
	cands := [][2]uint32{{600, 601}, {700, 701}}
	for _, c := range cands {
		probe.RegisterTCPFrag(dst, c[0], c[1])
	}
	if _, def, _ := probe.TCPRegSizes(); def != 4 {
		t.Fatalf("deferred=%d, want 4", def)
	}
	probe.UnregisterTCPFrag(dst, cands[0][0], cands[0][1]) // the old release
	if _, def, _ := probe.TCPRegSizes(); def != 2 {
		t.Fatalf("deferred=%d after releasing one pair, want 2 — the leak", def)
	}
	for _, c := range cands {
		probe.UnregisterTCPFrag(dst, c[0], c[1])
	}
	regEmpty(t, "end")
}

// uniqueSeq must make seq+consumed unique, not just seq. The demux registers
// the EXPECTED ACK; two seqs one apart with different flags land on the same
// key and a reply is credited to whichever the map finds.
func TestUniqueSeqKeepsExpectedAcksApart(t *testing.T) {
	r := &ttlRunner{}
	seen := make(map[uint32]bool)
	// The real consumed values, from wireSeqAck across all 509 probes.
	for i := 0; i < 5000; i++ {
		v := r.uniqueSeq()
		for _, c := range []uint32{0, 1, 2, 9, 17, 21} {
			if seen[v+c] {
				t.Fatalf("seq %d + consumed %d collides with an earlier key", v, c)
			}
		}
		for _, c := range []uint32{0, 1, 2, 9, 17, 21} {
			seen[v+c] = true
		}
	}
}

// The verdict CSV is split on "," by every analysis script in this tree, and
// `detail` is prose. "no target reply, no rewrite, no differential drop" — the
// fall-through of attribute() — put 10 fields on an 8-field row: 148 of 202,474
// rows in the round-2 output.
func TestCSVFieldNeutralisesSeparators(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"no target reply, no rewrite, no differential drop",
			"no target reply; no rewrite; no differential drop"},
		{"silent-at-ttl=7", "silent-at-ttl=7"}, // untouched when already safe
		{"a\nb", "a b"},
	} {
		if got := csvField(c.in); got != c.want {
			t.Errorf("csvField(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// The hops header is generated from ttlSamples; a mismatch writes columns the
// header does not name, which is silent corruption rather than an error.
func TestHopsHeaderMatchesSampleCount(t *testing.T) {
	if n := strings.Count(ttlHopsHeader, "hop_ip"); n != ttlSamples {
		t.Fatalf("header names %d samples, ttlSamples = %d", n, ttlSamples)
	}
}

// The reachability phase makes the PORT the sole key: exact by construction, and
// deliberately NOT seq-checked, because the only thing a seq check can do on an
// exclusively-held port is reject a reply the port already proves is ours.
func TestExclusivePortBypassesSeqCheck(t *testing.T) {
	regEmpty(t, "start")
	probe.EnableTCPDemux(true)
	defer probe.EnableTCPDemux(false)

	const p = uint16(41234)
	// An ack matching NOTHING — the FIN off-by-one case, 56% of targets.
	ok, inferred := probe.TCPReplyIsOurs(dst, p, 0, 999999, true, "RST-ACK:80")
	if ok {
		t.Fatal("un-owned port accepted a reply naming no send")
	}

	probe.RegisterExclusivePort(dst, p)
	ok, inferred = probe.TCPReplyIsOurs(dst, p, 0, 999999, true, "RST-ACK:80")
	if !ok {
		t.Fatal("exclusive port rejected a reply the port proves is ours")
	}
	if inferred {
		t.Fatal("an exclusive-port match is PROVEN, not inferred")
	}
	probe.UnregisterExclusivePort(dst, p)
	if probe.ExclusivePortCount() != 0 {
		t.Fatalf("exclusive ports leaked: %d still held", probe.ExclusivePortCount())
	}
	regEmpty(t, "end")
}

// The non-first-fragment-only probe sweeps like everything else, so its hops have
// real samples — and a reply that arrives 60-90 s later must still reach hops.csv.
// The path is: sweep records the sample as silent -> the grace re-reads it by
// IP-ID -> resolveBlind promotes it -> drainReadyFrags writes the MUTATED hops.
// If any link is broken the row says TIMEOUT for a hop that answered.
func TestResolveBlindRecoversLateReplyIntoHops(t *testing.T) {
	probe.EnableSweepCaptureForTest()
	tgt := [4]byte{192, 0, 2, 55}
	tgtStr := "192.0.2.55"
	r := &ttlRunner{}

	// A swept hop trace: ttl 1 answered by a router, ttl 2 and 3 silent.
	mk := func(ttl int, ipid uint16, silent bool, resp string) hopResult {
		h := hopResult{ttl: ttl, ipid: ipid, silent: silent, resp: resp}
		h.samples = []hopSample{{ipid: ipid, expect: uint32(ipid) + 7,
			resp: resp, silent: silent}}
		return h
	}
	pf := &pendingFrag{
		t: Target{IP: tgt, Raw: tgtStr}, probeID: "F1.4.nonzero_fragoff_solo",
		blindSweep: true, ttlFull: 3, N: 3,
		hops: []hopResult{
			mk(1, 1001, false, "ICMP:11/0[10.0.0.1]"),
			mk(2, 1002, true, "TIMEOUT"),
			mk(3, 1003, true, "TIMEOUT"),
		},
	}
	// The target's reassembly timeout lands for ttl 3, long after the sweep.
	probe.RecordSweepICMPForTest(tgt, 1003, tgt, 11, 1, nil)

	verdict, hop, hopIP, _, hops := r.resolveFrag(pf)
	if verdict != "TARGET" {
		t.Fatalf("verdict = %q, want TARGET (a target-sourced 11/1 localises it)", verdict)
	}
	if hop != 3 || hopIP != tgtStr {
		t.Fatalf("localised at ttl=%d ip=%s, want 3 / %s", hop, hopIP, tgtStr)
	}
	// The decisive part: the HOPS handed to writeHops must show it, not TIMEOUT.
	last := hops[2]
	if last.silent || last.resp == "TIMEOUT" {
		t.Fatalf("hops[ttl=3] still silent (%q) — the late reply never reached hops.csv", last.resp)
	}
	if !last.samples[0].targeted || last.samples[0].resp == "TIMEOUT" {
		t.Fatalf("sample not promoted: %+v", last.samples[0])
	}
	// ttl 2 had no reply and must stay silent — recovery must not invent one.
	if !hops[1].silent {
		t.Fatal("ttl 2 was promoted without a reply")
	}
	t.Logf("ttl3 -> resp=%q class=%s", last.resp, sampleClass(last.samples[0]))
}

// releaseDemoted must hold back the keys a still-pending fragment needs and hand
// them to it. Since fragment probes sweep via oneSend, their TCP keys are DEMOTED
// here rather than tracked separately — so releasing them all at end of target
// leaves a late RST during the 120 s grace with no key to be captured under.
func TestReleaseDemotedHoldsPendingKeys(t *testing.T) {
	regEmpty(t, "start")
	r := &ttlRunner{}
	gone := [2]uint32{100, 101} // a resolved probe's key
	kept := [2]uint32{200, 201} // a pending fragment still needs this one
	for _, k := range [][2]uint32{gone, kept} {
		probe.RegisterTCPFrag(dst, k[0], k[1])
		r.demoted = append(r.demoted, k)
	}
	held := r.releaseDemoted(dst, map[uint32]bool{kept[0]: true})
	if len(held) != 1 || held[0] != kept {
		t.Fatalf("held = %v, want [%v]", held, kept)
	}
	if _, def, _ := probe.TCPRegSizes(); def != 2 {
		t.Fatalf("deferred=%d, want 2 (the held pair only)", def)
	}
	if r.demoted != nil {
		t.Fatal("demoted not cleared; a second call would double-release")
	}
	for _, k := range held { // the owner frees them on resolve
		probe.UnregisterTCPFrag(dst, k[0], k[1])
	}
	regEmpty(t, "end")

	// nil hold = release everything, the in-sweep case
	probe.RegisterTCPFrag(dst, 300, 301)
	r.demoted = [][2]uint32{{300, 301}}
	if h := r.releaseDemoted(dst, nil); len(h) != 0 {
		t.Fatalf("nil hold kept %d pair(s), want 0", len(h))
	}
	regEmpty(t, "after nil hold")
}
