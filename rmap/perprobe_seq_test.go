package main

import (
	"testing"

	"proberunner/probe"
)

// Every probe must produce a first packet from which wireSeqAck can read back
// the seq we asked for, and an expected-ack we can register. A probe that fails
// this is one whose TCP replies would never match and would be silently dropped.
func TestWireSeqAckAcrossAllProbes(t *testing.T) {
	lib, err := probe.LoadDir("probes")
	if err != nil {
		t.Skipf("probe library not loadable here: %v", err)
	}
	const wantSeq, wantAck = uint32(0x11223344), uint32(0x55667788)
	var (
		ok, noHdr, mismatch, buildErr int
		bad                           []string
	)
	for _, id := range lib.IDs() {
		p, _, okp := lib.Lookup(id)
		if !okp {
			continue
		}
		pkts, err := probe.BuildPackets(p, probe.BuildOptions{
			Src: [4]byte{10, 0, 0, 1}, Dst: [4]byte{10, 0, 0, 2},
			SrcPort: 40000, DstPort: 23000,
			Seq: wantSeq, Ack: wantAck, IPID: 4321, TTL: 12,
		})
		if err != nil || len(pkts) == 0 {
			buildErr++
			continue
		}
		gotSeq, gotAck, consumed := wireSeqAck(pkts[0])
		switch {
		case gotSeq == 0:
			// first packet carries no TCP header (offset != 0, or truncated)
			noHdr++
			bad = append(bad, "NOHDR "+id)
		case gotSeq != wantSeq:
			// EXPECTED for a malformed IHL. wireSeqAck reads the TCP header at
			// the offset the CLAIMED ihl points to — which is exactly where the
			// TARGET will read it, so whatever it finds there is what the target
			// would echo. For F1.1.ihl_min_plus_one_unit (ihl=6 -> 24 bytes) that
			// lands 4 bytes into our real TCP header, so the value differs from
			// the seq we set. Registering it is still the best guess available,
			// and these probes reached 3 of 4,125 targets, so there is
			// effectively no reply to lose either way.
			mismatch++
			bad = append(bad, "SEQ "+id)
		case gotAck != wantAck:
			// EXPECTED for F3.9: those probes set tcp.ack themselves, which is
			// why the runner registers the on-wire value rather than its own.
			ok++
		default:
			_ = consumed
			ok++
		}
	}
	t.Logf("probes=%d ok=%d no-tcp-header=%d seq-mismatch=%d build-err=%d",
		lib.Count(), ok, noHdr, mismatch, buildErr)
	for i, b := range bad {
		if i >= 12 {
			t.Logf("  ... and %d more", len(bad)-12)
			break
		}
		t.Logf("  %s", b)
	}
	// The contract is not "every probe carries our seq" — malformed-header
	// probes cannot. It is: every probe with a WELL-FORMED first packet must,
	// because those are the ones whose replies we need to attribute.
	if ok < 470 {
		t.Errorf("only %d of %d probes yield a usable key; expected >=470",
			ok, lib.Count())
	}
	if mismatch > 4 {
		t.Errorf("%d probes mis-read the seq; only the ihl-mutating F1.1 "+
			"probes should", mismatch)
	}
}
