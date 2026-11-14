package main

import "testing"

// ipHdr builds a minimal 20-byte IPv4 header for the rewrite comparison.
// A router quotes the offending datagram starting at its IP header, so this is
// exactly the shape both `quote` and each `sent` packet have.
func ipHdr(tos byte, totalLen int, id uint16, mf bool, fragOff int, ttl byte, dstLast byte) []byte {
	b := make([]byte, 20)
	b[0] = 0x45 // v4, IHL 5
	b[1] = tos
	b[2], b[3] = byte(totalLen>>8), byte(totalLen)
	b[4], b[5] = byte(id>>8), byte(id)
	flags := fragOff & 0x1FFF
	if mf {
		flags |= 0x2000
	}
	b[6], b[7] = byte(flags>>8), byte(flags)
	b[8] = ttl
	b[9] = 6                                   // TCP
	b[10], b[11] = 0xab, 0xcd                  // header checksum (masked)
	copy(b[12:16], []byte{169, 233, 63, 7})    // src
	copy(b[16:20], []byte{5, 50, 41, dstLast}) // dst
	return b
}

// TestQuoteRewrittenAll_FinalFirst is the regression guard for the false-REWRITE
// bug: F5.2.final_first puts the MF=0 (last) fragment on the wire FIRST, but a
// router may only quote the offset-0 fragment (RFC 1812 4.3.2.7). Comparing the
// quote against pkts[0] therefore compared two DIFFERENT fragments of our own
// datagram and fired on IP byte 6, producing a false REWRITE on 82% of the
// verdicts that claimed one.
func TestQuoteRewrittenAll_FinalFirst(t *testing.T) {
	off0 := ipHdr(0x00, 36, 0x4350, true, 0, 1, 176)  // the fragment a router can quote
	off3 := ipHdr(0x00, 36, 0x4350, false, 3, 1, 176) // pkts[0] for final_first
	off2 := ipHdr(0x00, 28, 0x4350, true, 2, 1, 176)

	sentOrder := [][]byte{off3, off0, off2} // wire order: final fragment first
	quote := append([]byte(nil), off0...)   // the router echoes the offset-0 fragment

	// The old single-reference comparison against pkts[0] is what misfired.
	if !quoteRewritten(quote, sentOrder[0]) {
		t.Fatal("precondition: quote vs pkts[0] should differ (that WAS the bug)")
	}
	// The fix must not call this a rewrite: the quote matches a packet we sent.
	if quoteRewrittenAll(quote, sentOrder) {
		t.Error("false REWRITE: quote matches the offset-0 fragment we sent")
	}
}

// TestQuoteRewrittenAll_Overlap covers F6.1.lequal_*: two fragments share offset
// 0 with different lengths, so the router may quote either one.
func TestQuoteRewrittenAll_Overlap(t *testing.T) {
	long := ipHdr(0x00, 44, 0x1111, true, 0, 3, 176)
	short := ipHdr(0x00, 28, 0x1111, true, 0, 3, 176)
	sent := [][]byte{long, short}

	for name, q := range map[string][]byte{"long": long, "short": short} {
		if quoteRewrittenAll(append([]byte(nil), q...), sent) {
			t.Errorf("false REWRITE: router quoted the %s overlap fragment we sent", name)
		}
	}
}

// TestQuoteRewrittenAll_GenuineEdit proves the fix does not suppress real
// rewrites — including one that changes the total length, which a lookup keyed
// on (offset,length) would have skipped entirely.
func TestQuoteRewrittenAll_GenuineEdit(t *testing.T) {
	off0 := ipHdr(0x00, 36, 0x4350, true, 0, 1, 176)
	off3 := ipHdr(0x00, 36, 0x4350, false, 3, 1, 176)
	sent := [][]byte{off3, off0}

	edited := ipHdr(0x00, 36, 0x4350, true, 0, 1, 199) // NAT rewrote the destination
	if !quoteRewrittenAll(edited, sent) {
		t.Error("missed a genuine rewrite: destination was edited on path")
	}

	lenEdited := ipHdr(0x00, 52, 0x4350, true, 0, 1, 176) // middlebox changed the length
	if !quoteRewrittenAll(lenEdited, sent) {
		t.Error("missed a genuine rewrite: total length was edited on path")
	}
}

// TestQuoteRewrittenAll_MaskedFields: TOS/DSCP, TTL and header checksum change
// legitimately in transit and must never count as a rewrite.
func TestQuoteRewrittenAll_MaskedFields(t *testing.T) {
	off0 := ipHdr(0x00, 36, 0x4350, true, 0, 1, 176)
	sent := [][]byte{off0}

	remarked := ipHdr(0xb8, 36, 0x4350, true, 0, 9, 176) // DSCP remark + TTL decrement
	remarked[10], remarked[11] = 0x12, 0x34              // recomputed checksum
	if quoteRewrittenAll(remarked, sent) {
		t.Error("false REWRITE: TOS/TTL/checksum are expected to change on path")
	}
}

// TestQuoteRewrittenAll_NoReference: with nothing to compare against we must not
// invent a rewrite.
func TestQuoteRewrittenAll_NoReference(t *testing.T) {
	q := ipHdr(0x00, 36, 0x4350, true, 0, 1, 176)
	if quoteRewrittenAll(q, nil) {
		t.Error("no sent packets: must not report a rewrite")
	}
	if quoteRewrittenAll(q, [][]byte{{0x45, 0x00}}) { // too short to compare
		t.Error("undersized reference: must not report a rewrite")
	}
}
