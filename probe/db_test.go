package probe

import (
	"path/filepath"
	"testing"
)

// TestLateICMPMatchesByIPID is a regression test for the late-ICMP merge in
// flushBatch. The rotating port allocator reuses source ports, so two
// TIMEOUT probes to the same target can share a src_port; a late ICMP must
// upgrade the row identified by (dst, src_port, ipid), not merely
// (dst, src_port) — otherwise ORDER BY id LIMIT 1 upgrades the older row,
// which the ICMP does not belong to.
func TestLateICMPMatchesByIPID(t *testing.T) {
	pdb, err := OpenProbeDB(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("OpenProbeDB: %v", err)
	}
	defer pdb.Close()

	dst := [4]byte{10, 0, 0, 5}
	const port = uint16(40001)
	const ipidA = uint16(0x1111) // older probe, same port
	const ipidB = uint16(0x2222) // newer probe, same port

	lateOf := func(ipid uint16) string {
		var s string
		if err := pdb.db.QueryRow(
			`SELECT late_icmp FROM probe_results WHERE ipid=?`, int(ipid)).Scan(&s); err != nil {
			t.Fatalf("query ipid=%#x: %v", ipid, err)
		}
		return s
	}

	// Two TIMEOUT probes to the same target on a reused src_port.
	pdb.RecordProbe(dst, "lbl", "probeA", port, ipidA, "TIMEOUT")
	pdb.RecordProbe(dst, "lbl", "probeB", port, ipidB, "TIMEOUT")
	pdb.FlushNow()

	// A late ICMP that belongs to probeB (its ipid).
	pdb.UpdateLateICMP(dst, port, ipidB, 11, 1, [4]byte{192, 0, 2, 1})
	pdb.FlushNow()

	if g := lateOf(ipidB); g != "ICMP:11/1" {
		t.Errorf("probeB (ipid=%#x) should get the late ICMP, got %q", ipidB, g)
	}
	if g := lateOf(ipidA); g != "" {
		t.Errorf("probeA (ipid=%#x) must NOT get probeB's late ICMP, got %q", ipidA, g)
	}

	// Fallback path: a non-first-fragment late ICMP whose ipid registry
	// entry expired arrives with src_port=0; it must still match by ipid.
	const ipidC = uint16(0x3333)
	pdb.RecordProbe(dst, "lbl", "probeC", uint16(40002), ipidC, "TIMEOUT")
	pdb.FlushNow()
	pdb.UpdateLateICMP(dst, 0, ipidC, 3, 1, [4]byte{192, 0, 2, 2})
	pdb.FlushNow()
	if g := lateOf(ipidC); g != "ICMP:3/1" {
		t.Errorf("probeC (ipid=%#x) should match via the ipid fallback, got %q", ipidC, g)
	}
}
