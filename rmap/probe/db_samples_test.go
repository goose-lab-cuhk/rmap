package probe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFinalCSVJoinsSamples pins the -samples > 1 contract: every send of a probe
// becomes one DB row, and GenerateFinalCSV must join them IN SEND ORDER into one
// cell rather than letting the last row win. Getting this wrong is silent — the
// CSV still parses, it just reports one sample and discards the rest.
func TestFinalCSVJoinsSamples(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenProbeDB(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()

	ip := [4]byte{192, 0, 2, 7}
	// Three samples of one probe, distinct (src_port, ipid) as the engine
	// allocates them; one probe with a single sample alongside, to prove the
	// N == 1 path still yields a bare value.
	db.RecordProbe(ip, "Cisco", "F0.canonical_syn", 40001, 111, "RST-ACK")
	db.RecordProbe(ip, "Cisco", "F0.canonical_syn", 40002, 222, "TIMEOUT")
	db.RecordProbe(ip, "Cisco", "F0.canonical_syn", 40003, 333, "RST-ACK")
	db.RecordProbe(ip, "Cisco", "F1.4.df_plus_mf", 40004, 444, "TIMEOUT")

	// A late ICMP for the SECOND sample only. It must land on that sample and
	// leave its neighbours untouched — the (src_port, ipid) key is what makes
	// per-sample attribution work without a sample column in the schema.
	db.UpdateLateICMP(ip, 40002, 222, 11, 1, [4]byte{198, 51, 100, 9})
	db.FlushNow()

	out := filepath.Join(dir, "final.csv")
	if err := db.GenerateFinalCSV(out, []string{"F0.canonical_syn", "F1.4.df_plus_mf"}); err != nil {
		t.Fatalf("generate: %v", err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("want header + 1 row, got %d lines: %q", len(lines), lines)
	}
	fields := strings.Split(lines[1], ",")
	if len(fields) != 4 {
		t.Fatalf("want ip,label + 2 probe columns, got %d: %q", len(fields), fields)
	}

	const wantMulti = "RST-ACK|ICMP:11/1[198.51.100.9]|RST-ACK"
	if fields[2] != wantMulti {
		t.Errorf("3-sample cell:\n got %q\nwant %q", fields[2], wantMulti)
	}
	// Single-sample probes must stay bare: no trailing separator, no wrapping.
	if fields[3] != "TIMEOUT" {
		t.Errorf("1-sample cell: got %q, want %q", fields[3], "TIMEOUT")
	}
}

// TestFinalCSVSingleSampleUnchanged is the regression guard for every existing
// run and every downstream script: with one send per probe the output must be
// exactly what it was before sampling existed.
func TestFinalCSVSingleSampleUnchanged(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenProbeDB(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()

	ip := [4]byte{203, 0, 113, 5}
	db.RecordProbe(ip, "H3C", "A", 40001, 11, "RST-ACK")
	db.RecordProbe(ip, "H3C", "B", 40002, 22, "TIMEOUT")
	db.FlushNow()

	out := filepath.Join(dir, "final.csv")
	if err := db.GenerateFinalCSV(out, []string{"A", "B"}); err != nil {
		t.Fatalf("generate: %v", err)
	}
	b, _ := os.ReadFile(out)
	got := strings.TrimSpace(string(b))
	want := "ip,label,A,B\n203.0.113.5,H3C,RST-ACK,TIMEOUT"
	if got != want {
		t.Errorf("output drifted:\n got %q\nwant %q", got, want)
	}
}
