package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The TCP-wins rule and the control-probe test, as in the paper's scripts.
func TestCellRules(t *testing.T) {
	for _, c := range []struct {
		cell string
		code byte
	}{
		{"RST-ACK|TIMEOUT|TIMEOUT|TIMEOUT|TIMEOUT", 0},
		{"TIMEOUT|ICMP:3/3[192.0.2.1]|TIMEOUT", 2},
		{"TIMEOUT|ICMP:11/1|RST-ACK", 0}, // any TCP reply wins
		{"TIMEOUT|TIMEOUT|TIMEOUT|TIMEOUT|TIMEOUT", 1},
	} {
		if got := cellCode(c.cell); got != c.code {
			t.Errorf("cellCode(%q) = %d, want %d", c.cell, got, c.code)
		}
	}
	for _, c := range []struct {
		cell string
		ok   bool
	}{
		{"RST-ACK|TIMEOUT", true},
		{"TIMEOUT|SYN-ACK", true},
		{"SYN-ACK-ECE", true},
		{"RST|RST|ACK|SYN", false},       // bare RST/ACK/SYN do not count
		{"RST-ACK(DNAT)|TIMEOUT", false}, // a reply from another port does not count
		{"ICMP:3/13[192.0.2.9]|TIMEOUT", false},
		{"TIMEOUT|TIMEOUT", false},
	} {
		if got := controlAnswered(c.cell); got != c.ok {
			t.Errorf("controlAnswered(%q) = %v, want %v", c.cell, got, c.ok)
		}
	}
}

// Python's round() and repr() of floats, which the block-rate CSV must match.
func TestPythonFloats(t *testing.T) {
	for _, c := range []struct {
		x    float64
		k    int
		want string
	}{
		{1.0 / 3, 4, "0.3333"}, {0, 4, "0.0"}, {1, 4, "1.0"}, {2.675, 2, "2.67"}, {0.125, 2, "0.12"},
		{0.12345, 4, "0.1235"}, {7.0 / 3, 2, "2.33"}, {5, 2, "5.0"}, {0.07045, 4, "0.0704"},
	} {
		if got := pyRepr(pyRound(c.x, c.k)); got != c.want {
			t.Errorf("repr(round(%v, %d)) = %s, want %s", c.x, c.k, got, c.want)
		}
	}
	if got := pyRepr(1e-05); got != "1e-05" {
		t.Errorf("repr(1e-05) = %s", got)
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// One target, control probe reaching it at TTL 8 through middle hops 5-7:
// A stops after hop 6 (blocked), B reaches the target (not blocked), C draws
// nothing (blocked), D stays on the control probe's path to hop 7 but the
// target never answers (no_target, not blocked).
func TestBlockRateRule(t *testing.T) {
	dir := t.TempDir()
	hdr := "ip,label,probe,ttl,hop_ip1,response1,class1,ipid1,hop_ip2,response2,class2,ipid2,hop_ip3,response3,class3,ipid3\n"
	row := func(probe string, ttl int, ip, cls string) string {
		resp := "TIMEOUT"
		if ip != "" {
			resp = "ICMP:11/0"
		}
		if cls == "target" {
			resp = "RST-ACK"
		}
		s := []string{"198.51.100.7", "", probe, strconv.Itoa(ttl), ip, resp, cls, "1", "", "TIMEOUT", "", "2", "", "TIMEOUT", "", "3"}
		return strings.Join(s, ",") + "\n"
	}
	var b strings.Builder
	b.WriteString(hdr)
	for ttl := 5; ttl <= 7; ttl++ {
		b.WriteString(row(baselineProbe, ttl, "203.0.113."+strconv.Itoa(ttl), "middle"))
	}
	b.WriteString(row(baselineProbe, 8, "198.51.100.7", "target"))
	b.WriteString(row("A", 5, "203.0.113.5", "middle"))
	b.WriteString(row("A", 6, "203.0.113.6", "middle"))
	b.WriteString(row("A", 7, "", ""))
	b.WriteString(row("B", 8, "198.51.100.7", "target"))
	b.WriteString(row("C", 5, "", ""))
	for ttl := 5; ttl <= 7; ttl++ {
		b.WriteString(row("D", ttl, "203.0.113."+strconv.Itoa(ttl), "middle"))
	}
	b.WriteString(row("D", 8, "", ""))
	hops := filepath.Join(dir, "hops.csv")
	writeFile(t, hops, b.String())
	o, err := newBrOptions(5, 2, false, false, false, false, "", "")
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "br.csv")
	if err := blockRateFile(hops, o, out); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(out)
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\r\n")[1:] {
		f := strings.Split(l, ",")
		got[f[0]] = f[3] + "/" + f[2] + " dead=" + f[5] + " cut_short=" + f[6] + " no_target=" + f[10]
	}
	want := map[string]string{
		"A": "1/1 dead=0 cut_short=1 no_target=0",
		"B": "0/1 dead=0 cut_short=0 no_target=0",
		"C": "1/1 dead=1 cut_short=0 no_target=0",
		"D": "0/1 dead=0 cut_short=0 no_target=1",
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("probe %s: %s, want %s", p, got[p], w)
		}
	}
}

// Statuses, fingerprint order and vendor lookup on a small scan CSV.
func TestClassify(t *testing.T) {
	dir := t.TempDir()
	scan := filepath.Join(dir, "run.final.csv")
	writeFile(t, scan, "ip,label,F0.canonical_syn,P2,P1\n"+
		"192.0.2.1,x,RST-ACK|RST-ACK,TIMEOUT|TIMEOUT,RST-ACK|TIMEOUT\n"+ // P1 reply, P2 silent -> fp "01"
		"192.0.2.2,,RST|RST,RST-ACK,RST-ACK\n"+ // control: bare RST only
		"192.0.2.3,,SYN-ACK,ICMP:3/3,RST-ACK\n"+
		"192.0.2.4,,RST-ACK,TIMEOUT,TIMEOUT\n"+
		"192.0.2.5,,RST-ACK,RST-ACK,RST-ACK\n") // fp "00", no signature
	list := filepath.Join(dir, "probes.txt")
	writeFile(t, list, "# order = bit order\nF0.canonical_syn\nP1\nP2\n")
	sig := filepath.Join(dir, "sig.tsv")
	writeFile(t, sig, "fingerprint\tvendor\tsupport\n01\tcisco\t20\n")
	out := filepath.Join(dir, "fp.tsv")
	if err := classifyToFile(list, sig, out, []string{scan}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(out)
	want := "ip\tlabel\tstatus\tfingerprint\tvendor\n" +
		"192.0.2.1\tx\tfingerprintable\t01\tcisco\n" +
		"192.0.2.2\t\tF0 not answered\t\t\n" +
		"192.0.2.3\t\tICMP on the 2\t\t\n" +
		"192.0.2.4\t\tall silent\t\t\n" +
		"192.0.2.5\t\tfingerprintable\t00\tunknown\n"
	if string(raw) != want {
		t.Errorf("classify output:\n%s\nwant:\n%s", raw, want)
	}
}
