package main

import (
	"reflect"
	"testing"
)

// A mode word must turn into exactly the legacy flag that selects that mode,
// and a command line without one must pass through untouched.
func TestSplitMode(t *testing.T) {
	cases := []struct {
		in   []string
		mode string
		out  []string
	}{
		{[]string{"scan", "-targets", "t.txt", "-samples", "3"}, "scan",
			append(append([]string{}, scanDefaults...), "-targets", "t.txt", "-samples", "3")},
		{[]string{"ttl", "-targets", "t.txt"}, "ttl",
			append(append([]string{"-ttl-attribution"}, ttlDefaults...), "-targets", "t.txt")},
		{[]string{"list", "-family", "F3.4"}, "list", []string{"-list", "-family", "F3.4"}},
		{[]string{"pcap", "out", "-port", "179"}, "pcap", []string{"-pcap-dir", "out", "-port", "179"}},
		{[]string{"pcap", "-pcap-dir", "out"}, "pcap", []string{"-pcap-dir", "out"}},
		{[]string{"dry-run", "-probe", "F0.canonical_syn"}, "dry-run", []string{"-dry-run", "-probe", "F0.canonical_syn"}},
		{[]string{"help"}, "help", []string{}},
		{[]string{"classify", "-probe-list", "p.txt", "x.csv"}, "classify", []string{"-probe-list", "p.txt", "x.csv"}},
		{[]string{"blockrate", "byip"}, "blockrate", []string{"byip"}},
		// legacy spellings: unchanged
		{[]string{"-targets", "t.txt", "-samples", "5"}, "", []string{"-targets", "t.txt", "-samples", "5"}},
		{[]string{"-ttl-attribution", "-targets", "t.txt"}, "", []string{"-ttl-attribution", "-targets", "t.txt"}},
		{[]string{}, "", []string{}},
	}
	for _, c := range cases {
		mode, out := splitMode(c.in)
		if mode != c.mode || !reflect.DeepEqual(out, c.out) {
			t.Errorf("splitMode(%q) = %q %q, want %q %q", c.in, mode, out, c.mode, c.out)
		}
	}
}
