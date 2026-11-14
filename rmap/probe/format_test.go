package probe

import "testing"

func TestFmtCheckDNAT(t *testing.T) {
	cases := []struct {
		resp     string
		expected uint16
		want     string
	}{
		{"RST-ACK:23000", 23000, "RST-ACK"},                     // clean: port stripped
		{"RST-ACK:8501", 23000, "RST-ACK(DNAT)"},                // middlebox port translation
		{"SYN-ACK:23000", 23000, "SYN-ACK"},                     // open port, stripped
		{"TIMEOUT", 23000, "TIMEOUT"},                           // pass-through (overlap last-wins/drop)
		{"ICMP:11/1", 23000, "ICMP:11/1"},                       // pass-through
		{"ICMP:UNMATCHED", 23000, "ICMP:UNMATCHED"},             // pass-through
		{"ERROR:channel_closed", 23000, "ERROR:channel_closed"}, // pass-through
	}
	for _, c := range cases {
		if got := FmtCheckDNAT(c.resp, c.expected); got != c.want {
			t.Errorf("FmtCheckDNAT(%q, %d) = %q, want %q", c.resp, c.expected, got, c.want)
		}
	}
}
