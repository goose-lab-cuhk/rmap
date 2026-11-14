package probe

// Response-string normalisation, ported from `nmap++ v3/probe/db.go`.
//
// v3 records a *class* label, not the raw "<flags>:<port>" the listener
// produces. FmtCheckDNAT strips the remote port (it is just the port we
// sent to) to a bare class ("RST-ACK"), and appends "(DNAT)" when the
// reply came from a different port — the middlebox/NAT-translation flag.
// Non-attributed results (TIMEOUT, ERROR*, ICMP:*) pass through unchanged.
//
// Overlap probes (F6) signal which fragment won reassembly via the TCP
// checksum (RST-ACK = first-wins, TIMEOUT = last-wins/drop), not via the
// port, so every probe — overlap or not — is formatted the same way.

import (
	"strconv"
	"strings"
)

// FmtCheckDNAT strips the remote-port suffix to a bare class label and
// appends "(DNAT)" when the response arrived from a port different from
// the one we sent to — the middlebox/NAT-interference flag.
//
//	"RST-ACK:23000", expected 23000 → "RST-ACK"
//	"RST-ACK:8501",  expected 23000 → "RST-ACK(DNAT)"
func FmtCheckDNAT(resp string, expectedDstPort uint16) string {
	if passthrough(resp) {
		return resp
	}
	idx := strings.LastIndex(resp, ":")
	if idx <= 0 {
		return resp
	}
	label := resp[:idx]
	actual, err := strconv.ParseUint(resp[idx+1:], 10, 16)
	if err != nil {
		return label
	}
	if uint16(actual) != expectedDstPort {
		return label + "(DNAT)"
	}
	return label
}

// passthrough reports whether a response is a non-attributed terminal
// value that carries no remote port to normalise.
func passthrough(resp string) bool {
	return resp == "TIMEOUT" ||
		strings.HasPrefix(resp, "ERROR") ||
		strings.HasPrefix(resp, "ICMP:")
}
