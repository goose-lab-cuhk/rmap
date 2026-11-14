package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// Target is one scan target loaded from the input file.
type Target struct {
	IP    [4]byte // parsed canonical IPv4
	Label string  // user-supplied vendor/label
	Raw   string  // original IP string for output fidelity
	Port  uint16  // destination port from an "ip:port" line; 0 = use -port
}

// ParseTargets reads one target per line from a file (or "-" for stdin).
// Each line is "<ip>" optionally followed by a label, separated by a comma,
// space, or tab — so all of these work:
//
//	8.8.8.8,cisco
//	8.8.8.8 cisco
//	8.8.8.8          (label defaults to empty)
//	8.8.8.8:179,cisco  (per-target destination port; lines without one use -port)
//
// The label is carried into the output CSV's second column (a free-form
// vendor/tag) and is what testbed/*.py groups by. Blank lines and lines
// starting with '#' are ignored; bad IPs and duplicates are skipped with a
// warning. Only IPv4 is accepted. Existing "ip,label" lists feed in unchanged.
func ParseTargets(path string) ([]Target, error) {
	var f *os.File
	var err error
	if path == "-" {
		f = os.Stdin
	} else {
		f, err = os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
	}

	var out []Target
	seen := make(map[string]bool)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		line = strings.ReplaceAll(line, `"`, "") // tolerate CSV-quoted lines: "IP,Label"
		// Split on the first comma, space, or tab; the IP is everything
		// before it, the (optional) label everything after. A bare IP with
		// no delimiter is accepted with an empty label.
		ipStr, label := line, ""
		if i := strings.IndexAny(line, ", \t"); i >= 0 {
			ipStr = strings.TrimSpace(line[:i])
			label = strings.TrimSpace(line[i+1:])
			// The label is everything after the FIRST delimiter, so a vendor
			// like "Juniper Networks, Inc." keeps its comma — and the engine
			// writes the label into the results CSV unquoted, which would push
			// that row to 157 columns where the header promised 156, shifting
			// every response one place right. Quoting instead would break the
			// awk-based analysis, so the comma is retired here, once, before it
			// reaches either the CSV or the probe DB.
			label = strings.ReplaceAll(label, ",", ";")
		}
		// Optional per-target destination port: "ip:port". Without one the
		// target uses the run-wide -port, so existing lists are unchanged.
		var port uint16
		if j := strings.LastIndexByte(ipStr, ':'); j >= 0 {
			pv, perr := strconv.Atoi(ipStr[j+1:])
			if perr != nil || pv < 1 || pv > 65535 {
				fmt.Fprintf(os.Stderr, "skip (bad port): %s\n", ipStr)
				continue
			}
			port = uint16(pv)
			ipStr = ipStr[:j]
		}
		ip := net.ParseIP(ipStr).To4()
		if ip == nil {
			fmt.Fprintf(os.Stderr, "skip (bad ip): %s\n", ipStr)
			continue
		}
		canonical := ip.String()
		if seen[canonical] {
			fmt.Fprintf(os.Stderr, "skip (duplicate): %s\n", ipStr)
			continue
		}
		seen[canonical] = true
		var a [4]byte
		copy(a[:], ip)
		out = append(out, Target{IP: a, Label: label, Raw: ipStr, Port: port})
	}
	return out, sc.Err()
}
