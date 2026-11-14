package main

// rmap classify: one line per measured IP — the TCP-wins cell of every
// fingerprint probe, the exclusions, the fingerprint and, given a signature
// table, the vendor. Offline; reads `rmap scan` CSVs (-final-csv).
//
// The rules, their order and the status texts are those of the paper:
//
//	cell      TCP-wins over a probe's samples: any TCP reply → 0, else any
//	          ICMP → 2, else silent → 1
//	excluded  "F0 not answered": no RST-ACK or SYN-ACK (ECE/CWR allowed) from
//	          the probed port among the control probe's samples; a bare RST,
//	          ACK or SYN, an ICMP or a (DNAT) reply does not count
//	          "ICMP on the N": an ICMP cell on any fingerprint probe
//	          "all silent": every fingerprint probe silent
//	fingerprint the cells of the fingerprint probes in -probe-list order,
//	          written as digits (0 = TCP reply, 1 = silent)
//	vendor    the signature table's vendor for that exact fingerprint, or
//	          "unknown" when no signature has it

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

const baselineProbe = "F0.canonical_syn"

// cellCode is the TCP-wins value of one cell (samples joined by '|').
// A sample is a TCP reply when it is neither TIMEOUT nor ICMP.
func cellCode(cell string) byte {
	icmp := false
	for _, s := range strings.Split(cell, "|") {
		if s != "TIMEOUT" && !strings.HasPrefix(s, "ICMP") {
			return 0
		}
		if strings.HasPrefix(s, "ICMP") {
			icmp = true
		}
	}
	if icmp {
		return 2
	}
	return 1
}

// controlAnswered: some sample of the control probe's cell is a TCP reply from
// the probed port other than a bare RST, ACK or SYN.
func controlAnswered(cell string) bool {
	for _, s := range strings.Split(cell, "|") {
		if s == "TIMEOUT" || strings.HasPrefix(s, "ICMP") || strings.Contains(s, "(DNAT)") {
			continue
		}
		f := s
		if i := strings.Index(f, "["); i >= 0 {
			f = f[:i]
		}
		if i := strings.Index(f, "("); i >= 0 {
			f = f[:i]
		}
		f = strings.ToUpper(strings.TrimSpace(f))
		if f != "RST" && f != "ACK" && f != "SYN" {
			return true
		}
	}
	return false
}

// readIDList reads probe IDs, one per line; '#' lines and blank lines are skipped.
// path may also name a built-in probe set (embedded.go).
func readIDList(path string) ([]string, error) {
	var r io.Reader
	if name, ok := builtinSets[path]; ok {
		b, err := embeddedSets.ReadFile(name)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	var ids []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if ln := strings.TrimSpace(sc.Text()); ln != "" && !strings.HasPrefix(ln, "#") {
			ids = append(ids, ln)
		}
	}
	return ids, sc.Err()
}

// readSignatures reads a TSV with a header that has "fingerprint" and "vendor" columns.
func readSignatures(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	if !sc.Scan() {
		return nil, fmt.Errorf("%s: empty", path)
	}
	fi, vi := -1, -1
	for i, h := range strings.Split(strings.TrimRight(sc.Text(), "\r"), "\t") {
		switch h {
		case "fingerprint":
			fi = i
		case "vendor":
			vi = i
		}
	}
	if fi < 0 || vi < 0 {
		return nil, fmt.Errorf("%s: needs tab-separated columns \"fingerprint\" and \"vendor\"", path)
	}
	sig := map[string]string{}
	for sc.Scan() {
		p := strings.Split(strings.TrimRight(sc.Text(), "\r"), "\t")
		if len(p) > fi && len(p) > vi && p[fi] != "" {
			sig[p[fi]] = p[vi]
		}
	}
	return sig, sc.Err()
}

func runClassify(args []string) int {
	fs := flag.NewFlagSet("classify", flag.ContinueOnError)
	probeList := fs.String("probe-list", "", "the fingerprint probes in bit order: a built-in set (port33533, top20ports) "+
		"or a file of probe IDs, one per line; a "+baselineProbe+" line is skipped (the control probe is always "+baselineProbe+")")
	sigPath := fs.String("signatures", "", "signature table: TSV with columns fingerprint and vendor (optional)")
	outPath := fs.String("o", "-", "output TSV (- = stdout)")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: rmap classify -probe-list SET|FILE [-signatures FILE] [-o OUT.tsv] SCAN.final.csv [MORE.csv ...]\n\n"+
			"Writes ip, label, status, fingerprint, vendor for every row of the scan CSVs.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *probeList == "" || fs.NArg() == 0 {
		fs.Usage()
		return 2
	}
	if err := classifyToFile(*probeList, *sigPath, *outPath, fs.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

// classifyToFile classifies every row of the scan CSVs in inputs and writes
// ip, label, status, fingerprint, vendor to outPath ("-" = stdout). The
// fingerprint probes are those of probeListPath in file order (the control
// probe line is skipped); sigPath ("" = none) adds the vendor.
func classifyToFile(probeListPath, sigPath, outPath string, inputs []string) error {
	ids, err := readIDList(probeListPath)
	if err != nil {
		return err
	}
	var probes []string
	for _, id := range ids {
		if id != baselineProbe {
			probes = append(probes, id)
		}
	}
	if len(probes) == 0 {
		return fmt.Errorf("%s names no fingerprint probe", probeListPath)
	}
	var sig map[string]string
	if sigPath != "" {
		if sig, err = readSignatures(sigPath); err != nil {
			return err
		}
		for fp := range sig {
			if len(fp) != len(probes) {
				return fmt.Errorf("signature %q has %d bits, %s has %d probes", fp, len(fp), probeListPath, len(probes))
			}
		}
	}
	var w io.Writer = os.Stdout
	var outFile *os.File
	if outPath != "-" {
		if outFile, err = os.Create(outPath); err != nil {
			return err
		}
		w = outFile
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	fmt.Fprintln(bw, "ip\tlabel\tstatus\tfingerprint\tvendor")

	statusN := map[string]int{}
	vendorN := map[string]int{}
	seen := map[string]bool{}
	dup := 0
	icmpStatus := fmt.Sprintf("ICMP on the %d", len(probes))
	for _, in := range inputs {
		err := classifyFile(in, probes, sig, icmpStatus, func(ip, label, status, fp, vendor string) {
			if seen[ip] {
				dup++
			}
			seen[ip] = true
			statusN[status]++
			if vendor != "" {
				vendorN[vendor]++
			}
			fmt.Fprintf(bw, "%s\t%s\t%s\t%s\t%s\n", ip, label, status, fp, vendor)
		})
		if err != nil {
			if outFile != nil {
				outFile.Close()
			}
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if outFile != nil {
		if err := outFile.Close(); err != nil {
			return err
		}
	}
	keys := func(m map[string]int) []string {
		var k []string
		for x := range m {
			k = append(k, x)
		}
		sort.Slice(k, func(i, j int) bool { return m[k[i]] > m[k[j]] || (m[k[i]] == m[k[j]] && k[i] < k[j]) })
		return k
	}
	fmt.Fprintf(os.Stderr, "[*] fingerprints: %d rows from %d file(s), %d fingerprint probes", len(seen)+dup, len(inputs), len(probes))
	if outPath != "-" {
		fmt.Fprintf(os.Stderr, " -> %s", outPath)
	}
	fmt.Fprintln(os.Stderr)
	for _, k := range keys(statusN) {
		fmt.Fprintf(os.Stderr, "    %-20s %d\n", k, statusN[k])
	}
	if sig != nil {
		fmt.Fprintf(os.Stderr, "[*] %d signatures; vendors:", len(sig))
		for _, k := range keys(vendorN) {
			fmt.Fprintf(os.Stderr, " %s %d,", k, vendorN[k])
		}
		fmt.Fprintln(os.Stderr)
	}
	if dup > 0 {
		fmt.Fprintf(os.Stderr, "[!] %d rows repeat an IP already written (all rows are kept)\n", dup)
	}
	return nil
}

// classifyFile streams one scan CSV and calls emit for every row.
func classifyFile(path string, probes []string, sig map[string]string, icmpStatus string,
	emit func(ip, label, status, fp, vendor string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	rd := csv.NewReader(bufio.NewReaderSize(f, 1<<20))
	rd.FieldsPerRecord = -1
	rd.LazyQuotes = true
	rd.ReuseRecord = true
	h, err := rd.Read()
	if err != nil {
		return fmt.Errorf("%s: header: %v", path, err)
	}
	idx := map[string]int{}
	for i, n := range h {
		idx[n] = i // a repeated name: the last column wins
	}
	bcol, ok := idx[baselineProbe]
	if !ok {
		return fmt.Errorf("%s: no %s column", path, baselineProbe)
	}
	pcols := make([]int, len(probes))
	mx := bcol
	var missing []string
	for i, p := range probes {
		c, ok := idx[p]
		if !ok {
			missing = append(missing, p)
			continue
		}
		pcols[i] = c
		if c > mx {
			mx = c
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s: %d of the -probe-list probes are not columns, e.g. %v", path, len(missing), missing[:min(3, len(missing))])
	}
	fp := make([]byte, len(probes))
	for {
		row, err := rd.Read()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %v", path, err)
		}
		label := ""
		if len(row) > 1 {
			label = row[1]
		}
		if len(row) <= mx {
			emit(row[0], label, "short row", "", "")
			continue
		}
		if !controlAnswered(row[bcol]) {
			emit(row[0], label, "F0 not answered", "", "")
			continue
		}
		icmp, silent := false, true
		for i, c := range pcols {
			v := cellCode(row[c])
			fp[i] = '0' + v
			if v == 2 {
				icmp = true
			}
			if v != 1 {
				silent = false
			}
		}
		switch {
		case icmp:
			emit(row[0], label, icmpStatus, "", "")
		case silent:
			emit(row[0], label, "all silent", "", "")
		default:
			s := string(fp)
			vendor := ""
			if sig != nil {
				if vendor = sig[s]; vendor == "" {
					vendor = "unknown"
				}
			}
			emit(row[0], label, "fingerprintable", s, vendor)
		}
	}
}
