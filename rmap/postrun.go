package main

// What `rmap scan` and `rmap ttl` compute at the end of a run, from the files
// the run itself has just written. They call the same functions as the
// offline modes `rmap classify` (classify.go) and `rmap blockrate`
// (blockrate.go), so a result computed during a run and one recomputed later
// from the saved files are identical.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// afterScan writes the per-IP fingerprints of a finished scan: TCP-wins cells,
// the exclusions, the fingerprint over the -probe-list probes (in list order)
// and, with a signature table, the vendor. Skipped without a probe list that
// names the control probe, or when fpOut is "none".
func afterScan(probeList, fpOut, sigPath, csvPath string) {
	if fpOut == "none" {
		return
	}
	if probeList == "" || probeList == "all" {
		fmt.Fprintln(os.Stderr, "[*] fingerprints: skipped (they are taken over a probe set: -probe-list port33533, top20ports or a file)")
		return
	}
	ids, err := readIDList(probeList)
	if err != nil {
		fmt.Fprintln(os.Stderr, "[!] fingerprints:", err)
		return
	}
	hasControl := false
	for _, id := range ids {
		if id == baselineProbe {
			hasControl = true
		}
	}
	if !hasControl {
		fmt.Fprintf(os.Stderr, "[*] fingerprints: skipped (%s does not list %s, which decides the exclusions)\n", probeList, baselineProbe)
		return
	}
	if fpOut == "" {
		fpOut = strings.TrimSuffix(strings.TrimSuffix(csvPath, ".csv"), ".final") + ".fingerprints.tsv"
	}
	if err := classifyToFile(probeList, sigPath, fpOut, []string{csvPath}); err != nil {
		fmt.Fprintln(os.Stderr, "[!] fingerprints:", err)
	}
}

// afterTTL writes the per-probe block rate of a finished ttl run, with the
// paper's rule and defaults (see blockrate.go), from -ttl-hops or -ttl-perip.
// Variants of the rule: run `rmap blockrate` on the same files.
func afterTTL(cfg *EngineConfig, brOut, local string) {
	if brOut == "none" {
		return
	}
	src := cfg.TTLHopsPath
	if src == "" {
		src = cfg.TTLPerIPDir
	}
	if src == "" {
		fmt.Fprintln(os.Stderr, "[*] block rate: skipped (it needs the per-hop output: -ttl-hops or -ttl-perip)")
		return
	}
	if brOut == "" {
		brOut = filepath.Join(filepath.Dir(cfg.TTLOutPath), "block_rate.csv")
	}
	o, err := newBrOptions(5, 2, false, false, false, false, local, "")
	if err != nil {
		fmt.Fprintln(os.Stderr, "[!] block rate:", err)
		return
	}
	if err := blockRateFile(src, o, brOut); err != nil {
		fmt.Fprintln(os.Stderr, "[!] block rate:", err)
	}
}
