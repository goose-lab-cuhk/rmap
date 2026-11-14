package main

// The probe library (probes/) and the paper's probe sets (probesets/) are
// compiled into the binary, so rmap runs from any directory without data
// files. -probes DIR reads another library from disk; -probe-list takes a
// file or the name of a built-in set.

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strings"

	"proberunner/probe"
)

//go:embed probes/*.yaml
var embeddedProbes embed.FS

//go:embed probesets/*.txt
var embeddedSets embed.FS

// builtinSets are the probe-set names -probe-list (and -ttl-probes) accept.
var builtinSets = map[string]string{
	"port33533":  "probesets/port33533_22.txt",  // every target at closed port 33533
	"top20ports": "probesets/top20ports_22.txt", // each target at its own answering port
}

// builtinSetNames lists the names for messages.
func builtinSetNames() string {
	var n []string
	for k := range builtinSets {
		n = append(n, k)
	}
	sort.Strings(n)
	return strings.Join(n, ", ")
}

// loadLibrary loads the probe library: the built-in one when dir is "", else
// the YAML files in dir.
func loadLibrary(dir string) (*probe.Library, string, error) {
	if dir == "" {
		sub, err := fs.Sub(embeddedProbes, "probes")
		if err != nil {
			return nil, "", err
		}
		lib, err := probe.LoadFS(sub, "probes")
		return lib, "the built-in library", err
	}
	lib, err := probe.LoadDir(dir)
	return lib, dir, err
}

// defaultScanSet picks the paper's probe set for a scan that names none:
// top20ports when the target lines give their own ports, else port33533.
func defaultScanSet(targetsFile string) string {
	if targetsFile == "" {
		return "port33533"
	}
	ts, err := ParseTargets(targetsFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] reading %s: %v\n", targetsFile, err)
		return "port33533"
	}
	for _, t := range ts {
		if t.Port != 0 {
			return "top20ports"
		}
	}
	return "port33533"
}

// resolveTTLProbes turns a -ttl-probes value into probe IDs: the name of a
// built-in set, a file of probe IDs (one per line), or IDs separated by
// commas. The control probe is left out: ttl mode always sweeps it first.
func resolveTTLProbes(v string) ([]string, error) {
	var ids []string
	if _, builtin := builtinSets[v]; builtin || isFile(v) {
		l, err := readIDList(v)
		if err != nil {
			return nil, err
		}
		ids = l
	} else {
		for _, id := range strings.Split(v, ",") {
			if id = strings.TrimSpace(id); id != "" {
				ids = append(ids, id)
			}
		}
	}
	var out []string
	for _, id := range ids {
		if id != baselineProbe {
			out = append(out, id)
		}
	}
	return out, nil
}

// withControl puts the control probe first in a probe list that lacks it:
// a scan needs its reply for the exclusions.
func withControl(ids []string) ([]string, bool) {
	for _, id := range ids {
		if id == baselineProbe {
			return ids, false
		}
	}
	return append([]string{baselineProbe}, ids...), true
}

func isFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}
