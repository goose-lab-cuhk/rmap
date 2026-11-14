package main

// The probe library (probes/) and the default probe set (probesets/) are
// compiled into the binary, so rmap runs from any directory without data
// files. -probes DIR reads another library from disk; -probe-list takes a
// file or the name of a built-in set.

import (
	"embed"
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

// defaultProbeSet is the set rmap scan sends when no -probe-list is given.
const defaultProbeSet = "default"

// builtinSets are the probe-set names -probe-list (and -ttl-probes) accept.
var builtinSets = map[string]string{
	defaultProbeSet: "probesets/default.txt", // the control probe and 22 fingerprint probes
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
