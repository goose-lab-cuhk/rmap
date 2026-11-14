package probe

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Library is an in-memory catalog of probes loaded from probegrammar
// YAML files. It supports lookup by full probe ID (e.g. "F3.4.flags_0x12_syn_ack").
type Library struct {
	// Files is the list of ProbeFile entries in the order they were loaded.
	Files []ProbeFile

	// byID indexes every probe by its full ID for fast lookup.
	byID map[string]*Probe

	// fileOf records which file each probe ID came from, useful for diagnostics.
	fileOf map[string]string
}

// LoadDir parses every *.yaml file under dir into a Library.
//
// Each probe ID inside a file is expected to be "<Family>.<probeName>"
// (e.g. "F3.4.flags_0x00_null"). Duplicate IDs are an error.
func LoadDir(dir string) (*Library, error) {
	return LoadFS(os.DirFS(dir), dir)
}

// LoadFS is LoadDir over any file system, such as the library compiled into
// the binary; dir names it in messages and in the probe-to-file index.
func LoadFS(fsys fs.FS, dir string) (*Library, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read probe dir %s: %w", dir, err)
	}

	lib := &Library{
		byID:   make(map[string]*Probe),
		fileOf: make(map[string]string),
	}

	// Sort for deterministic load order.
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	for _, name := range names {
		full := filepath.Join(dir, name)
		raw, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", full, err)
		}
		var pf ProbeFile
		if err := yaml.Unmarshal(raw, &pf); err != nil {
			return nil, fmt.Errorf("parse %s: %w", full, err)
		}
		lib.Files = append(lib.Files, pf)
		// Index probes by ID. We point into Files[len-1].Probes so the
		// returned pointer stays stable for the library's lifetime.
		fileIdx := len(lib.Files) - 1
		for i := range lib.Files[fileIdx].Probes {
			p := &lib.Files[fileIdx].Probes[i]
			if _, exists := lib.byID[p.ID]; exists {
				return nil, fmt.Errorf("duplicate probe id %q (second occurrence in %s)", p.ID, full)
			}
			lib.byID[p.ID] = p
			lib.fileOf[p.ID] = full
		}
	}

	// Order families naturally by id (F0, F1.1, … F4.2, F4.10, … F6.1) so the
	// send order, CSV columns, -list, and pcaps read F0→F6 instead of by
	// filename. Probes within each family keep their YAML order. Safe to do
	// after indexing: byID points into each file's Probes backing array, which
	// reordering the Files slice does not move.
	sort.SliceStable(lib.Files, func(i, j int) bool {
		ri, ni := familyOrder(lib.Files[i].Family)
		rj, nj := familyOrder(lib.Files[j].Family)
		if ri != rj {
			return ri < rj
		}
		return ni < nj
	})

	return lib, nil
}

// familyOrder parses a family id like "F4.10" into (region, sub) so families
// sort version-aware: F4.2 before F4.10, and F1.x before F2.x. A missing
// subfamily (e.g. "F0") sorts as sub 0.
func familyOrder(family string) (region, sub int) {
	s := strings.TrimPrefix(family, "F")
	rPart, sPart := s, ""
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		rPart, sPart = s[:dot], s[dot+1:]
	}
	region, _ = strconv.Atoi(rPart)
	sub, _ = strconv.Atoi(sPart)
	return region, sub
}

// Lookup returns the probe with the given ID and the file path it came
// from. Returns (nil, "", false) when not found.
func (l *Library) Lookup(id string) (*Probe, string, bool) {
	p, ok := l.byID[id]
	if !ok {
		return nil, "", false
	}
	return p, l.fileOf[id], true
}

// IDs returns every probe ID in corpus order: families in load order (by
// filename) and, within each family, probes in the order they appear in the
// YAML file (the generation order). This makes the send order, the CSV column
// order, and -list all match the YAML — instead of an alphabetical reshuffle.
func (l *Library) IDs() []string {
	ids := make([]string, 0, len(l.byID))
	for fi := range l.Files {
		for pi := range l.Files[fi].Probes {
			ids = append(ids, l.Files[fi].Probes[pi].ID)
		}
	}
	return ids
}

// Count returns the total number of probes loaded.
func (l *Library) Count() int { return len(l.byID) }

// FilterByFamily returns a new Library containing only the families that
// match sel, plus the number of families and probes kept. A family
// matches (case-insensitively) when sel equals its family id ("F3.4"),
// equals its name ("tcp_flags"), or is a region/id prefix of it ("F4"
// keeps every F4.* family). The returned Library shares probe storage
// with the receiver and is safe to use for the rest of the run.
func (l *Library) FilterByFamily(sel string) (lib *Library, families, probes int) {
	want := strings.ToLower(strings.TrimSpace(sel))
	out := &Library{
		byID:   make(map[string]*Probe),
		fileOf: make(map[string]string),
	}
	for _, pf := range l.Files {
		fam := strings.ToLower(pf.Family)
		if fam != want && strings.ToLower(pf.Name) != want && !strings.HasPrefix(fam, want+".") {
			continue
		}
		out.Files = append(out.Files, pf)
		idx := len(out.Files) - 1
		for i := range out.Files[idx].Probes {
			p := &out.Files[idx].Probes[i]
			out.byID[p.ID] = p
			out.fileOf[p.ID] = l.fileOf[p.ID]
			probes++
		}
	}
	return out, len(out.Files), probes
}

// FilterByIDs keeps only the probes whose IDs appear in `want`, preserving the
// library's file structure so -list, -pcap-dir and the campaign paths behave
// exactly as they do after FilterByFamily.
//
// WHY THIS EXISTS ALONGSIDE FilterByFamily
//   -family is the wrong granularity for a selected set. A greedy probe
//   selection names individual probes — F5.3.first_64, F6.1.lshort_rshort_rev —
//   that are scattered across families, and the YAML files hold whole families,
//   so pointing -probes at a staged directory of files pulls in every sibling.
//   Choosing 25 probes that way sends closer to 250.
//
// Returns the probes that were asked for but not found, so the caller can fail
// loudly rather than silently measuring a smaller set than intended.
func (l *Library) FilterByIDs(want []string) (lib *Library, kept int, missing []string) {
	set := make(map[string]bool, len(want))
	for _, id := range want {
		if id = strings.TrimSpace(id); id != "" {
			set[id] = true
		}
	}
	out := &Library{
		byID:   make(map[string]*Probe),
		fileOf: make(map[string]string),
	}
	seen := make(map[string]bool, len(set))
	for _, pf := range l.Files {
		var keepProbes []Probe
		for _, p := range pf.Probes {
			if set[p.ID] {
				keepProbes = append(keepProbes, p)
			}
		}
		if len(keepProbes) == 0 {
			continue
		}
		nf := pf
		nf.Probes = keepProbes
		out.Files = append(out.Files, nf)
		idx := len(out.Files) - 1
		for i := range out.Files[idx].Probes {
			p := &out.Files[idx].Probes[i]
			out.byID[p.ID] = p
			out.fileOf[p.ID] = l.fileOf[p.ID]
			seen[p.ID] = true
			kept++
		}
	}
	for id := range set {
		if !seen[id] {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	return out, kept, missing
}
