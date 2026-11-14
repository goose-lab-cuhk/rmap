package main

// rmap blockrate: per-probe block rate from the per-hop output of `rmap ttl`.
// The rule, its options, defaults, columns and number formatting are those of
// the paper's block-rate computation (apart from -local, see below).
//
// For each target, N = the first TTL at which the control probe drew a
// target-class reply; targets with N <= -first-middle are skipped, and (unless
// -keep-ttl1-targets) so is a target that answered as itself at TTL 1 for
// any probe. A middle hop is a TTL in [-first-middle, N) whose reply came from
// a router that is neither the target nor local (-local). For each probe:
//
//	target-class reply at a TTL >= -min-intercept-gap before N  → intercepted
//	target-class reply at TTL >= N (or just before N)            → reached
//	otherwise, with d = deepest middle hop of the probe and bd = the control
//	probe's: no middle hop at all → dead (blocked); d < bd → cut_short
//	(blocked); d >= bd on the same deepest router → no_target (nt_edge when
//	N-bd == 1, else nt_blind); d >= bd on another router → nt_diverged
//	(counted as no_target unless -deeper-as-blocked)
//
// block_rate = blocked / targets, where targets counts every target with a
// usable middle section. Inputs: a directory of <target>/hops.csv files (the
// -ttl-perip layout or the paper's byip folders) or one hops.csv (-ttl-hops),
// whose rows are grouped by target; targets are processed in sorted order.
//
// -local lists the vantage point's own networks and routers (CIDRs or IPs);
// their replies are never middle hops. The paper's script had its vantage's
// /24 and upstream router built in; rmap takes them as a flag (default none).

import (
	"bufio"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// pyRound is Python's round(x, k): x correctly rounded to k decimals (ties to
// even on the exact binary value), as a float.
func pyRound(x float64, k int) float64 {
	v, _ := strconv.ParseFloat(strconv.FormatFloat(x, 'f', k, 64), 64)
	return v
}

// pyRepr is Python's repr() of a float: the shortest round-tripping digits,
// ".0" on integral values, exponent form below 1e-4 and from 1e16.
func pyRepr(v float64) string {
	if v == 0 {
		if math.Signbit(v) {
			return "-0.0"
		}
		return "0.0"
	}
	if a := math.Abs(v); a < 1e-4 || a >= 1e16 {
		return strconv.FormatFloat(v, 'e', -1, 64)
	}
	s := strconv.FormatFloat(v, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

type hopRow struct {
	probe   string
	ttl     int
	ttlErr  error
	hopIP   [3]string
	resp    [3]string
	class   [3]string
	isBlank bool // probe column empty
}

type brStat struct {
	n, dead, cut, cutShort, cutDiverged, blindBlk               int
	icept, icTCP, icICMP, noTarget, ntEdge, ntBlind, ntDiverged int
	hopSum, hopN                                                int
	blkKeys                                                     []string
	blk                                                         map[string]int
}

func (s *brStat) addBlocker(ip string) {
	if s.blk == nil {
		s.blk = map[string]int{}
	}
	if _, ok := s.blk[ip]; !ok {
		s.blkKeys = append(s.blkKeys, ip)
	}
	s.blk[ip]++
}

type brOptions struct {
	firstMiddle, minGap                                    int
	ntBlindAsBlocked, dropEarly, keepTTL1, deeperAsBlocked bool
	localNets                                              []*net.IPNet
	localIPs                                               map[string]bool
	skip                                                   map[string]bool
}

func (o *brOptions) local(ip string) bool {
	if o.localIPs[ip] {
		return true
	}
	a := net.ParseIP(ip)
	if a == nil {
		return false
	}
	for _, n := range o.localNets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// readHops reads one hops.csv into targets: {ip: rows in file order}, plus the
// order in which target IPs first appear.
func readHops(path string) (map[string][]hopRow, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	rd := csv.NewReader(bufio.NewReaderSize(f, 1<<20))
	rd.FieldsPerRecord = -1
	rd.LazyQuotes = true
	h, err := rd.Read()
	if errors.Is(err, io.EOF) {
		return map[string][]hopRow{}, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %v", path, err)
	}
	col := map[string]int{}
	for i, n := range h {
		col[n] = i
	}
	get := func(rec []string, name string) string {
		if i, ok := col[name]; ok && i < len(rec) {
			return rec[i]
		}
		return ""
	}
	if _, ok := col["ttl"]; !ok {
		return nil, nil, fmt.Errorf("%s: no ttl column", path)
	}
	out := map[string][]hopRow{}
	var order []string
	for {
		rec, err := rd.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %v", path, err)
		}
		r := hopRow{probe: get(rec, "probe")}
		r.isBlank = r.probe == ""
		r.ttl, r.ttlErr = strconv.Atoi(strings.TrimSpace(get(rec, "ttl")))
		for k := 0; k < 3; k++ {
			n := strconv.Itoa(k + 1)
			r.hopIP[k] = strings.TrimSpace(get(rec, "hop_ip"+n))
			r.resp[k] = strings.TrimSpace(get(rec, "response"+n))
			r.class[k] = strings.TrimSpace(get(rec, "class"+n))
		}
		ip := get(rec, "ip")
		if _, ok := out[ip]; !ok {
			order = append(order, ip)
		}
		out[ip] = append(out[ip], r)
	}
	return out, order, nil
}

// targetResult folds one target's rows into st. It returns 0 = not counted
// (no usable middle section), 1 = counted, 2 = dropped by the TTL-1 rule.
func targetResult(tgt string, rows []hopRow, o *brOptions, st map[string]*brStat, stOrder *[]string) (int, error) {
	F := o.firstMiddle
	N := -1
	for _, r := range rows {
		if r.probe != baselineProbe {
			continue
		}
		for k := 0; k < 3; k++ {
			if r.class[k] == "target" {
				if r.ttlErr != nil {
					return 0, fmt.Errorf("target %s: bad ttl", tgt)
				}
				if N < 0 || r.ttl < N {
					N = r.ttl
				}
			}
		}
	}
	if N < 0 || N <= F {
		return 0, nil
	}
	if !o.keepTTL1 {
		for _, r := range rows {
			if r.probe == baselineProbe {
				continue
			}
			if r.ttlErr != nil {
				return 0, fmt.Errorf("target %s: bad ttl", tgt)
			}
			t := r.ttl
			if o.dropEarly {
				if t >= N || N-t < o.minGap {
					continue
				}
			} else if t != 1 {
				continue
			}
			for k := 0; k < 3; k++ {
				if r.class[k] == "target" || (r.hopIP[k] != "" && r.hopIP[k] == tgt) {
					return 2, nil
				}
			}
		}
	}

	mid := map[string]map[int]string{}
	early, tcpEarly, icmpEarly, reached := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	var probes []string
	seenProbe := map[string]bool{}
	for _, r := range rows {
		if r.isBlank {
			continue
		}
		pr := r.probe
		if !seenProbe[pr] {
			seenProbe[pr] = true
			probes = append(probes, pr)
		}
		if r.ttlErr != nil {
			return 0, fmt.Errorf("target %s: bad ttl", tgt)
		}
		t := r.ttl
		if t >= N {
			for k := 0; k < 3; k++ {
				if r.class[k] == "target" || (r.hopIP[k] != "" && r.hopIP[k] == tgt) {
					reached[pr] = true
					break
				}
			}
			continue
		}
		hop := ""
		isTarget, viaICMP := false, false
		for k := 0; k < 3; k++ {
			ip := r.hopIP[k]
			if r.class[k] == "target" || (ip != "" && ip == tgt) {
				isTarget = true
				viaICMP = strings.HasPrefix(r.resp[k], "ICMP:")
				break
			}
			if ip != "" && hop == "" {
				hop = ip
			}
		}
		if isTarget {
			if N-t >= o.minGap {
				early[pr] = true
				if viaICMP {
					icmpEarly[pr] = true
				} else {
					tcpEarly[pr] = true
				}
			} else {
				reached[pr] = true
			}
		} else if hop != "" && t >= F && !o.local(hop) {
			m := mid[pr]
			if m == nil {
				m = map[int]string{}
				mid[pr] = m
			}
			if _, ok := m[t]; !ok {
				m[t] = hop
			}
		}
	}
	base := mid[baselineProbe]
	if len(base) == 0 {
		return 0, nil
	}
	bd := maxKey(base)
	baseTTLs := sortedKeys(base)

	for _, pr := range probes {
		if pr == baselineProbe {
			continue
		}
		s := st[pr]
		if s == nil {
			s = &brStat{}
			st[pr] = s
			*stOrder = append(*stOrder, pr)
		}
		s.n++
		if early[pr] {
			s.icept++
			if tcpEarly[pr] {
				s.icTCP++
			}
			if icmpEarly[pr] {
				s.icICMP++
			}
			continue
		}
		if reached[pr] {
			continue
		}
		m := mid[pr]
		d := 0
		if len(m) > 0 {
			d = maxKey(m)
		}
		if len(m) > 0 && d >= bd && m[d] == base[bd] {
			if N-bd == 1 {
				s.noTarget++
				s.ntEdge++
				continue
			}
			s.ntBlind++
			if !o.ntBlindAsBlocked {
				s.noTarget++
				continue
			}
			s.blindBlk++
			s.hopSum += bd + 1
			s.hopN++
			continue
		}
		if len(m) > 0 && d >= bd {
			s.ntDiverged++
			if !o.deeperAsBlocked {
				s.noTarget++
				continue
			}
		}
		if len(m) == 0 {
			s.dead++
			s.hopSum += F
			s.hopN++
			for _, t := range baseTTLs {
				if t >= F {
					s.addBlocker(base[t])
					break
				}
			}
		} else {
			s.cut++
			if d >= bd {
				s.cutDiverged++
			} else {
				s.cutShort++
			}
			s.hopSum += d + 1
			s.hopN++
			for _, t := range baseTTLs {
				if t > d {
					s.addBlocker(base[t])
					break
				}
			}
		}
	}
	return 1, nil
}

func maxKey(m map[int]string) int {
	first, mx := true, 0
	for k := range m {
		if first || k > mx {
			mx, first = k, false
		}
	}
	return mx
}

func sortedKeys(m map[int]string) []int {
	ks := make([]int, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Ints(ks)
	return ks
}

var blockRateHeader = []string{"probe", "family", "targets", "blocked", "block_rate", "dead", "cut_short",
	"cut_diverged", "blind_blk", "nt_diverged", "no_target", "no_target_rate", "nt_edge", "nt_blind",
	"intercepted", "intercept_rate", "icept_tcp", "icept_icmp", "mean_block_hop", "n_blockers",
	"top_blocker", "top_blocker_share"}

func runBlockRate(args []string) int {
	fs := flag.NewFlagSet("blockrate", flag.ContinueOnError)
	out := fs.String("o", "block_rate.csv", "output CSV")
	firstMiddle := fs.Int("first-middle", 5, "first TTL counted as a middle hop (1-4 are the vantage's own network)")
	minGap := fs.Int("min-intercept-gap", 2, "hops before N a target-class reply must arrive to count as intercepted")
	ntBlind := fs.Bool("nt-blind-as-blocked", false, "count no_target with a gap > 1 (nt_blind) as blocked")
	dropEarly := fs.Bool("drop-early-targets", false, "drop a target if any probe drew a target-class reply at gap >= -min-intercept-gap")
	keepTTL1 := fs.Bool("keep-ttl1-targets", false, "keep targets that answer as themselves at TTL 1 (dropped by default)")
	exclude := fs.String("exclude-targets", "", "file of target IPs to skip, one per line")
	deeper := fs.Bool("deeper-as-blocked", false, "count a probe that reached the control probe's depth on another last router as blocked")
	localList := fs.String("local", "", "comma-separated CIDRs and IPs of the vantage point's own network and routers, never middle hops")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: rmap blockrate [flags] SRC\n\nSRC is a directory of <target>/hops.csv files or one hops.csv written by `rmap ttl -ttl-hops`.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	o, err := newBrOptions(*firstMiddle, *minGap, *ntBlind, *dropEarly, *keepTTL1, *deeper, *localList, *exclude)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	if err := blockRateFile(fs.Arg(0), o, *out); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

// newBrOptions builds the rule options; local is a comma-separated list of
// CIDRs and IPs, exclude a file of target IPs to skip ("" = none).
func newBrOptions(firstMiddle, minGap int, ntBlind, dropEarly, keepTTL1, deeper bool, local, exclude string) (*brOptions, error) {
	o := &brOptions{firstMiddle: firstMiddle, minGap: minGap, ntBlindAsBlocked: ntBlind, dropEarly: dropEarly,
		keepTTL1: keepTTL1, deeperAsBlocked: deeper, localIPs: map[string]bool{}, skip: map[string]bool{}}
	for _, tok := range splitCSV(local) {
		if strings.Contains(tok, "/") {
			_, n, err := net.ParseCIDR(tok)
			if err != nil {
				return nil, fmt.Errorf("-local %q: %v", tok, err)
			}
			o.localNets = append(o.localNets, n)
		} else {
			o.localIPs[tok] = true
		}
	}
	if exclude != "" {
		ids, err := readIDList(exclude)
		if err != nil {
			return nil, err
		}
		for _, ip := range ids {
			o.skip[ip] = true
		}
		fmt.Fprintf(os.Stderr, "[*] excluding %d targets from %s\n", len(o.skip), exclude)
	}
	return o, nil
}

// blockRateFile computes the per-probe block rates of the ttl output at src (a
// directory of <target>/hops.csv files or one hops.csv) and writes them to out.
func blockRateFile(src string, o *brOptions, out string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	// Each unit is one target: (ip, rows). Directory mode: one per <target>/hops.csv,
	// sorted by path; a flat file: its rows grouped by ip, sorted by ip.
	type unit struct {
		ip   string
		rows []hopRow
	}
	var next func() (unit, bool, error)
	if info.IsDir() {
		files, _ := filepath.Glob(filepath.Join(src, "*", "hops.csv"))
		var keep []string
		for _, f := range files {
			if !strings.HasPrefix(filepath.Base(filepath.Dir(f)), ".") {
				keep = append(keep, f)
			}
		}
		sort.Strings(keep)
		if len(keep) == 0 {
			return fmt.Errorf("no */hops.csv under %s", src)
		}
		i := 0
		next = func() (unit, bool, error) {
			for i < len(keep) {
				f := keep[i]
				i++
				tg, order, err := readHops(f)
				if err != nil {
					return unit{}, false, err
				}
				if len(order) == 0 {
					continue
				}
				var rows []hopRow
				for _, ip := range order { // one target per file; keep file order regardless
					rows = append(rows, tg[ip]...)
				}
				if len(order) > 1 { // a mixed file: restore file order is not possible after grouping
					return unit{}, false, fmt.Errorf("%s holds rows of %d targets; expected one", f, len(order))
				}
				return unit{ip: order[0], rows: rows}, true, nil
			}
			return unit{}, false, nil
		}
	} else {
		tg, order, err := readHops(src)
		if err != nil {
			return err
		}
		sort.Strings(order)
		i := 0
		next = func() (unit, bool, error) {
			if i >= len(order) {
				return unit{}, false, nil
			}
			ip := order[i]
			i++
			return unit{ip: ip, rows: tg[ip]}, true, nil
		}
	}

	st := map[string]*brStat{}
	var stOrder []string
	nTargets, nDropped := 0, 0
	for {
		u, ok, err := next()
		if err != nil {
			return err
		}
		if !ok {
			break
		}
		if len(u.rows) == 0 || o.skip[u.ip] {
			continue
		}
		res, err := targetResult(u.ip, u.rows, o, st, &stOrder)
		if err != nil {
			return err
		}
		switch res {
		case 1:
			nTargets++
		case 2:
			nDropped++
		}
	}
	if len(st) == 0 {
		return fmt.Errorf("nothing measured in %s", src)
	}

	type outRow struct {
		rate float64
		rec  []string
	}
	var rows []outRow
	itoa := strconv.Itoa
	for _, pr := range stOrder {
		s := st[pr]
		blocked := s.dead + s.cut + s.blindBlk
		rate := pyRound(float64(blocked)/float64(s.n), 4)
		meanHop := 0.0
		if s.hopN > 0 {
			meanHop = float64(s.hopSum) / float64(s.hopN)
		}
		top, topN := "", 0
		for _, k := range s.blkKeys { // most common; a tie keeps the first seen
			if s.blk[k] > topN {
				top, topN = k, s.blk[k]
			}
		}
		share := 0.0
		if blocked > 0 && top != "" {
			share = pyRound(float64(topN)/float64(blocked), 4)
		}
		fam := pr
		if p := strings.SplitN(pr, ".", 3); len(p) >= 2 {
			fam = p[0] + "." + p[1]
		}
		rows = append(rows, outRow{rate, []string{pr, fam, itoa(s.n), itoa(blocked), pyRepr(rate),
			itoa(s.dead), itoa(s.cutShort), itoa(s.cutDiverged), itoa(s.blindBlk), itoa(s.ntDiverged),
			itoa(s.noTarget), pyRepr(pyRound(float64(s.noTarget)/float64(s.n), 4)), itoa(s.ntEdge), itoa(s.ntBlind),
			itoa(s.icept), pyRepr(pyRound(float64(s.icept)/float64(s.n), 4)), itoa(s.icTCP), itoa(s.icICMP),
			pyRepr(pyRound(meanHop, 2)), itoa(len(s.blkKeys)), top, pyRepr(share)}})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].rate > rows[j].rate })

	f, err := os.Create(out)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	w.UseCRLF = true // as Python's csv module writes
	w.Write(blockRateHeader)
	for _, r := range rows {
		w.Write(r.rec)
	}
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "[*] block rate: %d targets with a usable middle section (ttl %d..N-1)\n", nTargets, o.firstMiddle)
	if nDropped > 0 {
		why := "answered as themselves at ttl 1"
		if o.dropEarly {
			why = fmt.Sprintf("drew a target-class reply at gap >= %d", o.minGap)
		}
		fmt.Fprintf(os.Stderr, "    %d targets dropped: %s\n", nDropped, why)
	}
	fmt.Fprintf(os.Stderr, "[*] block rate: %d probes -> %s\n", len(rows), out)
	return nil
}
