package main

import (
	"fmt"
	"math/rand"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"proberunner/probe"
)

// EngineConfig collects runtime knobs that affect scheduling, timing,
// and output. Treated as read-only after startup.
//
// Scan mode (the fingerprint measurement) reads the first block; ttl mode
// (the path-survivability sweep, RunTTLAttribution) reads SrcIP, DstPort,
// Workers, Timeout, FragDelay and the TTL* fields. The TTL* fields below
// TTLProbeList come from the survivability tool (proberunner_ttl48), unchanged.
type EngineConfig struct {
	SrcIP        [4]byte
	DstPort      uint16
	Workers      int
	Timeout      time.Duration
	TestDelay    time.Duration // pause between consecutive probes on the same target
	FragDelay    time.Duration // pause between consecutive packets within one probe (split/dup/insert)
	Samples      int           // sends per probe per target; >1 joins the results with '|' (0/1 = one send)
	OutPath      string        // streaming CSV (always written, no late-ICMP correction)
	DBPath       string        // SQLite path (default: <OutPath>.db). "" disables late-ICMP.
	FinalCSVPath string        // corrected CSV after late-ICMP merge (default: <OutPath>.final.csv)
	LateICMPWait time.Duration // wait window for late ICMPs after probes finish
	Quiet        bool
	TTL          uint8  // IP TTL for campaign packets (0 → default 64); set by -ttl
	TTLOutPath   string // -ttl-attribution verdict CSV path (used only by RunTTLAttribution)
	TTLHopsPath  string // -ttl-attribution per-hop trace CSV path ("" = don't write)
	TTLFullSweep bool   // sweep every probe (skip the Phase-1 transparent shortcut)
	TTLDir       string // -ttl-attribution per-IP matrix dir: one <ip>.csv, hops×probes ("" = off)
	TTLProbeList string // -ttl-attribution: comma-separated probe IDs to sweep ("" = all mutations)

	TTLSkipAboveN   int           // -ttl-attribution: skip a target whose baseline hop distance N exceeds this (0 = no limit). Its 509 mutations would each sweep N+2 hops x 3 samples, and the per-target IP-ID space is only 65,534 — past the limit uniqueIPID silently hands out duplicates.
	TTLBurstPace    time.Duration // -ttl-burst-pace: 0 = block per hop
	TTLBurstCollect time.Duration // -ttl-burst-collect
	TTLSkipFamilies []string      // -ttl-skip-families: ID prefixes to drop
	TTLReachFirst   bool          // -ttl-reach-first: check reachability before sweeping
	TTLReachSamples int           // -ttl-reach-samples
	TTLReachTTL     int           // -ttl-reach-ttl
	TTLPortPerProbe bool          // -ttl-port-per-probe: VALIDATION ONLY, see main.go
	TTLFragWait     time.Duration // -ttl-attribution: how long to wait for a fragment probe's late reassembly ICMP so it's attributed to the target, not a middlebox (0 = skip the late-catch)
	TTLSendLog      string        // -ttl-attribution: CSV logging EVERY outbound send (ip,probe,ttl,ipid,sport) for byte-complete pcap splitting ("" = don't write)
	TTLPerIPDir     string        // -ttl-attribution: write per-target <dir>/<ip>/{verdict,hops}.csv LIVE as each target finishes ("" = off)
}

// result holds the full response vector for one target — one entry
// per loaded YAML probe, in the order returned by Library.IDs().
type result struct {
	target    Target
	responses []string
}

// RunEngine schedules every YAML probe against every target.
//
// Per-target: serial probe loop with TestDelay between probes.
// Across-target: worker pool of size cfg.Workers.
//
// Output: wide CSV — header "ip,label,<probe_id>,<probe_id>,..." with
// one row per target. Matches the format of the v2/v3 .out files so
// the existing testbed/stability.py analysis pipeline works unchanged
// on the new output.
func RunEngine(cfg *EngineConfig, sockets *probe.RawSockets, targets []Target, lib *probe.Library) {
	probeIDs := lib.IDs()
	if len(probeIDs) == 0 {
		fmt.Fprintln(os.Stderr, "no YAML probes loaded — nothing to do")
		return
	}
	fmt.Fprintf(os.Stderr, "[*] %d probes, %d targets, %d workers\n",
		len(probeIDs), len(targets), cfg.Workers)

	// Shuffle targets to spread load and reduce burstiness against
	// any one network neighbourhood.
	rand.Shuffle(len(targets), func(i, j int) {
		targets[i], targets[j] = targets[j], targets[i]
	})

	// Open the probe database (optional).
	var pdb *probe.ProbeDB
	if cfg.DBPath != "" {
		var err error
		pdb, err = probe.OpenProbeDB(cfg.DBPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] cannot open probe DB %s: %v (continuing without DB)\n", cfg.DBPath, err)
		} else {
			probe.ConfigureProbeDB(pdb)
			pdb.StartBatchWriter(500 * time.Millisecond)
			fmt.Fprintf(os.Stderr, "[*] probe DB: %s (batch flush every 500ms)\n", cfg.DBPath)
		}
	}

	// Open streaming CSV.
	of, err := os.Create(cfg.OutPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot create %s: %v\n", cfg.OutPath, err)
		os.Exit(1)
	}
	defer of.Close()

	// CSV header: ip,label,<each probe id>
	var hdr strings.Builder
	hdr.WriteString("ip,label")
	for _, id := range probeIDs {
		hdr.WriteByte(',')
		hdr.WriteString(id)
	}
	header := hdr.String()
	if !cfg.Quiet {
		fmt.Println(header)
	}
	fmt.Fprintln(of, header)

	// Signal handling — flush on Ctrl-C, exit cleanly.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Background packet listener (single fd reused).
	done := make(chan struct{})
	go probe.ListenAll(sockets.SendFd, done)

	total := int64(len(targets))
	var completed int64

	// Progress printer every 10 s.
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				c := atomic.LoadInt64(&completed)
				fmt.Fprintf(os.Stderr, "[*] progress: %d/%d targets (%.1f%%)\n",
					c, total, float64(c)/float64(total)*100)
			case <-done:
				return
			}
		}
	}()

	// Worker pool.
	var wg sync.WaitGroup
	work := make(chan Target, cfg.Workers*2)
	results := make(chan result, cfg.Workers*2)

	for i := 0; i < cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range work {
				results <- runTarget(cfg, sockets.SendFd, t, lib, probeIDs, pdb)
			}
		}()
	}

	// Feed work queue.
	go func() {
		for _, t := range targets {
			work <- t
		}
		close(work)
	}()

	// Close results when workers finish.
	go func() {
		wg.Wait()
		close(results)
	}()

	// Writer loop.
	writeResult := func(r result) {
		var b strings.Builder
		b.Grow(len(r.target.Raw) + len(r.target.Label) + len(r.responses)*12 + 8)
		b.WriteString(r.target.Raw)
		b.WriteByte(',')
		b.WriteString(r.target.Label)
		for _, resp := range r.responses {
			b.WriteByte(',')
			b.WriteString(resp)
		}
		line := b.String()
		if !cfg.Quiet {
			fmt.Println(line)
		}
		fmt.Fprintln(of, line)
		of.Sync()
		atomic.AddInt64(&completed, 1)
	}

	for {
		select {
		case r, ok := <-results:
			if !ok {
				of.Sync()
				fmt.Fprintf(os.Stderr, "[*] wrote %d targets to %s\n", completed, cfg.OutPath)
				generateFinalCSV(cfg, pdb, probeIDs, done, sigCh)
				return
			}
			writeResult(r)
		case sig := <-sigCh:
			// Flush whatever's queued, then exit.
			for {
				select {
				case r, ok := <-results:
					if ok {
						writeResult(r)
						continue
					}
				default:
				}
				break
			}
			of.Sync()
			fmt.Fprintf(os.Stderr, "\n[!] caught %v, wrote %d/%d targets\n", sig, completed, total)
			generateFinalCSV(cfg, pdb, probeIDs, done, sigCh)
			os.Exit(130)
		}
	}
}

// generateFinalCSV waits LateICMPWait for any straggler ICMP errors to
// arrive, then writes the corrected CSV from the database.
func generateFinalCSV(cfg *EngineConfig, pdb *probe.ProbeDB, probeIDs []string, done chan struct{}, sigCh chan os.Signal) {
	if pdb == nil || cfg.FinalCSVPath == "" {
		close(done)
		return
	}
	pdb.FlushNow()
	wait := cfg.LateICMPWait
	if wait <= 0 {
		wait = 60 * time.Second
	}
	fmt.Fprintf(os.Stderr, "[*] waiting %v for late ICMP responses (Ctrl+C to skip)...\n", wait)

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	deadline := time.After(wait)
	_, lastLate := pdb.Stats()
waitLoop:
	for {
		select {
		case <-deadline:
			break waitLoop
		case <-sigCh:
			fmt.Fprintf(os.Stderr, "\n[!] interrupted — skipping remaining wait, generating CSV now\n")
			break waitLoop
		case <-ticker.C:
			tot, late := pdb.Stats()
			fmt.Fprintf(os.Stderr, "[*] late ICMP: %d total probes, %d updated (+%d new)\n",
				tot, late, late-lastLate)
			lastLate = late
		}
	}
	pdb.FlushNow()
	close(done)
	tot, late := pdb.Stats()
	fmt.Fprintf(os.Stderr, "[*] final: %d probes, %d upgraded by late ICMP\n", tot, late)
	if err := pdb.GenerateFinalCSV(cfg.FinalCSVPath, probeIDs); err != nil {
		fmt.Fprintf(os.Stderr, "[!] generate final CSV: %v\n", err)
	}
	pdb.Close()
}

// runTarget executes every YAML probe against one target in order,
// serially, with TestDelay between probes.
func runTarget(cfg *EngineConfig, sendFd int, t Target, lib *probe.Library, probeIDs []string, pdb *probe.ProbeDB) result {
	responses := make([]string, len(probeIDs))
	for i, id := range probeIDs {
		if i > 0 {
			time.Sleep(cfg.TestDelay)
		}
		responses[i] = runOneProbe(cfg, sendFd, t, lib, id, pdb)
	}
	return result{target: t, responses: responses}
}

// runOneProbe builds one YAML probe's packet sequence, sends it, waits
// for the first response, and (if a DB is configured) records the
// result for late-ICMP attribution.
// runOneProbe sends the probe cfg.Samples times and returns the samples joined
// with '|' (a bare value when Samples == 1, so the default output is unchanged).
//
// WHY SAMPLE AT ALL
//   Across five repeats of the vendor testbed, 4.1% of (probe, IP) cells changed
//   value between runs, and the F5 fragment family — top of every entropy
//   ranking — sits at 10-14%. One sample is therefore wrong ~4% of the time and
//   the CSV cannot say so. Five samples put a per-cell confidence in the data
//   and cut the worst probes' error to ~2% under a majority rule.
//
// WHY IN ONE ROUND RATHER THAN N FULL PASSES
//   N passes over the target list only yield complete N-sample data after the
//   LAST pass finishes. Sampling inline means every target that has been written
//   is finished, so an interrupted run still gives fully-sampled results for
//   however many targets completed.
func runOneProbe(cfg *EngineConfig, sendFd int, t Target, lib *probe.Library, probeID string, pdb *probe.ProbeDB) string {
	n := cfg.Samples
	if n < 1 {
		n = 1
	}
	out := make([]string, 0, n)
	for s := 0; s < n; s++ {
		if s > 0 {
			// Same spacing as between probes: five back-to-back copies of one
			// probe is precisely the pattern an ICMP rate limiter suppresses,
			// which would manufacture the instability the samples exist to
			// measure.
			time.Sleep(cfg.TestDelay)
		}
		out = append(out, runOneSample(cfg, sendFd, t, lib, probeID, pdb))
	}
	if n == 1 {
		return out[0]
	}
	return strings.Join(out, "|")
}

// dstPortOf is the destination port for one target: its own port from an
// "ip:port" targets line, else the run-wide -port.
func dstPortOf(cfg *EngineConfig, t Target) uint16 {
	if t.Port != 0 {
		return t.Port
	}
	return cfg.DstPort
}

// runOneSample is one send-and-wait. Split out of runOneProbe so its deferred
// DrainAndUnregisterFor runs at the end of EACH sample; left inside a loop in
// the caller, every sample's port would stay registered until the whole probe
// finished and the allocator would burn 5x the ports.
func runOneSample(cfg *EngineConfig, sendFd int, t Target, lib *probe.Library, probeID string, pdb *probe.ProbeDB) string {
	p, _, ok := lib.Lookup(probeID)
	if !ok {
		return "MISSING"
	}

	srcPort, ch := probe.AllocAndRegisterFor(t.IP)
	defer probe.DrainAndUnregisterFor(t.IP, srcPort, ch)

	ipid := probe.RandIPID()
	// TTL: honour -ttl when set, else the canonical 64. BuildPackets also
	// defaults 0→64, but resolve it here so the value recorded on the wire is
	// explicit.
	ttl := cfg.TTL
	if ttl == 0 {
		ttl = 64
	}
	opts := probe.BuildOptions{
		Src:     cfg.SrcIP,
		Dst:     t.IP,
		SrcPort: srcPort,
		DstPort: dstPortOf(cfg, t),
		Seq:     rand.Uint32(),
		IPID:    ipid,
		TTL:     ttl,
	}
	pkts, err := probe.BuildPackets(p, opts)
	if err != nil {
		if pdb != nil {
			pdb.RecordProbe(t.IP, t.Label, probeID, srcPort, ipid, "BUILD_ERR")
		}
		return "BUILD_ERR"
	}

	// Multi-packet probes (fragmented / overlapping) share one IP ID across
	// their fragments. Register it so an ICMP error quoting a non-first
	// fragment — which carries no TCP header, hence no source port — can
	// still be attributed back to this probe. TTL-based expiry handles
	// cleanup; a late reassembly-timeout ICMP (11/1) can arrive 30-60s
	// after WaitResp returns.
	if len(pkts) > 1 {
		probe.RegisterIPIDFor(cfg.SrcIP, t.IP, ipid, srcPort)
	}

	for i, pkt := range pkts {
		if i > 0 {
			time.Sleep(cfg.FragDelay)
		}
		if err := probe.SendRaw(sendFd, t.IP, pkt); err != nil {
			if pdb != nil {
				pdb.RecordProbe(t.IP, t.Label, probeID, srcPort, ipid, "SEND_ERR")
			}
			return "SEND_ERR"
		}
	}

	// Normalise like v3 before recording: strip the remote port to a bare
	// class label and flag (DNAT) when it differs from the port we hit.
	// (Overlap probes signal via the TCP checksum — RST-ACK vs TIMEOUT —
	// so they need no special port handling.)
	resp := probe.FmtCheckDNAT(probe.WaitResp(ch, cfg.Timeout), dstPortOf(cfg, t))
	if pdb != nil {
		pdb.RecordProbe(t.IP, t.Label, probeID, srcPort, ipid, resp)
	}
	return resp
}
