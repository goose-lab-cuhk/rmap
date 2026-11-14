// rmap — router vendor fingerprinting with ambiguous TCP/IP probes at a closed
// port. One YAML-driven probe interpreter (the probe library is in probes/)
// with two measurement modes, three packet tools and two analysis modes; see
// modes.go and `rmap help`:
//
//	rmap scan    fingerprint measurement (the campaign path, RunEngine), then
//	             TCP-wins, exclusions and fingerprints (postrun.go, classify.go)
//	rmap ttl     path survivability, TTL-limited sweep (RunTTLAttribution), then
//	             the block rate per probe (postrun.go, blockrate.go)
//	rmap list | pcap DIR | dry-run   offline: list IDs, write pcaps, hex-dump
//	rmap classify | blockrate        offline: the two analyses on saved files
//
// Usage example (one probe, one target):
//
//	sudo ./rmap scan \
//	  -probes probes \
//	  -probe F2.1.length_canonical \
//	  -target 192.0.2.10 \
//	  -port 33533 \
//	  -src 192.168.1.10 -srcmac aa:bb:cc:dd:ee:ff -gwmac 11:22:33:44:55:66 \
//	  -iface eth0
//
// `rmap dry-run -probe ID` builds the packet sequence and hex-dumps each one
// without opening raw sockets, so the YAML→bytes pipeline can be exercised on
// any OS.
package main

import (
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"proberunner/probe"
)

// flagWasSet reports whether the named flag appeared on the command line, as
// opposed to holding its zero value by default.
func flagWasSet(name string) bool {
	seen := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			seen = true
		}
	})
	return seen
}

// defaultCampaignOutPath turns "/tmp/targets.csv" into "targets.out"
// in the current working directory. Mirrors v3/main.go's outFileName.
func defaultCampaignOutPath(targetsPath string) string {
	if targetsPath == "-" {
		return "proberunner.out"
	}
	base := filepath.Base(targetsPath)
	ext := filepath.Ext(base)
	return strings.TrimSuffix(base, ext) + ".out"
}

func main() {
	rand.Seed(time.Now().UnixNano())
	mode := modeArgs() // "rmap <mode> ..." → the legacy flag for that mode
	flag.Usage = usage

	var (
		probesDir = flag.String("probes", "",
			"Directory of probe YAML files (default: the probe library built into rmap)")

		// Single-probe / dry-run mode flags
		probeID = flag.String("probe", "",
			"Probe id to send (single-shot mode, e.g. F3.4.flags_0x12_syn_ack)")
		target = flag.String("target", "",
			"Target IPv4 address (single-shot mode)")
		dryRun = flag.Bool("dry-run", false,
			"Build the packet sequence and hex-dump it; do not open raw sockets")
		listIDs = flag.Bool("list", false, "List loaded probe IDs and exit")
		pcapDir = flag.String("pcap-dir", "",
			"Write one .pcap per family to this directory (deterministic, no send) and exit")

		// Campaign mode flags (run all probes against many targets)
		targetsFile = flag.String("targets", "",
			"Target file (ip,label per line). Enables campaign mode.")
		familySel = flag.String("family", "",
			"Restrict the run to one probe family: family id (F3.4), family name (tcp_flags), "+
				"or region prefix (F4 = all F4.*). Applies to -list, -pcap-dir, -targets, and -target.")
		probeList = flag.String("probe-list", "",
			"The probes to use: a built-in set (port33533, top20ports: the paper's 22 fingerprint "+
				"probes), all, or a file of probe IDs, one per line (# comments and blanks ignored). "+
				"rmap scan picks the paper's set when none is given. The run aborts if a listed ID "+
				"is not in the library.")
		familyCheck = flag.Bool("family-check", false,
			"Smoke test: send ONE probe from each loaded family to -target and print a per-family "+
				"result table (no CSV/DB). Combine with -family to scope the sweep.")
		outPath = flag.String("out", "",
			"Streaming CSV output (default: <targets>.out)")
		dbPath = flag.String("db", "",
			"SQLite DB for late-ICMP merge (default: <out>.db). Pass -db \"\" to "+
				"disable it: at -samples N the DB holds one row per SAMPLE and "+
				"grows to many times the CSV it exists to correct.")
		finalCSV = flag.String("final-csv", "",
			"Final CSV with late ICMP merged (default: <out>.final.csv)")
		lateWait = flag.Int("late-wait", 60,
			"Seconds to wait for late ICMP after all probes finish")
		workers = flag.Int("workers", 10, "Concurrent target workers")
		pps     = flag.Int("pps", 0,
			"Max aggregate packets/sec across all workers (0 = unlimited). Each fragment counts as one packet.")
		testDelay = flag.Int("testdelay", 100,
			"Delay between probes on the same target (ms)")
		samples = flag.Int("samples", 1,
			"Sends per probe per target. >1 records every sample in the cell, "+
				"joined with '|' (e.g. RST-ACK|RST-ACK|TIMEOUT|RST-ACK|RST-ACK). "+
				"Consecutive samples are spaced by -testdelay. Costs ~N x the "+
				"runtime; 1 leaves output byte-identical to before.")
		fragDelay = flag.Int("fragdelay", 5,
			"Delay between packets within one probe (ms)")
		quiet = flag.Bool("quiet", false,
			"Suppress per-target output on stdout (CSV still written to file)")
		sentPcap = flag.String("sent-pcap", "",
			"Capture every sent IP packet to this .pcap file (works in send/campaign mode). "+
				"Records exactly what proberunner transmits on Linux.")

		// TTL-limited (tracebox-style) hop-attribution mode
		ttlBurstPace = flag.Int("ttl-burst-pace", 0,
			"In -ttl-attribution mode, fire a MUTATION's whole sweep at this many ms "+
				"per send and collect once, instead of blocking per hop. 0 = off "+
				"(block per hop). 90% of blocking-sweep time is the timeout on hops "+
				"that never answer; a burst pays it once. 50 is ~20 pps, slower than "+
				"the 24 pps the blocking sweep already reaches while hops answer. The "+
				"BASELINE always blocks — it stops at the first target reply to find N, "+
				"and a burst cannot stop.")
		ttlBurstCollect = flag.Int("ttl-burst-collect", 5000,
			"With -ttl-burst-pace, how long to wait after the last send before "+
				"resolving (ms). The slowest of 3,611 measured replies came at 640 ms, "+
				"but that is the distribution of replies that ARRIVED — it says nothing "+
				"about the ones a short window turned into a silent hop, which is "+
				"exactly the case that reads as a block. Held at 5000 for margin; the "+
				"cost is paid once per sweep, not per hop.")
		ttlPortPerProbe = flag.Bool("ttl-port-per-probe", false,
			"VALIDATION ONLY: give every probe its own source port instead of one per "+
				"target. Demux becomes exact, but the port is an ECMP hash field, so "+
				"probes to one target may take DIFFERENT paths and the baseline-vs-mutation "+
				"hop comparison stops being about the device. Use to quantify that cost on "+
				"a subset, never for a production run.")
		ttlAttribution = flag.Bool("ttl-attribution", false,
			"Enter TTL hop-attribution mode: sweep each probe at increasing TTL and "+
				"attribute its fate to the target vs an on-path middlebox (differential vs baseline).")
		maxHops = flag.Int("max-hops", 20,
			"Max TTL to sweep in -ttl-attribution mode")
		ttlOut = flag.String("ttl-out", "ttl_attribution.csv",
			"Verdict CSV output path for -ttl-attribution mode")
		ttlHops = flag.String("ttl-hops", "",
			"Per-hop trace CSV for -ttl-attribution mode (one row per TTL of every sweep; empty = don't write)")
		ttlFullSweep = flag.Bool("full-sweep", false,
			"In -ttl-attribution mode, sweep EVERY probe (skip the transparent-probe shortcut) so all probes get a full per-hop trace")
		ttlDir = flag.String("ttl-dir", "",
			"In -ttl-attribution mode, write one <ip>.csv per target: a hops×probes matrix (each probe = response+details columns). Implies -full-sweep. Empty = off.")
		ttlProbes = flag.String("ttl-probes", "",
			"In -ttl-attribution mode, sweep only these probes: a built-in set (port33533, top20ports), a file of "+
				"probe IDs, or IDs separated by commas (e.g. F5.1.count_4,F3.4.flags_0x03_fin_syn). Empty = every probe. "+
				"The F0 baseline is always swept.")
		ttlSkipFams = flag.String("ttl-skip-families", "",
			"In -ttl-attribution mode, skip every probe whose ID starts with one of "+
				"these comma-separated prefixes (e.g. F2.,F1.1). Measured on 2,393 "+
				"targets: all 109 F2 probes drew ZERO replies from any target — they "+
				"die at hop 1.7, 98.3% of them at the local border, so they measure "+
				"this vantage's source-route filtering and nothing about the target. "+
				"F1.1's 17 probes have H=0. Together 25% of the corpus at no "+
				"information cost. Applied AFTER -ttl-probes.")
		ttlReachFirst = flag.Bool("ttl-reach-first", false,
			"In -ttl-attribution mode, probe reachability BEFORE sweeping: send the "+
				"mutation at a normal TTL (-ttl-reach-samples times) and, if the target "+
				"answers with TCP, record it reached and skip the sweep entirely. Only "+
				"probes that draw no TCP reply pay for a sweep. 61.5% of pairs reached "+
				"in the measured corpus, so this removes ~55% of all sends.")
		ttlReachSamples = flag.Int("ttl-reach-samples", 3,
			"Sends per reachability probe under -ttl-reach-first. One is not enough: "+
				"~7%% of live hops answer only one of three, and a false negative here "+
				"costs a full (N+2)x3 sweep.")
		ttlReachTTL = flag.Int("ttl-reach-ttl", 64,
			"TTL for the reachability probe under -ttl-reach-first. A normal TTL, not "+
				"N+2: TTL is not in the ECMP hash so the path is identical, and this "+
				"keeps a TTL limit from confounding the reachability answer.")
		ttlSendLog = flag.String("ttl-sendlog", "",
			"In -ttl-attribution mode, log EVERY outbound send (ip,probe,ttl,ipid,sport) to this CSV so split_ttl_pcap_by_probe.py can attribute silent-hop/retry sends too (byte-complete split). Empty = don't write.")
		ttlPerIP = flag.String("ttl-perip", "",
			"In -ttl-attribution mode, write per-target <dir>/<ip>/verdict.csv + hops.csv LIVE as each target finishes (directory-per-target layout). Empty = off; use the flat -ttl-out/-ttl-hops instead.")
		ttlBase = flag.Int("ttl", 0,
			"IP TTL for normal campaign packets (0 = default 64). Ignored in -ttl-attribution mode.")
		ttlSkipAboveN = flag.Int("ttl-skip-above-n", 0,
			"TTL mode: skip a target whose baseline hop distance N exceeds this (0 = no limit). "+
				"Budget: probes x (N+2) x 3 samples must fit the 65534 IP-ID space; past it uniqueIPID returns duplicates silently.")
		ttlFragWait = flag.Int("frag-wait", 120000,
			"In -ttl-attribution mode, ms of GLOBAL grace after ALL sends across ALL targets: "+
				"fragment probes fire non-blocking, then ONE wait catches every late reassembly "+
				"ICMP (11/1) at once, each correlated back to its probe by IP-ID. 0 = disable.\n"+
				"Was 60000 on the assumption of a 60 s reassembly timer. MEASURED on 1,437 real "+
				"11/1 replies: 79.5% arrive within 60 s, 90.0% within 75 s, 99.7% within 90 s, "+
				"max 90.2 s. At 60 s, 20.5% of them landed after the grace had already resolved "+
				"and freed the pendingFrag — recorded as 'no late reply', i.e. a drop, when the "+
				"fragment had demonstrably reached a reassembler. 120000 covers the observed "+
				"maximum with margin and costs ONE extra minute for the whole run, since the "+
				"grace is paid once at the end, not per fragment.")

		// Results computed at the end of a run (the functions behind rmap classify / rmap blockrate)
		fpOut = flag.String("fingerprints", "",
			"Scan: per-IP file written at the end of a run with -probe-list: ip, label, status (TCP-wins "+
				"cells and the exclusions), fingerprint, vendor. Default <final CSV name>.fingerprints.tsv; none = skip.")
		sigPath = flag.String("signatures", "",
			"Scan: signature table (TSV with columns fingerprint and vendor); fills the vendor column of -fingerprints")
		brOut = flag.String("block-rate", "",
			"Ttl: per-probe block rate written at the end of a run, from -ttl-hops or -ttl-perip. "+
				"Default block_rate.csv beside -ttl-out; none = skip.")
		localList = flag.String("local", "",
			"Ttl: comma-separated CIDRs and IPs of the vantage point's own network and routers; "+
				"their replies never count as middle hops in -block-rate")

		// Common
		dstPort  = flag.Int("port", 80, "Destination TCP port")
		timeout  = flag.Int("timeout", 3000, "Response wait timeout (ms)")
		srcAddr  = flag.String("src", "", "Local source IP (default: detected, see -iface)")
		srcMAC   = flag.String("srcmac", "", "Local source MAC (default: detected, see -iface)")
		gwMAC    = flag.String("gwmac", "", "Gateway MAC (default: detected, see -iface)")
		iface    = flag.String("iface", "", "Network interface to send on (default: the interface of the default route; "+
			"on Linux, -iface, -src, -srcmac and -gwmac left empty are detected from the default route)")
		portBase = flag.Int("portbase", 40000, "Source-port range start")
		portEnd  = flag.Int("portend", 50000, "Source-port range end (exclusive)")
	)
	flag.Parse()
	checkMode(mode, modeFlags{
		ttl: *ttlAttribution, list: *listIDs, dryRun: *dryRun,
		pcapDir: *pcapDir, targets: *targetsFile, target: *target, probe: *probeID,
	})
	// rmap scan sends the paper's 22 fingerprint probes unless a list is named.
	if mode == "scan" && !flagWasSet("probe-list") && *probeID == "" {
		*probeList = defaultScanSet(*targetsFile)
		fmt.Fprintf(os.Stderr, "[+] probe set %s: the paper's 22 fingerprint probes (-probe-list all sends every probe)\n", *probeList)
	}
	// -ttl-probes: a built-in set, a file of probe IDs, or IDs separated by commas.
	if *ttlProbes != "" {
		ids, err := resolveTTLProbes(*ttlProbes)
		if err != nil {
			die("-ttl-probes %s: %v", *ttlProbes, err)
		}
		*ttlProbes = strings.Join(ids, ",")
	}
	// rmap ttl always keeps the per-hop output, which the block rate is computed from.
	if mode == "ttl" && *ttlHops == "" && *ttlPerIP == "" {
		*ttlHops = filepath.Join(filepath.Dir(*ttlOut), "ttl_hops.csv")
	}

	// Load the probe library first — works without root, useful for -list.
	lib, libFrom, err := loadLibrary(*probesDir)
	if err != nil {
		die("load probes: %v", err)
	}
	fmt.Fprintf(os.Stderr, "[+] loaded %d probes from %s\n", lib.Count(), libFrom)

	// -probe-list restricts to an explicit set of probe IDs. Applied before
	// -family so the two compose: the list is filtered, then optionally scoped.
	if *probeList != "" && *probeList != "all" {
		want, err := readIDList(*probeList)
		if err != nil {
			die("read -probe-list %s: %v (built-in sets: %s, all)", *probeList, err, builtinSetNames())
		}
		if w, added := withControl(want); added {
			want = w
			fmt.Fprintf(os.Stderr, "[+] -probe-list: added the control probe %s\n", baselineProbe)
		}
		filtered, kept, missing := lib.FilterByIDs(want)
		if len(missing) > 0 {
			die("-probe-list: %d of %d IDs not in the library, e.g. %v.\n"+
				"    Measuring a smaller set than intended is worse than not "+
				"running, so this is fatal.", len(missing), len(want), missing[:min(3, len(missing))])
		}
		lib = filtered
		fmt.Fprintf(os.Stderr, "[+] -probe-list %s → %d probes\n", *probeList, kept)
	}

	// Every -ttl-probes ID must be in the library; an unknown one would
	// silently measure fewer probes than asked for.
	if *ttlAttribution && *ttlProbes != "" {
		var missing []string
		for _, id := range strings.Split(*ttlProbes, ",") {
			if _, _, ok := lib.Lookup(id); !ok {
				missing = append(missing, id)
			}
		}
		if len(missing) > 0 {
			die("-ttl-probes: %d IDs are not in the library, e.g. %v (rmap list shows every ID)",
				len(missing), missing[:min(3, len(missing))])
		}
	}

	// -family scopes every downstream mode to a single family (or a
	// region prefix). Applied here so -list, -pcap-dir, and the
	// campaign/single-target runs all operate on the filtered set.
	if *familySel != "" {
		filtered, nFam, nProbes := lib.FilterByFamily(*familySel)
		if nProbes == 0 {
			die("no family matches %q (try -list, or an id like F3.4, a name like tcp_flags, or a prefix like F4)", *familySel)
		}
		lib = filtered
		fmt.Fprintf(os.Stderr, "[+] -family %q → %d famil%s, %d probes\n",
			*familySel, nFam, plural(nFam, "y", "ies"), nProbes)
	}

	if *listIDs {
		for _, id := range lib.IDs() {
			fmt.Println(id)
		}
		return
	}

	// -ttl-attribution runs through the campaign path (it needs targets + a
	// raw socket). Fail fast with a clear message if no target was given,
	// rather than falling through to the single-probe usage text.
	if *ttlAttribution && *targetsFile == "" && *target == "" {
		die("-ttl-attribution needs -target <ip> or -targets <file>")
	}

	// ── PCAP export mode ──────────────────────────────────────────
	// Build every probe deterministically and write one .pcap per
	// family (bare IP packets, LINKTYPE_RAW). No sockets, no sending —
	// works on any OS for offline inspection in Wireshark/tcpdump.
	if *pcapDir != "" {
		if err := os.MkdirAll(*pcapDir, 0o755); err != nil {
			die("create pcap dir: %v", err)
		}
		src := parseIP4(orDefault(*srcAddr, "10.0.0.1"), "src")
		dst := parseIP4(orDefault(*target, "10.0.0.2"), "target")
		fixedTS := uint32(0x40404040)
		var probeCounter uint32
		totalPkts := 0
		for _, pf := range lib.Files {
			var famPkts [][]byte
			for i := range pf.Probes {
				probeCounter++
				opts := probe.BuildOptions{
					Src: src, Dst: dst,
					SrcPort: 40001, DstPort: uint16(*dstPort),
					// Distinct IPID/Seq per probe so multi-fragment probes
					// stay grouped in Wireshark and don't cross-reassemble.
					Seq:        0x11110000 + probeCounter,
					IPID:       uint16(0x1000 + probeCounter),
					TTL:        64,
					FixedTSVal: &fixedTS,
				}
				pkts, err := probe.BuildPackets(&pf.Probes[i], opts)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[!] %s: build error: %v\n", pf.Probes[i].ID, err)
					continue
				}
				famPkts = append(famPkts, pkts...)
			}
			path := filepath.Join(*pcapDir, pf.Name+".pcap")
			if err := probe.WritePCAP(path, famPkts); err != nil {
				die("write %s: %v", path, err)
			}
			totalPkts += len(famPkts)
			fmt.Fprintf(os.Stderr, "[+] %-26s %3d probes  %4d packets  -> %s\n",
				pf.Family, len(pf.Probes), len(famPkts), path)
		}
		fmt.Fprintf(os.Stderr, "[+] wrote %d families, %d packets total to %s/\n",
			len(lib.Files), totalPkts, *pcapDir)
		return
	}

	// ── Family-check smoke test ───────────────────────────────────
	// Send ONE probe (the first) from each loaded family to -target and
	// print a per-family table. Confirms every family builds, sends, and
	// elicits a response before committing to a full campaign. Scope it
	// with -family (e.g. -family F4 -family-check sweeps the F4.* families).
	if *familyCheck {
		fillNetwork(iface, srcAddr, srcMAC, gwMAC)
		if *target == "" || *iface == "" || *srcAddr == "" || *srcMAC == "" || *gwMAC == "" {
			die("family-check requires -target, -iface, -src, -srcmac, -gwmac")
		}
		src := parseIP4(*srcAddr, "src")
		dst := parseIP4(*target, "target")
		smac := parseMAC(*srcMAC, "srcmac")
		dmac := parseMAC(*gwMAC, "gwmac")

		probe.ConfigureL2(0, smac, dmac)
		probe.ConfigureSrcIP(src)
		pRange := uint32(*portEnd) - uint32(*portBase)
		if pRange < 100 {
			die("port range too small: [%d, %d)", *portBase, *portEnd)
		}
		probe.ConfigurePorts(uint32(*portBase), pRange)
		probe.ConfigurePPS(*pps)

		socks, err := probe.OpenRawSockets(*iface)
		if err != nil {
			die("open raw sockets: %v", err)
		}
		defer socks.Close()
		probe.ConfigureL2(socks.IfaceIndex, smac, dmac)

		done := make(chan struct{})
		go probe.ListenAll(socks.SendFd, done)
		defer close(done)

		timeout := time.Duration(*timeout) * time.Millisecond
		fmt.Fprintf(os.Stderr, "[*] family-check: %d families → %s:%d\n",
			len(lib.Files), *target, *dstPort)
		fmt.Printf("%-10s %-34s %-16s %s\n", "FAMILY", "PROBE", "RESULT", "RTT")
		var responded, timeouts, errs int
		for i, pf := range lib.Files {
			if len(pf.Probes) == 0 {
				continue
			}
			if i > 0 {
				time.Sleep(time.Duration(*testDelay) * time.Millisecond)
			}
			p := &pf.Probes[0]
			raw, rtt := sendOneProbe(socks.SendFd, p, src, dst, uint16(*dstPort), timeout)
			res := probe.FmtCheckDNAT(raw, uint16(*dstPort))
			fmt.Printf("%-10s %-34s %-16s %dms\n", pf.Family, p.ID, res, rtt.Milliseconds())
			switch {
			case res == "TIMEOUT":
				timeouts++
			case strings.HasPrefix(res, "BUILD_ERR"), strings.HasPrefix(res, "SEND_ERR"), strings.HasPrefix(res, "ERROR"):
				errs++
			default:
				responded++
			}
		}
		fmt.Fprintf(os.Stderr, "[*] %d families — %d responded, %d timeout, %d build/send error\n",
			len(lib.Files), responded, timeouts, errs)
		return
	}

	// ── Campaign mode ─────────────────────────────────────────────
	// Activated by -targets <file> (many targets) or by a lone -target
	// <ip> with no -probe (one target). Runs every loaded probe — or, with
	// -family, just that family's probes — against every target via the
	// worker-pool engine.
	if *targetsFile != "" || (*target != "" && *probeID == "") {
		fillNetwork(iface, srcAddr, srcMAC, gwMAC)
		if *iface == "" || *srcAddr == "" || *srcMAC == "" || *gwMAC == "" {
			die("sending needs -iface, -src, -srcmac and -gwmac (detected automatically on Linux from the default route)")
		}
		var targets []Target
		if *targetsFile != "" {
			targets, err = ParseTargets(*targetsFile)
			if err != nil {
				die("parse targets: %v", err)
			}
			if len(targets) == 0 {
				die("no targets loaded from %s", *targetsFile)
			}
			fmt.Fprintf(os.Stderr, "[+] loaded %d targets from %s\n", len(targets), *targetsFile)
		} else {
			targets = []Target{{IP: parseIP4(*target, "target"), Label: "target", Raw: *target}}
			fmt.Fprintf(os.Stderr, "[+] single target %s (%d probes)\n", *target, lib.Count())
		}

		src := parseIP4(*srcAddr, "src")
		smac := parseMAC(*srcMAC, "srcmac")
		dmac := parseMAC(*gwMAC, "gwmac")

		probe.ConfigureL2(0, smac, dmac)
		probe.ConfigureSrcIP(src)
		pRange := uint32(*portEnd) - uint32(*portBase)
		if pRange < 100 {
			die("port range too small: [%d, %d)", *portBase, *portEnd)
		}
		probe.ConfigurePorts(uint32(*portBase), pRange)
		probe.ConfigurePPS(*pps)

		socks, err := probe.OpenRawSockets(*iface)
		if err != nil {
			die("open raw sockets: %v", err)
		}
		defer socks.Close()
		probe.ConfigureL2(socks.IfaceIndex, smac, dmac)

		if *sentPcap != "" {
			pw, err := probe.NewPcapWriter(*sentPcap)
			if err != nil {
				die("create sent-pcap %s: %v", *sentPcap, err)
			}
			probe.ConfigureSentPcap(pw)
			defer pw.Close()
			fmt.Fprintf(os.Stderr, "[+] capturing sent packets -> %s\n", *sentPcap)
		}

		// ── TTL hop-attribution mode ──────────────────────────────────
		// Reuses the campaign's target loading, L2/port config, and raw
		// socket, but runs the tracebox-style attribution instead of the
		// full probe campaign.
		if *ttlAttribution {
			cfg := &EngineConfig{
				SrcIP:           src,
				DstPort:         uint16(*dstPort),
				Workers:         *workers, // -ttl-attribution runs this many targets concurrently
				Timeout:         time.Duration(*timeout) * time.Millisecond,
				FragDelay:       time.Duration(*fragDelay) * time.Millisecond,
				TTLOutPath:      *ttlOut,
				TTLHopsPath:     *ttlHops,
				TTLFullSweep:    *ttlFullSweep,
				TTLDir:          *ttlDir,
				TTLProbeList:    *ttlProbes,
				TTLFragWait:     time.Duration(*ttlFragWait) * time.Millisecond,
				TTLPortPerProbe: *ttlPortPerProbe,
				TTLBurstPace:    time.Duration(*ttlBurstPace) * time.Millisecond,
				TTLBurstCollect: time.Duration(*ttlBurstCollect) * time.Millisecond,
				TTLSkipFamilies: splitCSV(*ttlSkipFams),
				TTLReachFirst:   *ttlReachFirst,
				TTLReachSamples: *ttlReachSamples,
				TTLReachTTL:     *ttlReachTTL,
				TTLSkipAboveN:   *ttlSkipAboveN,
				TTLSendLog:      *ttlSendLog,
				TTLPerIPDir:     *ttlPerIP,
			}
			RunTTLAttribution(cfg, socks.SendFd, targets, lib, "F0.canonical_syn", *maxHops)
			afterTTL(cfg, *brOut, *localList) // per-probe block rate from the per-hop output just written
			return
		}

		out := *outPath
		if out == "" {
			switch {
			case *targetsFile != "":
				out = defaultCampaignOutPath(*targetsFile)
			case *familySel != "":
				out = *familySel + ".out"
			default:
				out = *target + ".out"
			}
		}
		// "-db not given" and "-db given as empty" mean different things: the
		// first wants the default path, the second wants no database at all.
		// A bare `if db == ""` conflates them, so `-db ""` silently recreated
		// the DB — which at -samples 5 is ~85 GB and filled the disk mid-run.
		db := *dbPath
		if db == "" && !flagWasSet("db") {
			db = out + ".db"
		}
		final := *finalCSV
		if final == "" {
			ext := filepath.Ext(out)
			final = strings.TrimSuffix(out, ext) + ".final.csv"
		}

		cfg := &EngineConfig{
			SrcIP:        src,
			DstPort:      uint16(*dstPort),
			Workers:      *workers,
			Timeout:      time.Duration(*timeout) * time.Millisecond,
			TestDelay:    time.Duration(*testDelay) * time.Millisecond,
			FragDelay:    time.Duration(*fragDelay) * time.Millisecond,
			// Normal campaign only. -ttl-attribution does its own sampling
			// (ttlSamples per hop) and ignores this.
			Samples: *samples,
			OutPath:      out,
			DBPath:       db,
			FinalCSVPath: final,
			LateICMPWait: time.Duration(*lateWait) * time.Second,
			Quiet:        *quiet,
			TTL:          uint8(*ttlBase), // 0 → runOneProbe defaults to 64
		}
		RunEngine(cfg, socks, targets, lib)
		// Per-IP fingerprints from the run's final CSV (the streaming CSV when
		// the late-ICMP database is off, as then no final CSV is written).
		csvPath := final
		if db == "" {
			csvPath = out
		}
		afterScan(*probeList, *fpOut, *sigPath, csvPath)
		return
	}

	// ── Single-probe / dry-run mode ───────────────────────────────
	if *probeID == "" {
		fmt.Fprintln(os.Stderr,
			"usage:\n"+
				"  single-probe: rmap scan -probe <id> -target <ip> -src <ip> -srcmac <mac> -gwmac <mac>\n"+
				"  campaign:     rmap scan -targets <file> -src <ip> -srcmac <mac> -gwmac <mac> -out <path>\n"+
				"  one family:   rmap scan -family <F3.4> -target <ip> -src <ip> -srcmac <mac> -gwmac <mac>\n"+
				"                rmap scan -family <F3.4> -targets <file> -src <ip> -srcmac <mac> -gwmac <mac>\n"+
				"  survivability: rmap ttl -targets <file> -src <ip> -srcmac <mac> -gwmac <mac>\n"+
				"  dry-run:      rmap dry-run -probe <id>\n"+
				"  list:         rmap list   (add -family <F3.4> to list one family)\n"+
				"  (rmap help lists every mode and flag)")
		os.Exit(1)
	}

	p, file, ok := lib.Lookup(*probeID)
	if !ok {
		die("probe id %q not found (try -list)", *probeID)
	}
	fmt.Fprintf(os.Stderr, "[+] probe %s (from %s)\n", *probeID, file)
	fmt.Fprintf(os.Stderr, "    actions: %d  skeleton: %s\n", len(p.Actions), p.Skeleton)

	// Dry-run path: build the packet sequence, hex-dump each one, exit.
	// Uses fully deterministic seq/IPID/TSval so the same probe always
	// produces byte-identical output — this makes -dry-run usable for
	// wire-collision analysis (two probes with identical bytes are real
	// duplicates, with no run-to-run noise to normalise away).
	if *dryRun {
		src := parseIP4(orDefault(*srcAddr, "10.0.0.1"), "src")
		dst := parseIP4(orDefault(*target, "10.0.0.2"), "target")
		fixedTS := uint32(0x40404040)
		opts := probe.BuildOptions{
			Src: src, Dst: dst,
			SrcPort: 40001, DstPort: uint16(*dstPort),
			Seq: 0x11111111, IPID: 0x2222, TTL: 64,
			FixedTSVal: &fixedTS,
		}
		pkts, err := probe.BuildPackets(p, opts)
		if err != nil {
			die("build packets: %v", err)
		}
		fmt.Fprintf(os.Stderr, "[+] built %d packet(s) (dry-run)\n", len(pkts))
		for i, pkt := range pkts {
			fmt.Fprintf(os.Stderr, "── packet %d/%d (%d bytes) ─────────\n", i+1, len(pkts), len(pkt))
			hexDump(pkt)
		}
		return
	}

	fillNetwork(iface, srcAddr, srcMAC, gwMAC)
	if *target == "" || *iface == "" || *srcAddr == "" || *srcMAC == "" || *gwMAC == "" {
		die("non-dry-run mode requires -target, -iface, -src, -srcmac, -gwmac")
	}

	// Parse network identities.
	src := parseIP4(*srcAddr, "src")
	dst := parseIP4(*target, "target")
	smac := parseMAC(*srcMAC, "srcmac")
	dmac := parseMAC(*gwMAC, "gwmac")

	// Configure raw-send and listen.
	probe.ConfigureL2(0, smac, dmac) // iface index overwritten by OpenRawSockets
	probe.ConfigureSrcIP(src)

	pRange := uint32(*portEnd) - uint32(*portBase)
	if pRange < 100 {
		die("port range too small: [%d, %d)", *portBase, *portEnd)
	}
	probe.ConfigurePorts(uint32(*portBase), pRange)
	probe.ConfigurePPS(*pps)

	socks, err := probe.OpenRawSockets(*iface)
	if err != nil {
		die("open raw sockets: %v", err)
	}
	defer socks.Close()
	probe.ConfigureL2(socks.IfaceIndex, smac, dmac)

	if *sentPcap != "" {
		pw, err := probe.NewPcapWriter(*sentPcap)
		if err != nil {
			die("create sent-pcap %s: %v", *sentPcap, err)
		}
		probe.ConfigureSentPcap(pw)
		defer pw.Close()
		fmt.Fprintf(os.Stderr, "[+] capturing sent packets -> %s\n", *sentPcap)
	}

	// Start the receive loop in the background.
	done := make(chan struct{})
	go probe.ListenAll(socks.SendFd, done)
	defer close(done)

	// Reserve src port + response channel.
	srcPort, ch := probe.AllocAndRegisterFor(dst)
	defer probe.DrainAndUnregisterFor(dst, srcPort, ch)

	// Build the packet sequence.
	opts := probe.BuildOptions{
		Src:     src,
		Dst:     dst,
		SrcPort: srcPort,
		DstPort: uint16(*dstPort),
		Seq:     rand.Uint32(),
		IPID:    probe.RandIPID(),
		TTL:     64,
	}
	pkts, err := probe.BuildPackets(p, opts)
	if err != nil {
		die("build packets: %v", err)
	}
	totalBytes := 0
	for _, pkt := range pkts {
		totalBytes += len(pkt)
	}
	fmt.Fprintf(os.Stderr, "[+] built %d packet(s), %d total bytes, srcPort=%d\n",
		len(pkts), totalBytes, srcPort)

	// Send the sequence and wait for the first response (or timeout).
	// Multi-packet probes (split/insert/duplicate) are sent back-to-back
	// with a small inter-packet delay so they share an IPID lookup window.
	tSend := time.Now()
	for i, pkt := range pkts {
		if i > 0 {
			time.Sleep(2 * time.Millisecond) // small spacing for fragments
		}
		if err := probe.SendRaw(socks.SendFd, dst, pkt); err != nil {
			die("send packet %d/%d: %v", i+1, len(pkts), err)
		}
	}
	resp := probe.WaitResp(ch, time.Duration(*timeout)*time.Millisecond)
	dt := time.Since(tSend)

	// Output: one line, easy to grep / pipe.
	fmt.Printf("%s\t%s\t%s\t%dms\n", *probeID, *target, resp, dt.Milliseconds())
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func parseIP4(s, label string) [4]byte {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		die("invalid %s IPv4 address %q", label, s)
	}
	var out [4]byte
	copy(out[:], ip)
	return out
}

func parseMAC(s, label string) [6]byte {
	m, err := net.ParseMAC(s)
	if err != nil || len(m) != 6 {
		die("invalid %s MAC %q: %v", label, s, err)
	}
	var out [6]byte
	copy(out[:], m)
	return out
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// plural returns one or many depending on n (for log grammar).
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// sendOneProbe builds one probe, sends its packet(s) to dst on a fresh
// source port, and waits up to timeout for the first attributed response.
// Returns the raw response label (BUILD_ERR / SEND_ERR / TIMEOUT / a flag
// label / ICMP:*) and the round-trip time. Used by the family-check sweep.
func sendOneProbe(sendFd int, p *probe.Probe, src, dst [4]byte, dstPort uint16, timeout time.Duration) (string, time.Duration) {
	srcPort, ch := probe.AllocAndRegisterFor(dst)
	defer probe.DrainAndUnregisterFor(dst, srcPort, ch)

	ipid := probe.RandIPID()
	opts := probe.BuildOptions{
		Src: src, Dst: dst, SrcPort: srcPort, DstPort: dstPort,
		Seq: rand.Uint32(), IPID: ipid, TTL: 64,
	}
	pkts, err := probe.BuildPackets(p, opts)
	if err != nil {
		return "BUILD_ERR", 0
	}
	// Multi-packet probes need their shared IP ID registered so an ICMP
	// quoting a non-first fragment can still be attributed.
	if len(pkts) > 1 {
		probe.RegisterIPIDFor(src, dst, ipid, srcPort)
	}
	t0 := time.Now()
	for i, pkt := range pkts {
		if i > 0 {
			time.Sleep(2 * time.Millisecond)
		}
		if err := probe.SendRaw(sendFd, dst, pkt); err != nil {
			return "SEND_ERR", time.Since(t0)
		}
	}
	return probe.WaitResp(ch, timeout), time.Since(t0)
}

// hexDump prints a 16-byte-per-row hex + ASCII dump to stdout. Used by
// -dry-run so callers can eyeball the built packet without sending it.
func hexDump(b []byte) {
	for off := 0; off < len(b); off += 16 {
		end := off + 16
		if end > len(b) {
			end = len(b)
		}
		// Hex columns.
		fmt.Printf("%04x  ", off)
		for i := off; i < end; i++ {
			fmt.Printf("%02x ", b[i])
		}
		for i := end; i < off+16; i++ {
			fmt.Print("   ")
			_ = i
		}
		// ASCII column.
		fmt.Print(" |")
		for i := off; i < end; i++ {
			c := b[i]
			if c < 0x20 || c >= 0x7F {
				c = '.'
			}
			fmt.Printf("%c", c)
		}
		fmt.Println("|")
	}
}

// splitCSV turns "F2.,F1.1" into []string{"F2.", "F1.1"}, dropping blanks.
func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
