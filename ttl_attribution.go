package main

// ttl_attribution.go — TTL-limited (tracebox-style) hop-attribution mode.
//
// Goal: for every mutated probe, decide WHERE on the path its fate was
// sealed and WHO sealed it — the target itself, or an on-path middlebox —
// so we can separate genuine target behaviour from middlebox interference.
//
// Method (per target):
//
//   Phase 0 — baseline sweep. Send the canonical SYN at TTL = 1..maxHops
//     over a single fixed 5-tuple (Paris-traceroute "fixed flow": same
//     src/dst/ports so ECMP keeps one path; only the per-TTL IP-ID varies,
//     and IP-ID is not in the ECMP hash). This maps the path — which hop
//     answers at each TTL — and finds N, the TTL at which the TARGET first
//     replies. N and the baseline's per-hop record are the reference every
//     mutation is diffed against.
//
//   Phase 1 — full-TTL shortcut. Send the mutation once at TTL = N+2. If it
//     reaches the target with the SAME response the baseline got, the
//     mutation is transparent end-to-end and no sweep is needed.
//
//   Phase 2 — sweep + differential attribution. Otherwise sweep the mutation
//     1..min(N+2,maxHops) (3 samples/TTL) and compare, hop-by-hop, against
//     the baseline:
//       * reached the target      → TARGET
//       * quote rewritten vs base → REWRITE@<hop>   (a middlebox edited it)
//       * silent where base replied → drop: TARGET-DROP (at/after N) or
//                                     MIDDLEBOX@<hop> (before N)
//       * none of the above       → INCONCLUSIVE
//
// This whole file is host-agnostic (it only calls package-probe helpers),
// so it cross-compiles for the Linux testbed like the rest of the tool.

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"proberunner/probe"
)

// ttlSamples is the number of sends per TTL in a sweep. A hop counts as
// "silent" only when it fails to answer across all of them, which guards
// the drop attribution against a single lost packet.
const ttlSamples = 3

// hopSample is one individual send at a TTL (the sweep does ttlSamples of these
// per hop). Every sample's IP-ID is kept so its own late reassembly reply can be
// re-scanned in the grace — no separate late-catch fire is needed.
type hopSample struct {
	ipid uint16
	// expect is this sample's TCP key. Needed because the grace re-reads samples,
	// not hops: without it a late RST to a specific sample cannot be looked up.
	expect   uint32
	resp     string
	srcIP    string
	targeted bool
	silent   bool
	// see hopResult: which of a shadow probe's two datagrams answered, and the
	// second reply when both did.
	fromShadow bool
	shadowResp string
}

// hopResult is one TTL's outcome within a sweep. The top-level fields are the
// hop's COMBINED decision (what attribute() reads); `samples` keeps every
// individual send at this TTL (for the per-sample CSV columns and the late re-scan).
type hopResult struct {
	ttl    int    // the IP TTL this send used
	ipid   uint16 // the IP-ID of the sample that DEFINED the hop (0 if all silent)
	expect uint32 // expected ack: the key a late TCP reply to this send carries
	// Shadow-IP-ID probes (F5.9.two_streams_diff_ipid, F5.5.different_id) put a
	// SECOND datagram on the wire. fromShadow says the recorded reply answered
	// that one rather than the primary; shadowResp holds the second reply when
	// both answered. Without these the two streams are indistinguishable in the
	// output, which is the one thing those probes exist to measure.
	fromShadow bool
	shadowResp string
	resp       string      // formatted response (FmtCheckDNAT'd), or TIMEOUT/ERROR*
	srcIP      string      // IP that answered (ICMP source, or target for a TCP reply); "" if silent
	quote      []byte      // ICMP-quoted original datagram (offending IP header on), nil if none
	sent       [][]byte    // EVERY packet WE sent for this hop (rewrite reference set)
	targeted   bool        // response is target-sourced (target reached at this hop)
	silent     bool        // no answer across all samples
	samples    []hopSample // every send at this TTL (up to ttlSamples)
}

// ttlRunner carries the shared send state for one attribution run.
type ttlRunner struct {
	cfg       *EngineConfig
	sendFd    int
	hopsFile  *os.File // per-hop trace output (nil = don't write the trace)
	sendLog   *os.File // per-SEND log (ip,probe,ttl,ipid,sport) for byte-complete pcap splitting (nil = off)
	fullSweep bool     // sweep every probe (skip the Phase-1 transparent shortcut)

	// -ttl-perip: write per-target <dir>/<ip>/{verdict,hops}.csv live as each
	// target finishes. perIPStarted (guarded by outMu) tracks which files have
	// had their header written so re-opens append instead of re-headering.
	perIPDir     string
	perIPStarted map[string]bool
	fragWait     time.Duration  // wait this long for a fragment probe's late reassembly ICMP (0 = skip the late-catch)
	outMu        *sync.Mutex    // serialises writes to `of`/hopsFile across concurrent target workers
	coll         *fragCollector // shared: fragments fired non-blocking, resolved after the end-of-run grace
	// seq and tsval are pinned per target so the baseline and every mutation
	// emit the same TCP sequence number and Timestamp TSval. Both land inside
	// the datagram a router quotes back, so pinning them keeps a quote diff a
	// signal of a real on-path rewrite rather than our own per-send
	// randomisation. (The per-TTL IP-ID is deliberately left fresh — see the
	// note in oneSend.)
	seq   uint32
	tsval uint32

	// usedIPID tracks every IP-ID already spent on the CURRENT target so
	// uniqueIPID never hands out a duplicate within one target. Reset per target
	// in runTarget; accessed only from that target's goroutine (all sends are
	// sequential within a target), so it needs no lock. This keeps the
	// pcap-split key (dst,ipid) collision-free per target.
	usedIPID map[uint16]bool
	// usedSeq keeps the per-send seq/ack values distinct within a target, the
	// same contract usedIPID has. Reset per target with usedIPID.
	usedSeq map[uint32]bool
	// fragSeq holds the (seq,ack) of every NON-BLOCKING fragment send, which
	// cannot be released when the call returns — its reply may be fragWait away.
	// Released once the target is done and its frags have been resolved.
	fragSeq []([2]uint32)
	// demoted holds keys from BLOCKING sends kept alive only long enough for the
	// straggler-recovery pass at the end of this sweep. Holding them for the
	// whole target instead would leave ~20,794 keys registered, which both
	// raises the chance a middlebox-rewritten ack collides with one (2.2
	// expected per corpus, vs 0.01 when released per sweep) and costs ~8M map
	// entries across 400 workers.
	demoted []([2]uint32)
}

// RunTTLAttribution runs the TTL hop-attribution mode over every target,
// writing a verdict CSV to cfg.TTLOutPath and a one-line summary per target
// to stderr. baselineProbeID defaults to "F0.canonical_syn".
func RunTTLAttribution(cfg *EngineConfig, sendFd int, targets []Target, lib *probe.Library, baselineProbeID string, maxHops int) {
	if baselineProbeID == "" {
		baselineProbeID = "F0.canonical_syn"
	}
	baseline, _, ok := lib.Lookup(baselineProbeID)
	if !ok {
		fmt.Fprintf(os.Stderr, "[!] baseline probe %q not found (need it as the path reference); aborting\n", baselineProbeID)
		return
	}

	// Every mutation except the baseline, in corpus order — optionally
	// restricted to the -ttl-probes allowlist (comma-separated IDs).
	var allow map[string]bool
	if cfg.TTLProbeList != "" {
		allow = map[string]bool{}
		for _, id := range strings.Split(cfg.TTLProbeList, ",") {
			if id = strings.TrimSpace(id); id != "" {
				allow[id] = true
			}
		}
	}
	var mutIDs []string
	nSkipped := 0
	for _, id := range lib.IDs() {
		if id == baselineProbeID {
			continue
		}
		if allow != nil && !allow[id] {
			continue
		}
		if skipFamily(id, cfg.TTLSkipFamilies) {
			nSkipped++
			continue
		}
		mutIDs = append(mutIDs, id)
	}
	if nSkipped > 0 {
		fmt.Fprintf(os.Stderr, "[*] ttl-attribution: skipped %d probe(s) matching %v\n",
			nSkipped, cfg.TTLSkipFamilies)
	}
	if allow != nil { // warn about requested IDs that aren't in the library
		have := map[string]bool{}
		for _, id := range mutIDs {
			have[id] = true
		}
		for id := range allow {
			if !have[id] {
				fmt.Fprintf(os.Stderr, "[!] -ttl-probes: %q not found in the loaded library\n", id)
			}
		}
	}

	// Turn on ICMP-quote capture (for rewrite detection) and IP-ID-keyed hop
	// capture (so a hop's ICMP binds to its exact TTL by IP-ID, even a straggler
	// arriving after that hop's window). These are the ONLY changes to the
	// shared ICMP handler's behavior, and only this mode enables them — the
	// normal campaign leaves both off.
	probe.EnableQuoteCapture()
	probe.EnableSweepCapture()

	// The listener must be running to attribute inbound TCP/ICMP; own it here
	// (the campaign path starts its own inside RunEngine).
	done := make(chan struct{})
	go probe.ListenAll(sendFd, done)
	defer close(done)

	outPath := cfg.TTLOutPath
	if outPath == "" {
		outPath = "ttl_attribution.csv"
	}
	of, err := os.Create(outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] cannot create %s: %v\n", outPath, err)
		return
	}
	defer of.Close()
	fmt.Fprintln(of, ttlVerdictHeader)

	// Optional per-hop trace: one row per TTL of every sweep (baseline + each
	// swept mutation), so the full hop-by-hop path is recorded, not just the
	// collapsed verdict.
	var hopsFile *os.File
	if cfg.TTLHopsPath != "" {
		hf, err := os.Create(cfg.TTLHopsPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] cannot create %s: %v\n", cfg.TTLHopsPath, err)
			return
		}
		defer hf.Close()
		fmt.Fprintln(hf, ttlHopsHeader)
		hopsFile = hf
	}

	// Optional per-SEND log: one row per outbound send (every TTL sample of every
	// sweep, plus fragment fires), so split_ttl_pcap_by_probe.py can attribute the
	// un-answered silent-hop/retry sends too — a byte-complete per-probe split.
	var sendLog *os.File
	if cfg.TTLSendLog != "" {
		sf, err := os.Create(cfg.TTLSendLog)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] cannot create %s: %v\n", cfg.TTLSendLog, err)
			return
		}
		defer sf.Close()
		// ipid2 = the send's shadow IP-ID (see probe.ShadowIPIDXOR). Appended
		// last so existing positional readers of the first five columns still
		// work; the splitter picks it up by NAME (it collects ipid/ipidN).
		fmt.Fprintln(sf, "ip,probe,ttl,ipid,sport,ipid2,seq,ack")
		sendLog = sf
	}

	// Optional per-target directory layout: <dir>/<ip>/{verdict,hops}.csv, written
	// live by each worker as it finishes a target (fragment rows land after grace).
	if cfg.TTLPerIPDir != "" {
		if err := os.MkdirAll(cfg.TTLPerIPDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "[!] cannot create %s: %v\n", cfg.TTLPerIPDir, err)
			return
		}
	}

	// Per-IP matrix dir: one <ip>.csv per target (hops × probes). It needs a
	// full trace for every probe, so it implies full-sweep.
	if cfg.TTLDir != "" {
		if err := os.MkdirAll(cfg.TTLDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "[!] cannot create dir %s: %v\n", cfg.TTLDir, err)
			return
		}
	}
	fullSweep := cfg.TTLFullSweep || cfg.TTLDir != ""

	fmt.Fprintf(os.Stderr, "[*] ttl-attribution: %d targets, %d mutations each, baseline %s, maxHops %d (full-sweep=%v, hops=%q, dir=%q)\n",
		len(targets), len(mutIDs), baselineProbeID, maxHops, fullSweep, cfg.TTLHopsPath, cfg.TTLDir)

	base := &ttlRunner{
		cfg: cfg, sendFd: sendFd, hopsFile: hopsFile, sendLog: sendLog,
		fullSweep: fullSweep, fragWait: cfg.TTLFragWait,
		outMu:        &sync.Mutex{},    // shared by every worker's runner copy
		coll:         &fragCollector{}, // fragments fired non-blocking, resolved after the grace
		perIPDir:     cfg.TTLPerIPDir,
		perIPStarted: map[string]bool{}, // shared via the pointer; guarded by outMu
	}

	// Run targets concurrently. Each target is an independent flow — its own
	// source port, dst-keyed captures, and IP-ID space — so N sequential sweeps
	// overlap in wall-clock, and in particular their fragment late-catch waits
	// overlap instead of summing. Each worker takes its OWN runner copy so
	// seq/tsval are per target; the send fd, listener, and output mutex are
	// shared. -workers sets the concurrency (default 10).
	conc := cfg.Workers
	if conc < 1 {
		conc = 1
	}
	if conc > len(targets) {
		conc = len(targets)
	}
	// Per-send TCP attribution. Only this mode needs it: it pins one source port
	// per target for ECMP stability, so {dst,port} cannot tell two sends apart.
	// The campaign path takes a fresh port per probe and is left alone.
	probe.EnableTCPDemux(true)

	fmt.Fprintf(os.Stderr, "[*] ttl-attribution: %d targets, %d concurrent\n", len(targets), conc)

	// Ctrl-C must not skip Phase 2. Fragments fire non-blocking and their rows
	// are written only when the grace resolves them, so an interrupt between
	// Phase 1 and Phase 2 loses every pending fragment — sent, captured, logged
	// in sends.csv, but absent from hops.csv and verdicts.csv. That is exactly
	// what happened in round 2: the seven F6.1.*_rev probes occupy send
	// positions 502-508 of 509 and are therefore the ones most often still
	// pending, and F6.1.llong_requal_rev lost 1,407 of 2,393 targets.
	//
	// Three levels, because "wait 60s more" is not always what an interrupting
	// user wants and taking the choice away from them is how you get a kill -9:
	//
	//   1st  stop taking NEW targets, finish those in hand, run the full grace
	//   2nd  cut the grace short and resolve NOW — every fragment that did not
	//        get its window is written UNRESOLVED, which is honest: no reply yet
	//        AND none was waited for. Rows exist either way.
	//   3rd  default disposition — die. signal.Stop restores it, so a user who
	//        wants out is never trapped by a handler that swallowed the signal.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	stop, cut := make(chan struct{}), make(chan struct{})
	go func() {
		<-sigCh
		fmt.Fprintln(os.Stderr, "[*] ttl-attribution: interrupt — finishing the "+
			"targets in hand, then the fragment grace so no rows are lost. "+
			"Interrupt again to cut the grace short (rows still written).")
		close(stop)
		<-sigCh
		fmt.Fprintln(os.Stderr, "[*] ttl-attribution: grace cut short — resolving now")
		close(cut)
		signal.Stop(sigCh) // a third one kills, as it normally would
	}()

	work := make(chan Target)
	var wg sync.WaitGroup
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range work {
				select {
				case <-stop:
					return
				default:
				}
				tr := *base // per-target copy: own seq/tsval; shares fd, files, outMu
				tr.seq, tr.tsval = rand.Uint32(), rand.Uint32()
				tr.usedIPID, tr.usedSeq = nil, nil // per-target ID spaces
				tr.runTarget(of, t, baseline, baselineProbeID, mutIDs, lib, maxHops)
			}
		}()
	}
	for _, t := range targets {
		select {
		case <-stop:
		case work <- t:
			continue
		}
		break
	}
	close(work)
	wg.Wait()

	// Phase 2 — grace. Every fragment was fired non-blocking during Phase 1, so
	// all their reassembly timers ran concurrently; ONE wait now catches every
	// late reply (not one per fragment). Phase 3 — resolve each by IP-ID, write
	// its row + hops, and finish any pivot whose fragment columns it completes.
	pend := base.coll.take()
	if len(pend) > 0 {
		fmt.Fprintf(os.Stderr, "[*] ttl-attribution: %d fragment(s) fired non-blocking; grace %s for late replies...\n",
			len(pend), base.fragWait)
		select {
		case <-time.After(base.fragWait):
		case <-cut:
		}
		base.drainReadyFrags(of, pend, nil, true) // force: resolve whatever we have
		// Now safe: every read of these entries has happened.
		seen, unread := map[[4]byte]bool{}, 0
		kinds := map[string]int{}
		for _, pf := range pend {
			if seen[pf.t.IP] {
				continue
			}
			seen[pf.t.IP] = true
			n, byKind := probe.ReapSweepICMP(pf.t.IP)
			unread += n
			for k, v := range byKind {
				kinds[k] += v
			}
		}
		if unread > 0 {
			fmt.Fprintf(os.Stderr, "[*] ttl-attribution: %d ICMP received and keyed but never read across %d graced target(s): %v\n",
				unread, len(seen), kinds)
		}
	}

	of.Sync()
	if n := IPIDFallbackCount(); n > 0 {
		fmt.Fprintf(os.Stderr, "[!] ttl-attribution: %d IP-ID(s) issued WITHOUT a uniqueness "+
			"check — some replies may be bound to the wrong send. Lower -ttl-skip-above-n.\n", n)
	}
	fmt.Fprintf(os.Stderr, "[*] ttl-attribution: wrote %s\n", outPath)
}

// ── Non-blocking fragment late-catch (end-of-run grace) ─────────────────────
//
// A fragment's true answer is a ~30s-late reassembly ICMP. Rather than BLOCK
// per fragment (the waits stack: 3 fragments = 3×30s), we fire the full-TTL
// send, register its IP-ID, and record it here WITHOUT waiting. Every
// fragment's reassembly timer then runs concurrently; after ALL sends across
// ALL targets finish, ONE grace window (-frag-wait) catches every late reply —
// correlated back by IP-ID from the sweep capture — and we resolve them in a
// single pass. The 30s is paid once for the whole run, not once per fragment.

type fragCollector struct {
	mu      sync.Mutex
	pending []*pendingFrag
}

func (c *fragCollector) add(pf []*pendingFrag) {
	c.mu.Lock()
	c.pending = append(c.pending, pf...)
	c.mu.Unlock()
}

func (c *fragCollector) take() []*pendingFrag {
	c.mu.Lock()
	out := c.pending
	c.pending = nil
	c.mu.Unlock()
	return out
}

// pendingFrag is a fragment whose full-TTL send is out but whose late reply we
// have not waited for. Resolved after the grace via its IP-ID.
type pendingFrag struct {
	t       Target
	probeID string
	ipid    uint16
	// expect is the ack a late TCP reply to the full-TTL fire carries. The ICMP
	// key (ipid) and this are complementary, not alternatives: a reassembly 11/1
	// quotes our header and is found by ipid; a target RST carries no IP-ID of
	// ours and is findable ONLY here. Without it a fragment that reassembled and
	// drew a RST resolved as "no late reply" — silence, i.e. a block.
	expect uint32
	// keys are this fragment's (expect, ack) registrations, held past the
	// per-target release because its reply has not arrived yet. The fragment
	// owns them: whoever resolves it frees them, which is the only way the
	// end-of-run collector can — it runs on `base`, not on the per-target copy
	// whose fragSeq slice went out of scope when runTarget returned.
	keys     [][2]uint32
	ttlFull  int
	N        int
	baseResp string
	shadow   bool // probe.EmitsShadowIPID: its shadow IP-ID is reserved, so
	//                      takeHopICMP may safely fall back to that key
	sweptTgt bool        // the sweep already showed it reach the target region
	hops     []hopResult // sweep hops; the late reply is appended on resolve
	// blindSweep: a non-first-fragment-only probe. It swept like everything else,
	// but silence at a hop is RFC 1812 4.3.2.7 behaviour rather than a drop, so
	// resolveFrag must localise from late replies only and never turn expected
	// silence into a MIDDLEBOX@ verdict.
	blindSweep bool
	// Sweep verdict, carried into the grace: kept when no late reply arrives, or
	// OVERTURNED to TARGET when a late target reply proves the packet reached.
	svVerdict string
	svHop     int
	svHopIP   string
	svDetail  string
	pivot     *deferredPivot // the target's matrix, written once all its fragments resolve (nil if -ttl-dir off)
	// firedAt is when the fragment went on the wire. Its late reply is already
	// being filed into sweepHits by the async receiver, so this is only a READ
	// deadline: the fragment is resolvable at firedAt+fragWait, and draining it
	// then (rather than at end-of-run) is what bounds pendingFrag memory by the
	// fragment rate instead of the run total. See drainReadyFrags.
	firedAt time.Time
}

// deferredPivot is a target's per-IP matrix held back until its pending
// fragments resolve (their columns need the late replies).
type deferredPivot struct {
	t          Target
	probeOrder []string
	probeHops  map[string][]hopResult
	remaining  int
}

// uniqueIPID returns a fresh random IP-ID not yet used for the CURRENT target.
// The 16-bit space (65534 usable) dwarfs the per-target send count (~850 for the
// 15-probe set, ~27k even for the full 509 under full-sweep), so a couple of
// re-rolls always find a free value. The IP-ID stays random (it is not in the
// ECMP hash, so the pinned path is unperturbed) while being unique within the
// target — which makes the pcap-split key (dst,ipid) collision-free, so an ICMP
// error (whose quote preserves the IP-ID but NOT the sweep TTL) can never be
// mis-attributed between two same-target probes. If the space is somehow
// exhausted we accept a repeat rather than spin forever.
//
// withShadow says this probe ALSO puts id^probe.ShadowIPIDXOR on the wire, so
// the pair must be reserved together — otherwise a later send could draw the
// shadow and two sends to one target would share an IP-ID (324 such collisions
// in the 15-probe/120-target run before this was fixed). XOR is an involution,
// so claiming the pair also stops a later id whose OWN shadow would hit this one.
//
// Only probe.EmitsShadowIPID probes need it — 2 of 509. Claiming a pair for
// every probe is safe but doubles consumption: at 509 probes x 32 hops x 3
// samples that is 98k IP-IDs (149% of the space, guaranteed exhaustion) versus
// 49k (75%) when only the two real emitters claim one.

// wireSeqAck reads the seq/ack actually present in a built packet. A probe whose
// own actions set tcp.ack (F3.9.ack_set_no_flag, F3.9.consistent) overwrites the
// value BuildOptions asked for, and F3.9.consistent exists precisely to check
// that the receiver echoes it into RST.seq — so registering what we INTENDED
// would miss exactly the replies that probe is designed to elicit. Returns
// (0,0) for a non-first fragment, which carries no TCP header.
// wireCandidates returns every (expectedAck, ack) a send could legitimately draw.
//
// Normally one: the offset-0 fragment carries the TCP header, and its seq plus
// the sequence space the segment occupies is what the peer acknowledges.
//
// F5.4.len_5 is the exception. It cuts the header after 5 bytes and sends the
// remainder ALSO at offset 0, so both fragments assert bytes 0-4 and which one
// survives is the target's overlap policy — the very thing the probe tests.
// Registering only one candidate would miss whichever half the target kept.
// Scanning every offset-0 fragment with a full header covers it without naming
// the probe, and which candidate matches is itself the measurement.
func wireCandidates(pkts [][]byte) (cands [][2]uint32) {
	seen := map[uint32]bool{}
	for _, pkt := range pkts {
		s, a, c := wireSeqAck(pkt)
		if s == 0 || seen[s+c] {
			continue
		}
		seen[s+c] = true
		cands = append(cands, [2]uint32{s + c, a})
	}
	return cands
}

func wireSeqAck(pkt []byte) (seq, ack, consumed uint32) {
	if len(pkt) < 20 {
		return 0, 0, 0
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) < ihl+20 {
		return 0, 0, 0
	}
	if binary.BigEndian.Uint16(pkt[6:8])&0x1FFF != 0 { // fragment offset != 0
		return 0, 0, 0
	}
	seq = binary.BigEndian.Uint32(pkt[ihl+4 : ihl+8])
	ack = binary.BigEndian.Uint32(pkt[ihl+8 : ihl+12])

	// Sequence space this segment occupies, which is what the peer will
	// acknowledge: SYN and FIN each take one, and payload takes its length.
	// Computing it EXACTLY beats guessing a window. Measured on 74,307 ACK-set
	// replies the offsets are +1 (96.27%, SYN), +0 (2.25%, flags only), +2
	// (0.47%, SYN+FIN) and then +9/+17/+21 (1.02%) — the last three are
	// tcp_payload_on_syn probes carrying 8/16/20 bytes, which a +-2 or even a
	// +-3 window misses entirely. An exact expected-ack also removes any need to
	// space seq values apart: two sends collide only on an exact equality, which
	// uniqueSeq already prevents.
	flags := pkt[ihl+13]
	if flags&0x02 != 0 { // SYN
		consumed++
	}
	if flags&0x01 != 0 { // FIN
		consumed++
	}
	totLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totLen > len(pkt) {
		totLen = len(pkt)
	}
	dataOfs := int(pkt[ihl+12]>>4) * 4
	if dataOfs >= 20 && totLen > ihl+dataOfs {
		consumed += uint32(totLen - ihl - dataOfs)
	}
	return seq, ack, consumed
}

// uniqueSeq returns a fresh 32-bit value not yet used for the CURRENT target.
// At 32 bits over ~15,800 sends a random draw collides with probability ~1e-5,
// but the check is free and a collision would silently merge two sends.
//
// This replaces the per-TARGET r.seq for the value put on the wire. r.seq stays
// as the quote-comparison reference: quoteRewritten compares an ICMP quote to
// THAT SEND's own bytes, so a varying seq does not create false rewrites — only
// cross-probe quote diffing needs bytes 24..27 masked.
func (r *ttlRunner) uniqueSeq() uint32 {
	if r.usedSeq == nil {
		r.usedSeq = make(map[uint32]bool)
	}
	// The registered key is seq + consumed, not seq — so making seq unique is not
	// enough. Two sends at X and X+1, one carrying SYN (consumes 1) and one
	// carrying flags only (consumes 0), both register X+1 and a reply matches
	// whichever was found first. Measured consumed values are 0,1,2,9,17,21, so
	// rejecting any value within 21 of a claimed one makes the KEY unique, which
	// is the property the demux actually needs. ~1,500 sends a target: 43 lookups
	// per claim, and the map still holds one entry per send.
	const span = 21
	free := func(v uint32) bool {
		for d := -span; d <= span; d++ {
			if r.usedSeq[v+uint32(d)] {
				return false
			}
		}
		return true
	}
	for i := 0; i < 64; i++ {
		v := rand.Uint32()
		if v == 0 || !free(v) {
			continue
		}
		r.usedSeq[v] = true
		return v
	}
	v := rand.Uint32() | 1
	r.usedSeq[v] = true
	return v
}

func (r *ttlRunner) uniqueIPID(withShadow bool) uint16 {
	if r.usedIPID == nil {
		r.usedIPID = make(map[uint16]bool)
	}
	claim := func(id uint16) uint16 {
		r.usedIPID[id] = true
		if withShadow {
			r.usedIPID[id^probe.ShadowIPIDXOR] = true
		}
		return id
	}
	for i := 0; i < 64; i++ {
		id := probe.RandIPID()
		if r.usedIPID[id] {
			continue
		}
		if withShadow && r.usedIPID[id^probe.ShadowIPIDXOR] {
			continue
		}
		return claim(id)
	}
	// 64 misses. The value below is claimed WITHOUT a uniqueness check, so it may
	// duplicate a live send — and a duplicate IP-ID does not lose a reply, it
	// binds it to the WRONG send. That is invisible in the output, which is why
	// it is counted and reported rather than left to the occupancy arithmetic.
	//
	// Measured on 60 targets: 1,315,830 IDs issued, 0 duplicates, peak occupancy
	// 60.5% (0.605^64 = 2e-14). At the 80% that -ttl-skip-above-n 30 permits it
	// is 6e-7, ~2 per full run. Non-zero, hence the counter.
	atomic.AddUint64(&ipidFallbacks, 1)
	return claim(probe.RandIPID())
}

// ipidFallbacks counts unchecked IP-ID claims across the whole run.
var ipidFallbacks uint64

// IPIDFallbackCount reports how many IP-IDs were issued without a uniqueness
// check. Any non-zero value means some replies may be bound to the wrong send;
// lower -ttl-skip-above-n to reduce occupancy.
func IPIDFallbackCount() uint64 { return atomic.LoadUint64(&ipidFallbacks) }

// startFrag handles a fragment probe in Phase 1 WITHOUT blocking. If the sweep
// (first-fragment probes only) already gives a definitive verdict — reached the
// target, or a hop rewrote/rejected it en route — it's returned resolved.
// Otherwise the full-TTL send is fired and a pendingFrag returned for the grace
// to resolve by IP-ID.
func (r *ttlRunner) startFrag(t Target, targetStr string, p *probe.Probe, id string, sweepBlind bool, baseHops []hopResult, N int, baseResp string, maxHops int, port uint16, ch chan string) (resolved bool, verdict string, hop int, hopIP, detail string, hops []hopResult, pf *pendingFrag) {
	dst := t.IP
	ttlFull := N + 2
	if ttlFull > maxHops {
		ttlFull = maxHops
	}

	// PHASE 1 for fragment probes too. There is no reason to exempt them: a TCP
	// reply to a fragmented send is STRONGER proof of delivery than any single
	// packet gives, because it means the target reassembled the set, ran it up its
	// TCP stack, and answered. Nothing is left for a sweep to localise, and no
	// pendingFrag is needed either — the grace exists for the case where the only
	// answer is a 60-90 s reassembly ICMP, and a prompt RST is not that case.
	//
	// 51.1% of fragment pairs reach, and their sweep is 46 sends at the mean N of
	// 13.3, so this is 4,542,500 sends -> 2,516,118 across the corpus.
	//
	// The ones whose real answer IS the late 11/1 draw nothing within the 3 s
	// window and fall through to the sweep exactly as before, costing 3 extra
	// sends. The fresh port is safe here: reassembly is keyed on
	// (src, dst, proto, IP-ID), not on the port.
	if r.cfg.TTLReachFirst {
		n := r.cfg.TTLReachSamples
		if n <= 0 {
			n = ttlSamples
		}
		if ok, h := r.reachable(dst, targetStr, p, n); ok {
			v := "TARGET"
			if h.resp == baseResp {
				v = "TRANSPARENT"
			}
			return true, v, r.cfg.TTLReachTTL, targetStr,
				h.resp + " (reach-first, no sweep)", []hopResult{h}, nil
		} else if h.resp == "BUILD_ERR" || h.resp == "SEND_ERR" {
			return true, h.resp, 0, "", "probe did not build/send", []hopResult{h}, nil
		}
	}

	if !sweepBlind {
		if r.cfg.TTLBurstPace > 0 {
			hops = r.sweepBurst(dst, targetStr, p, ttlFull, ttlSamples, port,
				r.cfg.TTLBurstPace, r.cfg.TTLBurstCollect)
		} else {
			hops = r.sweep(dst, targetStr, p, ttlFull, ttlSamples, port, ch)
		}
		verdict, hop, hopIP, detail = attribute(baseHops, hops, N, targetStr)
		// No separate late-catch fire: the sweep's own TTL≥N samples already
		// reached the target, so re-scanning EVERY sample's IP-ID in the grace
		// catches the late reassembly 11/1 — which can CONFIRM or OVERTURN this
		// sweep verdict (a silence-based drop/middlebox that actually got through).
		pf = &pendingFrag{
			t: t, probeID: id, ttlFull: ttlFull, N: N, baseResp: baseResp, hops: hops,
			firedAt:   time.Now(),
			shadow:    probe.EmitsShadowIPID(p),
			sweptTgt:  verdict == "TARGET-DROP",
			svVerdict: verdict, svHop: hop, svHopIP: hopIP, svDetail: detail,
		}
		return false, "", 0, "", "", hops, pf
	}
	// A non-first-fragment-only probe runs the SAME blocking sweep as every other
	// probe: TTL 1..ttlFull, ttlSamples per hop, the full -timeout per send. One
	// send path, one wait rule, no special case.
	//
	// It used to fire non-blocking per TTL on the argument that a conforming router
	// emits no 11/0 for offset != 0 (RFC 1812 4.3.2.7), so waiting was wasted. Two
	// measurements say waiting is not wasted:
	//   - 13.7% of routers (45 of 329) violate that MUST NOT, and their 11/0
	//     arrives promptly — all 299 observed within 1 s, median 0.254 s.
	//   - the remaining replies are 11/1 at 60-90 s, which NO per-hop wait can
	//     catch and which the grace resolves by IP-ID regardless.
	// So a uniform wait costs the second group nothing it was ever going to get,
	// and buys the first group inline. Consistency is worth more than the seconds.
	//
	// The verdict is still deferred, and resolveFrag still localises the
	// reassembler as the LOWEST TTL that eventually answers — that logic is
	// unchanged, it just reads hops the blocking sweep recorded instead of hops a
	// non-blocking fire recorded.
	if r.cfg.TTLBurstPace > 0 {
		hops = r.sweepBurst(dst, targetStr, p, ttlFull, ttlSamples, port,
			r.cfg.TTLBurstPace, r.cfg.TTLBurstCollect)
	} else {
		hops = r.sweep(dst, targetStr, p, ttlFull, ttlSamples, port, ch)
	}
	// attribute() is NOT consulted here. For this probe silence at a hop is the
	// RFC-mandated behaviour, not evidence of a drop, so a differential verdict
	// would read expected silence as MIDDLEBOX@. blindSweep tells resolveFrag to
	// localise from late replies only and otherwise say INCONCLUSIVE.
	pf = &pendingFrag{
		t: t, probeID: id, ttlFull: ttlFull, N: N, baseResp: baseResp, hops: hops,
		blindSweep: true,
		shadow:     probe.EmitsShadowIPID(p),
		firedAt:    time.Now(),
	}
	return false, "", 0, "", "", hops, pf
}

// resolveFrag turns a pending fragment into its final verdict after the grace,
// reading its late reply from the IP-ID-keyed capture. Its SOURCE decides:
// target => TARGET, an on-path node => MIDDLEBOX, nothing => TARGET-DROP (if the
// sweep showed it reached the target) or INCONCLUSIVE.
func (r *ttlRunner) resolveFrag(pf *pendingFrag) (verdict string, hop int, hopIP, detail string, hops []hopResult) {
	targetStr := net.IP(pf.t.IP[:]).String()
	if pf.blindSweep {
		return r.resolveBlind(pf, targetStr)
	}
	// sweepBlind single-fire path (no sweep verdict): attribute from its one late reply.
	if pf.svVerdict == "" {
		lh := hopResult{ttl: pf.ttlFull, ipid: pf.ipid, expect: pf.expect, silent: true}
		if !takeHopICMP(&lh, pf.t.IP, pf.ipid, targetStr, pf.shadow) {
			// No late ICMP. A late TCP reply is keyed separately and is the
			// STRONGER evidence: a RST can only come from a host that reassembled
			// the fragments and ran them up its TCP stack.
			if resp, hit := r.takeTCPHit(pf.t.IP, pf.expect); hit {
				lh.resp, lh.srcIP, lh.targeted, lh.silent = resp, targetStr, true, false
			}
		}
		hops = append(pf.hops, lh)
		verdict, hop, hopIP, detail = attributeFragLate(lh, pf.ttlFull, targetStr, pf.baseResp, r.fragWait, pf.sweptTgt)
		return
	}

	// Non-sweepBlind: re-scan EVERY still-silent sample of EVERY hop for a late
	// reassembly reply. The lowest TTL that now shows a TARGET-sourced reply
	// proves the packet reached the target — no dedicated late-catch fire needed.
	lateTTL, otherTTL := 0, 0
	var lateResp, lateSrc, otherResp, otherSrc string
	for hi := range pf.hops {
		for si := range pf.hops[hi].samples {
			if !pf.hops[hi].samples[si].silent {
				continue
			}
			if recoverSample(&pf.hops[hi], si, pf.t.IP, pf.hops[hi].samples[si].ipid, targetStr, pf.shadow) {
				s := pf.hops[hi].samples[si]
				if s.targeted {
					if lateTTL == 0 { // first (lowest-TTL) target reply = the target's hop
						lateTTL, lateResp, lateSrc = pf.hops[hi].ttl, s.resp, s.srcIP
					}
				} else if otherTTL == 0 { // first non-target late reply (e.g. a middlebox 11/1)
					otherTTL, otherResp, otherSrc = pf.hops[hi].ttl, s.resp, s.srcIP
				}
			}
		}
	}
	hops = pf.hops

	// A late TARGET reply OVERTURNS a silence-based "didn't reach" verdict.
	if lateTTL != 0 && fragOverturnable(pf.svVerdict) {
		return "TARGET", lateTTL, targetStr,
			fmt.Sprintf("target-sourced %s @ttl=%d (late reply overturns sweep %s)", lateResp, lateTTL, pf.svVerdict), hops
	}
	// Otherwise keep the sweep verdict, noting whatever late reply arrived (target OR middlebox).
	detail = pf.svDetail
	switch {
	case lateTTL != 0:
		detail += fmt.Sprintf(" | late target reply @ttl=%d from %s", lateTTL, lateSrc)
	case otherTTL != 0:
		detail += fmt.Sprintf(" | late reply @ttl=%d: %s from %s", otherTTL, otherResp, otherSrc)
	default:
		detail += " | no late reply"
	}
	return pf.svVerdict, pf.svHop, pf.svHopIP, detail, hops
}

// fragOverturnable reports whether a sweep verdict (a "didn't reach the target"
// inference) can be overturned to TARGET by a late target-sourced reply. Active
// findings — a prompt TARGET, a REWRITE, a TRANSPARENT pass — are not overturned.
func fragOverturnable(v string) bool {
	return v == "TARGET-DROP" || v == "INCONCLUSIVE" || strings.HasPrefix(v, "MIDDLEBOX@")
}

// resolveBlind resolves a non-first-fragment-only probe that swept normally.
//
// The localisation is unchanged from the old non-blocking path: the FIRST
// (lowest) TTL that answers locates the reassembler — the target's own 11/1, or a
// middlebox that reassembled and rejected. A conforming router before it stays
// silent (RFC 1812 4.3.2.7), so the silent->reply transition IS the hop.
//
// What differs from every other probe: silence here is the SPECIFIED behaviour,
// not evidence. attribute() is never consulted, so no hop can be blamed for being
// quiet, and with nothing at any TTL the answer is INCONCLUSIVE rather than a
// manufactured MIDDLEBOX@.
func (r *ttlRunner) resolveBlind(pf *pendingFrag, targetStr string) (verdict string, hop int, hopIP, detail string, hops []hopResult) {
	// Re-read every still-silent sample by IP-ID. This is what catches the 11/1 at
	// 60-90 s that no per-hop wait could: recordSweepICMP filed it on arrival, and
	// the key is still this send's.
	for hi := range pf.hops {
		for si := range pf.hops[hi].samples {
			if !pf.hops[hi].samples[si].silent {
				continue
			}
			if recoverSample(&pf.hops[hi], si, pf.t.IP, pf.hops[hi].samples[si].ipid, targetStr, pf.shadow) {
				continue
			}
			if resp, ok := r.takeTCPHit(pf.t.IP, pf.hops[hi].samples[si].expect); ok {
				recoverTCPSample(&pf.hops[hi], si, resp, targetStr)
			}
		}
	}
	hops = pf.hops
	for _, h := range hops {
		if h.silent {
			continue
		}
		if h.targeted {
			return "TARGET", h.ttl, targetStr,
				fmt.Sprintf("reassembly reply @ttl=%d: %s (non-first-fragment probe)", h.ttl, h.resp), hops
		}
		if strings.HasPrefix(h.resp, "ICMP:") && !strings.HasPrefix(h.resp, "ICMP:11/0") {
			return "MIDDLEBOX@" + h.srcIP, h.ttl, h.srcIP,
				fmt.Sprintf("reassembled+rejected @ttl=%d: %s", h.ttl, icmpKind(h.resp)), hops
		}
	}
	return "INCONCLUSIVE", pf.ttlFull, "",
		"non-first fragment; silent at all TTLs — RFC 1812 4.3.2.7 forbids en-route ICMP, so silence is not evidence of a drop", hops
}

// runTarget executes the three-phase attribution for one target and streams
// its verdict rows to of.
func (r *ttlRunner) runTarget(of *os.File, t Target, baseline *probe.Probe, baselineID string, mutIDs []string, lib *probe.Library, maxHops int) {
	targetStr := net.IP(t.IP[:]).String()

	// Fresh per-target IP-ID ledger so uniqueIPID hands out values unique within
	// this target — keeps the (dst,ipid) pcap-split key collision-free.
	r.usedIPID = make(map[uint16]bool)

	// One (port, ch) for the ENTIRE target — baseline AND every mutation share
	// it, so all sweeps pin the SAME ECMP path and their per-TTL hops line up
	// (the drop differential compares mutation-vs-baseline at each hop). All
	// sweeps run sequentially with draining between sends, so reuse is safe.
	// One port for the whole target is what pins the ECMP path, so a difference
	// between two probes is the device's behaviour and not two different routes.
	// -ttl-port-per-probe swaps it for a fresh port per probe: demux becomes
	// exact (a stale reply lands on an unregistered port and is dropped) at the
	// cost of that guarantee. Measured across two runs of 120 targets, 118 got a
	// different port and 59 then took a materially different path — and when
	// paths diverge, 31% of the time into a different /16. Validation only.
	port, ch := probe.AllocAndRegisterStableFor(t.IP)
	basePort := port
	defer func() { probe.DrainAndUnregisterFor(t.IP, port, ch) }()
	perProbePort := r.cfg.TTLPortPerProbe

	// ── Phase 0: baseline sweep ──────────────────────────────────────
	baseHops := r.sweep(t.IP, targetStr, baseline, maxHops, ttlSamples, port, ch)
	r.writeHops(t, baselineID, baseHops)
	N, baselineTargetResp := targetTTL(baseHops)
	if N == 0 {
		// No target reply within maxHops — path is broken or the target is
		// dark. Record one row and skip its mutations (nothing to diff against).
		r.emitRow(of, t, baselineID, "UNREACHABLE", 0, "", 0, "no baseline target reply within maxHops")
		fmt.Fprintf(os.Stderr, "[ttl] %-15s (%s): UNREACHABLE (no baseline reply within %d hops)\n",
			targetStr, t.Label, maxHops)
		return
	}

	// Too deep for the per-target IP-ID budget: every mutation would sweep N+2
	// hops x ttlSamples, and uniqueIPID has only 65,534 values per target. Past
	// the limit it exhausts its retries and returns DUPLICATES with no warning,
	// which corrupts both ICMP correlation and the pcap split. Record the target
	// as an explicit exclusion (so the skip RATE is measurable and reportable)
	// rather than measuring it badly.
	if lim := r.cfg.TTLSkipAboveN; lim > 0 && N > lim {
		r.emitRow(of, t, baselineID, "SKIPPED_DEEP", 0, "", N,
			fmt.Sprintf("N=%d exceeds -ttl-skip-above-n=%d (IP-ID budget)", N, lim))
		fmt.Fprintf(os.Stderr, "[ttl] %-15s (%s): SKIPPED_DEEP (N=%d > %d)\n", targetStr, t.Label, N, lim)
		return
	}

	// Collect per-probe hop traces for the optional per-IP matrix (baseline
	// first, then mutations in corpus order → column order in the CSV).
	var probeOrder []string
	var probeHops map[string][]hopResult
	if r.cfg.TTLDir != "" {
		probeOrder = []string{baselineID}
		probeHops = map[string][]hopResult{baselineID: baseHops}
	}

	// TTL used for fragment build/detection (constant per target).
	ttlFull := N + 2
	if ttlFull > maxHops {
		ttlFull = maxHops
	}

	// Verdict tally for the per-target summary line.
	tally := map[string]int{}
	var pending []*pendingFrag
	for _, id := range mutIDs {
		// Free any fragment whose deadline has passed before starting the next
		// probe — this is the drain that keeps pendingFrag memory O(rate).
		pending = r.drainReadyFrags(of, pending, tally, false)

		p, _, ok := lib.Lookup(id)
		if !ok {
			continue
		}

		if perProbePort {
			// Release the PREVIOUS probe's port before taking the next. This used
			// to `defer` inside the loop, so every port lived until the target
			// finished: 382 probes x 2,000 workers = 764,000 ports out of a
			// 10,000 range. The flag is validation-only and was presumably never
			// run wide enough to exhaust it.
			if port != basePort {
				probe.DrainAndUnregisterFor(t.IP, port, ch)
			}
			port, ch = probe.AllocAndRegisterFor(t.IP)
		}

		// Fragments fire non-blocking — their ~30s reassembly reply is caught in
		// the end-of-run grace; everything else resolves inline.
		if r.fragWait > 0 {
			if frag, sweepBlind := r.fragProfile(p, t.IP, port, ttlFull); frag {
				resolved, verdict, decidedHop, hopIP, detail, hops, pf := r.startFrag(t, targetStr, p, id, sweepBlind, baseHops, N, baselineTargetResp, maxHops, port, ch)
				if resolved {
					r.emitRow(of, t, id, verdict, decidedHop, hopIP, N, detail)
					r.writeHops(t, id, hops)
					tally[verdictClass(verdict)]++
				} else {
					pending = append(pending, pf)
				}
				if r.cfg.TTLDir != "" {
					probeOrder = append(probeOrder, id)
					probeHops[id] = hops // final if resolved; placeholder if pending (filled at resolve)
				}
				continue
			}
		}

		verdict, decidedHop, hopIP, detail, hops := r.classifyMutation(t.IP, targetStr, p, baseHops, N, baselineTargetResp, maxHops, port, ch)
		r.emitRow(of, t, id, verdict, decidedHop, hopIP, N, detail)
		r.writeHops(t, id, hops)
		tally[verdictClass(verdict)]++
		if r.cfg.TTLDir != "" {
			probeOrder = append(probeOrder, id)
			probeHops[id] = hops
		}
	}
	of.Sync()

	// Final drain: resolve everything whose deadline has already passed. Only
	// fragments fired in this target's last fragWait can still be waiting — with
	// probes ~137s apart that is ~1, so the shared collector now holds a couple
	// of stragglers per target instead of all 43.
	pending = r.drainReadyFrags(of, pending, tally, false)

	// The non-blocking registrations for this target have served their purpose
	// once its fragments are resolved (or handed to the shared collector, which
	// resolves them in the grace against entries that are still live because the
	// runner copy outlives the loop).
	// Every TCP key a pending fragment might still need. They live in the SAMPLES
	// now (oneSend demoted them there), not in pf.expect — that field was only
	// ever set by the deleted non-blocking path, so building `hold` from it left
	// it empty and released the keys of fragments the grace had yet to resolve.
	hold := make(map[uint32]bool)
	owner := make(map[uint32]*pendingFrag)
	for _, pf := range pending {
		if pf.expect != 0 {
			hold[pf.expect] = true
			owner[pf.expect] = pf
		}
		for hi := range pf.hops {
			for _, sm := range pf.hops[hi].samples {
				if sm.expect != 0 {
					hold[sm.expect] = true
					owner[sm.expect] = pf
				}
			}
		}
	}
	for _, k := range r.releaseDemoted(t.IP, hold) {
		if pf := owner[k[0]]; pf != nil {
			pf.keys = append(pf.keys, k) // freed by whoever resolves it
		} else {
			probe.UnregisterTCPFrag(t.IP, k[0], k[1]) // no owner: free now
		}
	}

	// Pivot: if any fragment is STILL pending, defer the matrix until the
	// end-of-run grace fills its columns; hand those few to the shared collector.
	if len(pending) == 0 {
		if r.cfg.TTLDir != "" {
			r.writePivot(t, probeOrder, probeHops)
		}
	} else {
		var dp *deferredPivot
		if r.cfg.TTLDir != "" {
			dp = &deferredPivot{t: t, probeOrder: probeOrder, probeHops: probeHops, remaining: len(pending)}
		}
		for _, pf := range pending {
			pf.pivot = dp
		}
		r.coll.add(pending)
	}

	note := ""
	if len(pending) > 0 {
		note = fmt.Sprintf(" | %d pending grace", len(pending))
	}
	// Replies that arrived, were correctly keyed, and that no probe ever read.
	// Reaped here (nothing else expires them, so they would leak with their
	// quotes for the whole run) and reported, because the count IS the answer to
	// "do late replies matter for non-fragment probes".
	//
	// ONLY when nothing is still pending: a fragment handed to the shared
	// collector is resolved after this function returns, and resolveFrag reads
	// exactly these entries by IP-ID. Reaping unconditionally would delete the
	// reply the grace exists to collect. Those targets are reaped after it.
	if len(pending) == 0 {
		if n, byKind := probe.ReapSweepICMP(t.IP); n > 0 {
			note += fmt.Sprintf(" | %d unread ICMP %v", n, byKind)
		}
	}
	fmt.Fprintf(os.Stderr, "[ttl] %-15s (%s): N=%d | %d mutations: %s%s\n",
		targetStr, t.Label, N, len(mutIDs), summariseTally(tally), note)
}

// drainReadyFrags resolves, writes and RELEASES every pending fragment whose
// read deadline (firedAt + fragWait) has passed, returning those still waiting.
//
// Nothing here blocks. fireFrag is non-blocking and the async receiver files
// every ICMP into sweepHits the moment it lands, so the only constraint is not
// READING that map too early — fragWait is a deadline, not a wait. A probe cycle
// takes ~137s against a 60s deadline, so by the time the next fragment is fired
// the previous one is already resolvable and its ~12KB is freed.
//
// Draining here instead of at end-of-run is what keeps memory bounded by the
// fragment RATE rather than the run TOTAL: ~1 unresolved per worker (~24MB
// overall) instead of every fragment of every target (10k targets x 43 probes
// x 12KB = 5.2GB; 200k targets = 103GB).
func (r *ttlRunner) drainReadyFrags(of *os.File, pending []*pendingFrag, tally map[string]int, force bool) []*pendingFrag {
	if len(pending) == 0 {
		return pending
	}
	now := time.Now()
	keep := pending[:0]
	for _, pf := range pending {
		if !force && now.Sub(pf.firedAt) < r.fragWait {
			keep = append(keep, pf)
			continue
		}
		// A forced drain inside the fragment's own window did not give it its
		// reassembly time, so silence here is NOT evidence. Emitting INCONCLUSIVE
		// would put it in the same bucket as "waited the full 60s and got
		// nothing", which is a measurement; this is a gap. Separate class, and
		// only when the resolve found nothing — a fragment that already answered
		// is resolved regardless of how long it had.
		short := time.Since(pf.firedAt) < r.fragWait
		verdict, hop, hopIP, detail, hops := r.resolveFrag(pf)
		if short && (verdict == "INCONCLUSIVE" || verdict == "TARGET-DROP") {
			verdict = "UNRESOLVED"
			detail = fmt.Sprintf("run ended %.0fs into the %s reassembly window; "+
				"no reply yet, and none can be waited for", time.Since(pf.firedAt).Seconds(), r.fragWait)
		}
		for _, k := range pf.keys { // held back by releaseFrags; resolved, so free
			probe.UnregisterTCPFrag(pf.t.IP, k[0], k[1])
		}
		pf.keys = nil
		r.emitRow(of, pf.t, pf.probeID, verdict, hop, hopIP, pf.N, detail)
		r.writeHops(pf.t, pf.probeID, hops)
		if tally != nil {
			tally[verdictClass(verdict)]++
		}
		if pf.pivot != nil {
			pf.pivot.probeHops[pf.probeID] = hops
			pf.pivot.remaining--
			if pf.pivot.remaining == 0 {
				r.writePivot(pf.pivot.t, pf.pivot.probeOrder, pf.pivot.probeHops)
			}
		}
	}
	return keep
}

// classifyMutation runs Phase 1 (full-TTL shortcut) then, if needed, Phase 2
// (sweep + differential attribution) for one mutated probe. Returns the
// verdict plus the hop it was decided at, the IP of that hop, and a detail
// string.
// Returns the verdict, the hop it was decided at, that hop's IP, a detail
// string, and the per-hop results collected (for the optional hop trace) —
// the single N+2 send when the Phase-1 shortcut fired, else the full sweep.
func (r *ttlRunner) classifyMutation(dst [4]byte, targetStr string, p *probe.Probe, baseHops []hopResult, N int, baselineTargetResp string, maxHops int, port uint16, ch chan string) (verdict string, decidedHop int, hopIP, detail string, hops []hopResult) {
	ttlFull := N + 2
	if ttlFull > maxHops {
		ttlFull = maxHops
	}

	// Phase 0 (-ttl-reach-first): does it reach at all? Sent at a NORMAL TTL, so
	// the only question asked is "did the target process this packet". A TCP reply
	// settles it and no sweep can add anything — the probe was delivered, and its
	// fate is the target's own behaviour.
	//
	// This runs even under -full-sweep, because -full-sweep exists to guarantee a
	// per-hop trace for probes whose fate is UNKNOWN. A probe that provably
	// reached has no unknown fate to trace.
	if r.cfg.TTLReachFirst {
		n := r.cfg.TTLReachSamples
		if n <= 0 {
			n = ttlSamples
		}
		if ok, h := r.reachable(dst, targetStr, p, n); ok {
			v := "TARGET"
			if h.resp == baselineTargetResp {
				v = "TRANSPARENT" // reached AND answered exactly as the canonical SYN
			}
			return v, r.cfg.TTLReachTTL, targetStr, h.resp + " (reach-first, no sweep)",
				[]hopResult{h}
		} else if h.resp == "BUILD_ERR" || h.resp == "SEND_ERR" {
			return h.resp, 0, "", "probe did not build/send", []hopResult{h}
		}
	}

	// Phase 1: one send at N+2 — cheap check for a mutation that reaches the
	// target with the baseline's response (transparent end-to-end). Skipped
	// when -full-sweep is set so every probe gets a full per-hop trace.
	if !r.fullSweep && !r.cfg.TTLReachFirst {
		h1 := r.oneSend(dst, targetStr, p, port, ch, ttlFull, r.cfg.Timeout)
		if h1.resp == "BUILD_ERR" || h1.resp == "SEND_ERR" {
			return h1.resp, ttlFull, "", "probe did not build/send", []hopResult{h1}
		}
		if h1.targeted && h1.resp == baselineTargetResp {
			return "TRANSPARENT", ttlFull, targetStr, h1.resp, []hopResult{h1}
		}
	}

	// Phase 2: sweep 1..min(N+2,maxHops), then attribute differentially. The
	// sweep LOCALISES the path — for a first-fragment probe the offset-0 fragment
	// draws 11/0 at each hop, so a mid-path drop surfaces as MIDDLEBOX@hop.
	// Mutations may burst: they are bounded at N+2, which is known before they
	// start, so there is no adaptive stop to lose. Line 746 (the baseline) is
	// deliberately NOT changed — it sweeps to maxHops and stops at the first
	// target reply, which is how N is found.
	var mutHops []hopResult
	if r.cfg.TTLBurstPace > 0 {
		mutHops = r.sweepBurst(dst, targetStr, p, ttlFull, ttlSamples, port,
			r.cfg.TTLBurstPace, r.cfg.TTLBurstCollect)
	} else {
		mutHops = r.sweep(dst, targetStr, p, ttlFull, ttlSamples, port, ch)
	}
	verdict, decidedHop, hopIP, detail = attribute(baseHops, mutHops, N, targetStr)
	return verdict, decidedHop, hopIP, detail, mutHops
}

// fragProfile inspects the probe's outgoing packets once (throwaway build, no
// send) and reports:
//
//	frag       — it puts a fragment on the wire (multi-packet, or MF set, or a
//	             non-zero fragment offset); its true answer may be a ~30s-late
//	             reassembly ICMP, so it needs the late-catch.
//	sweepBlind — it emits ONLY non-first fragments (no packet at offset 0). RFC
//	             1812 §4.3.2.7 forbids routers from originating ICMP for those,
//	             so the per-hop sweep is blind and just times out at every hop.
//	             A probe that leads with a first fragment (offset 0) is NOT blind
//	             — that fragment still draws 11/0 — so F5/F6 and the first-
//	             fragment F1.4 probes keep the localising sweep.
//
// (flags+fragoff is IP header bytes 6-7: 0x2000 = MF, mask 0x1FFF = offset.)
func (r *ttlRunner) fragProfile(p *probe.Probe, dst [4]byte, port uint16, ttl int) (frag, sweepBlind bool) {
	tsval := r.tsval
	pkts, err := probe.BuildPackets(p, probe.BuildOptions{
		Src: r.cfg.SrcIP, Dst: dst, SrcPort: port, DstPort: r.cfg.DstPort,
		Seq: r.seq, IPID: probe.RandIPID(), TTL: uint8(ttl), FixedTSVal: &tsval,
	})
	if err != nil || len(pkts) == 0 {
		return false, false
	}
	if len(pkts) > 1 {
		frag = true
	}
	hasFirstFrag := false
	for _, pk := range pkts {
		if len(pk) < 8 {
			continue
		}
		ff := uint16(pk[6])<<8 | uint16(pk[7])
		if ff&0x2000 != 0 || ff&0x1FFF != 0 {
			frag = true
		}
		if ff&0x1FFF == 0 {
			hasFirstFrag = true // an offset-0 packet exists → routers will 11/0 it
		}
	}
	sweepBlind = frag && !hasFirstFrag
	return frag, sweepBlind
}

// skipFamily reports whether a probe ID matches any of the skip prefixes.
//
// Prefix rather than exact family so "F2." takes all six F2 sub-families and
// "F1.1" takes just that one. Measured reason to use it: every F2 probe drew
// zero replies from any target across 2,393 targets — they die at mean hop 1.69,
// 98.3% of them at this vantage's own border router, which means the variation
// they show is that router's routing table, not the target's stack. F1.1 adds 17
// probes at H=0.
func skipFamily(id string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// reachable sends the mutation at a NORMAL TTL and reports whether the target
// answered with TCP. That single question decides whether a sweep is needed at
// all: a TCP reply from the target proves the probe was delivered AND processed,
// so there is nothing for a per-hop sweep to localise.
//
// 61.5% of (target, probe) pairs reach in the measured corpus, and a sweep is
// (N+2)x3 = 46 sends at the mean N of 13.3 — so skipping those removes ~55% of
// all sends in the run.
//
// TTL is deliberately normal, not N+2: it is not in the ECMP hash, so the path
// is identical either way, and a TTL limit here would confound the reachability
// answer with a hop-count question.
func (r *ttlRunner) reachable(dst [4]byte, targetStr string, p *probe.Probe,
	samples int) (bool, hopResult) {

	// A FRESH source port per probe, released the moment this returns.
	//
	// Phase 1 asks one binary question — did the target answer — at a normal TTL,
	// with no hop comparison and no baseline diff. If the probe reaches on
	// whatever path that port hashes to, it demonstrably survived that path's
	// middleboxes, and that IS the answer. Path pinning only earns its cost in
	// Phase 2, where a mutation's hops are compared against the baseline's
	// hop-for-hop; spending it here buys nothing.
	//
	// What a fresh port buys instead: the port becomes an EXACT key. The target's
	// RST returns to a port no other probe is using, so a straggler from the
	// preceding probe cannot land in this window and read as "reached" — which
	// would record a blocked probe as delivered, the one error this phase must
	// not make.
	//
	// Released on return, NOT deferred to end-of-target: 382 probes x 2,000
	// workers would need 764,000 ports out of a 10,000 range.
	port, ch := probe.AllocAndRegisterFor(dst)
	// The PORT is the sole identifier here — no sequence check. It is exact by
	// construction (nothing else holds this port), so the seq gate could not
	// remove a false positive, only add a false negative: 56% of targets answer a
	// bare FIN with ack = seq+0 where RFC 793 says seq+1, and 32 probes have no
	// parseable TCP header to key on at all. Either would read as "no reply" and
	// buy a 46-send sweep for a probe that demonstrably reached.
	probe.RegisterExclusivePort(dst, port)
	defer func() {
		probe.UnregisterExclusivePort(dst, port)
		probe.DrainAndUnregisterFor(dst, port, ch)
	}()

	ttl := r.cfg.TTLReachTTL
	if ttl <= 0 {
		ttl = 64
	}
	var last hopResult
	for i := 0; i < samples; i++ {
		h := r.oneSend(dst, targetStr, p, port, ch, ttl, r.cfg.Timeout)
		last = h
		if h.resp == "BUILD_ERR" || h.resp == "SEND_ERR" {
			return false, h
		}
		// A TCP reply is the proof. An ICMP is NOT: it may come from any hop on
		// the path, and an ICMP from the target itself (a 3/x rejection) means the
		// packet arrived but was refused — which is exactly the case a sweep still
		// needs to localise, because the refusing device may be a middlebox
		// answering with a spoofed source.
		if h.targeted && !strings.HasPrefix(h.resp, "ICMP:") {
			return true, h
		}
	}
	return false, last
}

// attributeFragLate turns a fragment late-catch reply into a verdict. The reply
// reached us only because the IP-ID registry mapped the ICMP — which, for a
// non-first fragment, quotes no L4 port — back to our flow; its SOURCE is the
// ground truth the sweep could not obtain within the per-hop timeout.
func attributeFragLate(h hopResult, ttlFull int, targetStr, baselineResp string, wait time.Duration, reachedTargetRegion bool) (verdict string, hop int, hopIP, detail string) {
	switch {
	case h.silent && reachedTargetRegion:
		// The sweep already saw it reach the target's TTL region, then no reply
		// within the reassembly window — the target got the fragment and dropped
		// it silently.
		return "TARGET-DROP", ttlFull, targetStr, fmt.Sprintf("reached target region (sweep); no reply within %s", wait)
	case h.silent:
		// No sweep localisation (a non-first fragment draws no en-route ICMP) and
		// no reply — the fragment could have died at the target OR anywhere on
		// the path. The two are indistinguishable here, so don't guess.
		return "INCONCLUSIVE", ttlFull, "", fmt.Sprintf("no reply within %s; non-first fragment, path not localisable", wait)
	case h.targeted && h.resp == baselineResp:
		// Reached the target AND answered exactly as the canonical SYN did — the
		// device handled the fragmentation transparently.
		return "TRANSPARENT", h.ttl, targetStr, h.resp + " (== baseline)"
	case h.targeted:
		// Target-sourced reply (a late 11/1 reassembly-timeout, or a prompt TCP
		// reply): the probe reached the target — the fingerprint signal is real.
		return "TARGET", h.ttl, targetStr, "target-sourced " + h.resp
	case strings.HasPrefix(h.resp, "ICMP:") && !strings.HasPrefix(h.resp, "ICMP:11/0"):
		// ICMP from a non-target node: a middlebox reassembled the fragment set
		// and rejected it — a genuine on-path finding (the target never saw it).
		return "MIDDLEBOX@" + h.srcIP, h.ttl, h.srcIP, "reassembled+rejected: " + icmpKind(h.resp)
	default:
		return "INCONCLUSIVE", ttlFull, "", "reply not target-sourced: " + h.resp
	}
}

// attribute compares a mutation's per-hop sweep against the baseline's and
// returns the verdict. Precedence: reached target → rewrite → drop →
// inconclusive.
func attribute(baseHops, mutHops []hopResult, N int, targetStr string) (verdict string, decidedHop int, hopIP, detail string) {
	baseByTTL := make(map[int]hopResult, len(baseHops))
	for _, h := range baseHops {
		baseByTTL[h.ttl] = h
	}

	// 1. Reached target: the mutation elicited a target-sourced reply at some
	//    hop. Its fate is the target's own behaviour, not the path's.
	for _, m := range mutHops {
		if m.targeted {
			return "TARGET", m.ttl, m.srcIP, m.resp
		}
	}

	// 2. Rewrite (tracebox): the first hop whose quoted datagram matches NONE of
	//    the packets WE SENT for this mutation. NOT compared to the baseline —
	//    the baseline is a different packet by construction, so its quote always
	//    differs. Compared against our own sent bytes, only a genuine on-path
	//    edit shows up (and the IP-ID matches, since it's the same send).
	//
	//    Compared against EVERY packet of the send, not just pkts[0]: a router
	//    may only quote the offset-0 fragment (RFC 1812 4.3.2.7), which for
	//    out-of-order (F5.2.final_first) and overlap (F6.1.lequal_*) probes is
	//    NOT the first packet we sent. Comparing to pkts[0] there matched the
	//    quote against a DIFFERENT fragment of our own datagram and fired on IP
	//    byte 6 (flags/frag-offset), producing false REWRITEs on 82% of the
	//    verdicts that claimed one. See quoteRewrittenAll.
	for _, m := range mutHops {
		if len(m.quote) >= 20 && len(m.sent) > 0 &&
			(m.quote[6]&0x1F) == 0 && m.quote[7] == 0 &&
			quoteRewrittenAll(m.quote, m.sent) {
			return "REWRITE@" + m.srcIP, m.ttl, m.srcIP, fmt.Sprintf("quote-differs-vs-sent;ttl=%d", m.ttl)
		}
	}

	// 3. Active mid-hop rejection: a non-target ICMP that is NOT a plain
	//    TTL-exceeded (11/0) — e.g. 12/0 parameter-problem or 3/x unreachable.
	//    A router inspected the probe and REFUSED it (this is how the edge
	//    kills IP-option probes), so it's a middlebox, not the target. Target-
	//    sourced ICMP was already returned as TARGET in step 1.
	for _, m := range mutHops {
		if !m.targeted && m.srcIP != "" &&
			strings.HasPrefix(m.resp, "ICMP:") && !strings.HasPrefix(m.resp, "ICMP:11/0") {
			return "MIDDLEBOX@" + m.srcIP, m.ttl, m.srcIP, "rejected=" + icmpKind(m.resp)
		}
	}

	// 4. Silent drop: the first hop where the baseline got an answer (TTL-
	//    exceeded from a router, or the target) but the mutation went silent
	//    across all samples — that's where the mutation died.
	//
	//    Rate-limit guard: we only trust the silence when the baseline itself
	//    answered at that hop. If the baseline were also silent there, the hop
	//    simply doesn't emit ICMP for us (rate-limiting), so a silent mutation
	//    would be meaningless — the baselineReplied test below excludes it.
	for _, m := range mutHops {
		b, ok := baseByTTL[m.ttl]
		if !ok {
			continue
		}
		baselineReplied := b.targeted || strings.HasPrefix(b.resp, "ICMP:11/0")
		if m.silent && baselineReplied {
			if m.ttl >= N {
				// Died at/after the hop where the baseline reached the target.
				return "TARGET-DROP", m.ttl, targetStr, fmt.Sprintf("silent-at-ttl=%d(>=N)", m.ttl)
			}
			// Died at an intermediate router the baseline passed through.
			return "MIDDLEBOX@" + b.srcIP, m.ttl, b.srcIP, fmt.Sprintf("silent-at-ttl=%d", m.ttl)
		}
	}

	return "INCONCLUSIVE", 0, "", "no target reply, no rewrite, no differential drop"
}

// sweep sends probe p at TTL = 1..maxTTL over ONE fixed 5-tuple (fixed-flow
// / Paris-traceroute: same src/dst/ports across TTLs so ECMP pins one path;
// only the per-TTL IP-ID varies, which isn't in the ECMP hash). Uses
// `samples` sends per TTL and stops at the first target-sourced reply.
func (r *ttlRunner) sweep(dst [4]byte, targetStr string, p *probe.Probe, maxTTL, samples int, port uint16, ch chan string) []hopResult {
	// (port, ch) is the target's shared pinned flow — passed in, not allocated
	// here, so the baseline and every mutation traverse the same ECMP path.
	hops := make([]hopResult, 0, maxTTL)
	type pend struct {
		hopIdx    int    // index into hops of the hop this sample belongs to
		sampleIdx int    // index into that hop's samples
		ipid      uint16 // that sample's IP-ID — the key its late ICMP is filed under
		expect    uint32 // its expected ack — the key its late TCP reply carries
	}
	var pending []pend
	for ttl := 1; ttl <= maxTTL; ttl++ {
		combined := hopResult{ttl: ttl, silent: true}
		for s := 0; s < samples; s++ {
			h := r.oneSend(dst, targetStr, p, port, ch, ttl, r.cfg.Timeout)
			// Record EVERY sample (its IP-ID is what a late reply quotes).
			combined.samples = append(combined.samples, hopSample{
				ipid: h.ipid, expect: h.expect, resp: h.resp, srcIP: h.srcIP,
				targeted: h.targeted, silent: h.silent,
				fromShadow: h.fromShadow, shadowResp: h.shadowResp,
			})
			if h.silent {
				// Remember this send's IP-ID so a reply arriving after its window
				// (a >timeout straggler, or a ~30s reassembly 11/1) can still be
				// bound to THIS exact sample — here (recovery) and in the grace.
				pending = append(pending, pend{hopIdx: len(hops), sampleIdx: s, ipid: h.ipid, expect: h.expect})
				continue
			}
			// First non-silent sample defines the hop; a target-sourced sample
			// overrides and ends sampling early. Carry `sent` with `quote` so
			// the rewrite check compares the quote to that same send's bytes.
			if combined.silent {
				combined.resp, combined.srcIP, combined.quote, combined.sent, combined.ipid, combined.silent = h.resp, h.srcIP, h.quote, h.sent, h.ipid, false
			}
			if h.targeted {
				combined.resp, combined.srcIP, combined.quote, combined.sent, combined.ipid = h.resp, h.srcIP, h.quote, h.sent, h.ipid
				combined.targeted = true
				break
			}
		}
		hops = append(hops, combined)
		if combined.targeted {
			break // fixed-flow sweep ends at the first target-sourced reply
		}
	}

	// Straggler recovery. A silent sample may have answered after its per-hop
	// window; that ICMP is filed under its IP-ID and has usually arrived by now.
	// Re-check each silent sample by IP-ID, updating the SAMPLE (and promoting it
	// to the hop's combined result if the hop is still silent). Free (no wait).
	for _, pd := range pending {
		if recoverSample(&hops[pd.hopIdx], pd.sampleIdx, dst, pd.ipid, targetStr, probe.EmitsShadowIPID(p)) {
			continue
		}
		// No late ICMP — but a late TCP reply is now keyed too, so the same
		// recovery applies. Before per-send seq there was nothing to key on and
		// these were dropped, which is why a slow endpoint read as silent.
		if resp, ok := r.takeTCPHit(dst, pd.expect); ok {
			recoverTCPSample(&hops[pd.hopIdx], pd.sampleIdx, resp, targetStr)
		}
	}
	// Recovery has had its chance; drop this sweep's keys so they cannot be hit
	// by a later reply belonging to something else.
	r.releaseDemoted(dst, nil)
	return hops
}

// releaseDemoted drops every key oneSend demoted on its way out.
//
// It used to happen only at the end of `sweep`, which two paths never reach:
// a probe that returns TRANSPARENT (or BUILD/SEND_ERR) from the Phase-1 single
// send, and EVERY probe under -ttl-burst-pace, where Phase 2 is sweepBurst and
// releases per-send instead. In burst mode that leaked one demoted key per
// probe per target — ~500 pairs a target, never freed, since the per-target
// runner copy holding r.demoted goes out of scope while the registry it wrote
// to is global. Called from both sweeps and once more at the end of the target.
// hold names keys a still-pending fragment needs; those are kept and RETURNED so
// the fragment can own and free them. Everything else is released.
//
// This has to hold back, not release everything: since fragment probes sweep via
// oneSend, their TCP keys are demoted here rather than tracked separately, and
// releasing them at end of target means a late RST arriving during the 120 s grace
// has no key to be captured under. The ICMP path is unaffected (sweepHits is keyed
// by IP-ID and only the reaper clears it, which is itself guarded on pending), so
// the symptom would be narrow — a fragment that reassembled late and answered with
// TCP rather than 11/1 would read as silent.
func (r *ttlRunner) releaseDemoted(dst [4]byte, hold map[uint32]bool) [][2]uint32 {
	var keep [][2]uint32
	for _, sa := range r.demoted {
		if hold[sa[0]] {
			keep = append(keep, sa)
			continue
		}
		probe.UnregisterTCPFrag(dst, sa[0], sa[1])
	}
	r.demoted = nil
	return keep
}

// recoverSample re-checks one silent sample by its IP-ID and, if a late reply
// landed, fills that sample and promotes it to the hop's combined result when
// the hop is still silent. Used by the sweep's straggler pass AND the grace.
// recoverTCPSample promotes a silent sample whose TCP reply arrived after the
// window. The response class is fixed: a reply keyed to OUR send from the
// target's own stack is target-sourced by construction, which is exactly what
// isTargetSourced concludes for any TCP reply — the difference is that now it
// is provably THIS send's.
// takeTCPHit reads a deferred send's captured TCP reply and formats it the same
// way the blocking path does. Without FmtCheckDNAT the deferred rows would read
// "RST-ACK:80" where the blocking rows read "RST-ACK" — two spellings of one
// outcome, so every downstream matcher splits — and a reply from a port we did
// not send to would lose its "(DNAT)" marker, which is the only evidence of an
// on-path port redirect.
func (r *ttlRunner) takeTCPHit(dst [4]byte, expect uint32) (string, bool) {
	resp, ok := probe.TakeTCPFragHit(dst, expect)
	if !ok || resp == "" {
		return "", false
	}
	return probe.FmtCheckDNAT(resp, r.cfg.DstPort), true
}

func recoverTCPSample(h *hopResult, sampleIdx int, resp, targetStr string) {
	s := &h.samples[sampleIdx]
	s.resp, s.srcIP, s.targeted, s.silent = resp, targetStr, true, false
	if h.silent {
		h.resp, h.srcIP, h.targeted, h.silent = resp, targetStr, true, false
	}
}

func recoverSample(h *hopResult, sampleIdx int, dst [4]byte, ipid uint16, targetStr string, shadow bool) bool {
	tmp := hopResult{ipid: ipid, silent: true}
	if !takeHopICMP(&tmp, dst, ipid, targetStr, shadow) {
		return false
	}
	s := &h.samples[sampleIdx]
	s.resp, s.srcIP, s.targeted, s.silent = tmp.resp, tmp.srcIP, tmp.targeted, false
	if h.silent {
		h.resp, h.srcIP, h.ipid, h.targeted, h.silent = tmp.resp, tmp.srcIP, ipid, tmp.targeted, false
	}
	return true
}

// oneSend performs a single TTL-limited send on an already-allocated
// (port, ch), waits for the first attributed response, captures any ICMP
// quote, and classifies the outcome. A fresh IP-ID is used per send and
// registered so an ICMP quoting a non-first fragment maps back to us.
func (r *ttlRunner) oneSend(dst [4]byte, targetStr string, p *probe.Probe, port uint16, ch chan string, ttl int, timeout time.Duration) hopResult {
	// Drain any late reply and clear any stale quote from the previous send:
	// the fixed flow reuses this port across TTLs, so leftovers would be
	// mis-attributed to the current TTL.
	drainCh(ch)
	probe.TakeQuote(dst, port)

	// Fresh IP-ID per send: it disambiguates hops (an ICMP quoting a non-first
	// fragment is mapped back via the IP-ID registry) and is not in the ECMP
	// hash, so it does not perturb the fixed flow. The rewrite check compares a
	// quote against THIS send's own bytes (not the baseline), so the IP-ID
	// matches and is not a false rewrite source. uniqueIPID also keeps it unique
	// within the target so the (dst,ipid) pcap-split key never collides.
	shadow := probe.EmitsShadowIPID(p)
	ipid := r.uniqueIPID(shadow)
	probe.RegisterIPIDFor(r.cfg.SrcIP, dst, ipid, port)
	defer probe.UnregisterIPIDFor(r.cfg.SrcIP, dst, ipid)
	if shadow {
		// This probe also puts ipid^ShadowIPIDXOR on the wire; an ICMP quoting
		// that ID must resolve back to THIS send.
		probe.RegisterIPIDFor(r.cfg.SrcIP, dst, ipid^probe.ShadowIPIDXOR, port)
		defer probe.UnregisterIPIDFor(r.cfg.SrcIP, dst, ipid^probe.ShadowIPIDXOR)
	}

	// Fresh seq/ack per send: the ONLY fields a returning TCP reply echoes, and
	// neither is in the ECMP hash, so the pinned path is unperturbed. Without
	// this every send to a target is identical in 4-tuple AND sequence space and
	// a RST can be credited to any of them.
	seq, ack := r.uniqueSeq(), r.uniqueSeq()

	tsval := r.tsval
	opts := probe.BuildOptions{
		Src:        r.cfg.SrcIP,
		Dst:        dst,
		SrcPort:    port,
		DstPort:    r.cfg.DstPort,
		Seq:        seq,
		Ack:        ack,
		IPID:       ipid, // fresh per send (see note above)
		TTL:        uint8(ttl),
		FixedTSVal: &tsval, // pinned per target so the TCP TS option matches too
	}
	pkts, err := probe.BuildPackets(p, opts)
	if err != nil {
		return hopResult{ttl: ttl, resp: "BUILD_ERR", silent: true}
	}
	// Register what actually went on the wire: a probe whose own actions set
	// tcp.ack (F3.9) overwrites the value we asked for.
	expect := seq + 1 // default when no packet carries a readable TCP header
	cands := wireCandidates(pkts)
	if len(cands) > 0 {
		expect, ack = cands[0][0], cands[0][1]
	}
	for _, c := range cands {
		probe.RegisterTCPSend(dst, c[0], c[1])
	}
	if len(cands) == 0 {
		probe.RegisterTCPSend(dst, expect, ack)
	}
	// On the way out, demote rather than delete: a reply can arrive after the
	// per-hop window and is still this send's. It must leave the LIVE map (or it
	// would be handed to the next probe) but stay resolvable, which is the same
	// contract the IP-ID registry gives ICMP stragglers via recoverSample.
	defer func() {
		for _, c := range cands {
			probe.UnregisterTCPSend(dst, c[0], c[1])
			probe.RegisterTCPFrag(dst, c[0], c[1])
			r.demoted = append(r.demoted, c)
		}
		if len(cands) == 0 {
			probe.UnregisterTCPSend(dst, expect, ack)
			probe.RegisterTCPFrag(dst, expect, ack)
			r.demoted = append(r.demoted, [2]uint32{expect, ack})
		}
	}()
	for i, pkt := range pkts {
		if i > 0 {
			time.Sleep(r.cfg.FragDelay)
		}
		if err := probe.SendRaw(r.sendFd, dst, pkt); err != nil {
			return hopResult{ttl: ttl, resp: "SEND_ERR", silent: true}
		}
	}
	r.logSend(dst, p.ID, ttl, ipid, port, shadow, seq, ack)

	raw := probe.WaitResp(ch, timeout)
	quote := probe.TakeQuote(dst, port)

	// ALL packets of this send are the rewrite reference set: a hop quotes
	// whichever one it dropped, and for out-of-order/overlap probes that is not
	// pkts[0] — see quoteRewrittenAll.
	h := hopResult{ttl: ttl, ipid: ipid, expect: expect, quote: quote, sent: pkts}
	switch {
	case takeHopICMP(&h, dst, ipid, targetStr, shadow):
		// An ICMP filed under THIS send's IP-ID — the correct hop by
		// construction, immune to a straggler from another TTL landing on the
		// shared channel. (WaitResp above just blocks until something arrives.)
	case isReply(raw) && !strings.HasPrefix(raw, "ICMP:"):
		// A non-ICMP reply — a target TCP RST-ACK / SYN-ACK / … . There is no
		// IP-ID to key on, so take it from the channel; a TCP reply is
		// target-sourced by definition.
		h.resp = probe.FmtCheckDNAT(raw, r.cfg.DstPort)
		h.srcIP = replySrcIP(raw, targetStr)
		h.targeted = isTargetSourced(raw, targetStr)
	default:
		// Silent for THIS IP-ID. Any ICMP that hit the channel was a straggler
		// for another hop; it is filed under its own IP-ID for the sweep's
		// recovery pass, not mis-attributed here.
		h.resp = "TIMEOUT"
		h.silent = true
	}
	return h
}

// takeHopICMP fills h from the ICMP filed under (dst, ipid) — if one is there —
// and reports whether it did. It is the single point that turns an IP-ID-keyed
// SweepHit into a hopResult, used both for the prompt read (oneSend) and the
// straggler-recovery read (end of sweep). Leaves ttl/ipid/quote/sent intact.
// shadow MUST be probe.EmitsShadowIPID for the probe that sent `ipid`. Only then
// is ipid^ShadowIPIDXOR reserved to this same send, making the fallback lookup
// safe. Passing true for a probe that emits no shadow would let this steal a hit
// belonging to whichever send legitimately owns that other IP-ID.
func takeHopICMP(h *hopResult, dst [4]byte, ipid uint16, targetStr string, shadow bool) bool {
	hit, ok := probe.TakeSweepICMP(dst, ipid)
	fromShadow := false
	if shadow {
		// TWO datagrams go on the wire for these probes and BOTH can answer:
		// measured, 55.7% of F5.9.two_streams_diff_ipid sends drew a reply to
		// each half. Taking only the first discarded the other — and worse,
		// discarded WHICH half answered, which is the entire hypothesis of a
		// probe named "two streams, different IP-ID". Take both and keep them
		// apart.
		alt, ok2 := probe.TakeSweepICMP(dst, ipid^probe.ShadowIPIDXOR)
		switch {
		case ok && ok2: // both streams answered
			h.shadowResp = fmt.Sprintf("ICMP:%d/%d[%s]", alt.Typ, alt.Code,
				net.IP(alt.Src[:]).String())
		case !ok && ok2: // only the shadow stream answered
			hit, ok, fromShadow = alt, true, true
		}
	}
	if !ok {
		return false
	}
	h.fromShadow = fromShadow
	src := net.IP(hit.Src[:]).String()
	h.resp = fmt.Sprintf("ICMP:%d/%d[%s]", hit.Typ, hit.Code, src)
	h.srcIP = src
	h.targeted = isTargetSourced(h.resp, targetStr)
	h.silent = false
	// Carry the quoted datagram so a burst sweep can still detect REWRITE. The
	// blocking path fills h.quote from TakeQuote(dst, port); that key cannot
	// separate sends when the whole probe is in flight on one port, so the
	// IP-ID-keyed copy is the one that works for both.
	if len(hit.Quote) > 0 && len(h.quote) == 0 {
		h.quote = hit.Quote
	}
	return true
}

// ──────────────────────────────────────────────────────────────────
// Classification helpers
// ──────────────────────────────────────────────────────────────────

// isReply reports whether a WaitResp string is an actual answer (as opposed
// to a timeout, an internal error, or the weak unattributed ICMP signal).
func isReply(raw string) bool {
	if raw == "TIMEOUT" || raw == "ICMP:UNMATCHED" {
		return false
	}
	if strings.HasPrefix(raw, "ERROR") {
		return false
	}
	return true
}

// isTargetSourced reports whether a response came from the target itself.
// A TCP reply always does (it exits the target's stack). An ICMP reply does
// only when its source IP is the target — EXCEPT type 11/0 (TTL exceeded),
// which by definition is emitted by an intermediate hop, never the target.
func isTargetSourced(raw, targetIP string) bool {
	if !isReply(raw) {
		return false
	}
	if strings.HasPrefix(raw, "ICMP:") {
		if strings.HasPrefix(raw, "ICMP:11/0") {
			return false
		}
		return icmpSrc(raw) == targetIP
	}
	return true // TCP reply (RST-ACK / SYN-ACK / TCP-0x00 / ...)
}

// replySrcIP returns the IP that produced a response: the bracketed source
// for an ICMP, or the target for a TCP reply. "" for silent/error results.
func replySrcIP(raw, targetIP string) string {
	if !isReply(raw) {
		return ""
	}
	if strings.HasPrefix(raw, "ICMP:") {
		return icmpSrc(raw)
	}
	return targetIP
}

// icmpKind extracts the type/code from an ICMP response string, e.g.
// "ICMP:12/0[1.2.3.4]" → "12/0".
func icmpKind(s string) string {
	s = strings.TrimPrefix(s, "ICMP:")
	if i := strings.IndexByte(s, '['); i >= 0 {
		return s[:i]
	}
	return s
}

// icmpSrc extracts the source IP the listener appends to ICMP strings, e.g.
// "ICMP:11/0[10.0.0.1]" → "10.0.0.1". "" when absent (e.g. ICMP:UNMATCHED).
func icmpSrc(s string) string {
	l := strings.IndexByte(s, '[')
	r := strings.IndexByte(s, ']')
	if l >= 0 && r > l+1 {
		return s[l+1 : r]
	}
	return ""
}

// quoteRewritten reports whether an ICMP-quoted datagram differs from what we
// sent — i.e. a middlebox edited the packet before the quoting hop. Compares
// only the OVERLAPPING prefix (routers truncate the quote, often to IP header
// + 8 bytes; a shorter quote is truncation, not a rewrite). Ignores fields
// that legitimately change on the path: IP TOS/DSCP (offset 1, QoS remarking),
// IP TTL (offset 8), and the IP header checksum (offsets 10-11). The IP-ID is
// NOT masked — quote and sent are the same send, so it matches unless truly
// rewritten. Any other differing byte in the prefix is a rewrite.
// quoteRewrittenAll reports whether the quoted datagram matches NONE of the
// packets we sent in that send — the only safe definition of a rewrite when the
// send is multi-packet. If the quote matches ANY packet we put on the wire then
// nothing edited it, whichever fragment the hop chose to quote. This needs no
// assumption about WHICH packet that was, so it is correct for in-order,
// out-of-order (final_first) and overlap (two fragments at offset 0) geometries
// alike, and — unlike keying on (offset,length) — it still catches an edit that
// changes the length. Empty set = no reference = not a rewrite.
func quoteRewrittenAll(quote []byte, sent [][]byte) bool {
	seen := false
	for _, s := range sent {
		if len(s) < 20 {
			continue
		}
		seen = true
		if !quoteRewritten(quote, s) {
			return false // matches one of our own packets: no on-path edit
		}
	}
	return seen
}

func quoteRewritten(quote, sent []byte) bool {
	n := len(quote)
	if len(sent) < n {
		n = len(sent)
	}
	if n < 20 { // need at least the quoted IP header to compare
		return false
	}
	for i := 0; i < n; i++ {
		// 1 TOS, 8 TTL, 10-11 header checksum: rewritten in flight by design.
		//
		// NOT 24-31 (TCP seq/ack). Per-send seq does not need masking here: this
		// compares a quote against THAT SEND's own bytes, so the value matches by
		// construction. Masking them would instead blind the rewrite check to a
		// middlebox that REWRITES the sequence number — the very thing the 0.97%
		// of unmatchable replies points at, and worth detecting rather than
		// hiding. Only downstream cross-PROBE quote diffing needs the mask.
		if i == 1 || i == 8 || i == 10 || i == 11 {
			continue
		}
		if quote[i] != sent[i] {
			return true
		}
	}
	return false
}

// targetTTL returns N (the TTL at which the baseline first reached the
// target) and the target's baseline response. A fixed-flow sweep stops at
// the first target-sourced hop, so it is the last recorded hop when present.
// N == 0 means the target was never reached.
func targetTTL(baseHops []hopResult) (int, string) {
	for _, h := range baseHops {
		if h.targeted {
			return h.ttl, h.resp
		}
	}
	return 0, ""
}

// drainCh empties a response channel without blocking — the same pattern
// DrainAndUnregisterFor uses, applied between TTLs of a fixed-flow sweep.
func drainCh(ch chan string) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

// ──────────────────────────────────────────────────────────────────
// Output helpers
// ──────────────────────────────────────────────────────────────────

// CSV headers shared by the flat outputs and the per-IP files.
const ttlVerdictHeader = "ip,label,probe,verdict,decided_hop,hop_ip,baseline_N,detail"

// built from ttlSamples so the header can never drift from the row width
var ttlHopsHeader = ttlHopsHeaderFor(ttlSamples)

func ttlHopsHeaderFor(n int) string {
	var b strings.Builder
	b.WriteString("ip,label,probe,ttl")
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, ",hop_ip%d,response%d,class%d,ipid%d", i, i, i, i)
	}
	return b.String()
}

// perIPWrite appends body (already newline-terminated) to <perIPDir>/<ip>/<name>,
// writing `header` first if that file is new. Caller must hold outMu.
func (r *ttlRunner) perIPWrite(rawIP, name, header, body string) {
	if r.perIPDir == "" || body == "" {
		return
	}
	dir := filepath.Join(r.perIPDir, sanitizeIP(rawIP))
	path := filepath.Join(dir, name)
	if !r.perIPStarted[path] {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return
		}
		f, err := os.Create(path)
		if err != nil {
			return
		}
		fmt.Fprintln(f, header)
		fmt.Fprint(f, body)
		f.Close()
		r.perIPStarted[path] = true
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	fmt.Fprint(f, body)
	f.Close()
}

// writeHops appends the per-TTL trace of one sweep to the hops file (if
// enabled): one row per hop, so the full hop-by-hop path is recorded, not
// just the collapsed verdict.
// logSend appends one row per outbound send (gated on -ttl-sendlog): the IP-ID
// of THIS send, so the pcap splitter can attribute even silent-hop / retry sends
// that never drew a reply and thus have no row in the hops CSV. Serialised on
// outMu like the other output writers.
// shadow must be probe.EmitsShadowIPID for this probe. ipid2 is written ONLY
// then: for the other 507 probes that IP-ID is never sent and is not reserved,
// so logging it would make the splitter index an ID another send may own.
func (r *ttlRunner) logSend(dst [4]byte, probeID string, ttl int, ipid, port uint16, shadow bool, seq, ack uint32) {
	if r.sendLog == nil {
		return
	}
	ipid2 := ""
	if shadow {
		ipid2 = strconv.FormatUint(uint64(ipid^probe.ShadowIPIDXOR), 10)
	}
	r.outMu.Lock()
	fmt.Fprintf(r.sendLog, "%s,%s,%d,%d,%d,%s,%d,%d\n",
		net.IP(dst[:]).String(), probeID, ttl, ipid, port, ipid2, seq, ack)
	r.outMu.Unlock()
}

func (r *ttlRunner) writeHops(t Target, probeID string, hops []hopResult) {
	if r.hopsFile == nil && r.perIPDir == "" {
		return
	}
	var b strings.Builder
	for _, h := range hops {
		samp := h.samples
		if len(samp) == 0 {
			// hop has no per-sample record (blind fire / appended late-catch) —
			// show its combined result as sample 1.
			samp = []hopSample{{ipid: h.ipid, resp: h.resp, srcIP: h.srcIP, targeted: h.targeted, silent: h.silent}}
		}
		fmt.Fprintf(&b, "%s,%s,%s,%d", t.Raw, csvField(t.Label), probeID, h.ttl)
		// ttlSamples columns, not a hardcoded 3: they were equal, so a change to
		// ttlSamples would have dropped the extra samples with no error.
		for i := 0; i < ttlSamples; i++ {
			if i < len(samp) {
				s := samp[i]
				resp := s.resp
				// Marked in-band rather than as new columns: every analysis script
				// in this tree reads response1..3 positionally, and a prefix match
				// on "ICMP:" still works.
				if s.fromShadow {
					resp += "(shadow)"
				}
				if s.shadowResp != "" {
					resp += "|shadow=" + s.shadowResp
				}
				fmt.Fprintf(&b, ",%s,%s,%s,%d", s.srcIP, csvField(resp), sampleClass(s), s.ipid)
			} else {
				b.WriteString(",,,,") // empty sample slot
			}
		}
		b.WriteByte('\n')
	}
	body := b.String()
	r.outMu.Lock()
	defer r.outMu.Unlock()
	if r.hopsFile != nil {
		fmt.Fprint(r.hopsFile, body)
	}
	r.perIPWrite(t.Raw, "hops.csv", ttlHopsHeader, body)
}

// csvField makes a free-text value safe for a comma-split CSV.
//
// `detail` is prose and several of its forms carry commas — "no target reply,
// no rewrite, no differential drop" is the fall-through of attribute() and put
// 10 fields on an 8-field row. Measured on the round-2 output: 148 of 202,474
// rows. csv.DictReader survives it (the extras land under the None key, so the
// first seven columns still parse and no published result is affected), but a
// plain split does not, and the detail itself is destroyed either way.
//
// Substituting rather than quoting keeps the file splittable on "," — every
// analysis script in this tree assumes that — and no detail string needs a
// literal comma to be readable.
func csvField(s string) string {
	if !strings.ContainsAny(s, ",\n\r") {
		return s
	}
	return strings.NewReplacer(",", ";", "\n", " ", "\r", " ").Replace(s)
}

// emitRow writes one verdict row under the output lock, so concurrent target
// workers never interleave partial lines in the shared verdict CSV.
func (r *ttlRunner) emitRow(of *os.File, t Target, probeID, verdict string, decidedHop int, hopIP string, baselineN int, detail string) {
	line := fmt.Sprintf("%s,%s,%s,%s,%d,%s,%d,%s\n",
		t.Raw, csvField(t.Label), probeID, verdict, decidedHop, hopIP, baselineN, csvField(detail))
	r.outMu.Lock()
	defer r.outMu.Unlock()
	fmt.Fprint(of, line)
	r.perIPWrite(t.Raw, "verdict.csv", ttlVerdictHeader, line)
}

// hopClass labels one hop's outcome for the trace CSV.
func hopClass(h hopResult) string {
	switch {
	case h.targeted:
		return "target"
	case h.silent:
		return "silent"
	case strings.HasPrefix(h.resp, "ICMP:11/0"):
		return "ttl-exceeded"
	case strings.HasPrefix(h.resp, "ICMP:"):
		return "reject"
	default:
		return "reply"
	}
}

// sampleClass labels one sample's outcome for the per-sample CSV columns.
func sampleClass(s hopSample) string {
	switch {
	case s.targeted:
		return "target"
	case s.silent:
		return "silent"
	case strings.HasPrefix(s.resp, "ICMP:11/0"):
		return "ttl-exceeded"
	case strings.HasPrefix(s.resp, "ICMP:"):
		return "reject"
	default:
		return "reply"
	}
}

// writePivot writes the per-IP matrix CSV: rows are hops (TTL 1..maxHop),
// columns are label, hops, then a (response, details) pair per probe in
// probeOrder — one file per target at <TTLDir>/<ip>.csv. Two header rows:
// the probe name spans its pair (like the spreadsheet view), then the
// response/details sub-headers.
func (r *ttlRunner) writePivot(t Target, probeOrder []string, hopsByProbe map[string][]hopResult) {
	// Index each probe's hops by TTL and find the deepest hop any probe reached.
	idx := make(map[string]map[int]hopResult, len(probeOrder))
	maxHop := 0
	for id, hs := range hopsByProbe {
		m := make(map[int]hopResult, len(hs))
		for _, h := range hs {
			m[h.ttl] = h
			if h.ttl > maxHop {
				maxHop = h.ttl
			}
		}
		idx[id] = m
	}

	path := filepath.Join(r.cfg.TTLDir, sanitizeIP(t.Raw)+".csv")
	f, err := os.Create(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] cannot create %s: %v\n", path, err)
		return
	}
	defer f.Close()

	// Canonical hop IPs from the baseline (the first probe in order) — the
	// hop_ip anchor. When a probe's per-hop `details` differs from this, that
	// hop is where the probe diverged from the normal path.
	baseHopIP := map[int]string{}
	if len(probeOrder) > 0 {
		for _, h := range hopsByProbe[probeOrder[0]] {
			baseHopIP[h.ttl] = h.srcIP
		}
	}

	// Header row 1: probe name over its (response, details) pair; row 2: the
	// response/details sub-headers.
	var h1, h2 strings.Builder
	h1.WriteString("label,hops,hop_ip")
	h2.WriteString(",,") // three empty cells sit under label,hops,hop_ip
	for _, id := range probeOrder {
		h1.WriteString("," + id + ",")
		h2.WriteString(",response,details")
	}
	fmt.Fprintln(f, h1.String())
	fmt.Fprintln(f, h2.String())

	// One data row per hop.
	for hop := 1; hop <= maxHop; hop++ {
		var row strings.Builder
		fmt.Fprintf(&row, "%s,%d,%s", t.Label, hop, baseHopIP[hop])
		for _, id := range probeOrder {
			if h, ok := idx[id][hop]; ok {
				row.WriteString("," + cellResp(h) + "," + cellDetails(h))
			} else {
				row.WriteString(",,") // probe stopped before this hop (reached target earlier)
			}
		}
		fmt.Fprintln(f, row.String())
	}
}

// cellResp is a matrix cell's response text: the raw response with the ICMP
// [source] stripped (that goes in details), or TIMEOUT when silent.
func cellResp(h hopResult) string {
	if h.silent || h.resp == "" {
		return "TIMEOUT"
	}
	if i := strings.IndexByte(h.resp, '['); i >= 0 {
		return h.resp[:i]
	}
	return h.resp
}

// cellDetails is a matrix cell's details text: the IP that answered (the hop
// for a TTL-exceeded/reject, the target for a TCP reply), "" if silent.
func cellDetails(h hopResult) string { return h.srcIP }

// sanitizeIP makes a target's raw string safe as a filename.
func sanitizeIP(s string) string {
	return strings.NewReplacer("/", "_", ":", "_", " ", "_").Replace(s)
}

// verdictClass collapses a verdict to its bare kind (dropping the "@hop"
// suffix) for the per-target tally.
func verdictClass(verdict string) string {
	if i := strings.IndexByte(verdict, '@'); i >= 0 {
		return verdict[:i]
	}
	return verdict
}

// summariseTally renders the per-target verdict counts in a stable order.
func summariseTally(tally map[string]int) string {
	order := []string{"TARGET", "TRANSPARENT", "REWRITE", "MIDDLEBOX", "TARGET-DROP", "INCONCLUSIVE", "UNRESOLVED", "BUILD_ERR", "SEND_ERR"}
	seen := map[string]bool{}
	parts := make([]string, 0, len(tally))
	for _, k := range order {
		if n, ok := tally[k]; ok {
			parts = append(parts, fmt.Sprintf("%s=%d", k, n))
			seen[k] = true
		}
	}
	// Any verdict kind not in the canonical order (defensive).
	for k, n := range tally {
		if !seen[k] {
			parts = append(parts, fmt.Sprintf("%s=%d", k, n))
		}
	}
	return strings.Join(parts, " ")
}

// ── Burst sweep: fire every TTL, then collect once ──────────────────────────
//
// The blocking sweep pays its timeout PER SILENT HOP. Measured on the baseline
// probe across 120 targets, 90.4% of elapsed sweep time is that dead wait
// (1,887 s of 2,088 s) against 9.6% spent on replies actually arriving. Firing
// the whole sweep and collecting once pays it ONCE:
//
//	40 sends over 34.3 s   blocking          1.2 pps
//	40 sends over  2.0 s   burst @ 50 ms    20.0 pps   + 2 s collect = 4 s
//
// 50 ms spacing is deliberately SLOWER than the 24 pps the blocking sweep
// already reaches while hops are answering, so it asks nothing new of the
// routers' ICMP rate limiters. fireFrag does the same thing UNPACED (14 sends in
// 0.1 s, ~140 pps) and pays 5.3 points of reply rate for it — that is the cost
// this avoids, and the reason the pacing is not optional.
//
// It is only sound because replies now carry a key. Firing everything means they
// arrive out of order and after their probe has moved on; without seq/ipid this
// would be the "whoever is waiting" attribution that scattered nine RSTs from
// one probe across three.
//
// NOT used for the baseline. The baseline sweeps to maxHops and STOPS at the
// first target reply — that is how N is found. A burst cannot stop, so it would
// send all 40 TTLs and draw ~78 needless RSTs from the target instead of 1.
type burstSend struct {
	ttl    int
	sample int
	ipid   uint16
	expect uint32 // the canonical key: what the resolver looks the send up by
	ack    uint32
	// keys is EVERY (expect, ack) pair registered for this send. F5.4.len_5 has
	// two — both fragments assert bytes 0-4, so the reassembled seq is the
	// target's overlap policy and either may come back. Releasing only `expect`
	// left the other registered for the life of the run.
	keys [][2]uint32
	sent [][]byte
}

// fireOne builds and sends one probe instance without waiting. Its IP-ID and
// TCP keys stay registered so the collection pass can resolve them; the caller
// must release them.
func (r *ttlRunner) fireOne(dst [4]byte, p *probe.Probe, port uint16, ttl int) (burstSend, bool) {
	shadow := probe.EmitsShadowIPID(p)
	ipid := r.uniqueIPID(shadow)
	seq, ack := r.uniqueSeq(), r.uniqueSeq()
	probe.RegisterIPIDFor(r.cfg.SrcIP, dst, ipid, port)
	if shadow {
		probe.RegisterIPIDFor(r.cfg.SrcIP, dst, ipid^probe.ShadowIPIDXOR, port)
	}
	// Release on every failure path. sweepBurst skips a failed send, so anything
	// registered here would stay registered for the life of the run: a later
	// reply could match a key belonging to a packet that never went out.
	release := func() {
		probe.UnregisterIPIDFor(r.cfg.SrcIP, dst, ipid)
		if shadow {
			probe.UnregisterIPIDFor(r.cfg.SrcIP, dst, ipid^probe.ShadowIPIDXOR)
		}
	}
	tsval := r.tsval
	pkts, err := probe.BuildPackets(p, probe.BuildOptions{
		Src: r.cfg.SrcIP, Dst: dst, SrcPort: port, DstPort: r.cfg.DstPort,
		Seq: seq, Ack: ack, IPID: ipid, TTL: uint8(ttl), FixedTSVal: &tsval,
	})
	if err != nil {
		release()
		return burstSend{}, false
	}
	expect := seq + 1
	cands := wireCandidates(pkts)
	if len(cands) == 0 { // no readable TCP header (bad IHL): key on what we asked for
		cands = [][2]uint32{{expect, ack}}
	}
	expect, ack = cands[0][0], cands[0][1]
	// DEFERRED, not live: nothing is waiting, so a reply must be captured for
	// the collection pass rather than handed to whichever probe is reading.
	for _, c := range cands {
		probe.RegisterTCPFrag(dst, c[0], c[1])
	}
	for i, pkt := range pkts {
		if i > 0 {
			time.Sleep(r.cfg.FragDelay)
		}
		if err := probe.SendRaw(r.sendFd, dst, pkt); err != nil {
			// Partially sent: the fragments already on the wire may still draw a
			// reply, but this send will not be collected, so drop its keys.
			release()
			for _, c := range cands {
				probe.UnregisterTCPFrag(dst, c[0], c[1])
			}
			return burstSend{}, false
		}
	}
	r.logSend(dst, p.ID, ttl, ipid, port, shadow, seq, ack)
	return burstSend{ttl: ttl, ipid: ipid, expect: expect, ack: ack,
		keys: cands, sent: pkts}, true
}

// sweepBurst fires ttl 1..maxTTL x samples at `pace`, waits `collect`, then
// resolves every send from the IP-ID and TCP captures.
func (r *ttlRunner) sweepBurst(dst [4]byte, targetStr string, p *probe.Probe,
	maxTTL, samples int, port uint16, pace, collect time.Duration) []hopResult {

	fired := make([]burstSend, 0, maxTTL*samples)
	for ttl := 1; ttl <= maxTTL; ttl++ {
		for s := 0; s < samples; s++ {
			bs, ok := r.fireOne(dst, p, port, ttl)
			if !ok {
				continue
			}
			bs.sample = s
			fired = append(fired, bs)
			time.Sleep(pace)
		}
	}
	time.Sleep(collect)

	// Phase-1's blocking send demoted its key into r.demoted and no `sweep` will
	// run to drain it in burst mode.
	r.releaseDemoted(dst, nil)

	shadow := probe.EmitsShadowIPID(p)
	byTTL := make(map[int]*hopResult, maxTTL)
	order := make([]int, 0, maxTTL)
	// sends that resolved to nothing on the first pass, re-checked below
	type lateRef struct {
		ttl, sample int
		ipid        uint16
		expect      uint32      // the canonical key the resolver looks up
		keys        [][2]uint32 // every pair to release, both halves of each
		sent        [][]byte
	}
	var late []lateRef
	for _, bs := range fired {
		h, ok := byTTL[bs.ttl]
		if !ok {
			h = &hopResult{ttl: bs.ttl, silent: true}
			byTTL[bs.ttl] = h
			order = append(order, bs.ttl)
		}
		one := hopResult{ttl: bs.ttl, ipid: bs.ipid, sent: bs.sent, silent: true}
		if !takeHopICMP(&one, dst, bs.ipid, targetStr, shadow) {
			if resp, hit := r.takeTCPHit(dst, bs.expect); hit {
				one.resp, one.srcIP, one.targeted, one.silent = resp, targetStr, true, false
			}
		}
		h.samples = append(h.samples, hopSample{
			ipid: one.ipid, expect: bs.expect, resp: one.resp, srcIP: one.srcIP,
			targeted: one.targeted, silent: one.silent,
		})
		if one.silent {
			late = append(late, lateRef{ttl: bs.ttl, sample: len(h.samples) - 1,
				ipid: bs.ipid, expect: bs.expect, keys: bs.keys, sent: bs.sent})
		}
		// First non-silent sample defines the hop; a target-sourced one wins, the
		// same precedence the blocking sweep applies.
		if !one.silent && (h.silent || (one.targeted && !h.targeted)) {
			h.resp, h.srcIP, h.ipid = one.resp, one.srcIP, one.ipid
			h.targeted, h.silent = one.targeted, false
			h.quote, h.sent = one.quote, bs.sent // quoteRewrittenAll needs both
		}
		if !one.silent { // a silent send is re-checked below; keep its keys
			probe.UnregisterIPIDFor(r.cfg.SrcIP, dst, bs.ipid)
			if shadow {
				probe.UnregisterIPIDFor(r.cfg.SrcIP, dst, bs.ipid^probe.ShadowIPIDXOR)
			}
			for _, c := range bs.keys {
				probe.UnregisterTCPFrag(dst, c[0], c[1])
			}
		}
	}
	// Straggler pass. NOT a wait — recordSweepICMP files every ICMP the instant
	// it arrives, before any registration check, so a late reply is already in
	// the map and sleeping longer only widens the band by the length of the
	// sleep. What a straggler needs is a LATER READ, and the only free one is
	// the time the sends themselves took: re-reading here catches whatever
	// landed while the first pass was walking `fired`.
	//
	// This does NOT catch a 30 s reassembly 11/1. That reply is recorded and
	// correctly keyed — sweepKey is (dst, ipid) and uniqueIPID makes ipid unique
	// within the target — but this probe's row is written on return and nothing
	// reads the key again. Only fragment probes have somewhere to put it, via
	// pendingFrag and the grace. ReapSweepICMP counts what is left unread so the
	// size of that gap is measured rather than assumed.
	if len(late) > 0 {
		for _, l := range late {
			h := byTTL[l.ttl]
			one := hopResult{ttl: l.ttl, ipid: l.ipid, sent: l.sent, silent: true}
			if !takeHopICMP(&one, dst, l.ipid, targetStr, shadow) {
				resp, hit := r.takeTCPHit(dst, l.expect)
				if !hit {
					continue
				}
				one.resp, one.srcIP, one.targeted, one.silent = resp, targetStr, true, false
			}
			h.samples[l.sample] = hopSample{ipid: one.ipid, expect: l.expect,
				resp: one.resp, srcIP: one.srcIP, targeted: one.targeted, silent: false}
			// Same precedence as the first pass and as the blocking sweep: a
			// target-sourced sample OVERRIDES an already-recorded router reply.
			// Without the second clause a hop whose 11/0 arrived on time and whose
			// target RST arrived late stayed targeted=false — and attribute()
			// reads exactly that field to decide "reached the target".
			if h.silent || (one.targeted && !h.targeted) {
				h.resp, h.srcIP, h.ipid = one.resp, one.srcIP, one.ipid
				h.targeted, h.silent = one.targeted, false
				h.quote, h.sent = one.quote, l.sent
			}
		}
	}

	for _, l := range late { // now release the re-checked ones
		probe.UnregisterIPIDFor(r.cfg.SrcIP, dst, l.ipid)
		if shadow {
			probe.UnregisterIPIDFor(r.cfg.SrcIP, dst, l.ipid^probe.ShadowIPIDXOR)
		}
		for _, c := range l.keys {
			probe.UnregisterTCPFrag(dst, c[0], c[1])
		}
	}

	sort.Ints(order)
	hops := make([]hopResult, 0, len(order))
	for _, t := range order {
		hops = append(hops, *byTTL[t])
		// The blocking sweep stops at the first target reply; a burst cannot, so
		// truncate here instead to keep the shape identical for `attribute`.
		if byTTL[t].targeted {
			break
		}
	}
	return hops
}
