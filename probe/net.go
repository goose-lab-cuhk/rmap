package probe

import (
	"math/rand"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// OS-agnostic networking primitives: port allocation, pending-response
// registry, flag-label formatting, and the WaitResp blocking helper.
//
// AF_PACKET send/listen is Linux-only and lives in raw_linux.go;
// non-Linux builds get stub implementations from raw_other.go so the
// project compiles for development on macOS while the runtime targets
// the Linux testbed.

// ──────────────────────────────────────────────────────────────────
// L2 / source-IP configuration (used by Linux raw socket impl)
// ──────────────────────────────────────────────────────────────────

var (
	l2IfaceIndex int
	l2SrcMAC     [6]byte
	l2DstMAC     [6]byte
	localSrcIP   [4]byte
)

// ConfigureL2 stores the interface index and MAC addresses used when
// building raw Ethernet frames.
func ConfigureL2(ifaceIndex int, srcMAC, dstMAC [6]byte) {
	l2IfaceIndex = ifaceIndex
	l2SrcMAC = srcMAC
	l2DstMAC = dstMAC
}

// ConfigureSrcIP records the local IPv4 address so the listener can
// drop inbound traffic not destined to this scanner.
func ConfigureSrcIP(ip [4]byte) { localSrcIP = ip }

// globalProbeDB is the optional SQLite database used by handleICMP to
// record late ICMPs that arrive after a probe's WaitResp has already
// returned TIMEOUT. nil disables late-ICMP recording.
var globalProbeDB *ProbeDB

// ConfigureProbeDB installs the global probe database.
func ConfigureProbeDB(db *ProbeDB) { globalProbeDB = db }

// sentSink, when non-nil, receives a copy of every IP packet SendRaw
// transmits — the -sent-pcap capture. Set once before sending; read by
// the (possibly concurrent) send path, so it must not change mid-run.
var sentSink *PcapWriter

// ConfigureSentPcap installs a PcapWriter that records every sent packet.
// Pass nil to disable.
func ConfigureSentPcap(w *PcapWriter) { sentSink = w }

// ──────────────────────────────────────────────────────────────────
// Global packets-per-second rate limiter (-pps)
// ──────────────────────────────────────────────────────────────────

// ppsTokens, when non-nil, gates every packet SendRaw transmits: a
// sender must receive one token before sending one packet. A single
// producer goroutine refills the channel at the configured rate, so the
// AGGREGATE send rate across all workers is capped — not the per-worker
// rate. nil means unlimited (the default).
var ppsTokens chan struct{}

// ConfigurePPS installs a global packets-per-second cap shared by every
// sender. pps <= 0 disables limiting. Each packet counts individually,
// so a 5-fragment probe consumes 5 tokens. Call once at startup before
// any sending begins (no synchronisation with the send path).
//
// Implementation: a token bucket fed by one 200 Hz producer goroutine.
// Each 5 ms tick deposits pps*0.005 tokens; the fractional remainder is
// carried so rates that aren't multiples of 200 still average exactly
// (e.g. 12345 pps). The buffer caps bursts to ~100 ms of traffic and
// lets brief sender stalls be absorbed without losing the long-run rate.
func ConfigurePPS(pps int) {
	if pps <= 0 {
		ppsTokens = nil
		return
	}
	const tick = 5 * time.Millisecond
	perTick := float64(pps) * tick.Seconds()
	burst := pps / 10
	if burst < 8 {
		burst = 8
	}
	ch := make(chan struct{}, burst)
	go func() {
		t := time.NewTicker(tick)
		defer t.Stop()
		var carry float64
		for range t.C {
			carry += perTick
			n := int(carry)
			carry -= float64(n)
			for i := 0; i < n; i++ {
				select {
				case ch <- struct{}{}:
				default: // bucket full: rate already satisfied, drop token
				}
			}
		}
	}()
	ppsTokens = ch
}

// awaitSendToken blocks until the pps limiter permits one more packet.
// No-op when limiting is disabled (ppsTokens == nil).
func awaitSendToken() {
	if ppsTokens != nil {
		<-ppsTokens
	}
}

// ──────────────────────────────────────────────────────────────────
// Port allocation + pending-response registry
// ──────────────────────────────────────────────────────────────────

type pendingKey struct {
	dst  [4]byte
	port uint16
}

var (
	pendingMu sync.RWMutex
	pending   = make(map[pendingKey]chan string)

	portCounter uint32
	portBase    uint32
	portRange   uint32
)

// ConfigurePorts sets the source-port window used by both allocators.
func ConfigurePorts(base, pRange uint32) {
	portBase = base
	portRange = pRange
	portCounter = 0
}

// allocPort returns the next port in the rotating window. Used by
// AllocAndRegisterFor, where a FRESH port per probe is required — see the
// retransmission note there.
func allocPort() uint16 {
	v := atomic.AddUint32(&portCounter, 1)
	return uint16(portBase + (v % portRange))
}

// portForDst derives a source port that is a pure function of the target
// address, so the SAME target is always probed from the SAME port.
//
// Why this must not come from a rotating counter: the source port is one of the
// five fields routers hash for ECMP (srcIP, dstIP, proto, sport, dport). In this
// tool the other four are fixed — one vantage point, one target, TCP, one
// -port — so the source port is the ONLY input that varies, and it alone selects
// which equal-cost path the probe takes. Pinning one port per target is what
// makes every probe to that target traverse ONE path, so a difference between
// two probes is the device's behaviour and not two different routes. (Same
// reason Paris-traceroute holds the flow identifier constant.)
//
// The counter version pinned the port only WITHIN a run: worker scheduling is
// nondeterministic, so a target drew a different port next time. Measured
// across two runs of the same 120 targets, 118/120 got a different port and
// 59/120 then took a materially different path, through a sibling ECMP
// router. That makes results from two runs non-comparable,
// which matters whenever a probe set is split across runs or a target is
// re-measured later.
//
// FNV-1a over the four address bytes: cheap, well-spread over the low bits we
// keep, and deterministic across machines and Go versions (unlike maphash).
// Two DIFFERENT targets landing on the same port is harmless — `pending` is
// keyed by {dst, port}, so their reply channels stay distinct.
func portForDst(dst [4]byte) uint16 {
	const (
		offset32 = 2166136261
		prime32  = 16777619
	)
	h := uint32(offset32)
	for _, b := range dst {
		h ^= uint32(b)
		h *= prime32
	}
	return uint16(portBase + (h % portRange))
}

// AllocAndRegisterFor reserves a FRESH source port for one probe and returns
// the response channel WaitResp reads from. Use this when probes to a target
// run back-to-back and must not hear each other's replies (the campaign path:
// runOneProbe calls this per probe).
//
// Why a fresh port and not the stable portForDst: dispatch() matches an inbound
// TCP reply on {dst, ourPort} alone — no sequence/ACK check — and we never RST a
// SYN-ACK, so a responsive target keeps RETRANSMITTING it for ~30s (≈1,3,7,15,31s).
// If the next probe reused the same port it would receive those retransmissions
// and record a response it never elicited, polluting several probes from one
// SYN-ACK. A fresh port means the retransmission lands on a port nobody is
// registered on and is correctly dropped.
//
// The cost is that the port — the only ECMP hash field that varies here — differs
// per probe, so probes to one target may take different paths. Callers that need
// one path for all probes must use AllocAndRegisterStableFor instead, and must
// be structured so stale replies cannot be misattributed.
func AllocAndRegisterFor(dst [4]byte) (uint16, chan string) {
	for tries := 0; tries < int(portRange); tries++ {
		port := allocPort()
		key := pendingKey{dst: dst, port: port}
		ch := make(chan string, 8)
		pendingMu.Lock()
		if _, exists := pending[key]; exists {
			pendingMu.Unlock()
			continue
		}
		pending[key] = ch
		pendingMu.Unlock()
		return port, ch
	}
	// Fallback if range is fully busy.
	port := allocPort()
	key := pendingKey{dst: dst, port: port}
	ch := make(chan string, 8)
	pendingMu.Lock()
	pending[key] = ch
	pendingMu.Unlock()
	return port, ch
}

// AllocAndRegisterStableFor reserves the port that portForDst pins to this
// target — the SAME port on every run — and returns its response channel.
//
// Use this where ONE port must serve every probe to a target so they all
// traverse ONE ECMP path, which is what makes a difference between two probes
// attributable to the device rather than to two different routes. The TTL
// sweep needs exactly that, and is safe to do it because its sends are
// sequential with draining in between.
//
// Do NOT use it for back-to-back independent probes: sharing a port lets a
// retransmitted reply from the previous probe land on the next one (see
// AllocAndRegisterFor).
//
// If that exact {dst, port} is already registered, it walks forward
// deterministically from the hashed base so a retry stays reproducible.
func AllocAndRegisterStableFor(dst [4]byte) (uint16, chan string) {
	base := uint32(portForDst(dst)) - portBase
	for tries := uint32(0); tries < portRange; tries++ {
		port := uint16(portBase + (base+tries)%portRange)
		key := pendingKey{dst: dst, port: port}
		ch := make(chan string, 8)
		pendingMu.Lock()
		if _, exists := pending[key]; exists {
			pendingMu.Unlock()
			continue
		}
		pending[key] = ch
		pendingMu.Unlock()
		return port, ch
	}
	// Whole range busy for this dst: keep the hashed port rather than a counter
	// one, so this target's path stays identical to every other run.
	port := portForDst(dst)
	key := pendingKey{dst: dst, port: port}
	ch := make(chan string, 8)
	pendingMu.Lock()
	pending[key] = ch
	pendingMu.Unlock()
	return port, ch
}

// DrainAndUnregisterFor removes the pending registration and drains
// any queued late responses so they cannot leak into a future probe.
func DrainAndUnregisterFor(dst [4]byte, port uint16, ch chan string) {
	pendingMu.Lock()
	delete(pending, pendingKey{dst: dst, port: port})
	pendingMu.Unlock()
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func dispatch(dst [4]byte, ourPort uint16, resp string) {
	pendingMu.RLock()
	ch, ok := pending[pendingKey{dst: dst, port: ourPort}]
	pendingMu.RUnlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
}

// dispatchUnmatchedForTarget delivers one weak ICMP:UNMATCHED signal to
// the sole live probe for a target when target-level attribution is sound
// but exact port-level attribution failed (e.g. the ICMP quoted too few
// bytes, or quoted a fragment whose IPID is no longer registered). If
// there is not exactly one live probe for that target, nothing is
// delivered — the signal would be ambiguous. Mirrors v3.
func dispatchUnmatchedForTarget(dst [4]byte) bool {
	pendingMu.RLock()
	var (
		ch      chan string
		matches int
	)
	for k, v := range pending {
		if k.dst == dst {
			matches++
			ch = v
			if matches > 1 {
				break
			}
		}
	}
	pendingMu.RUnlock()
	if matches != 1 || ch == nil {
		return false
	}
	select {
	case ch <- "ICMP:UNMATCHED":
	default:
	}
	return true
}

func inPortRange(port uint16) bool {
	p := uint32(port)
	return p >= portBase && p < portBase+portRange
}

// RandIPID returns a non-zero random 16-bit IP ID.
func RandIPID() uint16 { return uint16(rand.Intn(0xFFFE) + 1) }

// ──────────────────────────────────────────────────────────────────
// IP-ID registry — attribute ICMP quoting a non-first fragment
// ──────────────────────────────────────────────────────────────────
//
// An ICMP error quotes the offending IP header + first 8 bytes. For a
// non-first fragment those 8 bytes are TCP payload, not the TCP header —
// so there is no source port to key on. Before a multi-packet (fragmented
// or overlapping) probe sends its fragments, the engine registers that
// datagram's (src,dst,ipid) → source port here, so handleICMP can still
// map such a quote back to the probe. Entries expire on a TTL because the
// owning probe's WaitResp returns long before a late reassembly-timeout
// ICMP (type 11/1) can arrive (30-60 s later). Ported from v3.

type ipidKey struct {
	src  [4]byte
	dst  [4]byte
	ipid uint16
}

type ipidEntry struct {
	port      uint16
	expiresAt int64 // UnixNano
}

const ipidEntryTTL = 45 * time.Second

var (
	ipidMu       sync.RWMutex
	ipidPending  = make(map[ipidKey]ipidEntry)
	ipidRegCount uint32
)

func purgeExpiredIPIDsLocked(now int64) {
	for k, v := range ipidPending {
		if now >= v.expiresAt {
			delete(ipidPending, k)
		}
	}
}

// RegisterIPIDFor records the source port that owns one fragmented
// datagram, so an ICMP quote of any of its fragments can be attributed.
// Call once before sending the fragments. Cleanup is TTL-based (a sweep
// runs every 1024 registrations); UnregisterIPIDFor is optional.
func RegisterIPIDFor(src, dst [4]byte, ipid uint16, srcPort uint16) {
	now := time.Now().UnixNano()
	ipidMu.Lock()
	if atomic.AddUint32(&ipidRegCount, 1)%1024 == 0 {
		purgeExpiredIPIDsLocked(now)
	}
	ipidPending[ipidKey{src: src, dst: dst, ipid: ipid}] = ipidEntry{
		port:      srcPort,
		expiresAt: now + int64(ipidEntryTTL),
	}
	ipidMu.Unlock()
}

// UnregisterIPIDFor removes one fragment registration early. Optional —
// the TTL sweep handles cleanup, and late reassembly-timeout ICMPs need
// the entry to survive past the probe's WaitResp.
func UnregisterIPIDFor(src, dst [4]byte, ipid uint16) {
	ipidMu.Lock()
	delete(ipidPending, ipidKey{src: src, dst: dst, ipid: ipid})
	ipidMu.Unlock()
}

// lookupIPIDPort resolves a non-first-fragment ICMP quote back to the
// source port of the probe that sent the original fragmented datagram.
func lookupIPIDPort(src, dst [4]byte, ipid uint16) (uint16, bool) {
	now := time.Now().UnixNano()
	key := ipidKey{src: src, dst: dst, ipid: ipid}
	ipidMu.RLock()
	entry, ok := ipidPending[key]
	ipidMu.RUnlock()
	if !ok {
		return 0, false
	}
	if now >= entry.expiresAt {
		ipidMu.Lock()
		delete(ipidPending, key)
		ipidMu.Unlock()
		return 0, false
	}
	return entry.port, true
}

// ──────────────────────────────────────────────────────────────────
// WaitResp + TCP flag formatting
// ──────────────────────────────────────────────────────────────────

// WaitResp blocks until the response channel produces an attributed
// value or the timeout fires. Returns "TIMEOUT" on timeout.
//
// ICMP:UNMATCHED is a weak signal: it is remembered but does not outrank
// a later, stronger attributed response (RST/SYN-ACK/exact ICMP). So we
// keep reading after seeing one, and only fall back to "ICMP:UNMATCHED"
// if the timeout fires with nothing stronger having arrived. Mirrors v3.
func WaitResp(ch chan string, timeout time.Duration) string {
	t := time.NewTimer(timeout)
	defer t.Stop()
	sawUnmatched := false
	for {
		select {
		case r, ok := <-ch:
			if !ok {
				return "ERROR:channel_closed"
			}
			if r == "ICMP:UNMATCHED" {
				sawUnmatched = true
				continue
			}
			return r
		case <-t.C:
			if sawUnmatched {
				return "ICMP:UNMATCHED"
			}
			return "TIMEOUT"
		}
	}
}

// tcpFlagLabel converts a TCP flag byte to a stable dash-joined label.
func tcpFlagLabel(flags uint8) string {
	if flags == 0 {
		return "TCP-0x00"
	}
	parts := make([]string, 0, 8)
	if flags&TCPFin != 0 {
		parts = append(parts, "FIN")
	}
	if flags&TCPSyn != 0 {
		parts = append(parts, "SYN")
	}
	if flags&TCPRst != 0 {
		parts = append(parts, "RST")
	}
	if flags&TCPPsh != 0 {
		parts = append(parts, "PSH")
	}
	if flags&TCPAck != 0 {
		parts = append(parts, "ACK")
	}
	if flags&TCPUrg != 0 {
		parts = append(parts, "URG")
	}
	if flags&TCPEce != 0 {
		parts = append(parts, "ECE")
	}
	if flags&TCPCwr != 0 {
		parts = append(parts, "CWR")
	}
	return strings.Join(parts, "-")
}

// ──────────────────────────────────────────────────────────────────
// TCP send registry — attribute a returning RST to the send that caused it
// ──────────────────────────────────────────────────────────────────
//
// dispatch() matches an inbound TCP reply on {dst, ourPort} alone. That is
// sound for the campaign path, which takes a FRESH port per probe via
// AllocAndRegisterFor — a stale reply lands on a port nobody is registered on
// and is dropped. It is NOT sound for -ttl-attribution, which pins one port per
// target (AllocAndRegisterStableFor) so every probe traverses one ECMP path:
// there, all ~15,800 sends to a target share a 4-tuple and any TCP reply is
// accepted by whichever send happens to be waiting.
//
// Measured: F6.1.lequal_rshort_rev made 9 deep sends to one target and drew 9
// RSTs (all ip.ttl=237, i.e. 18 hops away). They landed 1/4/4 across three
// consecutive probes; the probe credited with four had every one of its own
// fragments die at hop 3.
//
// The only fields of ours a TCP reply echoes are the sequence numbers, so the
// runner varies seq AND ack per send and registers them here. Measured over
// 758,345 replies on 2,393 targets:
//
//	ACK bit set    ack - {0,1,2} matches a send   94.38%
//	ACK bit clear  RST.seq matches a sent ack      4.65%
//	no match       a straggler: dropped            0.97%
//
// The {0,1,2} window is sequence-space semantics, not slop: SYN consumes one
// sequence number, SYN+FIN consumes two, a flags-only segment consumes none.
// Random 32-bit values are never within 2 of each other.
//
// OFF by default. Only RunTTLAttribution enables it, so the campaign path keeps
// its existing fresh-port behaviour untouched.

type tcpSendKey struct {
	dst [4]byte
	v   uint32
}

var (
	tcpDemuxOn atomic.Bool
	tcpSendMu  sync.RWMutex
	// LIVE sends: a blocking oneSend, released the moment it returns. Only these
	// may pass a reply through to dispatch, because dispatch routes on
	// {dst, port} — one channel per TARGET — so it delivers to whichever probe
	// happens to be reading. Filtering is therefore only safe while the send
	// that owns the key is the one waiting.
	sentSeq = map[tcpSendKey]struct{}{}
	sentAck = map[tcpSendKey]struct{}{}
	// DEFERRED sends: fireFrag is non-blocking, so by the time its reply lands
	// no probe is waiting for it and the next one is. Keeping those keys in the
	// live map would let a fragment's RST be delivered to an unrelated probe —
	// exactly the misattribution this whole mechanism exists to stop. They live
	// here instead: consulted when resolving the fragment, never by the filter.
	fragSeqReg = map[tcpSendKey]uint32{} // either key -> the canonical expect key
	fragHit    = map[tcpSendKey]string{}
	// How many BLOCKING sends are outstanding per target. A reply that matches
	// no key can still be attributed when this is exactly 1 — there is only one
	// probe it could belong to. It is 0 during a fragment probe (those do not
	// block), which is what keeps the fallback away from the case it would get
	// wrong: ~30 fragment probes fire inside any 3 s window, so "most recent"
	// there is a coin flip and is how nine RSTs from one probe ended up spread
	// across three. Same guard dispatchUnmatchedForTarget already applies to ICMP.
	liveSends = map[[4]byte]int{}
)

// exclusivePorts are ports held by exactly ONE outstanding send, where the PORT
// itself is a complete identifier and no sequence check is wanted.
//
// The reachability phase allocates a fresh port per probe and releases it on
// return, so a reply arriving there can only belong to that probe — nothing else
// holds the port. Running the seq gate on top of that cannot remove a false
// positive (there are none) and can only ADD a false negative: a target that
// answers a bare FIN with ack = seq+0 instead of seq+1 (56% of them do) would
// fail the key and be treated as "no reply", costing a full (N+2)x3 sweep for a
// probe that demonstrably reached.
//
// So: exact by construction, and marked PROVEN rather than inferred.
var (
	exclMu    sync.RWMutex
	exclPorts = map[pendingKey]struct{}{}
)

// RegisterExclusivePort declares (dst, port) as sole-owner: any TCP reply there
// is delivered without a sequence check.
func RegisterExclusivePort(dst [4]byte, port uint16) {
	exclMu.Lock()
	exclPorts[pendingKey{dst: dst, port: port}] = struct{}{}
	exclMu.Unlock()
}

func UnregisterExclusivePort(dst [4]byte, port uint16) {
	exclMu.Lock()
	delete(exclPorts, pendingKey{dst: dst, port: port})
	exclMu.Unlock()
}

func isExclusivePort(dst [4]byte, port uint16) bool {
	exclMu.RLock()
	_, ok := exclPorts[pendingKey{dst: dst, port: port}]
	exclMu.RUnlock()
	return ok
}

// ExclusivePortCount reports how many are live. Test-only: they must be released
// on return, not deferred to end-of-target — 382 probes x 2,000 workers would
// exhaust the 10,000-port range.
func ExclusivePortCount() int {
	exclMu.RLock()
	defer exclMu.RUnlock()
	return len(exclPorts)
}

// EnableTCPDemux turns per-send TCP attribution on. Call once, before sending.
func EnableTCPDemux(on bool) { tcpDemuxOn.Store(on) }

// RegisterTCPSend records the ack we EXPECT back (seq + sequence space the
// segment occupies) and the ack we sent. ack may be 0 when the probe leaves the
// field alone.
// RegisterTCPFrag records a NON-BLOCKING send. Its reply is captured for the
// fragment resolver instead of being passed to a waiting probe.
// Both keys map to expectAck, the CANONICAL name of the send: a reply may name
// either (ack-set replies echo expectAck, ack-clear ones echo the ack we sent),
// but the resolver knows the send only by expectAck. Without the indirection an
// ack-clear hit is filed under a key nothing ever looks up.
func RegisterTCPFrag(dst [4]byte, expectAck, ack uint32) {
	tcpSendMu.Lock()
	fragSeqReg[tcpSendKey{dst, expectAck}] = expectAck
	if ack != 0 {
		fragSeqReg[tcpSendKey{dst, ack}] = expectAck
	}
	tcpSendMu.Unlock()
}

// TakeTCPFragHit returns and clears any reply captured for a deferred send.
func TakeTCPFragHit(dst [4]byte, expectAck uint32) (string, bool) {
	tcpSendMu.Lock()
	defer tcpSendMu.Unlock()
	k := tcpSendKey{dst, expectAck}
	r, ok := fragHit[k]
	delete(fragHit, k)
	return r, ok
}

// UnregisterTCPFrag drops a deferred send once it has been resolved.
func UnregisterTCPFrag(dst [4]byte, expectAck, ack uint32) {
	tcpSendMu.Lock()
	delete(fragSeqReg, tcpSendKey{dst, expectAck})
	delete(fragHit, tcpSendKey{dst, expectAck})
	if ack != 0 {
		delete(fragSeqReg, tcpSendKey{dst, ack})
	}
	tcpSendMu.Unlock()
}

func RegisterTCPSend(dst [4]byte, expectAck, ack uint32) {
	tcpSendMu.Lock()
	liveSends[dst]++
	sentSeq[tcpSendKey{dst, expectAck}] = struct{}{}
	if ack != 0 {
		sentAck[tcpSendKey{dst, ack}] = struct{}{}
	}
	tcpSendMu.Unlock()
}

// UnregisterTCPSend releases a send once its window has closed. Keeping entries
// for the whole target would let a reply 400 probes late still match.
func UnregisterTCPSend(dst [4]byte, expectAck, ack uint32) {
	tcpSendMu.Lock()
	if liveSends[dst]--; liveSends[dst] <= 0 {
		delete(liveSends, dst)
	}
	delete(sentSeq, tcpSendKey{dst, expectAck})
	if ack != 0 {
		delete(sentAck, tcpSendKey{dst, ack})
	}
	tcpSendMu.Unlock()
}

// tcpReplyIsOurs reports whether a TCP reply names a send still registered for
// this target. Always true when the registry is off.
// tcpReplyIsOurs reports whether a TCP reply may be delivered, and whether the
// decision was PROVED by the sequence key or merely INFERRED from there being a
// single candidate. Callers must mark inferred replies: mixing provable and
// inferred attribution silently is what made the old `intercepted` column
// untrustworthy.
// resp is the formatted reply ("RST-ACK:80"), stored verbatim when the match is
// a deferred send. It must be passed in: the caller cannot compute it after the
// gate, because a deferred match returns false.
func tcpReplyIsOurs(dst [4]byte, port uint16, seq, ack uint32, ackSet bool, resp string) (ok, inferred bool) {
	if !tcpDemuxOn.Load() {
		return true, false
	}
	// Sole owner of this port: the port IS the key. Checked first, so no
	// sequence-space assumption can reject a reply the port already proves.
	if isExclusivePort(dst, port) {
		return true, false
	}
	// One write lock, not RLock-with-upgrade. The old code dropped the read lock,
	// took the write lock, then re-took the read lock so the deferred RUnlock
	// balanced — but in that gap UnregisterTCPFrag could delete the entry, and
	// the write then reinstated a fragHit nobody would ever Take. RWMutex has no
	// upgrade; the body is three map lookups, so a plain Lock costs nothing.
	tcpSendMu.Lock()
	defer tcpSendMu.Unlock()
	if ackSet {
		// A deferred (fragment) send: capture the reply for the resolver and do
		// NOT pass it on — no probe is waiting for it, so passing it on would
		// hand it to whichever probe is.
		if canon, ok := fragSeqReg[tcpSendKey{dst, ack}]; ok {
			fragHit[tcpSendKey{dst, canon}] = resp
			return false, false
		}
		// EXACT match. The runner registers seq + the sequence space the segment
		// occupies (SYN 1, FIN 1, plus payload length), so no window is needed.
		// A +-2 window would also have missed the tcp_payload_on_syn probes,
		// whose replies come back at +9/+17/+21 — 1.02% of ACK-set replies.
		if _, ok := sentSeq[tcpSendKey{dst, ack}]; ok {
			return true, false
		}
		// No key match. Fall back only when exactly one blocking send is
		// outstanding for this target — then there is nothing else it could be.
		return liveSends[dst] == 1, true
	}
	// ACK clear: RFC 793 says the RST takes its seq from OUR ack field.
	//
	// The deferred check belongs here too. It used to be inside the ackSet branch
	// only, so an ack-clear RST answering a FRAGMENT send matched neither sentAck
	// nor a live send (liveSends is 0 during a non-blocking probe) and was
	// DROPPED rather than captured — losing the resolver its reply for the 4.65%
	// of RSTs that come back with ACK clear.
	if canon, ok := fragSeqReg[tcpSendKey{dst, seq}]; ok {
		fragHit[tcpSendKey{dst, canon}] = resp
		return false, false
	}
	if _, ok := sentAck[tcpSendKey{dst, seq}]; ok {
		return true, false
	}
	return liveSends[dst] == 1, true
}

// TCPRegSizes reports the live/deferred/captured registry sizes. Test-only:
// every registration must be balanced by an unregistration, and the two leaks
// this exists to catch (fireOne's error returns, and releaseFrags dropping the
// ack half of a held pair) were both invisible until the counts were checked.
func TCPRegSizes() (live, deferred, hits int) {
	tcpSendMu.Lock()
	defer tcpSendMu.Unlock()
	return len(sentSeq) + len(sentAck), len(fragSeqReg), len(fragHit)
}

// TCPReplyIsOurs exposes the demux decision for tests. The rule is the whole
// point of the change, so it is asserted directly rather than through a live
// socket: exact match delivers, a deferred match captures without delivering,
// and an unkeyed reply is inferred only when exactly one blocking send is out.
func TCPReplyIsOurs(dst [4]byte, port uint16, seq, ack uint32, ackSet bool, resp string) (ok, inferred bool) {
	return tcpReplyIsOurs(dst, port, seq, ack, ackSet, resp)
}
