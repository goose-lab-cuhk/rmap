package probe

import (
	"fmt"
	"sync"
	"sync/atomic"
)

// quote.go — capture the ICMP-quoted original datagram for tracebox-style
// hop attribution.
//
// When an ICMP error (type 3/11/12) quotes one of our probe packets,
// handleICMP records the quoted bytes here keyed by (target, our source
// port). The -ttl-attribution mode retrieves them with TakeQuote to
// compare, hop-by-hop, the datagram a router actually saw against the
// baseline probe's — a byte-level diff localises an on-path rewrite.
//
// The map is keyed by pendingKey (defined in net.go) so it shares the same
// (dst, port) identity the pending-response registry uses.

var (
	quoteCapture atomic.Bool // OFF by default → recordQuote is a no-op in the campaign
	quoteMu      sync.Mutex
	quotes       = make(map[pendingKey][]byte)
)

// EnableQuoteCapture turns on ICMP-quote recording. It is OFF by default, so
// the normal probe campaign's ICMP handler does no extra work (recordQuote
// returns immediately). Only -ttl-attribution calls this, so the campaign
// path is unaffected.
func EnableQuoteCapture() { quoteCapture.Store(true) }

// recordQuote stores a copy of the ICMP-quoted original datagram
// (pkt[origOff:] — the offending IP header onward) for later retrieval.
// The bytes are copied because they alias the listener's receive buffer,
// which is overwritten on the next Recvfrom. A repeat call for the same
// (dst, port) overwrites the previous quote so the most recent hop wins —
// fixed-flow sweeps reuse one source port across TTLs.
func recordQuote(dst [4]byte, port uint16, quote []byte) {
	if !quoteCapture.Load() { // campaign path: no-op, no alloc, no map growth
		return
	}
	cp := make([]byte, len(quote))
	copy(cp, quote)
	quoteMu.Lock()
	quotes[pendingKey{dst: dst, port: port}] = cp
	quoteMu.Unlock()
}

// TakeQuote returns and removes the ICMP quote recorded for (dst, port),
// or nil if none. The attribution sweep calls it once per TTL send, right
// after WaitResp, so a silent hop (no ICMP) yields nil.
func TakeQuote(dst [4]byte, port uint16) []byte {
	key := pendingKey{dst: dst, port: port}
	quoteMu.Lock()
	q := quotes[key]
	delete(quotes, key)
	quoteMu.Unlock()
	return q
}

// --- TTL-attribution sweep: per-hop ICMP capture keyed by IP-ID -------------
//
// The sweep gives every TTL send a distinct IP-ID. handleICMP files each ICMP
// here under (dst, quoted-IP-ID), so a hop's reply is bound to the exact
// datagram that triggered it — even a straggler that arrives after that hop's
// per-hop window, which timing-based (channel) correlation would mis-file onto
// whichever TTL is in flight, or drop. The sweep reads each hop back by its
// IP-ID. OFF by default (like quote capture), so the campaign path is a single
// atomic load and return.

type sweepKey struct {
	dst  [4]byte
	ipid uint16
}

// SweepHit is one hop's ICMP: the node that emitted it, the type/code, and the
// datagram it quoted back.
//
// Quote is what makes REWRITE detection work without a blocking send. The other
// path, TakeQuote, is keyed on (dst, port) — unambiguous only while ONE send is
// outstanding. A burst sweep has the whole probe in flight on one port, so that
// key cannot tell two sends apart and the quote would be lost. This one is keyed
// on the IP-ID, which is per-send, so it survives.
//
// It is a copy, not a slice of the receive buffer: that buffer is reused for the
// next packet, and this outlives the call.
type SweepHit struct {
	Src   [4]byte
	Typ   uint8
	Code  uint8
	Quote []byte // the quoted original datagram, from its IP header on; nil if none
}

var (
	sweepCapture atomic.Bool // OFF by default → recordSweepICMP is a no-op in the campaign
	sweepMu      sync.Mutex
	sweepHits    = make(map[sweepKey]SweepHit)
)

// EnableSweepCapture turns on IP-ID-keyed hop capture. Only -ttl-attribution
// calls it, so the campaign's ICMP handler does no extra work.
func EnableSweepCapture() { sweepCapture.Store(true) }

// recordSweepICMP files an ICMP under (dst, ipid). No-op unless capture is on.
// The most recent ICMP for a given (dst, ipid) wins; each sweep send uses a
// fresh IP-ID, so there is no cross-hop collision.
func recordSweepICMP(dst [4]byte, ipid uint16, src [4]byte, typ, code uint8, quote []byte) {
	if !sweepCapture.Load() { // campaign path: no-op, no alloc, no map growth
		return
	}
	var q []byte
	if len(quote) > 0 {
		q = make([]byte, len(quote))
		copy(q, quote) // the receive buffer is reused; this must outlive the call
	}
	sweepMu.Lock()
	sweepHits[sweepKey{dst: dst, ipid: ipid}] = SweepHit{Src: src, Typ: typ, Code: code, Quote: q}
	sweepMu.Unlock()
}

// TakeSweepICMP returns and removes the ICMP filed for (dst, ipid), if any. The
// sweep calls it per send (prompt reply) and again in a recovery pass (a
// straggler filed after that send's window).
func TakeSweepICMP(dst [4]byte, ipid uint16) (SweepHit, bool) {
	k := sweepKey{dst: dst, ipid: ipid}
	sweepMu.Lock()
	h, ok := sweepHits[k]
	if ok {
		delete(sweepHits, k)
	}
	sweepMu.Unlock()
	return h, ok
}

// ReapSweepICMP removes every ICMP still filed for a target and reports how
// many there were, by kind ("11/0", "3/1", ...).
//
// recordSweepICMP files UNCONDITIONALLY — before any registration check — so an
// ICMP is captured the moment it lands whatever the sender is doing. Nothing
// expires it. An entry that no sweep ever Takes therefore sits here, with its
// quote, for the life of the run: an unbounded leak, and more importantly a
// reply that WAS received and correctly keyed and then simply never read.
//
// The count is the measurement that decides whether late replies matter for
// non-fragment probes. Fragment probes already read theirs in the grace; an
// ordinary sweep writes its row immediately and never looks again, so a 30 s
// reassembly 11/1 for one of those has nowhere to land. If this number is ~0
// that question is closed; if it is large it is the case for deferring those
// rows too.
func ReapSweepICMP(dst [4]byte) (n int, byKind map[string]int) {
	byKind = map[string]int{}
	sweepMu.Lock()
	for k, h := range sweepHits {
		if k.dst != dst {
			continue
		}
		byKind[fmt.Sprintf("%d/%d", h.Typ, h.Code)]++
		delete(sweepHits, k)
		n++
	}
	sweepMu.Unlock()
	return n, byKind
}
