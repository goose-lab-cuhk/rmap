package probe

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Stage 2 interpreter: turns a probegrammar Probe into one or more
// packets on the wire by starting from the canonical SYN skeleton and
// applying every Action in order.
//
// Action verbs supported:
//
//   modify (target=)        write to a direct header field
//   modify (option=)        replace-or-append an option in the named layer
//   corrupt (target=)       alias of modify-target (semantic intent only)
//   drop (option_ref=)      remove first option of given kind
//   duplicate (option_ref=) append a clone of an existing option
//   duplicate (no ref)      retransmit the whole packet
//   insert (payload_size=)  emit an additional IP packet carrying N bytes
//   split (count from id)   fragment the packet into N pieces
//
// The interpreter returns [][]byte — a sequence of packets to send in
// order. Most probes produce one packet; duplicate/insert/split produce
// more.

// ErrUnsupported signals that an action verb / target / option layer is
// not implemented yet. Distinguishes "we know about this, can't handle"
// from "malformed YAML."
type ErrUnsupported struct{ Reason string }

func (e *ErrUnsupported) Error() string { return "unsupported: " + e.Reason }

// BuildOptions controls the canonical-SYN parameters used as the
// starting point before actions are applied.
type BuildOptions struct {
	Src     [4]byte
	Dst     [4]byte
	SrcPort uint16
	DstPort uint16
	Seq     uint32
	// Ack is put in the TCP acknowledgement field. Varying it per send gives a
	// second demux key: RFC 793 has a RST answering an ACK-set segment take its
	// SEQ from that segment's ack, which covers the 4.65% of replies that come
	// back with the ACK bit clear and therefore echo no acknowledgement.
	// A probe whose own actions set tcp.ack (F3.9) overrides this.
	Ack     uint32
	IPID    uint16
	TTL     uint8

	// FixedTSVal, when non-nil, pins the canonical TCP Timestamp option's
	// TSval to a constant instead of time.Now(). Used by -dry-run /
	// collision analysis so that two probes producing the same structure
	// emit byte-identical packets (no run-to-run timestamp noise). Nil =
	// real measurement behavior (TSval = current time).
	FixedTSVal *uint32
}

// BuildPackets turns one probegrammar Probe into a sequence of packets
// ready for SendRaw. Most probes return a single-element slice; split,
// duplicate (no option_ref), and insert can return more.
func BuildPackets(p *Probe, opts BuildOptions) ([][]byte, error) {
	if p.Skeleton != "SYN" && p.Skeleton != "bare" {
		return nil, &ErrUnsupported{Reason: "skeleton " + p.Skeleton}
	}
	ttl := opts.TTL
	if ttl == 0 {
		ttl = 64
	}

	// Start from canonical options (TCP has MSS+WSCALE+NOP+TS+NOP+NOP;
	// IP starts empty).
	tsval := uint32(time.Now().UnixMilli())
	if opts.FixedTSVal != nil {
		tsval = *opts.FixedTSVal
	}
	tcpOpts := canonicalTCPOpts(tsval)
	// The "bare" skeleton (non-SYN flag probes, F3.4) carries NO TCP options:
	// keeping SYN-only options (MSS/WScale/TS) on a non-SYN packet would
	// compound the flag mutation with an option anomaly. Mirrors v3's
	// BuildBareTCP (a 20-byte TCP header, dataofs recomputed to 5).
	if p.Skeleton == "bare" {
		tcpOpts = &OptionArea{}
	}
	ipOpts := &OptionArea{}

	// Track which TCP option kinds the probe explicitly touched. Used
	// later to decide which canonical options are safe to drop when the
	// TCP option area would overflow 40 bytes (TCP dataofs caps the
	// header at 60 bytes, of which the fixed prefix is 20).
	tcpTouched := make(map[uint8]bool)
	ipTouched := make(map[uint8]bool)

	// Accumulators for actions that affect the final packet list rather
	// than the single packet's header bytes.
	type fieldMut struct {
		target string
		value  uint64
	}
	var fieldMuts []fieldMut
	var splitStrategy *splitStrat
	var overlapStrategy *overlapStrat
	var insertSizes []int
	var tcpPayload []byte // appended after TCP options for `modify payload_*` actions
	dupWhole := false
	interleaveFlow := false

	// First pass: walk every action, mutate option areas / collect
	// post-build mutations.
	for i, a := range p.Actions {
		switch a.Action {

		case "modify":
			switch {
			case a.Option != nil:
				wo, err := wireOptFromYAML(a.Option, opts.Dst)
				if err != nil {
					return nil, fmt.Errorf("action %d (modify option kind=%d): %w", i, a.Option.Kind, err)
				}
				kind := uint8(a.Option.Kind)
				if a.Option.Layer == "ip" {
					if ipTouched[kind] {
						ipOpts.Append(wo)
					} else {
						ipOpts.ReplaceOrAppend(wo)
					}
					ipTouched[kind] = true
				} else {
					if tcpTouched[kind] {
						tcpOpts.Append(wo)
					} else {
						tcpOpts.ReplaceOrAppend(wo)
					}
					tcpTouched[kind] = true
				}
			case a.Target != "":
				if a.Value == nil {
					return nil, fmt.Errorf("action %d (modify %s): missing value", i, a.Target)
				}
				fieldMuts = append(fieldMuts, fieldMut{a.Target, uint64(*a.Value)})
			case a.PayloadSize != nil:
				// `modify` with payload_size attaches data after the TCP
				// header — used by F3.10 to test SYN-with-payload behavior.
				// payload_data is hex; if absent we zero-fill to size.
				size := *a.PayloadSize
				if size < 0 {
					size = 0
				}
				payload := make([]byte, size)
				if a.PayloadData != "" {
					raw, err := hex.DecodeString(a.PayloadData)
					if err != nil {
						return nil, fmt.Errorf("action %d (modify payload): decode hex %q: %w", i, a.PayloadData, err)
					}
					n := copy(payload, raw)
					_ = n // zero-pad the tail if hex was shorter than size
				}
				tcpPayload = append(tcpPayload, payload...)
			default:
				return nil, fmt.Errorf("action %d (modify): no target, option, or payload_size set", i)
			}

		case "corrupt":
			// Semantically distinct from modify (the probe intends to
			// produce an invalid value), but mechanically identical.
			if a.Target == "" || a.Value == nil {
				return nil, fmt.Errorf("action %d (corrupt): needs both target and value", i)
			}
			fieldMuts = append(fieldMuts, fieldMut{a.Target, uint64(*a.Value)})

		case "drop":
			if a.OptionRef == nil {
				return nil, fmt.Errorf("action %d (drop): missing option_ref", i)
			}
			kind := uint8(a.OptionRef.Kind)
			switch a.OptionRef.Layer {
			case "ip":
				ipOpts.Drop(kind)
			case "tcp", "":
				if !tcpOpts.Drop(kind) && a.OptionRef.Layer == "" {
					// If layer unspecified and not in TCP, try IP.
					ipOpts.Drop(kind)
				} else {
					tcpTouched[kind] = true
				}
			default:
				return nil, fmt.Errorf("action %d (drop): unknown layer %q", i, a.OptionRef.Layer)
			}

		case "duplicate":
			if a.OptionRef != nil {
				kind := uint8(a.OptionRef.Kind)
				switch a.OptionRef.Layer {
				case "ip":
					if o, ok := ipOpts.FindKind(kind); ok {
						ipOpts.Append(o)
					} else {
						return nil, fmt.Errorf("action %d (duplicate ip kind=%d): not present", i, kind)
					}
				case "tcp", "":
					if o, ok := tcpOpts.FindKind(kind); ok {
						tcpOpts.Append(o)
						tcpTouched[kind] = true
					} else if o, ok := ipOpts.FindKind(kind); ok && a.OptionRef.Layer == "" {
						ipOpts.Append(o)
					} else {
						return nil, fmt.Errorf("action %d (duplicate kind=%d): not present in either layer", i, kind)
					}
				default:
					return nil, fmt.Errorf("action %d (duplicate): unknown layer %q", i, a.OptionRef.Layer)
				}
			} else if a.Geometry != "" {
				// F6.* — overlapping-fragment geometry. The geometry +
				// signaling fields (now carried in the YAML) select one of
				// the Allen interval relations between two competing
				// fragments.
				overlapStrategy = &overlapStrat{geometry: a.Geometry, signaling: a.Signaling}
			} else {
				// "Duplicate the whole packet" — retransmit byte-identically.
				dupWhole = true
			}

		case "insert":
			if a.PayloadSize == nil {
				return nil, fmt.Errorf("action %d (insert): missing payload_size", i)
			}
			insertSizes = append(insertSizes, *a.PayloadSize)

		case "split":
			s, err := parseSplitStrategy(p.ID)
			if err != nil {
				return nil, fmt.Errorf("action %d (split): %w", i, err)
			}
			splitStrategy = &s

		case "interleave":
			// F5.9 — interleave the measured flow with a distractor flow.
			// The two-flow construction happens after the SYN is assembled.
			interleaveFlow = true

		default:
			return nil, fmt.Errorf("action %d: unknown verb %q", i, a.Action)
		}
	}

	// ── Build the base packet from accumulated state ────────────────

	// TCP dataofs caps the header at 60 bytes (4-bit field × 4-byte
	// words). Two-pass fit:
	//
	//   1. Drop untouched canonical options to fit 40 bytes, preferring to
	//      KEEP MSS (the most fingerprint-relevant SYN option): drop
	//      Timestamp, then WindowScale, then the padding NOPs, and only
	//      sacrifice MSS as a last resort. (Otherwise a two-MD5 dup — which
	//      needs 36 of the 40 bytes — becomes an anomalous SYN with no MSS;
	//      MSS + 2×MD5 = 40 fits exactly once the NOPs are dropped.)
	//
	//   2. If still over budget after step 1, the probe is testing
	//      `length_area_overflow` (an option declares a length that
	//      doesn't fit). Use BytesCapped(40) which preserves the
	//      declared-length lie but only writes as many body bytes as
	//      actually fit on the wire — that's the exact scenario these
	//      probes mean to test.
	for _, kind := range []uint8{8, 3} { // Timestamp, WindowScale
		if len(tcpOpts.Bytes()) <= 40 {
			break
		}
		if !tcpTouched[kind] {
			tcpOpts.Drop(kind)
		}
	}
	for len(tcpOpts.Bytes()) > 40 { // padding NOPs carry no info — drop before MSS
		if !tcpOpts.Drop(1) {
			break
		}
	}
	if len(tcpOpts.Bytes()) > 40 && !tcpTouched[2] { // MSS: last resort
		tcpOpts.Drop(2)
	}

	tcpOptsBytes := tcpOpts.BytesCapped(40)
	// F5 fragmentation probes cut the segment into pieces; pad the header
	// with NOPs to FragSegBytes so no piece falls below 16 bytes. Only the
	// padding changes — every option keeps its meaning and position — and
	// only for probes that actually fragment.
	if splitStrategy != nil {
		for len(tcpOptsBytes) < FragSegBytes-20 {
			tcpOptsBytes = append(tcpOptsBytes, 1) // NOP
		}
	}
	tcpHdrLen := 20 + len(tcpOptsBytes)
	if tcpHdrLen > 60 {
		// Should never happen with BytesCapped(40), but guard anyway.
		return nil, fmt.Errorf("TCP header exceeds 60 bytes (have %d)", tcpHdrLen)
	}
	tcpLen := tcpHdrLen + len(tcpPayload)
	tcp := make([]byte, tcpLen)
	binary.BigEndian.PutUint16(tcp[0:2], opts.SrcPort)
	binary.BigEndian.PutUint16(tcp[2:4], opts.DstPort)
	binary.BigEndian.PutUint32(tcp[4:8], opts.Seq)
	// The ack field is the second demux key. A probe whose own actions set
	// tcp.ack (F3.9.ack_set_no_flag, F3.9.consistent) overwrites this further
	// down, which is intended — those probes exist to test ack handling, and the
	// runner registers the value THEY set instead.
	binary.BigEndian.PutUint32(tcp[8:12], opts.Ack)
	tcp[12] = byte((tcpHdrLen / 4) << 4)
	tcp[13] = TCPSyn
	binary.BigEndian.PutUint16(tcp[14:16], BaseWindow)
	copy(tcp[20:], tcpOptsBytes)
	copy(tcp[tcpHdrLen:], tcpPayload)

	ipOptsBytes := ipOpts.Bytes()
	ipHdrLen := 20 + len(ipOptsBytes)
	if ipHdrLen > 60 {
		return nil, fmt.Errorf("IP header exceeds 60 bytes (have %d)", ipHdrLen)
	}
	ip := make([]byte, ipHdrLen)
	ip[0] = 0x40 | byte(ipHdrLen/4)
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipHdrLen+tcpLen))
	binary.BigEndian.PutUint16(ip[4:6], opts.IPID)
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // DF=1
	ip[8] = ttl
	ip[9] = 6
	copy(ip[12:16], opts.Src[:])
	copy(ip[16:20], opts.Dst[:])
	copy(ip[20:], ipOptsBytes)

	pkt := append(ip, tcp...)

	// ── Apply direct field mutations on assembled bytes ─────────────
	// Track whether the probe explicitly set a checksum field. corrupt/
	// modify on ip.cksum or tcp.cksum means the probe WANTS a specific
	// (usually wrong) checksum on the wire — so we must NOT recompute it
	// afterward, or the corruption is silently erased (F1.6, F3.7).
	ipCksumExplicit, tcpCksumExplicit := false, false
	for _, m := range fieldMuts {
		switch m.target {
		case "ip.cksum":
			ipCksumExplicit = true
		case "tcp.cksum":
			tcpCksumExplicit = true
		}
		if err := applyFieldMutation(pkt, m.target, m.value, ipHdrLen); err != nil {
			return nil, err
		}
	}

	// ── Recompute checksums after all mutations land ────────────────
	// For a deliberately-corrupted checksum (F1.6/F3.7) we compute the
	// CORRECT checksum and flip its low bit (^1). That guarantees a value
	// != correct on the wire for EVERY packet, so the corruption can never
	// coincide with a valid checksum. (A fixed marker like 0xDEAD collides
	// 1-in-65536; even the full complement ^0xFFFF collides when the correct
	// value is 0x0000/0xFFFF, which are one's-complement equal — flipping a
	// single bit has no such equivalence.)
	if ipCksumExplicit {
		binary.BigEndian.PutUint16(pkt[10:12], 0)
		binary.BigEndian.PutUint16(pkt[10:12], Cksum(pkt[:ipHdrLen])^0x0001)
	} else {
		RecalcIPChecksum(pkt[:ipHdrLen])
	}
	if tcpCksumExplicit {
		binary.BigEndian.PutUint16(pkt[ipHdrLen+16:ipHdrLen+18], 0)
		binary.BigEndian.PutUint16(pkt[ipHdrLen+16:ipHdrLen+18],
			TCPCksum(opts.Src, opts.Dst, pkt[ipHdrLen:])^0x0001)
	} else {
		binary.BigEndian.PutUint16(pkt[ipHdrLen+16:ipHdrLen+18], 0)
		binary.BigEndian.PutUint16(pkt[ipHdrLen+16:ipHdrLen+18],
			TCPCksum(opts.Src, opts.Dst, pkt[ipHdrLen:]))
	}

	// ── Assemble final packet list ──────────────────────────────────
	packets := [][]byte{pkt}

	if dupWhole {
		// Retransmit byte-identically.
		dup := make([]byte, len(pkt))
		copy(dup, pkt)
		packets = append(packets, dup)
	}

	for _, size := range insertSizes {
		extra, err := buildExtraPayloadPkt(opts, pkt, ipHdrLen, size, ttl)
		if err != nil {
			return nil, err
		}
		packets = append(packets, extra)
	}

	if splitStrategy != nil {
		frags, err := splitStrategy.fragment(pkt, ipHdrLen, opts.IPID)
		if err != nil {
			return nil, err
		}
		// Replace the first packet (the main one) with the fragment list.
		// Preserve any insert/dup extras that were queued after it.
		tail := append([][]byte(nil), packets[1:]...)
		packets = append(frags, tail...)
	}

	// F6.* — overlapping-fragment geometry. Replaces the single packet
	// with a sequence of overlapping fragments built from two competing
	// TCP segments.
	if overlapStrategy != nil {
		frags, err := overlapStrategy.fragments(opts, ttl)
		if err != nil {
			return nil, err
		}
		packets = frags
	}

	// F5.9 — fragment interleave: two independent flows woven on the wire as
	// a1,b1,a2,b2. Flow A is the measured SYN (opts.SrcPort/opts.IPID); Flow
	// B is a distractor SYN with a DIFFERENT IP-ID (so a correct target keeps
	// the two reassemblies separate by their key) and a source port from the
	// other half of the port space (bit 15 flipped) so its 4-tuple — and any
	// replies — can never collide with a tracked measured flow (which lives
	// in the 40000+ range). The engine registers only Flow A's port/IP-ID, so
	// Flow B's replies are ignored.
	if interleaveFlow {
		a1, a2 := splitInTwoMultOf8(pkt, ipHdrLen)
		pktB := make([]byte, len(pkt))
		copy(pktB, pkt)
		binary.BigEndian.PutUint16(pktB[4:6], opts.IPID^ShadowIPIDXOR)             // distractor IP-ID
		binary.BigEndian.PutUint16(pktB[ipHdrLen:ipHdrLen+2], opts.SrcPort^0x8000) // distractor src port
		RecalcIPChecksum(pktB[:ipHdrLen])
		binary.BigEndian.PutUint16(pktB[ipHdrLen+16:ipHdrLen+18], 0)
		binary.BigEndian.PutUint16(pktB[ipHdrLen+16:ipHdrLen+18],
			TCPCksum(opts.Src, opts.Dst, pktB[ipHdrLen:]))
		b1, b2 := splitInTwoMultOf8(pktB, ipHdrLen)
		packets = [][]byte{a1, b1, a2, b2}
	}

	return packets, nil
}

// ──────────────────────────────────────────────────────────────────
// Direct-field mutations (applied to the already-assembled packet)
// ──────────────────────────────────────────────────────────────────

func applyFieldMutation(pkt []byte, target string, v uint64, ipHdrLen int) error {
	switch target {

	// IP header fields (offsets 0..ipHdrLen-1)
	case "ip.tos":
		pkt[1] = byte(v)
	case "ip.totlen":
		binary.BigEndian.PutUint16(pkt[2:4], uint16(v))
	case "ip.ihl":
		pkt[0] = (pkt[0] & 0xF0) | byte(v&0x0F)
	case "ip.flags":
		cur := binary.BigEndian.Uint16(pkt[6:8])
		binary.BigEndian.PutUint16(pkt[6:8], (uint16(v)<<13)|(cur&0x1FFF))
	case "ip.fragoff":
		cur := binary.BigEndian.Uint16(pkt[6:8])
		binary.BigEndian.PutUint16(pkt[6:8], (cur&0xE000)|(uint16(v)&0x1FFF))
	case "ip.cksum":
		binary.BigEndian.PutUint16(pkt[10:12], uint16(v))

	// TCP header fields (offsets ipHdrLen+0 .. ipHdrLen+19+opts)
	case "tcp.dataofs":
		pkt[ipHdrLen+12] = (byte(v&0x0F) << 4) | (pkt[ipHdrLen+12] & 0x0F)
	case "tcp.reserved":
		pkt[ipHdrLen+12] = (pkt[ipHdrLen+12] & 0xF0) | byte(v&0x0F)
	case "tcp.flags":
		pkt[ipHdrLen+13] = byte(v)
	case "tcp.ack":
		binary.BigEndian.PutUint32(pkt[ipHdrLen+8:ipHdrLen+12], uint32(v))
	case "tcp.urgptr":
		binary.BigEndian.PutUint16(pkt[ipHdrLen+18:ipHdrLen+20], uint16(v))
	case "tcp.cksum":
		binary.BigEndian.PutUint16(pkt[ipHdrLen+16:ipHdrLen+18], uint16(v))

	default:
		return &ErrUnsupported{Reason: "field target " + target}
	}
	return nil
}

// ──────────────────────────────────────────────────────────────────
// split — six sub-family strategies
// ──────────────────────────────────────────────────────────────────
//
// probegrammar's `split` verb is overloaded across six families with
// different semantics encoded only in the probe ID. We dispatch on the
// family prefix.
//
//   F5.1.count_N           → N fragments, in-order delivery (8-byte
//                            leading fragments, remainder in the tail)
//   F5.2.{in_order/reverse/final_first}
//                          → 2 fragments, varying delivery order
//   F5.3.first_N           → 2 fragments, first = N bytes (mult of 8)
//   F5.4.len_N             → 2 fragments, first = N bytes (NOT mult of 8 —
//                            the alignment violation IS the test)
//   F5.5.{same_key/different_id/different_proto}
//                          → 2 fragments, vary IP-reassembly-key fields
//   F5.7.{both_mf_zero/df_plus_mf}
//                          → 2 fragments, anomalous MF/DF bit combinations

// splitStrat is a parsed split strategy. The Kind field selects the
// fragmentation routine; Param/Variant carry sub-family parameters.
type splitStrat struct {
	Kind    string // "count" | "order" | "first" | "len" | "key" | "metadata"
	Param   int    // count for "count"; size for "first"/"len"
	Variant string // for "order"/"key"/"metadata"
}

func (s *splitStrat) fragment(pkt []byte, ipHdrLen int, ipid uint16) ([][]byte, error) {
	switch s.Kind {
	case "count":
		return fragsCount(pkt, ipHdrLen, s.Param)
	case "order":
		return fragsOrder(pkt, ipHdrLen, s.Variant)
	case "first":
		return fragsFirstSize(pkt, ipHdrLen, s.Param, false)
	case "len":
		return fragsFirstSize(pkt, ipHdrLen, s.Param, true)
	case "key":
		return fragsKey(pkt, ipHdrLen, s.Variant, ipid)
	case "metadata":
		return fragsMeta(pkt, ipHdrLen, s.Variant)
	}
	return nil, fmt.Errorf("unknown split kind %q", s.Kind)
}

// parseSplitStrategy maps a probe ID to a splitStrat. Returns an error
// if the family isn't recognised.
func parseSplitStrategy(probeID string) (splitStrat, error) {
	switch {
	case strings.HasPrefix(probeID, "F5.1.count_"):
		n, err := parseTailInt(probeID, ".count_")
		if err != nil || n < 2 {
			return splitStrat{}, fmt.Errorf("invalid count in %q", probeID)
		}
		return splitStrat{Kind: "count", Param: n}, nil
	case strings.HasPrefix(probeID, "F5.2."):
		return splitStrat{Kind: "order", Variant: tail(probeID)}, nil
	case strings.HasPrefix(probeID, "F5.3.first_"):
		n, err := parseTailInt(probeID, ".first_")
		if err != nil {
			return splitStrat{}, err
		}
		return splitStrat{Kind: "first", Param: n}, nil
	case strings.HasPrefix(probeID, "F5.4.len_"):
		n, err := parseTailInt(probeID, ".len_")
		if err != nil {
			return splitStrat{}, err
		}
		return splitStrat{Kind: "len", Param: n}, nil
	case strings.HasPrefix(probeID, "F5.5."):
		return splitStrat{Kind: "key", Variant: tail(probeID)}, nil
	case strings.HasPrefix(probeID, "F5.7."):
		return splitStrat{Kind: "metadata", Variant: tail(probeID)}, nil
	}
	return splitStrat{}, fmt.Errorf("unrecognised split family in probe id %q", probeID)
}

// tail returns the substring after the last "." in s, or s itself
// if there's no dot.
func tail(s string) string {
	if i := strings.LastIndex(s, "."); i >= 0 {
		return s[i+1:]
	}
	return s
}

// parseTailInt extracts an integer that immediately follows the given
// separator substring inside s. Leading-digit-only parse, so e.g.
// "F5.1.count_8_extra" with separator ".count_" returns 8.
func parseTailInt(s, sep string) (int, error) {
	idx := strings.Index(s, sep)
	if idx < 0 {
		return 0, fmt.Errorf("separator %q not found in %q", sep, s)
	}
	rest := s[idx+len(sep):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, fmt.Errorf("no digits after %q in %q", sep, s)
	}
	return strconv.Atoi(rest[:end])
}

// emitFrag builds one fragment IP packet by replicating the original
// IP header (preserving any options) and writing the supplied
// length, flagsOff, and (optionally) IPID/proto overrides.
//
// If newIPID == 0 the original IPID is preserved. If newProto == 0
// the original protocol field is preserved.
func emitFrag(pkt []byte, ipHdrLen, off, end int, flagsOff uint16, newIPID uint16, newProto uint8) []byte {
	hdr := make([]byte, ipHdrLen)
	copy(hdr, pkt[:ipHdrLen])
	binary.BigEndian.PutUint16(hdr[2:4], uint16(ipHdrLen+end-off))
	binary.BigEndian.PutUint16(hdr[6:8], flagsOff)
	if newIPID != 0 {
		binary.BigEndian.PutUint16(hdr[4:6], newIPID)
	}
	if newProto != 0 {
		hdr[9] = newProto
	}
	binary.BigEndian.PutUint16(hdr[10:12], 0)
	binary.BigEndian.PutUint16(hdr[10:12], Cksum(hdr))
	return append(hdr, pkt[ipHdrLen+off:ipHdrLen+end]...)
}

// fragsCount: F5.1 — produce EXACTLY N fragments, in-order delivery.
//
// The FIRST fragment is header-bearing (up to 16 bytes — enough to hold
// the TCP flags), then 8-byte middle fragments, then the remainder. An
// 8-byte first fragment is the RFC 1858 "tiny fragment attack" signature
// (it pushes the flags into fragment-offset 1), so a compliant middlebox
// drops the whole datagram on sight; keeping the first ≥16 bytes lets
// count_2..4 survive that filter and isolates the COUNT factor from the
// tiny-first-fragment policy (which is F5.3's job). For a 40-byte
// segment:
//
//	N=2 → 16, 24
//	N=3 → 16, 8, 16
//	N=4 → 16, 8, 8, 8
//	N=5 → 8, 8, 8, 8, 8   (the maximum, 40/8; the only count that
//	                       physically forces an 8-byte first fragment —
//	                       kept as the tiny-first / max-fragmentation edge)
//
// Every split stays distinct on the wire, so the 2..5 sweep is clean.
//
// N is capped at totalLen/8 — the physical maximum, since every
// non-final fragment must be at least 8 bytes. A request above the cap
// saturates to the maximum rather than erroring.
func fragsCount(pkt []byte, ipHdrLen, n int) ([][]byte, error) {
	// In-order (forward) delivery: offset 0 first, final fragment (MF=0)
	// last. The COUNT is the only factor under test here, so delivery
	// order is held at the neutral baseline. Leading with the MF=0
	// fragment (as the old "reverse delivery" did) would confound "does
	// the target tolerate N fragments?" with "does it reassemble
	// out-of-order?" — the latter is isolated in F5.2 (the order family).
	return buildNFragmentsForward(pkt, ipHdrLen, n)
}

// buildNFragmentsForward splits the TCP segment into exactly N fragments
// in FORWARD order (offset 0 first, final fragment MF=0 last). The first
// fragment is header-bearing — as large as 16 bytes (holding the TCP
// flags, to dodge the RFC 1858 tiny-first-fragment drop) whenever the
// count allows — followed by 8-byte middle fragments and the remainder.
// Only the maximum count (5 fragments of a 40-byte segment) forces an
// 8-byte first fragment. N is capped at totalLen/8 (the physical max).
// Used by fragsCount and fragsOrder (which reorders for final-first
// delivery), so F5.2.final_first inherits the same safe first fragment.
func buildNFragmentsForward(pkt []byte, ipHdrLen, n int) ([][]byte, error) {
	if n < 2 {
		return nil, fmt.Errorf("fragment count must be >= 2, got %d", n)
	}
	totalLen := len(pkt) - ipHdrLen
	maxN := totalLen / 8
	if maxN < 2 {
		maxN = 2
	}
	if n > maxN {
		n = maxN
	}
	// Fragment sizing, in descending order of preference:
	//
	//   1. first = 24, the rest >= 16 each.  24 is the smallest multiple of
	//      8 that carries the whole 20-byte TCP base header, and the block
	//      rates say that is the threshold that matters: 13 probes with a
	//      16-byte first average 0.282 blocked, the one with 24 bytes 0.016.
	//   2. otherwise split as evenly as possible with every piece >= 16.
	//      count_3 on a 48-byte segment lands here as 16+16+16 — kept
	//      deliberately, because it differs from count_2's 24+24 ONLY in the
	//      first-fragment size and so measures that threshold directly.
	//   3. otherwise fall back to 8-byte pieces (count_4, count_5: N pieces
	//      of >= 16 needs >= 16N bytes, and 4 would need 64 > the 60-byte
	//      header maximum). These stay blocked ~27-52% and are excluded by
	//      any sane block-rate cap.
	unit := 8
	first := 24
	if totalLen-first < (n-1)*16 {
		first = ((totalLen / n) / 8) * 8 // even split, 8-aligned
		if first >= 16 && totalLen-first >= (n-1)*16 {
			unit = 16
		} else {
			first = totalLen - (n-1)*8
			if first > 16 {
				first = 16
			}
			first = (first / 8) * 8
		}
	} else {
		unit = 16
	}
	if first < 8 {
		first = 8
	}
	frags := make([][]byte, 0, n)
	// Leading (header-bearing) fragment, MF=1.
	frags = append(frags, emitFrag(pkt, ipHdrLen, 0, first, 0x2000, 0, 0))
	// Middle fragments, MF=1.
	off := first
	for i := 0; i < n-2; i++ {
		end := off + unit
		if totalLen-end < unit { // keep the final fragment >= unit
			end = off + 8
		}
		frags = append(frags, emitFrag(pkt, ipHdrLen, off, end, 0x2000|uint16(off/8), 0, 0))
		off = end
	}
	// Final fragment: the remainder, MF=0.
	frags = append(frags, emitFrag(pkt, ipHdrLen, off, totalLen, uint16(off/8), 0, 0))
	return frags, nil
}

// fragsOrder: F5.2 — varying delivery order.
//
//	in_order:    2 fragments, [f0, f1]
//	reverse:     2 fragments, [f1, f0]
//	final_first: 3 fragments, the final (MF=0) fragment delivered first,
//	             then the rest in order: [f2(final), f0, f1]. Needs 3
//	             fragments so it's distinct from `reverse` (for 2
//	             fragments, "final first" == "reverse").
func fragsOrder(pkt []byte, ipHdrLen int, variant string) ([][]byte, error) {
	switch variant {
	case "in_order":
		f0, f1 := splitInTwoMultOf8(pkt, ipHdrLen)
		return [][]byte{f0, f1}, nil
	case "reverse":
		f0, f1 := splitInTwoMultOf8(pkt, ipHdrLen)
		return [][]byte{f1, f0}, nil
	case "final_first":
		frags, err := buildNFragmentsForward(pkt, ipHdrLen, 3)
		if err != nil {
			return nil, err
		}
		// Deliver the final fragment (last, MF=0) first, then the rest
		// in their original order.
		final := frags[len(frags)-1]
		rest := frags[:len(frags)-1]
		out := append([][]byte{final}, rest...)
		return out, nil
	}
	return nil, fmt.Errorf("unknown F5.2 order variant %q", variant)
}

// fragsFirstSize: F5.3 (first_N, mult-of-8 required) and F5.4 (len_N,
// alignment violation IS the test). If strict==false we round N down
// to a multiple of 8 for safety; if strict==true we use N exactly even
// when it's not 8-aligned.
func fragsFirstSize(pkt []byte, ipHdrLen, n int, strict bool) ([][]byte, error) {
	totalLen := len(pkt) - ipHdrLen
	if !strict {
		// Round down to multiple of 8 (RFC-required). If N exceeds the
		// segment, clamp to the largest 8-aligned size that fits.
		n = (n / 8) * 8
		if n < 8 {
			n = 8
		}
		if n >= totalLen {
			n = totalLen - 16 // leave a tail >= 16, not 8
		}
	}
	if n <= 0 || n >= totalLen {
		// Can't form two fragments — emit a single fragment as a fallback.
		return [][]byte{emitFrag(pkt, ipHdrLen, 0, totalLen, 0, 0, 0)}, nil
	}
	// Frag 1 = [0:n], MF=1.
	// Frag 2 = [n:totalLen], offset = n/8 (integer division — the lie
	// when n is not 8-aligned, exactly what F5.4 tests).
	f1 := emitFrag(pkt, ipHdrLen, 0, n, 0x2000|uint16(0/8), 0, 0)
	f2 := emitFrag(pkt, ipHdrLen, n, totalLen, uint16(n/8), 0, 0)
	return [][]byte{f1, f2}, nil
}

// fragsKey: F5.5 — 2 fragments, vary IP reassembly-key fields.
// ShadowIPIDXOR derives the SECOND IP-ID some probes put on the wire from the
// send's primary IP-ID: F5.5.different_id gives fragment 2 a different ID (the
// RFC reassembly key includes the IP-ID, so the receiver should not reassemble),
// and the F6.1 interleaved-flow geometry gives the distractor flow its own ID.
//
// It is EXPORTED because the caller must know about that second ID: it has to
// reserve it (so no other send to the same target draws it), register it (so an
// ICMP quoting it correlates back to this send instead of being lost or, worse,
// matched to a different send) and log it (so the pcap split can attribute the
// packet). The value itself is arbitrary — only "differs from the primary"
// matters to the probe semantics — but it must stay a pure function of the
// primary so the caller can derive it without inspecting the built packets.
const ShadowIPIDXOR uint16 = 0x4242

// EmitsShadowIPID reports whether this probe actually puts the shadow IP-ID on
// the wire. Only TWO of the 509 probes do — F5.5.different_id (fragment 2 gets
// its own ID) and F5.9.two_streams_diff_ipid (the distractor flow gets one).
//
// The caller reserves an IP-ID so no other send to the same target can draw it,
// and must reserve the shadow too for these probes. Reserving it for ALL probes
// is safe but doubles consumption, which matters at scale: 509 probes sweeping
// 32 hops x 3 samples needs 49k IP-IDs if only these two claim a pair (75% of
// the 65,534 space) versus 98k if every probe does (149% — instant exhaustion).
//
// This MIRRORS the two build-time conditions below; keep them in step. It is
// checked against reality by TestEmitsShadowIPID_MatchesBuiltPackets, which
// builds every probe in the corpus and compares.
func EmitsShadowIPID(p *Probe) bool {
	if p == nil {
		return false
	}
	for _, a := range p.Actions {
		// (a) the F5.9 two-flow build: pktB gets opts.IPID^ShadowIPIDXOR
		if a.Action == "interleave" {
			return true
		}
		// (b) fragsKey's "different_id" variant: fragment 2 gets alt
		if a.Action == "split" {
			if s, err := parseSplitStrategy(p.ID); err == nil &&
				s.Kind == "key" && s.Variant == "different_id" {
				return true
			}
		}
	}
	return false
}

func fragsKey(pkt []byte, ipHdrLen int, variant string, ipid uint16) ([][]byte, error) {
	totalLen := len(pkt) - ipHdrLen
	// Split at a clean 8-aligned mid-point.
	split := ((totalLen / 2) / 8) * 8
	if split < 8 {
		split = 8
	}
	switch variant {
	case "same_key":
		f1 := emitFrag(pkt, ipHdrLen, 0, split, 0x2000, 0, 0)
		f2 := emitFrag(pkt, ipHdrLen, split, totalLen, uint16(split/8), 0, 0)
		return [][]byte{f1, f2}, nil
	case "different_id":
		// Frag 2 gets a different IPID — receiver should not be able to
		// reassemble (RFC reassembly key includes IPID).
		alt := ipid ^ ShadowIPIDXOR
		if alt == 0 {
			alt = 0x1234
		}
		f1 := emitFrag(pkt, ipHdrLen, 0, split, 0x2000, 0, 0)
		f2 := emitFrag(pkt, ipHdrLen, split, totalLen, uint16(split/8), alt, 0)
		return [][]byte{f1, f2}, nil
	}
	return nil, fmt.Errorf("unknown F5.5 key variant %q", variant)
}

// fragsMeta: F5.7 — 2 fragments with anomalous MF/DF bit combinations.
func fragsMeta(pkt []byte, ipHdrLen int, variant string) ([][]byte, error) {
	totalLen := len(pkt) - ipHdrLen
	split := ((totalLen / 2) / 8) * 8
	if split < 8 {
		split = 8
	}
	switch variant {
	case "both_mf_zero":
		// Both fragments declare MF=0 — receiver can't know to wait
		// for more. Both have non-zero fragoff so they ARE fragments.
		f1 := emitFrag(pkt, ipHdrLen, 0, split, 0x0000, 0, 0) // MF=0, off=0
		f2 := emitFrag(pkt, ipHdrLen, split, totalLen, uint16(split/8), 0, 0)
		return [][]byte{f1, f2}, nil
	case "df_plus_mf":
		// Both fragments have DF=1 AND MF=1 set — RFC 791 says DF and
		// MF are mutually exclusive in their normal interpretation.
		// 0x4000 = DF, 0x2000 = MF. 0x6000 = both set.
		f1 := emitFrag(pkt, ipHdrLen, 0, split, 0x6000, 0, 0)
		// Frag 2 keeps DF=1 with fragoff (no MF since it's "last").
		f2 := emitFrag(pkt, ipHdrLen, split, totalLen, 0x4000|uint16(split/8), 0, 0)
		return [][]byte{f1, f2}, nil
	}
	return nil, fmt.Errorf("unknown F5.7 metadata variant %q", variant)
}

// splitInTwoMultOf8 splits the packet into two fragments at a clean
// 8-aligned mid-point — used by F5.2 (delivery-order variants) where
// the split itself is canonical and only the order varies.
func splitInTwoMultOf8(pkt []byte, ipHdrLen int) (f1, f2 []byte) {
	totalLen := len(pkt) - ipHdrLen
	split := ((totalLen / 2) / 8) * 8
	if split < 8 {
		split = 8
	}
	if split >= totalLen {
		split = totalLen - 8
		if split < 8 {
			split = totalLen / 2
		}
	}
	f1 = emitFrag(pkt, ipHdrLen, 0, split, 0x2000, 0, 0)
	f2 = emitFrag(pkt, ipHdrLen, split, totalLen, uint16(split/8), 0, 0)
	return f1, f2
}

// ──────────────────────────────────────────────────────────────────
// overlap — F6 overlapping-fragment geometries
// ──────────────────────────────────────────────────────────────────

// overlapStrat is a parsed F6 overlap probe: two competing fragments — a
// valid A and a corrupt B — realising one of the 9 overlapping Allen
// relations, plus a valid tail, and a signaling axis.
type overlapStrat struct {
	geometry  string // "lshort_rshort" … "llong_rlong", or "no_overlap_control"
	signaling string // "checksum" (the only supported signal)
}

// fragments builds the three-fragment overlap for this geometry: two
// competing fragments A (valid) and B (corrupt), plus a valid tail C.
//
// The edges of A and B are shaped so that (1) one of them starts at
// offset 0 and together they cover [0,32) with no gap, (2) their overlap
// A∩B always contains the TCP checksum (bytes 16-17), and (3) the nine
// (l,r) combinations realise the nine overlapping Allen relations of B
// against A. l = B's left edge vs A's (short: B starts later; equal: same;
// long: B starts earlier); r = B's right edge vs A's (short: B ends
// earlier; equal: same; long: B ends later). C = [32,40) completes it.
//
//	geometry       A         B        relation (B vs A)
//	lshort_rshort  [0,32)    [8,24)   during
//	lshort_requal  [0,32)    [8,32)   finishes
//	lshort_rlong   [0,24)    [8,32)   overlapped-by
//	lequal_rshort  [0,32)    [0,24)   starts
//	lequal_requal  [0,32)    [0,32)   equals
//	lequal_rlong   [0,24)    [0,32)   started-by
//	llong_rshort   [8,32)    [0,24)   overlaps
//	llong_requal   [8,32)    [0,32)   finished-by
//	llong_rlong    [8,24)    [0,32)   contains
//
// Sent A→B→C, A valid + B corrupt for every geometry: first-wins keeps A
// (valid → RST), last-wins keeps B (corrupt → TIMEOUT). Uniform polarity,
// uniform 3 fragments. A "_rev" geometry sends B→A→C (corrupt first) with
// the same windows: a stack whose result flips between a geometry and its
// _rev is order-sensitive (first/last-wins); one that doesn't flip isn't.
func (o *overlapStrat) fragments(opts BuildOptions, ttl uint8) ([][]byte, error) {
	tsval := uint32(time.Now().UnixMilli())
	if opts.FixedTSVal != nil {
		tsval = *opts.FixedTSVal
	}

	segA := buildOverlapSYNSeg(opts, opts.DstPort, tsval)

	// Segment B is segment A with a corrupted TCP checksum. If the target
	// keeps B's bytes in the contested region (which always covers the
	// checksum at TCP offset 16-17), the reassembled segment fails its
	// checksum and is dropped (TIMEOUT); if it keeps A's, the segment is
	// valid and elicits a RST. Port signaling is intentionally unsupported
	// — checksum is the single signal that works across all geometries
	// (see probegrammar families/F6_overlap.go).
	var segB []byte
	switch o.signaling {
	case "checksum", "":
		segB = buildOverlapSYNSeg(opts, opts.DstPort, tsval)
		segB[16] ^= 0xFF // corrupt the TCP checksum
		segB[17] ^= 0xFF
	default:
		return nil, fmt.Errorf("unsupported overlap signaling %q (only checksum)", o.signaling)
	}

	// Control: the valid segment in three NON-overlapping fragments (no
	// competing B) — the baseline for "fragmented datagram, no overlap,
	// reassembles cleanly → RST." Split [0:24)+[24:32)+[32:40): a robust
	// 24-byte first fragment (no tiny-first / RFC 1858 fragility, and no
	// offset-8 FO=1 fragment) so the control is at least as reassemblable
	// as the overlap probes it baselines. The 3-fragment shape keeps it
	// distinct from the 2-fragment F5.3 first_N splits.
	if o.geometry == "no_overlap_control" {
		f0 := buildOverlapFrag(opts, ttl, segA, 0, 24, true)
		f1 := buildOverlapFrag(opts, ttl, segA, 24, FragSegBytes, false)
		return [][]byte{f0, f1}, nil
	}

	// A "_rev" suffix reverses delivery order (corrupt B before valid A) to
	// tell first-wins from last-wins; the windows are the base geometry's.
	geom := o.geometry
	reverse := strings.HasSuffix(geom, "_rev")
	if reverse {
		geom = strings.TrimSuffix(geom, "_rev")
	}

	aL, aR, bL, bR, err := overlapWindows(geom)
	if err != nil {
		return nil, err
	}

	// A (valid) and B (corrupt) are the two competing fragments; C is the
	// valid tail [32,FragSegBytes). Edges are shaped so A∪B covers [0,32) with
	// no gap (one of them starts at 0) and A∩B — the contested region —
	// always straddles the checksum (16-17). A valid + B corrupt for every
	// geometry, so whichever the target keeps in the contested region sets
	// the checksum: valid → RST, corrupt → TIMEOUT.
	a := buildOverlapFrag(opts, ttl, segA, aL, aR, true)            // A: valid, MF=1
	b := buildOverlapFrag(opts, ttl, segB, bL, bR, true)            // B: corrupt, MF=1
	c := buildOverlapFrag(opts, ttl, segA, 32, FragSegBytes, false) // C: valid tail, MF=0
	if reverse {
		return [][]byte{b, a, c}, nil // corrupt B sent first
	}
	return [][]byte{a, b, c}, nil
}

// overlapWindows maps a geometry name l{X}_r{Y} to the byte windows of the
// two competing fragments A (valid) and B (corrupt). X sets B's LEFT edge
// vs A's (short: B starts later, at 8; equal: both at 0; long: B starts
// earlier, at 0, while A starts at 8). Y sets B's RIGHT edge vs A's (short:
// B ends earlier, at 24; equal: both at 32; long: B ends later, at 32,
// while A ends at 24). The "short" side pulls that fragment's edge inward
// (8 on the left, 24 on the right); equal/long leave it at the outer edge
// (0 / 32). This guarantees A∪B = [0,32) and that A∩B covers the checksum.
func overlapWindows(geometry string) (aL, aR, bL, bR int, err error) {
	parts := strings.SplitN(geometry, "_", 2)
	if len(parts) != 2 {
		return 0, 0, 0, 0, fmt.Errorf("bad overlap geometry %q", geometry)
	}
	switch parts[0] {
	case "lshort": // B starts later than A
		aL, bL = 0, 8
	case "lequal": // same left edge
		aL, bL = 0, 0
	case "llong": // B starts earlier than A
		aL, bL = 8, 0
	default:
		return 0, 0, 0, 0, fmt.Errorf("unknown overlap left %q in %q", parts[0], geometry)
	}
	switch parts[1] {
	case "rshort": // B ends earlier than A
		aR, bR = 32, 24
	case "requal": // same right edge
		aR, bR = 32, 32
	case "rlong": // B ends later than A
		aR, bR = 24, 32
	default:
		return 0, 0, 0, 0, fmt.Errorf("unknown overlap right %q in %q", parts[1], geometry)
	}
	return aL, aR, bL, bR, nil
}

// FragSegBytes is the TCP segment length used by the F5 and F6
// fragmentation probes. It is longer than the canonical 40 so that no
// fragment cut from it falls below 16 bytes:
//
//   - F6.1 keeps its windows at 0/8/24/32, so its tail C = [32,48) grows
//     from 8 to 16 bytes. Every A and B was already >= 16.
//   - F5 splits at (len/2) rounded to 8, which becomes 24 instead of 16.
//
// 11.40% of stable routers time out on the *non-overlapping* control
// [0,24)+[24,32)+[32,40), and 99.0% of those then time out on all 18
// overlap geometries — an 8-byte fragment they will not reassemble,
// scored today as an overlap policy. 48 keeps the data offset at 12,
// well below the 15 maximum that F3.2 measures.
const FragSegBytes = 48

// buildOverlapSYNSeg builds a canonical SYN segment of FragSegBytes with
// the given destination port and timestamp, with a valid TCP checksum.
func buildOverlapSYNSeg(opts BuildOptions, dstPort uint16, tsval uint32) []byte {
	tcp := make([]byte, FragSegBytes)
	FillTCPSYNWithTS(tcp, opts.SrcPort, dstPort, opts.Seq, BaseWindow, tsval)
	binary.BigEndian.PutUint32(tcp[8:12], opts.Ack)
	binary.BigEndian.PutUint16(tcp[16:18], TCPCksum(opts.Src, opts.Dst, tcp))
	return tcp
}

// buildOverlapFrag wraps seg[off:end] in an IPv4 fragment header sharing
// opts.IPID (so all fragments reassemble into one datagram). mf sets the
// More-Fragments bit.
func buildOverlapFrag(opts BuildOptions, ttl uint8, seg []byte, off, end int, mf bool) []byte {
	flagsOff := uint16(off / 8)
	if mf {
		flagsOff |= 0x2000
	}
	hdr := BuildIPHdr(opts.Src, opts.Dst, opts.IPID, flagsOff, uint16(20+end-off), ttl)
	return append(hdr, seg[off:end]...)
}

// ──────────────────────────────────────────────────────────────────
// insert — emit an additional IP packet with a payload
// ──────────────────────────────────────────────────────────────────

// buildExtraPayloadPkt constructs an additional IP packet for the
// `insert` verb. F5.8 uses this to emit "an extra zero-payload fragment
// after reassembly is complete" — a hypothesis-specific shape that
// piggy-backs on the main packet's IPID at a high fragment offset.
//
// Stage 2 implements the F5.8.extra_zero shape: same IPID, MF=0, fragoff
// just past the main packet's TCP segment, payload_size bytes of zero
// payload.
func buildExtraPayloadPkt(opts BuildOptions, basePkt []byte, ipHdrLen, payloadSize int, ttl uint8) ([]byte, error) {
	if payloadSize < 0 {
		return nil, fmt.Errorf("insert: payload_size must be >= 0, got %d", payloadSize)
	}
	hdr := make([]byte, ipHdrLen)
	copy(hdr, basePkt[:ipHdrLen])

	// Fragment offset = end of main packet's TCP segment, in 8-byte units.
	tcpLen := len(basePkt) - ipHdrLen
	fragoff := uint16(tcpLen / 8)
	// MF=0 — this is supposedly the "extra past the end" fragment.
	binary.BigEndian.PutUint16(hdr[6:8], fragoff)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(ipHdrLen+payloadSize))
	binary.BigEndian.PutUint16(hdr[10:12], 0)
	binary.BigEndian.PutUint16(hdr[10:12], Cksum(hdr))

	payload := make([]byte, payloadSize) // zero-fill
	return append(hdr, payload...), nil
}
